import { mkdirSync, writeFileSync, mkdtempSync, rmSync, existsSync, copyFileSync, constants } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { lstatSync } from 'node:fs';
import { bindings, starter } from './sdk-rust.js';
import { basename, join, dirname } from 'node:path';
import { tmpdir } from 'node:os';
import { execFileSync } from 'node:child_process';
import { id, fields, validate, document, check, bundle } from './manifest.js';

export const template=(name,hostFunctions=['event.read','log.write'])=>({
  apiVersion:'sandbox/v1',kind:'Plugin',metadata:{name:id(name),version:'1.0.0'},
  spec:{module:name+'.wasm',type:'observability',abiVersion:'v1',
    triggers:['container.start','container.stop','container.failure','container.exit'],
    permissions:{filesystem:{read:[],write:[]},network:{enabled:false},environment:{allow:[]},hostFunctions},
    resources:{memory:'2Mi',timeout:'100ms',maxConcurrency:1},
    execution:{mode:'asynchronous',failurePolicy:'continue',maxRetries:0},security:{requireSignature:false}}
});
export function rust(apis,body){
  return '#![no_std]\n#[link(wasm_import_module = "sandbox")]\nextern "C" {\n'+
    apis.map(x=>'    #[link_name = "'+x+'"] fn '+x.replace('.','_')+'(arg: i32) -> i32;').join('\n')+
    '\n}\n\n#[no_mangle]\npub extern "C" fn handle() -> i32 {\n    unsafe { '+body+' }\n}\n';
}
const samples = Object.freeze(['hello-world','container-audit','resource-monitor','deployment-validator',
  'log-filter','data-masking','custom-health-check','event-notification']);
const root = fileURLToPath(new URL('../../examples/plugins/',import.meta.url));
function sample(slug) {
  check(samples.includes(slug),'Unknown bundled example. Run sandbox plugin examples.');
  const dir=join(root,slug);
  check(lstatSync(dir).isDirectory(),'Expected a local example directory');
  const record=bundle(join(dir,slug+'.json'));
  check(record.manifest.metadata.name===slug && record.manifest.spec.module===slug+'.wasm','Invalid example identity');
  return record;
}
export function examples(){
  return samples.map(name=>{
    const {manifest:{spec},hash}=sample(name);
    return {name,abi:spec.abiVersion,grants:spec.permissions.hostFunctions,triggers:spec.triggers,
      requiresSignature:spec.security.requireSignature,hash};
  });
}
export function init(name,language='rust',example,prebuilt=false){
  check(language==='rust','Only the Rust core-Wasm template is available');
  id(name);
  check(!prebuilt || example!==undefined,'Use --prebuilt with --example');
  const record=example===undefined?null:sample(example);
  const manifest=record?.manifest??template(name);
  manifest.metadata.name=name;
  manifest.spec.module=name+'.wasm';
  validate(manifest);
  const files={
    'plugin.json':JSON.stringify(manifest,null,2)+'\n',
    'lib.rs':record?readBounded(join(root,example,'lib.rs'),65536):starter,
    'sandbox.rs':bindings(manifest.spec.permissions.hostFunctions)
  };
  if(prebuilt)files[manifest.spec.module]=Buffer.from(record.bytes,'base64');
  mkdirSync(name,{mode:0o700});
  for(const [file,data] of Object.entries(files))writeFileSync(join(name,file),data,{flag:'wx',mode:0o600});
  return {directory:name,manifest:'plugin.json',bindings:'sandbox.rs',prebuilt,
    ...(record?{example}:{}),requiresSignature:manifest.spec.security.requireSignature,
    grants:manifest.spec.permissions.hostFunctions,triggers:manifest.spec.triggers};
}

// Only type and scalar observations may be simulated. Policy config and capabilities
// always come from the verified bundle, never from the event fixture.
export function testEvent(spec,type,input){
  if(type===undefined && input===undefined)return {};
  check(typeof type==='string' && spec.triggers.includes(type),'Specify a declared --event trigger');
  const fieldsAllowed=['sequence','exitCode','memoryMiB','cpuMillis','pids','running','allocMiB','readOnly'];
  const data=input===undefined?{}:document(input,4096);
  fields(data,[],fieldsAllowed);
  for(const [key,n] of Object.entries(data)){
    const max=['running','readOnly'].includes(key)?1:2147483647;
    check(Number.isSafeInteger(n)&&n>=0&&n<=max,'Invalid numeric test field '+key);
  }
  return {...data,type};
}
export function build(path='plugin.json'){
  const m=validate(document(path)),dir=dirname(path);
  const run=(cmd,args)=>execFileSync(cmd,args,{windowsHide:true,timeout:30000,encoding:'utf8',maxBuffer:65536}).trim();
  const sysroot=run('rustc',['--print','sysroot']),host=run('rustc',['-vV']).match(/^host: (\S+)/m)[1];
  const lld=join(sysroot,'lib','rustlib',host,'bin','rust-lld'+(process.platform==='win32'?'.exe':''));
  const temp=mkdtempSync(join(tmpdir(),'sandbox-build-'));
  try{
    const obj=join(temp,'guest.o'),out=join(dir,m.spec.module);
    run('rustc',['--target','wasm32-wasip2','--edition','2021','--crate-type=lib','--emit=obj',
      '-C','opt-level=z','-C','panic=abort',join(dir,'lib.rs'),'-o',obj]);
    run(lld,['-flavor','wasm','--no-entry','--export=handle','--export-memory','--allow-undefined','--strip-all',
      '--max-memory='+parseInt(m.spec.resources.memory)*1048576,'--initial-memory=131072','-z','stack-size=65536',
      '-o',join(temp,m.spec.module),obj]);
    const candidate=join(temp,'plugin.json');
    writeFileSync(candidate,JSON.stringify(m));
    const {hash}=bundle(candidate);
    if(existsSync(out))check(bundleWithoutPin(out,hash),'Different output exists. Move it aside before rebuilding.');
    else copyFileSync(join(temp,m.spec.module),out,constants.COPYFILE_EXCL);
    return {module:basename(out),hash};
  }finally{rmSync(temp,{recursive:true,force:true});}
}
import { digest,readBounded } from './manifest.js';
function bundleWithoutPin(out,hash){return digest(readBounded(out,1048576))===hash;}
