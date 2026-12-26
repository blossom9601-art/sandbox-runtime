import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, writeFileSync, existsSync, readFileSync, rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { bindings } from '../src/extensions/sdk-rust.js';
import { init, examples, template, testEvent } from '../src/extensions/sdk.js';
import { capabilities, codes, bundle, unpack } from '../src/extensions/manifest.js';
import { extensionCommand } from '../src/extensions/cli.js';

const project=(t,run)=>{
  const root=mkdtempSync(join(tmpdir(),'sandbox-scaffold-'));
  const original=process.cwd();
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  process.chdir(root);
  try {run(root);} finally {process.chdir(original);}
};
test('SDK lists exactly the offline examples with triggers and explicit signing needs',async()=>{
  const list=await extensionCommand(['plugin','examples'],{});
  assert.equal(list.length,8);
  assert.deepEqual(list.filter(x=>x.requiresSignature).map(x=>x.name),['deployment-validator']);
  for(const e of list){
    assert.ok(e.triggers.length && e.grants.length);
    assert.equal(e.abi,'v1');
    assert.match(e.hash,/^sha256:[0-9a-f]{64}$/);
  }
  await assert.rejects(extensionCommand(['plugin','examples','junk'],{}),/Unexpected/);
});
test('Generated bindings match ABI events, cover all reads and never import ungranted outputs',()=>{
  const src=bindings(capabilities);
  assert.equal((src.match(/#\[link_name/g)||[]).length,capabilities.length);
  for(const [name,code]of Object.entries(codes)){
    const variant=name.replace(/(^|\.)([a-z])/g,(_,dot,c)=>c.toUpperCase());
    assert.ok(src.includes(variant+' = '+code+','));
  }
  for(const api of ['sequence','cpu_millis','allocated_mib','config','exit_code'])assert.ok(src.includes(api+'() -> Option<u32>'));
  assert.match(src,/health_report\(value: Health\)/);
  assert.doesNotMatch(bindings(['log.write']),/event\.read|workload\.info/);
  assert.throws(()=>bindings(['log.write','log.write']));
  assert.throws(()=>bindings(['host.exec']));
});
test('SDK init does not clobber files, accept paths or acquire extra capabilities',t=>project(t,()=>{
  for(const bad of ['../container-audit','__proto__','deployment-validator.json','not-a-plugin','']) {
    assert.throws(()=>init('work','rust',bad,true),/Unknown bundled/);
    assert.equal(existsSync('work'),false);
  }
  assert.throws(()=>init('../work'));
  assert.throws(()=>init('work','rust',undefined,true),/--example/);
  assert.throws(()=>init('work','go'),/Rust/);
  init('work');
  assert.ok(readFileSync('work/lib.rs','utf8').includes('sandbox::event()'));
  assert.doesNotMatch(readFileSync('work/sandbox.rs','utf8'),/config\.read/);
  writeFileSync('work/lib.rs','keep');
  assert.throws(()=>init('work','rust','log-filter',true));
  assert.equal(readFileSync('work/lib.rs','utf8'),'keep');
}));
test('All example manifests survive a rename, signed policy still rejects unsigned material',t=>project(t,()=>{
  for(const x of examples()){
    const name='local-'+x.name;
    const info=init(name,'rust',x.name,true);
    const record=bundle(join(name,'plugin.json'));
    assert.equal(record.manifest.metadata.name,name);
    assert.equal(record.hash,x.hash);
    assert.deepEqual(record.manifest.spec.permissions.hostFunctions,info.grants);
    assert.equal(readFileSync(join(name,'sandbox.rs'),'utf8'),bindings(info.grants));
    if(info.requiresSignature)assert.throws(()=>unpack(record),/Signed bundle/);
    else unpack(record);
  }
}));
test('Mock input is bounded, explicit and rejects invalid primitives, configuration and host overrides',t=>project(t,()=>{
  const {spec}=template('trial');
  const read=data=>{
    writeFileSync('fixture.json',typeof data==='string'?data:JSON.stringify(data));
    return testEvent(spec,'container.exit','fixture.json');
  };
  assert.deepEqual(testEvent(spec),{});
  assert.deepEqual(read({exitCode:0,readOnly:1,sequence:2147483647}),{type:'container.exit',exitCode:0,readOnly:1,sequence:2147483647});
  for(const bad of [{sequence:-1},{pids:2147483648},{running:2},{exitCode:0.5},{cpuMillis:true},{config:0},
    {grants:[]},{type:'container.stop'},'{"__proto__":0}','exitCode: 0\nexitCode: 1',[],null,'x'.repeat(4097)]) assert.throws(()=>read(bad));
  for(const event of [undefined,'constructor','deployment.validate','schedule.tick',''])assert.throws(()=>testEvent(spec,event,'fixture.json'),/declared/);
}));
test('SDK command line rejects repeated options and never uses fixtures to authorize a policy',async()=>{
  const cmd=(...args)=>extensionCommand(['plugin',...args],{});
  await assert.rejects(cmd('init','test','--prebuilt','--prebuilt'),/Invalid option/);
  await assert.rejects(cmd('init','test','--example'),/Missing value/);
  await assert.rejects(cmd('install','--event','container.exit'),/Invalid option/);
  await assert.rejects(cmd('test','examples/plugins/deployment-validator/deployment-validator.wasm',
    '--event','deployment.validate','--grant','event.read,workload.info,config.read'),/Signed bundle/);
});
