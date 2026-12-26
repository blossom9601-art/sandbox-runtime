import { writeFileSync } from 'node:fs';
import { setTimeout as pause } from 'node:timers/promises';
import { check, bundle, unpack, id, pack, readBounded, document } from './manifest.js';
import { Registry, scope, summary, changePlan, pipeline, stats } from './registry.js';
import { invoke } from './runner.js';
import { runtimes } from './providers.js';

// Cumulative schedule counters belong to the plugin, not to a synthetic
// container. Never serialize the last invocation, its output, or grant list.
function inventoryRow(p,anchor){
  const local=p.targets.filter(t=>t.scope===anchor);
  const delivery={pendingAtLeast:0,deferred:0,partialBatches:0};
  for(const t of local){
    delivery.pendingAtLeast+=t.flow?.pendingAtLeast??0;
    delivery.deferred+=Number(Boolean(t.deferred));
    delivery.partialBatches+=t.flow?.partialBatches??0;
  }
  check(Object.values(delivery).every(v=>Number.isSafeInteger(v)&&v>=0),'Invalid delivery counters');
  const timer=p.timer?{count:p.timer.count,errors:p.timer.errors,quarantined:p.timer.quarantined}:null;
  if(timer)check(Number.isSafeInteger(timer.count)&&timer.count>=0&&Number.isSafeInteger(timer.errors)&&
    timer.errors>=0&&timer.errors<=timer.count&&typeof timer.quarantined==='boolean','Invalid schedule counters');
  return {name:p.name,version:p.version,digest:p.hash,state:p.state,signature:p.signature,
    timer,delivery,targets:local.map(({container,count,errors,quarantined,p95Ms})=>({container,count,errors,quarantined,p95Ms}))};
}

function executionSources(plugin){
  const sources=plugin.targets.map(t=>({t,origin:{source:'container',container:t.target,scope:t.anchor}}));
  if(plugin.timer)sources.push({t:plugin.timer,origin:{source:'schedule'}});
  return sources;
}
function diagnostics(sources){
  const lastErrors=[],findings=[];
  for(const {t,origin} of sources){
    if(t.deferred){
      const {code,sequence,at}=t.deferred;
      findings.push({...origin,code,sequence,at,confidence:'Confirmed',active:true,deferred:true});
    }
    if(!t.quarantined&&!t.deferred&&t.flow?.pendingAtLeast>0)
      findings.push({...origin,code:'EVENT_BACKLOG',active:true,confidence:'Confirmed',
        sequence:t.cursor+1,pendingAtLeast:t.flow.pendingAtLeast,at:t.flow.oldestPendingAt});
    const last=t.logs.findLast(r=>r.ok===false);
    if(last){
      const {at,version,event,sequence,reason,attempts,limit,elapsedMs}=last;
      lastErrors.push({...origin,at,version,event,sequence,attempts,elapsedMs,reason,limit});
      const category=new Map([
        ['timeout','TIMEOUT'],['watchdog','TIMEOUT'],['fuel','FUEL_LIMIT'],
        ['invalid signature','SIGNATURE_INVALID'],['permission denied','PERMISSION_DENIED'],
        ['isolation unavailable','ISOLATION_UNAVAILABLE'],['worker unavailable','WORKER_UNAVAILABLE'],
        ['trap','WASM_TRAP'],['digest mismatch','DIGEST_MISMATCH'],['worker failure','WORKER_FAILED'],
        ['output limit','OUTPUT_LIMIT'],['call limit','CALL_LIMIT'],['rejected','PLUGIN_REJECTED']
      ]).get(limit==='fuel'?'fuel':reason);
      findings.push({...origin,code:category??'EXECUTION_FAILED',confidence:category?'Confirmed':'Unknown',
        at,sequence,version,event,active:t.streak>0});
    }
    if(t.quarantined)findings.push({...origin,code:'CIRCUIT_OPEN',confidence:'Confirmed',active:true,
      consecutive:t.streak,at:t.logs.at(-1)?.at});
  }
  return {integrity:'verified',lastErrors,findings};
}
function parse(args,allowed){
  const options={},pos=[];
  for(let i=0;i<args.length;i++){
    const x=args[i];
    if(x==='--json'||x==='--output=json')continue;
    if((x==='--output'||x==='-o') && args[i+1]==='json'){i++;continue;}
    if(!x.startsWith('-')){pos.push(x);continue;}
    const key=x.slice(2);
    check(x.startsWith('--') && allowed.includes(key) && !(key in options),'Invalid option '+x);
    options[key]=['once','stage','prebuilt'].includes(key)?true:args[++i];
    check(options[key]!==undefined && !String(options[key]).startsWith('--'),'Missing value for '+x);
  }
  return {options,pos};
}
const options={
  serve:['native-root','once'],status:[],examples:[],init:['language','example','prebuilt'],build:[],package:['out'],sign:['out','key'],validate:['trust'],verify:['trust'],test:['trust','grant','event','input'],
  install:['trust'],import:['trust'],list:['container','native-root'],search:[],export:['version','out'],
  inspect:[],enable:['grant'],disable:[],start:['grant'],stop:[],remove:[],history:[],stats:[],logs:[],diagnose:[],
  update:['version','file','trust','stage','if-plan'],reload:['version','grant'],rollback:['version','grant'],
  attach:['native-root'],detach:['native-root'],plan:['file','trust'],watch:['native-root','once','pipeline'],inventory:['native-root']
};
export async function extensionCommand([noun,action,...rest],{version,connect,context,emit}){
  if(!action || ['-h','--help','help'].includes(action))return noun==='plugin'?{commands:options}:
    {commands:['list','inspect <name>','capabilities [oci|wasm] [--native-root <directory>]']};
  if(noun==='runtime'){
    const {pos,options:o}=parse(rest,action==='capabilities'?['native-root']:[]);
    const providers=runtimes(version,connect,{nativeRoot:o['native-root'],desktopDiscovery:true});
    if(action==='inspect' && pos.length===1)return providers.inspect(pos[0]);
    if(action==='capabilities'&&pos.length<=1){
      check(o['native-root']===undefined||(pos[0]!=='wasm'&&o['native-root'].trim()),'Native root requires OCI');
      if(pos.length)return providers.capabilities(pos[0]);
      return Promise.all(providers.list().map(p=>providers.capabilities(p.name)));
    }
    check(action==='list'&&!pos.length,'Invalid provider command');
    return providers.list().map(({name,version})=>({name,version}));
  }
  check(Object.hasOwn(options,action),'Unknown plugin command');
  const {options:o,pos}=parse(rest,options[action]);
  const registry=new Registry(),name=pos[0],file=name??'plugin.json',g=o.grant?.split(',');
  const anchor=scope(o['native-root']);
  const client=()=>connect(o['native-root']?['--native-root',o['native-root']]:[]);
  const key=()=>o.trust?readBounded(o.trust,8192).toString():null;
  if(['attach','detach'].includes(action)){
    check(pos.length===2,'Expected <container> <installed-plugin>');
    const plugin=id(pos[1].replace(/\.wasm$/,''));
    if(action==='attach')return registry.attach(plugin,name,await client(),context,anchor);
    return registry.change(plugin,'detach',{target:name,anchor});
  }
  check(pos.length<=1,'Unexpected arguments');
  if(['init','build','examples'].includes(action)){
    const sdk=await import('./sdk.js');
    if(action==='examples'){
      check(!pos.length,'Unexpected arguments');
      return sdk.examples();
    }
    return action==='init'?sdk.init(name,o.language,o.example,o.prebuilt):sdk.build(file);
  }
  if(['package','sign'].includes(action)){
    check(action!=='sign'||o.key,'Signing requires an external --key file');
    return pack(file,o.out??bundle(file).manifest.metadata.name+'.sbp',o.key?readBounded(o.key,8192):null);
  }
  if(['validate','verify','test','install','import'].includes(action)){
    const r=bundle(file),k=key();
    if(action==='install'||action==='import')return registry.install(r,k);
    unpack(r,k);
    if(action==='verify')check(r.signature,'Verification requires a signed package');
    if(action==='test'){
      const {testEvent}=await import('./sdk.js');
      const event=testEvent(r.manifest.spec,o.event,o.input);
      const result=invoke({record:r,key:k},g??[],event);
      check(result.ok,'Self-test failed: '+result.reason);
      return event.type?{...result,simulatedEvent:event.type}:result;
    }
    return {valid:true,hash:r.hash,signature:r.signature?'verified':'unsigned',manifest:r.manifest};
  }
  if(action==='search')return registry.names().filter(n=>n.includes(name??''));
  if(['inventory','list'].includes(action)){
    check(!name,'Unexpected name');
    const rows=registry.list(o.container,anchor);
    if(action==='list')return rows;
    return {schema:'sandbox.plugin-inventory/v1',observedAt:new Date().toISOString(),plugins:rows.map(p=>inventoryRow(p,anchor))};
  }
  if(action==='serve'||action==='status'){
    check(!name,'Unexpected service argument');
    const {supervise,readPulse}=await import('./supervisor.js');
    if(action==='status')return readPulse(registry.dir);
    const controller=new AbortController();
    const cancel=()=>controller.abort();
    process.once('SIGTERM',cancel);process.once('SIGINT',cancel);
    try{return await supervise(registry,{connect:client,context,anchor,once:o.once,signal:controller.signal});}
    finally{process.off('SIGTERM',cancel);process.off('SIGINT',cancel);}
  }
  if(action==='watch'){
    check(!o.pipeline || name,'Pipeline needs a specific container');
    const pipe=o.pipeline?pipeline(document(o.pipeline)):null;
    const rpc=await client();
    let n=0;const logs=[];
    do{
      const invalid=[];
      const names=name?[name]:[...new Set(registry.list(undefined,undefined,plugin=>invalid.push({plugin,reason:'REGISTRY_INVALID'})).flatMap(p=>p.targets.filter(t=>t.scope===anchor).map(t=>t.container)))];
      if(!names.length&&invalid.length){
        check(!o.once,'Some event cursors could not be advanced');
        emit({logs:[],errors:invalid});
      }
      let incomplete=false;
      for(const target of names){
        const r=await registry.drain(target,rpc,context,anchor,pipe);n+=r.logs.length;
        if(o.once)logs.push(...r.logs);
        else if(r.logs.length||r.errors.length)emit(r);
        incomplete||=!!r.errors.length;
      }
      if(o.once)check(!incomplete,'Some event cursors could not be advanced');
      if(!o.once)await pause(750);
    }while(!o.once);
    return {processed:n,logs};
  }
  id(name);
  if(action==='export'){
    const r=registry.export(name,o.version),output=o.out??name+'.sbp';
    check(output.endsWith('.sbp'),'Expected .sbp output');
    writeFileSync(output,JSON.stringify(r),{mode:0o600,flag:'wx'});return {file:output,hash:r.hash};
  }
  if(action==='plan'){
    check(o.file,'Expected --file <module or bundle>');
    return changePlan(registry.get(name),bundle(o.file),key());
  }
  if(action==='update' && o.file){
    const record=bundle(o.file);
    check(record.manifest.metadata.name===name && (!o.version || record.manifest.metadata.version===o.version),'Update identity mismatch');
    return registry.install(record,key(),true,o.stage,o['if-plan']);
  }
  check(!o.stage && !o.trust && o['if-plan']===undefined,'Expected update --file');
  if(['inspect','history','diagnose','logs','stats'].includes(action)){
    const p=registry.get(name);
    if(action==='history')return p.history;
    const sources=executionSources(p);
    if(action==='logs')return sources.flatMap(({t,origin})=>t.logs.map(v=>({...v,...origin}))).sort((a,b)=>a.at.localeCompare(b.at));
    if(action==='stats')return sources.map(({t,origin})=>{
      const {container,scope,sequence,...numbers}=stats(t);
      return {...origin,...numbers,sequence:origin.source==='schedule'?t.count:sequence};
    });
    return {...summary(p,true),...(action==='diagnose'?diagnostics(sources):{})};
  }
  return registry.change(name,({start:'enable',stop:'disable'})[action]??action,{grants:g,version:o.version});
}
