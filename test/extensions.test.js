import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {writeFileSync,readFileSync,mkdtempSync,rmSync} from 'node:fs';
import {bundle,unpack,pack,validate,digest,checkBinary,document} from '../src/extensions/manifest.js';
import {Registry,evaluatePlan,pipeline,changePlan} from '../src/extensions/registry.js';
import {RuntimeRegistry,runtimes} from '../src/extensions/providers.js';
import {invoke} from '../src/extensions/runner.js';
import {createLifecycleEvent,createOperationContext} from '../src/native/contracts.js';
import {stringify} from 'yaml';

const temp=t=>{
  const dir=mkdtempSync(join(tmpdir(),'sb-ext-'));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));return dir;
};
const example=(n='container-audit')=>bundle('examples/plugins/'+n+'/'+n+'.wasm');
const keyPair=()=>{
  const pair=generateKeyPairSync('ed25519');
  return [pair.privateKey.export({format:'pem',type:'pkcs8'}),pair.publicKey.export({format:'pem',type:'spki'})];
};
const grants=['log.write','event.read'];
test('provider is extensible, preserves admission and fails unsupported operations',async()=>{
  const r=runtimes('test',()=>assert.fail());
  assert.deepEqual(r.list().map(v=>v.name),['oci','wasm']);
  assert.throws(()=>r.inspect('microvm'),/Unsupported Runtime/);
  await assert.rejects(r.invoke('wasm','pause'),/Unsupported runtime/);
  assert.throws(()=>r.register({name:'oci',version:'2',operations:{validate(){}}}));
  const other=new RuntimeRegistry().register({name:'test',version:'0',operations:{validate:Number.isInteger}});
  assert.equal(await other.invoke('test','validate',8),true);
});
test('strict YAML, JSON, denied imports and resource caps',t=>{
  const r=example(),b=unpack(r),dir=temp(t);
  writeFileSync(join(dir,'audit.yaml'),stringify(r.manifest));
  assert.deepEqual(document(join(dir,'audit.yaml')),r.manifest);
  writeFileSync(join(dir,'bad.yaml'),'version: 1\nversion: 2');
  assert.throws(()=>document(join(dir,'bad.yaml')));
  for(const edit of [m=>m.spec.resources.timeout='0ms',m=>m.spec.resources.extra=1,m=>m.spec.permissions.network.enabled=true,
    m=>m.spec.permissions.environment.allow=['SECRET'],m=>m.spec.permissions.filesystem.read=['/'],m=>m.spec.module='../other.wasm',
    m=>m.spec.permissions.hostFunctions.push('secret.read'),m=>m.metadata.name='__proto__',m=>m.spec.abiVersion='v2',m=>delete m.spec.triggers]){
    const m=structuredClone(r.manifest);edit(m);assert.throws(()=>validate(m));
  }
  const low=structuredClone(r.manifest.spec);low.resources.memory='1Mi';assert.throws(()=>checkBinary(b,low),/limit/);
  r.manifest.spec.permissions.hostFunctions=['event.read'];assert.throws(()=>unpack(r),/Denied import/);
  const bad=example();bad.hash=digest('changed');assert.throws(()=>unpack(bad),/digest/);
});
test('unsigned policy blocked; offline signed package binds payload, manifest, key and admission',t=>{
  const dir=temp(t),p=join(dir,'policy.sbp'),[sk,pk]=keyPair();
  const old=process.env.SANDBOX_PLUGIN_HOME;process.env.SANDBOX_PLUGIN_HOME=dir;
  t.after(()=>{if(old===undefined)delete process.env.SANDBOX_PLUGIN_HOME;else process.env.SANDBOX_PLUGIN_HOME=old;});
  assert.throws(()=>unpack(example('deployment-validator')));
  pack('examples/plugins/deployment-validator/deployment-validator.wasm',p,sk);
  const r=bundle(p);unpack(r,pk);
  assert.throws(()=>unpack(r,keyPair()[1]));
  const reg=new Registry(dir);reg.install(r,pk);
  const name=r.manifest.metadata.name;
  reg.change(name,'enable',{grants:r.manifest.spec.permissions.hostFunctions});
  assert.equal(evaluatePlan(name,{resources:{memory:'128MiB'}}).decision,'allow');
  assert.throws(()=>evaluatePlan(name,{resources:{memory:'1GiB'}}),/denied/);
  r.manifest.spec.config=2000;assert.throws(()=>unpack(r,pk),/Signature/);
});
test('repeated invocation requires explicit grants; updates are atomic and rollback preserves bindings',t=>{
  const dir=temp(t),reg=new Registry(dir),r=example(),n=r.manifest.metadata.name;
  reg.install(r);assert.throws(()=>reg.change(n,'enable'));assert.throws(()=>reg.change(n,'enable',{grants:[...grants,'config.read']}));
  reg.change(n,'enable',{grants});const next=example();next.manifest.metadata.version='1.1.0';
  reg.install(next,null,true,true);assert.equal(reg.get(n).active,'1.0.0');
  reg.change(n,'update',{version:'1.1.0'});reg.change(n,'reload');
  assert.equal(reg.get(n).active,'1.1.0');reg.change(n,'rollback');assert.equal(reg.get(n).active,'1.0.0');
  next.manifest.metadata.version='1.2.0';next.manifest.spec.permissions.hostFunctions.push('metrics.read');
  const proposal=changePlan(reg.get(n),next,null);
  assert.equal(proposal.expanded,true);assert.deepEqual(proposal.addedPermissions,['metrics.read']);
  assert.throws(()=>reg.install(next,null,true));assert.equal(reg.get(n).active,'1.0.0');
  assert.throws(()=>reg.change(n,'remove'));reg.change(n,'disable');reg.change(n,'remove');assert.deepEqual(reg.list(),[]);
});
test('unbounded loop killed in worker; next plugin still runs',()=>{
  const r=example(),b=Buffer.from('0061736d010000000105016000017f03020100070a010668616e646c6500000a0b01090003400c000b41000b','hex');
  r.bytes=b.toString('base64');r.hash=digest(b);r.manifest.spec.resources.timeout='30ms';
  const res=invoke({record:r},grants);assert.equal(res.ok,false);assert.match(res.reason,/timeout|watchdog/);
  assert.deepEqual(invoke({record:example()},grants,{type:'container.failure'}).output,[{key:'log.write',value:4}]);
});
test('real lifecycle hash chain, per-container cursor, restart scoping, disabled skip and dedup',async t=>{
  const reg=new Registry(temp(t)),n='container-audit';reg.install(example());reg.change(n,'enable',{grants});
  const events={web:[],db:[]};
  const context=()=>createOperationContext({actor:{type:'operator',id:'lab',roles:['native-runtime-operator']},source:'sandbox-native-container-restart'});
  function add(containerId,afterState){
    const e=events[containerId],previousEvent=e.at(-1);
    e.push(createLifecycleEvent({type:'container.'+afterState,containerId,beforeState:previousEvent?.transition.to??null,afterState,operation:context(),previousEvent}));
  }
  const rpc={inspectContainer:()=>({container:{state:'created'}}),watchEvents:({containerId,afterSequence})=>({schema:'sandbox.native.event-list/v1',events:events[containerId].slice(afterSequence)})};
  for(const target of Object.keys(events)){
    add(target,'created');await reg.attach(n,target,rpc,context);add(target,'running');
  }
  assert.equal((await reg.drain('web',rpc,context)).logs[0]?.event,'container.restart');
  assert.equal((await reg.drain('web',rpc,context)).logs.length,0);
  assert.equal((await reg.drain('db',rpc,context,'other')).logs.length,0);
  reg.change(n,'disable');assert.equal((await reg.drain('db',rpc,context)).logs.length,0);
  assert.deepEqual(reg.list()[0].targets.map(x=>x.count),[1,0]);
  reg.change(n,'detach',{target:'web'});assert.equal(reg.list('web').length,0);
});
