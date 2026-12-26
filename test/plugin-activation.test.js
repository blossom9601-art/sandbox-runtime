import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,sign} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {Registry,changePlan} from '../src/extensions/registry.js';
import {bundle,digest} from '../src/extensions/manifest.js';
import {createLifecycleEvent,createOperationContext} from '../src/native/contracts.js';

const name='container-audit';
const context=()=>createOperationContext({actor:{type:'operator',id:'test',roles:['native-runtime-operator']},
  source:'sandbox-native-container-start'});
const keyset=()=>{
  const {privateKey,publicKey}=generateKeyPairSync('ed25519');
  const key=publicKey.export({format:'pem',type:'spki'});
  const make=(version='1.0.0',edit=()=>{})=>{
    const r=bundle('examples/plugins/container-audit/container-audit.wasm');
    r.manifest.metadata.version=version;
    r.manifest.spec.security.requireSignature=true;
    edit(r.manifest.spec,r);
    r.signature=sign(null,Buffer.from(JSON.stringify(['sandbox.plugin/v1',r.manifest,r.hash])),privateKey).toString('base64');
    return r;
  };
  return {make,key};
};
function lab(t,edit){
  const path=mkdtempSync(join(tmpdir(),'sandbox-activation-'));
  t.after(()=>rmSync(path,{recursive:true,force:true}));
  const reg=new Registry(path),other=new Registry(path);
  const {make,key}=keyset();
  const first=make('1.0.0',edit);
  reg.install(first,key);reg.change(name,'enable',{grants:first.manifest.spec.permissions.hostFunctions});
  const events=[];
  const push=afterState=>{
    const previousEvent=events.at(-1);
    events.push(createLifecycleEvent({type:'container.'+afterState,containerId:'web',
      beforeState:previousEvent?.transition.to??null,afterState,operation:context(),previousEvent}));
  };
  push('created');
  const rpc={inspectContainer:()=>({container:{state:'created'}}),
    watchEvents:({afterSequence,limit})=>({schema:'sandbox.native.event-list/v1',events:events.slice(afterSequence,afterSequence+limit)})};
  const read=()=>other.get(name);
  return {reg,other,make,key,rpc,push,read};
}

test('failed self-test leaves the enabled version, queue and history untouched without acquiring a writer',async t=>{
  const {reg,make,key,rpc,read}=lab(t);
  await reg.attach(name,'web',rpc,context);
  const before=read();
  const failing=make('1.0.1',(_,r)=>{
    const b=Buffer.from('0061736d010000000105016000017f03020100070a010668616e646c6500000a05010300000b','hex');
    r.bytes=b.toString('base64');r.hash=digest(b);
  });
  reg.acquire=()=>assert.fail('Must not lock during compilation or self-test');
  assert.throws(()=>reg.install(failing,key,true),/Self-test failed/);
  assert.deepEqual(read(),before);
});

test('an activation preserves deliveries committed during preflight while clearing only the old breaker',async t=>{
  const {reg,other,make,key,rpc,read}=lab(t);
  await reg.attach(name,'web',rpc,context);
  const orig=reg.acquire.bind(reg);
  reg.acquire=(...args)=>{
    other.edit(name,p=>{
      const binding=p.targets[0];
      binding.count=3;binding.cursor=5;binding.streak=3;binding.quarantined=true;
      binding.errors=3;binding.logs=[{version:p.active,sequence:5,elapsedMs:1}];
      return p;
    });
    return orig(...args);
  };
  reg.install(make('1.1.0'),key,true);
  const {active,previous,targets:[b]}=read();
  assert.deepEqual([active,previous,b.count,b.cursor,b.errors,b.streak,b.quarantined,b.logs[0].version],
    ['1.1.0','1.0.0',3,5,3,0,false,'1.0.0']);
});

test('concurrent disable and staged package mutation invalidate the preflight without overwriting either change',t=>{
  const {reg,other,make,key,read}=lab(t);
  reg.install(make('1.1.0'),key,true,true);
  const orig=reg.acquire.bind(reg);
  reg.acquire=(...args)=>{other.change(name,'disable');return orig(...args);};
  assert.throws(()=>reg.change(name,'update',{version:'1.1.0'}),/changed during validation/);
  assert.equal(read().enabled,false);
  other.change(name,'enable');
  reg.acquire=(...args)=>{other.edit(name,p=>{p.versions[1].record.signature='AAAA';return p;});return orig(...args);};
  assert.throws(()=>reg.change(name,'update',{version:'1.1.0'}),/changed during validation/);
  assert.equal(read().active,'1.0.0');
});

test('a staged key substitution and increased retry budget cannot silently change effective permissions',t=>{
  const {reg,make,key,read}=lab(t);
  const retry=make('1.0.1',s=>s.execution.maxRetries=1);
  assert.deepEqual(changePlan(read(),retry,key).increasedLimits,['maxRetries']);
  assert.throws(()=>reg.install(retry,key,true),/Disable before expanding/);
  reg.install(make('1.1.0'),key,true,true);
  const other=keyset();
  reg.edit(name,p=>{p.versions[1]={record:other.make('1.1.0'),key:other.key};return p;});
  assert.throws(()=>reg.change(name,'update',{version:'1.1.0'}),/Trust or plugin type/);
  assert.equal(read().active,'1.0.0');
});

test('an attached start policy cannot be stripped by a replacement, even when disabled',async t=>{
  const policy=s=>{s.type='policy';s.triggers=['container.beforeStart','deployment.validate'];
    s.execution={mode:'synchronous',failurePolicy:'deny',maxRetries:0};};
  const {reg,rpc,make,key,read}=lab(t,policy);
  await reg.attach(name,'web',rpc,context);
  const reduced=make('1.1.0',s=>{policy(s);s.triggers=['deployment.validate'];});
  assert.throws(()=>reg.install(reduced,key,true),/Detach before/);
  reg.change(name,'disable');
  assert.throws(()=>reg.install(reduced,key,true),/Detach before/);
  assert.throws(()=>reg.gate('web',{type:'container.beforeStart'}),/unavailable/);
  assert.equal(read().active,'1.0.0');
});

test('an in-flight journal page cannot cross a same-clock update and rollback, and retry commits only once',async t=>{
  const {reg,other,make,key,rpc,push,read}=lab(t);
  await reg.attach(name,'web',rpc,context);
  const old=read();push('running');
  const stale={...rpc,watchEvents:request=>{
    const page=rpc.watchEvents(request);
    other.install(make('1.1.0'),key,true);
    other.change(name,'rollback');
    other.edit(name,p=>{p.updatedAt=old.updatedAt;return p;});
    return page;
  }};
  assert.deepEqual(await reg.drain('web',stale,context),{logs:[],errors:[]});
  assert.equal(read().targets[0].cursor,1);
  other.change(name,'enable');
  assert.equal(read().enabledAt,old.enabledAt);
  const first=await other.drain('web',rpc,context);
  assert.deepEqual(first.logs.map(r=>[r.version,r.sequence,r.ok]),[['1.0.0',2,true]]);
  assert.deepEqual(await reg.drain('web',rpc,context),{logs:[],errors:[]});
  assert.equal(read().targets[0].count,1);
});

test('the Windows observation bridge accepts only scoped, bounded reads and omits caller context',async()=>{
  const {observerRequest}=await import('../src/local-wsl-runtime.js');
  const data={containerId:'test-app',afterSequence:0,limit:258,context:{actor:'ignored'},root:'/ignore',command:'ignore'};
  assert.deepEqual(observerRequest('inspect',data),{action:'inspect',containerId:'test-app'});
  assert.deepEqual(observerRequest('events',data),{action:'events',containerId:'test-app',afterSequence:0,limit:258});
  for(const action of ['delete','exec','restart','stats;other','toString'])assert.throws(()=>observerRequest(action,data));
  for(const override of [{limit:0},{limit:259},{limit:0.1},{afterSequence:-1},{afterSequence:Infinity},{containerId:'../bad'}])
    assert.throws(()=>observerRequest('events',{...data,...override}));
});

test('review digest covers manifest, identity and configuration, not journal progress or permission to activate',async t=>{
  const {reg,read,make,key,rpc,push}=lab(t);
  await reg.attach(name,'web',rpc,context);
  const proposal=make('1.1.0'),plan=changePlan(read(),proposal,key);
  assert.deepEqual(plan.blockers,[]);
  assert.equal(plan.selfTest,'not-run');
  const edited=make('1.1.0',s=>s.config=17);
  assert.equal(edited.hash,proposal.hash);
  assert.throws(()=>reg.install(edited,key,true,false,plan.reviewDigest),/Plan changed/);
  push('running');assert.equal((await reg.drain('web',rpc,context)).logs.length,1);
  assert.equal(changePlan(read(),proposal,key).reviewDigest,plan.reviewDigest);
  reg.change(name,'reload');
  assert.throws(()=>reg.install(proposal,key,true,false,plan.reviewDigest),/Plan changed/);
  const retry=make('1.1.0',s=>s.execution.maxRetries=1);
  const blocked=changePlan(read(),retry,key);
  assert.ok(blocked.blockers.includes('DISABLE_BEFORE_EXPANSION'));
  assert.throws(()=>reg.install(retry,key,true,false,blocked.reviewDigest),/Disable before/);
  reg.install(proposal,key,true,false,changePlan(read(),proposal,key).reviewDigest);
  assert.equal(read().active,'1.1.0');
});

test('CLI plan does not mutate or grant access and --if-plan is bound to --file',async t=>{
  const {extensionCommand}=await import('../src/extensions/cli.js');
  const {writeFileSync}=await import('node:fs');
  const {reg,read,make,key}=lab(t);
  const saved=process.env.SANDBOX_PLUGIN_HOME;process.env.SANDBOX_PLUGIN_HOME=reg.dir;
  t.after(()=>{if(saved===undefined)delete process.env.SANDBOX_PLUGIN_HOME;else process.env.SANDBOX_PLUGIN_HOME=saved;});
  const file=join(reg.dir,'candidate.sbp'),pub=join(reg.dir,'author.pub');
  writeFileSync(file,JSON.stringify(make('1.1.0')));writeFileSync(pub,key);
  const cmd=(action,...args)=>extensionCommand(['plugin',action,name,...args],{});
  const opts=['--file',file,'--trust',pub];
  const current=read(),plan=await cmd('plan',...opts);
  assert.deepEqual(read(),current);
  assert.match(plan.reviewDigest,/^sha256:[a-f0-9]{64}$/);
  await assert.rejects(cmd('update','--version','1.1.0','--if-plan',plan.reviewDigest),/Expected update/);
  await assert.rejects(cmd('update',...opts,'--if-plan',''),/Plan changed/);
  await cmd('update',...opts,'--if-plan',plan.reviewDigest,'--stage');
  assert.equal(read().active,'1.0.0');
  assert.deepEqual(read().versions.map(v=>v.record.manifest.metadata.version),['1.0.0','1.1.0']);
});
