import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync, sign } from 'node:crypto';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { Registry } from '../src/extensions/registry.js';
import { bundle, digest } from '../src/extensions/manifest.js';
import { extensionCommand } from '../src/extensions/cli.js';
import { createLifecycleEvent, createOperationContext } from '../src/native/contracts.js';

import { batchReceipt } from '../src/extensions/runner.js';
import { observerDelay } from '../src/extensions/supervisor.js';
const contextForEvents=()=>createOperationContext({actor:{type:'operator',id:'lab',
  roles:['native-runtime-operator']},source:'sandbox-native-container-start'});
function lab(t) {
  const home=mkdtempSync(join(tmpdir(),'sb-event-'));
  const prior=process.env.SANDBOX_PLUGIN_HOME;
  process.env.SANDBOX_PLUGIN_HOME=home;
  t.after(()=>{
    if(prior===undefined)delete process.env.SANDBOX_PLUGIN_HOME;
    else process.env.SANDBOX_PLUGIN_HOME=prior;
    rmSync(home,{recursive:true,force:true});
  });
  const reg=new Registry(home),events=[];
  const context=contextForEvents;
  function push(afterState) {
    const previousEvent=events.at(-1);
    events.push(createLifecycleEvent({type:'container.'+afterState,containerId:'web',
      beforeState:previousEvent?.transition.to??null,afterState,operation:context(),previousEvent}));
  }
  push('created');
  const rpc={
    inspectContainer:()=>({container:{state:'created'}}),
    watchEvents:({afterSequence,limit})=>({schema:'sandbox.native.event-list/v1',
      events:events.slice(afterSequence,afterSequence+limit)})
  };
  async function attach(name,policy=false,timeout='100ms') {
    const record=bundle('examples/plugins/container-audit/container-audit.wasm');
    record.manifest.metadata.name=name;
    const spec=record.manifest.spec;
    spec.resources.timeout=timeout;
    let key=null;
    if(policy){
      spec.type='policy';spec.triggers=['container.beforeStart'];
      spec.execution={mode:'synchronous',failurePolicy:'deny',maxRetries:0};
      spec.security.requireSignature=true;
      const {privateKey,publicKey}=generateKeyPairSync('ed25519');
      key=publicKey.export({format:'pem',type:'spki'});
      record.signature=sign(null,Buffer.from(JSON.stringify(['sandbox.plugin/v1',record.manifest,record.hash])),privateKey).toString('base64');
    }else spec.execution.maxRetries=2;
    reg.install(record,key);
    reg.change(name,'enable',{grants:spec.permissions.hostFunctions});
    await reg.attach(name,'web',rpc,context);
  }
  const drain=()=>reg.drain('web',rpc,context);
  const diagnose=name=>extensionCommand(['plugin','diagnose',name],{});
  const target=name=>reg.get(name).targets[0];
  return {reg,events,rpc,push,attach,drain,diagnose,target};
}

test('denied observer cannot retry or starve siblings; only its own breaker trips',async t=>{
  const {reg,push,attach,drain,diagnose,target}=lab(t);
  for(const name of ['a-good','b-deny','c-good'])await attach(name);
  reg.edit('b-deny',p=>{p.grants=[];return p;});
  for(const state of ['running','stopped','running','stopped']){
    push(state);
    const {logs,errors}=await drain();
    assert.deepEqual(errors,[]);
    assert.deepEqual(logs.filter(x=>x.ok).map(x=>x.plugin),['a-good','c-good']);
    for(const r of logs.filter(x=>!x.ok)){
      assert.equal(r.plugin,'b-deny');assert.equal(r.reason,'permission denied');
      assert.equal(r.blocked,true);assert.equal(r.attempts,1);
    }
  }
  assert.equal(target('b-deny').count,3);
  assert.equal(target('b-deny').quarantined,true);
  assert.equal(target('c-good').count,4);
  assert.deepEqual((await diagnose('b-deny')).findings.map(f=>f.code),['PERMISSION_DENIED','CIRCUIT_OPEN']);
  assert.deepEqual(await drain(),{logs:[],errors:[]});
});

test('one failed read per shared cursor; diagnostic is durable, redacted and clears on recovery',async t=>{
  const {rpc,push,attach,drain,diagnose,target,events}=lab(t);
  await attach('audit-a');await attach('audit-b');push('running');
  const good=rpc.watchEvents;let reads=0;
  rpc.watchEvents=()=>{reads++;throw Object.assign(new Error('PRIVATE_SENTINEL'),{code:'PRIVATE_SENTINEL'});};
  const first=await drain();
  assert.equal(reads,1);assert.equal(first.errors.length,2);
  assert.equal(target('audit-a').cursor,1);
  const d=await diagnose('audit-a');
  assert.equal(d.findings[0].code,'EVENT_READ_FAILED');
  assert.equal(d.findings[0].sequence,2);assert.equal(d.state,'Failed');
  assert.doesNotMatch(JSON.stringify([first,d,target('audit-a')]),/PRIVATE_SENTINEL/);
  const at=target('audit-a').deferred.at;
  await drain();assert.equal(target('audit-a').deferred.at,at);
  rpc.watchEvents=q=>({...good(q),events:[events[0],{...events[1],hash:'invalid'}]});
  assert.equal((await drain()).errors[0].reason,'EVENT_HISTORY_INVALID');
  assert.equal(target('audit-a').cursor,1);
  rpc.watchEvents=good;
  assert.equal((await drain()).logs.filter(x=>x.ok).length,2);
  assert.equal(target('audit-b').hash,events[1].hash);
  assert.equal(target('audit-a').deferred,undefined);
  assert.deepEqual((await diagnose('audit-a')).findings,[]);
  assert.deepEqual(await drain(),{logs:[],errors:[]});
});

test('missing mandatory isolation defers the event without fallback or cursor advance',async t=>{
  const {reg,push,attach,drain,diagnose,target}=lab(t);
  await attach('managed');push('running');
  reg.edit('managed',p=>{p.versions[0].isolated=true;return p;});
  const before=process.env.SANDBOX_ISOLATED_ROOT;
  delete process.env.SANDBOX_ISOLATED_ROOT;
  try {
    const {logs,errors}=await drain();
    assert.equal(logs.length,0);assert.equal(errors[0].reason,'ISOLATION_UNAVAILABLE');
    assert.equal(target('managed').cursor,1);assert.equal(target('managed').errors,0);
    assert.equal((await diagnose('managed')).findings[0].code,'ISOLATION_UNAVAILABLE');
  }finally{if(before!==undefined)process.env.SANDBOX_ISOLATED_ROOT=before;}
  if(!before)reg.edit('managed',p=>{p.versions[0].isolated=false;return p;});
  assert.equal((await drain()).logs[0]?.ok,true);
  assert.equal(target('managed').cursor,2);assert.equal(target('managed').deferred,undefined);
  assert.deepEqual(await drain(),{logs:[],errors:[]});
});

test('corrupt observer does not block healthy delivery; admission remains strict',async t=>{
  const {reg,push,attach,drain}=lab(t);
  await attach('broken');await attach('healthy');
  writeFileSync(reg.file('broken'),'{');
  push('running');
  const {logs,errors}=await drain();
  assert.deepEqual(errors,[{plugin:'broken',reason:'REGISTRY_INVALID'}]);
  assert.equal(logs[0].plugin,'healthy');assert.equal(logs[0].ok,true);
  assert.throws(()=>reg.gate('web',{type:'container.beforeStart'}));
});

test('synchronous policy rejects missing grants and invalid signature even when observers continue',async t=>{
  const {reg,push,attach,drain,target}=lab(t);
  await attach('guard',true);await attach('healthy');
  const gate=()=>reg.gate('web',{type:'container.beforeStart'});
  assert.equal(gate()[0].ok,true);
  const grants=reg.get('guard').grants;
  reg.edit('guard',p=>{p.grants=[];return p;});
  assert.throws(gate,/Denied by policy/);
  assert.equal(target('guard').logs.at(-1).reason,'permission denied');
  reg.edit('guard',p=>{p.grants=grants;p.versions[0].record.signature='AAAA';return p;});
  assert.throws(gate,/Denied by policy/);
  assert.equal(target('guard').logs.at(-1).reason,'invalid signature');
  await assert.rejects(extensionCommand(['plugin','inventory'],{}),/Signature verification failed/);
  await assert.rejects(extensionCommand(['plugin','inspect','guard'],{}),/Signature verification failed/);
  push('running');assert.equal((await drain()).logs[0]?.ok,true);
});

test('one damaged digest cannot trigger a retry or suppress another delivery',async t=>{
  const {reg,push,attach,drain}=lab(t);
  await attach('broken');await attach('healthy');
  reg.edit('broken',p=>{p.versions[0].record.hash='0'.repeat(64);return p;});
  push('running');
  const {logs}=await drain();
  assert.equal(logs[0].reason,'digest mismatch');assert.equal(logs[0].attempts,1);
  assert.equal(logs[1].ok,true);assert.equal(logs[1].plugin,'healthy');
});

test('bounded execution reports timeout or fuel without leaking worker internals',async t=>{
  const {reg,push,attach,drain,diagnose}=lab(t);
  await attach('spin');
  const bytes=Buffer.from('0061736d010000000105016000017f03020100070a010668616e646c6500000a0b01090003400c000b41000b','hex');
  reg.edit('spin',p=>{
    const {record}=p.versions[0];
    record.bytes=bytes.toString('base64');record.hash=digest(bytes);
    record.manifest.spec.resources.timeout='15ms';record.manifest.spec.execution.maxRetries=0;return p;
  });
  push('running');
  const {logs}=await drain();
  assert.equal(logs[0]?.ok,false);assert.match(logs[0].reason,/^(timeout|watchdog)$/);
  assert.match((await diagnose('spin')).findings[0].code,/^(TIMEOUT|FUEL_LIMIT)$/);
});

test('42 verified events across reopened registries: bounded lookahead, no gaps or duplicate deliveries',async t=>{
  const {reg,push,attach,diagnose,target,rpc,events}=lab(t);
  await attach('stream');
  for(let i=0;i<40;i++)push(i%2?'stopped':'running');
  const orig=rpc.watchEvents,limits=[];
  rpc.watchEvents=q=>{limits.push(q.limit);return orig(q);};
  const ack=[];
  for(const [pass,expected] of [16,16,10].entries()){
    const reopened=new Registry(reg.dir);
    const {logs,errors}=await reopened.drain('web',rpc,contextForEvents);
    assert.deepEqual(errors,[]);assert.equal(logs.length,expected);
    assert.ok(logs.every(row=>row.ok));ack.push(...logs.map(r=>r.sequence));
    const cursor=target('stream');
    assert.equal(cursor.hash,events[cursor.cursor-1].hash);
    const report=await diagnose('stream');
    const {flow}=report.targets[0];
    assert.ok(flow.lastPageWaitMs>=0);
    assert.equal(flow.fullPages,Math.min(pass+1,2));
    assert.equal(flow.pendingAtLeast,pass===2?0:1);
    if(pass===2){
      assert.equal(flow.oldestPendingMs,null);assert.deepEqual(report.findings,[]);
    }else{
      assert.equal(report.findings[0].code,'EVENT_BACKLOG');
      assert.equal(flow.oldestPendingAt,events[cursor.cursor].occurredAt);
    }
    if(pass===0){push('running');push('stopped');}
  }
  assert.deepEqual(ack,Array.from({length:42},(_,i)=>i+2));
  assert.deepEqual(limits,[18,18,18]);
  assert.deepEqual(await reg.drain('web',rpc,contextForEvents),{logs:[],errors:[]});
});

test('breaker holds unprocessed events until verified reactivation and does not delay a sibling',async t=>{
  const {reg,push,attach,drain,target}=lab(t);
  await attach('paused');await attach('live');
  const grants=reg.get('paused').grants;
  reg.edit('paused',p=>{p.grants=[];return p;});
  for(let i=0;i<7;i++)push(i%2?'stopped':'running');
  const r=await drain();
  assert.equal(r.logs.filter(x=>x.plugin==='live'&&x.ok).length,7);
  assert.equal(target('paused').cursor,4);assert.equal(target('paused').flow.pendingAtLeast,4);
  assert.deepEqual(await drain(),{logs:[],errors:[]});
  assert.equal(target('paused').cursor,4);
  reg.edit('paused',p=>{p.grants=grants;return p;});
  reg.change('paused','reload');
  const next=await drain();
  assert.deepEqual(next.logs.map(x=>x.sequence),[5,6,7,8]);
  assert.ok(next.logs.every(x=>x.plugin==='paused'&&x.ok));
  assert.equal(target('paused').flow.pendingAtLeast,0);
  assert.equal(target('live').count,7);assert.equal(target('paused').errors,3);
});

test('supervisor yields after one bounded batch per binding, including under pressure',async t=>{
  const {reg,attach,push,rpc,target}=lab(t);
  await attach('bounded',false,'500ms');
  for(let i=0;i<10;i++)push(i%2?'stopped':'running');
  const queues=[],observer={flow:f=>queues.push(f.pendingAtLeast)};
  for(const n of [4,4,2]){
    const {logs,errors}=await reg.drain('web',rpc,contextForEvents,undefined,null,observer);
    assert.deepEqual(errors,[]);assert.equal(logs.length,n);assert.ok(logs.every(x=>x.ok));
  }
  assert.deepEqual(queues,[6,2,0]);assert.equal(target('bounded').cursor,11);
  assert.deepEqual([observerDelay(0,0),observerDelay(0,1),observerDelay(1,1),observerDelay(3,1)],[3500,750,7000,10000]);
});

test('short replies distinguish known guest failure from a lost process receipt',()=>{
  const ok={ok:true,output:[]},bad={ok:false,reason:'trap',output:[],calls:0};
  assert.deepEqual(batchReceipt([ok,ok],2),{accepted:2});
  assert.deepEqual(batchReceipt([ok,bad],4),{accepted:2});
  assert.deepEqual(batchReceipt([ok],2),{accepted:1,defer:'BATCH_INCOMPLETE'});
  assert.deepEqual(batchReceipt([bad,ok],2),{accepted:0,defer:'BATCH_INVALID'});
  for(const reason of ['timeout','watchdog','worker failure']){
    const r={ok:false,reason,output:[]};
    assert.equal(batchReceipt([r],16).defer,reason==='worker failure'?'BATCH_WORKER_FAILED':'BATCH_TIMEOUT');
    assert.deepEqual(batchReceipt([r],1),{accepted:1});
  }
  assert.deepEqual(batchReceipt([{ok:false,reason:'timeout',limit:'fuel',output:[]}],3),{accepted:1});
});

test('a short receipt records the rejected event and leaves the paused tail pending',async t=>{
  const {reg,attach,push,drain,target}=lab(t);
  await attach('trap');
  // Replace a disposable observer with a deterministic rejection returning i32 1.
  const rejected=Buffer.from('0061736d010000000105016000017f03020100070a010668616e646c6500000a0601040041010b','hex');
  reg.edit('trap',p=>{
    const r=p.versions[0].record;r.bytes=rejected.toString('base64');r.hash=digest(rejected);
    r.manifest.spec.execution.maxRetries=0;return p;
  });
  push('running');push('stopped');push('running');push('stopped');
  const result=await drain(),c=target('trap');
  assert.deepEqual(result.logs.map(x=>x.sequence),[2,3,4]);
  assert.equal(c.flow.partialBatches,3);assert.equal(c.flow.lastPartial.code,'PLUGIN_REJECTED');
  assert.equal(c.flow.lastPartial.expected,2);assert.equal(c.flow.lastPartial.returned,1);
  assert.equal(c.flow.pendingAtLeast,1);assert.equal(c.cursor,4);
});

test('a previously verified lookahead cannot be silently truncated or replaced on restart',async t=>{
  const {reg,push,attach,drain,target,events}=lab(t);
  await attach('tail');
  for(let i=0;i<17;i++)push(i%2?'stopped':'running');
  assert.equal((await drain()).logs.length,16);
  const last=events.pop();
  assert.equal((await drain()).errors[0]?.reason,'EVENT_HISTORY_INVALID');
  assert.equal(target('tail').cursor,17);
  push('running');
  assert.notEqual(events.at(-1).hash,last.hash);
  assert.equal((await drain()).errors[0]?.reason,'EVENT_HISTORY_INVALID');
  events[17]=last;
  assert.deepEqual((await drain()).logs.map(x=>x.sequence),[18]);
  assert.equal(target('tail').ahead,undefined);assert.equal(reg.get('tail').targets[0].count,17);
});
