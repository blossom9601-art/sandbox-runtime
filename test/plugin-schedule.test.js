import test from 'node:test';
import assert from 'node:assert/strict';
import { generateKeyPairSync,sign } from 'node:crypto';
import { mkdtempSync,rmSync } from 'node:fs';
import { join } from 'node:path';
import { tmpdir } from 'node:os';
import { Registry, scope } from '../src/extensions/registry.js';
import { bundle } from '../src/extensions/manifest.js';
import { extensionCommand } from '../src/extensions/cli.js';

function setup(t){
  const previous=process.env.SANDBOX_PLUGIN_HOME;
  const dir=mkdtempSync(join(tmpdir(),'sandbox-tick-'));
  process.env.SANDBOX_PLUGIN_HOME=dir;
  t.after(()=>{
    if(previous===undefined)delete process.env.SANDBOX_PLUGIN_HOME;
    else process.env.SANDBOX_PLUGIN_HOME=previous;
    rmSync(dir,{recursive:true,force:true});
  });
  const registry=new Registry(dir),name='schedule-guard';
  const {privateKey,publicKey}=generateKeyPairSync('ed25519');
  const key=publicKey.export({format:'pem',type:'spki'});
  const record=bundle('examples/plugins/container-audit/container-audit.wasm');
  record.manifest.metadata.name=name;
  Object.assign(record.manifest.spec,{triggers:['schedule.tick'],intervalSeconds:10});
  record.manifest.spec.security.requireSignature=true;
  record.signature=sign(null,Buffer.from(JSON.stringify(['sandbox.plugin/v1',record.manifest,record.hash])),privateKey).toString('base64');
  registry.install(record,key);
  const grants=record.manifest.spec.permissions.hostFunctions;
  registry.change(name,'enable',{grants});
  const cli=verb=>extensionCommand(['plugin',verb,name],{});
  return {registry,name,grants,cli};
}

test('schedule guard persists blocked grants, interval and breaker without running the guest',async t=>{
  const {registry:r,name,grants,cli}=setup(t);
  const at=Date.now();
  r.edit(name,p=>{p.grants=[];return p;});
  for(let i=0;i<3;i++){
    const due=at+i*10000,failed=r.tick(name,due);
    assert.equal(failed.reason,'permission denied');
    assert.equal(failed.ok,false);
    assert.equal(failed.attempts,1);
    assert.deepEqual(failed.output,[]);
    assert.equal(r.tick(name,due+9999),undefined);
    assert.equal(new Registry(r.dir).get(name).timer.next,due+10000);
  }
  assert.equal(r.tick(name,at+30000),undefined);
  const report=await cli('diagnose');
  assert.equal(report.state,'Quarantined');
  assert.equal(report.lastErrors[0].source,'schedule');
  assert.equal(report.lastErrors[0].sequence,3);
  assert.deepEqual(report.findings.map(x=>x.code),['PERMISSION_DENIED','CIRCUIT_OPEN']);
  const [stats]=await cli('stats');
  assert.equal(stats.count,3);assert.equal(stats.errors,3);
  assert.equal(stats.source,'schedule');assert.equal('container' in stats,false);
  assert.equal((await cli('logs')).length,3);
  assert.throws(()=>r.change(name,'reload',{}));
  assert.equal(r.get(name).timer.quarantined,true);
  r.change(name,'disable',{});
  r.change(name,'reload',{grants});
  r.change(name,'enable',{});
  assert.equal(r.get(name).timer.quarantined,false);
  assert.equal(r.tick(name,at+40000).ok,true);
  const recovered=await cli('diagnose');
  assert.equal(recovered.state,'Ready');
  assert.equal(recovered.timer.errors,3);
  assert.equal(recovered.timer.count,4);
  assert.equal(recovered.findings[0].active,false);
  assert.equal((await cli('logs')).length,4);
});
test('schedule guard reports a missing isolation profile and never falls back',async t=>{
  const {registry:r,name,cli}=setup(t);
  const old=process.env.SANDBOX_ISOLATED_ROOT;
  r.edit(name,p=>{p.versions[0].isolated=true;return p;});
  try{
    delete process.env.SANDBOX_ISOLATED_ROOT;
    assert.equal(r.tick(name).reason,'isolation unavailable');
    const d=await cli('diagnose');
    assert.equal(d.findings[0].code,'ISOLATION_UNAVAILABLE');
    assert.ok(d.lastErrors.every(x=>!('output' in x)));
    assert.equal(d.timer.count,1);
  }finally{
    if(old!==undefined)process.env.SANDBOX_ISOLATED_ROOT=old;
  }
});
test('schedule guard persists a signature error without leaking module data',async t=>{
  const {registry:r,name,cli}=setup(t);
  r.edit(name,p=>{p.versions[0].record.signature='!'.repeat(88);return p;});
  assert.equal(r.tick(name).reason,'invalid signature');
  assert.equal((await cli('logs'))[0].reason,'invalid signature');
  await assert.rejects(cli('diagnose'),/Signature verification failed/);
});

test('inventory exports schedule counters through a breaker trip, without invocation payloads',async t=>{
  const {registry:r,name}=setup(t),at=Date.now();
  const current=async()=> (await extensionCommand(['plugin','inventory'],{})).plugins[0];
  assert.equal((await current()).timer,null);
  assert.ok(r.tick(name,at).ok);
  r.edit(name,p=>{p.grants=[];return p;});
  for(let i=1;i<=3;i++)assert.equal(r.tick(name,at+i*10000).reason,'permission denied');
  const result=await current();
  assert.deepEqual(result.timer,{count:4,errors:3,quarantined:true});
  assert.deepEqual(result.targets,[]);
  assert.deepEqual(result.delivery,{deferred:0,pendingAtLeast:0,partialBatches:0});
  assert.equal(result.state,'Quarantined');
  assert.doesNotMatch(JSON.stringify(result),/output|invocation|grants|permission denied|last|BEGIN PUBLIC/);
});

test('inventory delivery metrics stay in the selected native root',async t=>{
  const {registry:r,name}=setup(t);
  r.edit(name,p=>{
    const local={target:'api',anchor:scope(),logs:[],cursor:2,count:4,errors:1,quarantined:false,
      flow:{pendingAtLeast:3,partialBatches:2},deferred:{code:'batch'}};
    p.targets=[local,{...local,target:'private-other',anchor:scope('private-other-root')}];
    return p;
  });
  const snapshot=(await extensionCommand(['plugin','inventory'],{})).plugins[0];
  assert.deepEqual(snapshot.delivery,{deferred:1,pendingAtLeast:3,partialBatches:2});
  assert.equal(snapshot.targets.length,1);
  assert.equal(snapshot.targets[0].container,'api');
  assert.doesNotMatch(JSON.stringify(snapshot),/private-other|batch/);
});
