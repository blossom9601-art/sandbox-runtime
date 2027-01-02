// SPDX-License-Identifier: Apache-2.0
import test from 'node:test';
import assert from 'node:assert/strict';
import { randomUUID } from 'node:crypto';
import { mkdtempSync,readFileSync,rmSync,mkdirSync,symlinkSync,statSync,existsSync } from 'node:fs';
import { join } from 'node:path';
import {tmpdir} from 'node:os';
import {request} from 'node:http';
import { spawnSync } from 'node:child_process';
import { agentInput,planAgent,profiles } from '../src/agent/policy.js';
import { openAgent } from '../src/agent/service.js';
import { listenAgent } from '../src/agent/api.js';

const host=process.platform==='linux'&&process.getuid()!==0;
const fixture=()=>({requestId:randomUUID(),language:'shell',program:'echo never-run-test-private-canary'});
test('explicit limits can only narrow the selected agent profile',()=>{
  assert.equal(profiles().length,8);
  const p=planAgent({language:'javascript',limits:{timeoutMs:800}});
  assert.deepEqual(p.changes,[{property:'timeoutMs',from:5000,to:800}]);
  assert.equal(p.policy.network,'deny');
  assert.equal(p.policy.uid,10001);
  for(const bad of [{limits:{cpuMillis:9000}},{limits:{mount:'/'}},{language:'cmd'},
      {profile:'__proto__'},{profile:'internal-api'},{profile:'data-analysis'}, {actor:'uid'},
      {limits:{timeoutMs:'3000'}},{policy:{network:'all'}},{requestId:'email@example.test'},
      {inputs:[{name:'../hi',base64:'YQ=='}]},{inputs:[{name:'a',base64:'$'}]},
      {inputs:[{name:'program',base64:'YQ=='}]},{inputs:[{name:'a',base64:''},{name:'a',base64:''}]},
      {inputs:[{name:'x',base64:Buffer.alloc(262145).toString('base64')}]},{program:'\u0000x'}]){
    assert.throws(()=>agentInput({...fixture(),...bad}));
  }
});
test('agent input hash covers the selected interpreter, file contents and effective limits',()=>{
  const v={...fixture(),inputs:[{name:'data',base64:'MQ=='}]};
  const hash=agentInput(v).requestDigest;
  for(const change of [{program:'exit 0'},{language:'python'},{limits:{timeoutMs:700}},
    {inputs:[{name:'new',base64:'MQ=='}]},{inputs:[]}]){
    assert.notEqual(agentInput({...v,...change}).requestDigest,hash);
  }
});
function temp(t){
  const state=mkdtempSync(join(tmpdir(),'sandbox-agent-test-'));
  t.after(()=>rmSync(state,{recursive:true,force:true}));
  return state;
}
test('missing appliance fails closed, evidence is durable and no input is recorded',{skip:!host},async t=>{
  const state=temp(t),v=fixture();
  const first=openAgent({state});
  const result=await first.run(v);first.close();
  assert.equal(result.receipt.failure,'APPLIANCE_PIN_REQUIRED');
  assert.equal(result.receipt.granted,null);
  assert.equal(result.receipt.usage.cpuMicros,null);
  const second=openAgent({state});
  try {
    assert.equal((await second.run(v)).duplicate,true);
    await assert.rejects(second.run({...v,program:'different'}),/REQUEST_CHANGED/);
    assert.deepEqual(second.inspect(v.requestId),result.receipt);
    assert.equal(second.audit().length,2);
    assert.equal(second.list().length,1);
    assert.equal(second.cleanup().reconciled,0);
  }finally{second.close();}
  assert.ok(!readFileSync(join(state,'agent-receipts.sqlite')).includes('never-run-test-private-canary'));
});
test('owner-only local REST and CLI share policy and evidence',{skip:!host},async t=>{
  const state=temp(t),v=fixture();
  const {socket,close}=await listenAgent({state});
  const call=(path,body,extra={})=>new Promise((resolve,reject)=>{
    const req=request({socketPath:socket,method:body?'POST':'GET',path:'/v1/agent/'+path,agent:false,
      headers:{Host:'localhost','Content-Type':'application/json',...extra}},res=>{
        let data=''; res.setEncoding('utf8');res.on('data',s=>data+=s);
        res.on('end',()=>resolve({status:res.statusCode,body:JSON.parse(data)}));
      });
    req.on('error',reject);req.end(body?JSON.stringify(body):undefined);
  });
  try{
    assert.equal(statSync(socket).mode&0o777,0o600);
    assert.equal((await call('profiles',null,{Origin:'https://example.invalid'})).status,403);
    assert.equal((await call('profiles')).body.profiles.length,8);
    assert.equal((await call('plan',v)).status,200);
    const one=await call('runs',v);
    assert.equal(one.status,503);
    assert.equal(one.body.receipt.failure,'APPLIANCE_PIN_REQUIRED');
    assert.equal((await call('runs',v)).body.duplicate,true);
    assert.equal((await call('runs',{...v,language:'python'})).status,409);
    assert.equal((await call('audit')).body.rows.length,2);
    assert.deepEqual((await call('receipts/'+v.requestId)).body,one.body.receipt);
    const cli=spawnSync(process.execPath,['bin/sandbox.js','receipt','show',v.requestId],{encoding:'utf8',env:{SANDBOX_AGENT_STATE:state}});
    assert.equal(cli.status,0,cli.stderr);
    assert.deepEqual(JSON.parse(cli.stdout),one.body.receipt);
  }finally {await close();}
  assert.ok(!existsSync(socket));
});
test('untrusted state paths and preexisting link targets are not accepted',{skip:!host},t=>{
  const state=temp(t);
  const victim=join(state,'victim');mkdirSync(victim,{mode:0o700});
  symlinkSync(victim,join(state,'alias'));
  assert.throws(()=>openAgent({state:join(state,'alias')}));
  symlinkSync(join(victim,'record'),join(state,'agent-receipts.sqlite'));
  assert.throws(()=>openAgent({state}));
  assert.equal(existsSync(join(victim,'record')),false);
});

test('a ledger stays bound to its authenticated owner and project',{skip:!host},async t=>{
  const state=temp(t),v=fixture();
  const svc=openAgent({state,project:'sample-one'});
  try{
    assert.equal(svc.identity().ownerUID,process.getuid());
    assert.equal((await svc.run(v)).receipt.project,'sample-one');
    assert.equal(svc.audit()[0].event.project,'sample-one');
  }finally{svc.close();}
  assert.throws(()=>openAgent({state}),/LEDGER_SCOPE_MISMATCH/);
  assert.throws(()=>openAgent({state,project:'sample-two'}),/LEDGER_SCOPE_MISMATCH/);
  assert.throws(()=>openAgent({state,project:'../sample'}),/INVALID_PROJECT/);
  openAgent({state,project:'sample-one'}).close();
});

test('ambiguous or excessively nested JSON cannot select a different policy',async()=>{
  const {strictBody}=await import('../src/agent/api.js');
  for(const body of ['{"language":"x","language":"y"}',
    '{"limits":{"timeoutMs":1,"time\\u006futMs":5}}','[{"a":1,"a":2}]'])
    assert.throws(()=>strictBody(body),{code:'DUPLICATE_KEY'});
  assert.throws(()=>strictBody('['.repeat(25)+']'.repeat(25)),{code:'INVALID_JSON'});
  const input={program:'console.log("k: {}")',inputs:[{name:'a'},{name:'b'}]};
  assert.deepEqual(strictBody(JSON.stringify(input)),input);
});
test('execution report links complete pairs, page boundaries and the real ledger', {skip:!host}, async t=>{
  const root=temp(t),api=openAgent({state:root});
  let report;
  try{
    assert.deepEqual(api.report().pairs,[]);
    for(let i=0;i<51;i++)await api.run(fixture());
    const first=api.report();
    assert.equal(first.pairs.length,50);
    assert.equal(first.through,100);
    assert.equal(first.more,true);
    assert.throws(()=>api.report(13),{code:'INVALID_PAGE'});
    assert.throws(()=>api.report(110),{code:'INVALID_PAGE'});
    report=api.report(first.through);
    assert.equal(report.anchor,first.head);
    assert.equal(report.pairs.length,1);
    assert.equal(report.pairs[0].receipt.phase,'denied');
    assert.equal(report.more,false);
    assert.equal(report.pending,false);
    assert.ok(!JSON.stringify(report).includes('never-run-test-private-canary'));
  }finally{api.close();}
  const {DatabaseSync}=await import('node:sqlite');
  const db=new DatabaseSync(join(root,'agent-receipts.sqlite'));
  try {db.exec('DELETE FROM audit WHERE seq=102');}finally{db.close();}
  const reader=openAgent({state:root});
  try {assert.throws(()=>reader.report(),{code:'AUDIT_CHAIN_BROKEN'});}
  finally { reader.close(); }
});
