import test from 'node:test';
import assert from 'node:assert/strict';
import {admissionResult} from '../src/extensions/windows-worker.js';

test('admission retries only proven pre-guest exhaustion or cancellation',()=>{
  const seq=[{status:123},{status:125},{status:0,stdout:'receipt'}];
  const result=admissionResult(()=>seq.shift());
  assert.deepEqual(result,{response:{status:0,stdout:'receipt'},attempt:3});
  assert.equal(seq.length,0);
});
test('never repeat possible dispatch, timeout, failed IPC or partial output',()=>{
  for(const response of [{status:124},{status:125,stdout:'partial'},{status:123,stderr:'error'},
    {status:null,error:{code:'ETIMEDOUT'}},{status:125,signal:'SIGTERM'},{status:123,error:{}},
    {status:2},{status:0,stdout:'receipt'}]){
    let calls=0;
    assert.equal(admissionResult(()=>{calls++;return response}).response,response);
    assert.equal(calls,1);
  }
});
test('a busy admission is bounded and deferrable',()=>{
  let calls=0;
  assert.throws(()=>admissionResult(()=>{calls++;return {status:123}}),/worker unavailable/);
  assert.equal(calls,3);
});

import {launchBudget} from '../src/extensions/windows-worker.js';
test('count launcher costs once and retain guest limits and a shared retry budget',()=>{
  assert.equal(launchBudget(100,4),16400);
  assert.equal(launchBudget(100,4,6200),14200);
  assert.equal(launchBudget(100,4,19000),1400);
  assert.equal(launchBudget(2000,16),48000);
  assert.throws(()=>launchBudget(2000,1,19001),/unavailable/);
  for(const args of [[0,1],[2001,1],[100,0],[100,17],[NaN,1],[1,1,Infinity],[1,1,-1]])
    assert.throws(()=>launchBudget(...args),/Invalid launch limits/);
});
