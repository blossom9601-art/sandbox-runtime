import test from 'node:test';
import assert from 'node:assert/strict';
import {deliveryFrames} from '../src/extensions/fleet-agent.js';
const packet=(serial,phase)=>Buffer.from(JSON.stringify({serial,request:{phase}})+'\n');
test('the approval-only channel rejects pipelined, stale, truncated and oversized frames',async()=>{
 const fn=()=>{throw Error('unexpected invocation')};
 const p=packet(1,'apply');
 for(const [arr,re]of [
  [[packet(1,'retire')],/phase/],[[packet(1,'status')],/phase/],[[packet(2,'apply')],/sequence/],
  [[Buffer.concat([p,p])],/Pipelined/],[[p.slice(0,-2)],/Truncated/],
  [[Buffer.alloc(1800129)],/Request limit/]
 ])await assert.rejects(deliveryFrames(arr,fn),re);
});
test('every complete delivery is separately dispatched with a fresh sequence',async()=>{
 const calls=[],first=packet(1,'preflight');
 await deliveryFrames([first.slice(0,7),first.slice(7),packet(2,'apply'),packet(3,'receipt')],
   async(req,seq)=>{calls.push([seq,req.phase]);});
 assert.deepEqual(calls,[[1,'preflight'],[2,'apply'],[3,'receipt']]);
 await assert.rejects(deliveryFrames([first,first],async()=>{}),/sequence/);
});

import {deliveryFailure} from '../src/extensions/fleet-agent.js';
test('refusals expose only closed diagnostic classes',()=>{
  assert.equal(deliveryFailure(Error('Approval refused')),'approval');
  assert.equal(deliveryFailure(Error('Approval expired or not yet valid')),'window');
  assert.equal(deliveryFailure({message:'Confined health probe failed',probe:'setup-timeout'}),'setup-timeout');
  for(const v of [null,Error('arbitrary text'),{message:'Confined health probe failed',probe:'private text'}])
    assert.equal(deliveryFailure(v),'rejected');
});
