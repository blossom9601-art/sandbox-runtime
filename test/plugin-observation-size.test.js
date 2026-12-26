import {test} from 'node:test';
import assert from 'node:assert/strict';
import {fitObservation} from '../src/extensions/fleet-agent.js';

function fleet(length){
 const plugins=Array.from({length},(_,i)=>({
   name:'observer-'+i,hash:'sha256:'+'b'.repeat(64),verified:true,enabled:i>0,grants:i?['event.read']:null,
   attached:8,runs:241141,errors:i,pendingAtLeast:3,partialBatches:2,
   containers:Array.from({length:8},(_,j)=>'api-'+j+'q'.repeat(41)),
   history:Array.from({length:6},(_,j)=>({action:'attach',at:'2026-12-26T08:40:40.741Z',version:'2.0.'+j})),
   recent:Array.from({length:12},(_,j)=>({at:'2026-12-26T08:40:41.001Z',ok:j!==11,event:'container.start',
      version:'2.0.4',container:'billing-'+'q'.repeat(41),elapsedMs:17.3,duration:.19,sequence:j,outcome:j===11?'timeout':'passed'}))
 }));
 return {node:'a',plugins,policyId:'unchanged',generation:7,observedAt:'2026-12-26T08:40:41.004Z'};
}
test('small reports stay identical, including empty and unapproved entries',()=>{
 const value=fleet(8);value.plugins[0].recent=[];value.plugins[1].history=[];
 assert.equal(fitObservation(value),value);
 assert.equal(fitObservation(fleet(0)).plugins.length,0);
});
test('fit a full inventory to the journal without losing identities, totals or final failures',()=>{
 const original=fleet(256),before=JSON.stringify(original);
 assert.ok(Buffer.byteLength(before)>=850000);
 const out=fitObservation(original);
 assert.ok(Buffer.byteLength(JSON.stringify(out))<850000);
 assert.equal(out.plugins.length,256);
 assert.equal(out.policyId,original.policyId);
 assert.equal(JSON.stringify(original),before);
 assert.equal(out.generation,7);
 const depth=out.plugins[0].recent.length;
 assert.ok(depth>0&&depth<12);
 assert.equal(out.omitted.recent,256*(12-depth));
 for(const [i,p] of out.plugins.entries()){
   assert.deepEqual(p,{...original.plugins[i],recent:original.plugins[i].recent.slice(-depth)});
   assert.equal(p.recent.at(-1).outcome,'timeout');
 }
});
test('use encoded byte length and preserve the newest per-plugin state even for sparse histories',()=>{
 const value=fleet(256);
 for(const [i,p] of value.plugins.entries()){
   if(!i)p.recent=[];
   else if(i===1)p.recent=p.recent.slice(-1);
   p.containers=p.containers.map(x=>x+'관측'.repeat(80));
 }
 const out=fitObservation(value);
 assert.ok(out.omitted.containers>0&&out.omitted.history>0);
 assert.ok(Buffer.byteLength(JSON.stringify(out))<850000);
 assert.deepEqual(out.plugins[0].recent,[]);
 assert.equal(out.plugins[1].recent[0].sequence,11);
 assert.equal(out.plugins[200].history.at(-1).version,'2.0.5');
 assert.equal(out.plugins[200].attached,8);
});
test('an oversized mandatory record must not silently disappear',()=>{
 const bad=fleet(2);bad.plugins[0].name='x'.repeat(850000);
 assert.throws(()=>fitObservation(bad),/Observation size limit/);
});
