import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm,stat} from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import {executeJob} from '../src/wasm/jobs.js';

test('checkpoint commits and resumes the same file with a long profile path',async t=>{
 const dir=await mkdtemp(path.join(os.tmpdir(),'wasi-transaction-'));
 t.after(()=>rm(dir,{recursive:true,force:true}));
 const home=path.join(dir,'workspace'.repeat(9),'long-profile'.repeat(8),'revision'.repeat(8));
 const file=path.join(home,'wasi-jobs','checkpoints.sqlite');
 assert.ok(file.length>=252);
 let calls=0;
 const job={name:'resume',revision:'a'.repeat(64),inputs:[1,2],wasi:'0.3.0',state:0};
 const opts={home,scope:'regression',invoke:async({id,state,input})=>{
  calls++;return {node:'local',data:{id,state:state+input,output:input}};
 }};
 const a=await executeJob(job,opts);
 assert.equal(a.state,3);assert.equal(a.resumedAt,0);
 assert.ok((await stat(file)).size>0);
 const b=await executeJob(job,opts);
 assert.equal(b.resumedAt,2);assert.equal(b.checkpoint,a.checkpoint);
 assert.equal(calls,2);
 await assert.rejects(executeJob({...job,revision:'b'.repeat(64)},opts),e=>e.code==='WASI_JOB_REVISION_CONFLICT');
});