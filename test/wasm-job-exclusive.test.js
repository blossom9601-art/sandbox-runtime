import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,rm} from 'node:fs/promises';
import {spawnSync} from 'node:child_process';
import path from 'node:path';
import os from 'node:os';
import {executeJob} from '../src/wasm/jobs.js';

const source=new URL('../src/wasm/jobs.js',import.meta.url).href;
const job={name:'shared',revision:'b'.repeat(64),inputs:[3],wasi:'0.3.0',state:0};
const scope='single-local-writer';
const result=({id,input,state})=>({node:'local',data:{id,state:state+input,output:input}});
async function workspace(t) {
  const home=await mkdtemp(path.join(os.tmpdir(),'wasi-single-'));
  t.after(()=>rm(home,{recursive:true,force:true}));
  return home;
}
function contender(home) {
  // Exit without unwinding the outer job. A crashed owner must not leave a stale lock.
  const child=spawnSync(process.execPath,['--input-type=module','--eval',`
    import {executeJob} from ${JSON.stringify(source)};
    try {
      await executeJob(${JSON.stringify(job)},{
        home:process.argv[1],scope:${JSON.stringify(scope)},invoke:async()=>process.exit(77)
      });
    }catch(e){ if(e.code==='WASI_JOB_CONFLICT')process.exit(78); throw e; }
  `,home],{encoding:'utf8',windowsHide:true,timeout:30000});
  assert.ifError(child.error);
  assert.ok([77,78].includes(child.status),child.stderr);
  return child.status;
}

test('local ownership excludes a second process before guest dispatch',async t=>{
  const home=await workspace(t);
  let rival;
  const completed=await executeJob(job,{home,scope,invoke:async request=>{
    rival=contender(home);
    return result(request);
  }});
  assert.equal(rival,78,'second process reached the guest');
  assert.equal(completed.committed,1);
  assert.equal((await executeJob(job,{home,scope,invoke:assert.fail})).resumedAt,1);
});

test('local ownership is released by process exit and by a rejected invocation',async t=>{
  const home=await workspace(t);
  assert.equal(contender(home),77);
  await assert.rejects(executeJob(job,{home,scope,invoke:async()=>{throw Error('injected failure')}}),/injected failure/);
  const recovered=await executeJob(job,{home,scope,invoke:async req=>result(req)});
  assert.equal(recovered.resumedAt,0);
  assert.equal(recovered.state,3);
});

test('exclusive local execution is scoped to the job name and owner',async t=>{
  const home=await workspace(t);
  const invoke=async req=>result(req);
  await executeJob(job,{home,scope,invoke:async request=>{
    await assert.rejects(executeJob(job,{home,scope,invoke}),{code:'WASI_JOB_CONFLICT'});
    assert.equal((await executeJob(job,{home,scope:scope+'-other',invoke})).state,3);
    assert.equal((await executeJob({...job,name:'other'},{home,scope,invoke})).state,3);
    return result(request);
  }});
});
