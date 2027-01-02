import {awaitIsolatedInit} from '../src/native/rootless-init.js';
import test from 'node:test';
import assert from 'node:assert/strict';

const mapping=[{containerID:1,hostID:100000,size:65536}];
const profile={uidMappings:mapping,gidMappings:mapping};
const task={user:'10001:10001'};
const ok={pid:101,uid:110000,gid:110000,start:'41530',cgroup:'/user/instance/main',noNewPrivileges:true,
  identityFixed:true,namespacePid:1,alive:true,effectiveCaps:'none',seccomp:2,launching:false};
const boot={...ok,launching:true,seccomp:0};
const invoke=observe=>awaitIsolatedInit(101,task,'/sys/fs/cgroup/user/instance/main',profile,observe);
test('a detached init must finish the transition in the exact approved process',async()=>{
  const frames=[boot,{...ok,launching:true},ok];
  const result=await invoke(()=>frames.shift());
  assert.equal(result.samples,3);
  assert.equal(result.identity,ok);
});
test('process replacement and persistent or unexpected isolation failures are refused',async()=>{
  for(const [delta,code] of [
    [{start:'41531'},'INIT_TARGET_CHANGED'],[{alive:false},'INIT_TARGET_CHANGED'],
    [{namespacePid:2},'INIT_TARGET_CHANGED'],[{uid:0},'RUN_AS_MISMATCH'],[{identityFixed:false},'RUN_AS_MISMATCH'],
    [{gid:109999},'RUN_AS_MISMATCH'],[{cgroup:'/diff'},'PROCESS_GROUP_MISMATCH'],
    [{noNewPrivileges:false},'ISOLATION_MISMATCH'],[{effectiveCaps:'present'},'ISOLATION_MISMATCH'],
    [{seccomp:0},'ISOLATION_MISMATCH']
  ]){
    const frames=[boot,{...ok,...delta},ok];
    await assert.rejects(invoke(()=>frames.shift()),{code});
    assert.equal(frames.length,1);
  }
  await assert.rejects(invoke(()=>boot),{code:'INIT_PROOF_TIMEOUT'});
});

test('a process lost before inspection fails once without exposing host paths',async()=>{
  for (const code of ['ENOENT','ESRCH','EACCES']){
    let calls=0;
    await assert.rejects(invoke(()=>{
      calls++;
      throw Object.assign(new Error('proc observation unavailable'),{code});
    }),{code:code==='EACCES'?'EACCES':'INIT_PROCESS_EXITED'});
    assert.equal(calls,1);
  }
});
