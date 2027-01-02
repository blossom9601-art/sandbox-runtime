import test from 'node:test';
import assert from 'node:assert/strict';
import { privatePolicy, standalonePlan } from '../src/native/standalone-plan.js';
import { compileWorkloadIntent } from '../src/workload-intent.js';
import { verifyAdmittedWorkloadIr } from '../src/native/workload-admission.js';
import { privateCapability } from '../src/native/standalone-plan.js';
import { protocol } from '../src/native/rootless-profile.js';
const digest='sha256:'+'a'.repeat(64);
const images={[digest]:{reference:'internal/cpu:1'}};
const policy=privatePolicy({images,execution:{mode:'standalone',projectId:'qa',users:['10001:10001'],
  maxRunning:1,maxCpu:1,maxMemoryBytes:2**30,maxPids:128,maxLeaseHours:2}});
const observation={protocol,nodeId:'node',rootless:true,daemonUid:1000,daemonGid:1000,
  uidMappings:[{hostID:100000,containerID:1,size:65536}],gidMappings:[{hostID:100000,containerID:1,size:65536}]};
const fixture={version:'sandbox.nulltechnology.io/v1alpha1',workload:{name:'api',namespace:'qa'},
  source:{type:'oci',reference:'internal/cpu:1',digest},intent:{runtimeMode:'auto'},identity:{runAs:'10001:10001'},
  lifecycle:{leaseHours:1},resources:{cpu:{request:1,limit:1},memory:{request:'128Mi',limit:'256Mi'},pids:{limit:64}},audit:{}};
const plan=(v=fixture,node=observation)=>standalonePlan(v,node,policy,images);
test('profile is digest-bound, negotiated and rejected by compatibility workers',()=>{
  const desired=plan();
  assert.equal(desired.selectedMode,'rootless');assert.equal(desired.effectiveIds.uid,110000);
  const node=privateCapability(observation);
  const ir=compileWorkloadIntent(fixture,{capabilities:[node]});
  assert.throws(()=>verifyAdmittedWorkloadIr(ir),{code:'NATIVE_PROFILE_EXECUTOR_REQUIRED'});
  const legacy={...node,features:node.features.filter(v=>v!=='rootless-service-v1')};
  assert.equal(compileWorkloadIntent(fixture,{capabilities:[legacy]}).decision.status,'DENIED');
  assert.equal(compileWorkloadIntent({...fixture,intent:{}},{capabilities:[legacy]}).decision.status,'ADMITTED');
  assert.notEqual(plan({...fixture,intent:{runtimeMode:'rootless-required'}}).planDigest,desired.planDigest);
  assert.notEqual(plan(fixture,{...observation,daemonUid:1234}).planDigest,desired.planDigest);
  assert.throws(()=>plan({...fixture,intent:{runtimeMode:'rootful-approved'}}),{code:'ROOTFUL_APPROVAL_REQUIRED'});
});
test('private intents reject unmapped accounts, placement, device, host or scope changes',()=>{
  for(const change of [v=>v.identity.runAs='0:0',v=>v.identity.runAs='1:1',v=>v.intent.runtimeMode='unexpected',
    v=>v.resources.gpu={required:true},v=>v.resources.gpu={count:1},v=>v.placement={node:'different'},
    v=>v.workload.namespace='prod',v=>v.filesystem={root:{readOnly:false}},
    v=>v.network={defaultPolicy:'allow'},v=>v.source.digest+='x',v=>v.source.reference='outside',
    v=>v.intent.privileged=true,v=>v.lifecycle.leaseHours=3,v=>v.resources.pids.limit=400,
    v=>v.intent.state={mode:'persistent'},v=>v.intent.minimumIsolation='hardware',
    v=>v.identity.secretLeases=['not-permitted'],v=>v.metadata={irDigest:digest}]){
    const input=structuredClone(fixture);change(input);assert.throws(()=>plan(input),change.toString());
  }
  assert.throws(()=>plan(fixture,{...observation,daemonUid:0}));
  assert.throws(()=>plan(fixture,{...observation,rootless:false}));
  assert.throws(()=>privatePolicy({images,execution:{...policy,approvalPublicKey:'/not-a-local-policy'}}));
});
