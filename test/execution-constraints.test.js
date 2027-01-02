import {test} from 'node:test';
import assert from 'node:assert/strict';
import {normalizeSpec} from '../src/spec.js';
import {normalizeIntent} from '../src/app-studio/contracts.js';
import {SandshimSupervisor} from '../src/native/shim/sandshim-supervisor.js';
import {compatibilityConflict} from '../src/execution-constraints.js';
const profiles=[
  {runtimeMode:'rootless-required'}, {security:{runtimeMode:'auto'}}, {runtimeMode:'rootful-approved'},
  {security:{rootless:true}}, {resources:{runtimeMode:'auto'}}, {intent:{runtimeMode:'rootless-required'}},
  {security:{isolationProfile:'rootless-service-v1'}}
];
const devices=[{gpu:{required:true}},{resources:{gpu:{count:2}}},{resources:{gpu:{required:false,devices:['unverified']}}}];
const code=x=>profiles.includes(x)?'NATIVE_PROFILE_EXECUTOR_REQUIRED':'GPU_RESERVATION_REQUIRED';

test('spec, App Studio and launchBatch reject constraints before normalization or execution',async()=>{
  for(const value of [...profiles,...devices]){
    const error=code(value);
    assert.throws(()=>normalizeSpec({name:'test',...value}),e=>e.details[0].startsWith(error));
    assert.throws(()=>normalizeIntent({name:'test',...value}),{code:error});
    for(const request of [{spec:value},{workloadAdmission:{workloadIr:{effective:value}}}]){
      await assert.rejects(SandshimSupervisor.prototype.launchBatch.call({},request),{code:error});
    }
  }
});
test('non-root users in ordinary containers do not imply rootless mode; disabled GPU metadata remains compatible',()=>{
  assert.equal(compatibilityConflict({security:{user:'10001:10001'},resources:{gpu:{required:false}}}),null);
});
