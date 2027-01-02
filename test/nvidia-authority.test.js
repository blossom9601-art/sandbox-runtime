import test from 'node:test';
import assert from 'node:assert/strict';
import {randomUUID} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {cdiProfile,parseInventory,gpuSchema} from '../src/native/nvidia-cdi.js';
import {consumeDeviceAdmission,NodeDeviceLocks,deviceScope} from '../src/native/device-authority.js';

const uuids=['GPU-'+randomUUID(),'GPU-'+randomUUID()];
const node=path=>({path,type:'c',permissions:'rw'});
const library={hostPath:'/usr/lib/x86_64-linux-gnu/libcuda.so.550.11',containerPath:'/usr/lib/x86_64-linux-gnu/libcuda.so.1',
  options:['bind','ro']};
const valid=()=>({kind:'nvidia.com/gpu',cdiVersion:'0.8.0',
  containerEdits:{deviceNodes:[node('/dev/nvidiactl'),node('/dev/nvidia-uvm')],mounts:[{...library}]},
  devices:uuids.map((name,i)=>({name,containerEdits:{deviceNodes:[node('/dev/nvidia'+i)]}}))});
const instance=(ids=uuids)=>({nodeId:'worker',containerId:randomUUID(),runtimeGeneration:randomUUID(),planDigest:randomUUID(),
  accelerator:{protocol:gpuSchema,generation:randomUUID(),devices:ids.map(uuid=>({uuid,totalMiB:8000,model:'Model'}))}});
test('CDI is a strict subset, not permission to add hooks, arbitrary devices or writable mounts',()=>{
  const v=valid();
  const out=cdiProfile(v);
  assert.deepEqual(out.common[2].options,['bind','ro','nosuid','nodev']);
  assert.equal(out.devices.size,2);
  for(const mutate of [
    x=>x.containerEdits.env=['X=1'],x=>x.devices[1].containerEdits.hooks=[{}],
    x=>x.devices[0].containerEdits.deviceNodes[0].path='/dev/dxg',
    x=>x.devices[0].containerEdits.deviceNodes[0].hostPath='/dev/nvidia1',
    x=>x.devices[0].containerEdits.deviceNodes[0].permissions='rwm',
    x=>x.containerEdits.mounts[0].containerPath='/etc/passwd',
    x=>x.containerEdits.mounts[0].hostPath='/usr/lib64/../lib64/libcuda.so.2',
    x=>x.containerEdits.mounts[0].options=['ro','rw'],
    x=>x.containerEdits.deviceNodes[0].path='/dev/nvidia-uvm',
    x=>x.devices[1].name=x.devices[0].name,x=>x.devices[1].name='all',
    x=>x.devices[1].containerEdits=x.devices[0].containerEdits,x=>x.cdiVersion='99.0.0'
  ]){
    const bad=valid();mutate(bad);
    assert.throws(()=>cdiProfile(bad),{code:'GPU_CDI_INVALID'});
  }
  assert.throws(()=>consumeDeviceAdmission(JSON.parse('{}'),'abc','10001:10001','/tmp',true),{code:'GPU_PERMIT_REQUIRED'});
});
test('a valid UUID cannot move to a different minor or offer desktop/shared GPUs as dedicated',()=>{
  const x=cdiProfile(valid());
  const lines=uuids.map((u,i)=>[u,i,'Model',8000,6500,'550.11','Disabled','Exclusive_Process','Disabled'].join(', '));
  const sample=lines.join('\n');
  const live=parseInventory(sample,uuids[1],x);
  assert.equal(live[1].busy,true);
  assert.equal(live[0].busy,false);
  assert.equal(live[0].health,'healthy');
  assert.throws(()=>parseInventory(lines[0],'',x),{code:'GPU_INVENTORY_CHANGED'});
  assert.throws(()=>parseInventory(sample.replace(', 0,',', 2,'),'',x),{code:'GPU_MINOR_CHANGED'});
  assert.throws(()=>parseInventory(sample,'unknown',x),{code:'GPU_MEASUREMENT_INVALID'});
  assert.equal(parseInventory(sample.replace('Disabled','Enabled'),'',x)[0].health,'ineligible');
  assert.equal(parseInventory(sample.replace('Exclusive_Process','Default'),'',x)[0].health,'ineligible');
  assert.throws(()=>parseInventory(sample.replace('6500','[Not Supported]'),'',x));
});
test('only local project, image, account and exact UUID set can use the node',()=>{
  const a=instance([uuids[0]]).accelerator;
  const config={user:'10001:10001',grants:[{tenantId:'t',projectId:'p',images:['app'],uuids:[uuids[0]],maxDevices:1}]};
  const plan={accelerator:a,tenantId:'t',projectId:'p',resource:{gpu:{required:true},user:config.user,imageDigest:'app'}};
  assert.equal(deviceScope(plan,config),a);
  for(const change of [{projectId:'q'},{tenantId:'other'},{accelerator:instance().accelerator},{accelerator:undefined},
      {resource:{...plan.resource,imageDigest:'new'}},{resource:{...plan.resource,user:'0:0'}},{resource:{...plan.resource,gpu:{required:false}}}])
    assert.throws(()=>deviceScope({...plan,...change},config));
  assert.throws(()=>deviceScope(plan,undefined),{code:'GPU_PROFILE_UNSUPPORTED'});
});
test('node claims are an atomic bundle tied to one runtime generation through controller loss',t=>{
  const db=new DatabaseSync(':memory:');t.after(()=>db.close());
  const locks=new NodeDeviceLocks(db),a=instance([uuids[1]]),b=instance();
  function tx(fn){
    db.exec('BEGIN IMMEDIATE');
    try{const value=fn();db.exec('COMMIT');return value;}catch(e){db.exec('ROLLBACK');throw e;}
  }
  tx(()=>locks.reserve(a));
  assert.throws(()=>tx(()=>locks.reserve(b)),{code:'GPU_BUSY'});
  assert.equal(new NodeDeviceLocks(db).owned().has(uuids[0]),false);
  locks.confirm(a);
  assert.throws(()=>tx(()=>locks.release({...a,ready:true})),{code:'GPU_CLEANUP_PENDING'});
  a.ready=false;a.state='stopped';
  assert.throws(()=>tx(()=>locks.release({...a,runtimeGeneration:'wrong'})),{code:'GPU_RESERVATION_MISMATCH'});
  const receipt=tx(()=>locks.release(a));assert.equal(receipt.generation,a.accelerator.generation);
  assert.throws(()=>tx(()=>locks.reserve(a)),{code:'GPU_GENERATION_REPLAY'});
  tx(()=>locks.reserve(b));
  assert.equal(locks.owned().size,2);
});
