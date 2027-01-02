import {test} from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {mountIdentity,RetainedVolumes,consumeVolumeMount,volumeVersion} from '../src/native/retained-volume.js';

test('private dedicated bind source has mandatory device, privilege and execution gates',()=>{
  const flags='rw,nodev,nosuid,noexec';
  const line='134 68 7:7 / /data-store '+flags+' - ext4 /dev/loop7 rw';
  const check=(v)=>mountIdentity(v,'/data-store','read-write');
  assert.equal(check(line),'7:7');
  assert.equal(mountIdentity(line.replace(flags,'ro,nodev,nosuid,noexec'),'/data-store','read-only'),'7:7');
  for(const input of [line.replace('nodev,',''),line.replace(',noexec',''),line.replace('nosuid,',''),
    line.replace('rw,','ro,'),line.replace(' / ',' /subdir '),line.replace('- ext4','shared:2 - ext4'),
    line.replace('ext4','overlay'),line+'\n'+line.replace('/data-store','/elsewhere'),
    line+'\n'+line.replace('7:7','7:6').replace('/data-store','/data-store/data/further')])
    assert.throws(()=>check(input),{code:'VOLUME_NOT_DEDICATED'});
});

test('no client host paths, replay or cross-session reservations',()=>{
  const db=new DatabaseSync(':memory:');
  const settings={protocol:volumeVersion,bindings:[{mount:'/unused',manifestDigest:'sha256:'+'2'.repeat(64)}]};
  const store=new RetainedVolumes(db,settings,{},'n','/state');
  const volume={id:'fixture',generation:'v1',retention:'retain',nodeId:'n',target:'/data',capacityBytes:33554432,access:'read-only'};
  const resource={user:'10001:10001',templateRef:'template',imageDigest:'sha256:'+'a'.repeat(64),service:'svc',volumes:[volume]};
  const scope={tenantId:'t',projectId:'p',nodeId:'n'};
  const plan={resource,volumePolicy:'retain'};
  const rec={...scope,containerId:'first',runtimeGeneration:'c1',planDigest:'sha256:'+'b'.repeat(64)};
  const entry={binding:resource,doc:{...scope,...resource,volume},key:'7:7',inode:'14',manifestDigest:settings.bindings[0].manifestDigest};
  store.load=()=>entry; // Storage-specific checks run in the disposable Linux VM.
  assert.equal(store.probe({...scope,projectId:'q'}).bindings.length,0);
  for(const bad of [{source:'/tmp'},{nodeId:'other'},{generation:'v2'},{access:'read-write'}])
    assert.throws(()=>store.reserve({...plan,resource:{...resource,volumes:[{...volume,...bad}]}},rec));
  assert.throws(()=>consumeVolumeMount({},'first','/root',resource.user),{code:'VOLUME_PERMIT_REQUIRED'});
  store.reserve(plan,rec);
  assert.equal(store.probe(scope).bindings[0].available,false);
  assert.throws(()=>store.reserve(plan,{...rec,containerId:'second'}),{code:'VOLUME_BUSY'});
  assert.throws(()=>store.release({...rec,runtimeGeneration:'different'}),{code:'VOLUME_OWNERSHIP_UNKNOWN'});
  store.load=()=>({...entry,inode:'15'});
  assert.throws(()=>store.release(rec),{code:'VOLUME_CHANGED'});
  store.load=()=>entry;
  assert.equal(store.release(rec).disposition,'retained');
  assert.throws(()=>store.release(rec),{code:'VOLUME_OWNERSHIP_UNKNOWN'});
  assert.equal(store.probe(scope).bindings[0].available,true);
  db.close();
});
