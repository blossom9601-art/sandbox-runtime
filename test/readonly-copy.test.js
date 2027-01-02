import test from 'node:test';
import assert from 'node:assert/strict';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {mkdtempSync,mkdirSync,writeFileSync,rmSync,symlinkSync,existsSync,readFileSync} from 'node:fs';
import {discardOnStop,hasChildMount,releaseCopy} from '../src/native/readonly-copy.js';
import {digest,protocol} from '../src/native/rootless-profile.js';
import {ContentAddressableStore} from '../src/native/content-store.js';
import {NativeSnapshotManager} from '../src/native/snapshot-manager.js';

test('immutable cleanup rejects child mounts including escaped spaces',()=>{
  assert(hasChildMount('100 1 0:12 / /test\\040folder/one/rootfs rw - tmpfs tmpfs rw','/test folder/one'));
  assert(!hasChildMount('100 1 0:12 / /test\\040folder/one2 rw - tmpfs tmpfs rw','/test folder/one'));
  assert.throws(()=>hasChildMount('','/a'),{code:'MOUNT_STATE_UNKNOWN'});
});
test('cleanup never opts in on behalf of the caller',async()=>{
  await assert.rejects(releaseCopy({rec:{}}),{code:'COPY_POLICY_REQUIRED'});
});
test('unprivileged Linux keeps live, unknown, modified and redirected copies', {
  skip: process.platform!=='linux' || process.getuid()===0
},async t=>{
  const state=mkdtempSync(join(tmpdir(),'sandbox-copy-'));
  t.after(()=>rmSync(state,{recursive:true,force:true}));
  const store=new NativeSnapshotManager({root:join(state,'snapshots'),contentStore:new ContentAddressableStore({root:join(state,'cache')})});
  await store.initialize();
  const id='a'.repeat(20),runtime=join(state,'crun'),group=join(state,'swa-'+id);
  const folder=join(store.activeRoot,id),data=join(folder,'rootfs'),bundle=join(state,'bundles',id);
  mkdirSync(runtime);mkdirSync(bundle,{recursive:true});mkdirSync(data,{recursive:true});
  const rec={containerId:id,runtimeGeneration:'b'.repeat(20),rootfsPolicy:discardOnStop,
    effectiveMode:'rootless',state:'stopped',ready:false,protocol,imageDigest:digest('image')};
  const config={root:{path:data,readonly:true},annotations:{'dev.stackliner.native.container-id':id,
    'dev.stackliner.native.image-digest':rec.imageDigest,'dev.stackliner.native.snapshot-id':id},mounts:[]};
  const path=join(bundle,'config.json');
  function save(){
    writeFileSync(path,JSON.stringify(config));
    rec.configDigest=digest(readFileSync(path));
  }
  save();
  const stateFile=store.statePath;
  const s=JSON.parse(readFileSync(stateFile));
  s.active[id]={id,rootfsPath:data,imageManifestDigest:rec.imageDigest};
  writeFileSync(stateFile,JSON.stringify(s));
  const ctx={state,rec,group,runtime,store,closed:()=>true};
  const check=(fields,code)=>assert.rejects(releaseCopy({...ctx,rec:{...rec,...fields}}),{code});
  for(const fields of [{containerId:'../outside'},{ready:true},{state:'running'},{accelerator:{}},{weights:{}}])
    await check(fields,'COPY_OWNER_ACTIVE');
  await check({configDigest:digest('different')},'COPY_CONFIG_UNCONFIRMED');
  await check({imageDigest:digest('different')},'COPY_BINDING_MISMATCH');
  await assert.rejects(releaseCopy({...ctx,closed:()=>false}),{code:'COPY_OWNER_ACTIVE'});
  for(const dir of [group,join(runtime,id)]){
    mkdirSync(dir);await check({},'COPY_OWNER_ACTIVE');rmSync(dir,{recursive:true});
  }
  config.root.readonly=false;save();await check({},'COPY_NOT_DISPOSABLE');
  config.root.readonly=true;config.mounts=[{type:'bind',options:['rw']}];save();
  await check({},'COPY_NOT_DISPOSABLE');config.mounts=[];save();
  assert(existsSync(data));
  rmSync(data,{recursive:true});symlinkSync(bundle,data);
  await check({},'COPY_PATH_UNCONFIRMED');rmSync(data);mkdirSync(data);
  assert.deepEqual(await releaseCopy(ctx),{removed:true,absent:true});
  assert(!existsSync(folder));
  assert(existsSync(path));
  assert.deepEqual(await releaseCopy(ctx),{removed:false,absent:true});
});
