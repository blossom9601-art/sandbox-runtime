import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {RootlessNode} from '../src/native/rootless-node.js';
import {profileFor,protocol,ranges,readMapping} from '../src/native/rootless-profile.js';
import {validateRootlessMapping as mapping} from '../src/native/oci-spec-compiler.js';
import {NativeRuntimeApi} from '../src/native/api.js';

test('standalone service admits only its own user-owned state domain', () => {
  for (const mode of [undefined,'managed','auto','rootful-approved']) {
    assert.throws(()=>new RootlessNode({execution:{mode}}),{code:'INDEPENDENT_ROOT_REQUIRED'});
  }
  assert.throws(()=>new RootlessNode({execution:{mode:'standalone'},ingress:{}}),{code:'INDEPENDENT_ROOT_REQUIRED'});
});
test('no implicit elevation and no host zero even in secondary extents',()=>{
  assert.throws(()=>profileFor('auto',{protocol,rootless:false,rootful:true}),{code:'ROOTFUL_APPROVAL_REQUIRED'});
  assert.throws(()=>profileFor('rootless-required',{protocol,rootless:false,rootful:true}),{code:'ROOTLESS_REQUIRED'});
  assert.throws(()=>ranges('runner:0:10','runner',1000));
  assert.throws(()=>readMapping('0 0 1'));
  const first={containerID:0,hostID:1000,size:1};
  const second={containerID:1,hostID:100000,size:65536};
  assert.deepEqual(mapping([first,second],'uidMappings'),[first,second]);
  for (const bad of [null,{...second,hostID:0},{...second,hostID:1000},{...second,containerID:0},
    {...second,containerID:4294967294},{...second,hostID:true},{...second,size:null}]) {
    assert.throws(()=>mapping([first,bad],'gidMappings'), {code:'OCI_ROOTLESS_MAPPING_INVALID'});
  }
});
test('standard description is not a claim of a running engine',()=>{
  const info=new NativeRuntimeApi().describe();
  assert.equal(info.schema,'sandbox.native.api/v1');
  assert.equal(info.implemented,false);
  assert.deepEqual(info.implementedOperations,[]);
});
test('local probe is read only and does not advertise a terminal',()=>{
  const cli=fileURLToPath(new URL('../bin/sandbox-rootless.js', import.meta.url));
  const result=spawnSync(process.execPath,[cli,'probe'],{encoding:'utf8',timeout:15000});
  assert.ok(result.status===2 || result.status===0);
  const obj=JSON.parse(result.stdout);
  assert.deepEqual(obj.terminal,[]);
  assert.equal(obj.provisional,true);
  assert.equal(obj.rootless,result.status===0);
  if(result.status===2) assert.ok(obj.reasons.length);
});

test('native OCI layout preserves explicit paths for non-root users under a private service umask',
  {skip:process.platform!=='linux'},async t=>{
    const {mkdtemp,chmod,lstat,mkdir,writeFile,symlink,rm}=await import('node:fs/promises');
    const {join}=await import('node:path');
    const {tmpdir}=await import('node:os');
    const {OciLayerExtractor}=await import('../src/native/layer-extractor.js');
    const base=await mkdtemp(join(tmpdir(),'sandbox-layout-'));
    t.after(()=>rm(base,{recursive:true,force:true}));
    const fs=join(base,'input'),dest=join(base,'root'),output=join(base,'layout');
    for(const d of ['usr','usr/bin','lib','owner only']){
      await mkdir(join(fs,d),{recursive:true});
      await chmod(join(fs,d),d==='owner only'?0o700:0o755);
    }
    await writeFile(join(fs,'usr/bin/sleep'),'fixture');
    await chmod(join(fs,'usr/bin/sleep'),0o755);
    await writeFile(join(fs,'-v'),'literal');
    const make=target=>spawnSync(process.execPath,[
      fileURLToPath(new URL('../tools/create-native-image-layout.mjs',import.meta.url)),
      '--rootfs',fs,'--output',target,'--reference','local/example:1',
    ],{encoding:'utf8',env:{...process.env,TAR_OPTIONS:'--version'}});
    const result=make(output);
    assert.equal(result.status,0);
    const layerPath=join(output,'blobs/sha256',JSON.parse(result.stdout).layerDigest.slice(7));
    const prior=process.umask(0o077);
    try{
      await new OciLayerExtractor().extract({layerPath,destination:dest,mediaType:'application/vnd.oci.image.layer.v1.tar'});
    } finally {process.umask(prior);}
    for(const name of ['usr','usr/bin','lib','usr/bin/sleep']){
      assert.equal((await lstat(join(dest,name))).mode&0o777,0o755);
    }
    assert.equal((await lstat(join(dest,'owner only'))).mode&0o777,0o700);
    assert((await lstat(join(dest,'-v'))).isFile());
    await symlink('usr',join(fs,'shortcut'));
    assert.notEqual(make(join(base,'invalid')).status,0);
  });
