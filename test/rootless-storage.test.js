import assert from 'node:assert/strict';
import test from 'node:test';
import { mkdtempSync,realpathSync,rmSync,chmodSync,symlinkSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { rootlessMountFlags,rootlessStorage } from '../src/native/rootless-profile.js';

const table=[
  '14 1 8:1 / / rw,relatime - ext4 /dev/root rw',
  '141 14 8:1 /opt /opt rw,relatime,noexec - ext4 /dev/root rw',
  '3 14 8:1 /bind /opt/with\\040space ro - ext4 /dev/root rw'
].join('\n');
test('mount policy uses the fd mount id including per-bind restrictions',()=>{
  const mount=(id,t=table)=>rootlessMountFlags('pos:\t0\nmnt_id:\t'+id+'\nino:\t5\n',t);
  assert.deepEqual(mount(14),{writable:true,executable:true});
  assert.throws(()=>mount(141),{code:'ROOTLESS_STORAGE_NOEXEC'});
  assert.throws(()=>mount(3),{code:'ROOTLESS_STORAGE_READ_ONLY'});
  assert.throws(()=>mount(4),{code:'ROOTLESS_STORAGE_UNKNOWN'});
  assert.throws(()=>mount(14,table+'\n'+table),{code:'ROOTLESS_STORAGE_UNKNOWN'});
  assert.throws(()=>rootlessMountFlags('pos:\t14\n',table),{code:'ROOTLESS_STORAGE_UNKNOWN'});
});
test('existing state cannot be shared, absent or an alias',{skip:process.platform!=='linux'},t=>{
  const dir=realpathSync(mkdtempSync(join(tmpdir(),'volume-check-')));
  t.after(()=>rmSync(dir,{recursive:true,force:true}));
  const state=join(dir,'state');
  assert.throws(()=>rootlessStorage(state),{code:'ROOTLESS_STORAGE_UNAVAILABLE'});
  symlinkSync(dir,state);
  assert.throws(()=>rootlessStorage(state,true),{code:'ROOTLESS_STORAGE_UNAVAILABLE'});
  chmodSync(dir,0o750);
  assert.throws(()=>rootlessStorage(dir),{code:'PRIVATE_DIRECTORY_REQUIRED'});
});
