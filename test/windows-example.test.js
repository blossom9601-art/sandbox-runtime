import test from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { mkdtemp, readFile, writeFile, mkdir, rm } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { packagedExample, verifyWindowsIsolation } from '../src/wasm/windows-example.js';
import { routesToLocalWsl } from '../src/local-wsl-runtime.js';

test('the registered WSL route remains authoritative', () => {
  assert.equal(routesToLocalWsl(['wasm','checkpoint-example','--json']),true);
  assert.equal(routesToLocalWsl(['run','demo.wasi.yaml']),true);
});
test('reject partial or inconsistent containment before a commit', () => {
  const controls = ['restricted-primary-token-verified','empty-process-environment-verified',
    'extension-points-disabled-verified','remote-image-load-disabled-verified',
    'low-integrity-image-load-disabled-verified','system32-image-preferred-verified',
    'job-membership-verified','active-process-limit-verified','process-memory-limit-verified',
    'job-memory-limit-verified','die-on-unhandled-exception-verified','kill-on-job-close-verified',
    'job-ui-restrictions-verified'];
  const receipt = {schema:'sandbox.wasm.containment/v1',platform:'windows',status:'enforced',
    applied:true,controls, unavailableControls:[]};
  verifyWindowsIsolation(receipt);
  for (const item of controls) {
    assert.throws(()=>verifyWindowsIsolation({...receipt,controls:controls.filter(c=>c!==item)}),
      { code:'WASM_ISOLATION_REQUIRED' });
  }
  for (const change of [{platform:'linux'},{status:'partial'},{unavailableControls:['x']},
    {applied:false},{schema:'unknown'}]) {
    assert.throws(()=>verifyWindowsIsolation({...receipt,...change}), {code:'WASM_ISOLATION_REQUIRED'});
  }
});
test('local example binds the worker, component and fixed manifest independently', async t => {
  const root = await mkdtemp(path.join(os.tmpdir(),'ce-pins-'));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const dir = path.join(root,'examples');
  await mkdir(dir);
  const files = {worker:path.join(root,'mock.bin'),manifest:path.join(dir,'checkpoint.wasi.yaml'),
    component:path.join(dir,'checkpoint.wasm')};
  const inputs = {component:Buffer.from('0061736d0d000100','hex'),worker:'worker',
    manifest:await readFile(new URL('../desktop/checkpoint/checkpoint.wasi.yaml',import.meta.url))};
  const pins = {};
  for(const [k,f] of Object.entries(files)){
    await writeFile(f,inputs[k]);
    pins[k] = createHash('sha256').update(inputs[k]).digest('hex');
  }
  await writeFile(path.join(dir,'checkpoint.json'),JSON.stringify(pins));
  assert.equal((await packagedExample(root,files.worker)).inputs.length,10);
  for(const [k,f] of Object.entries(files)){
    await writeFile(f,'corrupt');
    await assert.rejects(()=>packagedExample(root,files.worker));
    await writeFile(f,inputs[k]);
  }
});
