import assert from 'node:assert/strict';
import { test } from 'node:test';
import { decodeHttpJob } from '../src/wasm/runtime-profiles.js';
import { jobSession } from '../src/wasm/job-session.js';

const response = {
  status: 200, outcome: 'succeeded', engineVersion: '48.0.2',
  runtimeProfile: 'wasi-0.3.0-http-job',
  inspection: { exports: ['wasi:http/handler@0.3.0'] },
  containment: { status: 'enforced', applied: true, unavailableControls: [] },
};
const toBody = data => Buffer.from(data).toString('base64');

test('valid zero-valued results survive decoding', () => {
  const data={id:'a',state:0,output:false};
  assert.deepEqual(decodeHttpJob({...response,bodyBase64:toBody(JSON.stringify(data))}).data,data);
});
test('guest-supplied invalid JSON, UTF-8 and oversized buffers return a fixed error', () => {
  for (const bodyBase64 of [undefined, null, [], 0, '%%', 'AAAA ', toBody('<html>guest-text</html>'),
           toBody(Buffer.from([255,255])), toBody('a'.repeat(65537)), toBody('a'.repeat(65541))]) {
    assert.throws(()=>decodeHttpJob({...response,bodyBase64}),e=>
      e.code==='WASI_JOB_RESPONSE_INVALID' && e.message==='Invalid job response.' && !e.stack.includes('guest-text'));
  }
});
test('missing containment or invalid export metadata fail with machine-readable errors', () => {
  const bodyBase64=toBody('{}');
  assert.throws(()=>decodeHttpJob({...response,bodyBase64,containment:null}),{code:'WASM_RECEIPT_MISMATCH'});
  assert.throws(()=>decodeHttpJob({...response,bodyBase64,inspection:{exports:'wasi:http/handler@0.3.0'}}),{code:'WASI_JOB_FAILED'});
});
test('Linux never drops session isolation after its endpoint is removed', {skip:process.platform!=='linux'}, async () => {
  const old=process.env.SANDBOX_WASI_SOCKET,root=process.env.SANDBOX_ISOLATED_ROOT;
  try {
    process.env.SANDBOX_WASI_SOCKET='/run/isolated-test.sock';
    const client=jobSession('/nonexistent/never-read.wasm','');
    delete process.env.SANDBOX_WASI_SOCKET;
    delete process.env.SANDBOX_ISOLATED_ROOT;
    await assert.rejects(client.invoke({}),{code:'WASM_ISOLATION_REQUIRED'});
    client.close();
    process.env.SANDBOX_ISOLATED_ROOT='/opt/test/sandbox-wasi/root';
    const explicit=jobSession('/nonexistent/never-read.wasm','');
    await assert.rejects(explicit.invoke({}),{code:'WASM_ISOLATION_REQUIRED'});
    explicit.close();
  } finally {
    if(old===undefined)delete process.env.SANDBOX_WASI_SOCKET;
    else process.env.SANDBOX_WASI_SOCKET=old;
    if(root===undefined)delete process.env.SANDBOX_ISOLATED_ROOT;
    else process.env.SANDBOX_ISOLATED_ROOT=root;
  }
});
