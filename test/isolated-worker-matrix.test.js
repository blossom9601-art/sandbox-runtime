// Per-ABI acceptance. No command probe stands in for a successful HTTP dispatch.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,randomUUID} from 'node:crypto';
import {readFileSync,writeFileSync,mkdtempSync,mkdirSync,rmSync} from 'node:fs';
import {join,dirname} from 'node:path';
import {WasmHttpNativeInvoker} from '../src/wasm/http-function-native-invoker.js';
import {wasmHttpFunctionSchemas} from '../src/wasm/http-function-state-store.js';
import {resolveStagedWasmHttpFunctionArtifact} from '../src/wasm/http-function-provider-file.js';
import {enforceWorkerReceipt} from '../src/wasm/job-session.js';
import {runConfined} from '../src/wasm/isolated-linux.js';
import {buildWasmWorkerPlan} from '../src/wasm/contracts.js';
import {runWasiCommand,runWasmP3HttpArtifact,invokeHttpJob} from '../src/wasm/runtime-profiles.js';

const dir=process.env.SANDBOX_TEST_WASI_MATRIX;
const special={skip:!dir,timeout:45000};
const setup=t=>{
  assert.equal(process.platform,'linux');assert.equal(process.getuid(),0);
  assert(process.env.SANDBOX_ISOLATED_ROOT&&process.env.SANDBOX_ISOLATED_P3_ROOT);
  const root=mkdtempSync('/run/sandbox-matrix-');
  t.after(()=>rmSync(root,{recursive:true,force:true}));
  return root;
};
const sha=buf=>'sha256:'+createHash('sha256').update(buf).digest('hex');
test('P2 command with isolated stdin and untrusted guest limits',special,async t=>{
  setup(t);const filename=join(dir,'filter.wasm'),bytes=readFileSync(filename);
  const plan=await buildWasmWorkerPlan(filename,{inputText:'incident query\0incident fixture 42',maxOutputBytes:4096});
  const run=async(p,signal)=>JSON.parse((await runConfined(p,bytes,signal,10000,262144)).stdout);
  const receipt=await run(plan);
  assert.equal(receipt.stdout,'incident');assert.equal(receipt.wasi,'0.2');assert.equal(receipt.outcome,'succeeded');
  assert.deepEqual(receipt.capabilitiesGranted,[]);enforceWorkerReceipt(receipt.containment);
  t.diagnostic(JSON.stringify({kind:'command',wasi:receipt.wasi,engine:receipt.engineVersion,durationMs:receipt.durationMs}));
  const starved=await run({...plan,limits:{...plan.limits,fuel:1000}});
  assert.notEqual(starved.outcome,'succeeded');
  const abort=new AbortController();
  const pending=run(plan,abort.signal);
  setTimeout(()=>abort.abort(),35);
  await assert.rejects(pending,{code:'WASM_CANCELLED'});
});
test('P2 HTTP executes a real incoming-handler inside the verified service root',special,async t=>{
  const stateRoot=setup(t),file=readFileSync(join(dir,'http02.wasm')),artifactDigest=sha(file);
  const name=resolveStagedWasmHttpFunctionArtifact(stateRoot,artifactDigest);
  mkdirSync(dirname(name),{mode:0o700});writeFileSync(name,file,{mode:0o600});
  const api=new WasmHttpNativeInvoker({stateRoot});
  assert.equal((await api.probe()).ready,true);
  const invocationId=randomUUID(),requestId=randomUUID();
  const receipt=await api.invoke({schema:wasmHttpFunctionSchemas.dispatch,invocationId,
    deadlineAt:new Date(Date.now()+15000).toISOString(),
    function:{artifactDigest,limits:{timeoutMs:5000,responseBytes:4096,requestBytes:4096}},
    request:{method:'POST',scheme:'https',authority:'sandbox.invalid',requestId,pathWithQuery:'/fixture',
      headers:{'content-type':'text/plain'},bodyBase64:Buffer.from('fixture').toString('base64')}});
  assert.equal(receipt.wasi,'0.2');assert.equal(receipt.outcome,'succeeded');
  assert.equal(receipt.httpResponse.status,200);assert.equal(receipt.httpResponse.requestId,requestId);
  assert.equal(Buffer.from(receipt.httpResponse.bodyBase64,'base64').toString(),'sandbox-wasi-http-ok');
  assert.deepEqual(receipt.capabilitiesGranted,[]);enforceWorkerReceipt(receipt.containment);
  t.diagnostic(JSON.stringify({kind:'incoming-handler',wasi:receipt.wasi,engine:receipt.engineVersion,
    status:receipt.httpResponse.status,durationMs:receipt.durationMs}));
});
test('P3 CLI verifies a real command export, isolation and fail-closed launch',special,async t=>{
  setup(t);const filename=join(dir,'command.wasm');
  const receipt=await runWasiCommand(filename,{args:['19','23']});
  enforceWorkerReceipt(receipt.containment);
  assert.equal(Buffer.from(receipt.stdoutBase64,'base64').toString(),'sum=42\n');
  t.diagnostic(JSON.stringify({kind:'command',wasi:'0.3.0',engine:receipt.engineVersion,durationMs:receipt.durationMs}));
  const saved=process.env.SANDBOX_ISOLATED_P3_ROOT;
  try{
    delete process.env.SANDBOX_ISOLATED_P3_ROOT;
    await assert.rejects(runWasiCommand(filename,{args:['1']}),{code:'WASM_ISOLATION_REQUIRED'});
  }finally{process.env.SANDBOX_ISOLATED_P3_ROOT=saved;}
});
test('P3 HTTP verifies an actual exported handler, not a command or a compile-only check',special,async t=>{
  setup(t);const filename=join(dir,'http.wasm');
  const input={id:randomUUID(),state:19,input:23};
  const receipt=await runWasmP3HttpArtifact(filename,{experimental:true,request:{
    path:'/step',method:'POST',bodyBase64:Buffer.from(JSON.stringify(input)).toString('base64')}});
  assert.equal(receipt.status,200);enforceWorkerReceipt(receipt.containment);
  const result=JSON.parse(Buffer.from(receipt.bodyBase64,'base64').toString());
  assert.deepEqual(result,{id:input.id,state:42,output:42});
  const job=await invokeHttpJob(filename,sha(readFileSync(filename)),input,{verifyIsolation:enforceWorkerReceipt});
  assert.equal(job.containment,'enforced');
  t.diagnostic(JSON.stringify({kind:'handler',wasi:'0.3.0',engine:receipt.engineVersion,status:receipt.status}));
});
