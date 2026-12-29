import { test } from 'node:test';
import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { P3_COMMAND_PROFILE, runWasiCommand, inspectWasmComponent, probeWasmP3Worker, workerLaunchPath } from '../src/wasm/runtime-profiles.js';

const guest=process.env.SANDBOX_TEST_P3_COMMAND;
const entry=fileURLToPath(new URL('../bin/sandbox.js',import.meta.url));
const implemented=guest ? test : test.skip;
const run=args=>spawnSync(process.execPath,[entry,'wasm',...args],{encoding:'utf8',timeout:75000});
test('command limits precede guest access',async()=>{
  for(const args of [['bad\0arg'],[22],['x'.repeat(32769)],Array(129).fill('x')])
    await assert.rejects(runWasiCommand('not-needed',{args}),{code:'INVALID_USAGE'});
  await assert.rejects(runWasiCommand('not-needed',{stdin:Buffer.alloc(1048577)}),{code:'INVALID_WASM_LIMIT'});
});
implemented('descriptor and inspection require an actual command export',async()=>{
 const worker=await probeWasmP3Worker();
 assert.ok(worker.available&&worker.profiles.includes(P3_COMMAND_PROFILE));
 const info=await inspectWasmComponent(guest,{runtimeProfile:P3_COMMAND_PROFILE});
 assert.ok(info.exports.includes('wasi:cli/run@0.3.0'));
 assert.equal(info.digest,'sha256:'+createHash('sha256').update(readFileSync(guest)).digest('hex'));
 const result=run(['version','--json']);assert.equal(result.status,0,result.stderr);
 assert.equal(JSON.parse(result.stdout).commandWorker.profile,P3_COMMAND_PROFILE);
});
implemented('process-isolated command with arguments, bounded stdio and no inherited environment',async()=>{
 const a=run(['run',guest,'--wasi','0.3','--','19','23']);
 assert.equal(a.status,0,a.stderr);assert.equal(a.stdout.trim(),'sum=42');
 const b=await runWasiCommand(guest,{args:['2','3','4']});
 assert.equal(Buffer.from(b.stdoutBase64,'base64').toString().trim(),'sum=9');
 assert.ok(b.containment.applied);assert.equal(b.exitCode,0);
 if(process.platform==='linux'){
   const {enforceWorkerReceipt}=await import('../src/wasm/job-session.js');
   enforceWorkerReceipt(b.containment);
 }
});
implemented('reject a failed guest, false digest, tiny output cap, zero fuel and wrong WIT',async()=>{
 await assert.rejects(runWasiCommand(guest,{args:['invalid']}),{code:'WASM_WORKER_REJECTED'});
 await assert.rejects(runWasiCommand(guest,{expectedDigest:'sha256:'+'0'.repeat(64)}),{code:'WASM_ARTIFACT_DIGEST_MISMATCH'});
 await assert.rejects(runWasiCommand(guest,{args:['42'],maxOutputBytes:2,timeoutMs:1200}),{code:/WASM_(WORKER_REJECTED|EXECUTION_TIMEOUT)/});
 await assert.rejects(runWasiCommand(guest,{fuel:0}),{code:'INVALID_WASM_LIMIT'});
 await assert.rejects(inspectWasmComponent(guest,{runtimeProfile:'wasi-0.2-command'}),{code:'WASM_PROFILE_INCOMPATIBLE'});
 if(process.env.SANDBOX_TEST_P3_HTTP)await assert.rejects(runWasiCommand(process.env.SANDBOX_TEST_P3_HTTP),{code:'WASM_WORKER_REJECTED'});
});

test('CLI rejects oversized stdin before loading a module',()=>{
 const result=spawnSync(process.execPath,[entry,'wasm','run','absent.wasm','--wasi','0.3','--stdin','--json'],
   {input:Buffer.alloc(1048577),encoding:'utf8',timeout:15000});
 assert.notEqual(result.status,0);
 assert.match(result.stderr+result.stdout,/INVALID_WASM_LIMIT|WASI stdin cannot exceed/);
});

test('worker launch supports deep Unicode installation paths without changing normal, device or relative paths', () => {
  const target = n => {
    const prefix = 'C:\\로컬 앱\\' + 'nested\\'.repeat(33);
    const suffix = '\\worker.exe';
    return prefix + 'a'.repeat(n - prefix.length - suffix.length) + suffix;
  };
  const file = target(260);
  const expected = process.platform === 'win32' ? '\\\\?\\' + file : file;
  assert.equal(workerLaunchPath(file), expected);
  assert.equal(workerLaunchPath(target(282)), process.platform === 'win32' ? '\\\\?\\' + target(282) : target(282));
  for (const input of [target(259), expected, file.slice(3) + '.exe', '\\\\server\\share\\' + file.slice(3),
    '\\\\.\\pipe\\' + file.slice(3), 'C:\\..\\' + file.slice(3), 'C:\\dot.\\' + file.slice(3), '/tmp/' + file.slice(3)]) {
    assert.equal(workerLaunchPath(input), input);
  }
});
