// The fixed desktop demonstration never starts a service or runs customer input.
import { createHash } from 'node:crypto';
import { lstat, mkdir, readFile, realpath } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SandboxError } from '../errors.js';
import { localWslRegistration } from '../local-wsl-runtime.js';
import { readJob, executeJob } from './jobs.js';
import { invokeHttpJob, resolveWasmP3Worker } from './runtime-profiles.js';

const required = [
  'restricted-primary-token-verified', 'empty-process-environment-verified',
  'extension-points-disabled-verified', 'remote-image-load-disabled-verified',
  'low-integrity-image-load-disabled-verified', 'system32-image-preferred-verified',
  'job-membership-verified', 'active-process-limit-verified', 'process-memory-limit-verified',
  'job-memory-limit-verified', 'die-on-unhandled-exception-verified',
  'kill-on-job-close-verified', 'job-ui-restrictions-verified'
];

function requireValue(valid, code='WASM_ISOLATION_REQUIRED') {
  if (!valid) throw new SandboxError(code, { code, exitCode: 3 });
}

export function verifyWindowsIsolation(value) {
  requireValue(value?.schema === 'sandbox.wasm.containment/v1' && value.platform === 'windows' &&
    value.applied === true && value.status === 'enforced' && Array.isArray(value.unavailableControls) &&
    value.unavailableControls.length === 0 && Array.isArray(value.controls) &&
    required.every(c => value.controls.includes(c)));
}

async function readPackageFile(root, file, max) {
  const entry = await lstat(file);
  requireValue(entry.isFile() && !entry.isSymbolicLink() && entry.size > 0 && entry.size <= max &&
    path.relative(root, await realpath(file)) === path.relative(root, file), 'WASM_ARTIFACT_INVALID');
  return readFile(file);
}

const sha = bytes => createHash('sha256').update(bytes).digest('hex');
export async function packagedExample(root, worker) {
  const dir = path.join(root, 'examples');
  const manifest = path.join(dir,'checkpoint.wasi.yaml');
  const pins = JSON.parse(await readPackageFile(root, path.join(dir,'checkpoint.json'), 1024));
  requireValue(sha(await readPackageFile(root, worker, 64*1024*1024)) === pins.worker &&
    sha(await readPackageFile(root, manifest, 4096)) === pins.manifest,'WASM_ARTIFACT_CHANGED');
  const job = await readJob(manifest);
  requireValue(job.artifact === path.join(dir, 'checkpoint.wasm') && job.digest === 'sha256:'+pins.component &&
    job.wasi === '0.3.0' && job.name === 'desktop-sum-v1' && job.state === 0 && job.inputs.length === 10 &&
    job.inputs.every((n,i) => n === i+1), 'WASM_ARTIFACT_CHANGED');
  return job;
}

export async function runWindowsExample() {
  // Registered WSL sessions are dispatched by bin/sandbox.js. Refuse to downgrade on a
  // failed service connection, misplaced option, invalid registration, or worker override.
  const base = process.env.LOCALAPPDATA;
  requireValue(process.platform === 'win32' && /^[a-z]:\\/i.test(base ?? '') &&
    !['SANDBOX_WASI_SOCKET','SANDBOX_ISOLATED_ROOT','SANDBOX_WASM_P3_WORKER'].some(k => k in process.env) &&
    !(await localWslRegistration()));
  const root = await realpath(fileURLToPath(new URL('../../', import.meta.url)));
  const worker = resolveWasmP3Worker();
  const job = await packagedExample(root, worker);
  const embedded = path.basename(path.dirname(root)).toLowerCase() === 'resources';
  const product = embedded ? 'Stackliner' : 'Sandbox';
  let home = await realpath(base);
  for (const part of ['SandboxWorkspace', product, 'desktop-sum-v1', job.revision]) {
    home = path.join(home, part);
    try { await mkdir(home); } catch(e) { if (e.code !== 'EEXIST') throw e; }
    const dir = await lstat(home);
    requireValue(dir.isDirectory() && !dir.isSymbolicLink(), 'WASI_JOB_INVALID');
  }
  const result = await executeJob(job, {
    home, scope: 'desktop:'+product,
    invoke: async request => ({ node: 'local', ...await invokeHttpJob(job.artifact, job.digest,
      request, { verifyIsolation: verifyWindowsIsolation }) })
  });
  requireValue(result.unavailableControls.length === 0 && result.committed === 10 && result.state === 55,
    'WASM_RECEIPT_MISMATCH');
  // Windows compiles once per fresh process. This worker does not report compile time.
  return { ...result, compilation: { compiled: result.committed - result.resumedAt, reused: 0, compileUs: null } };
}
