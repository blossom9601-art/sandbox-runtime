// Modified 2027-01-01 for the reviewed Community source build.
import { execFile, spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { lstat, mkdtemp, readFile, rm, writeFile } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { SandboxError } from '../errors.js';

const p3Isolated=()=>process.env.SANDBOX_ISOLATED_P3_ROOT!==undefined ||
  process.env.SANDBOX_ISOLATED_ROOT!==undefined || process.env.SANDBOX_WASI_SOCKET!==undefined;
const isolated=async(...args)=>(await import('./isolated-linux.js')).runConfinedP3(...args);
export const P3_HTTP_PROFILE = 'wasi-0.3.0-http-experimental';
export const HTTP_JOB_PROFILE = 'wasi-0.3.0-http-job';
// Exact interface versions observed in the bundled Rust command components and
// executed on the stable 47.0.2 worker; this is not a wildcard patch-version claim.
export const p2SupportedInterfaces = Object.freeze([
  ...['wasi:io/poll', 'wasi:io/error', 'wasi:io/streams', 'wasi:cli/environment', 'wasi:cli/exit', 'wasi:cli/stdin', 'wasi:cli/stdout', 'wasi:cli/stderr', 'wasi:cli/terminal-input', 'wasi:cli/terminal-output', 'wasi:cli/terminal-stdin', 'wasi:cli/terminal-stdout', 'wasi:cli/terminal-stderr'].map(name => Object.freeze({ name, version: '0.2.6', direction: 'import' })),
  Object.freeze({ name: 'wasi:cli/run', version: '0.2.0', direction: 'export' }),
]);
export const P3_COMMAND_PROFILE = 'wasi-0.3.0-command';
export const runtimeProfiles = Object.freeze([
  Object.freeze({id:P3_COMMAND_PROFILE, wasi:'0.3.0', defaultEnabled:false, interface:'wasi:cli/run@0.3.0', sdkStability:'experimental'}),
  Object.freeze({ id: 'wasi-0.2-command', wasi: '0.2', experimental: false, defaultEnabled: true }),
  Object.freeze({ id: HTTP_JOB_PROFILE, wasi: '0.3.0', contract: 'sandbox.wasm.http-job/v1',
    defaultEnabled: false, sdkStability: 'experimental', interface: 'wasi:http/handler@0.3.0' }),
  Object.freeze({ id: P3_HTTP_PROFILE, wasi: '0.3.0', experimental: true, defaultEnabled: false, unsupported: ['0.3.1', '0.3.0-rc'] }),
]);
const directory = path.dirname(fileURLToPath(import.meta.url));
const digest = bytes => `sha256:${createHash('sha256').update(bytes).digest('hex')}`;
const fail = (message, code, details) => Object.assign(new SandboxError(message, { code, exitCode: 2 }), { details });

export function resolveWasmP3Worker() {
  return process.env.SANDBOX_WASM_P3_WORKER ? path.resolve(process.env.SANDBOX_WASM_P3_WORKER) : path.resolve(directory, '../../native/sandbox-wasm-worker/p3/bin', process.platform === 'win32' ? 'sandbox-wasm-p3-worker.exe' : 'sandbox-wasm-p3-worker');
}

// Win32 process creation can reject a 260-code-unit executable name even
// after a successful stat. Extend only canonical, absolute drive paths at
// the process boundary. Keep the original paths for policy and receipts.
export function workerLaunchPath(file) {
  if (process.platform !== 'win32' || typeof file !== 'string' ||
      file.length < 260 || !/^[a-z]:\\/i.test(file) ||
      path.win32.normalize(file) !== file || /[. ](?:\\|$)/.test(file)) return file;
  return path.win32.toNamespacedPath(file);
}

// Own one process tree per invocation. On Windows killing only the launcher leaves
// its restricted child alive, so cancellation must terminate the owned tree.
export function runOwnedWorker(executable, args, { signal, timeout = 60000, maxBuffer = 4 * 1024 * 1024 } = {}) {
  if (signal?.aborted) return Promise.reject(fail('Invocation cancelled before start.', 'WASM_CANCELLED'));
  return new Promise((resolve, reject) => {
    const child = spawn(workerLaunchPath(executable), args, { windowsHide: true, env: {}, stdio: ['ignore', 'pipe', 'pipe'], detached: process.platform !== 'win32' });
    let stdout = '', stderr = '', bytes = 0, stopped = null, settled = false;
    const stop = code => {
      if (stopped || settled) return;
      stopped = code;
      if (!child.pid) return;
      if (process.platform === 'win32') {
        execFile(path.join(process.env.SystemRoot || 'C:\\Windows', 'System32/taskkill.exe'), ['/PID', String(child.pid), '/T', '/F'], { windowsHide: true }, () => {});
      } else {
        try { process.kill(-child.pid, 'SIGKILL'); } catch { child.kill('SIGKILL'); }
      }
    };
    const abort = () => stop('WASM_CANCELLED');
    const timer = setTimeout(() => stop('WASM_WORKER_TIMEOUT'), timeout);
    signal?.addEventListener('abort', abort, { once: true });
    if (signal?.aborted) abort();
    const collect = (data, target) => {
      bytes += data.length;
      if (bytes > maxBuffer) { stop('WASM_WORKER_OUTPUT_LIMIT'); return; }
      if (target === 'out') stdout += data.toString(); else stderr += data.toString();
    };
    child.stdout.on('data', data => collect(data, 'out'));
    child.stderr.on('data', data => collect(data, 'err'));
    const cleanup = () => { settled = true; clearTimeout(timer); signal?.removeEventListener('abort', abort); };
    child.on('error', error => { cleanup(); reject(fail(error.code === 'ENOENT' ? 'P3 SDK worker is not built.' : error.message, 'WASM_WORKER_UNAVAILABLE')); });
    child.on('close', (code, terminationSignal) => {
      if (settled) return; cleanup();
      if (stopped) return reject(fail(stopped === 'WASM_CANCELLED' ? 'Invocation cancelled; owned worker tree terminated.' : 'Worker exceeded its supervision limit.', stopped, { cleanup: 'process-tree-terminated' }));
      // A host shutdown can terminate the child before the mTLS socket closes.
      // Guest rejection, fuel traps, local cancellation and timeouts stay terminal.
      if (code === null && ['SIGTERM','SIGKILL'].includes(terminationSignal))
        return reject(fail('The worker process was terminated externally.', 'WASM_WORKER_TERMINATED', {terminationSignal}));
      if (code !== 0) return reject(Object.assign(fail(stderr.trim() || 'SDK worker rejected the invocation.', /timed out|epoch deadline|interrupt/i.test(stderr) ? 'WASM_EXECUTION_TIMEOUT' : 'WASM_WORKER_REJECTED', { exitCode: code }), { stdout, stderr }));
      resolve({ stdout, stderr });
    });
  });
}

async function stagedArtifact(filename) {
  const source = path.resolve(filename); const stat = await lstat(source);
  if (!stat.isFile() || stat.isSymbolicLink() || stat.size < 8 || stat.size > 32 * 1024 * 1024) throw fail('Artifact must be a regular 8-byte to 32-MiB binary.', 'WASM_ARTIFACT_INVALID');
  const bytes = await readFile(source);
  if (bytes.length !== stat.size || bytes.length > 32 * 1024 * 1024) throw fail('Artifact changed during staging.', 'WASM_ARTIFACT_CHANGED');
  const temporary = await mkdtemp(path.join(os.tmpdir(), 'sandbox-p3-'));
  const artifact = path.join(temporary, 'artifact.wasm');
  try { await writeFile(artifact, bytes, { mode: 0o600, flag: 'wx' }); }
  catch (error) { await rm(temporary, { recursive: true, force: true }); throw error; }
  return { temporary, artifact, digest: digest(bytes) };
}

export async function probeWasmP3Worker({ worker = resolveWasmP3Worker() } = {}) {
  try {
    const useRoot=process.env.SANDBOX_ISOLATED_P3_ROOT!==undefined || process.env.SANDBOX_ISOLATED_ROOT!==undefined;
    if(useRoot)worker=path.join(process.env.SANDBOX_ISOLATED_P3_ROOT??'/','worker');
    const { stdout } = useRoot?await (await import('./isolated-linux.js')).confinedVersion(true):await runOwnedWorker(worker, ['version'], { timeout: 5000, maxBuffer: 1024 * 1024 });
    const descriptor = JSON.parse(stdout);
    if (descriptor.schema !== 'sandbox.wasm.p3-worker-version/v1' || descriptor.engineVersion !== '48.0.2') throw new Error('Unsupported P3 worker descriptor.');
    return Object.freeze({ ...descriptor, available: true, executable: worker });
  } catch (error) { return Object.freeze({ available: false, executable: worker, reason: error.message, interfaces: [], features: [] }); }
}

export async function inspectWasmComponent(filename, { signal, runtimeProfile, worker = resolveWasmP3Worker() } = {}) {
  const staged = await stagedArtifact(filename);
  try {
    const { stdout } = p3Isolated()?await isolated(staged,null,null,signal):await runOwnedWorker(worker, ['inspect', '--artifact', staged.artifact], { signal, timeout: 15000, maxBuffer: 1024 * 1024 });
    const result = JSON.parse(stdout);
    if (result.schema !== 'sandbox.wasm.binary-inspection/v1' || result.digest !== staged.digest || !['component', 'core-module'].includes(result.kind) || result.world !== null) throw fail('Invalid binary inspection result.', 'WASM_INSPECTION_INVALID');
    if (runtimeProfile) {
      if (!['wasi-0.2-command', 'ai-untrusted', 'verified-function', P3_HTTP_PROFILE, P3_COMMAND_PROFILE].includes(runtimeProfile)) throw fail('Unsupported runtime profile.', 'WASM_PROFILE_UNKNOWN');
      if (result.kind !== 'component' || result.linkerCompatible !== true) throw fail(result.linkerError || 'Component cannot link with the SDK host.', 'WASM_PROFILE_INCOMPATIBLE', result);
      if (runtimeProfile === P3_COMMAND_PROFILE) {
        if (!result.exports.includes('wasi:cli/run@0.3.0') || result.imports.some(v=>v.startsWith('wasi:http/') || !/^wasi:(cli|clocks|filesystem|sockets|random|io)\/[^@]+@(0\.3\.0|0\.2\.\d+)$/.test(v)))
          throw fail('Incompatible WASI 0.3 command.', 'WASM_PROFILE_INCOMPATIBLE', result);
      } else if (runtimeProfile === P3_HTTP_PROFILE) {
        if (!result.exports.includes('wasi:http/handler@0.3.0')) throw fail('WASI 0.3.0 HTTP handler export is required.', 'WASM_PROFILE_INCOMPATIBLE', result);
      } else if (result.interfaces.some(v => v.version?.startsWith('0.3')) || !result.exports.some(v => /^wasi:cli\/run@0\.2(?:\.|$)/.test(v))) {
        throw fail('The command profile requires a WASI 0.2 command export.', 'WASM_PROFILE_INCOMPATIBLE', result);
      }
    }
    return Object.freeze(result);
  } finally { await rm(staged.temporary, { recursive: true, force: true }); }
}

function bounded(value, fallback, min, max, field) {
  const n = value ?? fallback;
  if (!Number.isSafeInteger(n) || n < min || n > max) throw fail(`Invalid ${field}.`, 'INVALID_WASM_LIMIT');
  return n;
}
export async function runWasmP3HttpArtifact(filename, options = {}) {
  if (options.experimental !== true || (options.runtimeProfile && options.runtimeProfile !== P3_HTTP_PROFILE)) throw fail('WASI 0.3.0 HTTP requires explicit experimental opt-in.', 'WASM_EXPERIMENTAL_OPT_IN_REQUIRED');
  return executeHttp(filename, options, false);
}

// A distinct wire contract. Older workers must reject the job rather than
// accept it through the unbounded set of legacy experimental request options.
export async function invokeHttpJob(filename, digest, envelope, { verifyIsolation } = {}) {
  const result = await executeHttp(filename, {
    expectedDigest: digest, maxBodyBytes: 65536,
    request: { path: '/step', bodyBase64: Buffer.from(JSON.stringify(envelope)).toString('base64') },
  }, true);
  if (verifyIsolation) verifyIsolation(result.containment);
  return decodeHttpJob(result);
}

export function decodeHttpJob(result) {
  if (result?.status !== 200 || result.outcome !== 'succeeded' ||
      result.runtimeProfile !== HTTP_JOB_PROFILE || result.engineVersion !== '48.0.2' ||
      !Array.isArray(result.inspection?.exports) || !result.inspection.exports.includes('wasi:http/handler@0.3.0')) {
    throw fail('The component did not complete a WASI 0.3.0 job.', 'WASI_JOB_FAILED');
  }
  // Limit allocation before decoding. Never include guest data in parser errors.
  const invalid=()=>fail('Invalid job response.', 'WASI_JOB_RESPONSE_INVALID');
  if (typeof result.bodyBase64 !== 'string' || result.bodyBase64.length > 4*Math.ceil(65536/3))
    throw invalid();
  const bytes = Buffer.from(result.bodyBase64,'base64');
  if (bytes.length > 65536 || bytes.toString('base64') !== result.bodyBase64) throw invalid();
  let data;
  try {
    data=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
  } catch {
    throw invalid();
  }
  const {status, unavailableControls} = result.containment ?? {};
  if (!['partial','enforced'].includes(status) || !Array.isArray(unavailableControls) ||
      (status === 'partial') !== (unavailableControls.length > 0))
    throw fail('Missing or inconsistent worker isolation receipt.', 'WASM_RECEIPT_MISMATCH');
  return { data, durationMs: result.durationMs, invocationId: result.invocationId,
    engine: result.engineVersion, containment: status, unavailableControls };
}

async function executeWorkerPlan(staged,plan,middleware,options){
  if(p3Isolated())return isolated(staged,plan,middleware,options.signal);
  const file=path.join(staged.temporary,'plan.json');
  await writeFile(file,JSON.stringify(plan),{flag:'wx',mode:0o600});
  return runOwnedWorker(options.worker??resolveWasmP3Worker(),['run','--plan',file],
    {signal:options.signal,timeout:plan.timeoutMs+60000});
}
async function executeHttp(filename, options, job) {
  const timeoutMs = bounded(options.timeoutMs, 5000, 1, 30000, 'timeoutMs');
  const memoryBytes = bounded(options.memoryBytes, 64 * 1024 * 1024, 16 * 1024 * 1024, 256 * 1024 * 1024, 'memoryBytes');
  const fuel = bounded(options.fuel, 50_000_000, 1000, 100_000_000, 'fuel');
  const maxBodyBytes = bounded(options.maxBodyBytes, 1024 * 1024, 1, 1024 * 1024, 'maxBodyBytes');
  const request = { method: options.request?.method ?? 'POST', path: options.request?.path ?? '/', headers: options.request?.headers ?? [], bodyBase64: options.request?.bodyBase64 ?? '' };
  if (typeof request.bodyBase64 !== 'string' || request.bodyBase64.length > Math.ceil(maxBodyBytes / 3) * 4 || Buffer.from(request.bodyBase64, 'base64').toString('base64') !== request.bodyBase64 || Buffer.from(request.bodyBase64, 'base64').length > maxBodyBytes) throw fail('Request body is invalid or too large.', 'WASM_HTTP_BODY_INVALID');
  if (!Array.isArray(request.headers) || request.headers.length > 64 || !request.headers.every(v => Array.isArray(v) && v.length === 2 && v.every(s => typeof s === 'string'))) throw fail('Invalid HTTP headers.', 'WASM_HTTP_HEADERS_INVALID');
  const staged = await stagedArtifact(filename);
  let middleware;
  try {
    const plan = { schema: 'sandbox.wasm.p3-plan/v1', runtimeProfile: P3_HTTP_PROFILE, experimental: true, invocationId: randomUUID(), artifact: { path: staged.artifact, digest: staged.digest }, request, timeoutMs, memoryBytes, fuel, maxBodyBytes };
    if (job) {
      if (options.expectedDigest !== staged.digest) throw fail('Job digest mismatch.', 'WASM_ARTIFACT_CHANGED');
      Object.assign(plan, { schema: 'sandbox.wasm.http-job/v1', runtimeProfile: HTTP_JOB_PROFILE, experimental: false });
    }
    if (options.middlewareArtifact) {
      middleware = await stagedArtifact(options.middlewareArtifact);
      plan.middleware = { path: middleware.artifact, digest: middleware.digest };
    }
    const {stdout}=await executeWorkerPlan(staged,plan,middleware,options);
    const result = JSON.parse(stdout);
    if (result.schema !== (job ? 'sandbox.wasm.http-job-result/v1' : 'sandbox.wasm.p3-http-result/v1') || result.invocationId !== plan.invocationId || result.inspection?.digest !== staged.digest || result.containment?.applied !== true) throw fail('P3 worker result does not match invocation.', 'WASM_RECEIPT_MISMATCH');
    return result;
  } finally {
    await rm(staged.temporary, { recursive: true, force: true });
    if (middleware) await rm(middleware.temporary, { recursive: true, force: true });
  }
}

export async function runWasiCommand(filename, options = {}) {
  const args = options.args ?? [];
  if (!Array.isArray(args) || args.length > 128 || args.some(a => typeof a !== 'string' || a.includes('\0')) ||
      args.reduce((n,a) => n + Buffer.byteLength(a),0) > 32768) throw fail('Invalid command arguments.', 'INVALID_USAGE');
  const input = Buffer.from(options.stdin ?? '');
  if (input.length > 1048576) throw fail('Standard input exceeds 1 MiB.', 'INVALID_WASM_LIMIT');
  const staged = await stagedArtifact(filename);
  try {
    if (options.expectedDigest !== undefined && options.expectedDigest !== staged.digest)
      throw fail('Component digest does not match.', 'WASM_ARTIFACT_DIGEST_MISMATCH');
    const plan = {
      schema:'sandbox.wasm.cli-command/v1', runtimeProfile:P3_COMMAND_PROFILE, invocationId:randomUUID(),
      artifact:{path:staged.artifact,digest:staged.digest}, args, stdinBase64:input.toString('base64'),
      timeoutMs:bounded(options.timeoutMs,5000,1,30000,'timeout'),
      memoryBytes:bounded(options.memoryBytes,64*1024*1024,16*1024*1024,256*1024*1024,'memory'),
      fuel:bounded(options.fuel,50000000,1000,100000000,'fuel'),
      maxOutputBytes:bounded(options.maxOutputBytes,65536,1,1048576,'output')
    };
    // A configured supervisor must remain authoritative. An ordinary
    // Linux user can use only the package-owned command broker.
    let result;
    if (process.platform==='linux' && !p3Isolated()) {
      const {runLinuxCommand}=await import('./linux-command.js');
      result=await runLinuxCommand(plan,await readFile(staged.artifact),options.signal);
    } else {
      const {stdout}=await executeWorkerPlan(staged,plan,null,{signal:options.signal});
      result=JSON.parse(stdout);
    }
    if (result.schema !== 'sandbox.wasm.cli-command-result/v1' || result.runtimeProfile !== plan.runtimeProfile ||
        result.outcome !== 'succeeded' || result.exitCode !== 0 || result.invocationId !== plan.invocationId ||
        result.inspection?.digest !== staged.digest || !result.inspection?.exports?.includes('wasi:cli/run@0.3.0') ||
        result.containment?.applied !== true || typeof result.stdoutBase64 !== 'string' ||
        typeof result.stderrBase64 !== 'string' ||
        Buffer.from(result.stdoutBase64,'base64').length+Buffer.from(result.stderrBase64,'base64').length>plan.maxOutputBytes)
      throw fail('P3 command result does not match invocation.', 'WASM_RECEIPT_MISMATCH');
    return result;
  } finally { await rm(staged.temporary,{recursive:true,force:true}); }
}
