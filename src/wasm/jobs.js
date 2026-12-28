import { createHash } from 'node:crypto';
import { spawn } from 'node:child_process';
import { lstat, readFile, realpath, mkdir } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import YAML from 'yaml';
import { SandboxError } from '../errors.js';
import { jobSession } from './job-session.js';

const hash = bytes => createHash('sha256').update(bytes).digest('hex');
const encoded = object => JSON.stringify(object);
const fingerprint = object => hash(encoded(object));
const error = (message, code = 'WASI_JOB_INVALID') => new SandboxError(message, { code, exitCode: 2 });
function requireValue(ok, message) { if (!ok) throw error(message); }
function fields(value, names) {
  return value && Object.getPrototypeOf(value) === Object.prototype &&
    Object.keys(value).sort().join(',') === names;
}
function simpleValue(value, depth = 0) {
  if (depth > 16) return false;
  if (value === null || ['string','boolean'].includes(typeof value)) return true;
  if (typeof value === 'number') return Number.isFinite(value) && Math.abs(value) <= Number.MAX_SAFE_INTEGER;
  if (Array.isArray(value)) return value.every(v => simpleValue(v, depth + 1));
  return value && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype &&
    Object.entries(value).every(([k,v]) => !['__proto__','constructor','prototype'].includes(k) && simpleValue(v, depth + 1));
}
async function readRegular(file, max) {
  const stat = await lstat(file);
  requireValue(stat.isFile() && stat.size > 0 && stat.size <= max, 'Expected a bounded regular file.');
  const bytes = await readFile(file);
  requireValue(bytes.length === stat.size, 'File changed during read.');
  return bytes;
}

export async function readJob(file) {
  const bytes = await readRegular(file, 1024 * 1024);
  const text = new TextDecoder('utf8', { fatal: true }).decode(bytes);
  const spec = YAML.parse(text, { maxAliasCount: 0, uniqueKeys: true, stringKeys: true, merge: false });
  requireValue(fields(spec, 'component,inputs,name,state,wasi') && spec.wasi === '0.3.0',
    'Expected name, wasi (0.3.0), component, state and inputs.');
  requireValue(typeof spec.name === 'string' && /^[a-z][a-z0-9-]{0,62}$/.test(spec.name),
    'Use a lower-case job name of at most 63 characters.');
  requireValue(typeof spec.component === 'string' && /^(?:\.\/)?[a-zA-Z0-9_-][a-zA-Z0-9_.-]*\.wasm$/.test(spec.component),
    'Keep the component beside the manifest.');
  const dir = await realpath(path.dirname(path.resolve(file)));
  const artifact = path.join(dir, spec.component);
  requireValue(path.dirname(await realpath(artifact)) === dir, 'Component escaped its manifest directory.');
  const component = await readRegular(artifact, 32 * 1024 * 1024);
  requireValue(component.subarray(0,8).toString('hex') === '0061736d0d000100', 'Expected a Wasm component binary.');
  const bounded = v => simpleValue(v) && Buffer.byteLength(encoded(v)) <= 30000;
  requireValue(Array.isArray(spec.inputs) && spec.inputs.length > 0 && spec.inputs.length <= 10000 &&
    spec.inputs.every(bounded) && bounded(spec.state), 'Invalid input or initial state.');
  const { name, state, inputs, wasi } = spec;
  const digest = 'sha256:' + hash(component);
  const revision = fingerprint({ wasi, name, state, inputs, digest });
  return { name, wasi, state, inputs, digest, revision, component, artifact };
}

export function checkEnvelope(value) {
  requireValue(fields(value, 'id,input,state') && typeof value.id === 'string' &&
    /^[a-f0-9]{64}$/.test(value.id) && simpleValue(value) && Buffer.byteLength(encoded(value)) <= 65536,
    'Invalid step request.');
}
export function checkResult(result, envelope) {
  requireValue(fields(result, 'id,output,state') && result.id === envelope.id && simpleValue(result) &&
    Buffer.byteLength(encoded(result.state)) <= 30000 && Buffer.byteLength(encoded(result)) <= 65536,
    'Invalid step response or mismatched identity.');
}
export function describe(job) {
  return { name: job.name, wasi: job.wasi, digest: job.digest, revision: job.revision,
    count: job.inputs.length, contract: 'sandbox.wasm.http-job/v1', path: '/step' };
}

// Single authoritative checkpoint owner. The remote component computes a
// proposal only. A losing concurrent invocation cannot commit its result.
async function localJournal(home,key,revision) {
  const { DatabaseSync } = await import('node:sqlite');
  const root = path.join(home, 'wasi-jobs');
  await mkdir(root, { recursive: true, mode: 0o700 });
  const info = await lstat(root);
  requireValue(info.isDirectory() && !info.isSymbolicLink() &&
    (process.platform === 'win32' || !(info.mode & 0o077)), 'Use a private checkpoint directory.');
  const file = path.join(root, 'checkpoints.sqlite');
  const existing = await lstat(file).catch(e => { if (e.code !== 'ENOENT') throw e; });
  requireValue(!existing || (existing.isFile() && existing.nlink === 1), 'Invalid checkpoint file.');
  // Windows SQLite also opens a sidecar journal. Use the extended path for
  // both files while retaining the exact original checkpoint location.
  // SQLite holds this per-job write reservation for the life of the owner.
  // Keep the checkpoint DB separate so unrelated jobs can still commit. A
  // process exit releases the reservation. Never unlink an active lock file.
  const lock = path.join(root, 'owner-' + key + '.sqlite');
  const prior = await lstat(lock).catch(e => { if (e.code !== 'ENOENT') throw e; });
  requireValue(!prior || (prior.isFile() && prior.nlink === 1), 'Invalid job ownership file.');
  const owner = new DatabaseSync(path.toNamespacedPath(lock));
  let db;
  try {
    try {
      owner.exec('PRAGMA busy_timeout=0; PRAGMA trusted_schema=OFF; BEGIN IMMEDIATE;');
    } catch (e) {
      if (e.errcode === 5 || e.errcode === 6)
        throw error('Another process is executing this job.', 'WASI_JOB_CONFLICT');
      throw e;
    }
    db = new DatabaseSync(path.toNamespacedPath(file));
    db.exec('PRAGMA busy_timeout=5000; PRAGMA synchronous=FULL; PRAGMA trusted_schema=OFF;' +
      'CREATE TABLE IF NOT EXISTS jobs (id TEXT PRIMARY KEY, revision TEXT NOT NULL);' +
      'CREATE TABLE IF NOT EXISTS steps (job TEXT, seq INTEGER, record TEXT NOT NULL, digest TEXT NOT NULL, PRIMARY KEY(job,seq));');
    db.prepare('INSERT OR IGNORE INTO jobs VALUES (?,?)').run(key, revision);
    if (db.prepare('SELECT revision FROM jobs WHERE id=?').get(key).revision !== revision)
      throw error('The job name belongs to a different revision. Use a new name.', 'WASI_JOB_REVISION_CONFLICT');
    return {
      rows:()=>db.prepare('SELECT * FROM steps WHERE job=? ORDER BY seq').iterate(key),
      append(index,record,digest){
        if (db.prepare('INSERT OR IGNORE INTO steps VALUES (?,?,?,?)').run(key,index,record,digest).changes!==1)
          throw error('Concurrent commit detected. Resume the same job.', 'WASI_JOB_CONFLICT');
      },
      close() { try { db.close(); } finally { owner.close(); } },
    };
  } catch (e) {
    try { db?.close(); } finally { owner.close(); }
    throw e;
  }
}

export async function executeJob(job, { home, scope, invoke, progress = () => {}, journal }) {
  const key = fingerprint([scope,job.name]);
  const owner=journal ?? await localJournal(home,key,job.revision);
  try {
    await owner.open?.(key,job.revision);
    const missing = new Set();
    let compiled = 0, reused = 0, compileUs = 0;
    function noteControls(record) {
      for (const name of record.unavailableControls ?? []) missing.add(name);
      if (record.compiled===true) { compiled++;compileUs+=record.compileUs; }
      if (record.compiled===false) reused++;
    }
    let state = job.state, previous = job.revision, lastNode = null, output = null;
    let index = 0;
    const envelope = () => ({ id: fingerprint([key,previous,index]), state, input: job.inputs[index] });
    for await (const row of owner.rows()) {
      requireValue(row.seq === index && index < job.inputs.length && hash(row.record) === row.digest,
        'Checkpoint integrity check failed.');
      const record = JSON.parse(row.record);
      checkResult(record.data, envelope());
      noteControls(record);
      previous = row.digest;
      ({ state, output } = record.data);
      lastNode = record.node;
      index++;
    }
    const resumedAt = index;
    owner.ready?.(index,previous);
    while (index < job.inputs.length) {
      owner.ready?.(index,previous);
      const request = envelope();
      checkEnvelope(request);
      const result = await invoke(request, lastNode);
      checkResult(result.data, request);
      noteControls(result);
      const record = encoded(result);
      const digest = hash(record);
      await owner.append(index,record,digest);
      previous = digest;
      ({ state, output } = result.data);
      lastNode = result.node;
      index++;
      progress({ committed: index, id: request.id, node: lastNode, durationMs: result.durationMs,
        compiled:result.compiled,compileUs:result.compileUs,
        containment: result.containment, unavailableControls: result.unavailableControls,
        checkpoint: digest, invocation: result.invocationId });
    }
    return { ...describe(job), committed: index, resumedAt, node: lastNode, state, output,
      compilation:{compiled,reused,compileUs}, unavailableControls: [...missing], checkpoint: previous };
  } finally { await owner.close(); }
}

export async function jobCommand(command, argv, asJson) {
  if (command === 'deploy') {
    const bin = process.env.STACKLINER_CLI;
    if (bin && !path.isAbsolute(bin)) throw error('STACKLINER_CLI must be an absolute path.');
    const js = bin && /\.m?js$/i.test(bin);
    const options = { shell: false, windowsHide: true, stdio: 'inherit',
      env: { ...process.env, SANDBOX_BIN: fileURLToPath(new URL('../../bin/sandbox.js', import.meta.url)) } };
    return new Promise((resolve, reject) => {
      const proc = spawn(js ? process.execPath : bin || 'stackliner',
        [...(js ? [bin] : []), 'deploy', ...argv, ...(asJson ? ['--json'] : [])], options);
      proc.once('error', reject);
      proc.once('close', code => resolve(code ?? 1));
    });
  }
  const [file, ...args] = argv;
  const plan = args.includes('--plan');
  if (plan) args.splice(args.indexOf('--plan'),1);
  requireValue(!args.length || (args.length === 2 && args[0] === '--home' && path.isAbsolute(args[1])),
    'Use run <file.wasi.yaml> [--plan] [--home <absolute directory>].');
  const job = await readJob(file);
  const session=jobSession(job.artifact,job.digest);
  let result;
  try {
    result = plan ? describe(job) : await executeJob(job, {
      home: args[1] || path.join(os.homedir(), '.sandbox'), scope: 'local',
      invoke: async request => ({ node: 'local', ...await session.invoke(request) }),
    });
  } finally { session.close(); }
  process.stdout.write(JSON.stringify(result, null, asJson ? 0 : 2) + '\n');
  return 0;
}
