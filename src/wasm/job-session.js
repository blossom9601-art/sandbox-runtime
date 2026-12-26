import { spawn } from 'node:child_process';
import { createHash, randomUUID } from 'node:crypto';
import { lstat, readFile } from 'node:fs/promises';
import net from 'node:net';
import path from 'node:path';
import { SandboxError } from '../errors.js';
import { decodeHttpJob, invokeHttpJob, resolveWasmP3Worker } from './runtime-profiles.js';

const failure = (message, code='WASM_WORKER_REJECTED') =>
  new SandboxError(message,{code,exitCode:3});
export function enforceWorkerReceipt(value) {
  const required=['non-root-uid-set-verified','dedicated-uid-separated-from-parent-verified',
    'delegated-cgroup-v2-memory-and-pids-verified','private-mount-and-network-namespaces-verified',
    'read-only-service-root-verified','capability-sets-empty-verified','no-new-privileges-verified',
    'seccomp-dangerous-syscalls-deny-filter-verified','empty-process-environment-observed'];
  if (value?.schema!=='sandbox.wasm.containment/v1' || value.platform!=='linux' ||
      value.applied!==true || value.status!=='enforced' || !Array.isArray(value.unavailableControls) ||
      value.unavailableControls.length || !Array.isArray(value.controls) ||
      !required.every(c=>value.controls.includes(c)))
    throw failure('Incomplete Linux worker isolation.','WASM_ISOLATION_REQUIRED');
}
function length(n) {
  const b=Buffer.alloc(4);
  b.writeUInt32BE(n);
  return b;
}

// One immutable component per process and one caller at a time. No native
// executable cache is deserialized from disk, shared across jobs or supplied by a client.
async function launch(filename, digest, isolated) {
  const info=await lstat(filename);
  if (!info.isFile() || info.size < 8 || info.size > 33554432)
    throw failure('Invalid job component.', 'WASM_ARTIFACT_INVALID');
  const bytes=await readFile(filename);
  const hash=createHash('sha256').update(bytes).digest();
  if (bytes.length!==info.size || 'sha256:'+hash.toString('hex')!==digest)
    throw failure('Changed job component.', 'WASM_ARTIFACT_CHANGED');
  let child,input,output;
  if (isolated) {
    // Only connect to the operator-owned local socket. Never launch a less
    // isolated subprocess when the dedicated service is down.
    const address=process.env.SANDBOX_WASI_SOCKET;
    if (!address || !path.isAbsolute(address) || !address.startsWith('/run/') ||
        path.normalize(address)!==address) throw failure('Invalid isolation socket.','WASM_ISOLATION_REQUIRED');
    for (let p=address; p!=='/'; p=path.dirname(p)) {
      const entry=await lstat(p);
      if (entry.uid!==0 || (p===address ? (!entry.isSocket() || (entry.mode&7)) :
          (!entry.isDirectory() || (entry.mode&0o022))))
        throw failure('Untrusted worker socket.','WASM_ISOLATION_REQUIRED');
    }
    input=output=net.createConnection(address);
  } else {
    child=spawn(resolveWasmP3Worker(),['serve-job'],{env:{},stdio:['pipe','pipe','ignore']});
    input=child.stdin;output=child.stdout;
  }
  let pending=null,closed=false,buffer='',sequence=0;
  function close(reason=failure('Job process exited.', 'WASM_WORKER_TERMINATED')) {
    if (closed) return;
    closed=true;
    if (pending) {clearTimeout(pending.timer);pending.reject(reason);pending=null}
    input.destroy();
    if (child && child.exitCode===null && !child.signalCode) child.kill('SIGKILL');
  }
  const disconnect=()=>close(failure('Job transport unavailable.', 'WASM_WORKER_TERMINATED'));
  input.on('error',disconnect);
  output.on('error',disconnect);
  if (child) {
    child.on('error',()=>close(failure('Worker could not start.','WASM_WORKER_UNAVAILABLE')));
    child.on('close',(code,signal)=>{
      if (code===null && ['SIGKILL','SIGTERM'].includes(signal)) return disconnect();
      close(failure('Component failed or worker rejected request.'));
    });
  } else output.on('close',disconnect);
  output.setEncoding('utf8');
  output.on('data',chunk=>{
    buffer+=chunk;
    if (!pending || buffer.length>262144) return close(failure('Unexpected job response.'));
    if (!buffer.includes('\n'))return;
    try{
      const value=JSON.parse(buffer);
      buffer='';
      if (value.schema!=='sandbox.wasm.http-job-result/v1' || value.invocationId!==pending.id ||
          value.sequence!==sequence || value.inspection?.digest!==digest || !value.containment?.applied ||
          !Number.isSafeInteger(value.compileUs) || value.compileUs<0 ||
          (sequence>0 && value.compileUs!==0)) throw failure('Invalid worker receipt.','WASM_RECEIPT_MISMATCH');
      const result=decodeHttpJob(value);
      if (isolated) enforceWorkerReceipt(value.containment);
      clearTimeout(pending.timer);
      pending.resolve({...result,compiled:sequence===0,compileUs:value.compileUs,controls:value.containment.controls});
      pending=null;sequence++;
    } catch(e) {close(e)}
  });
  input.write(Buffer.concat([length(bytes.length),bytes,hash]));
  return {
    get done(){return closed || sequence===256},close,
    step(request){
      if (pending || closed) throw failure('Invalid worker state.');
      const body=Buffer.from(JSON.stringify(request));
      if (body.length>65536) throw failure('Request too large.');
      const id=randomUUID();
      return new Promise((resolve,reject)=>{
        const timer=setTimeout(()=>close(failure('Worker deadline exceeded.','WASM_WORKER_TIMEOUT')),sequence ? 10000 : 60000);
        pending={id,resolve,reject,timer};
        input.write(Buffer.concat([length(body.length),Buffer.from(id),body]));
      });
    }
  };
}

export function jobSession(filename,digest) {
  let session,busy=false;
  return {
    close(){session?.close();session=null},
    async prepare() {
      if (process.platform!=='linux'||!process.env.SANDBOX_WASI_SOCKET)
        throw failure('Preparation requires an isolated service.','WASM_ISOLATION_REQUIRED');
      if (busy) throw failure('Worker busy.','WASI_JOB_BUSY');
      busy=true;
      try{
        if(!session||session.done){
          session?.close();
          // The worker compiles the header and then blocks on its first request.
          session=await launch(filename,digest,true);
        }
      }finally{busy=false}
    },
    async invoke(request) {
      if (process.platform!=='linux') return invokeHttpJob(filename,digest,request);
      if (busy) throw failure('Worker busy.','WASI_JOB_BUSY');
      busy=true;
      try{
        if (!session || session.done) {
          session?.close();
          session=await launch(filename,digest,process.env.SANDBOX_WASI_SOCKET!==undefined);
        }
        return await session.step(request);
      } finally { busy=false }
    }
  };
}
