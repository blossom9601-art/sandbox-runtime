import net from 'node:net';
import {lstat} from 'node:fs/promises';
import {SandboxError} from '../errors.js';
import {enforceWorkerReceipt} from './job-session.js';

const endpoint='/run/sandbox-ce-command/run.sock';
const error=(code='WASM_ISOLATION_REQUIRED')=>new SandboxError(
  code==='WASM_ISOLATION_REQUIRED' ? 'The protected Linux WASI command service is unavailable or incomplete.' :
  code==='WASM_CANCELLED' ? 'WASI command cancelled.' : 'WASI command rejected.',
  {code,exitCode:3});

export async function runLinuxCommand(plan,bytes,signal) {
  if (signal?.aborted) throw error('WASM_CANCELLED');
  for (const file of ['/run','/run/sandbox-ce-command',endpoint]) {
    const st=await lstat(file).catch(()=>null);
    if (!st || st.uid!==0 || (file===endpoint ? !st.isSocket() || (st.mode&7)!==0 :
        !st.isDirectory() || (st.mode&0o022)!==0)) throw error();
  }
  const {artifact,schema,runtimeProfile,...fields}=plan;
  const payload=Buffer.from(JSON.stringify({...fields,digest:artifact.digest}));
  const prefix=Buffer.alloc(8);
  prefix.writeUInt32BE(payload.length);
  prefix.writeUInt32BE(bytes.length,4);
  const raw=await new Promise((resolve,reject)=>{
    const socket=net.createConnection(endpoint);
    const chunks=[];
    let size=0,done=false;
    const finish=(reason)=>{
      if (done) return;
      done=true;
      clearTimeout(timer);
      signal?.removeEventListener('abort',cancel);
      socket.destroy();
      if(reason) reject(reason);
      else resolve(Buffer.concat(chunks));
    };
    const cancel=()=>finish(error('WASM_CANCELLED'));
    const timer=setTimeout(()=>finish(error('WASM_EXECUTION_TIMEOUT')),plan.timeoutMs+60000);
    signal?.addEventListener('abort',cancel,{once:true});
    socket.on('error',()=>finish(error()));
    socket.on('connect',()=>{socket.write(prefix);socket.write(payload);socket.write(bytes);});
    socket.on('data',data=>{
      size+=data.length;
      if(size>4194304) finish(error());
      else chunks.push(data);
    });
    socket.on('end',()=>finish());
    socket.on('close',()=>finish(error()));
    if (signal?.aborted) cancel();
  });
  let result;
  try { result=JSON.parse(raw); } catch { throw error(); }
  if (result?.error==='WASM_WORKER_REJECTED') throw error(result.error);
  enforceWorkerReceipt(result?.containment);
  return result;
}
