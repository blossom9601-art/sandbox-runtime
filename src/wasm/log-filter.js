// Optional Linux-only supervisor. One root-owned policy, isolated root and
// systemd-activated Unix socket per tenant/project. It has no execute-by-path API.
import {createHash} from 'node:crypto';
import {lstatSync,readFileSync,realpathSync} from 'node:fs';
import {dirname,isAbsolute} from 'node:path';
import {createServer} from 'node:net';
import {runConfined} from './isolated-linux.js';
import {enforceWorkerReceipt} from './job-session.js';
import {buildWasmWorkerPlan} from './contracts.js';

const hash=value=>'sha256:'+createHash('sha256').update(value).digest('hex');
const limits=Object.freeze({timeoutMs:2200,memoryBytes:33554432,fuel:50000000,maxOutputBytes:32768});
const valid=ok=>{if(!ok)throw new Error('FILTER_REJECTED');};
const label=value=>typeof value==='string' && /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,95}$/.test(value);
function protectedBytes(file,max){
  valid(isAbsolute(file) && file===realpathSync(file));
  for(let path=file;path!=='/';path=dirname(path)){
    const meta=lstatSync(path);
    valid(meta.uid===0 && !(meta.mode&0o022) && (path===file?
      meta.isFile() && meta.size<=max && meta.nlink===1:meta.isDirectory()));
  }
  return readFileSync(file);
}
export function describeProjection(policy){
  const {tenantId,projectId,artifactDigest,vocabulary}=policy;
  valid(policy.schema==='sandbox.log-policy/v1' && label(tenantId) && label(projectId));
  valid(typeof artifactDigest==='string' && /^sha256:[a-f0-9]{64}$/.test(artifactDigest));
  valid(Array.isArray(vocabulary)&&vocabulary.length>0&&vocabulary.length<=8192);
  const terms=vocabulary.map(t=>{
    valid(typeof t==='string'&&/^[\p{L}]{2,48}$/u.test(t));
    const normal=t.normalize('NFC').toLowerCase();
    valid(/^[\p{L}]{2,48}$/u.test(normal));return normal;
  });
  const words=[...new Set(terms)].sort();
  valid(Buffer.byteLength(words.join(' '))<=24576);
  const policyDigest=hash(JSON.stringify([tenantId,projectId,artifactDigest,words]));
  return {words,policyDigest};
}
export function projectionInput(request,policy,definition){
  const {words,policyDigest}=definition;
  valid(request?.schema==='sandbox.log-projection/v1'&&Object.keys(request).length===6&&
    request.tenantId===policy.tenantId && request.projectId===policy.projectId && request.policyDigest===policyDigest &&
    typeof request.requestId==='string'&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(request.requestId));
  valid(Array.isArray(request.fields)&&request.fields.length>=1&&request.fields.length<=129);
  const items=request.fields.map(v=>{
    valid(typeof v==='string' && v.length>0 && v.isWellFormed() && !v.includes('\0'));
    return v.normalize('NFC').toLowerCase();
  });
  const input=[words.join(' '),...items].join('\0');
  valid(Buffer.byteLength(input)<=65536);
  return input;
}
export function validateProjection(receipt,plan,count,definition){
  const r=receipt;
  enforceWorkerReceipt(r.containment);
  valid(r.schema==='sandbox.execution-receipt/v1' && r.engine==='wasmtime-embedded' && r.wasi==='0.2'&&
    r.outcome==='succeeded' && r.exitCode===0 && r.reason===null && r.outputTruncated===false && r.stderr==='' &&
    r.artifactDigest===plan.artifact.digest && r.invocationId===plan.invocationId &&
    r.isolationClass===plan.isolationClass && r.engineVersion && /^sha256:[a-f0-9]{64}$/.test(r.policyDigest) &&
    Object.entries(limits).every(([k,v])=>r.limits[k]===v) &&
    Array.isArray(r.capabilitiesGranted)&&r.capabilitiesGranted.length===0 && typeof r.stdout==='string' &&
    Buffer.byteLength(r.stdout)<=limits.maxOutputBytes);
  const fields=r.stdout.split('\0'),allowed=new Set(definition.words);
  valid(fields.length===count && fields.every(value=>value.split(' ').every(t=>allowed.has(t))));
  return {fields,evidence:{wasi:r.wasi,invocationId:r.invocationId,artifactDigest:r.artifactDigest,
    policyDigest:r.policyDigest,engineVersion:r.engineVersion,durationMs:r.durationMs,limits,isolated:true}};
}
export async function projectionService(filename){
  valid(process.platform==='linux' && process.getuid()===0);
  const policy=JSON.parse(protectedBytes(filename,262144));
  valid(Object.keys(policy).sort().join(',')==='artifact,artifactDigest,projectId,schema,tenantId,vocabulary,workerDigest');
  const definition=describeProjection(policy);
  const data=protectedBytes(policy.artifact,1048576);
  valid(hash(data)===policy.artifactDigest);
  valid(hash(protectedBytes(process.env.SANDBOX_ISOLATED_ROOT+'/worker',67108864))===policy.workerDigest);
  async function project(request,signal){
    const inputText=projectionInput(request,policy,definition);
    const plan=await buildWasmWorkerPlan(policy.artifact,{expectedDigest:policy.artifactDigest,inputText,...limits});
    signal.throwIfAborted();
    const started=performance.now();
    const {stdout}=await runConfined(plan,data,signal,12000,393216);
    const {fields,evidence}=validateProjection(JSON.parse(stdout),plan,request.fields.length,definition);
    signal.throwIfAborted();
    const receipt={schema:'sandbox.log-receipt/v1',tenantId:policy.tenantId,projectId:policy.projectId,
      requestId:request.requestId,policyDigest:definition.policyDigest,evidence};
    // Journal only verified worker metadata. No data, input hash, or worker stderr.
    process.stdout.write(JSON.stringify({event:'projection.completed',...receipt,elapsedMs:Math.round(performance.now()-started)})+'\n');
    return {...receipt,fields};
  }
  const sockets=new Set();
  const server=createServer(socket=>{
    const cancel=new AbortController();
    const timeout=setTimeout(()=>socket.destroy(),16000);
    sockets.add(socket);
    socket.once('close',()=>{clearTimeout(timeout);cancel.abort();sockets.delete(socket);});
    socket.on('error',()=>socket.destroy());
    let size=0,ended=false;
    const chunks=[];
    socket.on('data',chunk=>{
      if(ended || (size+=chunk.length)>131072){socket.destroy();return;}
      chunks.push(chunk);
      if(!chunk.includes(10))return;
      ended=true;

      const reject=()=>{if(!socket.destroyed)socket.end('{"error":"FILTER_REJECTED"}\n');};
      try{
        const raw=Buffer.concat(chunks);chunks.length=0;
        valid(raw.indexOf(10)===raw.length-1);
        const request=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(raw));
        project(request,cancel.signal).then(body=>{
          if(!socket.destroyed)socket.end(JSON.stringify(body)+'\n');
        },reject);
      }catch{reject();}
    });
  });
  server.maxConnections=4;
  return {server,close(){
    for(const socket of sockets)socket.destroy();
    server.close();
  },policyDigest:definition.policyDigest};
}
