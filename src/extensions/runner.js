import { windowsBatch } from './windows-worker.js';
import { frame, isolationRequested, runGroup } from '../wasm/isolated-linux.js';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { performance } from 'node:perf_hooks';
import { check, codes, unpack, createFleetVerifier } from './manifest.js';

export function invoke(version,grants,event={}) {
  return invokeBatch(version,grants,[event])[0];
}

function prepare(version,grants,events,verify=unpack) {
  check(Array.isArray(events)&&events.length>0&&events.length<=16,'Invalid event batch');
  check(!version.isolated||isolationRequested(),'Managed plugin requires the Linux isolation profile');
  const {record,key}=version, spec=record.manifest.spec;
  verify(record,key);
  const required=spec.permissions.hostFunctions;
  check(Array.isArray(grants) && required.length===grants.length && required.every(k=>grants.includes(k)) && grants.every(k=>required.includes(k)),'Explicit matching grants required');
  const timeout=parseInt(spec.resources.timeout);

  const input={bytes:record.bytes,grants,timeout,events:events.map(event=>{
    const {type,sequence,exitCode,memoryMiB,cpuMillis,pids,running,allocMiB,readOnly}=event;
    return {code:codes[type]??0,sequence,exitCode,memoryMiB,cpuMillis,pids,running,allocMiB,readOnly,config:spec.config};
  })};
  return {...input,hash:record.hash,memory:parseInt(spec.resources.memory)};
}

// Validate and assign results by original job index. Never replay a completed
// frame group because a later record fails validation or containment.
export function invokeFleet(jobs,{onFailure}={}){
  check(isolationRequested(),'Linux isolation profile required');
  const out=new Array(jobs.length);
  const verify=createFleetVerifier();
  let frames=[],indices=[],size=0;
  function failed(index,error,dispatched){
    if(!onFailure)throw error;
    onFailure(index,error,dispatched);
  }
  function flush(){
    if(!frames.length)return;
    const batch=frames,order=indices;
    frames=[];indices=[];size=0;
    let reply;
    try{reply=runGroup(batch);}
    catch(error){for(const index of order)failed(index,error,true);return;}
    for(const [offset,index] of order.entries()){
      try{
        const {results,elapsedMs}=reply.jobs[offset];
        check(Array.isArray(results)&&results.length>0 && results.length<=jobs[index].events.length &&
          results.every(r=>typeof r.ok==='boolean' && Array.isArray(r.output)),'Invalid plugin reply');
        out[index]=results.map(r=>({...r,elapsedMs,batchSize:results.length,isolation:reply.containment.status,
          ...(r.reason==='fuel'?{reason:'timeout',limit:'fuel'}:{})}));
      }catch(error){failed(index,error,true);}
    }
  }
  for(const [index,{version,grants,events}] of jobs.entries()){
    let bytes;
    try{
      bytes=frame(prepare(version,grants,events,verify));
      check(bytes.length<=1500000,'Plugin frame too large');
    }catch(error){failed(index,error,false);continue;}
    if(frames.length===128 || size+bytes.length>16*1024*1024)flush();
    frames.push(bytes);indices.push(index);size+=bytes.length;
  }
  flush();
  return out;
}

// A terminated worker can lose the whole buffered response. No host output
// escapes before commit. Never blame event 1 for a timeout in an unknown slot.
export function batchReceipt(results,expected){
  check(Number.isSafeInteger(expected)&&expected>0&&expected<=16,'Invalid event batch');
  const n=Array.isArray(results)?results.length:0;
  const invalid={accepted:0,defer:'BATCH_INVALID'};
  if(!n||n>expected||results.some((r,i)=>typeof r?.ok!=='boolean'||!Array.isArray(r.output)||(!r.ok&&i!==n-1)))return invalid;
  const last=results.at(-1);
  if(n===expected)return {accepted:n};
  if(last.ok)return {accepted:n,defer:'BATCH_INCOMPLETE'};
  if(n===1&&last.calls===undefined&&!last.output.length){
    if(['watchdog','timeout'].includes(last.reason)&&last.limit!=='fuel')return {accepted:0,defer:'BATCH_TIMEOUT'};
    if(last.reason==='worker failure')return {accepted:0,defer:'BATCH_WORKER_FAILED'};
  }
  // A guest rejection or trap has an identified event. Only the tail is new.
  return {accepted:n};
}

export function invokeBatch(version,grants,events) {
  if(isolationRequested())return invokeFleet([{version,grants,events}])[0];
  const input=prepare(version,grants,events);
  if(process.platform==='win32')return windowsBatch(input);
  const {timeout}=input;
  const started=performance.now();
  const child=spawnSync(process.execPath,['--max-old-space-size=48','--disable-proto=throw',fileURLToPath(new URL('./worker.js',import.meta.url))],{
    input:JSON.stringify(input),encoding:'utf8',env:{},windowsHide:true,timeout:Math.min(timeout*events.length,4000)+2000,killSignal:'SIGKILL',maxBuffer:32768});
  const elapsedMs=+(performance.now()-started).toFixed(3);
  if(child.status!==0 || child.error)return [{ok:false,reason:child.error?.code==='ETIMEDOUT'?'watchdog':'worker failure',output:[],elapsedMs}];
  const results=JSON.parse(child.stdout);
  check(results.length>0 && results.length<=events.length,'Invalid worker reply');
  // Completion latency is the wall time until the batch was observable, not an amortized cost.
  return results.map(r=>({...r,elapsedMs,batchSize:results.length}));
}
