import {spawnSync} from 'node:child_process';
import {performance} from 'node:perf_hooks';
import {check} from './manifest.js';
import {resolveWasmWorker} from '../wasm/worker.js';
import {workerLaunchPath} from '../wasm/runtime-profiles.js';

export function verifyWindowsReceipt(receipt){
  const required=['restricted-primary-token-verified','empty-process-environment-verified',
    'extension-points-disabled-verified','remote-image-load-disabled-verified',
    'low-integrity-image-load-disabled-verified','system32-image-preferred-verified',
    'job-membership-verified','active-process-limit-verified','process-memory-limit-verified',
    'job-memory-limit-verified','die-on-unhandled-exception-verified','kill-on-job-close-verified',
    'job-ui-restrictions-verified'];
  check(receipt?.schema==='sandbox.wasm.containment/v1'&&receipt.platform==='windows'&&receipt.status==='enforced'&&
    receipt.applied===true&&Array.isArray(receipt.unavailableControls)&&!receipt.unavailableControls.length&&
    receipt.processMemoryBytes===512*1024*1024&&Array.isArray(receipt.controls)&&
    required.every(name=>receipt.controls.includes(name)),'Windows worker containment incomplete');
}
// The launcher owns 123 (no capacity) and 125 (watchdog cancelled before
// entering the first guest). Never launch again on an uncertain completion.
export function admissionResult(run) {
  let response;
  for(let attempt=1;attempt<=3;attempt++){
    response=run();
    if(![123,125].includes(response.status)||response.error||response.signal||
       response.stdout||response.stderr)return {response,attempt};
    if(attempt<3)Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,16*attempt);
  }
  throw new Error('Isolated Windows plugin worker unavailable');
}

// Process admission, input decoding and module compilation are not guest time.
// The launcher can queue for 3s, accept input for 5s, prepare for 2s and
// serialize a receipt for 2s. Reserve 4s for the restricted process boundary.
// Every guest still gets its original individual wall clock and fuel limits.
export function launchBudget(timeout,count,elapsedMs=0) {
  check(Number.isInteger(timeout)&&timeout>=1&&timeout<=2000&&
    Number.isInteger(count)&&count>=1&&count<=16&&
    Number.isFinite(elapsedMs)&&elapsedMs>=0,'Invalid launch limits');
  const remaining=20000-Math.ceil(elapsedMs);
  check(remaining>=1000,'Isolated Windows plugin worker unavailable');
  return Math.min(16000,remaining)+timeout*count;
}

export function windowsBatch(input){
  const start=performance.now(),worker=resolveWasmWorker(),wire=JSON.stringify(input);
  const {response:r,attempt}=admissionResult(()=>spawnSync(workerLaunchPath(worker),['plugin-isolated'],{
    input:wire,env:{},encoding:'utf8',windowsHide:true,
    timeout:launchBudget(input.timeout,input.events.length,performance.now()-start),maxBuffer:65536}));
  const elapsedMs=performance.now()-start;
  if(r.status===124||r.error?.code==='ETIMEDOUT')return [{ok:false,reason:'watchdog',limit:r.status===124?'worker':'process',output:[],elapsedMs,admissionAttempts:attempt,blocked:true}];
  check(!r.error&&!r.signal&&r.status===0,'Isolated Windows plugin worker unavailable');
  const {containment,results,setupUs}=JSON.parse(r.stdout);
  verifyWindowsReceipt(containment);
  check(Array.isArray(results)&&results.length>0&&results.length<=input.events.length&&
    results.every(r=>typeof r.ok==='boolean'&&Array.isArray(r.output)),'Invalid Windows worker response');
  return results.map(item=>({...item,elapsedMs,batchSize:results.length,isolation:'enforced',
    admissionAttempts:attempt,...(Number.isSafeInteger(setupUs)&&setupUs>=0?{setupUs}:{}),
    ...(item.reason==='fuel'?{reason:'timeout',limit:'fuel'}:{})}));
}
