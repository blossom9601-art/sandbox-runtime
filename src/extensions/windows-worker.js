import {spawnSync} from 'node:child_process';
import {performance} from 'node:perf_hooks';
import {check} from './manifest.js';
import {resolveWasmWorker} from '../wasm/worker.js';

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
export function windowsBatch(input){
  const start=performance.now();
  const r=spawnSync(resolveWasmWorker(),['plugin-isolated'],{input:JSON.stringify(input),env:{},encoding:'utf8',
    windowsHide:true,timeout:8000+input.timeout*input.events.length,maxBuffer:65536});
  const elapsedMs=performance.now()-start;
  if(r.status===124||r.error?.code==='ETIMEDOUT')return [{ok:false,reason:'watchdog',output:[],elapsedMs}];
  check(!r.error&&r.status===0,'Isolated Windows plugin worker unavailable');
  const {containment,results}=JSON.parse(r.stdout);
  verifyWindowsReceipt(containment);
  check(Array.isArray(results)&&results.length>0&&results.length<=input.events.length&&
    results.every(r=>typeof r.ok==='boolean'&&Array.isArray(r.output)),'Invalid Windows worker response');
  return results.map(item=>({...item,elapsedMs,batchSize:results.length,isolation:'enforced',
    ...(item.reason==='fuel'?{reason:'timeout',limit:'fuel'}:{})}));
}
