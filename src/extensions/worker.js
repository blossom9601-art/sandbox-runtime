// One-shot process. Do not pass the parent's environment, argv, fds or RPC client.
import { readFileSync } from 'node:fs';
import { runInNewContext } from 'node:vm';
import { performance } from 'node:perf_hooks';
if(process.platform==='linux' && process.getuid()===0) {
  process.setgroups([]);process.setgid(65534);process.setuid(65534);
  if(process.getuid()===0)throw Error('Privilege drop failed');
}
const {bytes,grants,timeout,events}=JSON.parse(readFileSync(0,'utf8'));
const compiled=new WebAssembly.Module(Buffer.from(bytes,'base64'));
// A module is immutable. Instances, memory, output buffers and call counters are per event.
function execute(event){
let calls=0;
const output=[];
const input={'event.read':[event.code,event.sequence,event.exitCode],
  'metrics.read':[event.memoryMiB,event.cpuMillis,event.pids],
  'workload.info':[event.running,event.allocMiB,event.readOnly],
  'config.read':[event.config]};
try {
  const sandbox=Object.create(null);
  for(const key of grants) sandbox[key]=(arg)=>{
    if(++calls>128)throw Error('call limit');
    if(Object.hasOwn(input,key)){
      const value=input[key][arg];
      if(!Number.isInteger(value) || value>2147483647 || value<0)return -1;
      return value;
    }
    if(output.length>=16 || arg<0 || arg>65535 || (key==='health.report' && arg>2))throw Error('output limit');
    // Only numeric, fixed-size operator codes. Emitted events cannot feed the input journal.
    output.push({key,value:arg});
    return 0;
  };
  const guest = new WebAssembly.Instance(compiled,{sandbox});
  const before=performance.now();
  const result=runInNewContext('handle()', {handle:guest.exports.handle}, {timeout});
  const duration=performance.now()-before;
  return {ok:result===0,reason:result===0?null:'rejected',output,calls,duration,workerPeakKiB:process.resourceUsage().maxRSS};
}catch(err){
  return {ok:false,reason:err.code==='ERR_SCRIPT_EXECUTION_TIMEOUT'?'timeout':
    ['call limit','output limit'].includes(err.message)?err.message:'trap',calls,output:[]};
}

}
const results=[];
for(const event of events){
  const result=execute(event);
  results.push(result);
  if(!result.ok)break;
}
process.stdout.write(JSON.stringify(results));
