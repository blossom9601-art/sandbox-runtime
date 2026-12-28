// Replay one recorded event. Keep signature checks and event handling inside the timer.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {generateKeyPairSync,sign} from 'node:crypto';
import {performance} from 'node:perf_hooks';
import {bundle,digest} from '../src/extensions/manifest.js';
import {invokeFleet} from '../src/extensions/runner.js';

const page=JSON.parse(readFileSync(process.argv[2],'utf8'));
assert.equal(page.schema,'sandbox.container-events/v1');
const event=page.events.find(e=>e.to==='running');
const sample={type:'container.start',sequence:event.sequence,running:1};
const root=process.env.SANDBOX_ISOLATED_ROOT;
assert.ok(root);
const base=bundle('examples/plugins/container-audit/container-audit.wasm');
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const key=publicKey.export({format:'pem',type:'spki'});
const count=Number(process.argv[5]??128);
assert.ok(Number.isInteger(count)&&count>=100&&count<=128);
const jobs=Array.from({length:count},(_,i)=>{
  const record=structuredClone(base);
  record.manifest.metadata.name='audit-'+i;
  record.manifest.spec.security.requireSignature=true;
  record.manifest.spec.resources.timeout='500ms';
  // Same program. A distinct custom section prevents exact-byte cache hits.
  const bytes=Buffer.concat([Buffer.from(record.bytes,'base64'),Buffer.from([0,3,1,120,i])]);
  record.bytes=bytes.toString('base64');
  record.hash=digest(bytes);
  record.signature=sign(null,Buffer.from(JSON.stringify(['sandbox.plugin/v1',record.manifest,record.hash])),privateKey).toString('base64');
  return {version:{record,key},grants:record.manifest.spec.permissions.hostFunctions,events:[sample]};
});
assert.equal(new Set(jobs.map(job=>job.version.record.hash)).size,count);
const minutes=Number(process.argv[3]??60), period=Number(process.argv[4]??15);
assert.ok(Number.isInteger(minutes)&&minutes>=1&&minutes<=1440&&period>=5&&period<=300);
const start=performance.now(),samples=[],children=[],overhead=[];
let failures=0,success=0;
const percentile=(array,q)=>[...array].sort((a,b)=>a-b)[Math.ceil(array.length*q)-1]??null;
const write=x=>console.log(JSON.stringify({at:new Date().toISOString(),elapsed:Math.round(performance.now()-start),...x}));
write({phase:'start',distinct:jobs.length,minutes,period,source:'recorded-native-start',sequence:sample.sequence});
do{
  const then=performance.now(),cpuStart=process.cpuUsage();
  try{
    const result=invokeFleet(jobs);
    assert.equal(result.length,count);
    for(const [index,r] of result.entries()){
      if(r.length!==1||!r[0].ok||r[0].isolation!=='enforced'||r[0].output.length!==1||
         r[0].output[0]?.key!=='log.write'||r[0].output[0]?.value!==1){
        write({phase:'diagnostic',index,items:r.length,ok:r[0]?.ok,isolation:r[0]?.isolation,
          reason:r[0]?.reason??'unexpected result',elapsedMs:r[0]?.elapsedMs,outputs:r[0]?.output?.length});
      }
    }
    for(const r of result){
      assert.equal(r.length,1);
      assert.ok(r[0].ok&&r[0].isolation==='enforced');
      assert.deepEqual(r[0].output,[{key:'log.write',value:1}]);
    }
    const ms=+(performance.now()-then).toFixed(2);
    // Each job in this probe contains exactly one event. A job's elapsedMs
    // includes fork, execution and wait. Do not count it once per event.
    const elapsed=result.map(([r])=>r.elapsedMs);
    assert.ok(elapsed.every(t=>Number.isFinite(t)&&t>=0));
    const childMs=+elapsed.reduce((sum,t)=>sum+t,0).toFixed(2);
    const outsideChildrenMs=+Math.max(0,ms-childMs).toFixed(2);
    const cpu=process.cpuUsage(cpuStart);
    samples.push(ms);success+=count;
    children.push(childMs);overhead.push(outsideChildrenMs);
    write({phase:'batch',ms,success,failures,rss:process.memoryUsage.rss(),
      maxJobMs:Math.max(...elapsed),childMs,outsideChildrenMs,
      parentCpuMs:+((cpu.user+cpu.system)/1000).toFixed(2)});
  }catch(e){
    failures++;write({phase:'failed',success,failures,kind:e.code??e.name});
    if(failures>=3&&success===0)break;
  }
  const remaining=minutes*60000-(performance.now()-start);
  if(remaining>0)await new Promise(r=>setTimeout(r,Math.min(remaining,Math.max(5000,period*1000-performance.now()+then))));
}while(performance.now()-start<minutes*60000);
const passed=failures===0&&samples.length>=Math.floor(minutes*60/period*.9)&&performance.now()-start>=minutes*60000;
write({phase:'final',success,failures,batches:samples.length,passed,p50:percentile(samples,.5),p95:percentile(samples,.95),p99:percentile(samples,.99),
  childP95Ms:percentile(children,.95),outsideChildrenP95Ms:percentile(overhead,.95)});
if(!passed)process.exitCode=1;
