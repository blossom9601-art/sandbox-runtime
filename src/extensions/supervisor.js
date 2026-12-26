import {mkdirSync,writeFileSync,renameSync,readFileSync,openSync,closeSync,fsyncSync,constants} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {join} from 'node:path';
import {availableParallelism,loadavg} from 'node:os';
import {randomUUID} from 'node:crypto';
import {setTimeout as sleep} from 'node:timers/promises';
import {check} from './manifest.js';

// flock on the inherited open description is released by the kernel even on SIGKILL.
// Never unlink this inode while it could be held by another process.
export function exclusive(path,nonblocking=false){
  const fd=openSync(path,constants.O_WRONLY|constants.O_CREAT|constants.O_NOFOLLOW,0o600);
  try{
    const r=spawnSync('/usr/bin/flock',['--exclusive',...(nonblocking||path.endsWith('/supervisor.guard')?['--nonblock']:['--wait','6']),'3'],
      {stdio:['ignore','ignore','ignore',fd],env:{},timeout:9000});
    if(r.status!==0)throw Object.assign(Error('Plugin store busy or lock unavailable'),{code:'PLUGIN_BUSY'});
    return ()=>closeSync(fd);
  }catch(e){closeSync(fd);throw e;}
}
export function atomic(path,data){
  const file=path+'.next';
  // Called under the corresponding exclusive writer lock.
  const fd=openSync(file,constants.O_WRONLY|constants.O_CREAT|constants.O_TRUNC|constants.O_NOFOLLOW,0o600);
  try{writeFileSync(fd,JSON.stringify(data));fsyncSync(fd);}finally{closeSync(fd);}
  renameSync(file,path);
  const dir=openSync(join(path,'..'),'r');
  try{fsyncSync(dir);}finally{closeSync(dir);}
}
export function readPulse(dir){
  try{
    const p=JSON.parse(readFileSync(join(dir,'supervisor.json'),'utf8'));
    const age=Date.now()-Date.parse(p.at);
    return {...p,state:p.state==='stopped'?'stopped':age<0||age>20000?'stale':p.state};
  }catch{return {state:'unknown'};}
}

export function observerDelay(errors,activeBacklog){
  return errors?Math.min(10000,3500*2**Math.min(3,errors)):activeBacklog?750:3500;
}
export async function supervise(registry,{connect,context,anchor,signal,once=false}){
  check(process.platform==='linux'&&process.env.SANDBOX_ISOLATED_ROOT,'Provision the isolated Linux worker first');
  mkdirSync(registry.dir,{recursive:true,mode:0o700});
  registry.names();
  const release=exclusive(join(registry.dir,'supervisor.guard'));
  const notify=process.env.NOTIFY_SOCKET?value=>spawnSync('/usr/bin/systemd-notify',[value],{timeout:3000,stdio:'ignore'}):()=>{};
  const previous=readPulse(registry.dir);
  const run={id:randomUUID(),started:new Date().toISOString(),starts:(previous.starts??0)+1,
    cycles:0,processed:0,errors:0,consecutiveErrors:0};
  const update=state=>{
    Object.assign(run,{state,at:new Date().toISOString(),rssBytes:process.memoryUsage.rss(),
      host:{oneMinuteLoad:loadavg()[0],parallelism:availableParallelism()}});
    atomic(join(registry.dir,'supervisor.json'),run);
  };
  let rpc;
  try{
    update('starting');notify('READY=1');
    do{
      let failures=0,lastPulse=performance.now();
      const started=lastPulse;
      const pressure={pendingAtLeast:0,backlogged:0,paused:0,oldestPendingMs:0};
      const observer={
        pulse(){
          if(performance.now()-lastPulse<8000)return;
          run.processing=true;update(failures?'degraded':'running');notify('WATCHDOG=1');lastPulse=performance.now();
        },
        flow(flow,paused,deferred){
          if(!flow.pendingAtLeast)return;
          pressure.pendingAtLeast+=flow.pendingAtLeast;
          if(paused||deferred)pressure.paused++;else pressure.backlogged++;
          const first=Date.parse(flow.oldestPendingAt);
          if(Number.isFinite(first))pressure.oldestPendingMs=Math.max(pressure.oldestPendingMs,Date.now()-first);
        }
      };
      try{
        const list=registry.list(undefined,undefined,()=>{failures++;});
        const names=new Set(list.flatMap(p=>p.targets.filter(t=>t.scope===anchor).map(t=>t.container)));
        for(const name of names){
          if(signal?.aborted)break;
          try{
            rpc??=await connect();
            const result=await registry.drain(name,rpc,context,anchor,null,observer);
            run.processed+=result.logs.length;
            failures+=result.errors.length+result.logs.filter(x=>!x.ok).length;
            if(result.errors.some(e=>e.reason==='EVENT_READ_FAILED'))rpc=null;
          }catch{rpc=null;failures++;}
          notify('WATCHDOG=1');
        }
        for(const plugin of list){
          if(signal?.aborted)break;
          if(!plugin.enabled||!plugin.triggers.includes('schedule.tick')||plugin.timer?.quarantined)continue;
          if(plugin.timer?.next> Date.now())continue;
          try{
            const tick=registry.tick(plugin.name);
            if(tick){run.processed++;failures+=Number(!tick.ok);}
          }catch{failures++;}
          notify('WATCHDOG=1');
        }
      }catch{failures++;}
      run.cycles++;run.errors+=failures;
      run.consecutiveErrors=failures?run.consecutiveErrors+1:0;
      run.processing=false;
      run.cycleMs=Math.ceil(performance.now()-started);
      run.pressure=pressure;
      run.pollDelayMs=observerDelay(run.consecutiveErrors,pressure.backlogged);
      update(failures?'degraded':'running');notify('WATCHDOG=1');
      if(!once&&!signal?.aborted)await sleep(run.pollDelayMs,undefined,{signal})
        .catch(e=>{if(e.name!=='AbortError')throw e;});
    }while(!once&&!signal?.aborted);
    return run;
  }finally{try{update('stopped');}finally{release();}}
}
