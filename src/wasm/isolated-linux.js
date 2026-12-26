import { randomUUID } from 'node:crypto';
import { spawnSync, spawn } from 'node:child_process';
import { dirname } from 'node:path';
import { lstatSync, readFileSync, statSync } from 'node:fs';
import { SandboxError } from '../errors.js';
import { enforceWorkerReceipt } from './job-session.js';

const rejected=(reason)=>new SandboxError(reason,{code:'WASM_ISOLATION_REQUIRED',exitCode:3});
export const isolationRequested=()=>process.env.SANDBOX_ISOLATED_ROOT!==undefined;
export function frame(data){
  const body=Buffer.from(JSON.stringify(data)), header=Buffer.alloc(4);
  header.writeUInt32BE(body.length);
  return Buffer.concat([header,body]);
}
function config(command,limit){
  const root=process.env.SANDBOX_ISOLATED_ROOT;
  if(process.platform!=='linux'||process.getuid()!==0||!/^\/(?:[a-zA-Z0-9_-][a-zA-Z0-9._-]*\/)+sandbox-wasi\/root$/.test(root))
    throw rejected('A provisioned Linux supervisor and canonical isolation root are required.');
  function verify(file,dir=false){
    const st=lstatSync(file);
    if(st.uid!==0 || (st.mode&0o022) || (dir?!st.isDirectory():!st.isFile()))throw rejected('Unsafe isolation path');
  }
  for(let dir=root;dir!=='/';dir=dirname(dir))verify(dir,true);
  for(const f of ['/worker','/env','/host-namespaces'])verify(root+f);
  const current=['mnt','net'].map(n=>statSync('/proc/1/ns/'+n).ino).join(' ');
  if(readFileSync(root+'/host-namespaces','utf8').trim()!==current)throw rejected('Refresh the namespace record after boot.');
  const properties=['RootDirectory='+root,'DynamicUser=yes','UMask=0077','NoNewPrivileges=yes',
    'CapabilityBoundingSet=','AmbientCapabilities=','PrivateMounts=yes','InaccessiblePaths=/tmp /var/tmp /run',
    'MountAPIVFS=yes','PrivateNetwork=yes','PrivateDevices=yes','ProtectHome=yes','ProtectSystem=strict',
    'ReadOnlyPaths=/','ProtectControlGroups=yes','ProtectKernelTunables=yes','ProtectKernelModules=yes',
    'ProtectKernelLogs=yes','ProtectClock=yes','RestrictNamespaces=yes','RestrictAddressFamilies=AF_UNIX',
    'RestrictSUIDSGID=yes','LockPersonality=yes','SystemCallArchitectures=native','MemoryMax=512M',
    'MemorySwapMax=0','CPUQuota=100%','TasksMax=32','LimitCORE=0','RuntimeMaxSec='+Math.ceil(limit/1000),
    'TimeoutStopSec=3','KillMode=control-group'];
  const unit='sandbox-confined-'+randomUUID()+'.service';
  return {unit,args:['--quiet','--wait','--collect','--pipe','--service-type=exec','--unit='+unit,
    ...properties.map(p=>'--property='+p),'/env','-i','/worker',command]};
}
const env={PATH:'/usr/sbin:/usr/bin:/bin',LANG:'C'};
function stop(unit){
  spawnSync('/usr/bin/systemctl',['stop',unit],{timeout:6000,env,stdio:'ignore'});
}
export function runGroup(frames){
  try{return runVerifiedGroup(frames);}
  catch(e){throw e.code==='WASM_ISOLATION_REQUIRED'?e:rejected('Invalid isolated worker response or root');}
}
function runVerifiedGroup(frames){
  const limit=300000;
  const {unit,args}=config('plugins-isolated',limit);
  const r=spawnSync('/usr/bin/systemd-run',args,{input:Buffer.concat([...frames,Buffer.alloc(4)]),
    timeout:limit+5000,env,encoding:'utf8',maxBuffer:5*1024*1024});
  if(r.error||r.status!==0){
    if(r.error)stop(unit);
    throw rejected('Isolated plugin worker failed.');
  }
  const reply=JSON.parse(r.stdout);
  enforceWorkerReceipt(reply.containment);
  if(!Array.isArray(reply.jobs)||reply.jobs.length!==frames.length)throw rejected('Incomplete isolated reply');
  return reply;
}
export function runConfined(plan,bytes,signal,timeout,maxBuffer){
  const {unit,args}=config('run-isolated',timeout);
  return new Promise((resolve,reject)=>{
    const abort=()=>new SandboxError('Wasm job cancelled.',{code:'WASM_CANCELLED',exitCode:1});
    if(signal?.aborted)return reject(abort());
    const child=spawn('/usr/bin/systemd-run',args,{env,stdio:'pipe'});
    let size=0,err='',failure;
    const chunks=[];
    function terminate(reason){
      if(failure)return;
      failure=reason;
      child.kill();
      stop(unit);
    }
    const cancel=()=>terminate(abort());
    const timer=setTimeout(()=>terminate(rejected('Isolated job timeout')),timeout+5000);
    signal?.addEventListener('abort',cancel,{once:true});
    child.on('error',error=>{failure=error;});
    child.stderr.on('data',d=>{if(err.length<500)err+=d.toString().slice(0,500);});
    child.stdout.on('data',d=>{
      size+=d.length;
      if(size>maxBuffer)terminate(rejected('Oversized receipt'));
      else chunks.push(d);
    });
    child.stdin.on('error',()=>{}); // A closed input is checked via the mandatory receipt.
    child.on('close',code=>{
      clearTimeout(timer);
      signal?.removeEventListener('abort',cancel);
      if(failure)return reject(failure);
      try{
        const stdout=Buffer.concat(chunks).toString('utf8');
        const receipt=JSON.parse(stdout);
        enforceWorkerReceipt(receipt.containment);
        if(code!==0 && receipt.outcome==='succeeded')throw rejected('Supervisor failed');
        resolve({stdout});
      }catch(e){reject(rejected('Isolation receipt failed. '+(err||e.message).slice(0,500)));}
    });
    child.stdin.end(Buffer.concat([frame(plan),bytes]));
  });
}
