// Modified 2027-01-01 for the reviewed Community source build.
import { mkdtemp, mkdir, readFile, rm, writeFile, chmod } from 'node:fs/promises';
import { statfsSync } from 'node:fs';
import { randomUUID, createHash } from 'node:crypto';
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
function config(command,limit,root=process.env.SANDBOX_ISOLATED_ROOT,inputs=null){
  if(process.platform!=='linux'||process.getuid()!==0||!/^\/(?:[a-zA-Z0-9_-][a-zA-Z0-9._-]*\/)+sandbox-wasi\/root$/.test(root))
    throw rejected('A provisioned Linux supervisor and canonical isolation root are required.');
  function verify(file,dir=false){
    const st=lstatSync(file);
    if(st.uid!==0 || (st.mode&0o022) || (dir?!st.isDirectory():!st.isFile()))throw rejected('Unsafe isolation path');
  }
  for(let dir=root;dir!=='/';dir=dirname(dir))verify(dir,true);
  for(const f of ['/worker','/env','/host-namespaces'])verify(root+f);
  const pair=readFileSync(root+'/host-namespaces','utf8').trim();
  let current=false;
  try{
    current=pair===['mnt','net'].map(n=>statSync('/proc/1/ns/'+n).ino).join(' ');
  }catch(error){
    // A hardened supervisor may have no ptrace capability. The worker must
    // still verify both namespaces, and the protected record must be current.
    if(error.code!=='EACCES')throw error;
    const marker=dirname(root)+'/namespace-boot';
    verify(marker);
    const boot=readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim();
    current=/^[0-9a-f-]{36}$/.test(boot) && /^[1-9]\d* [1-9]\d*$/.test(pair) &&
      readFileSync(marker,'utf8').trim()===boot+' '+pair;
  }
  if(!current)throw rejected('Refresh the namespace record after boot.');
  const properties=['RootDirectory='+root,'DynamicUser=yes','UMask=0077','NoNewPrivileges=yes',
    'CapabilityBoundingSet=','AmbientCapabilities=','PrivateMounts=yes',...(inputs ? ['InaccessiblePaths=/tmp /var/tmp','BindReadOnlyPaths='+inputs+':/run']:['InaccessiblePaths=/tmp /var/tmp /run']),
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
  const result=spawnSync('/usr/bin/systemctl',['stop',unit],{timeout:6000,env,stdio:'ignore'});
  return result.status===0;
}
export function confinedVersion(p3=false){
  const root=p3?process.env.SANDBOX_ISOLATED_P3_ROOT:process.env.SANDBOX_ISOLATED_ROOT;
  if(!root)throw rejected('No worker root configured for this profile.');
  return supervised(config('version',5000,root),Buffer.alloc(0),undefined,5000,1048576,false);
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
  return supervised(config('run-isolated',timeout),Buffer.concat([frame(plan),bytes]),signal,timeout,maxBuffer,true);
}
function supervised({unit,args},input,signal,timeout,maxBuffer,proof){
  return new Promise((resolve,reject)=>{
    const abort=()=>new SandboxError('Wasm job cancelled.',{code:'WASM_CANCELLED',exitCode:1});
    if(signal?.aborted)return reject(abort());
    const child=spawn('/usr/bin/systemd-run',args,{env,stdio:'pipe'});
    let size=0,failure;
    const chunks=[];
    function terminate(reason){
      if(failure)return;
      failure=reason;
      child.kill();
      reason.terminationConfirmed=stop(unit);
    }
    const cancel=()=>terminate(abort());
    const timer=setTimeout(()=>terminate(rejected('Isolated job timeout')),timeout+5000);
    signal?.addEventListener('abort',cancel,{once:true});
    child.on('error',error=>{failure=error;});
    child.stderr.resume();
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
        if(!stdout && code===2)return reject(new SandboxError('Worker rejected input.',{code:'WASM_WORKER_REJECTED',exitCode:2}));
        const receipt=JSON.parse(stdout);
        if(proof)enforceWorkerReceipt(receipt.containment);
        if(code!==0 && (!proof || receipt.outcome==='succeeded'))throw rejected('Supervisor failed');
        resolve({stdout,code});
      }catch{reject(rejected('Isolation receipt failed.'));}
    });
    child.stdin.end(input);
  });
}

// The P3 worker consumes a plan by path. A private tmpfs root for each job
// avoids shared plan files. The root-owned staging parent is mode 0700. Bind
// only its payload over /run in the private root, read-only and still noexec.
let copying=0;
export async function runConfinedP3(staged,plan,middleware,signal){
  const base=process.env.SANDBOX_ISOLATED_P3_ROOT;
  const timeout=(plan?.timeoutMs??15000)+12000;
  if(!base)throw rejected('A separately provisioned P3 isolation root is required.');
  config('run',timeout,base);
  const run=lstatSync('/run');
  const free=statfsSync('/run');
  if(!run.isDirectory()||run.uid!==0||(run.mode&0o022)||free.type!==0x01021994)
    throw rejected('A root-owned /run tmpfs is required.');
  if(copying>=4)throw rejected('P3 worker capacity reached.');
  copying++;
  const parent=await mkdtemp('/run/sandbox-p3-').catch(e=>{copying--;throw e;});
  const folder=parent+'/payload';
  try{
    signal?.throwIfAborted();
    await mkdir(folder,{mode:0o755});
    await chmod(folder,0o755);
    const place=async(name,data)=>{
      const capacity=statfsSync(parent);
      if(capacity.bavail*capacity.bsize-Buffer.byteLength(data)<32*1024*1024)throw rejected('Not enough private staging capacity');
      const path=folder+'/'+name;
      await writeFile(path,data,{flag:'wx',mode:0o400});
      await chmod(path,0o444);
      return '/run/'+name;
    };
    const stage=async(part,name)=>{
      const bytes=await readFile(part.artifact);
      if(bytes.length>32*1024*1024 || 'sha256:'+createHash('sha256').update(bytes).digest('hex')!==part.digest)
        throw rejected('Component changed after admission');
      return {path:await place(name,bytes),digest:part.digest};
    };
    const artifact=await stage(staged,'component.wasm');
    const launch=config(plan?'run':'inspect',timeout,base,folder);
    if(plan){
      const effective={...plan,artifact};
      if(middleware)effective.middleware=await stage(middleware,'middleware.wasm');
      launch.args.push('--plan',await place('plan.json',JSON.stringify(effective)));
    }else launch.args.push('--artifact',artifact.path);
    return await supervised(launch,Buffer.alloc(0),signal,timeout,4*1024*1024,!!plan);
  }finally{
    try{await rm(parent,{force:true,recursive:true});}finally{copying--;}
  }
}
