// Standalone user service. No external identity provider or remote session endpoint.
// The authority and storage domains are separate even when a user runs other services.
import {VolatileOutput} from './volatile-output.js';
import { randomBytes } from 'node:crypto';
import { chmodSync, existsSync, readFileSync, lstatSync, mkdirSync, realpathSync, rmdirSync, writeFileSync } from 'node:fs';
import { spawn, spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { join } from 'node:path';
import { setTimeout as delay } from 'node:timers/promises';
import { DatabaseSync } from 'node:sqlite';
import { ContentAddressableStore } from './content-store.js';
import { NativeImageService, NativeImageMetadataStore } from './image-store.js';
import {awaitIsolatedInit} from './rootless-init.js';
import {discardOnStop,releaseCopy} from './readonly-copy.js';
import { NativeSnapshotManager } from './snapshot-manager.js';
import { OciSpecCompiler } from './oci-spec-compiler.js';
import { NativeRootfsService } from './rootfs-service.js';
import { createOperationContext } from './contracts.js';
import { requireAccess as check, protocol, account, hostId, read, readMapping, delegation,
         validateLimits, probeRootless, processIdentity, profileFor, rootlessStorage } from './rootless-profile.js';

const enter = fileURLToPath(new URL('./exec-in-cgroup.js',import.meta.url));
const runtime = '/usr/bin/crun';
const uid = ()=>process.getuid();
const name = () => randomBytes(10).toString('hex');
const id = x => typeof x === 'string' && /^[A-Za-z0-9][A-Za-z0-9_.:-]{0,100}$/.test(x);
function privateDir(path) {
  mkdirSync(path,{recursive:true,mode:0o700});
  const st = lstatSync(path);
  check(st.isDirectory() && realpathSync(path)===path && st.uid===uid() && !(st.mode&0o077),'PRIVATE_DIRECTORY_REQUIRED');
  return path;
}
function write(group,key,value){writeFileSync(join(group,key),value);}
function populated(group){return existsSync(group) && /^populated 1$/m.test(read(group+'/cgroup.events'));}
async function reap(group) {
  if (!existsSync(group)) return true;
  if(populated(group)) write(group,'cgroup.kill','1');
  for(let i=0;i<100 && populated(group);i++) await delay(10);
  if(populated(group)) return false;
  try{ rmdirSync(group); } catch(e){if(e.code!=='ENOENT') throw e;}
  return true;
}
function inspectScope(pid, task, scope, observation, actual=processIdentity(pid)) {
  const {uid:inside,gid}=account(task.user);
  check(actual.identityFixed && actual.uid===hostId(observation.uidMappings,inside) && actual.gid===hostId(observation.gidMappings,gid),
    'RUN_AS_MISMATCH');
  check(actual.noNewPrivileges && actual.effectiveCaps==='none' && actual.seccomp===2,'ISOLATION_MISMATCH');
  check('/sys/fs/cgroup'+actual.cgroup===scope,'PROCESS_GROUP_MISMATCH');
  for(const field of ['uid','gid']){
    const map=readMapping(read('/proc/'+pid+'/'+field+'_map'));
    check(JSON.stringify(map)===JSON.stringify(observation[field+'Mappings']),'MAPPING_MISMATCH');
  }
  return actual;
}
function assertLimits(parent, task) {
  for(const [key,v] of Object.entries(validateLimits(task))) check(read(join(parent,key))===v,'LIMIT_MISMATCH');
}
function entryArgs(scope, executable, args) {
  return ['--disable-warning=ExperimentalWarning',enter,scope,executable,...args];
}
function assertBinding(record, scope) {
  for(const field of ['tenantId','projectId','containerId','revision','runtimeGeneration','resourceId','nodeId','planDigest']) {
    check(record[field] && record[field]===scope[field],'TARGET_CHANGED');
  }
}
function context(request) {
  return createOperationContext({requestId:request.requestId,correlationId:request.traceId,
    actor:{id:request.effectiveSubject,type:'user'},source:'sandbox-standalone'});
}
export class RootlessNode {
  #timer;
  #logs = new Map();
  #retained = [];
  #endStream(key) {
    this.#retained.push(key);
    while(this.#retained.length>16)this.#logs.delete(this.#retained.shift());
  }
  readLogs(target,n) {
    const rec=this.#lookup(target);
    check(this.volatileLogs && Number.isSafeInteger(n) && n>=1 && n<=500,'LOG_REQUEST_DENIED');
    const result=this.#logs.get(rec.containerId+':'+rec.runtimeGeneration)?.read(n);
    check(result,'LOGS_NOT_AVAILABLE');
    return {...result,containerId:rec.containerId,runtimeGeneration:rec.runtimeGeneration};
  }
  #reclaiming=new Map();
  #reclaimAt=0;
  constructor(opts) {
    const {state,run,cache,images,nodeId,execution,rootfsPolicy='retain'}=opts;
    check(execution?.mode==='standalone' && Object.keys(opts).every(k=>
      ['nodeId','execution','state','run','cache','images','rootfsPolicy'].includes(k)), 'INDEPENDENT_ROOT_REQUIRED');
    this.authorityMode='standalone';
    this.volatileLogs=execution.logMode==='volatile-stdout';
    check(['retain',discardOnStop].includes(rootfsPolicy),'COPY_POLICY_INVALID');
    this.rootfsPolicy=rootfsPolicy;
    this.host=probeRootless({state,terminal:false});
    check(this.host.rootless,'ROOTLESS_PREREQUISITES');
    check(id(nodeId),'NODE_ID_INVALID');
    this.nodeId=nodeId;
    this.images=images;
    this.state=privateDir(state);
    this.host.snapshotMount=rootlessStorage(this.state);
    this.run=privateDir(run);
    this.runtime=privateDir(join(run,'crun'));
    check(Buffer.byteLength(run)<=26,'SHORT_RUNTIME_PATH_REQUIRED');
    const storage=privateDir(cache);
    check(new Set([state,run,cache]).size===3,'PRIVATE_DIRECTORY_REQUIRED');
    const stores=[state,run,cache];
    for(const dir of stores){
      check(!stores.some(other=>other!==dir && dir.startsWith(other+'/')),'INDEPENDENT_ROOT_REQUIRED');
      const marker=join(dir,'.authority-v1');
      const value=JSON.stringify({mode:this.authorityMode,nodeId,uid:uid(),state,cache});
      if(!existsSync(marker)){
        check(dir!==state || !existsSync(join(state,'node.sqlite')),'INDEPENDENT_ROOT_REQUIRED');
        writeFileSync(marker,value,{flag:'wx',mode:0o600});
      }
      check(lstatSync(marker).isFile() && read(marker)===value,'INDEPENDENT_ROOT_REQUIRED');
    }
    this.base=delegation();
    // Only a service with its own delegated subtree may enter this path.
    check(read(this.base+'/cgroup.procs')===String(process.pid),'EXCLUSIVE_DELEGATION_REQUIRED');
    const controller=join(this.base,'manager');
    mkdirSync(controller,{recursive:true});
    write(controller,'cgroup.procs',String(process.pid));
    write(this.base,'cgroup.subtree_control','+memory +cpu +pids');
    const contentStore=new ContentAddressableStore({root:join(storage,'content')});
    this.imageService=new NativeImageService({contentStore,metadataStore:new NativeImageMetadataStore({root:join(storage,'images')})});
    this.fs=new NativeRootfsService({contentStore,imageService:this.imageService,
      snapshotManager:new NativeSnapshotManager({root:join(state,'snapshots'),contentStore}),
      specCompiler:new OciSpecCompiler({bundleRoot:join(state,'bundles')})});
    this.db=new DatabaseSync(join(state,'node.sqlite'));
    this.db.exec('PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL; PRAGMA busy_timeout=3000;'+
      'CREATE TABLE IF NOT EXISTS instances (id TEXT PRIMARY KEY, operation TEXT UNIQUE, body TEXT NOT NULL);');
    this.#timer=setInterval(()=>this.expire().catch(()=>{}),200);
    this.sweepAt=0;
    this.#recover();
    this.#timer.unref();
  }
  async #reclaim(rec){
    if(this.rootfsPolicy!==discardOnStop || rec.rootfsPolicy!==discardOnStop || rec.copyReleasedAt)return;
    if(this.#reclaiming.has(rec.containerId))return this.#reclaiming.get(rec.containerId);
    const work=async()=>{
      const closed=()=>{
        const latest=this.#lookup(rec);
        return latest.state===rec.state && !latest.ready && latest.configDigest===rec.configDigest &&
          latest.rootfsPolicy===discardOnStop;
      };
      try{
        await releaseCopy({rec,closed,state:this.state,runtime:this.runtime,store:this.fs,group:this.#group(rec)});
        const done=this.#lookup(rec);
        done.copyReleasedAt=Date.now();
        delete done.copyPending;
        this.#save(done);
      }catch(error){
        // A retained rootfs must never turn a completed stop into a false failure
        // or remove the idempotency record. Retry via the bounded daemon sweep.
        const pending=this.#lookup(rec);
        if(pending.copyReleasedAt)return;
        const reason=/^COPY_[A-Z_]+$/.test(error.code)?error.code:'COPY_CLEANUP_UNCONFIRMED';
        if(pending.copyPending!==reason){pending.copyPending=reason;this.#save(pending);}
      }
    };
    const task=work().finally(()=>this.#reclaiming.delete(rec.containerId));
    this.#reclaiming.set(rec.containerId,task);
    return task;
  }
  #sweepCopies(){
    if(this.rootfsPolicy!==discardOnStop || this.#reclaiming.size || this.#reclaimAt>Date.now())return;
    this.#reclaimAt=Date.now()+30000;
    const pending=this.db.prepare("SELECT body FROM instances WHERE json_extract(body,'$.rootfsPolicy')=? "+
      "AND json_extract(body,'$.state') IN ('stopped','failed') AND json_extract(body,'$.copyReleasedAt') IS NULL "+
      "AND rowid>? ORDER BY rowid LIMIT 8");
    const rows=pending.all(discardOnStop,this.copyCursor??0);
    this.copyCursor=rows.length<8 ? 0 : this.db.prepare("SELECT rowid FROM instances WHERE id=?")
      .get(JSON.parse(rows.at(-1).body).containerId).rowid;
    for(const row of rows)this.#reclaim(JSON.parse(row.body)).catch(()=>{});
  }
  #recover(){
    for(const row of this.db.prepare("SELECT body FROM instances WHERE json_extract(body,'$.state') IN ('running','creating','stopping')").all()){
      const rec=JSON.parse(row.body);
      const group=this.#group(rec);
      if(populated(group))continue;
      const q=spawnSync(runtime,['--root',this.runtime,'state',rec.containerId],{timeout:1500,encoding:'utf8'});
      if(q.status!==0){
        // tmpfs can be empty after a boot. Only settle an absent runtime
        // record when the delegated group and the exact process are gone.
        if(q.error || existsSync(join(this.runtime,rec.containerId)))continue;
        if(rec.process?.pid && existsSync('/proc/'+rec.process.pid)){
          try{if(processIdentity(rec.process.pid).start===rec.process.start)continue;}catch{continue;}
        }
        rec.ready=false;rec.state='stopped';rec.reason='runtime-state-lost';this.#save(rec);
        continue;
      }
      const status=JSON.parse(q.stdout);
      if(status.id===rec.containerId && status.status==='stopped' && status.pid===0){
        rec.ready=false;rec.state='stopped';this.#save(rec);
      }
    }
  }
  probe(){
    let report=this.host;
    try{rootlessStorage(this.state);}
    catch(error){report={...this.host,rootless:false,storage:[],snapshotMount:null,reasons:[error.code]};}
    return {...report,nodeId:this.nodeId,protocol,images:Object.keys(this.images),terminal:[],attachInit:false};
  }
  #save(record){this.db.prepare('UPDATE instances SET body=? WHERE id=?').run(JSON.stringify(record),record.containerId);}
  #lookup(target){
    const row=this.db.prepare('SELECT body FROM instances WHERE id=?').get(target?.containerId ?? '');
    check(row,'TARGET_NOT_FOUND');const rec=JSON.parse(row.body);
    assertBinding(rec,target);return rec;
  }
  #group(rec){return join(this.base,'swa-'+rec.containerId);}
  #verify(rec) {
    check(rec.ready && rec.expiresAt>Date.now(),'TARGET_NOT_READY');
    const scope=this.#group(rec);
    assertLimits(scope,rec);
    const actual=inspectScope(rec.process.pid,rec,join(scope,'main'),this.host);
    check(actual.start===rec.process.start,'TARGET_CHANGED');
    return actual;
  }
  // Read counters only from the already-bound cgroup. An absent controller is not a zero.
  sample(target) {
    const rec=this.#lookup(target);
    this.#verify(rec);
    const group=this.#group(rec);
    const text=file=>{try{return readFileSync(join(group,file),'utf8').trim();}catch{return '';}};
    function count(s) {return typeof s==='string' && /^\d+$/.test(s) && Number.isSafeInteger(Number(s)) ? Number(s) : null;}
    const cpuMicros=count(/^usage_usec (\d+)$/m.exec(text('cpu.stat'))?.[1]);
    const memoryBytes=count(text('memory.current'));
    const io=text('io.stat');
    const bytes=field=>{
      if(!io)return null;
      const values=io.split('\n').map(line=>count(line.split(' ').find(v=>v.startsWith(field+'='))?.split('=')[1]));
      return values.includes(null) ? null : count(String(values.reduce((a,b)=>a+b,0)));
    };
    this.#verify(rec);
    return {schema:'sandbox.cgroup-sample/v1',observedAt:new Date().toISOString(),cpuMicros,memoryBytes,
      readBytes:bytes('rbytes'),writeBytes:bytes('wbytes')};
  }
  inspectContainer(target) {
    const rec=this.#lookup(target);
    this.#verify(rec);
    return {...rec,daemonUid:uid(),uidMappings:this.host.uidMappings,gidMappings:this.host.gidMappings};
  }
  status(operation) {
    const row=this.db.prepare('SELECT body FROM instances WHERE operation=?').get(operation);
    if(!row)return null;
    const rec=JSON.parse(row.body);
    return rec.ready ? this.inspectContainer(rec) : rec;
  }
  async createContainer(plan) {
    const {resource,tenantId,projectId,requestId,requestVersion,planDigest,traceId,effectiveSubject,nodeId}=plan;
    check(nodeId===this.nodeId && [tenantId,projectId,requestId,effectiveSubject,traceId].every(id) &&
      Number.isSafeInteger(requestVersion) && requestVersion>0 && /^sha256:[a-f0-9]{64}$/.test(planDigest),'PLAN_INVALID');
    const operation=JSON.stringify([tenantId,projectId,requestId,requestVersion]);
    const prev=this.status(operation);
    if(prev){check(prev.planDigest===planDigest,'IDEMPOTENCY_CONFLICT');return prev;}
    rootlessStorage(this.state);
    const selected=profileFor(resource.runtimeMode,this.host);
    check(selected.effective==='rootless' && resource.network==='none' && resource.replicas===1 &&
      !resource.ports?.length &&
      !resource.secrets?.length && plan.expiresAt>Date.now() && Number.isSafeInteger(plan.expiresAt),'PROFILE_UNSUPPORTED');
    check(Object.keys(resource).every(k=>['runtimeMode','user','cpu','memoryBytes','pids','network',
      'replicas','imageDigest','leaseHours'].includes(k)), 'PROFILE_UNSUPPORTED');
    const {uid:inside,gid}=account(resource.user);
    hostId(this.host.uidMappings,inside);hostId(this.host.gidMappings,gid);
    const limits=validateLimits(resource);
    const image=this.images[resource.imageDigest];
    check(image && image.reference && image.layout && /^sha256:[a-f0-9]{64}$/.test(resource.imageDigest),'IMAGE_NOT_ALLOWED');
    const cid=name();
    const rec={protocol,tenantId,projectId,requestId,requestVersion,traceId,nodeId,planDigest,
      containerId:cid,resourceId:'resource-'+cid,revision:plan.revision,runtimeGeneration:name(),
      effectiveMode:selected.effective,requestedMode:resource.runtimeMode,reason:selected.reason,
      imageDigest:resource.imageDigest,user:resource.user,cpu:resource.cpu,memoryBytes:resource.memoryBytes,
      pids:resource.pids,expiresAt:plan.expiresAt,ready:false,state:'creating'};
    rec.daemonUid=uid();
    if(plan.privateName)rec.privateName=plan.privateName;
    if(this.rootfsPolicy===discardOnStop)rec.rootfsPolicy=discardOnStop;
    check(id(rec.revision),'PLAN_INVALID');
    this.db.exec('BEGIN IMMEDIATE');
    try{
      this.db.prepare('INSERT INTO instances VALUES(?,?,?)').run(cid,operation,JSON.stringify(rec));
      this.db.exec('COMMIT');
    }catch(error){this.db.exec('ROLLBACK');throw error;}
    const parent=this.#group(rec);
    try {
      const imported=await this.imageService.importLayout(image.layout,{reference:image.reference,expectedManifestDigest:resource.imageDigest});
      const snapshot=await this.fs.createSnapshot({image:imported,snapshotId:cid});
      chmodSync(snapshot.rootfsPath,0o755);
      const spec={name:cid,resources:{cpus:rec.cpu,memory:rec.memoryBytes,pids:rec.pids},security:{
        isolationProfile:'rootless-interactive-v1',network:'none',user:rec.user,capDrop:['ALL'],
        readOnlyRootFilesystem:true,noNewPrivileges:true}};
      const bundle=await this.fs.compileSpec({containerId:cid,spec,snapshot,image:imported,context:context(plan),rootless:true,
        uidMappings:this.host.uidMappings,gidMappings:this.host.gidMappings});
      rec.configDigest=bundle.configDigest;
      if(rec.rootfsPolicy)this.#save(rec);
      rec.consoleCapabilities={attachInit:false,shells:[]};
      mkdirSync(parent);
      for(const [key,v] of Object.entries(limits))write(parent,key,v);
      if (existsSync(parent+'/memory.swap.max')) write(parent,'memory.swap.max','0');
      write(parent,'cgroup.subtree_control','+cpu +memory +pids');
      const main=join(parent,'main');mkdirSync(main);
      assertLimits(parent,rec);
      const pidFile=join(this.run,cid+'.pid');
      const args=['--root',this.runtime,'--cgroup-manager=disabled','run','--detach','--bundle',bundle.bundlePath,'--pid-file',pidFile,cid];
      // Do not retain service diagnostic pipes. Opt-in stdout has its own
      // bounded memory sink, separate from the control protocol and stderr.
      // Do not block other leases while crun unpacks or creates namespaces.
      await new Promise((ok,fail)=>{
        const child=spawn(process.execPath,entryArgs(main,runtime,args),{
          stdio:this.volatileLogs?['ignore','pipe','ignore']:'ignore',timeout:12000,killSignal:'SIGKILL',
          env:{PATH:'/usr/sbin:/usr/bin:/bin',HOME:process.env.HOME,XDG_RUNTIME_DIR:this.run}});
        if(this.volatileLogs && child.stdout){
          const key=rec.containerId+':'+rec.runtimeGeneration;
          const out=new VolatileOutput();
          this.#logs.set(key,out);
          child.stdout.on('data',b=>out.write(b));
          child.stdout.once('end',()=>out.finish());
          child.stdout.once('error',()=>out.lost());
          child.stdout.once('close',()=>this.#endStream(key));
          child.stdout.unref();
        }
        const reject=()=>fail(Object.assign(new Error('ROOTLESS_LAUNCH_FAILED'),{code:'ROOTLESS_LAUNCH_FAILED'}));
        child.once('error',reject);
        child.once('exit',code=>code===0?ok():reject());
      });
      const pid=Number(read(pidFile));
      const execution=await awaitIsolatedInit(pid,rec,main,this.host);
      rec.process=inspectScope(pid,rec,main,this.host,execution.identity);
      rec.isolationWait={samples:execution.samples,elapsedMs:execution.elapsedMs};
      check(rec.expiresAt>Date.now(),'RESOURCE_EXPIRED');
      rec.state='running';rec.ready=true;rec.startedAt=new Date().toISOString();rec.consoleCapabilities.execTty=false;
      this.#save(rec);return this.inspectContainer(rec);
    }catch(error){
      rec.state='failed';rec.ready=false;rec.failure=error.code || 'LAUNCH_FAILED';
      this.#save(rec);
      if(existsSync(parent+'/main'))await reap(parent+'/main');
      if(existsSync(join(this.runtime,cid))){
        spawnSync(runtime,['--root',this.runtime,'delete','--force',cid],{timeout:3000});
      }
      if(existsSync(parent) && !populated(parent))await reap(parent);
      await this.#reclaim(rec);
      throw error;
    }
  }
  async expire() {
    if(this.sweeping || Date.now()<this.sweepAt)return;
    this.sweeping=true;
    this.sweepAt=Date.now()+1000;
    try{
      this.#sweepCopies();
      const rows=this.db.prepare("SELECT body FROM instances WHERE json_extract(body,'$.state') IN ('running','stopping')").all();
      for(const row of rows){
        const rec=JSON.parse(row.body);
        if(rec.state==='stopping' || rec.expiresAt<=Date.now() || !populated(join(this.#group(rec),'main'))){
          await this.stopContainer(rec).catch(()=>{});
        }
      }
    }finally{this.sweeping=false;}
  }
  #stops = new Map();
  async stopContainer(target){
    const rec=this.#lookup(target);
    if(this.#stops.has(rec.containerId))return this.#stops.get(rec.containerId);
    const task=this.#stop(rec,target).finally(()=>this.#stops.delete(rec.containerId));
    this.#stops.set(rec.containerId,task);
    return task;
  }
  async #stop(rec,target){
    if(rec.state==='stopped' && !populated(this.#group(rec))){
      await this.#reclaim(rec);
      return {containerId:rec.containerId,stopped:true};
    }
    check(rec.ready || rec.state==='stopping','TARGET_NOT_READY');
    check(rec.expiresAt===target.expiresAt,'STALE_RESOURCE');
    rec.ready=false;rec.state='stopping';this.#save(rec);
    check(await reap(join(this.#group(rec),'main')),'CLEANUP_UNCONFIRMED');
    const result=spawnSync(runtime,['--root',this.runtime,'delete','--force',rec.containerId],{timeout:4000});
    check(result.status===0,'RUNTIME_CLEANUP_FAILED');
    rec.state='stopped';this.#save(rec);
    await reap(this.#group(rec));
    await this.#reclaim(rec);
    return {containerId:rec.containerId,stopped:true};
  }
  async shutdown(){
    clearInterval(this.#timer);
    while (this.sweeping) await delay(10);
    await Promise.allSettled(this.#stops.values());
    await Promise.allSettled(this.#reclaiming.values());
    this.db.close();
  }
}
