import {join,dirname} from 'node:path';
import {readFileSync,existsSync,writeFileSync,rmdirSync,mkdirSync,mkdtempSync,chmodSync,rmSync,copyFileSync} from 'node:fs';
import {randomBytes} from 'node:crypto';
import {promisify} from 'node:util';
import {execFile} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {account,digest,hostId,requireAccess as check} from './rootless-profile.js';
import {gpuSchema,cdiProfile,allowedMounts,rootOwned,pinnedJson,nvidiaInventory} from './nvidia-cdi.js';
import {createOperationContext} from './contracts.js';

const run=promisify(execFile);
const gate=fileURLToPath(new URL('./exec-in-cgroup.js',import.meta.url));
const tickets=new WeakMap();
const issue=(cid,scope,edits)=>{
  const key=Object.freeze(Object.create(null));
  tickets.set(key,{cid,scope,edits});
  return key;
};
export function consumeDeviceAdmission(key,cid,user,root,enabled){
  if(key===undefined && !enabled)return [];
  const permit=tickets.get(key);
  tickets.delete(key);
  check(enabled && permit && permit.cid===cid && permit.scope.user===user &&
    permit.scope.root===root && Date.now()<=permit.scope.until,'GPU_PERMIT_REQUIRED');
  return permit.edits;
}

function locked(base){
  return /^(?:populated 1)$/m.test(readFileSync(join(base,'cgroup.events'),'utf8'));
}
function verifyTree(root,destination){
  const files=pinnedJson(join(root.root,'index.json'),root.digest);
  for(const name of ['sys','tmp','dev','etc','proc','usr/lib/x86_64-linux-gnu']){
    mkdirSync(join(destination,name),{recursive:true});
  }
  for(const [path,hash] of Object.entries(files)){
    check(/^[a-zA-Z0-9_+-][a-zA-Z0-9_./+-]*$/.test(path) && !path.includes('..') && /^[a-f0-9]{64}$/.test(hash),'GPU_CANARY_INVALID');
    const src=rootOwned(join(root.root,path)),dest=join(destination,path);
    mkdirSync(dirname(dest),{recursive:true});
    copyFileSync(src,dest);
    check(digest(readFileSync(dest))==='sha256:'+hash,'GPU_CANARY_CHANGED');
    chmodSync(dest,path==='usr/bin/python3.12'?0o555:0o444);
  }
  check(files['usr/bin/python3.12'] && files['probe.py'],'GPU_CANARY_INVALID');
}
const positive=(x,max)=>Number.isSafeInteger(x)&&x>0&&x<=max;

// Independent of the controller ledger. Commit this lock and the instance
// together. Only a matching local execution may retire the lock.
export class NodeDeviceLocks{
  constructor(db){
    this.db=db;
    db.exec("CREATE TABLE IF NOT EXISTS exclusive_gpu(uuid TEXT PRIMARY KEY,generation TEXT NOT NULL,instance TEXT NOT NULL,execution TEXT NOT NULL,digest TEXT NOT NULL);"+
      "CREATE TABLE IF NOT EXISTS gpu_generations(generation TEXT PRIMARY KEY,instance TEXT UNIQUE NOT NULL,digest TEXT NOT NULL)");
  }
  owned(){
    return new Set(this.db.prepare('SELECT uuid FROM exclusive_gpu').all().map(x=>x.uuid));
  }
  reserve(rec){
    const {generation,devices}=rec.accelerator;
    check(this.db.isTransaction && /^[a-f0-9-]{36}$/.test(generation) && positive(devices.length,16),'GPU_RESERVATION_INVALID');
    check(this.db.prepare('INSERT OR IGNORE INTO gpu_generations VALUES(?,?,?)').run(generation,rec.containerId,rec.planDigest).changes===1,
      'GPU_GENERATION_REPLAY');
    const put=this.db.prepare('INSERT OR IGNORE INTO exclusive_gpu VALUES(?,?,?,?,?)');
    for(const d of devices)check(put.run(d.uuid,generation,rec.containerId,rec.runtimeGeneration,rec.planDigest).changes===1,'GPU_BUSY');
  }
  confirm(rec){
    const rows=this.db.prepare('SELECT uuid FROM exclusive_gpu WHERE generation=? AND instance=? AND execution=? AND digest=?')
      .all(rec.accelerator.generation,rec.containerId,rec.runtimeGeneration,rec.planDigest);
    check(rows.length===rec.accelerator.devices.length && rows.every(r=>rec.accelerator.devices.some(x=>x.uuid===r.uuid)),
      'GPU_RESERVATION_MISMATCH');
  }
  release(rec){
    check(this.db.isTransaction && !rec.ready && ['stopped','failed'].includes(rec.state),'GPU_CLEANUP_PENDING');
    this.confirm(rec);
    this.db.prepare('DELETE FROM exclusive_gpu WHERE instance=? AND execution=? AND generation=?')
      .run(rec.containerId,rec.runtimeGeneration,rec.accelerator.generation);
    return {generation:rec.accelerator.generation,containerId:rec.containerId,nodeId:rec.nodeId,
      runtimeGeneration:rec.runtimeGeneration,planDigest:rec.planDigest,isolated:true};
  }
}

export function deviceScope(plan,settings){
  const request=plan.resource.gpu;
  if(request===undefined || (request?.required===false && Object.keys(request).length===1)){
    check(!plan.accelerator,'GPU_NOT_AUTHORIZED');
    return;
  }
  check(request?.required===true && Object.keys(request).every(k=>['required','count','mode','minVramMiB','allowedModels'].includes(k)) &&
    !['count','mode','minVramMiB','allowedModels'].some(k=>request[k]===null),'GPU_UNSUPPORTED');
  const {count=1,mode='exclusive',minVramMiB=0,allowedModels=[]}=request;
  const pin=plan.accelerator;
  check(settings && pin?.protocol===gpuSchema && Array.isArray(pin.devices) && Array.isArray(allowedModels) &&
    pin.devices.length===count && mode==='exclusive' && positive(count,16) && Number.isSafeInteger(minVramMiB) && minVramMiB>=0 &&
    new Set(pin.devices.map(x=>x.uuid)).size===count && settings.user===plan.resource.user,'GPU_PROFILE_UNSUPPORTED');
  const grant=settings.grants.find(g=>g.tenantId===plan.tenantId && g.projectId===plan.projectId &&
    g.images.includes(plan.resource.imageDigest) && count<=g.maxDevices);
  check(grant && pin.devices.every(d=>grant.uuids.includes(d.uuid) && d.totalMiB>=minVramMiB &&
    (!allowedModels.length || allowedModels.includes(d.model))),'GPU_NOT_AUTHORIZED');
  return pin;
}

export class DeviceAuthority{
  #verified=new Map();
  #checked=new Set();
  #profile;
  #warming;
  constructor(node,file){
    this.node=node;
    this.file=file;
    this.settings=pinnedJson(file.path,file.digest);
    const {protocol,cdi,user,grants}=this.settings;
    check(protocol===gpuSchema && node.authorityMode!=='standalone' && Array.isArray(grants) && grants.length,'GPU_POLICY_INVALID');
    const {uid,gid}=account(user);
    hostId(node.host.uidMappings,uid);hostId(node.host.gidMappings,gid);
    this.#profile=cdiProfile(pinnedJson(cdi.path,cdi.digest));
    for(const grant of grants){
      check(grant.tenantId && grant.projectId && positive(grant.maxDevices,16) && Array.isArray(grant.images) &&
        grant.images.every(x=>/^sha256:[a-f0-9]{64}$/.test(x)) && Array.isArray(grant.uuids) &&
        grant.uuids.every(u=>this.#profile.devices.has(u)),'GPU_POLICY_INVALID');
    }
    this.lastProblem='GPU_CANARY_PENDING';
  }
  #read(){
    const {cdi}=pinnedJson(this.file.path,this.file.digest);
    return cdiProfile(pinnedJson(cdi.path,cdi.digest));
  }
  async #test(root,user,ids){
    const {OciSpecCompiler}=await import('./oci-spec-compiler.js');
    const node=this.node;
    const cid=randomBytes(10).toString('hex');
    const scope=join(node.base,'swa-'+cid),sub=join(scope,'main');
    const source=join(root,'rootfs');
    const {uid,gid}=account(user);
    const {uidMappings,gidMappings}=node.host;
    const compiled=new OciSpecCompiler({bundleRoot:join(root,'bundles')});
    const mounts=ids.length?allowedMounts(this.#read(),ids,source):
      allowedMounts(this.#read(),[...this.#profile.devices.keys()].slice(0,1),source).filter(x=>!/^\/dev\/nvidia\d+$/.test(x.source));
    const key=issue(cid,{root:source,user,until:Date.now()+10000},mounts);
    const ref={digest:this.settings.canary.digest,size:readFileSync(join(this.settings.canary.root,'index.json')).length,
      mediaType:'application/vnd.sandbox.test-asset.index+json'};
    const spec={command:['/usr/bin/python3.12','-I','-B','/probe.py'],env:{HOME:'/tmp',CUDA_CACHE_DISABLE:'1',PATH:'/usr/bin',
      LD_LIBRARY_PATH:'/usr/lib/x86_64-linux-gnu:/usr/lib64'},security:{isolationProfile:'rootless-service-v1',network:'none',
        noNewPrivileges:true,readOnlyRootFilesystem:true,user,capDrop:['ALL']}};
    const bundle=await compiled.compileSpec({containerId:cid,image:{manifest:ref},snapshot:{rootfsPath:source},spec,deviceAdmission:key,
      rootless:true,uidMappings,gidMappings,operation:createOperationContext({source:'sandbox-gpu-check',actor:{id:'node-probe',type:'service'}})});
    mkdirSync(scope);
    try{
      writeFileSync(join(scope,'pids.max'),'64');
      writeFileSync(join(scope,'memory.max'),String(768*2**20));
      writeFileSync(join(scope,'cpu.max'),'100000 100000');
      mkdirSync(sub);
      const result=await run(process.execPath,['--disable-warning=ExperimentalWarning',gate,sub,'/usr/bin/crun','--root',node.runtime,
        '--cgroup-manager=disabled','run','--bundle',bundle.bundlePath,cid],{
        env:{PATH:'/usr/bin:/bin',HOME:process.env.HOME,XDG_RUNTIME_DIR:node.run},timeout:12000,maxBuffer:4096,killSignal:'SIGKILL'});
      const proof=JSON.parse(result.stdout);
      check(proof.uid===uid && proof.gid===gid && proof.seccomp===true && proof.checked===1024*ids.length &&
        Array.isArray(proof.devices) && proof.devices.sort().join(',')===[...ids].sort().join(','),'GPU_CANARY_FAILED');
      return proof;
    }finally{
      if(locked(scope))writeFileSync(join(scope,'cgroup.kill'),'1');
      check(!locked(scope),'GPU_CLEANUP_PENDING');
      if(existsSync(sub))rmdirSync(sub);
      rmdirSync(scope);
    }
  }
  async warm(){
    this.#verified.clear();this.#checked.clear();
    try{
      this.#warming=true;
      const boards=await nvidiaInventory(this.#read());
      const owned=this.node.gpuLocks.owned();
      const idle=boards.filter(x=>x.health==='healthy' && !x.busy && !owned.has(x.uuid));
      check(idle.length,'GPU_NO_IDLE_DEVICE');
      const root=mkdtempSync(join(this.node.run,'canary-'));
      try{
        const dest=join(root,'rootfs');
        mkdirSync(dest);
        const old=process.umask(0o022);
        try{ verifyTree(this.settings.canary,dest); }finally{process.umask(old);}
        chmodSync(dest,0o755);
        const {user}=this.settings;
        await this.#test(root,user,[]);
        for(const board of idle){
          await this.#test(root,user,[board.uuid]);
          this.#verified.set(board.uuid,board);
        }
        for(const grant of this.settings.grants){
          const keys=grant.uuids.filter(k=>this.#verified.has(k)).sort();
          if(grant.maxDevices>1 && keys.length>1){
            const selected=keys.slice(0,grant.maxDevices);
            await this.#test(root,user,selected);
            this.#checked.add(selected.join(','));
          }
        }
        this.lastProblem=null;
      }finally{rmSync(root,{recursive:true,force:true});}
    }catch(e){
      this.#verified.clear();this.#checked.clear();
      this.lastProblem=/^GPU_[A-Z_]+$/.test(e.code??'')?e.code:'GPU_CANARY_FAILED';
    }finally{this.#warming=false;}
  }
  async probe(scope){
    const grants=this.settings.grants.filter(g=>g.tenantId===scope.tenantId && g.projectId===scope.projectId);
    if(!grants.length)return;
    const failure=problem=>({protocol:gpuSchema,devices:[],rootless:false,problem});
    if(this.lastProblem || this.#warming)return failure(this.lastProblem||'GPU_CANARY_PENDING');
    try{
      const inventory=await nvidiaInventory(this.#read());
      const locked=this.node.gpuLocks.owned();
      const ids=new Set(grants.flatMap(g=>g.uuids));
      const boards=inventory.filter(b=>ids.has(b.uuid)).map(b=>{
        const v=this.#verified.get(b.uuid);
        const verified=!!v && v.driver===b.driver && v.model===b.model && v.totalMiB===b.totalMiB;
        return {...b,verified,busy:b.busy||locked.has(b.uuid)};
      });
      return {protocol:gpuSchema,deviceMode:'cdi',rootless:true,profileDigest:this.file.digest,
        observedAt:Date.now(),devices:boards,user:this.settings.user,images:[...new Set(grants.flatMap(g=>g.images))],
        verifiedGroups:[...this.#checked].map(k=>k.split(',')).filter(g=>g.every(u=>ids.has(u)))};
    }catch{return failure('GPU_MEASUREMENT_UNAVAILABLE');}
  }
  async authorize(rec,root){
    const pin=rec.accelerator;
    this.node.gpuLocks.confirm(rec);
    check(pin.profileDigest===this.file.digest && !this.lastProblem && !this.#warming && Date.now()<rec.expiresAt,
      'GPU_PROFILE_CHANGED');
    const ids=pin.devices.map(d=>d.uuid);
    check(ids.length===1 || this.#checked.has([...ids].sort().join(',')),'GPU_GROUP_UNVERIFIED');
    const profile=this.#read(),live=await nvidiaInventory(profile);
    for(const {uuid,driver,totalMiB,model} of pin.devices){
      const observed=live.find(b=>b.uuid===uuid),verified=this.#verified.get(uuid);
      check(verified && observed && [verified,observed].every(b=>b.driver===driver && b.totalMiB===totalMiB && b.model===model) &&
        observed.health==='healthy' && !observed.busy && observed.freeMiB>=rec.minVramMiB,'GPU_CHANGED');
    }
    const edits=allowedMounts(profile,ids,root);
    this.node.gpuLocks.confirm(rec);
    return issue(rec.containerId,{user:rec.user,root,until:Date.now()+2000},edits);
  }
  async checkDispatch(rec,root){
    const key=await this.authorize(rec,root);
    tickets.delete(key);
  }
}
