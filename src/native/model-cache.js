// Offline, immutable model artifacts. No network downloader, remote loader,
// code package, untrusted pickle, URL, or arbitrary mount is accepted.
import {constants,chmodSync,existsSync,lstatSync,mkdirSync,openSync,closeSync,readFileSync,readdirSync,realpathSync,
  renameSync,rmSync,fsyncSync,statfsSync} from 'node:fs';
import {open} from 'node:fs/promises';
import {join,dirname} from 'node:path';
import {createHash,randomUUID} from 'node:crypto';
import {pinnedJson,rootOwned} from './nvidia-cdi.js';
import {requireAccess as check} from './rootless-profile.js';

export const weightsProtocol='sandbox.model-cache/v1';
const label=x=>typeof x==='string' && /^[A-Za-z0-9][A-Za-z0-9_.-]{0,95}$/.test(x);
const hash=x=>typeof x==='string' && /^sha256:[0-9a-f]{64}$/.test(x);
const single=(x,l)=>x && typeof x==='object'&&!Array.isArray(x)&&Object.keys(x).length===l.length&&l.every(k=>Object.hasOwn(x,k));
const active=new WeakMap();
const syncDir=d=>{const fd=openSync(d,'r');try{fsyncSync(fd);}finally{closeSync(fd);}};
const maxSize=16*2**40;

export function weightIndex(meta){
  check(single(meta,['schema','id','version','licenseRef','files']) && meta.schema==='sandbox.weights/v1' &&
    label(meta.id) && label(meta.version) && label(meta.licenseRef) && Array.isArray(meta.files) &&
    meta.files.length>0 && meta.files.length<=512,'MODEL_INDEX_INVALID');
  let bytes=0;
  const names=new Set();
  for(const file of meta.files){
    const path=file?.name;
    check(single(file,['name','bytes','digest']) && label(path) && !path.includes('..') &&
      /^.+\.(gguf|safetensors|json|txt|model)$/.test(path) && !names.has(path.toLowerCase()) &&
      Number.isSafeInteger(file.bytes) && file.bytes>0 && hash(file.digest),'MODEL_FILE_INVALID');
    names.add(path.toLowerCase());bytes+=file.bytes;
    check(bytes<=maxSize,'MODEL_SIZE_LIMIT');
  }
  check([...names].some(x=>/\.(gguf|safetensors)$/.test(x)),'MODEL_PAYLOAD_MISSING');
  return bytes;
}

export function consumeWeightMount(key,containerId,root,user){
  if(key===undefined)return [];
  const entry=active.get(key);active.delete(key);
  check(entry && entry.containerId===containerId && entry.user===user && entry.root===root &&
    Date.now()<entry.deadline,'MODEL_PERMIT_REQUIRED');
  return [{type:'bind',source:entry.source,destination:'/opt/sandbox-model',options:['bind','ro','nosuid','nodev','noexec']}];
}

function folder(dir,create=false){
  if(create)mkdirSync(dir,{mode:0o700,recursive:true});
  const st=lstatSync(dir);
  check(st.isDirectory() && st.uid===process.getuid() && !(st.mode&0o077) && realpathSync(dir)===dir,'MODEL_PRIVATE_PATH');
  return dir;
}
function owned(file,type='file'){
  const st=lstatSync(file,{bigint:true});
  check((type==='file'?st.isFile() && st.nlink===1n:st.isDirectory()) && !Number(st.mode&0o222n) &&
    Number(st.uid)===process.getuid() && realpathSync(file)===file,'MODEL_CACHE_UNTRUSTED');
  return [st.dev,st.ino,st.ctimeNs,st.size].join('.');
}
function catalog(ref){
  const policy=pinnedJson(ref.path,ref.digest);
  check(policy.protocol===weightsProtocol && Number.isSafeInteger(policy.reserveBytes) && policy.reserveBytes>=2**20 &&
    Array.isArray(policy.packages) && policy.packages.length<=256,'MODEL_POLICY_INVALID');
  const map=new Map();
  for(const item of policy.packages){
    const meta=pinnedJson(item.file,item.digest),bytes=weightIndex(meta);
    check(!map.has(item.digest) && Array.isArray(item.grants) && item.grants.length>0 &&
      item.grants.every(g=>label(g.tenantId)&&label(g.projectId)&&Array.isArray(g.images)&&g.images.length&&g.images.every(hash) &&
      Array.isArray(g.users) && g.users.length && g.users.every(x=>/^[1-9]\d{0,8}:[1-9]\d{0,8}$/.test(x))),'MODEL_POLICY_INVALID');
    map.set(item.digest,{meta,bytes,file:item.file,grants:item.grants,ref:{id:meta.id,version:meta.version,digest:item.digest}});
  }
  return {map,reserve:policy.reserveBytes};
}

async function streamFile(src,record,dest){
  const input=await open(src,constants.O_RDONLY|constants.O_NOFOLLOW);
  const buffer=Buffer.allocUnsafe(1024*1024);
  let output;
  try{
    const st=await input.stat();
    check(st.isFile() && st.size===record.bytes,'MODEL_FILE_SIZE');
    if(dest)output=await open(dest,'wx',0o600);
    const sha=createHash('sha256');
    let count=0;
    while(true){
      const {bytesRead:n}=await input.read(buffer);
      if(!n)break;
      count+=n;check(count<=record.bytes,'MODEL_FILE_SIZE');
      sha.update(buffer.subarray(0,n));
      if(output){
        let offset=0;
        while(offset<n){
          const {bytesWritten:w}=await output.write(buffer,offset,n-offset);
          check(w>0,'MODEL_CACHE_WRITE');offset+=w;
        }
      }
    }
    check(count===record.bytes && 'sha256:'+sha.digest('hex')===record.digest,'MODEL_DIGEST_MISMATCH');
    if(output){await output.chmod(0o444);await output.sync();}
  }finally{await input.close();if(output)await output.close();buffer.fill(0);}
}

export class ModelCache{
  constructor(db,cache,policy){
    check(process.platform==='linux' && process.getuid()>0,'MODEL_USER_SERVICE_REQUIRED');
    this.db=db;this.dir=folder(join(folder(cache),'model-cache-v1'),true);
    this.policy=policy;
    const {map,reserve}=catalog(policy);
    this.map=map;this.reserveBytes=reserve;
    db.exec('CREATE TABLE IF NOT EXISTS model_cache(digest TEXT PRIMARY KEY,state TEXT NOT NULL,nonce TEXT NOT NULL,identity TEXT NOT NULL,owner INTEGER NOT NULL);'+
      'CREATE TABLE IF NOT EXISTS model_refs(instance TEXT PRIMARY KEY,digest TEXT NOT NULL,generation TEXT NOT NULL);'+
      'CREATE INDEX IF NOT EXISTS active_model_users ON model_refs(digest)');
  }
  #tx(fn){
    this.db.exec('BEGIN IMMEDIATE');
    try{const result=fn();this.db.exec('COMMIT');return result;}
    catch(e){this.db.exec('ROLLBACK');throw e;}
  }
  #path(id){
    check(hash(id),'MODEL_ID_INVALID');
    return join(this.dir,id.slice(7));
  }
  #item(id){
    const item=this.map.get(id);
    check(item,'MODEL_NOT_APPROVED');
    return item;
  }
  #row(id){return this.db.prepare('SELECT * FROM model_cache WHERE digest=?').get(id);}
  #identity(id){
    const dir=this.#path(id);
    const files=this.#item(id).meta.files;
    const folderId=owned(dir,'dir');
    check(readdirSync(dir).length===files.length,'MODEL_CACHE_CHANGED');
    return JSON.stringify([folderId,...files.map(file=>owned(join(dir,file.name)))]);
  }
  #check(id){
    const row=this.#row(id);
    check(row?.state==='ready' && this.#identity(id)===row.identity,'MODEL_NOT_READY');
  }
  #usage(id){return this.db.prepare('SELECT count(*) AS n FROM model_refs WHERE digest=?').get(id).n;}
  list(){
    const space=statfsSync(this.dir);
    return {protocol:weightsProtocol,availableBytes:space.bavail*space.bsize,reserveBytes:this.reserveBytes,
      packages:Array.from(this.map,([id,{ref,bytes}])=>{
        let state=this.#row(id)?.state??'absent';
        if(state==='ready')try{this.#check(id);}catch{state='damaged';}
        return {...ref,bytes,state,users:this.#usage(id)};
      })};
  }
  async import(id){
    const {file,bytes,meta}=this.#item(id);
    const target=this.#path(id),nonce=randomUUID(),stage=join(this.dir,'.incoming-'+nonce);
    if(this.#row(id)?.state==='ready')return this.verify(id);
    this.#tx(()=>{
      const space=statfsSync(this.dir);
      check(space.bavail*space.bsize>=this.reserveBytes+bytes,'MODEL_DISK_FULL');
      check(this.#usage(id)===0 && !existsSync(target) && !this.db.prepare("SELECT 1 FROM model_cache WHERE state='staging'").get(),
        'MODEL_IMPORT_BUSY');
      check(this.db.prepare("INSERT OR IGNORE INTO model_cache VALUES(?,'staging',?,'',?)")
        .run(id,nonce,process.pid).changes===1,'MODEL_IMPORT_BUSY');
    });
    try{
      mkdirSync(stage,{mode:0o700});
      for(const record of meta.files){
        const src=rootOwned(join(dirname(file),record.name));
        await streamFile(src,record,join(stage,record.name));
      }
      chmodSync(stage,0o555);syncDir(stage);
      this.#tx(()=>{
        check(this.#row(id)?.nonce===nonce && !existsSync(target),'MODEL_IMPORT_CHANGED');
        renameSync(stage,target);syncDir(this.dir);
        this.db.prepare("UPDATE model_cache SET state='ready',identity=?,owner=0 WHERE digest=? AND nonce=?")
          .run(this.#identity(id),id,nonce);
      });
      return {verified:true,digest:id,bytes};
    }catch(e){
      if(existsSync(stage)){chmodSync(stage,0o700);rmSync(stage,{recursive:true,force:true});}
      if(!existsSync(target))this.db.prepare("DELETE FROM model_cache WHERE digest=? AND state='staging' AND nonce=?").run(id,nonce);
      throw e;
    }
  }
  async verify(id){
    const {meta,bytes}=this.#item(id);
    this.#check(id);
    for(const f of meta.files)await streamFile(join(this.#path(id),f.name),f);
    this.#check(id);
    return {verified:true,digest:id,bytes};
  }
  remove(id){
    return this.#tx(()=>{
      const row=this.#row(id);
      check(row && !this.#usage(id),'MODEL_IN_USE_OR_ABSENT');
      check(!row.owner || !existsSync('/proc/'+row.owner),'MODEL_IMPORT_BUSY');
      check(/^[a-f0-9-]{36}$/.test(row.nonce),'MODEL_IMPORT_CHANGED');
      for(const p of [this.#path(id),join(this.dir,'.incoming-'+row.nonce)]){
        if(existsSync(p)){
          check(realpathSync(p)===p && lstatSync(p).isDirectory() && lstatSync(p).uid===process.getuid(),'MODEL_PRIVATE_PATH');
          chmodSync(p,0o700);rmSync(p,{recursive:true,force:true});
        }
      }
      syncDir(this.dir);this.db.prepare('DELETE FROM model_cache WHERE digest=?').run(id);
      return {removed:true,digest:id};
    });
  }
  probe(scope){
    const packages=[];
    for(const [id,item] of this.map){
      const grants=item.grants.filter(g=>g.tenantId===scope.tenantId && g.projectId===scope.projectId);
      if(!grants.length)continue;
      let ready=true;
      try{this.#check(id);}catch{ready=false;}
      packages.push({...item.ref,bytes:item.bytes,bindings:grants.map(({users,images})=>({users,images})),ready});
    }
    return {protocol:weightsProtocol,packages};
  }
  reserve(plan,rec){
    const ref=plan.resource.weights;
    check(this.db.isTransaction && single(ref,['id','version','digest']),'MODEL_REQUEST_INVALID');
    const item=this.#item(ref.digest);
    check(item.ref.id===ref.id && item.ref.version===ref.version && item.grants.some(g=>g.tenantId===plan.tenantId &&
      g.projectId===plan.projectId && g.users.includes(rec.user) && g.images.includes(rec.imageDigest)),'MODEL_SCOPE_MISMATCH');
    this.#check(ref.digest);
    this.db.prepare('INSERT INTO model_refs VALUES(?,?,?)').run(rec.containerId,ref.digest,rec.runtimeGeneration);
    rec.weights={...item.ref};
  }
  bind(rec,root){
    const id=rec.weights.digest;
    check(this.db.prepare('SELECT 1 FROM model_refs WHERE instance=? AND digest=? AND generation=?')
      .get(rec.containerId,id,rec.runtimeGeneration),'MODEL_GENERATION_MISMATCH');
    pinnedJson(this.policy.path,this.policy.digest);
    this.#check(id);
    for(const name of ['opt','opt/sandbox-model']){
      const p=join(root,name);
      try{
        check(lstatSync(p).isDirectory() && realpathSync(p)===p &&
          (name==='opt'||readdirSync(p).length===0),'MODEL_MOUNT_UNSAFE');
      }catch(e){if(e.code!=='ENOENT')throw e;break;}
    }
    const capability=Object.freeze(Object.create(null));
    active.set(capability,{source:this.#path(id),containerId:rec.containerId,root,user:rec.user,deadline:Date.now()+2000});
    return capability;
  }
  release(rec){
    check(this.db.isTransaction && !rec.ready && ['stopped','failed'].includes(rec.state) &&
      this.db.prepare('DELETE FROM model_refs WHERE instance=? AND generation=? AND digest=?')
        .run(rec.containerId,rec.runtimeGeneration,rec.weights.digest).changes===1,'MODEL_CLEANUP_PENDING');
  }
}
