// Local, pre-provisioned filesystems. Requests never supply a host path.
// Only the administrator can replace the manifest or its parent directories.
import {closeSync,constants,fstatSync,lstatSync,mkdirSync,openSync,readFileSync,
  readdirSync,realpathSync,statfsSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {account,digest,hostId,requireAccess as check} from './rootless-profile.js';

export const volumeVersion='sandbox.retained-volume/v1';
const permits=new WeakMap();
const validTag=x=>typeof x==='string' && /^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,100}$/.test(x);
const validHash=x=>typeof x==='string' && /^sha256:[a-f0-9]{64}$/.test(x);
const exact=(doc,fields)=>!!doc && typeof doc==='object' && Object.keys(doc).length===fields.length && fields.every(k=>Object.hasOwn(doc,k));
const volumeFields=['id','generation','nodeId','target','access','retention','capacityBytes'];
const bindingFields=['templateRef','imageDigest','service','user'];
const same=(a,b,fields)=>fields.every(k=>a[k]===b[k]);
function validVolume(v,nodeId){
  return exact(v,volumeFields) && validTag(v.id) && validTag(v.generation) && v.nodeId===nodeId &&
    v.target==='/data' && ['read-only','read-write'].includes(v.access) && v.retention==='retain' &&
    Number.isSafeInteger(v.capacityBytes) && v.capacityBytes>=16777216 && v.capacityBytes%4096===0;
}
function anchor(path){
  const attr=lstatSync(path);
  check(attr.isDirectory() && attr.uid===0 && !(attr.mode & 0o022),'VOLUME_PATH_UNTRUSTED');
  return attr;
}
export function mountIdentity(lines,path,mode){
  // Volume roots cannot contain whitespace, backslashes or escaped separators.
  const all=lines.trim().split('\n').map(x=>x.split(' '));
  const match=all.filter(x=>x[4]===path);
  check(match.length===1 && !all.some(x=>x[4]?.startsWith(path+'/')),'VOLUME_NOT_DEDICATED');
  const [entry]=match, flags=entry[5]?.split(',')??[];
  check(entry[3]==='/' && entry[6]==='-' && ['ext4','xfs'].includes(entry[7]) &&
    ['nosuid','nodev','noexec',mode==='read-only'?'ro':'rw'].every(x=>flags.includes(x)) &&
    all.filter(x=>x[2]===entry[2]).length===1 && /^\d+:\d+$/.test(entry[2]),'VOLUME_NOT_DEDICATED');
  return entry[2];
}
function marker(path,expected,dev){
  const fd=openSync(join(path,'.sandbox-volume.json'),constants.O_RDONLY|constants.O_NOFOLLOW|constants.O_NONBLOCK);
  try{
    const s=fstatSync(fd);
    check(s.dev===dev && s.isFile() && s.uid===0 && s.nlink===1 && !(s.mode&0o022) && s.size<=4096,
      'VOLUME_MARKER_INVALID');
    const bytes=readFileSync(fd);
    check(digest(bytes)===expected,'VOLUME_MARKER_CHANGED');
    return JSON.parse(bytes.toString('utf8'));
  }finally{closeSync(fd);}
}
function resolveBinding(setting,host,nodeId,state){
  const {mount,manifestDigest}=setting;
  check(validHash(manifestDigest) && typeof mount==='string' && /^\/(?:[a-zA-Z0-9._-]+\/)*[a-zA-Z0-9._-]+$/.test(mount) &&
    realpathSync(mount)===mount,'VOLUME_PATH_UNTRUSTED');
  for(let p=dirname(mount);;p=dirname(p)){anchor(p);if(p==='/')break;}
  const root=anchor(mount);
  const doc=marker(mount,manifestDigest,root.dev);
  check(exact(doc,['protocol','nodeId','state','tenantId','projectId',...bindingFields,'volume']) &&
    doc.protocol===volumeVersion && doc.state===state && doc.nodeId===nodeId && validVolume(doc.volume,nodeId) &&
    [doc.tenantId,doc.projectId,doc.service,doc.templateRef].every(validTag) && validHash(doc.imageDigest),
    'VOLUME_MARKER_INVALID');
  const spec=doc.volume;
  const key=mountIdentity(readFileSync('/proc/self/mountinfo','utf8'),mount,spec.access);
  const fs=statfsSync(mount,{bigint:true});
  check(fs.bsize*fs.blocks<=BigInt(spec.capacityBytes) && fs.blocks>0n,'VOLUME_LIMIT_UNVERIFIED');
  const source=join(mount,'data'),st=lstatSync(source,{bigint:true});
  const {uid,gid}=account(doc.user);
  check(st.dev===BigInt(root.dev) && st.isDirectory() && (st.mode&0o7777n)===0o700n &&
    Number(st.uid)===hostId(host.uidMappings,uid) && Number(st.gid)===hostId(host.gidMappings,gid),
    'VOLUME_MAPPING_CHANGED');
  const publicBinding=Object.fromEntries(bindingFields.map(k=>[k,doc[k]]));
  return {source,key,doc,manifestDigest,inode:String(st.ino),binding:{...publicBinding,volumes:[spec]}};
}

export function consumeVolumeMount(key,containerId,root,user){
  if(key===undefined)return [];
  const permit=permits.get(key);permits.delete(key);
  check(permit && permit.root===root && permit.containerId===containerId && permit.user===user &&
    permit.until>Date.now(),'VOLUME_PERMIT_REQUIRED');
  permit.recheck();
  return [{type:'bind',source:permit.source,destination:'/data',
    options:['bind',permit.readOnly?'ro':'rw','nodev','nosuid','noexec']}];
}

export class RetainedVolumes {
  constructor(db,settings,host,nodeId,state){
    check(settings?.protocol===volumeVersion && Array.isArray(settings.bindings) &&
      settings.bindings.length>0 && settings.bindings.length<=32 &&
      new Set(settings.bindings.map(s=>s.mount)).size===settings.bindings.length &&
      new Set(settings.bindings.map(s=>s.manifestDigest)).size===settings.bindings.length,'VOLUME_CONFIG_INVALID');
    this.load=entry=>resolveBinding(entry,host,nodeId,state);
    this.entries=settings.bindings;
    this.db=db;
    db.exec('CREATE TABLE IF NOT EXISTS retained_volumes(id TEXT PRIMARY KEY,instance TEXT UNIQUE NOT NULL,'+
      'generation TEXT NOT NULL,manifest TEXT UNIQUE NOT NULL,device TEXT UNIQUE NOT NULL,inode TEXT NOT NULL)');
  }
  probe(scope){
    const bindings=[];
    for(const spec of this.entries){
      try{
        const entry=this.load(spec),d=entry.doc;
        if(d.tenantId!==scope.tenantId || d.projectId!==scope.projectId)continue;
        const held=this.db.prepare('SELECT 1 FROM retained_volumes WHERE id=? OR manifest=? OR device=?')
          .get(d.volume.id,entry.manifestDigest,entry.key);
        bindings.push({...entry.binding,available:!held});
      }catch{/* Missing or changed storage never qualifies, even after node restart. */}
    }
    return {protocol:volumeVersion,bindings};
  }
  reserve(plan,rec){
    const {resource}=plan;
    check(plan.volumePolicy==='retain' && Array.isArray(resource.volumes) && resource.volumes.length===1 &&
      validVolume(resource.volumes[0],rec.nodeId),'VOLUME_PROFILE_UNSUPPORTED');
    const v=resource.volumes[0];
    const matches=[];
    for(const spec of this.entries){
      try{
        const entry=this.load(spec),d=entry.doc;
        if(d.tenantId===rec.tenantId && d.projectId===rec.projectId && same(resource,d,bindingFields) &&
          same(d.volume,v,volumeFields))matches.push(entry);
      }catch{/* Treat per-volume inspection failures as unavailable. */}
    }
    check(matches.length===1,'VOLUME_NOT_ADMITTED');
    const [entry]=matches;
    check(this.db.prepare('INSERT OR IGNORE INTO retained_volumes VALUES(?,?,?,?,?,?)')
      .run(v.id,rec.containerId,rec.runtimeGeneration,entry.manifestDigest,entry.key,entry.inode).changes===1,'VOLUME_BUSY');
    rec.volumes=[{...v}];
  }
  confirm(rec){
    const held=this.db.prepare('SELECT * FROM retained_volumes WHERE instance=? AND generation=?')
      .get(rec.containerId,rec.runtimeGeneration);
    const spec=held && this.entries.find(x=>x.manifestDigest===held.manifest);
    check(spec,'VOLUME_OWNERSHIP_UNKNOWN');
    const entry=this.load(spec);
    check(held.id===entry.doc.volume.id && entry.inode===held.inode && entry.key===held.device &&
      same(entry.doc.volume,rec.volumes[0],volumeFields),'VOLUME_CHANGED');
    return entry;
  }
  bind(rec,root){
    const entry=this.confirm(rec),dest=join(root,'data');
    try{mkdirSync(dest,{mode:0o755});}catch(e){if(e.code!=='EEXIST')throw e;}
    check(realpathSync(dest)===dest && lstatSync(dest).isDirectory() && readdirSync(dest).length===0,
      'VOLUME_TARGET_UNSAFE');
    const key=Object.freeze({});
    permits.set(key,{root,user:rec.user,containerId:rec.containerId,source:entry.source,
      recheck:()=>this.confirm(rec),readOnly:entry.doc.volume.access==='read-only',until:Date.now()+5000});
    return key;
  }
  release(rec){
    this.confirm(rec);
    check(this.db.prepare('DELETE FROM retained_volumes WHERE instance=? AND generation=?')
      .run(rec.containerId,rec.runtimeGeneration).changes===1,'VOLUME_OWNERSHIP_UNKNOWN');
    // Structural retention is not a backup receipt or a filesystem checkpoint.
    return {protocol:volumeVersion,disposition:'retained',volumes:rec.volumes,
      containerId:rec.containerId,runtimeGeneration:rec.runtimeGeneration,planDigest:rec.planDigest,verifiedAt:Date.now()};
  }
}
