import { mkdirSync, lstatSync, existsSync, writeFileSync, renameSync, unlinkSync, readdirSync, readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { homedir } from 'node:os';
import { randomUUID } from 'node:crypto';
import { check, id, unpack, digest, codes, fields } from './manifest.js';
import {atomic,exclusive} from './supervisor.js';
import { isolationRequested } from '../wasm/isolated-linux.js';
import { invoke,invokeBatch,invokeFleet,batchReceipt } from './runner.js';
import { eventQuery, readEvents } from '../container-query.js';

const now=()=>new Date().toISOString();
const info=v=>v.record.manifest;
const spec=v=>info(v).spec;
const short=v=>info(v).metadata.version;
const active=p=>p.versions.find(v=>short(v)===p.active);
const history=(p,action,target)=>{p.revision=randomUUID();p.updatedAt=now();p.history=[...p.history.slice(-127),{at:p.updatedAt,action,target,version:p.active}];};
const recent=(list,x)=>[...list.slice(-127),x];
const rootPath=()=>resolve(process.env.SANDBOX_PLUGIN_HOME || join(homedir(),'.sandbox','plugins-v1'));
export const scope=(root=process.env.SANDBOX_NATIVE_ROOT ?? (process.platform==='win32'?'C:\\ProgramData\\Sandbox':'/var/lib/sandbox'))=> digest(resolve(root));
function privatePath(path){
  const st=lstatSync(path);
  check(!st.isSymbolicLink() && (process.platform==='win32' || (st.uid===process.getuid() && !(st.mode&0o077))),'Private owner-only plugin storage required');
}
export function changePlan(current,record,key){
  unpack(record,key);
  const v=active(current),before=spec(v),next=record.manifest.spec;
  check(current.name===record.manifest.metadata.name,'Update identity mismatch');
  const diff=(a,b)=>a.filter(value=>!b.includes(value));
  const grants=diff(next.permissions.hostFunctions,before.permissions.hostFunctions);
  const triggers=diff(next.triggers,before.triggers);
  const limits=['timeout','memory','maxConcurrency'].filter(k=>parseInt(next.resources[k])>parseInt(before.resources[k]));
  if(next.intervalSeconds<before.intervalSeconds)limits.push('intervalSeconds');
  if(next.execution.maxRetries>before.execution.maxRetries)limits.push('maxRetries');
  const removedPermissions=diff(before.permissions.hostFunctions,next.permissions.hostFunctions);
  const removedTriggers=diff(before.triggers,next.triggers);
  const expanded=!!(grants.length||triggers.length||limits.length);
  const identityChanged=v.key!==key,typeChanged=before.type!==next.type;
  const blockers=[];
  if(current.fleet)blockers.push('CENTRAL_APPROVAL_REQUIRED');
  if(identityChanged||typeChanged||v.isolated)blockers.push('TRUST_OR_TYPE_CHANGED');
  if(current.targets.length&&removedTriggers.includes('container.beforeStart'))blockers.push('ATTACHED_POLICY_REMOVAL');
  if(current.enabled&&expanded)blockers.push('DISABLE_BEFORE_EXPANSION');
  if(current.enabled&&(removedPermissions.length||grants.length))blockers.push('EXACT_GRANTS_REQUIRED');
  if(current.versions.some(item=>short(item)===record.manifest.metadata.version))blockers.push('VERSION_EXISTS');
  if(current.versions.length>=8)blockers.push('VERSION_LIMIT');
  return {name:current.name,from:current.active,to:record.manifest.metadata.version,hash:record.hash,
    signed:!!key,identityChanged,typeChanged,addedPermissions:grants,removedPermissions,
    addedTriggers:triggers,removedTriggers,increasedLimits:limits,expanded,blockers,
    reviewDigest:reviewDigest(current,record,key),selfTest:'not-run'};
}
export function pipeline(doc){
  fields(doc,['apiVersion','kind','metadata','spec']);fields(doc.metadata,['name'],['version']);
  fields(doc.spec,['plugins','trigger']);
  id(doc.metadata.name);
  const {trigger,plugins}=doc.spec;
  check(doc.apiVersion==='sandbox/v1' && doc.kind==='PluginPipeline' && typeof trigger==='string' &&
    Object.hasOwn(codes,trigger) && codes[trigger]<8 && Array.isArray(plugins) && plugins.length>0 &&
    plugins.length<=256 && (doc.metadata.version===undefined || /^\d+\.\d+\.\d+$/.test(doc.metadata.version)),'Invalid observation pipeline');
  const ranks=new Map();
  for(const p of plugins){
    fields(p,['name','priority']);
    check(!ranks.has(id(p.name)) && Number.isInteger(p.priority) && p.priority>=0 && p.priority<=999,'Invalid or duplicate pipeline step');
    ranks.set(p.name,p.priority);
  }
  return {trigger,ranks};
}
function support(p,grants,v){
  const f=spec(v).permissions.hostFunctions;
  check(f.length===grants.length && f.every(k=>grants.includes(k)),'Grant exactly: '+f.join(','));
  const result=invoke(v,grants);
  check(result.ok,'Self-test failed: '+result.reason);
}
function binding(target,anchor){
  eventQuery(target);
  return {target,anchor,cursor:0,hash:null,streak:0,quarantined:false,count:0,errors:0,logs:[]};
}
const samples=t=>t.logs.map(x=>x.elapsedMs).sort((a,b)=>a-b);
// Pending is a lower bound on unread journal records for this binding.
// The validated lookahead is counted once and is never used as a cursor.
export function flowSnapshot(t,at=Date.now()){
  const flow=t.flow??{pendingAtLeast:0,partialBatches:0,fullPages:0};
  const ts=Date.parse(flow.oldestPendingAt);
  return {...flow,oldestPendingMs:Number.isFinite(ts)?Math.max(0,at-ts):null};
}
function measure(t,page,previous){
  const flow=t.flow??={pendingAtLeast:0,partialBatches:0,fullPages:0};
  const unread=page.events.filter(item=>item.sequence>t.cursor);
  const pending=unread.length+Number(page.hasMore);
  const oldest=unread[0]?.occurredAt??page.nextPendingAt??null;
  const moved=t.cursor>previous;
  const changed=moved||flow.pendingAtLeast!==pending||flow.oldestPendingAt!==oldest;
  flow.pendingAtLeast=pending;flow.oldestPendingAt=oldest;
  if(pending)t.ahead={sequence:page.nextAfter+Number(page.hasMore),hash:page.nextPendingHash??page.nextHash};
  else delete t.ahead;
  if(moved){
    const first=page.events[0];
    if(first&&Number.isFinite(Date.parse(first.occurredAt)))flow.lastPageWaitMs=Math.max(0,Date.now()-Date.parse(first.occurredAt));
    if(page.hasMore)flow.fullPages++;
  }
  return changed;
}
function notePartial(t,receipt,batch,expected,sequence){
  const flow=t.flow??={pendingAtLeast:0,partialBatches:0,fullPages:0};
  flow.partialBatches++;
  const last=batch.at(-1);
  const code=receipt.defer??(last.limit==='fuel'?'FUEL_LIMIT':
    ['timeout','watchdog'].includes(last.reason)?'TIMEOUT':
    last.reason==='trap'?'WASM_TRAP':last.reason==='rejected'?'PLUGIN_REJECTED':'EXECUTION_FAILED');
  flow.lastPartial={at:now(),code,sequence,expected,returned:batch.length,accepted:receipt.accepted,
    elapsedMs:Number.isFinite(last?.elapsedMs)?last.elapsedMs:null};
}
export function stats(t){
  const s=samples(t), pct=q=>s[Math.ceil(q*s.length)-1]??null;
  return {container:t.target,scope:t.anchor,count:t.count,errors:t.errors,last:t.logs.at(-1)?.at??null,
    quarantined:t.quarantined,sequence:t.cursor,samples:s.length,
    ...(t.deferred?{deferred:t.deferred}:{}),
    ...(Number.isSafeInteger(t.cursor)?{flow:flowSnapshot(t)}:{}),
    meanMs:s.length?+(s.reduce((a,b)=>a+b,0)/s.length).toFixed(3):null,p95Ms:pct(.95),p99Ms:pct(.99)};
}
export function summary(p,verify=false){
  const v=active(p),m=info(v), byTarget=p.targets.map(stats);
  if(verify)unpack(v.record,v.key);
  return {id:p.name,...m.metadata,hash:v.record.hash,signature:v.key?'verified':'unsigned',
    installedAt:p.installedAt,updatedAt:p.updatedAt,abi:m.spec.abiVersion,runtime:(v.isolated||isolationRequested()||process.platform==='win32')?"wasmtime-isolated":process.versions.v8,
    permissions:m.spec.permissions.hostFunctions,granted:p.grants,resources:m.spec.resources,triggers:m.spec.triggers,
    enabled:p.enabled,state:!p.enabled?(p.grants===null?'Installed':'Disabled'):
    (p.timer?.quarantined||p.targets.some(t=>t.quarantined))?'Quarantined':(p.timer?.streak||p.targets.some(t=>t.streak||t.deferred))?'Failed':'Ready',
    timer:p.timer?{count:p.timer.count,errors:p.timer.errors,next:p.timer.next,quarantined:p.timer.quarantined,last:p.timer.logs.at(-1)}:null,
    targets:byTarget,versions:p.versions.map(short)};
}
// Re-open the timer only after a verified activation. Never discard its audit trail.
export function resetTimer(p) {
  const t=p.timer;
  if(!t)return;
  const interval=spec(active(p)).intervalSeconds;
  const last=Date.parse(t.logs.at(-1)?.at);
  if(interval&&Number.isFinite(last))t.next=last+interval*1000;
  t.streak=0;t.quarantined=false;
}
// Only controlled categories can cross the local registry or RPC boundary.
function stoppedReason(err) {
  if(err?.code==='WASM_ISOLATION_REQUIRED')return 'isolation unavailable';
  switch(err?.message){
    case 'Managed plugin requires isolation':
    case 'Managed plugin requires the Linux isolation profile':
    case 'Windows worker containment incomplete':return 'isolation unavailable';
    case 'Explicit matching grants required':return 'permission denied';
    case 'Signed bundle and pinned public key required':
    case 'Signature verification failed':return 'invalid signature';
    case 'Module digest mismatch':return 'digest mismatch';
    case 'Isolated Windows plugin worker unavailable':
    case 'Invalid Windows worker response':
    case 'Invalid worker reply':return 'worker unavailable';
    default:return 'verification failed';
  }
}
function eventFailure(err,dispatched=false){
  const reason=stoppedReason(err);
  if(reason==='isolation unavailable')return {deferred:'ISOLATION_UNAVAILABLE'};
  if(dispatched||reason==='worker unavailable')return {deferred:'WORKER_UNAVAILABLE'};
  return {rejection:{ok:false,reason,elapsedMs:0,output:[],blocked:true}};
}
function defer(t,code,sequence){
  if(t.deferred?.code===code&&t.deferred.sequence===sequence)return false;
  t.deferred={code,sequence,at:now()};return true;
}
function deliver(p,t,event,first) {
  const v=active(p), s=spec(v);
  let r,attempts=0;
  do {
    attempts++;
    try {
      check(!v.isolated||isolationRequested(),'Managed plugin requires isolation');
      r=attempts===1 && first ? first : invoke(v,p.grants,event);
    } catch(err) {
      // Do not expose host paths, arguments or untrusted exception strings.
      r={ok:false,reason:stoppedReason(err),elapsedMs:0,output:[]};break;
    }
  }while(!r.ok && !r.blocked && attempts<=s.execution.maxRetries);
  t.count++; t.errors+=Number(!r.ok);
  t.streak=r.ok?0:t.streak+1;
  if(t.streak>=3)t.quarantined=true;
  const log={at:now(),version:p.active,event:event.type,sequence:event.sequence,attempts,...r};
  t.logs=recent(t.logs,log);
  return {plugin:p.name,target:t.target,...log};
}

// Delivery can advance while a candidate compiles. Exclude delivery counters
// and cursors from the stamp, then switch on the latest record under its lock.
function controlStamp(p){
  return digest(JSON.stringify([p.name,p.installedAt,p.revision,p.updatedAt,p.active,p.previous,p.enabled,p.enabledAt,
    p.fleet,p.grants,p.versions,p.targets.map(t=>[t.target,t.anchor])]));
}
// Optimistic review token only. It confers no rights, skips no checks and
// includes manifest-only edits even if the module digest is unchanged.
function reviewDigest(p,record,key){
  return digest(JSON.stringify(['sandbox.plugin-review/v1',controlStamp(p),record,key]));
}
function checkReplacement(p,next){
  const old=active(p),before=spec(old),after=spec(next);
  check(info(next).metadata.name===p.name && old.key===next.key && before.type===after.type &&
    before.abiVersion===after.abiVersion && !!old.isolated===!!next.isolated,'Trust or plugin type change denied');
  check(!p.targets.length || !before.triggers.includes('container.beforeStart') ||
    after.triggers.includes('container.beforeStart'),'Detach before removing admission policy');
  if(p.enabled)check(!(after.intervalSeconds<before.intervalSeconds) &&
    after.triggers.every(t=>before.triggers.includes(t)) &&
    after.execution.maxRetries<=before.execution.maxRetries &&
    ['timeout','memory','maxConcurrency'].every(k=>parseInt(after.resources[k])<=parseInt(before.resources[k])),
    'Disable before expanding triggers or limits');
}
function activate(p,version){
  if(version!==p.active){p.previous=p.active;p.active=version;}
  for(const t of p.targets){t.streak=0;t.quarantined=false;}
  resetTimer(p);
}
function unchanged(p,entry){
  return p.revision===entry.revision && p.active===entry.active && p.updatedAt===entry.updatedAt;
}

export class Registry {
  constructor(dir=rootPath()){this.dir=dir;}
  file(name){return join(this.dir,'plugin-'+id(name)+'.json');}
  names(){
    if(!existsSync(this.dir))return [];
    privatePath(this.dir);
    return readdirSync(this.dir).filter(n=>/^plugin-[a-z0-9-]+\.json$/.test(n)).map(n=>n.slice(7,-5)).sort();
  }
  get(name){
    privatePath(this.dir);const path=this.file(name);privatePath(path);
    const p=JSON.parse(readFileSync(path,'utf8'));
    check(p.name===name && active(p),'Corrupt registry');
    return p;
  }
  list(target,anchor,onInvalid){
    const rows=[];
    for(const name of this.names()){
      try{
        const p=this.get(name);
        if(!target||p.targets.some(t=>t.target===target&&(!anchor||t.anchor===anchor)))rows.push(summary(p,!onInvalid));
      }catch(error){if(!onInvalid)throw error;onInvalid(name);}
    }
    return rows;
  }
  // Single writer per plugin. Readers see the last complete version until atomic rename.
  acquire(name,nonblocking=false){
    const path=this.file(name),lock=path+'.lock',tmp=path+'.'+randomUUID();
    mkdirSync(this.dir,{mode:0o700,recursive:true}); privatePath(this.dir);
    const guarded=process.platform==='linux'&&isolationRequested();
    const release=guarded?exclusive(path+'.guard',nonblocking):()=>unlinkSync(lock);
    if(!guarded)writeFileSync(lock,String(process.pid),{mode:0o600,flag:'wx'});
    try{
      check(!guarded||!existsSync(lock),'Existing legacy lock requires inspection');
      const current=existsSync(path)?this.get(name):null;
      if(!current)check(this.names().length<256,'Local plugin quota reached');
      return {current,commit(p){
        if(p===null){unlinkSync(path);return {removed:name};}
        if(!p)return;
        if(guarded)atomic(path,p);
        else{
          writeFileSync(tmp,JSON.stringify(p),{mode:0o600,flag:'wx',flush:true});
          renameSync(tmp,path);
        }
        return summary(p);
      },release(){try{if(existsSync(tmp))unlinkSync(tmp);}finally{release();}}};
    }catch(e){release();throw e;}
  }
  edit(name,fn){
    const tx=this.acquire(name);
    try{return tx.commit(fn(tx.current));}finally{tx.release();}
  }
  #replace(name,prepare){
    const current=this.get(name);
    check(!current.fleet,'Central approval required');
    const expected=controlStamp(current);
    // Self-test before taking the writer lock. Do not publish a stale result.
    const apply=prepare(current);
    return this.edit(name,p=>{
      check(p&&!p.fleet&&controlStamp(p)===expected,'Plugin changed during validation. Retry the operation.');
      apply(p);
      return p;
    });
  }
  install(record,key=null,update=false,stage=false,ifPlan=undefined){
    record=structuredClone(record);
    unpack(record,key);
    const v={record,key},name=id(info(v).metadata.name),version=short(v);
    check(ifPlan===undefined||update,'Plan digest requires an update');
    if(update)return this.#replace(name,current=>{
      check(ifPlan===undefined||ifPlan===reviewDigest(current,record,key),'Plan changed. Review the update again.');
      check(!current.versions.some(x=>short(x)===version) && current.versions.length<8,'Duplicate version or version limit reached');
      checkReplacement(current,v);
      if(current.enabled)support(current,current.grants,v);
      return p=>{
        p.versions.push(v);
        if(!stage){
          if(!p.enabled)p.grants=null;
          activate(p,version);
        }
        history(p,stage?'stage':'update',version);
      };
    });
    return this.edit(name,current=>{
      check(!current?.fleet,'Central approval required');
      check(!current&&!stage,'Use install for new names and update for existing names');
      const p={name,versions:[v],active:version,installedAt:now(),enabled:false,history:[],grants:null,targets:[]};
      history(p,'install',version);return p;
    });
  }
  change(name,op,{grants,version,target,anchor=scope(),cursor}={}){
    if(['enable','rollback','reload','update'].includes(op))return this.#replace(name,current=>{
      const chosen=op==='enable'?current.active:version??(op==='rollback'?current.previous:op==='reload'?current.active:undefined);
      const next=current.versions.find(x=>short(x)===chosen);check(next,'Version not found');
      checkReplacement(current,next);
      if(grants&&op!=='enable')check(!current.enabled,'Disable before changing grants');
      const checked=structuredClone(grants??current.grants??[]);
      support(current,checked,next);
      return p=>{
        if(op==='enable'){
          if(!p.enabled)p.enabledAt=now();
          p.enabled=true;p.grants=checked;
        }else{
          if(!p.enabled)p.grants=checked;
          activate(p,chosen);
        }
        history(p,op,target);
      };
    });
    return this.edit(name,p=>{
      check(p,'Plugin not installed');
      check(!p.fleet||['attach','detach','disable'].includes(op),'Central approval required');
      const matches=t=>t.target===target && t.anchor===anchor;
      if(op==='disable')p.enabled=false;
      else if(op==='remove'){
        check(!p.enabled && !p.targets.length,'Disable and detach before removal');return null;
      }else if(op==='attach'){
        check(cursor && p.targets.length<64 && !p.targets.some(matches),'Already attached or limit reached');
        p.targets.push({...binding(target,anchor),cursor:cursor.nextAfter,hash:cursor.nextHash});
      }else if(op==='detach'){
        check(p.targets.some(matches),'Not attached');p.targets=p.targets.filter(t=>!matches(t));
      }else throw Error('Unknown lifecycle action');
      history(p,op,target);return p;
    });
  }
  export(name,version){
    const p=this.get(name),v=p.versions.find(x=>short(x)===(version??p.active));
    check(v,'Version not found');unpack(v.record,v.key);return v.record;
  }
  ordered(target,anchor,policy,onInvalid){
    const entries=[];
    for(const name of this.names()){
      try{
        const p=this.get(name);
        if((spec(active(p)).type==='policy')===policy&&p.targets.some(t=>t.target===target&&t.anchor===anchor))entries.push(p);
      }catch(error){
        // Missing policy evidence must never grant admission.
        if(policy||!onInvalid)throw error;
        onInvalid(name);
      }
    }
    return entries.sort((a,b)=>(spec(active(a)).priority??100)-(spec(active(b)).priority??100)||a.name.localeCompare(b.name));
  }
  gate(target,event,anchor=scope()){
    const logs=[];
    for(const entry of this.ordered(target,anchor,true)){
      this.edit(entry.name,p=>{
        const t=p.targets.find(x=>x.target===target && x.anchor===anchor);
        check(unchanged(p,entry),'Policy changed during admission');
        if(!spec(active(p)).triggers.includes(event.type)){
          const v=active(p);unpack(v.record,v.key);return;
        }
        check(t && p.enabled && !t.quarantined,'Attached policy unavailable');
        logs.push(deliver(p,t,event));return p;
      });
      check(logs.at(-1)?.ok!==false,'Denied by policy '+entry.name);
    }
    return logs;
  }
  tick(name,clock=Date.now()){
    let result;
    this.edit(name,p=>{
      const v=active(p),s=spec(v);
      if(!p.enabled||!s.triggers.includes('schedule.tick')||p.timer?.quarantined||p.timer?.next>clock)return;
      const t=p.timer??={target:'schedule',count:0,errors:0,streak:0,logs:[],quarantined:false};
      const event={type:'schedule.tick',sequence:t.count+1};
      result=deliver(p,t,event);
      // Coalesce downtime. The outcome and next deadline are one atomic record.
      t.next=clock+s.intervalSeconds*1000;
      return p;
    });
    return result;
  }
  async attach(name,target,client,context,anchor=scope()){
    const {container}=await client.inspectContainer({context:context(),containerId:target});
    check(container && container.state!=='deleted','Container unavailable');
    let page;
    do{
      page=await readEvents(client,context(),{...eventQuery(target,String(page?.nextAfter??0),'256'),afterHash:page?.nextHash});
    }while(page.hasMore);
    return this.change(name,'attach',{target,anchor,cursor:page});
  }
  async drain(target,client,context,anchor=scope(),pipe=null,observer=null){
    const logs=[], errors=[], pages=new Map();
    let snapshot,container;
    const entries=this.ordered(target,anchor,false,plugin=>errors.push({plugin,reason:'REGISTRY_INVALID'}));
    if(pipe){
      const rank=p=>pipe.ranks.get(p.name)??1000;
      for(const name of pipe.ranks.keys())check(entries.some(p=>p.name===name &&
        spec(active(p)).triggers.includes(pipe.trigger)),'Attach a compatible plugin first: '+name);
      entries.sort((a,b)=>rank(a)-rank(b));
    }
    const ready=[];
    for(const entry of entries){
      try{
        const prev=entry.targets.find(t=>t.target===target && t.anchor===anchor);
        observer?.pulse?.();
        const q={...eventQuery(target,String(prev.cursor),'16'),classifyRestart:true,includeEventHash:true,afterHash:prev.hash};
        const cursor=JSON.stringify(q);
        if(!pages.has(cursor))pages.set(cursor,readEvents(client,context(),q));
        const page=await pages.get(cursor);
        // Once a tail has been verified, a shorter or rewritten chain is not an idle poll.
        if(prev.ahead){
          const hash=page.events.find(x=>x.sequence===prev.ahead.sequence)?.cursorHash??
            (page.hasMore&&page.nextAfter+1===prev.ahead.sequence?page.nextPendingHash:undefined);
          if(!hash||hash!==prev.ahead.hash)throw Object.assign(Error('Event history changed'),{code:'EVENT_HISTORY_INVALID'});
        }
        if(!page.events.length&&!prev.deferred)continue;
        const req=spec(active(entry)).permissions.hostFunctions;
        if(entry.enabled && !prev.quarantined && req.includes('metrics.read') && !snapshot){
          try{snapshot=(await client.stats({context:context(),containerId:target})).snapshot;}catch{snapshot={};}
        }
        if(entry.enabled && !prev.quarantined && req.includes('workload.info') && !container){
          try{container=(await client.inspectContainer({context:context(),containerId:target})).container;}catch{container={};}
        }
        ready.push({entry,prev,page});
      }catch(err){
        const reason=err?.code==='EVENT_HISTORY_INVALID'?'EVENT_HISTORY_INVALID':'EVENT_READ_FAILED';
        errors.push({plugin:entry.name,reason});
        const prev=entry.targets.find(t=>t.target===target&&t.anchor===anchor);
        if(prev?.flow)observer?.flow?.(prev.flow,prev.quarantined,true);
        if(!prev||prev.deferred?.code===reason)continue;
        try{
          this.edit(entry.name,p=>{
            const t=p.targets.find(x=>x.target===target&&x.anchor===anchor);
            if(t&&t.cursor===prev.cursor&&t.hash===prev.hash&&unchanged(p,entry)&&
              t.ahead?.hash===prev.ahead?.hash&&t.deferred?.at===prev.deferred?.at&&
              defer(t,reason,t.cursor+1))return p;
          });
        }catch{errors.push({plugin:entry.name,reason:'REGISTRY_BUSY'});}
      }
    }
    // Acquire no registry locks while reading the journal or inspecting the workload.
    // Keep each lock from revalidation through the cursor commit.
    for(let offset=0;offset<ready.length;){
      const queue=[],locks=[];
      try{
        const chunk=ready.slice(offset,offset+(isolationRequested()?(observer?8:100):1));
        offset+=chunk.length;
        for(const {entry,prev,page} of chunk){
          try{
            const tx=this.acquire(entry.name,true);locks.push(tx);
            const p=tx.current;
            const t=p.targets.find(x=>x.target===target && x.anchor===anchor);
            if(!t || t.hash!==prev.hash || t.cursor!==prev.cursor || !unchanged(p,entry)||
                t.ahead?.hash!==prev.ahead?.hash||t.deferred?.at!==prev.deferred?.at)continue;
            const pending=[];
            for(const item of page.events){
              if(!p.enabled || t.quarantined || Date.parse(item.occurredAt)<Date.parse(p.enabledAt))continue;
              const type=item.restart?'container.restart':({created:'container.create',running:'container.start',restarting:'container.restart',exited:'container.exit',
                stopped:'container.stop',failed:'container.failure',deleted:'container.delete'})[item.to];
              if(!type || item.to===item.from || !spec(active(p)).triggers.includes(type))continue;
              const mem=snapshot?.memory?.currentBytes;
              pending.push({type,sequence:item.sequence,cursorHash:item.cursorHash,running:Number(item.to==='running'),
                allocMiB:container?.resources?.memoryMiB,readOnly:container?.security?.readOnlyRootFilesystem===true?1:undefined,
                memoryMiB:mem===undefined?undefined:Math.floor(mem/1048576),cpuMillis:Math.floor(snapshot?.cpu?.usageUsec/1000),
                pids:snapshot?.pids?.current});
            }
            const probe=t.deferred?.code?.startsWith('BATCH_')||t.deferred?.code==='WORKER_UNAVAILABLE';
            const size=probe?1:Math.max(1,Math.floor(2000/parseInt(spec(active(p)).resources.timeout)));
            queue.push({tx,p,t,page,pending,size,prev});
          }catch{errors.push({plugin:entry.name,reason:'REGISTRY_BUSY'});}
        }
        if(isolationRequested()){
          const batch=queue.filter(x=>x.pending.length);
          if(batch.length){
            const out=invokeFleet(batch.map(({p,pending,size})=>({
              version:active(p),grants:p.grants,events:pending.slice(0,size)
            })),{onFailure:(i,error,sent)=>Object.assign(batch[i],eventFailure(error,sent))});
            batch.forEach((item,i)=>{item.results=out[i];});
          }
        }
        for(const item of queue){
          observer?.pulse?.();
          const {tx,p,t,page,pending,size}=item;
          try{
            let {results:batch,deferred,rejection}=item;
            const accepted=[];
            const priorDeferred=t.deferred;
            while(pending.length&&!t.quarantined&&!deferred){
              if(!batch&&!rejection){
                try{batch=invokeBatch(active(p),p.grants,pending.slice(0,size));}
                catch(err){
                  ({deferred,rejection}=eventFailure(err));
                  if(deferred)break;
                }
              }
              const expected=Math.min(pending.length,size);
              const receipt=batch?batchReceipt(batch,expected):null;
              if(receipt){
                if(receipt.defer||batch.length!==expected)notePartial(t,receipt,batch,expected,pending[0].sequence);
                deferred=receipt.defer;
              }
              for(const first of receipt?batch.slice(0,receipt.accepted):[rejection]){
                const event=pending.shift();
                accepted.push(deliver(p,t,event,first));
                t.cursor=event.sequence;t.hash=event.cursorHash;
                if(t.quarantined)break;
              }
              batch=undefined;
              if(observer)break;
            }
            if(deferred){
              errors.push({plugin:p.name,reason:deferred});
              defer(t,deferred,pending[0].sequence);
            }else{
              delete t.deferred;
              // Never cross a suspended binding's first unprocessed event.
              if(!pending.length&&(!p.enabled||!t.quarantined)){
                t.cursor=page.nextAfter;t.hash=page.nextHash;
              }
            }
            const changed=measure(t,page,item.prev.cursor);
            if(changed||priorDeferred!==t.deferred||accepted.length){
              tx.commit(p);logs.push(...accepted);
            }
            observer?.flow?.(t.flow,t.quarantined,!!t.deferred);
          }catch{errors.push({plugin:p.name,reason:'EVENT_COMMIT_FAILED'});}
        }
      }finally{for(const tx of locks)tx.release();}
    }
    return {logs,errors};
  }
}

export function evaluatePlan(name,plan){
  const registry=new Registry(), p=registry.get(name),v=active(p);
  check(p.enabled && spec(v).type==='policy' && spec(v).triggers.includes('deployment.validate'),'Active signed deployment policy required');
  const value=/^([1-9][0-9]*)(MiB?|GiB?|[mg])$/i.exec(plan.resources?.memory??'128MiB');
  const allocMiB=value ? Number(value[1])*(value[2].toUpperCase().startsWith('G')?1024:1) : undefined;
  check(Number.isSafeInteger(allocMiB)&&allocMiB>0&&allocMiB<=2147483647,'Unrepresentable policy memory limit');
  const r=invoke(v,p.grants,{type:'deployment.validate',allocMiB});
  check(r.ok,'Deployment policy denied: '+name);
  return {name,version:p.active,hash:v.record.hash,decision:'allow'};
}
