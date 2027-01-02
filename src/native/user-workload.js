// Optional single-user mode. This endpoint has no terminal methods, no TCP
// listener and no bridge to either the cluster API or external approvals.
import http from 'node:http';
import {runtimeVersion} from '../runtime-version.js';
import {hostname,release,cpus,totalmem} from 'node:os';
import { join } from 'node:path';
import { lstatSync,realpathSync,chmodSync } from 'node:fs';
import { randomUUID } from 'node:crypto';
import { standaloneVersion,privatePolicy,standalonePlan } from './standalone-plan.js';
import { requireAccess as check, digest } from './rootless-profile.js';

function socketPath(run){
  const st=lstatSync(run);
  check(st.isDirectory() && realpathSync(run)===run && st.uid===process.getuid() && !(st.mode&0o077),'PRIVATE_SOCKET_REQUIRED');
  return join(run,'private.sock');
}
function denied(code){return /^[A-Z][A-Z0-9_]{1,76}$/.test(code||'')?code:'PRIVATE_REQUEST_INVALID';}
const isUuid=s=>typeof s==='string' && /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(s);
const generation=s=>typeof s==='string' && /^[0-9a-f]{20}$/.test(s);
// Interactive access is never advertised on this private workload socket.
// An image shell never confers interactive access.
function localRecord(node,rec){
  if(!rec)return rec;
  return {...rec,daemonUid:rec.daemonUid??node.host.daemonUid,
    consoleCapabilities:{attachInit:false,execTty:false,shells:[]}};
}
function desktopProfile(policy,images){
  const allowed=Object.entries(images).filter(([digest,image])=>
    /^sha256:[0-9a-f]{64}$/.test(digest) && typeof image.reference==='string' &&
    /^[a-zA-Z0-9][a-zA-Z0-9._/:-]{0,383}(?:@sha256:[a-f0-9]{64})?$/.test(image.reference))
    .map(([digest,image])=>({digest,reference:image.reference}));
  return {schema:'sandbox.private-desktop/v1',catalog:allowed,projectId:policy.projectId,
    users:policy.users,maxCpu:policy.maxCpu,maxMemoryBytes:policy.maxMemoryBytes,
    maxPids:policy.maxPids,maxLeaseHours:policy.maxLeaseHours,maxRunning:policy.maxRunning};
}
export function privateOperations(node,settings){
  const policy=privatePolicy(settings);
  const tenantId='private-'+process.getuid();
  const {projectId}=policy;
  const operations=new Set(['capabilities','plan','run','status','inspect','list','stop','events']);
  if (policy.logMode==='volatile-stdout' && node.volatileLogs===true)operations.add('logs');
  const {db}=node;
  db.exec('CREATE TABLE IF NOT EXISTS private_events (event INTEGER PRIMARY KEY, at INTEGER NOT NULL, uid INTEGER NOT NULL, requestId TEXT, action TEXT, result TEXT, planDigest TEXT)');
  const log=db.prepare('INSERT INTO private_events(at,uid,requestId,action,result,planDigest) VALUES(?,?,?,?,?,?)');
  const own=v=>v && v.tenantId===tenantId && v.projectId===projectId && v.nodeId===node.nodeId;
  const list=db.prepare("SELECT id,body FROM instances WHERE json_extract(body,'$.tenantId')=? AND json_extract(body,'$.projectId')=? AND id>? ORDER BY id LIMIT 101");
  const active=db.prepare("SELECT COUNT(*) AS n FROM instances WHERE json_extract(body,'$.state') IN ('running','creating','stopping')");
  async function execute(action,b){
    check(operations.has(action) && b && typeof b==='object' && !Array.isArray(b),'PRIVATE_OPERATION_DENIED');
    if(action==='capabilities')return {...node.probe(),mode:'standalone',terminal:[],attachInit:false,
      runtimeVersion,hostInfo:{hostname:hostname(),os:process.platform,kernel:release(),
        cpuCount:cpus().length||null,memoryBytes:totalmem()||null},metrics:typeof node.sample==='function',
      operations:[...operations],desktop:desktopProfile(policy,node.images)};
    if(action==='list'){
      check(!b.after || generation(b.after),'BAD_CURSOR');
      const rows=list.all(tenantId,projectId,b.after||'');
      return {items:rows.slice(0,100).map(row=>{
        const rec=JSON.parse(row.body);
        check(own(rec),'PROJECT_DENIED');
        const {containerId,requestId,runtimeGeneration,state,expiresAt,imageDigest,user}=rec;
        let ready=false;
        try{ if(rec.ready)ready=node.inspectContainer(rec).ready; }catch{/* Unverified is never ready. */}
        return {containerId,requestId,runtimeGeneration,state,ready,expiresAt,imageDigest,user,
          name:rec.privateName,startedAt:rec.startedAt,cpu:rec.cpu,memoryBytes:rec.memoryBytes};
      }),next:rows.length>100?rows[99].id:null};
    }
    if(action==='events'){
      const {seconds=600}=b;
      check(Number.isInteger(seconds)&&seconds>=1&&seconds<=3600,'INVALID_WINDOW');
      // Only stored observations of this owner's project. A denied lookup gets
      // no event payload. Never claim a transition based on the requested state.
      const rows=db.prepare(`SELECT i.id,e.at,e.action,e.result FROM private_events e JOIN instances i
        ON e.requestId=json_extract(i.body,'$.requestId') AND e.planDigest=json_extract(i.body,'$.planDigest')
        WHERE e.uid=? AND e.at>=? AND e.action IN ('create','stop')
        AND json_extract(i.body,'$.tenantId')=? AND json_extract(i.body,'$.projectId')=? AND json_extract(i.body,'$.nodeId')=?
        ORDER BY e.event DESC LIMIT 501`).all(process.getuid(),Date.now()-seconds*1000,tenantId,projectId,node.nodeId);
      return {items:rows.slice(0,500).map(r=>({id:r.id,unix:Math.floor(r.at/1000),
        type:'container',action:r.action+'.'+r.result})),truncated:rows.length>500};
    }
    if(['inspect','stop','logs'].includes(action)){
      check(generation(b.containerId) && generation(b.runtimeGeneration),'TARGET_REFERENCE_REQUIRED');
      const result=db.prepare('SELECT body FROM instances WHERE id=?').get(b.containerId);
      const rec=result && JSON.parse(result.body);
      check(own(rec) && rec.runtimeGeneration===b.runtimeGeneration,'TARGET_CHANGED');
      if(action==='logs')return node.readLogs(rec,b.lines??100);
      if(action==='inspect' && b.sample===true){
        check(typeof node.sample==='function' && rec.state==='running','METRICS_NOT_AVAILABLE');
        return {containerId:rec.containerId,runtimeGeneration:rec.runtimeGeneration,metrics:node.sample(rec)};
      }
      if(action==='inspect')return localRecord(node,rec.state==='stopped' && rec.ready===false ?
        {...rec,process:undefined}:node.inspectContainer(rec));
      log.run(Date.now(),process.getuid(),rec.requestId,action,'requested',rec.planDigest);
      const response=await node.stopContainer(rec);
      log.run(Date.now(),process.getuid(),rec.requestId,action,'stopped',rec.planDigest);
      return response;
    }
    if(action==='status'){
      check(isUuid(b.requestId),'REQUEST_ID_REQUIRED');
      const rec=node.status(JSON.stringify([tenantId,projectId,b.requestId,1]));
      check(own(rec),'OPERATION_UNKNOWN');
      return localRecord(node,rec);
    }
    const plan=standalonePlan(b.intent,node.probe(),policy,node.images);
    if(action==='plan')return plan;
    check(isUuid(b.requestId) && b.planDigest===plan.planDigest,'REVIEW_PLAN_AGAIN');
    const operation=JSON.stringify([tenantId,projectId,b.requestId,1]);
    const previous=node.status(operation);
    if(previous){
      check(own(previous) && previous.planDigest===b.planDigest,'IDEMPOTENCY_CONFLICT');
      return localRecord(node,previous);
    }
    check(active.get().n<policy.maxRunning,'LOCAL_QUOTA_EXCEEDED');
    const {requestId,planDigest}=b;
    log.run(Date.now(),process.getuid(),requestId,'create','admitted',planDigest);
    // createContainer reserves the operation synchronously before its first await.
    const result=await node.createContainer({projectId,tenantId,requestId,planDigest,requestVersion:1,privateName:plan.name,
      traceId:randomUUID(),nodeId:node.nodeId,effectiveSubject:plan.effectiveSubject,
      revision:'rev-'+digest(operation+planDigest).slice(7,31),resource:plan.resource,
      expiresAt:Date.now()+plan.resource.leaseHours*3600000});
    log.run(Date.now(),process.getuid(),requestId,'create',result.state,planDigest);
    return localRecord(node,result);
  }
  return async (action,b)=>{
    try{return await execute(action,b);}
    catch(e){
      log.run(Date.now(),process.getuid(),isUuid(b?.requestId)?b.requestId:null,operations.has(action)?action:'unsupported',denied(e.code),null);
      throw e;
    }
  };
}
export function privateListener(node,settings){
  check(node.authorityMode==='standalone','INDEPENDENT_ROOT_REQUIRED');
  const path=socketPath(node.run);
  const execute=privateOperations(node,settings);
  const service=http.createServer(async(req,res)=>{
    const send=(status,payload)=>{
      res.writeHead(status,{'content-type':'application/json','cache-control':'no-store'});
      res.end(JSON.stringify({schema:standaloneVersion,...payload}));
    };
    try{
      check(req.method==='POST' && req.url==='/v1/private' && req.headers['content-type']==='application/json' &&
        !req.headers.origin && !req.headers.cookie && !req.headers.referer,'PRIVATE_OPERATION_DENIED');
      const parts=[];let n=0;
      for await(const chunk of req){n+=chunk.length;check(n<=65536,'FRAME_TOO_LARGE');parts.push(chunk);}
      const {schema,action,body}=JSON.parse(Buffer.concat(parts));
      check(schema===standaloneVersion,'UPGRADE_REQUIRED');
      send(200,{result:await execute(action,body)});
    }catch(e){send(403,{code:denied(e.code)});}
  });
  service.requestTimeout=6000;service.headersTimeout=5000;service.maxConnections=32;
  service.listen(path,()=>chmodSync(path,0o600));
  return service;
}

export async function privateRequest(settings,action,body={}){
  privatePolicy(settings);
  const path=socketPath(settings.run);
  const st=lstatSync(path);
  check(st.isSocket() && st.uid===process.getuid() && !(st.mode&0o077),'PRIVATE_SOCKET_REQUIRED');
  const bytes=JSON.stringify({schema:standaloneVersion,action,body});
  check(Buffer.byteLength(bytes)<=65536,'FRAME_TOO_LARGE');
  return new Promise((resolve,reject)=>{
    const req=http.request({socketPath:path,path:'/v1/private',method:'POST',agent:false,
      headers:{'content-type':'application/json'},signal:AbortSignal.timeout(60000)},res=>{
        let data='';
        res.setEncoding('utf8');res.on('error',reject);
        res.on('data',chunk=>{data+=chunk;if(data.length>1048576)res.destroy(new Error('RESPONSE_TOO_LARGE'));});
        res.on('end',()=>{
          try{
            const msg=JSON.parse(data);
            check(msg.schema===standaloneVersion,'UPGRADE_REQUIRED');
            check(res.statusCode===200 && msg.result,denied(msg.code));
            resolve(msg.result);
          }catch(e){reject(e);}
        });
      });
    req.on('error',reject);
    req.end(bytes);
  });
}
