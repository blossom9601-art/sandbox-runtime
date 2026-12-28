// Stackliner never supplies trust anchors, executable paths, shell fragments or private keys.
import { createPublicKey,verify,randomUUID } from 'node:crypto';
import { readFileSync, lstatSync, existsSync, realpathSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { check,fields,digest,id,unpack } from './manifest.js';
import {atomic,exclusive,readPulse} from './supervisor.js';
import {fingerprint,rotateTrust,fleetPolicyId,checkPlanPolicy} from './fleet-trust.js';
import { Registry, changePlan, resetTimer } from './registry.js';
import { invoke } from './runner.js';

const hashPackage=record=>digest(JSON.stringify(record));
const active=p=>p?.versions.find(v=>v.record.manifest.metadata.version===p.active);
const keyBody=k=>createPublicKey(k).export({format:'der',type:'spki'});
function checkWindow(plan,clock){
  check(Number.isSafeInteger(plan.issued)&&Number.isSafeInteger(plan.expires)&&plan.expires>plan.issued&&
    plan.expires-plan.issued<=3600000&&plan.issued<=clock+30000&&clock<plan.expires,'Approval expired or not yet valid');
}
export function authorize(envelope,trust,clock=Date.now()){
  fields(envelope,['plan','record','approval']);
  const {plan,record,approval}=envelope;
  fields(plan,['schema','fleet','nodes','action','name','version','packageDigest','previous',
    'grants','issued','expires','id','failurePolicy'],['policyId']);
  id(plan.name);id(plan.fleet);
  check(plan.schema==='stackliner.plugins/v1' && plan.fleet===trust.fleet &&
    plan.failurePolicy==='reverse-applied' && typeof plan.id==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/.test(plan.id),'Invalid fleet policy');
  check(Array.isArray(plan.nodes)&&plan.nodes.length>=1&&plan.nodes.length<=64&&
    plan.nodes.every(n=>id(n)&&trust.members.includes(n))&&new Set(plan.nodes).size===plan.nodes.length&&
    plan.nodes.includes(trust.node),'Node not authorized');
  checkWindow(plan,clock);
  const operator=createPublicKey(trust.approver);
  check(operator.asymmetricKeyType==='ed25519'&&!keyBody(trust.approver).equals(keyBody(trust.publisher)),
    'Independent approver required');
  check(typeof approval==='string' && approval.length===88 &&
    verify(null,Buffer.from(JSON.stringify(plan)),operator,Buffer.from(approval,'base64')),'Approval refused');
  check(['deploy','rollback'].includes(plan.action)&&
    ((plan.previous===null&&plan.action==='deploy')||/^sha256:[a-f0-9]{64}$/.test(plan.previous))&&
    hashPackage(record)===plan.packageDigest,'Package mismatch');
  unpack(record,trust.publisher);
  const {metadata,spec}=record.manifest;
  check(metadata.name===plan.name && metadata.version===plan.version && spec.security.requireSignature &&
    JSON.stringify(plan.grants)===JSON.stringify(spec.permissions.hostFunctions) &&
    plan.grants.every(g=>trust.grants.includes(g)),'Plugin permission policy denied');
  checkPlanPolicy(plan,trust);
  return digest(JSON.stringify(plan));
}

// A retained slot is local state, not a new source of trust. Check its
// publisher, signed permissions and isolation flag even on cached recovery.
function requireManaged(v,trust,name,grants){
  check(v?.isolated===true&&v.key===trust.publisher,'Managed slot trust or isolation mismatch');
  unpack(v.record,trust.publisher);
  const {metadata,spec}=v.record.manifest;
  check(metadata.name===name&&spec.security.requireSignature&&
    JSON.stringify(spec.permissions.hostFunctions)===JSON.stringify(grants)&&
    grants.every(g=>trust.grants.includes(g)),'Stored permissions differ from approval');
}
function preserveGate(p,current,next){
  if(p.targets.length&&current.record.manifest.spec.triggers.includes('container.beforeStart'))
    check(next.record.manifest.spec.triggers.includes('container.beforeStart'),'Detach before removing admission policy');
}
// Redact the envelope, error text, plugin output and registry paths.
// Only these diagnostic tags travel between the two trusted processes.
function probeCode(result){
  if(!result||result.isolation!=='enforced')return 'isolation';
  if(result.limit==='fuel')return 'fuel';
  if(result.reason==='timeout')return result.stage==='setup'?'setup-timeout':'guest-timeout';
  if(result.reason==='worker failure')return 'worker';
  if(result.reason==='trap')return 'trap';
  return 'probe';
}
export function deliveryFailure(error){
  if(error?.message==='Confined health probe failed'&&
    ['isolation','fuel','setup-timeout','guest-timeout','worker','trap','probe'].includes(error.probe))return error.probe;
  if(error?.message==='Approval expired or not yet valid')return 'window';
  if(['Approval refused','Node not authorized'].includes(error?.message))return 'approval';
  if(error?.code==='WASM_ISOLATION_REQUIRED')return 'isolation';
  return 'rejected';
}
function probe(v,grants){
  const type=v.record.manifest.spec.triggers[0];
  const result=invoke(v,grants,{type,sequence:1,running:1,allocMiB:128});
  if(!result?.ok||result.isolation!=='enforced'){
    const error=Error('Confined health probe failed');
    error.probe=probeCode(result);
    throw error;
  }
  return {type,output:result.output,elapsedMs:result.elapsedMs,isolation:result.isolation};
}

export function applyApproved(reg,trust,request,{resume=false}={}){
  fields(request,['phase','envelope']);
  const {phase,envelope}=request;
  const approval=authorize(envelope,trust);
  const {plan,record}=envelope;
  check(['preflight','apply','check','compensate'].includes(phase),'Unsupported phase');
  const name=plan.name;
  let result;
  reg.edit(name,p=>{
    checkWindow(plan,Date.now());
    const current=active(p), before=current?hashPackage(current.record):null;
    const receipt=(version,hash,health)=>{
      checkWindow(plan,Date.now());
      check(version===null&&hash===null ? health?.disabled===true : health?.isolation==='enforced',
        'Missing managed isolation evidence');
      return {node:trust.node,approval,phase,name,version,hash,health};
    };
    if(p){
      check(p.fleet?.id===trust.fleet&&p.name===name&&Array.isArray(p.targets),'Local plugin ownership mismatch');
      requireManaged(current,trust,name,p.grants);
    }
    // A durable agent alone can re-collect a lost receipt. Never grant a
    // second activation, resurrect a reversed release or skip the health probe.
    if(resume&&phase==='compensate'&&p?.fleet.approval!==approval&&before===plan.previous){
      check(!p||p.enabled&&p.fleet.issued<plan.issued,'Unexpected version during reconciliation');
      result={...receipt(p?.active??null,before,p?probe(current,p.grants):{disabled:true}),recovered:true};return;
    }
    if(resume&&p?.fleet.approval===approval){
      check(p.fleet.issued===plan.issued,'Recovered approval timestamp mismatch');
      if(phase==='apply'&&!p.fleet.reversed&&p.enabled&&before===plan.packageDigest){
        result={...receipt(p.active,before,p.fleet.probe??probe(current,p.grants)),recovered:true};return;
      }
      if(phase==='compensate'&&p.fleet.reversed){
        check(plan.previous===null?!p.enabled&&before===plan.packageDigest:p.enabled&&before===plan.previous,'Restored state drifted');
        result={...receipt(p.enabled?p.active:null,plan.previous,p.fleet.probe??(p.enabled?probe(current,p.grants):{disabled:true})),recovered:true};
        return;
      }
    }
    if(phase==='compensate'){
      check(p && p.fleet.approval===approval && !p.fleet.reversed && before===plan.packageDigest,
        'Refusing reversal of a different rollout');
      const previous=p.versions.find(v=>hashPackage(v.record)===plan.previous);
      check(previous||plan.previous===null,'Rollback package missing');
      if(previous){
        requireManaged(previous,trust,name,p.grants);
        preserveGate(p,current,previous);
        const health=probe(previous,p.grants);
        p.previous=p.active;p.active=previous.record.manifest.metadata.version;
        result=receipt(p.active,plan.previous,health);
      }else{
        p.enabled=false;
        result=receipt(null,null,{disabled:true});
      }
      p.fleet.reversed=true;
    }else if(phase==='check'){
      check(p?.enabled && p.fleet.approval===approval && !p.fleet.reversed && before===plan.packageDigest,
        'Deployment not active');
      result=receipt(p.active,before,probe(current,p.grants));return;
    }else{
      const inactive=p?.fleet.reversed&&!p.enabled&&p.fleet.initial;
      check((inactive?null:before)===plan.previous && (!p||inactive||p.enabled),'Stale previous package or disabled');
      check(!p||plan.issued>p.fleet.issued,'Stale or replayed approval');
      const known=p?.versions.find(v=>v.record.manifest.metadata.version===plan.version);
      if(known)check(hashPackage(known.record)===plan.packageDigest,'Version already has another digest');
      if(plan.action==='rollback')check(known&&p.previous===plan.version,'Not the retained previous version');
      if(inactive)check(!p.targets.length,'Detach before replacing a reversed initial deployment');
      if(p&&!inactive){
        preserveGate(p,current,{record});
        const delta=changePlan(p,record,trust.publisher);
        check(!delta.expanded && !delta.identityChanged && !delta.typeChanged &&
          JSON.stringify(p.grants)===JSON.stringify(plan.grants) && before!==plan.packageDigest,
          'Permission change or redundant deployment');
      }
      check(known||!p||p.versions.length<8,'Retention limit reached');
      const candidate=known??{record,key:trust.publisher,isolated:true};
      if(known)requireManaged(known,trust,name,plan.grants);
      const health=probe(candidate,plan.grants);
      result=receipt(plan.version,plan.packageDigest,health);
      if(phase==='preflight')return;
      const now=new Date().toISOString();
      p??={name,installedAt:now,versions:[],targets:[],history:[]};
      if(!known)p.versions.push(candidate);
      if(!p.enabled)p.enabledAt=now;
      p.grants=plan.grants;p.enabled=true;p.previous=inactive?undefined:p.active;p.active=plan.version;
      p.fleet={id:trust.fleet,approval,issued:plan.issued,initial:plan.previous===null,reversed:false};
    }
    // Persist the actual isolation receipt atomically with the registry.
    // An interrupted acknowledgement must not repeat a guest invocation.
    if(p.enabled)resetTimer(p);
    p.fleet.probe=result.health;
    p.revision=randomUUID();p.updatedAt=new Date().toISOString();
    p.history=[...p.history.slice(-127),{at:p.updatedAt,action:phase==='compensate'?'compensate':plan.action,
      version:p.active,approval,packageDigest:result.hash,request:plan.id}];
    // A probe or registry lock can outlive the signed approval. edit() only
    // publishes the candidate returned by a successful callback.
    checkWindow(plan,Date.now());
    return p;
  });
  return result;
}

// Recover a lost acknowledgement from the atomic controller-owned registry.
// This path never acquires a writer, mutates a record, or invokes guest code.
export function recoveredReceipt(reg,trust,req){
  fields(req,['phase','step','envelope']);
  const {step,phase,envelope}=req;
  check(phase==='receipt'&&['apply','compensate'].includes(step),'Unsupported recovery');
  const approval=authorize(envelope,trust),{plan}=envelope;
  const p=reg.get(plan.name),v=active(p),last=p.history.at(-1);
  const reverse=step==='compensate',expected=reverse?plan.previous:plan.packageDigest;
  const health=p.fleet?.probe,disabled=reverse&&expected===null;
  if(p.fleet?.id!==trust.fleet||p.fleet.approval!==approval||p.fleet.issued!==plan.issued||
    p.fleet.reversed!==reverse||p.enabled!==!disabled||last?.request!==plan.id||
    last.approval!==approval||last.action!==(reverse?'compensate':plan.action)||
    last.version!==p.active||last.packageDigest!==expected||
    v?.isolated!==true||v.key!==trust.publisher||hashPackage(v.record)!==(disabled?plan.packageDigest:expected)||
    JSON.stringify(p.grants)!==JSON.stringify(plan.grants)||
    (disabled?health?.disabled!==true:health?.isolation!=='enforced'))return null;
  unpack(v.record,trust.publisher);
  checkWindow(plan,Date.now());
  return {node:trust.node,phase:step,approval,name:plan.name,version:disabled?null:p.active,
    hash:expected,health,recovered:true};
}

// The replicated journal accepts strictly less than 850,000 UTF-8 bytes.
// Restrict the observation copy only. The last state, every installation,
// counters, targets' total, signature evidence and grants are mandatory.
export function fitObservation(snapshot){
  const fits=value=>Buffer.byteLength(JSON.stringify(value))<850000;
  if(fits(snapshot))return snapshot;
  const select=(recent,history,containers)=>{
    const omitted={recent:0,history:0,containers:0};
    const plugins=snapshot.plugins.map(p=>{
      const row={...p};
      for(const [key,limit] of [['recent',recent],['history',history],['containers',containers]]){
        const list=p[key];
        if(list.length<=limit)continue;
        omitted[key]+=list.length-limit;
        row[key]=limit===0?[]:key==='containers'?list.slice(0,limit):list.slice(-limit);
      }
      return row;
    });
    return {...snapshot,omitted,plugins};
  };
  // Equal history depth across installations avoids starving the last node
  // entries. Check the actual serialized size, including escaped characters.
  for(const [history,containers] of [[6,8],[1,1],[1,0]]){
    let lo=1,hi=12,best;
    while(lo<=hi){
      const depth=Math.floor((lo+hi)/2),result=select(depth,history,containers);
      if(fits(result)){best=result;lo=depth+1;}else hi=depth-1;
    }
    if(best)return best;
  }
  check(false,'Observation size limit');
}

function trusted(path){
  for(let p=path;p!=='/';p=dirname(p)){
    const st=lstatSync(p);
    check(st.uid===0 && !(st.mode&0o022)&&!st.isSymbolicLink(),'Unsafe node configuration');
  }
}
// Local root-owned pipe, no listening socket. A receipt query may follow
// an interrupted change, but a change is never replayed by the transport.
export async function deliveryFrames(stream, handle) {
  let bytes=0, parts=[], next=1;
  for await (const block of stream) {
    check(Buffer.isBuffer(block) && next<=32,'Invalid delivery');
    const nl=block.indexOf(10);
    check(nl<0 || nl===block.length-1,'Pipelined delivery');
    bytes+=block.length;
    check(bytes<=1800128,'Request limit');
    parts.push(block);
    if(nl<0)continue;
    const message=JSON.parse(Buffer.concat(parts,bytes));
    fields(message,['serial','request']);
    const {serial,request}=message;
    check(Number.isSafeInteger(serial)&&serial===next++,'Invalid sequence');
    check(['preflight','apply','check','compensate','receipt'].includes(request?.phase),
      'Invalid delivery phase');
    check(Buffer.byteLength(JSON.stringify(request))<=1800000,'Request limit');
    bytes=0;parts=[];
    await handle(request,serial);
  }
  check(bytes===0,'Truncated delivery');
}

async function main(){
  check(process.platform==='linux'&&process.getuid()===0,'Run via the node administrator');
  const base=fileURLToPath(new URL('../../../',import.meta.url)).replace(/\/$/,'');
  const config=join(base,'plugin-trust.json');
  trusted(config);trusted(fileURLToPath(import.meta.url));
  check(lstatSync(config).isFile()&&lstatSync(config).size<=256*1024,'Invalid node configuration');

  process.env.SANDBOX_ISOLATED_ROOT=join(base,'sandbox-wasi/root');
  if(process.argv[2]==='--delivery-channel'){
    const script=fileURLToPath(import.meta.url);
    const observed=lstatSync(script,{bigint:true});
    await deliveryFrames(process.stdin,async(req,serial)=>{
      // Do not cache a successful authorization. Verify the current
      // administrator-approved configuration on every frame.
      trusted(config);trusted(script);
      const cfg=lstatSync(config),running=lstatSync(script,{bigint:true});
      check(cfg.isFile()&&cfg.size<=256*1024,'Invalid node configuration');
      check(running.ino===observed.ino&&running.dev===observed.dev&&
        running.ctimeNs===observed.ctimeNs,'Replaced delivery agent');
      try{await answer(req,base,config,serial)}catch(error){
        const refusal=JSON.stringify({serial,refusal:deliveryFailure(error)});
        await new Promise(resolve=>process.stdout.write(refusal+'\n',resolve));
        throw Error('Node refused delivery');
      }
    });
    return;
  }
  if(process.argv[2]==='--status-channel'){
    // This private channel only accepts a single read request at a time.
    // Re-open our pinned policy and registry on every sample, even after
    // a failed rollout or a key rotation. Never forward bytes as a command.
    let reads=0;
    for await(const request of process.stdin){
      check(++reads<=100&&request.length===1&&request[0]===63,'Invalid status request');
      trusted(config);trusted(fileURLToPath(import.meta.url));
      check(lstatSync(config).isFile()&&lstatSync(config).size<=256*1024,'Invalid node configuration');
      await answer({phase:'status'},base,config);
    }
    return;
  }
  const chunks=[];let n=0;
  for await(const b of process.stdin){n+=b.length;check(n<=1800000,'Request limit');chunks.push(b);}
  await answer(JSON.parse(Buffer.concat(chunks)),base,config);
}
async function answer(req,base,config,serial=null){
  const reconcile=serial!==null || process.argv[2]==='--reconcile';
  const reg=new Registry(join(base,'state/plugins'));
  // Signed changes use the exclusive writer. Read-only observations read
  // atomically replaced files and never sleep while holding the trust lock.
  const observe=req.phase==='status'&&req.watch===true;
  const until=Date.now()+150000;
  for(let cycle=0;cycle<(observe?60:1);cycle++){
    let result;
    const unlock=req.phase==='status'?()=>{}:exclusive(join(base,'state','trust.guard'));
    try{
      const trust=JSON.parse(readFileSync(config,'utf8'));
      if(req.phase==='retire'){
        const updated=rotateTrust(trust,req.envelope);
        if(updated!==trust)atomic(config,updated);
        result={phase:'retire',node:trust.node,generation:updated.generation,active:fingerprint(updated.approver),
          retired:updated.retirements.at(-1).old};
      }else if(req.phase==='status'){
        const plugins=reg.names().map(name=>{
          const entry=reg.get(name),v=active(entry);
          unpack(v.record,trust.publisher);
          const targets=entry.targets, timer=entry.timer;
          const spec=v.record.manifest.spec;
          const last=[...targets.flatMap(t=>t.logs.slice(-12).map(l=>({...l,container:t.target}))),...(timer?.logs??[])]
            .sort((a,b)=>a.at.localeCompare(b.at)).slice(-12);
          return {name,version:entry.active,previous:entry.previous??null,hash:hashPackage(v.record),
            enabled:entry.enabled,grants:entry.grants,verified:true,approval:entry.fleet?.approval??null,
            runs:targets.reduce((n,t)=>n+t.count,timer?.count??0),
            errors:targets.reduce((n,t)=>n+t.errors,timer?.errors??0),
            quarantined:!!timer?.quarantined||targets.some(t=>t.quarantined),
            deferred:targets.filter(t=>t.deferred).length,
            pendingAtLeast:targets.reduce((n,t)=>n+(t.flow?.pendingAtLeast??0),0),
            partialBatches:targets.reduce((n,t)=>n+(t.flow?.partialBatches??0),0),
            attached:targets.length,containers:targets.slice(0,8).map(t=>t.target),interval:spec.intervalSeconds??null,
            limits:spec.resources,triggers:spec.triggers,kind:spec.type,
            recent:last.map(({at,ok,elapsedMs,duration,event,sequence,version,reason,container})=>({
              at,ok,elapsedMs,duration,event,sequence,version,container,
              outcome:ok?'passed':['timeout','watchdog','fuel'].includes(reason)?'timeout':
                reason==='permission denied'?'denied':'failed'})),
            history:entry.history.slice(-6).map(({action,at,version})=>({action,at,version}))};
        });
        result=fitObservation({phase:'status',node:trust.node,fleet:trust.fleet,policyId:fleetPolicyId(trust),generation:trust.generation??0,
          approver:fingerprint(trust.approver),retired:trust.retirements?.length??0,
          supervisor:readPulse(reg.dir),plugins,observedAt:new Date().toISOString()});
      }else if(req.phase==='receipt'&&reconcile){
        result=recoveredReceipt(reg,trust,req);
      }else result=applyApproved(reg,trust,req,{resume:reconcile});
    }finally{unlock();}
    const line=JSON.stringify(serial===null?result:{serial,result})+'\n';
    check(Buffer.byteLength(line)<=1536*1024,'Observation size limit');
    await new Promise((resolve,reject)=>process.stdout.write(line,e=>e?reject(e):resolve()));
    if(!observe||cycle===59||Date.now()>=until)break;
    await new Promise(resolve=>setTimeout(resolve,2500));
  }
}
if(process.argv[1]&&existsSync(process.argv[1])&&realpathSync(process.argv[1])===fileURLToPath(import.meta.url)){
  main().catch(e=>{process.stderr.write((e instanceof SyntaxError?'Invalid request':e.message)+'\n');process.exitCode=1;});
}
