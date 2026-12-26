import { randomUUID } from 'node:crypto';
import { mkdir, readFile, writeFile, rename, lstat } from 'node:fs/promises';
import path from 'node:path';
import { API_VERSION, AppError, digest, inScope, normalizeIntent, problem, publicError } from './contracts.js';

const keyPattern = /^[a-zA-Z0-9][a-zA-Z0-9._:-]{7,127}$/;
const phase = (value, message, extra={}) => ({ phase:value, message, updatedAt:new Date().toISOString(), ...extra });
const reviewedDigest = plan => digest({intent:plan.intent,effectiveSpec:plan.effectiveSpec,artifact:plan.artifact,scope:plan.scope,...(plan.revisionChange?{revisionChange:plan.revisionChange}:{})});
const snapshot = (app, extra={}) => structuredClone({revision:app.revision,at:new Date().toISOString(),intent:app.intent,effectiveSpec:app.effectiveSpec,artifact:app.artifact,...extra});
const matchRevision = (app, revision) => {if(!/^(?:"\d+"|\d+)$/.test(String(revision??''))||Number(String(revision).replaceAll('"',''))!==app.revision)throw new AppError('REVISION_CONFLICT','The app has changed since this review.','Refresh its details and create a new review.',409);};
export class AppStudioService {
  constructor({root, runtime, product='sandbox'}) { this.root=path.resolve(root); this.runtime=runtime; this.product=product; this.tail=Promise.resolve(); this.active=new Map(); this.jobs=new Map(); }
  async initialize() {
    await mkdir(this.root,{recursive:true,mode:0o700});
    if ((await lstat(this.root)).isSymbolicLink()) throw new AppError('UNSAFE_STATE_DIRECTORY','The app state directory is unsafe.','Choose a private local directory.');
    const file=path.join(this.root,'apps.json');
    try { this.data=JSON.parse(await readFile(file,'utf8')); if(this.data.schema!=='app-studio.state/v1') throw new Error('schema'); }
    catch(e) { if(e.code!=='ENOENT') throw new AppError('STATE_CORRUPT','App state cannot be read.','Restore the state backup; existing state was not reset.',503); this.data={schema:'app-studio.state/v1',apps:{},plans:{},idempotency:{},audit:[]}; await this.save(); }
    // Older states have metadata-only revisions. Preserve them, but only a
    // complete current snapshot can be offered for a newly reviewed rollback.
    for(const app of Object.values(this.data.apps))if(!app.revisions?.some(r=>r.revision===app.revision&&r.intent&&r.effectiveSpec&&r.artifact)){app.revisions??=[];app.revisions.push(snapshot(app,{operation:'recovered-snapshot'}));}
    // A crashed operation is never silently replayed under another isolation boundary.
    for(const app of Object.values(this.data.apps)) if(['checking','preparing','running','ready'].includes(app.observed.phase)) {
      app.observed=phase('unknown','Reconnecting to the execution target.');
    }
    await this.save(); return this;
  }
  async save() { const target=path.join(this.root,'apps.json'), tmp=`${target}.${process.pid}.${randomUUID()}.tmp`; await writeFile(tmp,JSON.stringify(this.data,null,2),{mode:0o600,flag:'wx'}); await rename(tmp,target); }
  serial(fn) { const next=this.tail.catch(()=>{}).then(fn); this.tail=next; return next; }
  audit(type,app,scope,extra={}) { this.data.audit.push({id:randomUUID(),at:new Date().toISOString(),type,appId:app?.id??null,scope,...extra}); this.data.audit=this.data.audit.slice(-10000); }
  requireApp(id,scope) { const app=this.data.apps[id]; if(!inScope(app,scope)||app.deletedAt) throw new AppError('APP_NOT_FOUND','This app is not in the selected project.','Select the correct project.',404); return app; }
  async bootstrap(scope) {
    const capabilities=await this.runtime.capabilities(); const templates=await this.runtime.templates(capabilities);
    const ready=templates.some(x=>x.available && !x.experimental && x.id!=='import-wasm');
    return {schema:'app-studio.bootstrap/v1',apiVersion:API_VERSION,product:this.product,
      features:{appRevisions:true},
      readiness:{ready,offline:null,offlineReady:ready,issues:ready?[]:[problem('TARGET_NOT_READY','No verified example is ready on this computer.','Connect an execution computer and install the verified example bundle.')]},
      runtime:{id:'local',version:capabilities.productVersion,capabilities},
      targets:[{id:'local',name:'This computer',ready:capabilities.profiles.some(x=>x.available),profiles:capabilities.profiles.filter(x=>x.available).map(x=>x.id),capabilities}],templates,
      apps:await this.list(scope)};
  }
  async list(scope) { return await Promise.all(Object.values(this.data.apps).filter(x=>inScope(x,scope)&&!x.deletedAt).map(x=>this.get(x.id,scope))); }
  async get(id,scope) {
    const app=this.requireApp(id,scope);
    if(app.deletedAt) throw new AppError('APP_NOT_FOUND','This app has been removed.','Return to your app list.',404);
    if(['ready','running','unknown'].includes(app.observed.phase) && !this.active.has(id)) {
      try { const observed=await this.runtime.observe(app); if(observed) { app.observed=phase(observed.phase,observed.message,observed); } }
      catch(e) { app.observed=phase('unknown','The execution computer cannot be reached.'); app.errors=[publicError(e)]; }
    }
    return structuredClone(app);
  }
  async plan(raw,scope) {
    const intent=normalizeIntent(raw); if(intent.targetId!=='local') throw new AppError('TARGET_NOT_FOUND','The selected execution computer is unavailable.','Select this computer or register a target in Stackliner.');
    const evaluated=await this.runtime.plan(intent,scope); const id=`plan-${randomUUID()}`;
    const immutable={intent,effectiveSpec:evaluated.effectiveSpec,artifact:evaluated.artifact,scope};
    const plan={id,schema:'app-studio.plan/v1',digest:digest(immutable),createdAt:new Date().toISOString(),expiresAt:new Date(Date.now()+15*60*1000).toISOString(),scope,...evaluated,intent,targetId:'local'};
    await this.serial(async()=>{this.data.plans[id]=plan; const old=Object.values(this.data.plans).sort((a,b)=>Date.parse(a.createdAt)-Date.parse(b.createdAt)); for(const p of old.slice(0,Math.max(0,old.length-512)))delete this.data.plans[p.id]; await this.save();});
    return structuredClone(plan);
  }
  getPlan(id,scope) { const plan=this.data.plans[id];if(!inScope(plan,scope))throw new AppError('PLAN_NOT_FOUND','This plan is not in the selected project.','Review the app again.',404);return structuredClone(plan); }
  async deploy({planId,planDigest},key,scope) {
    if(!keyPattern.test(key??'')) throw new AppError('IDEMPOTENCY_KEY_REQUIRED','The execution request needs a unique key.','Reload the review step and try again.');
    return this.serial(async()=>{
      const identity=digest({scope,key}), fingerprint=digest({planId,planDigest}); const previous=this.data.idempotency[identity];
      if(previous){if(previous.fingerprint!==fingerprint)throw new AppError('IDEMPOTENCY_CONFLICT','This execution key belongs to another request.','Return to review and start a new request.',409); return {app:structuredClone(this.requireApp(previous.appId,scope))};}
      const plan=this.data.plans[planId];
      if(!inScope(plan,scope)||plan.digest!==planDigest)throw new AppError('PLAN_CHANGED','The reviewed execution plan no longer matches.','Review the app settings again.',409);
      if(plan.revisionChange)throw new AppError('REVISION_PLAN_REQUIRED','This review replaces an existing app.','Apply it through that app’s revision operation.',409);
      if(Date.parse(plan.expiresAt)<Date.now())throw new AppError('PLAN_EXPIRED','The reviewed execution plan has expired.','Review the app settings again.',409);
      const fresh=await this.runtime.plan(plan.intent,scope);
      if(!fresh.ready)throw new AppError('COMPATIBILITY_CHANGED','This computer can no longer run the reviewed app.','Check compatibility and create a fresh plan.',409);
      if(digest({intent:plan.intent,effectiveSpec:fresh.effectiveSpec,artifact:fresh.artifact,scope})!==plan.digest)throw new AppError('EFFECTIVE_SPEC_CHANGED','The artifact or applied settings changed after review.','Review the updated settings before running.',409);
      if(Object.values(this.data.apps).some(x=>inScope(x,scope)&&!x.deletedAt&&x.name===plan.intent.name))throw new AppError('APP_NAME_EXISTS','An app with this name already exists.','Open that app or choose a different name.',409);
      const id=`app-${randomUUID()}`, app={schema:'app-studio.app/v1',id,name:plan.intent.name,kind:fresh.effectiveSpec.kind,scope,intent:plan.intent,effectiveSpec:fresh.effectiveSpec,artifact:fresh.artifact,revision:1,revisions:[],createdAt:new Date().toISOString(),desired:'running',observed:phase('checking','Checking the verified artifact.'),errors:[]};
      app.revisions.push(snapshot(app,{planDigest,operation:'deploy'}));
      this.data.apps[id]=app; this.data.idempotency[identity]={fingerprint,appId:id}; this.audit('app.deployment.accepted',app,scope,{revision:1,planDigest});
      await this.save(); this.launch(app); return {app:structuredClone(app)};
    });
  }
  revisions(id,scope){return {revisions:structuredClone(this.requireApp(id,scope).revisions??[]).map(value=>({...value,rollbackAvailable:!!(value.intent&&value.effectiveSpec&&value.artifact)}))};}
  async revisionPlan(id,request,revision,scope){
    if(!request||typeof request!=='object'||Array.isArray(request)||Object.keys(request).some(key=>!['intent','rollbackRevision'].includes(key))||(Object.hasOwn(request,'intent')===Object.hasOwn(request,'rollbackRevision')))throw new AppError('REVISION_REQUEST_INVALID','Choose updated settings or one previous revision.','Create a new update or rollback review.');
    const app=structuredClone(this.requireApp(id,scope));matchRevision(app,revision);
    let previous=null;
    if(Object.hasOwn(request,'rollbackRevision')){if(!Number.isSafeInteger(request.rollbackRevision)||request.rollbackRevision<1)throw new AppError('REVISION_NOT_FOUND','This previous revision is unavailable.','Choose an available saved revision.',404);previous=app.revisions.find(r=>r.revision===request.rollbackRevision&&r.intent&&r.effectiveSpec&&r.artifact);if(!previous)throw new AppError('REVISION_NOT_FOUND','The previous revision has no complete saved settings.','Choose a revision with a full execution snapshot.',404);}
    const intent=normalizeIntent(previous?.intent??request.intent);
    if(intent.targetId!=='local')throw new AppError('TARGET_NOT_FOUND','This app must remain on its current execution target.','Use this app’s current target.',409);
    const evaluated=await this.runtime.plan(intent,scope);
    if(previous&&(digest(previous.artifact)!==digest(evaluated.artifact)||digest(previous.effectiveSpec)!==digest(evaluated.effectiveSpec))){evaluated.ready=false;evaluated.blockers.push(problem('ROLLBACK_COMPATIBILITY_CHANGED','The saved artifact or effective settings are no longer exactly available.','Restore the verified artifact and compatible runtime, or review an explicit update.'));}
    if((evaluated.effectiveSpec.storage?.length??0)>0||(evaluated.effectiveSpec.permissions?.filesystem?.length??0)>0){evaluated.ready=false;evaluated.blockers.push(problem('STATEFUL_REPLACEMENT_UNSUPPORTED','This revision path supports stateless apps only.','Use the expert workflow for persistent storage.'));}
    const revisionChange={appId:id,baseRevision:app.revision,operation:previous?'rollback':'update',rollbackRevision:previous?.revision??null,strategy:'stop-recreate',downtime:true};
    const plan={id:`plan-${randomUUID()}`,schema:'app-studio.plan/v1',createdAt:new Date().toISOString(),expiresAt:new Date(Date.now()+15*60*1000).toISOString(),scope,...evaluated,intent,targetId:'local',...revisionChange,revisionChange};plan.digest=reviewedDigest(plan);
    await this.serial(async()=>{matchRevision(this.requireApp(id,scope),revision);this.data.plans[plan.id]=plan;const old=Object.values(this.data.plans).sort((a,b)=>Date.parse(a.createdAt)-Date.parse(b.createdAt));for(const p of old.slice(0,Math.max(0,old.length-512)))delete this.data.plans[p.id];this.audit('app.revision.reviewed',app,scope,{operation:revisionChange.operation,baseRevision:app.revision,rollbackRevision:revisionChange.rollbackRevision,planDigest:plan.digest});await this.save();});
    return structuredClone(plan);
  }
  async revise(id,request,revision,key,scope){
    if(!request||typeof request!=='object'||Array.isArray(request)||Object.keys(request).some(field=>!['planId','planDigest'].includes(field))||typeof request.planId!=='string'||typeof request.planDigest!=='string')throw new AppError('REVISION_REQUEST_INVALID','The reviewed revision reference is invalid.','Apply a complete review plan.');
    const {planId,planDigest}=request;
    if(!keyPattern.test(key??''))throw new AppError('IDEMPOTENCY_KEY_REQUIRED','The revision request needs a unique key.','Retry from the reviewed app settings.');
    return this.serial(async()=>{
      const app=this.requireApp(id,scope),identity=digest({scope,key}),fingerprint=digest({id,planId,planDigest,revision,operation:'revise'}),cached=this.data.idempotency[identity];
      if(cached){if(cached.fingerprint!==fingerprint)throw new AppError('IDEMPOTENCY_CONFLICT','This key belongs to another operation.','Review the app again.',409);return {app:structuredClone(app)};}
      matchRevision(app,revision);
      if(this.active.has(id))throw new AppError('APP_BUSY','This app is already changing.','Wait for its current operation before applying a revision.',409);
      const plan=this.data.plans[planId];
      if(!inScope(plan,scope)||plan.digest!==planDigest||plan.revisionChange?.appId!==id||plan.revisionChange.baseRevision!==app.revision||reviewedDigest(plan)!==plan.digest)throw new AppError('REVISION_PLAN_CHANGED','This reviewed plan does not match the app and revision.','Review the current app again.',409);
      if(!plan.ready)throw new AppError('COMPATIBILITY_CHANGED','This revision has unresolved compatibility blockers.','Resolve the blockers and create a fresh review.',409);
      if(Date.parse(plan.expiresAt)<Date.now())throw new AppError('PLAN_EXPIRED','The revision review has expired.','Review the app again.',409);
      const fresh=await this.runtime.plan(plan.intent,scope);
      if(!fresh.ready)throw new AppError('COMPATIBILITY_CHANGED','The reviewed app can no longer run here.','Restore compatibility and create a fresh review.',409);
      if(reviewedDigest({...plan,effectiveSpec:fresh.effectiveSpec,artifact:fresh.artifact})!==plan.digest)throw new AppError('EFFECTIVE_SPEC_CHANGED','The artifact or effective settings changed after review.','Review the new settings before replacing this app.',409);
      if(Object.values(this.data.apps).some(other=>other.id!==id&&inScope(other,scope)&&!other.deletedAt&&other.name===plan.intent.name))throw new AppError('APP_NAME_EXISTS','An app with this name already exists.','Choose a different name.',409);
      if((app.effectiveSpec.storage?.length??0)>0||(app.effectiveSpec.permissions?.filesystem?.length??0)>0)throw new AppError('STATEFUL_REPLACEMENT_UNSUPPORTED','The existing app has persistent storage.','Use the expert workflow to preserve its data.',409);
      // Revalidation finishes before the current instance is touched. This is
      // explicitly a stop/recreate operation, never a zero-downtime rollout.
      try{await this.runtime.remove(app);}catch(error){app.observed=phase('unknown','The previous instance could not be confirmed stopped.');app.errors=[publicError(error)];this.audit('app.revision.cleanup.failed',app,scope,{planDigest});await this.save();throw new AppError('REVISION_CLEANUP_FAILED','The previous app could not be safely replaced.','Reconnect and confirm its stopped state before retrying.',503);}
      if(!app.revisions.some(r=>r.revision===app.revision&&r.intent&&r.effectiveSpec&&r.artifact))app.revisions.push(snapshot(app,{operation:'before-replacement'}));
      app.revision++;app.name=plan.intent.name;app.intent=structuredClone(plan.intent);app.effectiveSpec=structuredClone(fresh.effectiveSpec);app.artifact=structuredClone(fresh.artifact);app.kind=fresh.effectiveSpec.kind;app.desired='running';app.errors=[];app.observed=phase('checking','The previous instance was stopped. Preparing the reviewed revision.');
      app.revisions.push(snapshot(app,{planDigest,operation:plan.operation,rollbackRevision:plan.rollbackRevision,strategy:'stop-recreate'}));
      this.data.idempotency[identity]={fingerprint,appId:id};this.audit(`app.${plan.operation}.accepted`,app,scope,{revision:app.revision,baseRevision:plan.baseRevision,rollbackRevision:plan.rollbackRevision,planDigest,strategy:'stop-recreate',downtime:true});await this.save();this.launch(app);return {app:structuredClone(app)};
    });
  }
  launch(app) {
    const controller=new AbortController(); this.active.set(app.id,controller);
    const update=async observed=>this.serial(async()=>{if(app.desired==='stopped')return;app.observed=phase(observed.phase,observed.message,observed);await this.save();});
    const job=Promise.resolve().then(async()=>{await update(phase('preparing','Preparing the app in its isolated workspace.')); const observed=await this.runtime.deploy(app,{signal:controller.signal,update}); await update(observed);})
      .catch(async error=>{await this.serial(async()=>{app.errors=[publicError(error)];app.observed=phase(app.desired==='stopped'?'stopped':'failed',app.desired==='stopped'?'The app was stopped.':'The app could not run. Review the recovery guidance.');this.audit('app.execution.failed',app,app.scope,{code:app.errors[0].code});await this.save();});})
      .finally(()=>{this.active.delete(app.id);this.jobs.delete(app.id);});
    this.jobs.set(app.id,job);
  }
  async action(id,{action},revision,key,scope) {
    if(!keyPattern.test(key??''))throw new AppError('IDEMPOTENCY_KEY_REQUIRED','The action needs a unique key.','Retry from the app details.');
    return this.serial(async()=>{
      const app=this.requireApp(id,scope),identity=digest({scope,key}),fingerprint=digest({id,action,revision});
      if(this.data.idempotency[identity]) {if(this.data.idempotency[identity].fingerprint!==fingerprint)throw new AppError('IDEMPOTENCY_CONFLICT','This key belongs to another action.','Review the app again.',409);return {app:structuredClone(app)};}
      if(String(app.revision)!==String(revision).replaceAll('"',''))throw new AppError('REVISION_CONFLICT','The app has changed since you opened it.','Refresh its details before changing it.',409);
      if(!['start','stop','retry'].includes(action))throw new AppError('ACTION_UNSUPPORTED','This action is unavailable.','Use an action shown in the app details.');
      if(action==='stop'){app.desired='stopped';this.active.get(id)?.abort();await this.runtime.stop(app);app.observed=phase('stopped','The app was stopped.');}
      else {if(this.active.has(id)||['checking','preparing','running','ready'].includes(app.observed.phase))throw new AppError('APP_BUSY','This app is already preparing or running.','Wait for its current operation or stop it before starting again.',409); const checked=await this.runtime.plan(app.intent,scope);if(!checked.ready || digest(checked.effectiveSpec)!==digest(app.effectiveSpec))throw new AppError('REPLAN_REQUIRED','The app needs a fresh compatibility review.','Review its settings before running again.',409);app.desired='running';app.errors=[];app.observed=phase('checking','Checking the verified artifact.');}
      app.revision++;this.data.idempotency[identity]={fingerprint,appId:id};this.audit(`app.${action}`,app,scope,{revision:app.revision});await this.save();if(action!=='stop')this.launch(app);return {app:structuredClone(app)};
    });
  }
  async remove(id,revision,scope) {return this.serial(async()=>{const app=this.requireApp(id,scope);if(String(app.revision)!==String(revision).replaceAll('"',''))throw new AppError('REVISION_CONFLICT','The app has changed.','Refresh before removing it.',409);if(this.active.has(id)||!['stopped','succeeded','failed','unknown'].includes(app.observed.phase))throw new AppError('STOP_REQUIRED','Stop the app before removing it.','Stop this app and then remove it.',409);await this.runtime.remove(app);app.deletedAt=new Date().toISOString();this.audit('app.deleted',app,scope,{permanentDataDeleted:false});await this.save();return {removed:true,permanentDataDeleted:false};});}
  logs(id,scope){this.requireApp(id,scope);return {logs:this.data.audit.filter(x=>x.appId===id&&inScope(x,scope)).map(x=>({at:x.at,level:x.type.endsWith('failed')?'error':'info',message:x.type,revision:x.revision}))};}
  async close(){for(const controller of this.active.values())controller.abort();await Promise.allSettled([...this.jobs.values()]);await this.tail.catch(()=>{});await this.runtime.close?.();}
}
