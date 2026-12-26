import { readFile, mkdir, writeFile, lstat, realpath, access, rm } from 'node:fs/promises';
import path from 'node:path';
import os from 'node:os';
import { fileURLToPath } from 'node:url';
import { createServer } from 'node:http';
import { randomUUID } from 'node:crypto';
import { API_VERSION, AppError, digest, problem, matchRequirements } from './contracts.js';
import { probeWasmWorker, runWasmArtifact } from '../wasm/worker.js';

const repo=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../..');
const definitions=[
 {id:'postgres-database',name:'PostgreSQL database',description:'A private PostgreSQL database with retained app-owned data. No network access is published.',kind:'service',artifactType:'oci',profile:'native-oci',inputSchema:{type:'object',properties:{}}},
 {id:'container-website',name:'Website',description:'Create a private website with your own title and message.',kind:'service',artifactType:'oci',profile:'native-oci',inputSchema:{type:'object',properties:{title:{type:'string',title:'Title',default:'My website',maxLength:120},message:{type:'string',title:'Message',default:'Welcome to my website.',maxLength:2048}},required:['title','message']}},
 {id:'wasi-http',name:'HTTP app',description:'Serve requests using the explicitly enabled WASI 0.3.0 experimental profile.',kind:'service',artifactType:'wasm',profile:'wasi-0.3.0-http-experimental',experimental:true,inputSchema:{type:'object',properties:{title:{type:'string',title:'Title',default:'My HTTP app',maxLength:120},message:{type:'string',title:'Message',default:'Hello from WebAssembly.',maxLength:2048}},required:['title','message']}},
 {id:'text-transform',name:'Text processing',description:'Process approved text in an isolated WebAssembly app and download its result.',kind:'job',artifactType:'wasm',profile:'wasi-0.2-command',inputSchema:{type:'object',properties:{text:{type:'string',title:'Text',default:'Hello, Sandbox!',maxLength:65536}},required:['text']}},
 {id:'scheduled-task',name:'Scheduled task',description:'Run an approved task on a schedule through Stackliner.',kind:'scheduled',artifactType:'oci',profile:'native-oci',inputSchema:{type:'object',properties:{}},unavailableReason:'This local runtime does not include a scheduler. Use a verified Stackliner CronJob.'},
 {id:'import-wasm',name:'Import WebAssembly',description:'Inspect an uploaded binary before choosing a compatible execution profile.',kind:'job',artifactType:'wasm',profile:'wasi-0.2-command',inputSchema:{type:'object',properties:{}}},
];
const bounded = async(file,max=16*1024*1024)=>{const st=await lstat(file);if(!st.isFile()||st.isSymbolicLink()||st.size<8||st.size>max)throw new AppError('ARTIFACT_INVALID','The artifact is not a regular file within the size limit.','Use a valid binary under 16 MiB.'); const bytes=await readFile(file);if(bytes.length!==st.size)throw new AppError('ARTIFACT_CHANGED','The artifact changed while reading.','Upload it again.');return bytes;};
export class LocalAppRuntime {
  constructor({root,experimental=false,nativeAdapter=null,bundleDirectory=path.join(repo,'templates/app-studio')}={}){this.root=path.resolve(root);this.experimental=experimental;this.native=nativeAdapter;this.bundleDirectory=bundleDirectory;this.servers=new Map();this.tasks=new Map();}
  async profilesModule(){return await import('../wasm/runtime-profiles.js');}
  async capabilities(){
    const p2=await probeWasmWorker();let p3={available:false},p2Interfaces=[];
    try {const module=await this.profilesModule();p3=await module.probeWasmP3Worker();p2Interfaces=module.p2SupportedInterfaces??[];}catch{}
    const native=await this.native?.probe().catch(()=>({available:false}));
    const profiles=[{id:'wasi-0.2-command',wasi:'0.2',engineVersion:p2.engineVersion,experimental:false,enabled:true,available:p2.available&&p3.available===true,interfaces:p2Interfaces,features:['fuel','timeout','isolated-process'],artifactKinds:['component']},
      {id:'wasi-0.3.0-http-experimental',wasi:'0.3.0',engineVersion:p3.engineVersion??'48.0.2',experimental:true,enabled:this.experimental,available:p3.available===true&&this.experimental,interfaces:p3.interfaces??[],features:p3.features??[],artifactKinds:['component']},
      {id:'native-oci',wasi:null,experimental:false,enabled:true,available:native?.available===true,interfaces:[],features:native?.features??[],artifactKinds:['oci'],os:process.platform,arch:process.arch}];
    return {apiVersion:API_VERSION,productVersion:'1.22.4',profiles,engines:[{name:'wasmtime',version:p2.engineVersion??null,available:p2.available},{name:'native-container',version:native?.version??null,available:native?.available===true}],os:process.platform,arch:process.arch,artifactAccess:['bundled','upload']};
  }
  async bundle(templateId){
    if(['container-website','postgres-database'].includes(templateId)&&this.native)return await this.native.template(templateId);
    const catalog=JSON.parse(await readFile(path.join(this.bundleDirectory,'manifest.json'),'utf8'));
    if(catalog.schema!=='app-studio.bundle/v1')throw new Error('bundle schema');
    const item=catalog.templates.find(x=>x.id===templateId);if(!item)throw new Error('example missing');
    if(item.artifactType==='oci'){if(!/^sha256:[a-f0-9]{64}$/.test(item.digest??'')||!item.reference?.endsWith(`@${item.digest}`))throw new Error('OCI digest absent');return item;}
    const file=path.resolve(this.bundleDirectory,item.file),base=await realpath(this.bundleDirectory);
    const real=await realpath(file);if(!real.startsWith(base+path.sep))throw new Error('artifact path');
    const bytes=await bounded(file);if(digest(bytes)!==item.digest)throw new AppError('BUNDLE_INTEGRITY_FAILED','An example file does not match its verified digest.','Reinstall the verified offline example bundle.',409);
    return {...item,path:file,bytes:bytes.length};
  }
  async templates(caps){
    caps ??= await this.capabilities();
    return await Promise.all(definitions.map(async t=>{let bundle=false;try{bundle=t.id==='import-wasm'?true:await this.bundle(t.id);}catch{}const profile=caps.profiles.find(x=>x.id===t.profile);return {...structuredClone(t),version:bundle?.version??'1.0.0',digest:bundle?.digest??null,verifiedResources:t.artifactType==='wasm'?{memoryBytes:134217728,timeoutMs:5000,fuel:50000000,maxConcurrent:1}:bundle?.resources??null,requestedPermissions:{filesystem:t.id==='postgres-database'?[{path:'/data',access:'read-write',source:'app-owned'}]:[],outgoing:[],secretRefs:t.id==='postgres-database'?[{provider:'app-owned-file',exportable:false}]:[],incoming:t.id==='postgres-database'?'none':t.kind==='service'?'loopback-only':'none'},resultCheck:t.id==='postgres-database'?'successful-private-sql-query':t.kind==='service'?'successful-local-http-response':t.kind==='job'?'signed-success-receipt-and-result':'scheduler-observed-result',available:!!bundle&&profile?.available===true&&!t.unavailableReason,unavailableReason:t.unavailableReason??(!bundle?'Install the verified offline example bundle.':!profile?.available?(t.experimental?'The experimental WASI 0.3.0 worker is disabled or unavailable.':'Connect a computer with this execution profile.'):null)};}));
  }
  async upload({name,base64},scope){
    if(typeof base64!=='string'||base64.length>24*1024*1024||!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(base64))throw new AppError('UPLOAD_INVALID','The uploaded file is invalid or too large.','Choose a WebAssembly binary under 16 MiB.');
    const bytes=Buffer.from(base64,'base64');if(bytes.length<8||bytes.length>16*1024*1024)throw new AppError('UPLOAD_LIMIT','The upload exceeds its byte limit.','Use a file under 16 MiB.');
    const hash=digest(bytes),id=hash.slice(7),dir=path.join(this.root,'artifacts',digest(scope).slice(7));await mkdir(dir,{recursive:true,mode:0o700});const file=path.join(dir,id+'.wasm');let created=false;try{await writeFile(file,bytes,{mode:0o600,flag:'wx'});created=true;}catch(e){if(e.code!=='EEXIST')throw e;if(digest(await bounded(file))!==hash)throw new AppError('ARTIFACT_CHANGED','A stored upload does not match its digest.','Contact the runtime administrator.',409);}
    let inspection;try{inspection=await(await this.profilesModule()).inspectWasmComponent(file,{runtimeProfile:'wasi-0.2-command'});}catch(e){if(created)await rm(file,{force:true});throw e;}
    return {artifact:{id,digest:hash,kind:inspection.kind,inspection,name:String(name??'uploaded.wasm').replace(/[\x00-\x1f]/g,'').slice(0,128)}};
  }
  async plan(intent,scope={organization:'local',project:'default'}){
    const t=definitions.find(x=>x.id===intent.templateId);if(!t)throw new AppError('TEMPLATE_UNKNOWN','This example is not supported.','Choose one of the installed examples.');
    for(const [key,value] of Object.entries(intent.inputs)) {
      const field=t.inputSchema.properties[key];
      if(!field||value.length>field.maxLength)throw new AppError('INPUT_NOT_ALLOWED','The content does not match this example’s input schema.','Use only the displayed fields and their allowed lengths.');
    }
    const caps=await this.capabilities(),profile=caps.profiles.find(x=>x.id===t.profile),blockers=[],reasons=[],warnings=[];
    if(t.unavailableReason)blockers.push(problem('LIFECYCLE_UNAVAILABLE',t.unavailableReason,'Use an existing supported schedule in Stackliner.'));
    if(!profile?.available)blockers.push(problem('PROFILE_UNAVAILABLE','This execution profile is not ready on the selected computer.','Connect a compatible computer or install its verified worker.'));
    if(t.experimental&&!intent.experimental)blockers.push(problem('EXPERIMENTAL_OPT_IN_REQUIRED','WASI 0.3.0 in this SDK is experimental.','Explicitly select the experimental profile for a non-production test.'));
    if(t.experimental)warnings.push({code:'EXPERIMENTAL_SDK',message:'Wasmtime 48.0.2 P3 is not production-ready; P3-only security fixes do not receive patch releases.'});
    const expected=t.artifactType==='oci'?'container':'wasm';
    if(intent.execution!=='auto'&&intent.execution!==expected)blockers.push(problem('NO_EXECUTABLE_CANDIDATE','This artifact cannot use the selected execution method.','Select automatic or the matching execution method. No fallback image is available.'));
    let artifact=null,inspection=null;
    try {if(t.id==='import-wasm'){if(!/^[a-f0-9]{64}$/.test(intent.artifactId??''))throw new Error('upload needed');const file=path.join(this.root,'artifacts',digest(scope).slice(7),intent.artifactId+'.wasm'),bytes=await bounded(file);if(digest(bytes)!==`sha256:${intent.artifactId}`)throw new Error('digest mismatch');artifact={path:file,digest:digest(bytes),bytes:bytes.length,artifactType:'wasm',version:'uploaded'};}else artifact=await this.bundle(t.id);
      if(artifact.artifactType==='wasm'){inspection=await(await this.profilesModule()).inspectWasmComponent(artifact.path,{runtimeProfile:t.profile});if(!['component','webassembly-component'].includes(inspection.kind))blockers.push(problem('COMPONENT_REQUIRED','This binary is not a supported WebAssembly component.','Build it with the documented component toolchain.'));}
      else {const checked=await this.native?.inspectArtifact(artifact);if(!checked?.verified)blockers.push(problem('OCI_NOT_VERIFIED','This OCI image is not available and verified on the execution computer.','Import the digest-pinned offline image.'));}
    }catch(e){blockers.push(problem(e.code??'ARTIFACT_UNAVAILABLE','The example artifact could not be inspected.','Install the verified bundle or upload a supported binary.'));}
    const resources=expected==='wasm'?{timeoutMs:5000,memoryBytes:128*1024*1024,fuel:50000000,maxConcurrent:1,...intent.advanced}:{memoryBytes:artifact?.resources?.memoryBytes??null,cpus:artifact?.resources?.cpus??null};
    if(expected==='container')for(const [field,value]of Object.entries(intent.advanced))if(field!=='memoryBytes'||value!==resources.memoryBytes)blockers.push(problem('RESOURCE_ADMISSION_MISMATCH','The requested resource limit differs from the qualified native template.','Use the operator-approved limits or qualify a new native template.'));
    if(expected==='wasm'){resources.linearMemoryBytes=resources.memoryBytes;resources.hostProcessMemoryCeilingBytes=resources.memoryBytes+5*1024*1024*1024;resources.maxInputBytes=65536;resources.maxOutputBytes=1048576;resources.startupGraceMs=60000;if(t.experimental)resources.maxOpenResources=256;}
    const requirements={profile:t.profile,artifactKind:t.artifactType==='oci'?'oci':'component',interfaces:inspection?.interfaces??[],features:t.experimental?['async','stream','future']:[],...(t.artifactType==='oci'?{os:process.platform,arch:process.arch}:{})};
    for(const exclusion of matchRequirements(requirements,profile).excluded)if(exclusion!=='PROFILE_UNAVAILABLE')blockers.push(problem('REQUIREMENT_UNSUPPORTED',exclusion,'Choose a computer with the exact verified interfaces and features.'));
    reasons.push({code:t.artifactType==='oci'?'OCI_NATIVE_SELECTED':'COMPONENT_PROFILE_SELECTED',message:t.artifactType==='oci'?'The inspected OCI image requires the native container engine.':'The binary is checked against an explicit WebAssembly execution profile.'});
    const effectiveSpec={schema:'app-studio.effective-spec/v1',kind:t.kind,templateId:t.id,templateVersion:artifact?.version??null,artifactDigest:artifact?.digest??null,execution:expected,runtimeProfile:t.profile,engineVersion:profile?.engineVersion??profile?.version??null,requirements,resources,permissions:{filesystem:[],outgoing:[],incoming:t.kind==='service'?'loopback-only':'none',secretRefs:[],inheritEnvironment:false,inheritHostEnvironment:false,imageEnvironment:expected==='container'?'approved-image-config':'none',privileged:false},network:{scope:'local',egress:'deny'},storage:[],secretRefs:[],inputs:{...Object.fromEntries(Object.entries(t.inputSchema.properties).map(([k,v])=>[k,v.default??''])),...intent.inputs},customized:Object.keys(intent.advanced).length>0,inspection};
    if(t.id==='postgres-database'){effectiveSpec.storage=[{type:'managed-private',target:'/data',access:'exclusive',retainedOnDelete:true,quotaEnforced:false}];effectiveSpec.permissions.filesystem=[{path:'/data',access:'read-write',source:'app-owned'}];effectiveSpec.permissions.incoming='none';effectiveSpec.secretRefs=[{provider:'app-owned-file',path:'/data/.password',exportable:false}];warnings.push({code:'DATABASE_PRIVATE_ACCESS',message:'Only the private container socket is enabled. Network clients, shared storage, replication and automatic database upgrades are not available.'},{code:'STORAGE_QUOTA_UNAVAILABLE',message:'Data is retained on this computer. A per-app disk quota is not enforced; monitor available disk space.'});}
    return {ready:blockers.length===0,blockers,warnings,reasons,effectiveSpec,artifact:artifact?{...artifact}:null};
  }
  async deploy(app,{signal,update}){
    if(this.servers.has(app.id))throw new AppError('APP_BUSY','This service is already running.','Stop it before starting it again.',409);
    const file=app.artifact.path;if(file&&digest(await bounded(file))!==app.effectiveSpec.artifactDigest)throw new AppError('ARTIFACT_CHANGED','The artifact changed before execution.','Review a new plan.',409);
    if(app.effectiveSpec.execution==='container'){if(!this.native)throw new AppError('NATIVE_UNAVAILABLE','The container engine is unavailable.','Connect a native execution computer.',503);return await this.native.deploy(app,{signal,update});}
    if(app.effectiveSpec.kind==='job'){
      await update({phase:'running',message:'Processing the approved input.'});
      const receipt=await runWasmArtifact(file,{...app.effectiveSpec.resources,profile:'ai-untrusted',inputText:app.effectiveSpec.inputs.text??'',signal,stateRoot:path.join(this.root,'wasm')});
      if(receipt.outcome!=='succeeded')throw new AppError('WASM_EXECUTION_FAILED','The app did not finish successfully.','Review its limits and execution record.',422);
      return {phase:'succeeded',message:'Your result is ready.',result:{text:receipt.stdout??receipt.output?.stdout??'',receiptId:receipt.receiptId,outcome:receipt.outcome}};
    }
    const module=await this.profilesModule();let active=0;const controllers=new Set(),health={status:'checking',checkedAt:null};
    const invoke=async(signal)=>await module.runWasmP3HttpArtifact(file,{...app.effectiveSpec.resources,experimental:app.intent.experimental&&this.experimental,signal,request:{method:'POST',path:'/',headers:[['content-type','application/json']],bodyBase64:Buffer.from(JSON.stringify(app.effectiveSpec.inputs)).toString('base64')}});
    const server=createServer(async(req,res)=>{
      if(!['GET','HEAD'].includes(req.method)||req.url!=='/'){res.writeHead(404);res.end();return;}
      if(active>=app.effectiveSpec.resources.maxConcurrent){res.writeHead(503,{'retry-after':'1'});res.end('The app is busy. Try again shortly.');return;}
      active++;const abort=new AbortController();controllers.add(abort);res.on('close',()=>{if(!res.writableEnded)abort.abort();});
      try{const result=await invoke(abort.signal);if(result.outcome&&result.outcome!=='succeeded')throw new Error('worker failure');const bytes=Buffer.from(result.bodyBase64??'','base64');if(bytes.length>1024*1024)throw new Error('response limit');health.status=(result.status??200)<400?'ready':'not-ready';health.checkedAt=new Date().toISOString();res.writeHead(result.status??200,{'content-type':'text/html; charset=utf-8','content-security-policy':"default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; sandbox",'x-content-type-options':'nosniff'});res.end(req.method==='HEAD'?undefined:bytes);}
      catch {if(!abort.signal.aborted){health.status='not-ready';health.checkedAt=new Date().toISOString();}if(!res.destroyed){res.writeHead(502,{'content-type':'text/plain'});res.end('The app could not complete the request.');}}
      finally{active--;controllers.delete(abort);}
    });
    await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(0,'127.0.0.1',resolve);});
    const url=`http://127.0.0.1:${server.address().port}/`;this.servers.set(app.id,{server,controllers,url,health});
    try {const response=await fetch(url,{signal:AbortSignal.any([signal,AbortSignal.timeout(app.effectiveSpec.resources.timeoutMs+60000)])});if(!response.ok)throw new Error('readiness');await response.arrayBuffer();}
    catch(e){await this.stop(app);throw new AppError('READINESS_FAILED','The app started but did not answer its readiness request.','Review the execution profile and resource limits.',422);}
    return {phase:'ready',message:'The app answered a local readiness request.',url,readiness:{status:'ready',checkedAt:new Date().toISOString()}};
  }
  async observe(app){if(app.effectiveSpec.execution==='container')return await this.native?.observe(app)??{phase:'unknown',message:'The execution computer is unavailable.'};if(app.kind==='job')return app.observed;const service=this.servers.get(app.id);if(!service)return {phase:'stopped',message:'The local service is stopped. Start it again to use it.'};return {phase:service.health.status==='ready'?'ready':'running',message:service.health.status==='ready'?'The most recent local request completed successfully.':'The service is listening, but its most recent request did not pass readiness.',url:service.url,readiness:{...service.health}};}
  async stop(app){if(app.effectiveSpec.execution==='container')return await this.native?.stop(app);const service=this.servers.get(app.id);if(service){for(const c of service.controllers)c.abort();service.server.closeAllConnections();await new Promise(r=>service.server.close(r));this.servers.delete(app.id);}}
  async remove(app){await this.stop(app);if(app.effectiveSpec.execution==='container')await this.native?.remove(app);}
  async close(){for(const [id]of this.servers)await this.stop({id,effectiveSpec:{execution:'wasm'}});}
}
