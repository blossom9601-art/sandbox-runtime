import { readFile } from 'node:fs/promises';
import { randomUUID } from 'node:crypto';
import { SandshimRpcClient } from '../native/shim/sandshim-rpc.js';
import { createOperationContext } from '../native/contracts.js';
import { createNativeWorkloadAdmission, verifyAdmittedWorkloadIr } from '../native/workload-admission.js';
import { AppError, digest } from './contracts.js';

const escape=value=>String(value).replaceAll('&','&amp;').replaceAll('<','&lt;').replaceAll('>','&gt;').replaceAll('"','&quot;');
const missing=error=>['NATIVE_CONTAINER_NOT_FOUND','SANDSHIM_CONTAINER_NOT_FOUND','CONTAINER_NOT_FOUND','NOT_FOUND','SANDSHIM_CONTAINER_ALREADY_DELETED'].includes(error?.code);
export function validateNativeWebsiteResources(ir){
  const resources=ir.effective?.resources,cpus=resources?.cpu?.limit;
  const match=/^(\d+)\s*(b|ki|kib|mi|mib|gi|gib)?$/i.exec(String(resources?.memory?.limit??''));
  const units={b:1,ki:1024,kib:1024,mi:1024**2,mib:1024**2,gi:1024**3,gib:1024**3};
  const memoryBytes=match?Number(match[1])*(units[match[2]?.toLowerCase()]??1):NaN;
  const pids=resources?.pids?.limit;
  // Match every admitted controller; disabled GPU requests are normalization metadata.
  if(!resources||Object.keys(resources).some(key=>!['cpu','memory','pids','gpu'].includes(key))||Object.keys(resources.cpu??{}).some(key=>!['request','limit'].includes(key))||Object.keys(resources.memory??{}).some(key=>!['request','limit'].includes(key))||Object.keys(resources.pids??{}).some(key=>key!=='limit')||Object.keys(resources.gpu??{}).some(key=>key!=='required')||resources.gpu?.required===true||(pids!==undefined&&(!Number.isInteger(pids)||pids<16||pids>32768))||!Number.isFinite(cpus)||cpus<=0||cpus>256||!Number.isSafeInteger(memoryBytes)||memoryBytes<16777216||memoryBytes>268435456||(resources.cpu.request!==undefined&&resources.cpu.request!==cpus)||(resources.memory.request!==undefined&&String(resources.memory.request)!==String(resources.memory.limit)))throw new AppError('NATIVE_RESOURCE_UNENFORCED','The native admission record requests resource controls this adapter cannot enforce exactly.','Qualify a template with exact CPU, memory and PID limits and no GPU requirement.',409);
  return {cpus,memoryBytes,...(pids===undefined?{}:{pids})};
}
// Only a prequalified BusyBox HTTP example is accepted. No host build scripts,
// Docker/Podman/containerd, registry download or user-controlled shell source.
export class NativeWebsiteAdapter {
  constructor({root,templateFile,trustPolicyFile}){this.root=root;this.templateFile=templateFile;this.trustPolicyFile=trustPolicyFile;}
  context(action){return createOperationContext({actor:{id:'sandbox-app-studio',type:'service',roles:['native-runtime-operator']},source:`app-studio-${action}`});}
  async client(){return await SandshimRpcClient.fromRoot({root:this.root,timeoutMs:180000});}
  async config(){
    const value=JSON.parse(await readFile(this.templateFile,'utf8'));
    if(value.schema!=='app-studio.native-website-template/v1'||value.recipe!=='busybox-httpd/v1'||!value.workloadIr||!this.trustPolicyFile)throw new AppError('NATIVE_TEMPLATE_UNQUALIFIED','The native website example has no verified admission policy.','Install an operator-qualified offline website bundle.',503);
    const policy=JSON.parse(await readFile(this.trustPolicyFile,'utf8'));
    const verified=verifyAdmittedWorkloadIr(value.workloadIr,{capabilityTrustPolicy:policy,now:()=>new Date()});
    if(!value.reference?.endsWith(`@${verified.sourceDigest}`)||value.reference!==verified.sourceReference)throw new AppError('OCI_TEMPLATE_DIGEST_MISMATCH','The website image and admission record do not match.','Reinstall the qualified image and admission record.',409);
    const effective=value.workloadIr.effective;
    if(effective?.network?.defaultPolicy!=='deny'||effective?.filesystem?.root?.readOnly!==true||effective?.filesystem?.mounts?.length)throw new AppError('NATIVE_TEMPLATE_PERMISSIONS','This website template requests unsupported permissions.','Use a read-only image with denied external connections and no host mounts.',409);
    return {...value,admittedResources:validateNativeWebsiteResources(value.workloadIr)};
  }
  async template(){const c=await this.config();return {id:'container-website',artifactType:'oci',version:'1.0.0',reference:c.reference,digest:c.workloadIr.source.digest,admissionDigest:digest(c.workloadIr),resources:c.admittedResources};}
  async probe(){try{await this.config();const p=await(await this.client()).probe({context:this.context('probe')});return {available:p.available===true&&p.lifecycleBackend===true,version:p.backend?.version,features:['loopback-ingress','default-deny-egress','read-only-root']};}catch{return {available:false};}}
  async inspectArtifact(artifact){const c=await this.config();if(artifact.reference!==c.reference||artifact.digest!==c.workloadIr.source.digest||artifact.admissionDigest!==digest(c.workloadIr))return {verified:false};const client=await this.client();const image=await client.inspectImage({context:this.context('inspect-image'),reference:artifact.reference});await client.verifyImage({context:this.context('verify-image'),reference:artifact.reference});return {verified:image?.manifest?.digest===artifact.digest};}
  async deploy(app,{signal,update}){
    const c=await this.config();if(digest(c.workloadIr)!==app.artifact.admissionDigest||!(await this.inspectArtifact(app.artifact)).verified)throw new AppError('NATIVE_ADMISSION_CHANGED','The image or native admission policy changed after review.','Review a new execution plan.',409);
    const limits=c.admittedResources;
    if(!limits||app.effectiveSpec.resources.memoryBytes!==limits.memoryBytes||(app.effectiveSpec.resources.cpus!==undefined&&app.effectiveSpec.resources.cpus!==limits.cpus))throw new AppError('NATIVE_RESOURCE_MISMATCH','The reviewed resource limits differ from the signed native template.','Review the exact limits approved for this template.',409);
    const client=await this.client(),id=app.id;
    const html=`<!doctype html><html><meta charset="utf-8"><meta name="viewport" content="width=device-width"><title>${escape(app.effectiveSpec.inputs.title)}</title><style>body{font:16px system-ui;max-width:720px;margin:12vh auto;padding:24px;color:#16263b}h1{font-size:40px}p{line-height:1.7;white-space:pre-wrap}</style><h1>${escape(app.effectiveSpec.inputs.title)}</h1><p>${escape(app.effectiveSpec.inputs.message)}</p></html>`;
    const command=['/bin/sh','-c','umask 077; mkdir -p /dev/shm/site; printf "%s" "$APP_HTML_BASE64" | /bin/busybox base64 -d > /dev/shm/site/index.html; exec /bin/busybox httpd -f -p 8080 -h /dev/shm/site'];
    let existing=null;try{existing=(await client.inspectContainer({context:this.context('inspect'),containerId:id})).container;}catch(e){if(!missing(e))throw e;}
    if(existing?.state==='running')throw new AppError('APP_ALREADY_RUNNING','The container is already running.','Stop it before starting a new operation.',409);
    if(signal?.aborted)throw new AppError('CANCELLED','The app was stopped before it started.','Start it when you are ready.');
    if(!existing||existing.state==='deleted')await client.createContainer({context:this.context('create'),containerId:id,reference:c.reference,workloadAdmission:createNativeWorkloadAdmission(c.workloadIr,{nonce:`create:${randomUUID()}`}),spec:{name:id,image:c.reference,command,env:{APP_HTML_BASE64:Buffer.from(html).toString('base64')},ports:[{hostIp:'127.0.0.1',hostPort:0,targetPort:8080,protocol:'tcp'}],security:{readOnlyRootFilesystem:true,noNewPrivileges:true,network:'none',capDrop:['ALL'],user:'65534:65534'},resources:{cpus:limits.cpus,memory:`${limits.memoryBytes}B`,...(limits.pids===undefined?{}:{pids:limits.pids})}}});
    if(signal?.aborted)throw new AppError('CANCELLED','The app was stopped before it started.','Start it when you are ready.');
    let started=false;
    try {
    await client.startContainer({context:this.context('start'),containerId:id,workloadAdmission:createNativeWorkloadAdmission(c.workloadIr,{nonce:`start:${randomUUID()}`})});
    started=true;
    await update({phase:'running',message:'The container is running. Checking its web address.'});
    for(let attempt=0;attempt<20;attempt++){if(signal?.aborted){throw new AppError('CANCELLED','The app was stopped.','Start it when you are ready.');}const status=await this.observe(app);if(status.phase==='ready')return status;await new Promise(r=>setTimeout(r,250));}
    await this.stop(app);throw new AppError('READINESS_FAILED','The website did not answer a local request.','Review its native runtime and image compatibility.',422);
    } catch(error) { if(started) { try { await this.stop(app); } catch(cleanupError) { throw new AppError('NATIVE_CLEANUP_FAILED','The website failed to start cleanly and its stopped state could not be confirmed.','Reconnect to the native runtime and stop this app before retrying.',503,'The container may still be running.'); } } throw error; }
  }
  async observe(app){const r=await(await this.client()).inspectContainer({context:this.context('inspect'),containerId:app.id});const c=r.container;if(c?.state!=='running')return {phase:c?.state==='stopped'?'stopped':'unknown',message:'The container is not running.'};const mapping=c.network?.publishedPorts?.find(x=>x.targetPort===8080&&x.hostIp==='127.0.0.1');if(!mapping)return {phase:'running',message:'Waiting for the local website address.'};const url=`http://127.0.0.1:${mapping.hostPort}/`;try{const response=await fetch(url,{signal:AbortSignal.timeout(1000),redirect:'error'});if(response.ok){await response.arrayBuffer();return {phase:'ready',message:'The website answered its local readiness request.',url,readiness:{status:'ready',checkedAt:new Date().toISOString()}};}}catch{}return {phase:'running',message:'The website is not ready yet.'};}
  async stop(app){
    const client=await this.client();
    let current;try{current=await client.inspectContainer({context:this.context('inspect-stop'),containerId:app.id,includeDeleted:true});}catch(error){if(missing(error))return {container:null};throw error;}
    if(['created','stopped','exited','deleted'].includes(current.container?.state))return current;
    try{return await client.stopContainer({context:this.context('stop'),containerId:app.id,timeoutMs:5000});}
    catch(error){if(missing(error))return {container:null};if(error.code==='SANDSHIM_STOP_STATE_INVALID'){const after=await client.inspectContainer({context:this.context('inspect-stop'),containerId:app.id,includeDeleted:true});if(['created','stopped','exited','deleted'].includes(after.container?.state))return after;}throw error;}
  }
  async remove(app){await this.stop(app);try{return await(await this.client()).deleteContainer({context:this.context('delete'),containerId:app.id});}catch(error){if(missing(error))return {container:null};throw error;}}
}
