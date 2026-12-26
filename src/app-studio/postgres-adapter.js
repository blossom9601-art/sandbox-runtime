import {readFile} from 'node:fs/promises';
import {randomUUID} from 'node:crypto';
import {NativeWebsiteAdapter,validateNativeWebsiteResources} from './native-adapter.js';
import {verifyAdmittedWorkloadIr,createNativeWorkloadAdmission} from '../native/workload-admission.js';
import {AppError,digest} from './contracts.js';

const missing=error=>['NATIVE_CONTAINER_NOT_FOUND','SANDSHIM_CONTAINER_NOT_FOUND','SANDSHIM_CONTAINER_ALREADY_DELETED'].includes(error?.code);
export class NativePostgresAdapter extends NativeWebsiteAdapter {
  async config(){
    const value=JSON.parse(await readFile(this.templateFile,'utf8'));
    if(value.schema!=='app-studio.native-postgres-template/v1'||value.recipe!=='postgres-17/v1'||!this.trustPolicyFile)throw new AppError('NATIVE_TEMPLATE_UNQUALIFIED','The database template is not qualified.','Install an operator-qualified PostgreSQL image.',503);
    const verified=verifyAdmittedWorkloadIr(value.workloadIr,{capabilityTrustPolicy:JSON.parse(await readFile(this.trustPolicyFile,'utf8')),now:()=>new Date()});
    if(value.reference!==verified.sourceReference||!value.reference.endsWith(`@${verified.sourceDigest}`))throw new AppError('OCI_TEMPLATE_DIGEST_MISMATCH','The database image does not match its admission.','Review the qualified database template.',409);
    const e=value.workloadIr.effective,m=e?.filesystem?.mounts;
    if(e?.network?.defaultPolicy!=='deny'||e.network.egress?.length||e?.filesystem?.root?.readOnly!==true||m?.length!==1||m[0].type!=='managed'||m[0].name!=='app-data'||m[0].target!=='/data'||m[0].readOnly!==false)throw new AppError('NATIVE_TEMPLATE_PERMISSIONS','The database requires exactly one private data mount and denied outgoing connections.','Qualify the private database template.',409);
    return {...value,admittedResources:validateNativeWebsiteResources(value.workloadIr)};
  }
  async template(){const c=await this.config();return {id:'postgres-database',artifactType:'oci',version:'1.0.0',reference:c.reference,digest:c.workloadIr.source.digest,admissionDigest:digest(c.workloadIr),resources:c.admittedResources};}
  async deploy(app,{signal,update}){
    const c=await this.config(),limits=c.admittedResources;
    if(app.artifact.admissionDigest!==digest(c.workloadIr)||!(await this.inspectArtifact(app.artifact)).verified||app.effectiveSpec.storage?.[0]?.type!=='managed-private'||app.effectiveSpec.resources.memoryBytes!==limits.memoryBytes||app.effectiveSpec.resources.cpus!==limits.cpus)throw new AppError('NATIVE_ADMISSION_CHANGED','The database settings no longer match admission.','Review a new deployment plan.',409);
    const client=await this.client(),request=()=>({context:this.context('database'),containerId:app.id});
    let current;try{current=(await client.inspectContainer(request())).container;}catch(error){if(!missing(error))throw error;}
    if(current?.state==='running')throw new AppError('APP_ALREADY_RUNNING','The database is already running.','Open its existing details.',409);
    if(signal?.aborted)throw new AppError('CANCELLED','Deployment was cancelled.','Retry when ready.');
    // The password is generated inside the isolated container and never travels
    // through an environment variable, control-plane record, response or log.
    const command=['/bin/sh','-ec',`umask 077
if [ ! -f /data/db/PG_VERSION ]; then
  mkdir -p /data/db
  dd if=/dev/urandom bs=32 count=1 2>/dev/null | base64 > /data/.password
  /usr/lib/postgresql/17/bin/initdb -D /data/db --username=postgres --auth-local=peer --auth-host=scram-sha-256 --pwfile=/data/.password >/data/init.log 2>&1
fi
exec /usr/lib/postgresql/17/bin/postgres -D /data/db -c listen_addresses=127.0.0.1 -c unix_socket_directories=/dev/shm -c shared_buffers=32MB -c max_connections=20`];
    if(!current||current.state==='deleted')await client.createContainer({...request(),reference:c.reference,workloadAdmission:createNativeWorkloadAdmission(c.workloadIr),spec:{name:app.id,image:c.reference,command,managedData:true,ports:[],resources:{cpus:limits.cpus,memory:`${limits.memoryBytes}B`,pids:limits.pids??64},security:{readOnlyRootFilesystem:true,noNewPrivileges:true,network:'none',user:'999:999',capDrop:['ALL']}}});
    let started=false;
    try{
      if(signal?.aborted)throw new AppError('CANCELLED','Deployment was cancelled.','Retry when ready.');
      await client.startContainer({...request(),workloadAdmission:createNativeWorkloadAdmission(c.workloadIr,{nonce:randomUUID()})});started=true;
      await update({phase:'running',message:'Starting the database and checking an SQL query.'});
      for(let i=0;i<120;i++){if(signal?.aborted)throw new AppError('CANCELLED','Deployment was cancelled.','Retry when ready.');const state=await this.observe(app);if(state.phase==='ready')return state;await new Promise(r=>setTimeout(r,250));}
      throw new AppError('DATABASE_READINESS_FAILED','The database did not accept its readiness query.','Inspect the runtime and retained data before retrying.',422);
    }catch(error){if(started)await this.stop(app);throw error;}
  }
  async observe(app){
    const client=await this.client(),request={context:this.context('database-readiness'),containerId:app.id};
    const {container}=await client.inspectContainer(request);
    if(container.state!=='running')return {phase:['stopped','exited'].includes(container.state)?'stopped':'unknown',message:'The database is not running.'};
    try{
      const result=await client.exec({...request,command:['/usr/lib/postgresql/17/bin/psql','-h','/dev/shm','-U','postgres','-d','postgres','-Atqc','SELECT 1']});
      if(result.exitCode===0&&String(result.stdout??'').trim()==='1')return {phase:'ready',message:'PostgreSQL answered its SQL readiness query.',readiness:{status:'ready',checkedAt:new Date().toISOString()},access:{type:'private-container-socket',path:'/dev/shm',networkExposed:false},storage:{retained:true,shared:false,quotaEnforced:false}};
    }catch{}
    return {phase:'running',message:'Waiting for PostgreSQL to answer its readiness query.'};
  }
}

export class NativeTemplateRouter {
  constructor(adapters){this.adapters=adapters;}
  adapter(id){const selected=this.adapters[id];if(!selected)throw new AppError('NATIVE_TEMPLATE_UNAVAILABLE','This native template is not installed.','Install the qualified example.',503);return selected;}
  async probe(){const results=await Promise.all(Object.values(this.adapters).map(a=>a.probe()));return {available:results.some(r=>r.available),features:['loopback-ingress','default-deny-egress','read-only-root','private-retained-data']};}
  template(id='container-website'){return this.adapter(id).template();}
  inspectArtifact(artifact){return this.adapter(artifact.id).inspectArtifact(artifact);}
  deploy(app,options){return this.adapter(app.effectiveSpec.templateId).deploy(app,options);}
  observe(app){return this.adapter(app.effectiveSpec.templateId).observe(app);}
  stop(app){return this.adapter(app.effectiveSpec.templateId).stop(app);}
  remove(app){return this.adapter(app.effectiveSpec.templateId).remove(app);}
}
