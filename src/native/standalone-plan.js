import { compileWorkloadIntent,normalizeWorkloadIntent } from '../workload-intent.js';
import { account,hostId,protocol,profileFor,validateLimits,digest,requireAccess as check } from './rootless-profile.js';

export const standaloneVersion='sandbox.private-workload/v1';
const features=['no-new-privileges','process-monitor','rootfs-mount','seccomp','user-namespace',
  'flight-recorder','default-deny-network','cgroup-v2','rootless-service-v1'];
export function privateCapability(observation){
  return {backend:'native-container',available:observation?.protocol===protocol &&
    observation.rootless===true && observation.daemonUid>0 &&
    observation.daemonGid>0 && observation.uidMappings?.every(x=>x.hostID>0)===true &&
    observation.gidMappings?.every(x=>x.hostID>0)===true,features:[...features]};
}
const bytes=t=>Number.parseInt(t,10)*(t.endsWith('Gi')?2**30:2**20);
function keys(obj,allowed){
  check(obj && typeof obj==='object' && !Array.isArray(obj) &&
    Object.keys(obj).every(k=>allowed.includes(k)),'UNSUPPORTED_FIELD');
}
function empty(items){return items===undefined || (Array.isArray(items)&&!items.length);}
function bounds(value,min,max){
  check(Number.isSafeInteger(value) && value>=min && value<=max,'POLICY_RANGE');
}
export function standalonePlan(raw,observation,policy,images) {
  // Do not trust a caller-supplied effective configuration or admitted IR.
  const intent=normalizeWorkloadIntent(raw);
  const {identity,lifecycle,filesystem,network,placement,source,workload,resources,intent:constraints}=intent;
  check(source.type==='oci' && constraints.runtimeMode && !constraints.privileged,'EXPLICIT_PROFILE_REQUIRED');
  const selected=profileFor(constraints.runtimeMode,observation);
  const capability=privateCapability(observation);
  check(capability.available && selected.effective==='rootless','ROOTLESS_REQUIRED');
  const ir=compileWorkloadIntent(intent,{capabilities:[capability]});
  check(ir.decision.status==='ADMITTED' && ir.effective.selectedMode==='rootless','NO_ELIGIBLE_NODE');
  check(workload.namespace===policy.projectId && policy.users.includes(identity.runAs),'LOCAL_SCOPE_DENIED');
  keys(identity,['runAs','serviceAccount','secretLeases']);
  keys(lifecycle,['leaseHours']);
  keys(filesystem,['root','mounts']);
  keys(filesystem.root,['readOnly']);
  keys(placement,[]);
  keys(constraints.state,['mode']);
  keys(source.signature,['required','trustedKeys']);
  keys(network,['defaultPolicy','ingress','egress']);
  keys(raw.resources,['cpu','memory','pids','gpu']);
  keys(raw.resources.cpu,['request','limit']);keys(raw.resources.memory,['request','limit']);keys(raw.resources.pids,['limit']);
  if(raw.resources.gpu!==undefined)keys(raw.resources.gpu,['required']);
  check(!Object.hasOwn(raw.resources,'gpu')||raw.resources.gpu.required===false,'GPU_NOT_VERIFIED');
  check(!identity.serviceAccount && empty(identity.secretLeases) && constraints.state.mode==='ephemeral' &&
    filesystem.root.readOnly===true && empty(filesystem.mounts) && network.defaultPolicy==='deny' &&
    empty(network.ingress) && empty(network.egress) && source.signature.required===false && empty(source.signature.trustedKeys) &&
    ![intent.audit.commandTrace,intent.audit.fileTrace,intent.audit.networkTrace].some(v=>['required','full'].includes(v)),
    'PROFILE_UNSUPPORTED');
  const image=images?.[source.digest];
  check(image && image.reference===source.reference,'IMAGE_NOT_ALLOWED');
  const {uid,gid}=account(identity.runAs);
  const effectiveIds={uid:hostId(observation.uidMappings,uid),gid:hostId(observation.gidMappings,gid)};
  const resource={runtimeMode:constraints.runtimeMode,user:identity.runAs,cpu:resources.cpu.limit,
    memoryBytes:bytes(resources.memory.limit),pids:resources.pids.limit,network:'none',replicas:1,
    imageDigest:source.digest,leaseHours:lifecycle.leaseHours};
  const limits=validateLimits(resource);
  check(bytes(resources.memory.request)<=resource.memoryBytes,'RESOURCE_LIMITS_INVALID');
  bounds(resource.cpu,1,policy.maxCpu);
  bounds(resource.memoryBytes,33554432,policy.maxMemoryBytes);
  bounds(resource.pids,16,policy.maxPids);
  bounds(resource.leaseHours,1,policy.maxLeaseHours);
  const profile={schema:standaloneVersion,mode:'standalone',nodeId:observation.nodeId,
    projectId:policy.projectId,effectiveSubject:'uid:'+observation.daemonUid,name:workload.name,
    owner:observation.daemonUid,intentDigest:ir.intentDigest,irDigest:ir.irDigest,
    selectedMode:selected.effective,reason:selected.reason,resource,limits,effectiveIds,
    mappings:{uid:observation.uidMappings,gid:observation.gidMappings},
    storage:{readOnly:true,volumeTransfer:false},network:'none',deviceAccess:false};
  return {...profile,planDigest:digest(JSON.stringify(profile))};
}

export function privatePolicy(settings){
  const policy=settings.execution;
  check(policy?.mode==='standalone' && /^[a-z0-9][a-z0-9-]{0,61}$/.test(policy.projectId) &&
    Array.isArray(policy.users) && policy.users.length>0,'PRIVATE_POLICY_REQUIRED');
  keys(policy,['mode','projectId','users','maxCpu','maxMemoryBytes','maxPids','maxLeaseHours','maxRunning','logMode']);
  check(['off','volatile-stdout'].includes(policy.logMode??'off'),'LOCAL_LOG_POLICY_INVALID');
  policy.users.forEach(account);
  bounds(policy.maxCpu,1,256);bounds(policy.maxMemoryBytes,33554432,2**50);
  bounds(policy.maxPids,16,32768);bounds(policy.maxLeaseHours,1,8760);bounds(policy.maxRunning,1,1000);
  check(Object.keys(settings.images||{}).length>0 && !settings.approvalPublicKey,'PRIVATE_POLICY_REQUIRED');
  return policy;
}
