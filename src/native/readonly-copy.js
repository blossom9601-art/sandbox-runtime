// Reclaim the private immutable OCI copy only. Image layers, the compiled
// config, operation ledger, recordings and external volumes are not scratch.
import {lstatSync,readFileSync,realpathSync} from 'node:fs';
import {join} from 'node:path';
import {digest,protocol,processIdentity,requireAccess as check} from './rootless-profile.js';

export const discardOnStop = 'discard-readonly-on-stop/v1';
const name = /^[0-9a-f]{20}$/;
function stat(path){
  try{return lstatSync(path);}catch(error){if(error.code==='ENOENT')return null;throw error;}
}
function ownDirectory(path){
  const st=stat(path);
  check(st?.isDirectory() && st.uid===process.getuid() && realpathSync(path)===path,'COPY_PATH_UNCONFIRMED');
}
export function hasChildMount(text,directory){
  const entries=text.trim().split('\n');
  return entries.some(line=>{
    const value=line.split(' ')[4];
    check(value?.startsWith('/'),'MOUNT_STATE_UNKNOWN');
    const path=value.replace(/\\([0-7]{3})/g,(_,n)=>String.fromCharCode(parseInt(n,8)));
    return path===directory || path.startsWith(directory+'/');
  });
}

function stopped({rec,group,runtime,closed}){
  const id=rec.containerId;
  check(rec.protocol===protocol && name.test(id) && name.test(rec.runtimeGeneration) &&
    rec.effectiveMode==='rootless' && rec.ready===false && ['stopped','failed'].includes(rec.state) &&
    (!rec.accelerator || rec.deviceRelease) && (!rec.weights || rec.weightRelease) &&
    group.endsWith('/swa-'+id) && !stat(group) && !stat(join(runtime,id)) && closed(),
    'COPY_OWNER_ACTIVE');
  if(rec.process){
    const {pid,start}=rec.process;
    check(Number.isSafeInteger(pid) && pid>1 && typeof start==='string' && /^\d+$/.test(start) &&
      (!stat('/proc/'+pid) || processIdentity(pid).start!==start),'COPY_PROCESS_UNCONFIRMED');
  }
}
// Caller owns the private state writer. Only the daemon can request cleanup,
// and only after an explicit lifecycle policy was recorded for this revision.
export async function releaseCopy(ctx){
  const {state,rec,store}=ctx;
  check(process.platform==='linux' && process.getuid()!==0 && rec.rootfsPolicy===discardOnStop,
    'COPY_POLICY_REQUIRED');
  stopped(ctx);
  const id=rec.containerId;
  const target=join(state,'snapshots','snapshots','active',id);
  const root=join(target,'rootfs');
  ownDirectory(state);
  ownDirectory(ctx.runtime);
  ownDirectory(join(state,'snapshots','snapshots','active'));
  const snapshot=await store.inspectSnapshot({snapshotId:id});
  // Crash after the metadata commit, before updating the operation ledger.
  if(!snapshot && !stat(target))return {removed:false,absent:true};
  check(snapshot?.id===id && snapshot.rootfsPath===root && snapshot.imageManifestDigest===rec.imageDigest &&
    /^sha256:[0-9a-f]{64}$/.test(rec.imageDigest),'COPY_BINDING_MISMATCH');
  if(stat(target)){
    ownDirectory(target);
    if(stat(root))ownDirectory(root);
  }
  const config=join(state,'bundles',id,'config.json');
  check(stat(config)?.isFile() && realpathSync(config)===config,'COPY_CONFIG_UNCONFIRMED');
  const bytes=readFileSync(config);
  check(digest(bytes)===rec.configDigest,'COPY_CONFIG_UNCONFIRMED');
  const {root:fs,annotations:labels,mounts}=JSON.parse(bytes);
  check(fs?.path===root && fs.readonly===true && labels?.['dev.stackliner.native.container-id']===id &&
    labels['dev.stackliner.native.snapshot-id']===id && labels['dev.stackliner.native.image-digest']===rec.imageDigest &&
    Array.isArray(mounts) && mounts.every(m=>['proc','tmpfs','devpts','sysfs'].includes(m.type) ||
      m.options?.includes('ro')),'COPY_NOT_DISPOSABLE');
  stopped(ctx);
  check(!hasChildMount(readFileSync('/proc/self/mountinfo','utf8'),target),'COPY_MOUNTED');
  const result=await store.deleteSnapshot({snapshotId:id});
  check(result.removed===true && result.snapshotId===id && !stat(target),'COPY_CLEANUP_UNCONFIRMED');
  return {removed:true,absent:true};
}
