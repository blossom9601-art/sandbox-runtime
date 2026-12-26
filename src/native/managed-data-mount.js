import { mkdir, lstat, realpath, chown, writeFile, readFile } from 'node:fs/promises';
import path from 'node:path';
import { SandboxError } from '../errors.js';
import { verifyNativeWorkloadAdmission } from './workload-admission.js';

const fail = () => { throw new SandboxError('Managed data requires an exact admitted private /data mount owned by this container.', {code:'OCI_MANAGED_DATA_DENIED',exitCode:3}); };
async function directory(filename) {
  await mkdir(filename,{mode:0o700}).catch(error=>{if(error.code!=='EEXIST')throw error;});
  const stat=await lstat(filename);
  if(!stat.isDirectory()||stat.isSymbolicLink()||await realpath(filename)!==path.resolve(filename))fail();
}

// A container owns one private data directory. No user-supplied host paths,
// cross-container attachment, shared writers or implicit permanent deletion.
export async function managedDataMount({bundleRoot,containerId,spec,workloadAdmission,rootless,user}) {
  if(spec.managedData===undefined)return [];
  if(rootless||spec.managedData!==true||!/^app-[a-f0-9-]{36}$/.test(containerId)||user.uid===0||!Number.isInteger(user.uid)||!Number.isInteger(user.gid))fail();
  verifyNativeWorkloadAdmission(workloadAdmission);
  const mounts=workloadAdmission.workloadIr.effective?.filesystem?.mounts;
  if(!Array.isArray(mounts)||mounts.length!==1||JSON.stringify(Object.keys(mounts[0]).sort())!==JSON.stringify(['name','readOnly','target','type'])||mounts[0].type!=='managed'||mounts[0].name!=='app-data'||mounts[0].target!=='/data'||mounts[0].readOnly!==false)fail();
  const base=path.join(path.dirname(bundleRoot),'app-data');
  await directory(base);
  const owned=path.join(base,containerId);await directory(owned);
  const marker=path.join(owned,'owner.json');
  const identity={schema:'sandbox.native.managed-data/v1',containerId,uid:user.uid,gid:user.gid,access:'exclusive',deleteWithApp:false};
  try{await writeFile(marker,JSON.stringify(identity),{flag:'wx',mode:0o600});}
  catch(error){if(error.code!=='EEXIST')throw error;const stat=await lstat(marker);if(!stat.isFile()||stat.isSymbolicLink()||JSON.stringify(JSON.parse(await readFile(marker,'utf8')))!==JSON.stringify(identity))fail();}
  const source=path.join(owned,'data');await directory(source);
  if(process.platform==='linux')await chown(source,user.uid,user.gid);
  return [{destination:'/data',type:'bind',source,options:['rbind','rw','nosuid','nodev','noexec']}];
}
