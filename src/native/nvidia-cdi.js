// Narrow, compute-only subset of CDI. The node administrator pins the
// normalized file. Never translate arbitrary OCI edits, hooks or env.
import {realpathSync,lstatSync,readFileSync,accessSync,constants} from 'node:fs';
import {dirname,relative,join,resolve} from 'node:path';
import {execFile} from 'node:child_process';
import {promisify} from 'node:util';
import {digest,requireAccess as check} from './rootless-profile.js';

export const gpuSchema='sandbox.nvidia-exclusive/v1';
const execute=promisify(execFile);
const id=x=>typeof x==='string' && /^GPU-[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(x);
const device=/^\/dev\/nvidia(0|[1-9][0-9]{0,3})$/;
const shared=new Set(['/dev/nvidiactl','/dev/nvidia-uvm']);
const library=/^\/usr\/lib(?:64|\/(?:x86_64|aarch64)-linux-gnu)\/(libcuda|libnvidia-ptxjitcompiler|libnvidia-nvvm|libnvidia-gpucomp|libnvidia-fatbinaryloader|libnvidia-ml)\.so((?:\.\d+){1,5})$/;
const exact=(x,keys)=>x && typeof x==='object' && !Array.isArray(x) && Object.keys(x).every(k=>keys.includes(k));
const invalid='GPU_CDI_INVALID';

export function rootOwned(path,directory=false){
  check(typeof path==='string' && path===resolve(path) && path===realpathSync(path),'GPU_UNTRUSTED_PATH');
  let p=path;
  while(p!=='/'){
    const st=lstatSync(p);
    check(st.uid===0 && !(st.mode&0o022) && (directory||p!==path ? st.isDirectory():st.isFile()),'GPU_UNTRUSTED_PATH');
    p=dirname(p);
  }
  return path;
}
export function pinnedJson(file,sha256){
  check(lstatSync(rootOwned(file)).size<=256*1024,'GPU_PROFILE_SIZE');
  const bytes=readFileSync(file);
  check(/^sha256:[a-f0-9]{64}$/.test(sha256) && digest(bytes)===sha256,'GPU_PROFILE_CHANGED');
  return JSON.parse(bytes);
}
function editDevice(x,common){
  check(exact(x,['path','hostPath','type','permissions']) && typeof x.path==='string' &&
    (x.hostPath??x.path)===x.path && (x.type??'c')==='c' && x.permissions==='rw' &&
    (common?shared.has(x.path):device.test(x.path)),invalid);
  return {type:'bind',source:x.path,destination:x.path,options:['bind','nosuid','noexec']};
}
function editLibrary(x){
  const a=library.exec(x?.hostPath),b=library.exec(x?.containerPath);
  check(exact(x,['hostPath','containerPath','options','type']) && typeof x.hostPath==='string' &&
    typeof x.containerPath==='string' && a && b && a[1]===b[1] && (x.type??'bind')==='bind' &&
    Array.isArray(x.options) && x.options.includes('ro') && x.options.every(v=>['bind','ro','nosuid','nodev'].includes(v)),invalid);
  return {type:'bind',source:x.hostPath,destination:x.containerPath,options:['bind','ro','nosuid','nodev']};
}
export function cdiProfile(spec){
  check(exact(spec,['cdiVersion','kind','containerEdits','devices']) &&
    ['0.6.0','0.7.0','0.8.0','1.0.0'].includes(spec.cdiVersion) && spec.kind==='nvidia.com/gpu' &&
    Array.isArray(spec.devices) && spec.devices.length>0 && spec.devices.length<=64,invalid);
  const edits=spec.containerEdits;
  check(exact(edits,['deviceNodes','mounts']) && Array.isArray(edits.deviceNodes) && edits.deviceNodes.length===2 &&
    Array.isArray(edits.mounts) && edits.mounts.length>0 && edits.mounts.length<=32,invalid);
  const common=edits.deviceNodes.map(x=>editDevice(x,true)).concat(edits.mounts.map(editLibrary));
  check(new Set(common.map(x=>x.destination)).size===common.length &&
    common.some(x=>x.destination.endsWith('/libcuda.so.1')),invalid);
  const devices=new Map(),seen=new Set();
  for(const entry of spec.devices){
    check(exact(entry,['name','containerEdits']) && id(entry.name) && !devices.has(entry.name) &&
      exact(entry.containerEdits,['deviceNodes']) && Array.isArray(entry.containerEdits.deviceNodes) &&
      entry.containerEdits.deviceNodes.length===1,invalid);
    const mount=editDevice(entry.containerEdits.deviceNodes[0],false);
    check(!seen.has(mount.destination),invalid);
    seen.add(mount.destination);devices.set(entry.name,mount);
  }
  return {common,devices};
}
function validateSource(mount,minor){
  const source=mount.source;
  if(source.startsWith('/dev/')){
    check(realpathSync(source)===source,'GPU_DEVICE_INVALID');
    const st=lstatSync(source);
    check(st.isCharacterDevice() && st.uid===0 && (minor===undefined ||
        (Math.floor(st.rdev/256)&4095)===195 && ((st.rdev&255)|((st.rdev>>>12)&0xfffff00))===minor),'GPU_DEVICE_INVALID');
    accessSync(source,constants.R_OK|constants.W_OK);
  }else rootOwned(source);
}
export function allowedMounts(profile,selected,root){
  check(Array.isArray(selected) && selected.length>0 && new Set(selected).size===selected.length,'GPU_NOT_RESERVED');
  const mounts=[...profile.common];
  for(const uuid of selected){
    const m=profile.devices.get(uuid);
    check(m,'GPU_NOT_RESERVED');mounts.push(m);
  }
  for(const m of mounts){
    const match=device.exec(m.source);
    validateSource(m,match?Number(match[1]):undefined);
    if(root){
      // Never mount through an image-controlled link or over another filesystem.
      let part=root;
      for(const child of m.destination.split('/').filter(Boolean)){
        part=join(part,child);
        try{
          const st=lstatSync(part);
          check(realpathSync(part)===part && !relative(root,part).startsWith('..') &&
            (part===join(root,m.destination)?st.isFile():st.isDirectory()),'GPU_MOUNT_UNSAFE');
        }catch(e){if(e.code!=='ENOENT')throw e;break;}
      }
    }
  }
  return mounts;
}

const fields=['uuid','minor_number','name','memory.total','memory.free','driver_version','mig.mode.current','compute_mode','display_active'];
const lines=output=>output.trim().split(/\r?\n/).filter(Boolean);
export function parseInventory(csv,running,profile){
  const active=lines(running).map(v=>v.trim());
  check(active.every(id),'GPU_MEASUREMENT_INVALID');
  const seen=new Set(),output=[];
  for(const line of lines(csv)){
    const parts=line.split(',').map(x=>x.trim());
    const [uuid,minor,model,total,free,driver,mig,mode,display]=parts;
    check(parts.length===fields.length && id(uuid) && !seen.has(uuid) && /^\d{1,4}$/.test(minor) &&
      model.length>0 && model.length<=120 && /^\d+$/.test(total) && Number(total)>0 && /^\d+$/.test(free) &&
      Number(free)<=Number(total) && /^\d+(\.\d+){1,4}$/.test(driver),'GPU_MEASUREMENT_INVALID');
    seen.add(uuid);
    const mount=profile.devices.get(uuid);
    if(!mount)continue;
    check(mount.source==='/dev/nvidia'+minor,'GPU_MINOR_CHANGED');
    const partitioned=!/^(disabled|\[?N\/A\]?)$/i.test(mig);
    const dedicated=/^exclusive[_ ]process$/i.test(mode) && /^disabled$/i.test(display) && !partitioned;
    output.push({uuid,model,totalMiB:Number(total),freeMiB:Number(free),driver,mig:partitioned,
      health:dedicated?'healthy':'ineligible',busy:active.includes(uuid)});
  }
  check(output.length===profile.devices.size,'GPU_INVENTORY_CHANGED');
  return output;
}
export async function nvidiaInventory(profile){
  check(process.platform==='linux' && !/microsoft/i.test(readFileSync('/proc/version','utf8')),'GPU_EXCLUSIVE_UNAVAILABLE');
  const binary=rootOwned('/usr/bin/nvidia-smi');
  const options={env:{PATH:'/usr/bin:/bin',LANG:'C',LC_ALL:'C'},timeout:1200,maxBuffer:65536,killSignal:'SIGKILL'};
  const query=async flag=>(await execute(binary,[flag,'--format=csv,noheader,nounits'],options)).stdout;
  return parseInventory(await query('--query-gpu='+fields.join(',')),await query('--query-compute-apps=gpu_uuid'),profile);
}
