import { createHash } from 'node:crypto';
import { openSync,closeSync,fstatSync,readFileSync, realpathSync, statSync, accessSync, constants } from 'node:fs';
import { userInfo } from 'node:os';
import { resolve,dirname } from 'node:path';

export const protocol = 'sandbox.exec-tty/v1';
export function requireAccess(condition, code) {
  if (!condition) throw Object.assign(new Error(code), { code });
}
export function digest(data) {
  return 'sha256:' + createHash('sha256').update(data).digest('hex');
}
export function account(value) {
  requireAccess(typeof value === 'string' && /^[1-9]\d{0,8}:[1-9]\d{0,8}$/.test(value), 'RUN_AS_NOT_ADMITTED');
  const [uid,gid] = value.split(':').map(Number);
  return {uid,gid};
}
export function ranges(text, name, ownId, loginUid = ownId) {
  requireAccess(Number.isSafeInteger(ownId) && ownId > 0, 'HOST_ROOT_MAPPING_DENIED');
  for (const line of text.split(/\r?\n/)) {
    const [owner, base, count] = line.split(':');
    if (![name, String(loginUid)].includes(owner)) continue;
    const start = Number(base), size = Number(count);
    if (![start,size].every(Number.isSafeInteger) || start < 1 || size < 1 ||
        start + size > 0xffffffff || (ownId >= start && ownId < start + size)) continue;
    return [{containerID:0, hostID:ownId, size:1},{containerID:1,hostID:start,size}];
  }
  throw Object.assign(new Error('SUBORDINATE_IDS_REQUIRED'), {code:'SUBORDINATE_IDS_REQUIRED'});
}
export function hostId(map, id) {
  const r = map.find(x => x.containerID <= id && id < x.containerID + x.size);
  requireAccess(r && r.hostID > 0, 'RUN_AS_UNMAPPED');
  return r.hostID + id - r.containerID;
}
export function readMapping(text) {
  return text.trim().split('\n').map(line => {
    const [containerID,hostID,size] = line.trim().split(/\s+/).map(Number);
    requireAccess([containerID,hostID,size].every(Number.isSafeInteger) && hostID > 0 && size > 0,'HOST_ROOT_MAPPING_DENIED');
    return {containerID,hostID,size};
  });
}
export function profileFor(mode, observation, {allowRootful=false,approvedRootful=false} = {}) {
  requireAccess(['auto','rootless-required','rootful-approved'].includes(mode),'INVALID_RUNTIME_MODE');
  const ready = observation?.protocol === protocol && observation.rootless === true;
  if (mode !== 'rootful-approved' && ready) return {requested:mode,effective:'rootless',reason:'ROOTLESS_SUPPORTED'};
  if (mode === 'rootless-required') throw Object.assign(new Error('ROOTLESS_REQUIRED'), {
    code:'ROOTLESS_REQUIRED',reasons:observation?.reasons || ['NODE_UPGRADE_REQUIRED']});
  requireAccess(allowRootful && approvedRootful && observation?.rootful === true,'ROOTFUL_APPROVAL_REQUIRED');
  return {requested:mode,effective:'rootful',reason:'EXPLICIT_ROOTFUL_APPROVAL'};
}
export function read(filename) { return readFileSync(filename,'utf8').trim(); }
export function delegation() {
  const relative = read('/proc/self/cgroup').split('\n').find(x=>x.startsWith('0::/'))?.slice(3);
  requireAccess(relative && relative !== '/' && !relative.includes('..'),'CGROUP_DELEGATION_REQUIRED');
  const parent = resolve('/sys/fs/cgroup' + relative);
  requireAccess(parent.startsWith('/sys/fs/cgroup/') && realpathSync(parent) === parent,'CGROUP_DELEGATION_REQUIRED');
  return parent;
}
export function trustedExecutable(file) {
  const st = statSync(file);
  requireAccess(st.isFile() && st.uid === 0 && (st.mode & 0o022) === 0 && realpathSync(file) === file,'UNTRUSTED_EXECUTABLE');
  accessSync(file,constants.X_OK);
  return file;
}
// Match the actual mount rather than a prefix of a path. This handles nested
// bind mounts and escaped mount names without executing a test executable.
export function rootlessMountFlags(fdInfo, mountInfo) {
  const id=/^mnt_id:\s*(\d+)$/m.exec(fdInfo)?.[1];
  const matches=id?mountInfo.split('\n').filter(s=>s.startsWith(id+' ')):[];
  const fields=matches.length===1?matches[0].split(' '):[];
  requireAccess(fields[5] && fields.indexOf('-')>=6,'ROOTLESS_STORAGE_UNKNOWN');
  const flags=new Set(fields[5].split(','));
  requireAccess(!flags.has('noexec'),'ROOTLESS_STORAGE_NOEXEC');
  requireAccess(flags.has('rw') && !flags.has('ro'),'ROOTLESS_STORAGE_READ_ONLY');
  return {writable:true,executable:true};
}
export function rootlessStorage(path,allowNew=false) {
  requireAccess(typeof path==='string' && path.startsWith('/') && resolve(path)===path && path!=='/',
    'ROOTLESS_STORAGE_INVALID');
  let current=path,fd;
  try {
    for(;;){
      try{fd=openSync(current,constants.O_DIRECTORY|constants.O_NOFOLLOW|constants.O_RDONLY);break;}
      catch(error){
        if(!allowNew || error.code!=='ENOENT' || current==='/')throw error;
        current=dirname(current);
      }
    }
    const st=fstatSync(fd);
    requireAccess(realpathSync(current)===current && st.isDirectory() &&
      (current!==path || (st.uid===process.getuid() && !(st.mode&0o077))),'PRIVATE_DIRECTORY_REQUIRED');
    const result=rootlessMountFlags(read('/proc/self/fdinfo/'+fd),read('/proc/self/mountinfo'));
    accessSync(current,constants.W_OK|constants.X_OK);
    return result;
  }catch(error){
    if(/^ROOTLESS_STORAGE_|^PRIVATE_DIRECTORY_REQUIRED$/.test(error?.code))throw error;
    requireAccess(false,'ROOTLESS_STORAGE_UNAVAILABLE');
  }finally{if(fd!==undefined)closeSync(fd);}
}
export function probeRootless({worker='/usr/local/bin/sandshim-worker',group,state,terminal=true}={}) {
  const reasons = [];
  const result = {protocol,platform:process.platform,rootless:false,reasons,devices:[],gpu:false,
    ports:false,network:['none'],storage:['private-read-only'],terminal:terminal?['exec-tty']:[],attachInit:false};
  if (process.platform !== 'linux') {reasons.push('LINUX_REQUIRED');return result;}
  const check = (code,fn) => {try {return fn();} catch {reasons.push(code);}};
  const {username,uid,gid} = userInfo();
  result.daemonUid = process.geteuid();
  result.daemonGid = process.getegid();
  if (!uid || !gid || result.daemonUid !== uid || result.daemonGid !== gid ||
      process.getgroups().includes(0) || !/^CapEff:\s+0+$/m.test(read('/proc/self/status'))) reasons.push('UNPRIVILEGED_SERVICE_REQUIRED');
  check('USER_NAMESPACE_REQUIRED',()=>requireAccess(+read('/proc/sys/user/max_user_namespaces') > 0,'USER_NAMESPACE_REQUIRED'));
  result.uidMappings=check('SUBUID_REQUIRED',()=>ranges(read('/etc/subuid'),username,uid));
  result.gidMappings=check('SUBGID_REQUIRED',()=>ranges(read('/etc/subgid'),username,gid,uid));
  for(const cmd of ['newuidmap','newgidmap','crun']) check(cmd.toUpperCase()+'_REQUIRED',()=>trustedExecutable('/usr/bin/'+cmd));
  if(terminal)check('TERMINAL_WORKER_REQUIRED',()=>trustedExecutable(worker));
  check('CGROUP_DELEGATION_REQUIRED',()=>{
    const parent=group || delegation();
    requireAccess(parent !== '/sys/fs/cgroup' && statSync(parent).uid === uid,'CGROUP_DELEGATION_REQUIRED');
    accessSync(parent,constants.W_OK);
    const available=read(parent+'/cgroup.controllers').split(/\s+/);
    for (const name of ['cpu','memory','pids']) if(!available.includes(name)) reasons.push('DELEGATE_'+name.toUpperCase());
  });
  if(state!==undefined){
    try{result.snapshotMount=rootlessStorage(state,true);}
    catch(error){reasons.push(error.code);result.storage=[];}
  }
  result.rootless = reasons.length === 0;
  result.provisional = true;
  return result;
}
export function validateLimits({cpu,memoryBytes,pids}) {
  requireAccess(Number.isInteger(cpu) && cpu>=1 && cpu<=1024 &&
    Number.isSafeInteger(memoryBytes) && memoryBytes>=32*1024*1024 && memoryBytes<=2**50 &&
    memoryBytes%4096===0 && Number.isInteger(pids) && pids>=16 && pids<=32768, 'RESOURCE_LIMITS_INVALID');
  return {'cpu.max':(cpu*100000)+' 100000','memory.max':String(memoryBytes),'pids.max':String(pids)};
}
export function processIdentity(pid) {
  requireAccess(Number.isSafeInteger(pid) && pid>1,'PROCESS_NOT_FOUND');
  const base = '/proc/'+pid+'/';
  const startOf=()=>read(base+'stat').split(') ').at(-1).trim().split(/\s+/)[19];
  const start=startOf();
  const status=read(base+'status');
  const value=name=>status.match(new RegExp('^'+name+':\\s+(\\d+)','m'))?.[1];
  const fields=name=>(status.match(new RegExp('^'+name+':[\\t ]+([\\t 0-9]+)$','m'))?.[1]??'').trim().split(/\s+/).map(Number);
  const users=fields('Uid'),groups=fields('Gid'),pids=fields('NSpid');
  const cgroup=read(base+'cgroup').split('\n').find(x=>x.startsWith('0::'))?.slice(3);
  requireAccess(/^\d+$/.test(start) && startOf()===start && users.length===4 && groups.length===4,'PROCESS_IDENTITY_UNSTABLE');
  return {pid,uid:users[1],gid:groups[1],noNewPrivileges:value('NoNewPrivs')==='1',
    identityFixed:new Set(users).size===1 && new Set(groups).size===1,
    namespacePid:pids.length>=2?pids.at(-1):null,
    // This is a launch delay hint, never an authorization attribute.
    launching:/^Name:[\t ]+(?:\/?memfd\b|crun\b)/m.test(status),
    alive:/^State:\s+[RSDI]\b/m.test(status),
    seccomp:Number(value('Seccomp')),effectiveCaps:/^CapEff:\s+0+$/m.test(status)?'none':'present',
    start,cgroup};
}
