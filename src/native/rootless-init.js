import {performance} from 'node:perf_hooks';
import {setTimeout as pause} from 'node:timers/promises';
import {account,hostId,processIdentity,requireAccess as check} from './rootless-profile.js';

// crun --detach may finish writing its PID before that same PID has crossed
// execve(). Only initial launch can wait. Do not retry a changed identity,
// weakened account, terminal request, running target, or container creation.
export async function awaitIsolatedInit(pid,record,main,profile,observe=processIdentity) {
  const user=account(record.user);
  const uid=hostId(profile.uidMappings,user.uid),gid=hostId(profile.gidMappings,user.gid);
  const begin=performance.now();
  let start;
  for(let samples=1;samples<=48;samples++){
    let current;
    try { current=observe(pid); }
    catch (error) {
      // A detached process can exit before its first /proc observation.
      // Never retry a vanished process or surface a host path.
      if (error?.code==='ENOENT' || error?.code==='ESRCH') check(false,'INIT_PROCESS_EXITED');
      throw error;
    }
    start??=current.start;
    check(current.pid===pid && current.start===start && current.alive && current.namespacePid===1,'INIT_TARGET_CHANGED');
    check('/sys/fs/cgroup'+current.cgroup===main,'PROCESS_GROUP_MISMATCH');
    check(current.identityFixed && current.uid===uid && current.gid===gid,'RUN_AS_MISMATCH');
    check(current.noNewPrivileges && current.effectiveCaps==='none','ISOLATION_MISMATCH');
    const elapsedMs=performance.now()-begin;
    check(elapsedMs<750,'INIT_PROOF_TIMEOUT');
    if(!current.launching){
      check(current.seccomp===2,'ISOLATION_MISMATCH');
      return {identity:current,samples,elapsedMs:Math.ceil(elapsedMs)};
    }
    check(current.seccomp===0 || current.seccomp===2,'ISOLATION_MISMATCH');
    await pause(Math.min(samples*2,20));
  }
  check(false,'INIT_PROOF_TIMEOUT');
}
