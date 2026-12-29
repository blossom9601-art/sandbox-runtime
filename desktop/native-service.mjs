// systemd entry for the same native daemon used by the local CLI.
// Do not let a desktop request select any of these paths or a daemon owner.
import { lstat, realpath, readFile, writeFile } from 'node:fs/promises';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { startSandshimDaemon } from '../src/native/shim/sandshim-launcher.js';

const root='/var/lib/sandbox-ce-native/runtime';
const pid='/run/sandbox-ce-native/daemon.pid';
const pkg=dirname(dirname(fileURLToPath(import.meta.url)));
async function trusted(path, directory=false) {
  if(await realpath(path)!==path) throw Error('Non-canonical runtime path');
  for(let current=path;;current=dirname(current)){
    const st=await lstat(current);
    if(st.uid!==0 || st.mode & 0o022 ||
       (directory || current!==path ? !st.isDirectory() : !st.isFile()))
      throw Error('Untrusted runtime path');
    if(current==='/')break;
  }
  return path;
}
async function main(){
  if(process.platform!=='linux'||process.getuid()!==0||process.argv.length!==3||
     !['start','stop'].includes(process.argv[2]))throw Error('System service only');
  process.umask(0o077);
  await trusted(dirname(root),true);
  await trusted(dirname(pid),true);
  const worker=await trusted(join(pkg,'libexec/sandshim-worker'));
  await trusted(join(pkg,'bin/sandshim-daemon.js'));
  await trusted(process.execPath);
  if(process.argv[2]==='stop'){
    const wanted=Number(await readFile(await trusted(pid),'ascii'));
    const {SandshimRpcClient}=await import('../src/native/shim/sandshim-rpc.js');
    const client=await SandshimRpcClient.fromRoot({root,timeoutMs:2000});
    if(!Number.isSafeInteger(wanted) || wanted<=1 || (await client.daemonHealth()).pid!==wanted)
      throw Error('Unowned runtime');
    const result=await client.shutdown();
    if(!result.accepted)throw Error('Stop rejected');
    return;
  }
  const handle=await startSandshimDaemon({root,workerExecutable:worker,
    crunExecutable:await trusted('/usr/bin/crun'),
    nsenterExecutable:await trusted('/usr/bin/nsenter')});
  if(!handle.started||handle.reused||!Number.isSafeInteger(handle.pid)||handle.pid<=1)
    throw Error('Runtime ownership unavailable');
  await writeFile(pid,String(handle.pid)+'\n',{mode:0o600,flag:'wx'});
}
main().catch(()=>{process.stderr.write('Standalone native service could not change state.\n');process.exitCode=1;});
