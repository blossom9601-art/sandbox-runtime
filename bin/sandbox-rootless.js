#!/usr/bin/env node
// Optional Linux user service. No global registration, network listener or login.
import {constants, fstatSync, openSync, readFileSync, closeSync, realpathSync} from 'node:fs';
import {once} from 'node:events';
import {probeRootless, requireAccess as check} from '../src/native/rootless-profile.js';
import {privatePolicy, standaloneVersion} from '../src/native/standalone-plan.js';
import {privateListener, privateRequest} from '../src/native/user-workload.js';
import {RootlessNode} from '../src/native/rootless-node.js';

const output = (data) => process.stdout.write(JSON.stringify(data)+'\n');
const failure = (e) => {
  const code = /^[A-Z][A-Z0-9_]{1,74}$/.test(e?.code) ? e.code : 'ROOTLESS_REQUEST_INVALID';
  output({schema:standaloneVersion, error:code});
  process.exitCode = 1;
};
function settings(file) {
  check(typeof file==='string' && file.startsWith('/') && realpathSync(file)===file,'CONFIG_PATH_REQUIRED');
  const fd=openSync(file,constants.O_NOFOLLOW|constants.O_RDONLY|constants.O_NONBLOCK);
  try {
    const st=fstatSync(fd);
    check(st.isFile() && st.uid===process.getuid() && !(st.mode&0o077) && st.size<=262144,'CONFIG_NOT_PRIVATE');
    const data=JSON.parse(readFileSync(fd,'utf8'));
    privatePolicy(data);
    check(Object.keys(data).every(k=>['state','cache','run','images','nodeId','execution','rootfsPolicy'].includes(k)),
          'STANDALONE_ONLY');
    return data;
  } finally {closeSync(fd);}
}
async function requestBody() {
  if (process.stdin.isTTY) return {};
  let length=0;
  const chunks=[];
  for await (const chunk of process.stdin) {
    length+=chunk.length;
    check(length<=65536,'FRAME_TOO_LARGE');
    chunks.push(chunk);
  }
  return length===0 ? {} : JSON.parse(Buffer.concat(chunks).toString('utf8'));
}
async function main([action, file, ...extra]) {
  check(!extra.length,'UNEXPECTED_ARGUMENT');
  if (action==='probe' && !file) {
    const details=probeRootless({terminal:false});
    output({...details,provisional:true,terminal:[],attachInit:false});
    if (!details.rootless) process.exitCode=2;
    return;
  }
  check(process.platform==='linux' && process.getuid()!==0 && process.geteuid()===process.getuid(),
        'UNPRIVILEGED_LINUX_REQUIRED');
  process.umask(0o077);
  const config=settings(file);
  if (action!=='serve') {
    check(['capabilities','list','status','plan','run','inspect','stop','events','logs'].includes(action),'PRIVATE_OPERATION_DENIED');
    return output(await privateRequest(config,action,await requestBody()));
  }
  const node = new RootlessNode(config);
  let service;
  try {
    service=privateListener(node,config);
    await once(service,'listening');
    output({schema:standaloneVersion,ready:true,mode:'standalone'});
    await new Promise((resolve,reject)=>{
      service.once('error',reject);
      process.once('SIGINT',resolve);
      process.once('SIGTERM',resolve);
    });
  } finally {
    if (service?.listening) await new Promise(resolve=>service.close(resolve));
    await node.shutdown();
  }
}
main(process.argv.slice(2)).catch(failure);
