// Writes a new owner-only example, never edits the host or starts a service.
import {resolve,join} from 'node:path';
import {mkdirSync,realpathSync,readFileSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const [layoutArg,destArg,runArg,ref,digest,...extra]=process.argv.slice(2);
const volatileLogs=extra.length===1 && extra[0]==="--volatile-stdout";
if(volatileLogs)extra.pop();
assert(process.platform==='linux' && process.getuid()>0 && !extra.length);
assert([layoutArg,destArg,runArg].every(x=>typeof x==='string' && x.startsWith('/') && resolve(x)===x));
assert(realpathSync(layoutArg)===layoutArg && Buffer.byteLength(runArg)<=26);
assert(/^[a-z0-9][a-z0-9./_-]*:[A-Za-z0-9_.-]+$/.test(ref));
assert(/^sha256:[0-9a-f]{64}$/.test(digest));
const record=JSON.parse(readFileSync(join(layoutArg,'index.json'),'utf8')).manifests.find(x=>x.digest===digest);
assert(record && record.annotations?.['org.opencontainers.image.ref.name']===ref);
const bytes=readFileSync(join(layoutArg,'blobs','sha256',digest.slice(7)));
assert.equal('sha256:'+createHash('sha256').update(bytes).digest('hex'),digest);
const config={state:join(destArg,'state'),cache:join(destArg,'cache'),run:runArg,nodeId:'local-user',
  execution:{mode:'standalone',...(volatileLogs?{logMode:'volatile-stdout'}:{}),projectId:'local',users:['10001:10001'],
    maxRunning:1,maxCpu:1,maxMemoryBytes:2**30,maxPids:128,maxLeaseHours:2},
  images:{[digest]:{layout:layoutArg,reference:ref}}};
const intent={version:'sandbox.nulltechnology.io/v1alpha1',workload:{name:'isolated-sleep',namespace:'local'},
  source:{type:'oci',reference:ref,digest},intent:{runtimeMode:'rootless-required'},identity:{runAs:'10001:10001'},
  lifecycle:{leaseHours:1},resources:{cpu:{request:1,limit:1},memory:{request:'128Mi',limit:'256Mi'},pids:{limit:64}},audit:{}};
process.umask(0o077);
mkdirSync(destArg,{mode:0o700});
assert.equal(realpathSync(destArg),destArg);
for (const [name,value] of Object.entries({config,intent})) {
  writeFileSync(join(destArg,name+'.json'),JSON.stringify(value,null,2)+'\n',{flag:'wx',mode:0o600});
}
