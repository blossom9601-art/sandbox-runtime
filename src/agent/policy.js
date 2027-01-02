// SPDX-License-Identifier: Apache-2.0
import {digest,requireThat,Denied} from './appliance.js';

const version='sandbox.agent.policy/v1';
const groups = ['python','javascript','shell'];
function profile(name, languages, cpuMillis, memoryMiB, diskMiB, processes, timeoutMs, outputBytes) {
  return Object.freeze({version, name, languages:Object.freeze([...languages]), cpuMillis,memoryMiB,
    diskMiB,processes,timeoutMs,outputBytes,backend:'qemu-kvm-x86_64',imageSource:'administrator-pin',
    network:name==='internal-api'?'allowlist-required':'deny',root:'read-only',mounts:'none',
    files:'inline-read-only',work:'/work',uid:10001,gid:10001,noNewPrivileges:true,
    capabilities:[],seccomp:'agent-amd64-v1',retention:'metadata-only',export:'bounded-inline',
    audit:'required',maxInputBytes:name==='data-analysis'?1048576:262144});
}
const policies=Object.freeze({
  restricted: profile('restricted',groups,500,128,4,16,5000,8192),
  offline: profile('offline',groups,750,192,8,32,15000,16384),
  'data-analysis': profile('data-analysis',['python','javascript'],1000,512,32,32,30000,65536),
  'code-execution': profile('code-execution',groups,1000,256,16,32,20000,32768),
  'plugin-execution': profile('plugin-execution',['python','javascript'],500,128,4,16,5000,8192),
  'internal-api': profile('internal-api',['python','javascript'],500,128,4,16,5000,8192),
  development: profile('development',groups,1000,512,32,64,60000,65536),
  custom: profile('custom',groups,500,128,4,16,5000,8192)
});
const minimum={cpuMillis:50,memoryMiB:48,diskMiB:1,processes:1,timeoutMs:100,outputBytes:1};
export const profiles=()=>structuredClone(Object.values(policies)).map(p=>({...p,
  availableByPolicy:p.network==='deny',reason:p.network==='deny'?null:'EGRESS_BACKEND_REQUIRED'}));
const plain=x=>x && typeof x==='object' && Object.getPrototypeOf(x)===Object.prototype;
function keys(obj,allowed) {
  requireThat(plain(obj)&&Object.keys(obj).every(k=>allowed.includes(k)),'UNSUPPORTED_FIELD');
}
export function planAgent(input) {
  keys(input,['profile','language','limits','requestId','program','inputs','imageDigest']);
  const {profile:name='restricted',language,limits={},imageDigest}=input;
  requireThat(typeof name==='string'&&Object.hasOwn(policies,name),'UNKNOWN_PROFILE');
  const original=policies[name];
  requireThat(typeof language==='string'&&original.languages.includes(language),'LANGUAGE_DENIED');
  requireThat(original.network==='deny','EGRESS_BACKEND_REQUIRED');
  requireThat(imageDigest===undefined||typeof imageDigest==='string'&&/^sha256:[0-9a-f]{64}$/.test(imageDigest),'BAD_IMAGE_DIGEST');
  keys(limits,Object.keys(minimum));
  const policy=structuredClone(original);
  const changes=[];
  for(const k of Object.keys(minimum)){
    if(!Object.hasOwn(limits,k))continue;
    requireThat(Number.isSafeInteger(limits[k])&&limits[k]>=minimum[k]&&limits[k]<=original[k],'LIMIT_OUT_OF_RANGE');
    if (policy[k]!==limits[k]) changes.push({property:k,from:policy[k],to:limits[k]});
    policy[k]=limits[k];
  }
  return {profile:name,language,requested:{limits:structuredClone(limits),imageDigest:imageDigest??null},policy,
    policyDigest:'sha256:'+digest(JSON.stringify(policy)),changes};
}
export function agentInput(body) {
  const plan=planAgent(body);
  requireThat(typeof body.requestId==='string'&&/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(body.requestId),'INVALID_REQUEST_ID');
  requireThat(typeof body.program==='string'&&body.program.trim()&&!body.program.includes('\0')&&body.program.isWellFormed()&&
    Buffer.byteLength(body.program)<=131072,'INVALID_PROGRAM');
  const program=Buffer.from(body.program);
  const files=body.inputs===undefined?[]:body.inputs;
  requireThat(Array.isArray(files)&&files.length<=16,'INPUT_LIMIT');
  let size=0;
  const names=new Set(['program']);
  const inputs=files.map(item=>{
    keys(item,['name','base64']);
    const {name,base64}=item;
    requireThat(typeof name==='string'&&/^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}$/.test(name)&&!names.has(name),'INVALID_INPUT_NAME');
    names.add(name);
    requireThat(typeof base64==='string'&&base64.length<=1398104,'INVALID_INPUT');
    const bytes=Buffer.from(base64,'base64');
    size+=bytes.length;
    requireThat(size<=plan.policy.maxInputBytes&&bytes.toString('base64')===base64,'INPUT_LIMIT');
    return {name,bytes};
  }).sort((a,b)=>Buffer.compare(Buffer.from(a.name),Buffer.from(b.name)));
  const artifactDigest='sha256:'+digest(program);
  const requestDigest='sha256:'+digest(JSON.stringify([plan.language,plan.policyDigest,plan.requested.imageDigest,artifactDigest,
    inputs.map(i=>[i.name,digest(i.bytes)])]));
  return {...plan,program,inputs,artifactDigest,requestDigest,requestId:body.requestId};
}
export function safeCode(e) {
  return e instanceof Denied && /^[A-Z_0-9]{2,64}$/.test(e.code)?e.code:'EXECUTION_UNAVAILABLE';
}
