// v1 is a deliberately small core-Wasm ABI. No WASI imports or ambient authority.
import { readFileSync, lstatSync, existsSync, writeFileSync } from 'node:fs';
import { basename, dirname, join } from 'node:path';
import { createHash, sign, verify, createPrivateKey, createPublicKey } from 'node:crypto';
import { parseDocument } from 'yaml';

export const capabilities = ['event.read','workload.info','metrics.read','config.read',
  'log.write','event.emit','health.report','output.write'];
export const codes = Object.freeze({'container.start':1,'container.stop':2,'container.restart':3,
  'container.failure':4,'container.create':5,'container.delete':6,'container.exit':7,
  'deployment.validate':8,'container.beforeStart':9,'schedule.tick':10});
export const digest = bytes => 'sha256:' + createHash('sha256').update(bytes).digest('hex');
export const check = (ok, message) => { if (!ok) throw Error(message); };
export const id = x => {
  check(typeof x === 'string' && /^[a-z][a-z0-9-]{0,62}$/.test(x) && !(x in Object.prototype),'Invalid plugin name');
  return x;
};
export function fields(obj, keys, optional=[]) {
  check(obj && typeof obj==='object' && !Array.isArray(obj) && Object.keys(obj).every(k=>[...keys,...optional].includes(k))
    && keys.every(k=>Object.hasOwn(obj,k)), 'Expected fields '+keys.join(', '));
}
const integer = (n,min,max) => Number.isSafeInteger(n) && n>=min && n<=max;
export function document(file, max=65536) {
  const doc=parseDocument(readBounded(file,max).toString('utf8'),{uniqueKeys:true,strict:true});
  check(!doc.errors.length && !doc.warnings.length,'Invalid or ambiguous YAML/JSON');
  return doc.toJS({maxAliasCount:0});
}
export function readBounded(file,max) {
  const info=lstatSync(file);
  check(info.isFile() && info.size>0 && info.size<=max,'Expected a bounded regular file');
  const b=readFileSync(file);
  check(b.length<=max,'Input too large');
  return b;
}
export function validate(m) {
  fields(m,['apiVersion','kind','metadata','spec']);
  check(m.apiVersion==='sandbox/v1' && m.kind==='Plugin','Unsupported plugin schema');
  const meta=m.metadata, s=m.spec;
  fields(meta,['name','version'],['description','author','license']);
  id(meta.name);
  check(Object.values(meta).every(x=>typeof x==='string' && x.length<=256 && !/[\x00-\x1f]/.test(x))
    && /^(0|[1-9]\d{0,7})(\.(0|[1-9]\d{0,7})){2}$/.test(meta.version),'Invalid plugin metadata or version');
  fields(s,['module','type','abiVersion','triggers','permissions','resources','execution','security'],['digest','priority','config','intervalSeconds']);
  check(typeof s.module==='string' && /^[A-Za-z0-9][A-Za-z0-9_-]{0,90}\.wasm$/.test(s.module)
    && s.abiVersion==='v1','Invalid module or ABI');
  const policy=s.type==='policy';
  check(['observability','lifecycle','automation','policy'].includes(s.type),'Unsupported plugin type');
  check(Array.isArray(s.triggers) && s.triggers.length>0 && new Set(s.triggers).size===s.triggers.length &&
    s.triggers.every(t=>typeof t==='string' && Object.hasOwn(codes,t) && policy===(codes[t]===8||codes[t]===9)),'Unsupported trigger');
  check(s.triggers.includes('schedule.tick') ?
    integer(s.intervalSeconds,5,86400)&&s.security?.requireSignature===true :
    s.intervalSeconds===undefined,'Scheduled plugins require signatures and a 5..86400 second interval');
  const p=s.permissions;
  fields(p,['hostFunctions','filesystem','network','environment']);
  fields(p.filesystem,['read','write']); fields(p.network,['enabled']);fields(p.environment,['allow']);
  check([p.filesystem.read,p.filesystem.write,p.environment.allow].every(x=>Array.isArray(x)&&!x.length)
    && p.network.enabled===false,'Filesystem, environment and network access denied');
  check(Array.isArray(p.hostFunctions) && new Set(p.hostFunctions).size===p.hostFunctions.length &&
    p.hostFunctions.every(n=>capabilities.includes(n)),'Unsupported host capability');
  fields(s.resources,['memory','timeout','maxConcurrency']);
  const {memory,timeout,maxConcurrency}=s.resources;
  check(typeof memory==='string' && /^[1-9]\d?Mi$/.test(memory) && parseInt(memory)<=64 &&
    typeof timeout==='string' && /^[1-9]\d{0,3}ms$/.test(timeout) && parseInt(timeout)<=2000 &&
    integer(maxConcurrency,1,8),'Resource limits must be 1..64Mi, 1..2000ms and 1..8 instances');
  fields(s.execution,['mode','failurePolicy','maxRetries']);
  check(s.execution.mode===(policy?'synchronous':'asynchronous') &&
    s.execution.failurePolicy===(policy?'deny':'continue') && integer(s.execution.maxRetries,0,policy?0:2),'Unsafe execution policy');
  fields(s.security,['requireSignature']);
  check(typeof s.security.requireSignature==='boolean' && (!policy || s.security.requireSignature),'Policies require signatures');
  if ('priority' in s) check(integer(s.priority,0,999),'Invalid priority');
  if ('config' in s) check(integer(s.config,0,2147483647),'Expected scalar configuration');
  if ('digest' in s) check(typeof s.digest==='string' && /^sha256:[0-9a-f]{64}$/.test(s.digest),'Invalid module digest');
  return m;
}

// Validate limits before compiling. Engine validation also checks section ordering and function bodies.
export function checkBinary(b,s) {
  check(b.length<=1048576 && b.subarray(0,8).toString('hex')==='0061736d01000000','Expected core Wasm v1');
  let pos=8, end=b.length, types=[], funcs=[], handle, imported=0;
  function uint(){
    let n=0;
    for(let i=0;i<5;i++){
      check(pos<end,'Truncated binary');
      const v=b[pos++]; n+=(v&127)*2**(i*7);
      if(v<128){check(n<=0xffffffff,'Invalid integer'); return n;}
    }
    throw Error('Invalid integer');
  }
  function name(){const n=uint();check(n<=256&&pos+n<=end,'Invalid name');pos+=n;return b.toString('utf8',pos-n,pos);}
  function limit(max){
    check(uint()===1,'Bounded unshared memory/table required');
    const min=uint(),cap=uint();check(min<=cap && cap<=max,'Wasm resource limit exceeded');
  }
  while(pos<b.length){
    end=b.length;const section=b[pos++], length=uint();end=pos+length;
    check(end<=b.length && section!==8,'Invalid section or forbidden start function');
    if(section===1){
      const n=uint(); check(n<=4096,'Too many types');
      for(let i=0;i<n;i++){
        check(uint()===96,'Only function signatures supported');
        const vec=()=>{const size=uint();check(size<=64,'Oversized signature');return Array.from({length:size},uint).join(',');};
        types.push(vec()+'>'+vec());
      }
    }else if(section===2){
      const n=uint();check(n<=capabilities.length,'Too many imports');
      const seen=new Set();
      for(let i=0;i<n;i++){
        const mod=name(),key=name();
        check(mod==='sandbox' && !seen.has(key) && s.permissions.hostFunctions.includes(key) && uint()===0,'Denied import '+key);
        seen.add(key);const type=uint();check(types[type]==='127>127','Expected i32 -> i32');funcs.push(type);imported++;
      }
    }else if(section===3){
      const n=uint();check(n<16384,'Too many functions');for(let i=0;i<n;i++)funcs.push(uint());
    }else if(section===4){
      const n=uint();check(n<=1,'Only one table supported');if(n){check(uint()===112,'Expected funcref');limit(1024);}
    }else if(section===5){
      const n=uint();check(n<=1,'Only one memory supported');if(n)limit(parseInt(s.resources.memory)*16);
    }else if(section===7){
      const n=uint();check(n<=64,'Too many exports');for(let i=0;i<n;i++){
        const key=name(),kind=uint(),idx=uint();if(key==='handle'&&kind===0)handle=idx;
      }
    }
    pos=end;
  }
  check(handle>=imported && types[funcs[handle]]==='>127' && WebAssembly.validate(b),'Invalid Wasm or missing handle() -> i32');
}
const payload = ({manifest,hash}) => Buffer.from(JSON.stringify(['sandbox.plugin/v1',manifest,hash]));
// Share only the decoded public key for contiguous jobs in this invocation.
// Never cache a signature verdict, manifest, grants or compiled guest state.
// Mutable key buffers and options must be parsed again on every use.
export function createFleetVerifier(){
  let lastPem, parsed;
  return (record,key)=>verifyRecord(record,key,pem=>{
    if(typeof pem!=='string'||pem.length>8192)return createPublicKey(pem);
    if(pem!==lastPem){
      const next=createPublicKey(pem);
      parsed=next;lastPem=pem;
    }
    return parsed;
  });
}
export function unpack(record,trustedKey){
  return verifyRecord(record,trustedKey,createPublicKey);
}
function verifyRecord(record,trustedKey,decodeKey) {
  fields(record,['manifest','hash','bytes'],['signature']);
  const m=validate(record.manifest);
  check(typeof record.bytes==='string' && record.bytes.length<=1398104,'Invalid module size');
  const b=Buffer.from(record.bytes,'base64');
  check(b.toString('base64')===record.bytes && digest(b)===record.hash &&
    (!m.spec.digest || m.spec.digest===record.hash),'Module digest mismatch');
  if(record.signature || m.spec.security.requireSignature || trustedKey){
    check(record.signature && trustedKey,'Signed bundle and pinned public key required');
    const pk=decodeKey(trustedKey);
    check(pk.asymmetricKeyType==='ed25519' && verify(null,payload(record),pk,Buffer.from(record.signature,'base64')),'Signature verification failed');
  }
  checkBinary(b,m.spec);
  return b;
}
export function bundle(file) {
  if(file.endsWith('.sbp'))return JSON.parse(readBounded(file,1600000));
  const src=file.endsWith('.wasm') ? ['.yaml','.json','.yml'].map(ext=>file.slice(0,-5)+ext).find(existsSync) : file;
  check(src,'Adjacent manifest not found');
  const manifest=validate(document(src));
  check(!file.endsWith('.wasm') || basename(file)===manifest.spec.module,'Module name mismatch');
  const b=readBounded(join(dirname(src),manifest.spec.module),1048576);
  checkBinary(b,manifest.spec);
  check(!manifest.spec.digest || digest(b)===manifest.spec.digest,'Module digest mismatch');
  return {manifest,hash:digest(b),bytes:b.toString('base64')};
}
export function pack(file,output,key){
  const r=bundle(file);
  if(key){
    const pk=createPrivateKey(key);check(pk.asymmetricKeyType==='ed25519','Ed25519 required');
    r.signature=sign(null,payload(r),pk).toString('base64');
    unpack(r,createPublicKey(pk).export({type:'spki',format:'pem'}));
  }else if(r.signature)throw Error('Use export for an already signed package');
  check(output?.endsWith('.sbp'),'Expected .sbp output');
  writeFileSync(output,JSON.stringify(r),{flag:'wx',mode:0o600});
  return {file:output,hash:r.hash,signed:!!r.signature};
}
