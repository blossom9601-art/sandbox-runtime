// A disposable native Linux integration test. Run only on a test host with
// SANDBOX_ISOLATED_ROOT and explicit opt-in. No installed runtime directories,
// credentials or running workloads are used. A test key lives only in memory.
import assert from 'node:assert/strict';
import {generateKeyPairSync,randomUUID,sign} from 'node:crypto';
import {execFileSync} from 'node:child_process';
import {mkdtempSync,readFileSync,realpathSync,readlinkSync,rmSync,mkdirSync,copyFileSync,existsSync,statSync} from 'node:fs';
import {dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {createNativeRuntime} from '../src/native/factory.js';
import {createOperationContext} from '../src/native/contracts.js';
import {compileWorkloadIntent,createNativeWorkloadAdmission,hostCapabilityDigest,publishHostCapabilities,
  verifyHostCapabilityPublication,workloadIntentDigest} from '../src/index.js';
import {bundle,digest} from '../src/extensions/manifest.js';
import {Registry,scope,changePlan} from '../src/extensions/registry.js';
import {runtimes} from '../src/extensions/providers.js';

const base=dirname(dirname(fileURLToPath(import.meta.url)));
const worker=join(base,'libexec','sandshim-worker');
const writable=process.argv[3]==='--writable-layer';
// Keep the service fixture alive during a slow plugin check. The separate
// expiry experiment deliberately lets the identical command finish before stop.
const seconds=process.env.SANDBOX_LAB_SHORT_FIXTURE==='1'?20:120;
const profile=writable?'container-v1':'batch-v1';
const requireLab=process.platform==='linux'&&process.arch==='x64'&&process.getuid()===0&&
  process.env.SANDBOX_ISOLATED_ROOT&&process.argv.length===(writable?4:3)&&process.argv[2]==='--isolated-linux-lab';
if(!requireLab)throw Error('Use --isolated-linux-lab in a disposable, isolated Linux test environment.');
const shell=existsSync('/usr/bin/dash')?'dash':'bash';
const libdir=existsSync('/lib/x86_64-linux-gnu/libc.so.6')?'/lib/x86_64-linux-gnu':'/lib64';
const dir=mkdtempSync('/var/tmp/sbx-live-');
const root=join(dir,'runtime'),home=join(dir,'plugins');
process.env.SANDBOX_PLUGIN_HOME=home;
process.env.SANDBOX_NATIVE_ROOT=root;
const containerId='sbx-audit-'+randomUUID().slice(0,8),reference='local/activation-test:1';
const context=(verb='inspect')=>createOperationContext({actor:{type:'operator',id:'test',roles:['native-runtime-operator']},
  source:'sandbox-native-container-'+verb});
let stage='create-image', safeCleanup=true;
function image(){
  const rootfs=join(dir,'rootfs'),layoutDirectory=join(dir,'layout');
  const deps=['/usr/bin/sleep','/usr/bin/'+shell,libdir+'/libc.so.6','/lib64/ld-linux-x86-64.so.2'];
  if(shell==='bash')deps.push(libdir+'/libtinfo.so.6');
  for(const dependency of deps){
    // Disposable test image only. Resolve the system's packaged ELF files
    // without running the loader on user input or searching LD_LIBRARY_PATH.
    const src=realpathSync(dependency);
    assert.ok(/^\/(?:usr\/)?(?:bin|lib64|lib\/x86_64-linux-gnu)\/[a-zA-Z0-9+._-]+$/.test(src));
    const meta=statSync(src);
    assert.ok(meta.isFile()&&meta.uid===0&&(meta.mode&0o6022)===0);
    const path=join(rootfs,dependency);
    mkdirSync(dirname(path),{recursive:true,mode:0o755});
    copyFileSync(src,path);
  }
  const source=JSON.parse(execFileSync(process.execPath,[join(base,'tools/create-native-image-layout.mjs'),
    '--rootfs',rootfs,'--output',layoutDirectory,'--reference',reference],{encoding:'utf8',timeout:15000,stdio:['ignore','pipe','pipe']}));
  assert.equal(source.externalContainerEngineUsed,false);
  return {layoutDirectory,sourceDigest:source.manifestDigest};
}

function localFixture(sourceDigest){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const issuer='sandbox-integration-test',keyId='ephemeral-test',audience='sandbox.native-admission',product='Sandbox';
  const candidateDigest=digest(readFileSync(worker)),iso=delta=>new Date(Date.now()+delta).toISOString();
  assert.equal(statSync(worker).uid,0);assert.equal(statSync(worker).mode&0o022,0);
  const policy={schema:'sandbox.host-capability-trust-policy/v1',policyId:'test-scope',product,audience,
    maxValiditySeconds:600,clockSkewSeconds:30,keys:[{issuer,keyId,algorithm:'Ed25519',
      publicKeyPem:publicKey.export({format:'pem',type:'spki'}),notBefore:iso(-60000),notAfter:iso(540000),status:'active'}]};
  const intent={version:'sandbox.nulltechnology.io/v1alpha1',workload:{name:containerId,namespace:'tests'},
    source:{type:'oci',reference,digest:sourceDigest},
    intent:{trust:'untrusted',tenancy:'multi-tenant',compatibility:'full-linux',isolation:'container',
      minimumIsolation:'container',allowSecurityDowngrade:false,dataClassification:'internal',privileged:false},
    resources:{cpu:{request:1,limit:1},memory:{request:'128Mi',limit:'128Mi'},pids:{limit:64}},
    filesystem:{root:{readOnly:!writable},mounts:[]},network:{defaultPolicy:'deny',ingress:[],egress:[]},
    audit:{flightRecorder:'required'}};
  const controllers=readFileSync('/sys/fs/cgroup/cgroup.controllers','utf8').trim().split(' ');
  assert.ok(['cpu','memory','pids'].every(x=>controllers.includes(x)));
  assert.ok(['pid','mnt','user','net'].every(x=>existsSync('/proc/self/ns/'+x)));
  assert.match(readFileSync('/proc/self/status','utf8'),/Seccomp:/);
  const capabilities=[{backend:'native-container',available:true,features:['cgroup-v2','default-deny-network',
    'flight-recorder','process-monitor','rootfs-mount','seccomp','user-namespace'],reason:null}];
  const intentDigest=workloadIntentDigest(intent);
  const publication=publishHostCapabilities({publicationId:'test-'+randomUUID(),sequence:1,issuer,keyId,
    issuedAt:iso(0),expiresAt:iso(300000),audience,
    candidate:{product,version:JSON.parse(readFileSync(join(base,'package.json'))).version,digest:candidateDigest},
    binding:{intentDigest,sourceDigest,sourceReference:reference},
    host:{hostId:'ephemeral-test',backendCapabilityDigest:hostCapabilityDigest(capabilities)},capabilities},{privateKey});
  const capabilityVerification=verifyHostCapabilityPublication(publication,{trustPolicy:policy,expectedIntentDigest:intentDigest,
    expectedSourceDigest:sourceDigest,expectedSourceReference:reference,expectedCandidateDigest:candidateDigest});
  const ir=compileWorkloadIntent(intent,{capabilityVerification});
  assert.equal(ir.decision.status,'ADMITTED');
  return {policy,candidateDigest,admit:action=>createNativeWorkloadAdmission(ir,{nonce:action+':'+randomUUID()})};
}

const plugin='container-audit';
function fixturePlugin(){
  const {publicKey,privateKey}=generateKeyPairSync('ed25519');
  const make=(version,kind='original')=>{
    const record=bundle(join(base,'examples/plugins/container-audit/container-audit.wasm'));
    const {manifest}=record;
    manifest.metadata.version=version;manifest.spec.security.requireSignature=true;
    if(kind==='offset'){
      // Offset event codes by ten so receipt output proves the new code ran.
      const old=Buffer.from(record.bytes,'base64'),tail=Buffer.from('0a1201100041001080808080001081808080000b','hex');
      const pos=old.length-tail.length;assert.ok(pos>0&&old.subarray(pos).equals(tail));
      const bytes=Buffer.concat([old.subarray(0,pos),Buffer.from('0a150113004100108080808000410a6a1081808080000b','hex')]);
      record.hash=digest(bytes);record.bytes=bytes.toString('base64');
    }
    if(kind==='trap'){
      const bytes=Buffer.from('0061736d010000000105016000017f03020100070a010668616e646c6500000a05010300000b','hex');
      record.hash=digest(bytes);record.bytes=bytes.toString('base64');
    }
    if(kind==='expanded')manifest.spec.permissions.hostFunctions.push('config.read');
    record.signature=sign(null,Buffer.from(JSON.stringify(['sandbox.plugin/v1',manifest,record.hash])),privateKey).toString('base64');
    return record;
  };
  return {make,key:publicKey.export({format:'pem',type:'spki'})};
}

async function live(pid,starting=false){
  assert.ok(Number.isSafeInteger(pid)&&pid>1);
  const proc='/proc/'+pid;
  assert.ok(readlinkSync(proc+'/exe').endsWith('/'+shell));
  for(const ns of ['pid','mnt','net'])assert.notEqual(readlinkSync(proc+'/ns/'+ns),readlinkSync('/proc/self/ns/'+ns));
  const status=readFileSync(proc+'/status','utf8');
  assert.match(status,/NoNewPrivs:\s+1/);assert.match(status,/CapEff:\s+0+\s/);
  assert.match(status,/Seccomp:\s+2\s/);
  const epoch=()=>readFileSync(proc+'/stat','utf8').split(' ')[21];
  const born=epoch();
  assert.match(born,/^[0-9]+$/);
  if(writable){
    // The process can be visible before its shell performs the first write.
    // Only the expected marker may lag; never retry a changed process or value.
    const deadline=performance.now()+(starting?2500:0);
    let marker='';
    for(;;){
      assert.equal(epoch(),born);
      try{marker=readFileSync(proc+'/root/activation-marker','utf8');}
      catch(error){if(error.code!=='ENOENT')throw error;}
      if(marker!==''||performance.now()>=deadline)break;
      await new Promise(resolve=>setTimeout(resolve,25));
    }
    assert.equal(marker,'sandbox-activation');
    assert.equal(epoch(),born);
    assert.ok(readlinkSync(proc+'/exe').endsWith('/'+shell));
  }
  return born;
}
async function run(){
  const {layoutDirectory,sourceDigest}=image();
  stage='test-host';
  const {policy,candidateDigest,admit}=localFixture(sourceDigest);
  stage='runtime';
  const {api}=await createNativeRuntime({root,crunExecutable:'/usr/bin/crun',workerExecutable:worker,
    hostCapabilityTrustPolicy:policy,hostCapabilityCandidateDigest:candidateDigest,
    fetchImpl:()=>{throw Error('Offline test');}});
  const provider=runtimes('test',()=>api,{nativeRoot:root});
  const call=(op,extra={})=>provider.invoke('oci',op,{context:context(op),containerId,...extra});
  const inspect=async()=> (await call('inspect')).container;
  const registry=new Registry(home),anchor=scope(root);
  const observed=[];
  const drain=async()=>{
    const fresh=new Registry(home);
    const result=await fresh.drain(containerId,api,context,anchor);
    assert.deepEqual(result.errors,[]);
    for(const log of result.logs){
      assert.ok(log.ok&&log.isolation==='enforced');
      observed.push({event:log.event,seq:log.sequence,version:log.version,output:log.output[0]?.value});
    }
    assert.deepEqual(await fresh.drain(containerId,api,context,anchor),{logs:[],errors:[]});
  };
  const start=()=>call('start',{workloadAdmission:admit('start')});
  const stop=()=>call('stop',{timeoutMs:3000});
  let created=false;
  try{
    stage='import';
    const imported=await api.importImage({context:context('import'),layoutDirectory,expectedManifestDigest:sourceDigest,
      reference,platform:{os:'linux',architecture:'amd64'}});
    assert.equal(imported.manifest.digest,sourceDigest);
    stage='create';
    await call('create',{reference,workloadAdmission:admit('create'),spec:{name:containerId,image:reference,
      command:['/usr/bin/'+shell,'-c',`trap 'exit 0' TERM; ${writable?"printf 'sandbox-activation' > /activation-marker || exit 17;":""} i=0; while [ "$i" -lt ${seconds} ]; do /usr/bin/sleep 1; i=$((i+1)); done`],resources:{cpus:1,memory:'128MiB',pids:64},
      security:{isolationProfile:profile,capDrop:['ALL'],capAdd:[],network:'none',noNewPrivileges:true,readOnlyRootFilesystem:!writable}}});
    created=true;safeCleanup=false;
    stage='install';
    const {make,key}=fixturePlugin(),v1=make('1.0.0'),v2=make('1.1.0','offset');
    assert.notEqual(v1.hash,v2.hash);
    registry.install(v1,key);registry.change(plugin,'enable',{grants:v1.manifest.spec.permissions.hostFunctions});
    await registry.attach(plugin,containerId,api,context,anchor);
    stage='start';
    const running=(await start()).container;
    assert.equal(running.state,'running');
    stage='live-process';const pid=running.pid,epoch=await live(pid,true);
    stage='first-drain';await drain();assert.equal(observed.length,1);
    stage='check-invalid';
    const corrupt=make('1.0.1');corrupt.signature='AAAA';
    assert.throws(()=>registry.install(corrupt,key,true),/Signature verification failed/);
    assert.throws(()=>registry.install(make('1.0.2','trap'),key,true),/Self-test failed/);
    assert.throws(()=>registry.install(make('1.0.3','expanded'),key,true),/Grant exactly/);
    assert.equal(registry.get(plugin).active,'1.0.0');
    stage='swap';
    const plan=changePlan(registry.get(plugin),v2,key);
    assert.deepEqual(plan.blockers,[]);
    const t0=performance.now();registry.install(v2,key,true,true,plan.reviewDigest);stage='switch';
    const t1=performance.now();registry.change(plugin,'update',{version:'1.1.0'});
    const t2=performance.now();
    stage='confirm';assert.equal(await live(pid),epoch);assert.equal((await inspect()).pid,pid);
    assert.equal((await inspect()).revision,running.revision);
    stage='stop';
    await stop();await drain();assert.equal(observed.length,2);
    assert.equal(observed[1].output,12);
    stage='start-again';
    const second=(await start()).container;
    const secondEpoch=await live(second.pid,true);
    await drain();assert.equal(observed.length,3);
    stage='rollback';
    const t3=performance.now();registry.change(plugin,'rollback');const t4=performance.now();
    assert.equal(await live(second.pid),secondEpoch);
    assert.equal((await inspect()).revision,second.revision);
    assert.equal((await inspect()).pid,second.pid);
    stage='stop-again';await stop();await drain();
    assert.deepEqual(observed.map(x=>x.version),['1.0.0','1.1.0','1.1.0','1.0.0']);
    assert.equal(observed.at(-1).output,2);
    assert.equal(new Set(observed.map(x=>x.seq)).size,4);
    stage='inflight';
    const third=(await start()).container;
    const thirdEpoch=await live(third.pid,true);
    // The journal read has yielded, but its old control snapshot cannot commit.
    const inFlight=registry.drain(containerId,api,context,anchor);
    registry.change(plugin,'update',{version:'1.1.0'});
    assert.deepEqual(await inFlight,{logs:[],errors:[]});
    await drain();assert.equal(observed.length,5);assert.equal(observed.at(-1).output,11);
    stage='detach';
    registry.change(plugin,'detach',{target:containerId,anchor});
    assert.equal(await live(third.pid),thirdEpoch);
    assert.equal((await inspect()).revision,third.revision);
    await stop();await drain();assert.equal(observed.length,5);
    const events=(await call('events',{afterSequence:0,limit:40})).events;
    const expected=events.filter(x=>['running','stopped'].includes(x.transition.to)&&x.transition.to!==x.transition.from);
    assert.equal(expected.length,6);
    assert.equal(expected.pop().transition.to,'stopped'); // after detach
    assert.deepEqual(observed.map(x=>x.seq),expected.map(x=>x.sequence));
    registry.change(plugin,'disable');
    registry.change(plugin,'remove');assert.deepEqual(registry.names(),[]);
    const round=x=>Math.round(x*100)/100;
    return {runtime:'sandbox-native-container',engine:'crun',profile,boundReview:true,testKeyOnly:true,network:'none',seccomp:true,noNewPrivileges:true,
      privateLayerChecked:writable,avoidedStaleCommit:true,postDetachDelivery:0,
      namespaces:['pid','mnt','net'],uninterruptedSwap:true,uninterruptedRollback:true,invalidCandidatesRejected:3,
      stageMs:round(t1-t0),switchMs:round(t2-t1),rollbackMs:round(t4-t3),events:observed,
      missing:expected.length-observed.length,duplicates:observed.length-new Set(observed.map(x=>x.seq)).size,detached:true};
  }catch(e){
    console.error('Lab step',stage,/^Self-test failed: [a-z ]{2,26}$/.test(e.message)?e.message:'');
    throw e;
  }finally{
    if(created){
      const c=await inspect();
      if(c.state==='running')await stop();
      await call('delete');safeCleanup=true;
    }
  }
}
try{
  const result=await run();
  console.log('live-cycle '+JSON.stringify(result));
}catch(e){
  const where=String(e.stack).split('\n').find(x=>x.includes('verify-native-activation.mjs:'))?.split('verify-native-activation.mjs:').pop();
  if(e.code==='CRUN_COMMAND_FAILED')console.error('Backend outcome',
    e.details?.operation==='kill'?'kill':'other',
    e.details?.signalStatusDisappeared===true?'status-absent':'status-unconfirmed',
    Number.isInteger(e.details?.exitCode)?e.details.exitCode:'unknown');
  console.error('Failed',stage,/^[A-Z0-9_]{1,70}$/.test(e.code)?e.code:'CHECK',where??'unknown');
  process.exitCode=1;
}finally{
  if(safeCleanup&&statSync(dir).uid===0&&!readFileSync('/proc/self/mountinfo','utf8').includes(dir+'/'))rmSync(dir,{recursive:true,force:true});
}
