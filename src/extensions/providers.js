import {setTimeout as pause} from 'node:timers/promises';
import {check,id} from './manifest.js';

const nativeMethods=Object.freeze({
  create:'createContainer',start:'startContainer',stop:'stopContainer',restart:'restartContainer',
  delete:'deleteContainer',list:'listContainers',inspect:'inspectContainer',logs:'logs',stats:'stats',
  events:'watchEvents',exec:'exec',probe:'probe'
});

// Descriptors are immutable registration data. Discovery snapshots are never
// cached, never grant permission and never expose client or worker diagnostics.
export class RuntimeRegistry {
  #entries=new Map();
  register({name,version,operations,features=[],discover}) {
    id(name);
    const methods=Object.entries(operations??{});
    check(!this.#entries.has(name)&&typeof version==='string'&&version.trim()&&
      methods.some(([key])=>key==='validate')&&methods.every(([key,fn])=>
        /^[a-z][a-zA-Z0-9.-]{0,63}$/.test(key)&&typeof fn==='function')&&
      Array.isArray(features)&&features.every(x=>typeof x==='string'&&x.length>0)&&
      (!discover||typeof discover==='function'),'Invalid or duplicate runtime provider');
    const descriptor=Object.freeze({name,version,operations:Object.freeze(methods.map(([key])=>key)),
      features:Object.freeze([...new Set(features)])});
    this.#entries.set(name,{descriptor,operations:Object.freeze(Object.fromEntries(methods)),discover});
    return this;
  }
  list(){return [...this.#entries.values()].map(e=>e.descriptor);}
  inspect(name){
    if(!this.#entries.has(name))throw Error('Unsupported Runtime: '+name);
    return this.#entries.get(name).descriptor;
  }
  async capabilities(name){
    const descriptor=this.inspect(name),{discover}=this.#entries.get(name);
    if(!discover)return {...descriptor,availability:'unprobed',registeredOperations:descriptor.operations};
    let observation;
    try{observation=await discover();}catch{observation={available:false,operations:['validate'],features:[]};}
    const allowed=new Set(observation.operations);
    const operations=descriptor.operations.filter(key=>allowed.has(key));
    const unavailableOperations=descriptor.operations.filter(key=>!allowed.has(key));
    return {...descriptor,operations,registeredOperations:descriptor.operations,unavailableOperations,
      features:descriptor.features.filter(key=>observation.features.includes(key)),
      availability:!observation.available?'unavailable':unavailableOperations.length?'partial':'available'};
  }
  async invoke(name,operation,...args){
    check(this.inspect(name).operations.includes(operation),'Unsupported runtime operation');
    return this.#entries.get(name).operations[operation](...args);
  }
}

export async function beforeNativeStart(name,nativeRoot){
  check(typeof name==='string'&&name.length>0,'Container name required');
  const {Registry,scope}=await import('./registry.js');
  return new Registry().gate(name,{type:'container.beforeStart'},scope(nativeRoot));
}

function advertised(rpc){
  const description=rpc.describe();
  check(description?.implemented===true&&Array.isArray(description.implementedOperations),'Native provider unavailable');
  const available=new Set(description.implementedOperations);
  return Object.keys(nativeMethods).filter(key=>available.has(nativeMethods[key])&&typeof rpc[nativeMethods[key]]==='function');
}

export function runtimes(version,client,{nativeRoot=process.env.SANDBOX_NATIVE_ROOT,desktopDiscovery=false}={}){
  const connect=()=>client(nativeRoot===undefined?[]:['--native-root',nativeRoot]);
  async function requireClient(operation){
    const rpc=await connect();
    check(advertised(rpc).includes(operation),'Unsupported runtime operation');
    return rpc;
  }
  const operations={};
  for(const [operation,method] of Object.entries(nativeMethods)){
    operations[operation]=async request=>{
      const rpc=await requireClient(operation);
      if(operation==='start'||operation==='restart'){
        const containerId=request?.containerId;
        await beforeNativeStart(containerId,nativeRoot);
        return rpc[method]({...request,containerId});
      }
      return rpc[method](request);
    };
  }
  operations.validate=async (ir,options)=>(await import('../native/workload-admission.js'))
    .verifyAdmittedWorkloadIr(ir,{...options,expectedBackend:'native-container'});
  operations.wait=async(request,timeout=30000)=>{
    check(Number.isInteger(timeout)&&timeout>0&&timeout<=86400000,'Invalid wait timeout');
    const rpc=await requireClient('inspect'),until=performance.now()+timeout;
    do{
      const result=await rpc.inspectContainer(request);
      if(['exited','failed','stopped','deleted'].includes(result.container.state))return result;
      await pause(Math.min(200,Math.max(0,until-performance.now())));
    }while(performance.now()<until);
    throw Error('Container wait timeout');
  };
  return new RuntimeRegistry()
    .register({name:'oci',version,operations,features:['native-admission','lifecycle-journal','plugin-watch'],
      discover:async()=>{
        const host=desktopDiscovery&&process.platform==='win32'&&nativeRoot===undefined?
          await (await import('../local-wsl-runtime.js')).wslNativeDescription():null;
        const ops=host?Object.keys(nativeMethods).filter(k=>host.includes(nativeMethods[k])):advertised(await connect());
        if(ops.includes('inspect'))ops.push('wait');
        return {available:ops.length>0,operations:[...ops,'validate'],
          features:['native-admission',...(ops.includes('events')?['lifecycle-journal']:[]),
            ...(ops.includes('events')&&ops.includes('inspect')?['plugin-watch']:[])]};
      }})
    .register({name:'wasm',version,features:['bounded-worker','receipts','plugin-core-v1'],
      discover:async()=>{
        const {available}=await (await import('../wasm/index.js')).probeWasmWorker();
        return {available,operations:available?['validate','start','probe']:['validate','probe'],
          features:available?['bounded-worker','receipts','plugin-core-v1']:[]};
      },
      operations:{
        validate:async (...a)=>(await import('../wasm/index.js')).assessWasmArtifact(...a),
        start:async (...a)=>(await import('../wasm/index.js')).runWasmArtifact(...a),
        probe:async (...a)=>(await import('../wasm/index.js')).probeWasmWorker(...a)
      }});
}
