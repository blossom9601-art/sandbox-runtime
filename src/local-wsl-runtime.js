import { readFile } from "node:fs/promises";
import { execFile } from "node:child_process";
import { promisify } from "node:util";
import path from "node:path";

const execute = promisify(execFile);
const commands = new Set(["ps","inspect","stats","logs","stop","rm","exec","native","events","wait","start","restart","volume","network","approve-local"]);
const paths = new Set(["--workload-ir","--oci-layout","--layout","--file","--output","--home"]);
export function routesToLocalWsl(args) {
  const [cmd,op] = args;
  if (cmd==="wasm" && op==="checkpoint-example" || cmd==="run" && /\.wasi\.(?:ya?ml|json)$/i.test(op)) return true;
  if (cmd === "workload") return ["list","events","ps","inspect","stats","logs","stop","remove","rm","exec","wait"].includes(op);
  if (cmd === "run" || cmd === "create") {
    const flags = args.slice(0, args.indexOf("--") < 0 ? args.length : args.indexOf("--"));
    const has=option=>flags.some(value=>value===option||value.startsWith(option+'='));
    return has('--workload-ir')&&!has('--recoverable')&&!has('--profile');
  }
  return commands.has(cmd) || (cmd === "image" && ["list","inspect","verify","pull","remove","import"].includes(op));
}

export function wslArgs(args, cwd = process.cwd()) {
  function local(value) {
    if (!value || /^\/(?!\/)/.test(value)) return value;
    const full = path.win32.resolve(cwd, value);
    if (!/^[a-z]:\\/i.test(full) || full.includes("\0")) throw Error("A local drive path is required.");
    return "/mnt/" + full[0].toLowerCase() + "/" + full.slice(3).replaceAll("\\","/");
  }
  const out = [...args];
  for (let i=1; i<out.length && args[i] !== "--"; i++) {
    if (paths.has(args[i-1]) || (i===1 && ["run","create"].includes(args[0]) && /\.(?:json|ya?ml)$/i.test(args[i])) ||
        (i===2 && args[0]==="image" && args[1]==="import")) out[i]=local(args[i]);
    else for (const key of paths) if (args[i].startsWith(key+"=")) out[i]=key+"="+local(args[i].slice(key.length+1));
  }
  return out;
}
export async function localWslRegistration() {
  if (process.platform !== "win32" || !process.env.LOCALAPPDATA) return null;
  try {
    const record = JSON.parse((await readFile(path.join(process.env.LOCALAPPDATA, "Sandbox", "local-runtime.json"),"utf8")).replace(/^\uFEFF/,""));
    if (record.schema !== "sandbox.local-runtime/v1" || record.distribution !== "SandboxRuntime" || record.kind !== "wsl2") throw Error("Invalid Sandbox WSL2 registration");
    return record;
  } catch(error) {if(error.code==="ENOENT") return null; throw error;}
}
// Discover the registered Windows desktop daemon without running a workload
// or the service launcher. No caller data enters the fixed read-only program.
export async function wslNativeDescription(){
  if(!await localWslRegistration())return null;
  const exe=path.join(process.env.SystemRoot??"C:\\Windows","System32","wsl.exe");
  const base="/opt/sandbox-desktop/current";
  const probe=[
    "import {SandshimRpcClient} from './src/native/shim/sandshim-rpc.js';",
    "const rpc=await SandshimRpcClient.fromRoot({root:'/var/lib/sandbox-desktop/runtime',timeoutMs:3000});",
    "const h=await rpc.daemonHealth(),d=rpc.describe();",
    "if(!h.healthy||h.monitor?.status!=='healthy'||!d.implemented)process.exit(3);",
    "console.log(JSON.stringify(d.implementedOperations.filter(x=>typeof rpc[x]==='function')));"
  ].join('\n');
  const {stdout}=await execute(exe,["--distribution","SandboxRuntime","--user","root","--cd",base,
    "--exec","/usr/bin/env","-u","NODE_OPTIONS","-u","NODE_PATH","-u","NODE_EXTRA_CA_CERTS",
    base+"/node","--input-type=module","-e",probe],{windowsHide:true,timeout:9000,maxBuffer:16384,encoding:"utf8"});
  const methods=JSON.parse(stdout);
  if(!Array.isArray(methods))throw Error('Invalid WSL capability response');
  return methods;
}

// The plugin registry and signer stay in the Windows user profile. Only
// bounded read requests cross the fixed desktop RPC endpoint. The private
// event page is consumed by readEvents, including its original hash chain.
const observerProgram=String.raw`
import {readFileSync} from 'node:fs';
import {createOperationContext} from './src/native/contracts.js';
import {SandshimRpcClient} from './src/native/shim/sandshim-rpc.js';
const {action,containerId,afterSequence,limit}=JSON.parse(readFileSync(0,'utf8'));
const rpc=await SandshimRpcClient.fromRoot({root:'/var/lib/sandbox-desktop/runtime',timeoutMs:3000});
const context=createOperationContext({actor:{type:'operator',id:'sandbox-cli',roles:['native-runtime-operator']},
  source:'sandbox-native-plugin-events'});
const request={context,containerId};
let result;
if(action==='inspect'){
  const {container:c}=await rpc.inspectContainer(request);
  if(!c||c.id!==containerId)process.exit(3);
  result={container:{state:c.state,resources:{memoryMiB:c.resources?.memoryMiB},
    security:{readOnlyRootFilesystem:c.security?.readOnlyRootFilesystem}}};
}else if(action==='events'){
  result=await rpc.watchEvents({...request,afterSequence,limit});
}else if(action==='stats'){
  const {snapshot:s}=await rpc.stats(request);
  result={snapshot:{memory:{currentBytes:s?.memory?.currentBytes},cpu:{usageUsec:s?.cpu?.usageUsec},pids:{current:s?.pids?.current}}};
}else process.exit(3);
process.stdout.write(JSON.stringify(result));
`;

export function observerRequest(action,{containerId,afterSequence,limit}={}){
  if(!['inspect','events','stats'].includes(action)||typeof containerId!=='string'||
    !/^[A-Za-z0-9][a-zA-Z0-9_.:-]{0,127}$/.test(containerId))throw Error('Invalid container observation');
  if(action!=='events')return {action,containerId};
  if(!Number.isSafeInteger(afterSequence)||afterSequence<0||!Number.isSafeInteger(limit)||limit<1||limit>258)
    throw Error('Invalid observation page');
  return {action,containerId,afterSequence,limit};
}

export async function localWslObserver(){
  if(!await localWslRegistration())return null;
  const exe=path.join(process.env.SystemRoot??"C:\\Windows","System32","wsl.exe");
  const base="/opt/sandbox-desktop/current";
  const read=async(action,request)=>{
    const input=JSON.stringify(observerRequest(action,request));
    try{
      const result=execute(exe,["--distribution","SandboxRuntime","--user","root","--cd",base,
        "--exec","/usr/bin/env","-i","PATH=/usr/bin:/bin",base+"/node","--input-type=module","-e",observerProgram],
        {windowsHide:true,timeout:10000,maxBuffer:4*1024*1024,encoding:"utf8"});
      result.child.stdin?.on('error',()=>{}).end(input);
      return JSON.parse((await result).stdout);
    }catch{throw Error('Sandbox WSL2 observation unavailable');}
  };
  return Object.freeze({
    inspectContainer:request=>read('inspect',request),
    watchEvents:request=>read('events',request),
    stats:request=>read('stats',request),
  });
}

export async function runLocalWsl(args) {
  const exe = path.join(process.env.SystemRoot ?? "C:\\Windows","System32","wsl.exe");
  try {
    if (args[0]==="wasm" && args[1]==="checkpoint-example" || args[0]==="run" && /\.wasi\.(?:ya?ml|json)$/i.test(args[1])) {
      const options={windowsHide:true,timeout:150000,maxBuffer:4*1024*1024,encoding:"utf8"};
      await execute(exe,["-d","SandboxRuntime","-u","root","--cd","/","--exec","/opt/sandbox-desktop/current/bin/desktop-services"],options);
      return {...await execute(exe,["-d","SandboxRuntime","-u","sandboxdesk","--cd","/","--exec","/opt/sandbox-desktop/current/bin/desktop-job",...wslArgs(args)],options),code:0};
    }
    if (['run','create','native','workload','start','restart'].includes(args[0])) {
      try{args=await (await import('./cli.js')).guardWslExecution(args);}
      catch(e){
        const reason=/^(Deployment policy denied: |Denied by policy )[a-z][a-z0-9-]{0,62}$/.test(e.message)?e.message:'Local policy or specification verification failed';
        const stderr=args.includes('--json')?JSON.stringify({error:{code:'WSL_PREFLIGHT_DENIED',message:reason}}):reason;
        return {stdout:'',stderr:stderr+'\n',code:2};
      }
    }
    const result = await execute(exe,["--distribution","SandboxRuntime","--user","root","--cd","/","--exec","/opt/sandbox-desktop/current/bin/desktop-cli",...wslArgs(args)],
      {windowsHide:true,timeout:150000,maxBuffer:4*1024*1024,encoding:"utf8"});
    return {...result,code:0};
  } catch(error) {
    return {stdout:error.stdout??"",stderr:error.stderr||error.message||"Sandbox WSL2 unavailable",code:Number.isInteger(error.code)&&error.code>0?error.code:3};
  }
}
export async function probeLocalWsl() {
  if (!await localWslRegistration()) return null;
  const result=await runLocalWsl(["doctor","--json"]);
  try {
    const native=JSON.parse(result.stdout).nativeRuntime;
    if(!native) throw Error("unavailable");
    return {...native,executionHost:"this-computer",platform:"linux",hostPlatform:"win32",environment:"wsl2",distribution:"SandboxRuntime",
      orchestrationReady:false,orchestrationBlockers:["LOCAL_WSL_MANAGED_ADMISSION_UNAVAILABLE"]};
  }catch{return {name:"sandbox",installed:true,available:false,environment:"wsl2",reason:"LOCAL_WSL_RUNTIME_UNAVAILABLE"};}
}
