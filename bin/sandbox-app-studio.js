#!/usr/bin/env node
import path from 'node:path';
import os from 'node:os';
import { AppStudioService } from '../src/app-studio/service.js';
import { LocalAppRuntime } from '../src/app-studio/runtime.js';
import { createAppStudioServer } from '../src/app-studio/server.js';
import { NativeWebsiteAdapter } from '../src/app-studio/native-adapter.js';
import { NativePostgresAdapter, NativeTemplateRouter } from '../src/app-studio/postgres-adapter.js';

const root=path.resolve(process.env.SANDBOX_APP_HOME??path.join(os.homedir(),'.sandbox','app-studio'));
const adapters={};
const options={root:process.env.SANDBOX_NATIVE_ROOT??'/var/lib/sandbox',trustPolicyFile:process.env.SANDBOX_APP_NATIVE_TRUST_POLICY};
if(process.env.SANDBOX_APP_NATIVE_TEMPLATE)adapters['container-website']=new NativeWebsiteAdapter({...options,templateFile:process.env.SANDBOX_APP_NATIVE_TEMPLATE});
if(process.env.SANDBOX_APP_DATABASE_TEMPLATE)adapters['postgres-database']=new NativePostgresAdapter({...options,trustPolicyFile:process.env.SANDBOX_APP_DATABASE_TRUST_POLICY??options.trustPolicyFile,templateFile:process.env.SANDBOX_APP_DATABASE_TEMPLATE});
const nativeAdapter=Object.keys(adapters).length?new NativeTemplateRouter(adapters):null;
const runtime=new LocalAppRuntime({root,experimental:process.env.SANDBOX_EXPERIMENTAL_WASI_03==='1',nativeAdapter});
const service=await new AppStudioService({root,runtime}).initialize();
const app=await createAppStudioServer({service,port:Number(process.env.SANDBOX_APP_PORT??2780),token:process.env.SANDBOX_APP_API_TOKEN??null});
console.log(`Sandbox app studio: ${app.url}`);
for(const signal of ['SIGINT','SIGTERM'])process.once(signal,()=>app.close().then(()=>process.exit(0)));
