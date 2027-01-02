#!/usr/bin/env node
import {projectionService} from '../src/wasm/log-filter.js';
try{
  const [mode,config]=process.argv.slice(2);
  if(process.argv.length!==4 || !['serve','check'].includes(mode))throw new Error();
  const application=await projectionService(config);
  if(mode==='check'){
    console.log(JSON.stringify({schema:'sandbox.log-policy-check/v1',policyDigest:application.policyDigest}));
  }else{
    if(process.env.LISTEN_PID!==String(process.pid)||process.env.LISTEN_FDS!=='1'||process.env.LISTEN_FDNAMES!=='sandbox-log-projection')throw new Error();
    application.server.on('error',()=>{process.exitCode=1;application.close();});
    application.server.listen({fd:3});
    process.once('SIGTERM',()=>application.close());
  }
}catch{
  console.error('FILTER_UNAVAILABLE');process.exitCode=1;
}
