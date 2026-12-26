import { readFile } from 'node:fs/promises';
import path from 'node:path';
import net from 'node:net';
import http from 'node:http';
import os from 'node:os';

// Explicit, device-local binding. Secrets and transport endpoints never reach the renderer.
export function validateBinding(value) {
  if (value?.schema !== 'sandbox.stackliner-binding/v1' || value.driverId !== 'local' ||
      !/^Stackliner\.Agent\.v1\.S_[0-9_]+\.[a-f0-9]{24}$/.test(value.agentPipe || '') ||
      !path.isAbsolute(value.credentialFile || '') || !/^[a-f0-9]{24}$/.test(value.managerId || '') ||
      value.hostname?.toLowerCase() !== os.hostname().toLowerCase() || typeof value.managerName !== 'string' || value.managerName.length > 160)
    throw new Error('INVALID_BINDING');
  return value;
}

function session(pipe, token) {
  return new Promise((resolve,reject) => {
    const socket=net.connect('\\\\.\\pipe\\'+pipe); let data='';
    const fail=()=>{socket.destroy();reject(new Error('MANAGER_UNAVAILABLE'));};
    socket.setTimeout(2000,fail); socket.on('error',fail);
    socket.on('connect',()=>socket.write(`${token}\nSESSION\n`));
    socket.on('data',chunk=>{
      data+=chunk.toString('utf8'); if(data.length>16384)return fail();
      if(!data.includes('\n'))return;
      socket.destroy();
      try { const result=JSON.parse(data.trim());
        if(!result.ok || !/^Stackliner\.Management\.v1\.S_[0-9_]+\.[a-f0-9]{32}$/.test(result.pipeName || '') ||
          typeof result.accessToken !== 'string' || result.accessToken.length<32) return fail();
        resolve(result);
      } catch { fail(); }
    });
    socket.on('end',()=>{if(!data.includes('\n'))fail();});
  });
}

function inventory(auth) {
  return new Promise((resolve,reject)=>{
    const request=http.request({socketPath:'\\\\.\\pipe\\'+auth.pipeName,path:'/v1/drivers',method:'GET',
      headers:{Authorization:'Bearer '+auth.accessToken,Host:'localhost'},timeout:2500},response=>{
      let bytes=0; const chunks=[];
      response.on('data',chunk=>{bytes+=chunk.length;if(bytes>1048576)request.destroy(new Error('RESPONSE_LIMIT'));else chunks.push(chunk);});
      response.on('end',()=>{try{if(response.statusCode!==200)throw Error();resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));}catch{reject(new Error('INVENTORY_UNAVAILABLE'));}});
      response.on('error',()=>reject(new Error('INVENTORY_UNAVAILABLE')));
    });
    request.on('timeout',()=>request.destroy(new Error('TIMEOUT')));
    request.on('error',()=>reject(new Error('INVENTORY_UNAVAILABLE')));request.end();
  });
}

export function membershipFromInventory(binding, data) {
  const driver=data?.items?.find(item=>item.id===binding.driverId && item.endpoint==='local');
  const revoked=driver?.status==='revoked' || driver?.effectiveStatus==='revoked';
  const matches=!revoked && driver?.labels?.hostname?.toLowerCase()===binding.hostname.toLowerCase() && driver?.labels?.product==='sandbox-runtime';
  return {schema:'sandbox.stackliner-membership/v1',state:matches?'registered':revoked?'revoked':'unconfirmed',
    managerId:binding.managerId,managerName:binding.managerName,hostname:binding.hostname,
    driverId:binding.driverId,group:matches?(driver.labels.group || null):null,
    driverStatus:matches?(driver.effectiveStatus || driver.status):null,
    observedAt:new Date().toISOString(),registeredAt:matches?driver.createdAt:null};
}

export async function stacklinerMembership({configPath=path.join(process.env.LOCALAPPDATA || os.homedir(),'Sandbox','stackliner-binding.json')}={}) {
  let binding;
  try {
    const raw=await readFile(configPath,'utf8'); if(raw.length>8192)throw Error();
    binding=validateBinding(JSON.parse(raw.replace(/^\uFEFF/,'')));
    const token=(await readFile(binding.credentialFile,'utf8')).trim();
    if(!/^[A-Za-z0-9_+/=-]{32,256}$/.test(token))throw Error();
    return membershipFromInventory(binding,await inventory(await session(binding.agentPipe,token)));
  } catch(error) {
    return {schema:'sandbox.stackliner-membership/v1',state:error.code==='ENOENT'&&!binding?'unconfigured':'unavailable',
      managerName:binding?.managerName || null,driverId:binding?.driverId || null,
      observedAt:new Date().toISOString()};
  }
}
