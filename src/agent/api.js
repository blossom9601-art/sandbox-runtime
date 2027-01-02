// SPDX-License-Identifier: Apache-2.0
import {createServer} from 'node:http';
import {join} from 'node:path';
import {chmodSync,lstatSync,existsSync} from 'node:fs';
import {requireThat,privateDirectory,Denied} from './appliance.js';
import {profiles,agentInput,planAgent,safeCode} from './policy.js';
import {openAgent,localAgentConfig} from './service.js';

// JSON.parse alone accepts repeated policy keys (last value wins). Walk only
// already valid JSON tokens and reject ambiguous keys including escaped aliases.
export function strictBody(text){
  let input;
  try {input=JSON.parse(text);}catch{throw new Denied('INVALID_JSON');}
  const scope=[];
  for(const m of text.matchAll(/"(?:[^"\\]|\\.)*"|[{}[\]]/gs)){
    const token=m[0];
    if(token==='{'||token==='['){
      requireThat(scope.length<24,'INVALID_JSON');
      scope.push(token==='{'?new Set():null);
    }else if(token==='}'||token===']')scope.pop();
    else if(scope.at(-1)){
      let pos=m.index+token.length;
      while(pos<text.length&&/\s/.test(text[pos]))pos++;
      if(text[pos]!==':')continue;
      const key=JSON.parse(token),seen=scope.at(-1);
      requireThat(!seen.has(key),'DUPLICATE_KEY');
      seen.add(key);
    }
  }
  return input;
}
export async function jsonInput(source) {
  const chunks=[];
  let n=0;
  for await(const b of source) {
    n+=b.length;
    requireThat(n<=2*1024*1024,'REQUEST_TOO_LARGE');
    chunks.push(b);
  }
  let value;
  try {value=new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks));}
  catch {throw new Denied('INVALID_JSON');}
  return strictBody(value);
}
export function errorStatus(code) {
  if(code==='RECEIPT_NOT_FOUND')return 404;
  if(code==='INVALID_ORIGIN')return 403;
  if(code==='REQUEST_TOO_LARGE')return 413;
  if(['REQUEST_CHANGED','AGENT_BUSY','CLEANUP_PENDING'].includes(code))return 409;
  if(['AUDIT_UNAVAILABLE','EXECUTION_UNAVAILABLE','UNSAFE_LEDGER','AUDIT_CHAIN_BROKEN','RECEIPT_CHANGED'].includes(code))return 503;
  return 400;
}
export function receiptStatus(receipt) {
  if(receipt.phase==='running')return 202;
  if(receipt.success)return 200;
  if(['IMAGE_NOT_APPROVED','HARDWARE_ISOLATION_REQUIRED'].includes(receipt.failure))return 403;
  if(receipt.phase==='denied'||receipt.exitCode===null)return 503;
  return 422;
}
export async function listenAgent(config=localAgentConfig()){
  const state=privateDirectory(config.state);
  const socket=join(state,'agent-v1.sock');
  requireThat(Buffer.byteLength(socket)<104 && !existsSync(socket),'SOCKET_CONFLICT');
  const service=openAgent(config);
  let writers=0;
  const server=createServer({maxHeaderSize:8192,headersTimeout:5000,requestTimeout:15000,keepAliveTimeout:2000},async(req,res)=>{
    const result=(status,body)=>{
      if(!res.destroyed&&!res.writableEnded) {
        res.writeHead(status,{'Content-Type':'application/json','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});
        res.end(JSON.stringify(body));
      }
    };
    try{
      requireThat(req.headers.host==='localhost'&&!req.headers.origin&&!req.headers['sec-fetch-site']&&!req.headers.upgrade&&
        !req.headers.authorization&&!req.headers.cookie,'INVALID_ORIGIN');
      const path=req.url;
      if(req.method==='GET'){
        const report=/^\/v1\/agent\/report(?:\?after=(\d{1,16}))?$/.exec(path);
        if(report)return result(200,service.report(Number(report[1]||0)));
        if(path==='/v1/agent/identity')return result(200,service.identity());
        if(path==='/v1/agent/profiles')return result(200,{profiles:profiles()});
        const one=/^\/v1\/agent\/receipts\/([a-f0-9-]{36})$/.exec(path);
        if(one)return result(200,service.inspect(one[1]));
        const all=/^\/v1\/agent\/receipts(?:\?before=(\d{1,16}))?$/.exec(path);
        if(all)return result(200,{rows:service.list(all[1]?Number(all[1]):undefined)});
        const audit=/^\/v1\/agent\/audit(?:\?after=(\d{1,16}))?$/.exec(path);
        if(audit)return result(200,{rows:service.audit(Number(audit[1]||0))});
      }
      if(req.method==='POST'&&['/v1/agent/plan','/v1/agent/runs'].includes(path)) {
        requireThat(req.headers['content-type']==='application/json','JSON_REQUIRED');
        const input=await jsonInput(req);
        if(path.endsWith('/plan')){
          if(input?.program!==undefined)agentInput(input);
          return result(200,planAgent(input));
        }
        const token=new AbortController();
        res.once('close',()=>{if(!res.writableEnded)token.abort();});
        ++writers;
        try{
          const data=await service.run(input,{signal:token.signal});
          return result(receiptStatus(data.receipt),data);
        }finally{--writers;}
      }
      result(404,{error:'NOT_FOUND'});
    }catch(e){const error=safeCode(e);result(errorStatus(error),{error});}
  });
  server.maxConnections=12;
  server.maxRequestsPerSocket=32;
  try {
    await new Promise((yes,no)=>{server.once('error',no);server.listen(socket,yes);});
    chmodSync(socket,0o600);
    const st=lstatSync(socket);
    requireThat(st.isSocket() && st.uid===process.getuid() && (st.mode&0o777)===0o600,'UNSAFE_SOCKET');
  }catch(e){
    server.close();service.close();
    throw e instanceof Denied?e:new Denied('SOCKET_UNAVAILABLE');
  }
  return {socket,async close(){
    await new Promise(resolve=>server.close(resolve));
    while(writers)await new Promise(done=>setTimeout(done,20));
    service.close();
  }};
}
