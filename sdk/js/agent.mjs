// SPDX-License-Identifier: Apache-2.0
// Only the local account's Unix endpoint. Do not accept a URL in place of a socket.
import { request } from 'node:http';
import { dirname, basename, resolve } from 'node:path';
import { lstatSync, realpathSync } from 'node:fs';
import { randomUUID } from 'node:crypto';

const idPattern=/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/;
export class AgentError extends Error {
  constructor(code,status=0){ super(code);this.name='AgentError';this.status=status;this.code=code; }
}
function check(file){
  try {
    const uid=process.getuid();
    if(process.platform==='linux'&&basename(file)==='agent-v1.sock'&&file===resolve(file)&&
       file===realpathSync.native(file)&&uid===process.geteuid()&&uid>0&&Buffer.byteLength(file)<104){
      const folder=lstatSync(dirname(file)),socket=lstatSync(file);
      if(folder.isDirectory()&&socket.isSocket()&&[folder,socket].every(st=>st.uid===uid)&&
         (folder.mode&0o777)===0o700&&(socket.mode&0o777)===0o600)return;
    }
  } catch { /* no path data in exceptions */ }
  throw new AgentError('UNSAFE_ENDPOINT');
}
function cursor(n){
  if(!Number.isSafeInteger(n)||n<0)throw new AgentError('INVALID_CURSOR');
  return String(n);
}
function checkedId(id){
  if(typeof id!=='string'||!idPattern.test(id))throw new AgentError('INVALID_REQUEST_ID');
  return id;
}
export function job(options){
  const id=checkedId(options.requestId??randomUUID());
  return {...options,requestId:id};
}
export class Agent {
  #socket;
  constructor(socket){check(socket);this.#socket=socket;}
  #call(route,payload,signal){
    check(this.#socket);
    const data=payload===undefined?null:Buffer.from(JSON.stringify(payload));
    if(data&&data.length>2097152)throw new AgentError('REQUEST_TOO_LARGE');
    return new Promise((accept,reject)=>{
      let done=false;
      function finish(err,value){
        if(done)return;
        done=true;
        clearTimeout(timer);
        if(err)reject(err);else accept(value);
      }
      const timer=setTimeout(()=>{finish(new AgentError('DEADLINE_EXCEEDED'));req.destroy();},120000);
      const req=request({socketPath:this.#socket,method:data?'POST':'GET',path:'/v1/agent/'+route,
        headers:{Host:'localhost',Connection:'close',...(data?{'Content-Type':'application/json','Content-Length':data.length}:{})},
        agent:false,signal},res=>{
        const status=res.statusCode;
        const chunks=[];
        let n=0;
        res.on('error',()=>finish(new AgentError('TRANSPORT_ERROR')));
        res.on('data',c=>{
          n+=c.length;
          if(n>8*1024*1024){finish(new AgentError('RESPONSE_TOO_LARGE'));req.destroy();return;}
          chunks.push(c);
        });
        res.on('end',()=>{
          if(done)return;
          try {
            if(!res.complete||res.headers['content-type']!=='application/json')throw 0;
            const msg=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(chunks)));
            if(!msg||Array.isArray(msg)||typeof msg!=='object')throw 0;
            if(status===200||status===202||route==='runs'&&[403,422,503].includes(status)&&msg.receipt) {
              if(route==='runs'&&(msg.receipt?.schema!=='sandbox.agent.receipt/v1'||msg.receipt.requestId!==payload.requestId))throw 0;
              finish(null,msg);
            }else finish(new AgentError(typeof msg.error==='string'&&/^[A-Z_0-9]{2,64}$/.test(msg.error)?msg.error:'REQUEST_FAILED',status));
          }catch{finish(new AgentError('INVALID_RESPONSE',status));}
        });
      });
      req.on('error',()=>finish(new AgentError(signal?.aborted?'CANCELLED':'TRANSPORT_ERROR')));
      req.end(data);
    });
  }
  identity(){return this.#call('identity');}
  profiles(){return this.#call('profiles');}
  plan(options){return this.#call('plan',options);}
  run(options,{signal}={}){checkedId(options.requestId);return this.#call('runs',options,signal);}
  receipt(id){return this.#call('receipts/'+checkedId(id));}
  receipts(before){return this.#call('receipts'+(before===undefined?'':'?before='+cursor(before)));}
  report(after=0){return this.#call('report?after='+cursor(after));}
  audit(after=0){return this.#call('audit?after='+cursor(after));}
}
