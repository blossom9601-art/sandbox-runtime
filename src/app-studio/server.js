import http from 'node:http';
import https from 'node:https';
import { readFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { timingSafeEqual } from 'node:crypto';
import { AppError, publicError, scopeOf } from './contracts.js';

const consoleRoot=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../console');
const BASE='/v1/app-studio';
const equal=(a,b)=>typeof a==='string'&&typeof b==='string'&&Buffer.byteLength(a)===Buffer.byteLength(b)&&timingSafeEqual(Buffer.from(a),Buffer.from(b));
async function body(req,max=256*1024){if(!String(req.headers['content-type']??'').startsWith('application/json'))throw new AppError('CONTENT_TYPE_REQUIRED','Send app settings as JSON.','Retry from the app form.',415);let length=0;const chunks=[];for await(const chunk of req){length+=chunk.length;if(length>max)throw new AppError('REQUEST_TOO_LARGE','This request exceeds its size limit.','Use a smaller input.',413);chunks.push(chunk);}try{return JSON.parse(Buffer.concat(chunks).toString('utf8'));}catch{throw new AppError('INVALID_JSON','The app request is malformed.','Reload the form and try again.');}}
export async function createAppStudioServer({service,host='127.0.0.1',port=0,token=null,tls=null}={}){
  if(!service)throw new Error('service required');
  const loopback=['127.0.0.1','::1','localhost'].includes(host);
  if(!loopback&&(!tls||!token||token.length<32))throw new AppError('REMOTE_SECURITY_REQUIRED','Remote app control requires TLS and a strong access token.','Configure TLS and an authenticated orchestrator.',400);
  let expectedOrigin;
  const handler=async(req,res)=>{
    res.setHeader('x-content-type-options','nosniff');res.setHeader('referrer-policy','no-referrer');res.setHeader('cache-control','no-store');
    const send=(status,data)=>{if(res.destroyed)return;res.writeHead(status,{'content-type':'application/json; charset=utf-8'});res.end(JSON.stringify(data));};
    try{
      const origin=req.headers.origin;
      const authenticated=token&&equal(req.headers.authorization,`Bearer ${token}`);
      if(req.headers.host!==new URL(expectedOrigin).host)throw new AppError('HOST_REJECTED','The request host is not allowed.','Use the configured app address.',403);
      if(origin&&origin!==expectedOrigin)throw new AppError('ORIGIN_REJECTED','This page cannot control the runtime.','Open the local app console.',403);
      if(!loopback&&!authenticated)throw new AppError('AUTHENTICATION_REQUIRED','Sign in through your orchestrator to use this runtime.','Open Stackliner.',401);
      if(loopback&&token&&!authenticated&&req.headers.authorization)throw new AppError('AUTHENTICATION_FAILED','The runtime access token was rejected.','Update the execution target credentials.',401);
      const url=new URL(req.url,expectedOrigin),route=url.pathname;
      const mutation=!['GET','HEAD'].includes(req.method);
      if(mutation&&!authenticated&&origin!==expectedOrigin)throw new AppError('ORIGIN_REQUIRED','This request has no trusted browser origin.','Use the app console or authenticated API.',403);
      // Project forwarding is accepted only from an authenticated orchestrator.
      if((req.headers['x-stackliner-organization']||req.headers['x-stackliner-project'])&&!authenticated)throw new AppError('SCOPE_AUTH_REQUIRED','Project scope requires authenticated orchestration.','Open this app from Stackliner.',403);
      const scope=scopeOf(req.headers);
      if(req.method==='GET'&&route===BASE+'/bootstrap')return send(200,await service.bootstrap(scope));
      if(req.method==='GET'&&route===BASE+'/apps')return send(200,{apps:await service.list(scope)});
      if(req.method==='POST'&&route===BASE+'/plans')return send(200,await service.plan((await body(req)).intent,scope));
      const planRoute=route.match(/^\/v1\/app-studio\/plans\/(plan-[a-f0-9-]+)$/);
      if(req.method==='GET'&&planRoute)return send(200,service.getPlan(planRoute[1],scope));
      if(req.method==='POST'&&route===BASE+'/deployments')return send(202,await service.deploy(await body(req),req.headers['idempotency-key'],scope));
      if(req.method==='POST'&&route===BASE+'/artifacts')return send(201,await service.runtime.upload(await body(req,24*1024*1024),scope));
      const app=route.match(/^\/v1\/app-studio\/apps\/(app-[a-f0-9-]+)(?:\/(actions|logs|result|effective-spec|revisions|revision-plans))?$/);
      if(app){const id=app[1],action=app[2];
        if(req.method==='GET'&&action==='logs')return send(200,service.logs(id,scope));
        if(req.method==='GET'&&action==='revisions')return send(200,service.revisions(id,scope));
        if(req.method==='POST'&&action==='revision-plans')return send(200,await service.revisionPlan(id,await body(req),req.headers['if-match'],scope));
        if(req.method==='POST'&&action==='revisions')return send(202,await service.revise(id,await body(req),req.headers['if-match'],req.headers['idempotency-key'],scope));
        if(req.method==='GET'&&action==='effective-spec')return send(200,(await service.get(id,scope)).effectiveSpec);
        if(req.method==='GET'&&action==='result'){const record=await service.get(id,scope);if(record.observed.phase!=='succeeded')throw new AppError('RESULT_NOT_READY','The result is not ready.','Wait for the task to finish.',409);res.writeHead(200,{'content-type':'text/plain; charset=utf-8','content-disposition':'attachment; filename="result.txt"'});res.end(record.observed.result?.text??'');return;}
        if(req.method==='GET'&&!action)return send(200,{app:await service.get(id,scope)});
        if(req.method==='POST'&&action==='actions')return send(202,await service.action(id,await body(req),req.headers['if-match'],req.headers['idempotency-key'],scope));
        if(req.method==='DELETE'&&!action)return send(200,await service.remove(id,req.headers['if-match'],scope));
      }
      if(req.method==='GET'||req.method==='HEAD'){
        let relative=route==='/'?'app-studio.html':route.startsWith('/console/')?route.slice(9):route.slice(1);
        if(!['app-studio.html','app-studio.js','app-studio.css','runtime-studio.css','app-studio-footer.css'].includes(relative)&&!/^assets\/icons\/[a-z-]+\.svg$/.test(relative)&&!/^assets\/profile\/[a-z0-9-]+\.svg$/.test(relative)&&!/^assets\/(sandbox|stackliner)-mark\.png$/.test(relative))throw new AppError('NOT_FOUND','This page is unavailable.','Return to the app home.',404);
        const type=relative.endsWith('.html')?'text/html; charset=utf-8':relative.endsWith('.js')?'text/javascript; charset=utf-8':relative.endsWith('.css')?'text/css; charset=utf-8':relative.endsWith('.png')?'image/png':'image/svg+xml';
        let bytes;
        try { bytes=await readFile(path.join(consoleRoot,relative)); }
        catch(error){
          if(error?.code!=='ENOENT')throw error;
          throw new AppError('NOT_FOUND','This page is unavailable.','Return to the app home.',404);
        }
        res.writeHead(200,{'content-type':type,'content-security-policy':"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'"});res.end(req.method==='HEAD'?undefined:bytes);return;
      }
      throw new AppError('NOT_FOUND','This operation is unavailable.','Return to the app home.',404);
    }catch(error){send(error.status??500,{error:publicError(error)});}
  };
  const server=tls?https.createServer(tls,handler):http.createServer(handler);
  server.requestTimeout=30000;server.headersTimeout=10000;server.maxHeadersCount=64;
  await new Promise((resolve,reject)=>{server.once('error',reject);server.listen(port,host,resolve);});
  expectedOrigin=`${tls?'https':'http'}://${host.includes(':')?`[${host}]`:host}:${server.address().port}`;
  return {server,url:expectedOrigin,async close(){await service.close();server.closeAllConnections();await new Promise(r=>server.close(r));}};
}
