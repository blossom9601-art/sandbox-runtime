// SPDX-License-Identifier: Apache-2.0
import {randomUUID} from 'node:crypto';
import {Denied,requireThat} from './appliance.js';
import {agentInput,planAgent,profiles,safeCode} from './policy.js';
import {openAgent} from './service.js';
import {jsonInput,listenAgent} from './api.js';

const output=v=>process.stdout.write(JSON.stringify(v)+'\n');
const usage='sandbox ai run|inspect <id>|serve    sandbox policy list|validate    sandbox receipt show <id>|list|audit|export [after]    sandbox cleanup';
export async function agentCLI(argv) {
  const values=argv.filter(x=>x!=='--json'&&x!=='--output=json');
  let service;
  try{
    if(values.includes('--help')||values.includes('-h')){output({usage,stdin:'JSON'});return 0;}
    if(values.length===2&&values[0]==='policy') {
      if(values[1]==='list'){output({profiles:profiles()});return 0;}
      if(values[1]==='validate'){
        const input=await jsonInput(process.stdin);
        if(input?.program!==undefined)agentInput({...input,requestId:input.requestId??randomUUID()});
        output(planAgent(input));return 0;
      }
    }
    const cmd=values.slice(0,2).join(' ');
    if(cmd==='ai serve'&&values.length===2) {
      const server=await listenAgent();
      output({schema:'sandbox.agent/v1',ready:true,transport:'owner-unix'});
      await new Promise(resolve=>{
        function stop() {process.off('SIGINT',stop);process.off('SIGTERM',stop);resolve();}
        process.on('SIGINT',stop);process.on('SIGTERM',stop);
      });
      await server.close();
      return 0;
    }
    const inspect=cmd==='ai inspect'||cmd==='receipt show';
    const report=cmd==='receipt export'&&(values.length===2||values.length===3&&/^\d{1,16}$/.test(values[2]));
    requireThat(report||(inspect&&values.length===3&&/^[a-f0-9-]{36}$/.test(values[2]))||
      (['ai run','receipt list','receipt audit'].includes(cmd)&&values.length===2)||
      (values.length===1&&cmd==='cleanup'),'INVALID_USAGE');
    service=openAgent();
    if(inspect)output(service.inspect(values[2]));
    else if(report)output(service.report(Number(values[2]||0)));
    else if(cmd==='receipt list')output({rows:service.list()});
    else if(cmd==='receipt audit')output({rows:service.audit()});
    else if(cmd==='cleanup')output(service.cleanup());
    else{
      const input=await jsonInput(process.stdin);
      requireThat(input&&typeof input==='object'&&!Array.isArray(input),'INVALID_JSON');
      input.requestId??=randomUUID();
      const ctrl=new AbortController();
      const stop=()=>ctrl.abort();
      process.on('SIGTERM',stop);process.on('SIGINT',stop);
      try {
        const response=await service.run(input,{signal:ctrl.signal});
        output(response);
        return response.receipt.success?0:response.receipt.phase==='denied'||response.receipt.exitCode===null?3:1;
      }finally{process.off('SIGINT',stop);process.off('SIGTERM',stop);}
    }
    return 0;
  }catch(e){
    const error=safeCode(e);
    process.stderr.write(JSON.stringify({error})+'\n');
    return ['REQUEST_CHANGED','RECEIPT_NOT_FOUND','AGENT_BUSY'].includes(error)?4:
      e instanceof Denied&&/^(?:INVALID|UNKNOWN|LIMIT|UNSUPPORTED|LANGUAGE|INPUT|DUPLICATE|EGRESS|BAD_|REQUEST_TOO)/.test(error)?2:3;
  }finally{service?.close();}
}
