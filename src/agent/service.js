// SPDX-License-Identifier: Apache-2.0
import { executeVM, measure, requireThat, Denied } from './appliance.js';
import { agentInput, safeCode } from './policy.js';
import { ledger } from './ledger.js';

const now=()=>new Date().toISOString();
export function localAgentConfig() {
  return {
    state:process.env.SANDBOX_AGENT_STATE,project:process.env.SANDBOX_AGENT_PROJECT??'local',
    approval:{path:process.env.SANDBOX_AGENT_APPLIANCE,sha256:process.env.SANDBOX_AGENT_APPLIANCE_SHA256}
  };
}
export function openAgent({state,approval,project='local'}=localAgentConfig()) {
  const journal=ledger(state,project);
  const actor='linux:uid:'+process.getuid();
  return {
    identity:()=>({schema:'sandbox.agent/v1',project,ownerUID:process.getuid(),receiptSchema:'sandbox.agent.receipt/v1'}),
    inspect:journal.inspect,list:journal.list,audit:journal.audit,report:journal.report.bind(journal),cleanup:journal.reconcile,close:journal.close,
    async run(input,{signal}={}) {
      const job=agentInput(input);
      const receipt={schema:'sandbox.agent.receipt/v1',workloadId:job.requestId,workloadType:'ai-agent',
        requestId:job.requestId,requestDigest:job.requestDigest,actor,project,requestedAt:now(),startedAt:null,finishedAt:null,
        phase:'running',engine:job.policy.backend,language:job.language,profile:job.profile,
        imageDigest:null,artifactDigest:job.artifactDigest,interpreterDigest:null,policyDigest:job.policyDigest,
        policy:job.policy,requested:job.requested,granted:null,isolation:'unverified',
        usage:{cpuMicros:null,peakBytes:null,elapsedMs:null},exitCode:null,success:false,
        failure:null,cleanup:'not-started',inputCount:job.inputs.length,outputBytes:null};
      const claim=journal.reserve(receipt);
      if(claim.duplicate)return claim;
      let output;
      try {
        requireThat(approval?.path && approval.sha256, 'APPLIANCE_PIN_REQUIRED');
        const appliance=measure(approval,job.language);
        requireThat(appliance.info.backend===job.policy.backend,'HARDWARE_ISOLATION_REQUIRED');
        receipt.imageDigest='sha256:'+appliance.info.image.sha256;
        receipt.interpreterDigest='sha256:'+appliance.info.interpreterDigests[job.language];
        requireThat(!job.requested.imageDigest||job.requested.imageDigest===receipt.imageDigest,'IMAGE_NOT_APPROVED');
        const dispatch=now();
        receipt.cleanup='pending';
        const result=await executeVM({state,appliance,job,signal});
        receipt.startedAt=dispatch;
        receipt.isolation='guest-confirmed';
        receipt.granted={...job.policy,language:job.language,imageDigest:receipt.imageDigest};
        receipt.usage=result.usage;
        receipt.exitCode=result.exitCode;
        receipt.success=result.exitCode===0&&result.reason==='EXIT';
        receipt.phase=receipt.success?'succeeded':'failed';
        receipt.failure=receipt.success?null:result.reason==='EXIT'?'NONZERO_EXIT':result.reason;
        receipt.cleanup='guest-reaped-and-workspace-removed';
        output=result.output;
        receipt.outputBytes=output.length;
      }catch(e){
        receipt.failure=safeCode(e);
        receipt.phase=receipt.failure==='CANCELLED'?'cancelled':receipt.cleanup==='pending'?'failed':'denied';
        if(receipt.failure==='CLEANUP_FAILED')receipt.cleanup='failed';
        else if(receipt.cleanup==='pending')receipt.cleanup='unconfirmed';
      }
      receipt.finishedAt=now();
      try { journal.finish(receipt); }
      catch { throw new Denied('AUDIT_UNAVAILABLE'); }
      return {duplicate:false,receipt,...(output?{outputBase64:output.toString('base64')}:{})};
    }
  };
}
