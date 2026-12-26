import test from "node:test";
import assert from "node:assert/strict";
import {mkdtemp,writeFile,rm} from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import {recoveryPlan} from "../src/recoverable.js";
import {normalizeSpec} from "../src/spec.js";
import {batchSeccomp} from "../src/native/batch-profile.js";

test("recoverable plans are portable and require managed storage and readiness",async t=>{
  const root=await mkdtemp(path.join(os.tmpdir(),"sandbox-plan-"));
  t.after(()=>rm(root,{recursive:true,force:true}));
  const file=path.join(root,"orders.json");
  const input={name:"orders",image:"alpine:3.20",workspaces:[{name:"data",target:"/data"}],command:["sleep","30"],readiness:{type:"exec",command:["true"]}};
  await writeFile(file,JSON.stringify(input));
  const plan=await recoveryPlan(file,{checkpoint:"1m",rehearsal:"1h",target:"30s"});
  const spec=normalizeSpec(plan);
  assert.equal(spec.recoveryPolicy.checkpointSeconds,60);
  assert.equal(spec.recoveryPolicy.rehearsalSeconds,3600);
  assert.equal(spec.recoveryPolicy.targetSeconds,30);
  for(const extra of [{workspaces:[]},{readiness:null},{volumes:["/tmp:/x"]},{recoveryPolicy:{...spec.recoveryPolicy,targetSeconds:0}}]){
    assert.throws(()=>normalizeSpec({...plan,...extra}));
  }
  await assert.rejects(recoveryPlan(file,{checkpoint:"2s"}));
  await assert.rejects(recoveryPlan(file,{checkpoint:"5x"}));
  assert.equal(normalizeSpec(input).recoveryPolicy,undefined);
});
test("batch profile is deny-by-default and excludes host operations",()=>{
 const p=batchSeccomp();
 assert.equal(p.defaultAction,"SCMP_ACT_ERRNO");
 const calls=p.syscalls.flatMap(s=>s.names);
 for(const op of ["mount","ptrace","bpf","setns","unshare","socket"])assert.ok(!calls.includes(op));
 assert.ok(p.syscalls.find(s=>s.names.includes("clone")).args.length);
});
