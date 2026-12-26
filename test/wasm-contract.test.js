import assert from "node:assert/strict";
import { mkdtemp, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  assessWasmArtifact,
  buildWasmWorkerPlan,
  wasmContractVersions,
} from "../src/index.js";

test("admits a content-addressed Wasm artifact with zero ambient capabilities", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "sandbox-wasm-contract-"));
  try {
    const artifact = path.join(root, "tool.wasm");
    await writeFile(artifact, Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]));
    await assert.rejects(()=>assessWasmArtifact(artifact),{code:"WASM_COMPONENT_REQUIRED"});
    await writeFile(artifact,Buffer.from([0,97,115,109,13,0,1,0]));
    await assert.rejects(()=>buildWasmWorkerPlan(artifact,{expectedDigest:"sha256:"+"a".repeat(64)}),{code:"WASM_ARTIFACT_CHANGED"});
    await assert.rejects(()=>buildWasmWorkerPlan(artifact,{wasi:"0.1"}),{code:"WASI_VERSION_UNSUPPORTED"});
    const assessment = await assessWasmArtifact(artifact);
    assert.equal(assessment.schema, wasmContractVersions.assessment);
    assert.equal(assessment.recommendedEngine, "wasmtime-embedded");
    assert.deepEqual(assessment.capabilities.granted, []);
    assert.equal(assessment.capabilities.defaults.filesystem, "none");
    assert.equal(assessment.capabilities.defaults.network, "none");

    const plan = await buildWasmWorkerPlan(artifact, { timeoutMs: 250 });
    assert.equal(plan.schema, wasmContractVersions.plan);
    assert.equal(plan.limits.timeoutMs, 250);
    assert.equal(plan.engine.wasi, "0.2");
    assert.match(plan.artifact.digest, /^sha256:[a-f0-9]{64}$/);
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});

test("rejects malformed artifacts and experimental WASI 0.3 admission", async () => {
  const root = await mkdtemp(path.join(os.tmpdir(), "sandbox-wasm-contract-"));
  try {
    const malformed = path.join(root, "bad.wasm");
    await writeFile(malformed, "not wasm");
    await assert.rejects(() => assessWasmArtifact(malformed), {
      code: "WASM_ARTIFACT_INVALID",
    });
    const artifact = path.join(root, "tool.wasm");
    await writeFile(artifact, Buffer.from([0, 97, 115, 109, 1, 0, 0, 0]));
    await writeFile(artifact,Buffer.from([0,97,115,109,13,0,1,0]));
    await assert.rejects(() => buildWasmWorkerPlan(artifact, { wasi: "0.3" }), {
      code: "WASI_VERSION_EXPERIMENTAL",
    });
  } finally {
    await rm(root, { recursive: true, force: true });
  }
});
