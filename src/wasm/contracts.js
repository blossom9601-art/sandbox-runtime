import { createHash, randomUUID } from "node:crypto";
import { readFile, stat } from "node:fs/promises";
import path from "node:path";
import { SandboxError } from "../errors.js";

export const wasmContractVersions = Object.freeze({
  plan: "sandbox.wasm.worker-plan/v1",
  receipt: "sandbox.execution-receipt/v1",
  evidence: "sandbox.execution-evidence/v1",
  receiptChainHead: "sandbox.execution-receipt-chain-head/v1",
  evidenceHandoff: "sandbox.execution-evidence-handoff/v1",
  verificationIdentity: "sandbox.execution-verification-identity/v1",
  assessment: "sandbox.wasm.assessment/v1",
  audit: "sandbox.audit-event/v1",
  httpFunctionManifest: "sandbox.wasm.http-function-manifest/v1",
  httpRequest: "sandbox.wasm.http-request/v1",
  httpFunctionAssessment: "sandbox.wasm.http-function-assessment/v1",
  httpFunctionResult: "sandbox.wasm.http-function-result/v1",
});

export const wasmProfiles = Object.freeze({
  "ai-untrusted": Object.freeze({
    isolationClass: "wasm-hardened-process",
    wasi: "0.2",
    timeoutMs: 5_000,
    memoryBytes: 64 * 1024 * 1024,
    fuel: 50_000_000,
    maxOutputBytes: 256 * 1024,
  }),
  "verified-function": Object.freeze({
    isolationClass: "wasm-dedicated",
    wasi: "0.2",
    timeoutMs: 10_000,
    memoryBytes: 128 * 1024 * 1024,
    fuel: 100_000_000,
    maxOutputBytes: 512 * 1024,
  }),
});

function boundedInteger(value, fallback, field, minimum, maximum) {
  const parsed = value === undefined ? fallback : Number(value);
  if (!Number.isInteger(parsed) || parsed < minimum || parsed > maximum) {
    throw new SandboxError(
      `${field} must be an integer from ${minimum} through ${maximum}.`,
      { code: "INVALID_WASM_LIMIT", exitCode: 2 },
    );
  }
  return parsed;
}

export async function readWasmArtifact(filename) {
  const artifactPath = path.resolve(filename);
  let metadata;
  let bytes;
  try {
    metadata = await stat(artifactPath);
    if (!metadata.isFile()) {
      throw new Error("artifact is not a regular file");
    }
    if (metadata.size < 8 || metadata.size > 256 * 1024 * 1024) {
      throw new Error("artifact size must be from 8 bytes through 256 MiB");
    }
    bytes = await readFile(artifactPath);
  } catch (error) {
    throw new SandboxError(`Cannot read Wasm artifact ${artifactPath}: ${error.message}`, {
      code: "WASM_ARTIFACT_UNREADABLE",
      exitCode: 2,
    });
  }
  if (bytes.length < 8 || !bytes.subarray(0, 4).equals(Buffer.from([0, 97, 115, 109]))) {
    throw new SandboxError("Artifact does not have the WebAssembly magic header.", {
      code: "WASM_ARTIFACT_INVALID",
      exitCode: 2,
    });
  }
  if (!bytes.subarray(4,8).equals(Buffer.from([13,0,1,0]))) {
    throw new SandboxError("This worker requires a WebAssembly component, not a core module.", {
      code:"WASM_COMPONENT_REQUIRED", exitCode:2,
    });
  }
  return {
    path: artifactPath,
    bytes: metadata.size,
    digest: `sha256:${createHash("sha256").update(bytes).digest("hex")}`,
  };
}

export async function assessWasmArtifact(filename, { profile = "ai-untrusted" } = {}) {
  const preset = wasmProfiles[profile];
  if (!preset) {
    throw new SandboxError(`Unknown Wasm profile "${profile}".`, {
      code: "WASM_PROFILE_UNKNOWN",
      exitCode: 2,
    });
  }
  const artifact = await readWasmArtifact(filename);
  return Object.freeze({
    schema: wasmContractVersions.assessment,
    artifact,
    workloadKind: "command",
    artifactType: "webassembly-component",
    trustLevel: profile === "ai-untrusted" ? "untrusted" : "verified",
    recommendedEngine: "wasmtime-embedded",
    recommendedIsolationClass: preset.isolationClass,
    wasi: {
      selected: preset.wasi,
      wasi02: "supported",
      wasi03: "experimental-not-admitted",
    },
    capabilities: {
      requested: [],
      granted: [],
      defaults: {
        filesystem: "none",
        network: "none",
        environment: "none",
        secrets: "none",
        stdin: "closed",
      },
    },
    policy: { decision: "allow", reason: "bounded command profile with no ambient authority" },
  });
}

export async function buildWasmWorkerPlan(filename, options = {}) {
  if (options.inputText !== undefined && (typeof options.inputText !== "string" || Buffer.byteLength(options.inputText, "utf8") > 65536)) {
    throw new SandboxError("Approved inputText must be UTF-8 text up to 64 KiB.", { code: "WASM_INPUT_TOO_LARGE", exitCode: 2 });
  }
  const assessment = await assessWasmArtifact(filename, options);
  if (options.expectedDigest !== undefined && options.expectedDigest !== assessment.artifact.digest)
    throw new SandboxError("The selected component changed. Inspect it again.", {code:"WASM_ARTIFACT_CHANGED",exitCode:2});
  const profile = options.profile ?? "ai-untrusted";
  const preset = wasmProfiles[profile];
  const requestedWasi = options.wasi ?? preset.wasi;
  if (!["0.2","0.3"].includes(requestedWasi)) throw new SandboxError("Unsupported WASI version.", {code:"WASI_VERSION_UNSUPPORTED",exitCode:2});
  if (requestedWasi !== "0.2") {
    throw new SandboxError(
      "WASI 0.3 is tracked as experimental and is not admitted by the stable command worker.",
      { code: "WASI_VERSION_EXPERIMENTAL", exitCode: 2 },
    );
  }
  return Object.freeze({
    schema: wasmContractVersions.plan,
    invocationId: randomUUID(),
    createdAt: new Date().toISOString(),
    artifact: assessment.artifact,
    workload: { kind: "command", profile },
    engine: { name: "wasmtime", embedding: "rust-library", wasi: requestedWasi },
    isolationClass: preset.isolationClass,
    limits: {
      timeoutMs: boundedInteger(options.timeoutMs, preset.timeoutMs, "timeoutMs", 1, 300_000),
      memoryBytes: boundedInteger(options.memoryBytes, preset.memoryBytes, "memoryBytes", 1_048_576, 4_294_967_296),
      fuel: boundedInteger(options.fuel, preset.fuel, "fuel", 1_000, 9_007_199_254_740_991),
      maxOutputBytes: boundedInteger(options.maxOutputBytes, preset.maxOutputBytes, "maxOutputBytes", 1_024, 16_777_216),
    },
    capabilities: { requested: [], granted: [] },
    ...(options.inputText === undefined ? {} : { stdinBase64: Buffer.from(options.inputText, "utf8").toString("base64") }),
  });
}
