// Modified 2027-01-01 for the reviewed Community source build.
import { isolationRequested, runConfined, confinedVersion } from './isolated-linux.js';
import { execFile } from "node:child_process";
import { createHash } from "node:crypto";
import { access, mkdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { SandboxError } from "../errors.js";
import { buildWasmWorkerPlan, wasmContractVersions } from "./contracts.js";
import { persistSignedExecutionReceipt } from "./evidence.js";
import { runOwnedWorker, workerLaunchPath } from "./runtime-profiles.js";

const execFileAsync = promisify(execFile);
const moduleDirectory = path.dirname(fileURLToPath(import.meta.url));
const WORKER_SUPERVISION_GRACE_MS = 60_000;

export function resolveWasmWorker() {
  if (process.env.SANDBOX_WASM_WORKER) return path.resolve(process.env.SANDBOX_WASM_WORKER);
  const executable = process.platform === "win32" ? "sandbox-wasm-worker.exe" : "sandbox-wasm-worker";
  return path.resolve(moduleDirectory, "../../native/sandbox-wasm-worker/bin", executable);
}

export function resolveWasmStateRoot() {
  return path.resolve(
    process.env.SANDBOX_HOME ?? path.join(os.homedir(), ".sandbox"),
    "wasm",
  );
}

export async function probeWasmWorker() {
  const isolated=isolationRequested();
  const executable = isolated?path.join(process.env.SANDBOX_ISOLATED_ROOT,"worker"):resolveWasmWorker();
  try {
    if(!isolated)await access(executable);
    const result = isolated?await confinedVersion():await execFileAsync(workerLaunchPath(executable), ["version"], {
      encoding: "utf8",
      windowsHide: true,
      timeout: 5_000,
      env: {},
    });
    const descriptor = JSON.parse(String(result.stdout).trim());
    return Object.freeze({
      name: "wasm",
      available: descriptor.schema === "sandbox.wasm.worker-version/v1",
      version: descriptor.version,
      engine: descriptor.engine,
      engineVersion: descriptor.engineVersion,
      wasi: descriptor.wasi,
      executable,
    });
  } catch (error) {
    return Object.freeze({
      name: "wasm",
      available: false,
      executable,
      reason: error.code === "ENOENT" ? "worker binary is not built" : error.message,
    });
  }
}

async function atomicJson(filename, value) {
  await mkdir(path.dirname(filename), { recursive: true, mode: 0o700 });
  const temporary = `${filename}.${process.pid}.tmp`;
  await writeFile(temporary, `${JSON.stringify(value, null, 2)}\n`, { encoding: "utf8", mode: 0o600 });
  await rename(temporary, filename);
}

function artifactDigest(bytes) {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

async function stageWasmArtifact(plan, stateRoot) {
  const bytes = await readFile(plan.artifact.path);
  if (bytes.length !== plan.artifact.bytes || artifactDigest(bytes) !== plan.artifact.digest) {
    throw new SandboxError("Wasm artifact changed before restricted-worker staging.", {
      code: "WASM_ARTIFACT_CHANGED",
      exitCode: 2,
    });
  }
  const filename = path.join(
    stateRoot,
    "artifacts",
    `${plan.artifact.digest.slice("sha256:".length)}.wasm`,
  );
  await mkdir(path.dirname(filename), { recursive: true, mode: 0o700 });
  try {
    const existing = await readFile(filename);
    if (existing.length !== bytes.length || artifactDigest(existing) !== plan.artifact.digest) {
      throw new SandboxError("The staged Wasm artifact does not match its content address.", {
        code: "WASM_STAGED_ARTIFACT_INVALID",
        exitCode: 2,
      });
    }
    return filename;
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }

  const temporary = `${filename}.${process.pid}.${plan.invocationId}.tmp`;
  try {
    await writeFile(temporary, bytes, { flag: "wx", mode: 0o600 });
    try {
      await rename(temporary, filename);
    } catch (error) {
      if (error.code !== "EEXIST" && error.code !== "EPERM") throw error;
      const existing = await readFile(filename);
      if (existing.length !== bytes.length || artifactDigest(existing) !== plan.artifact.digest) {
        throw new SandboxError("Concurrent Wasm staging produced a digest mismatch.", {
          code: "WASM_STAGED_ARTIFACT_INVALID",
          exitCode: 2,
        });
      }
    }
  } finally {
    await rm(temporary, { force: true });
  }
  return filename;
}

export async function runWasmArtifact(filename, options = {}) {
  const admittedPlan = await buildWasmWorkerPlan(filename, options);
  const worker = resolveWasmWorker();
  const stateRoot = options.stateRoot ? path.resolve(options.stateRoot) : resolveWasmStateRoot();
  const stagedArtifact = await stageWasmArtifact(admittedPlan, stateRoot);
  const plan = Object.freeze({
    ...admittedPlan,
    artifact: Object.freeze({ ...admittedPlan.artifact, path: stagedArtifact }),
  });
  const planPath = path.join(stateRoot, "plans", `${plan.invocationId}.json`);
  await atomicJson(planPath, plan);

  let result;
  try {
    result = isolationRequested()
      ? await runConfined(plan, await readFile(stagedArtifact), options.signal,
        plan.limits.timeoutMs + WORKER_SUPERVISION_GRACE_MS,
        Math.max(1024 * 1024, plan.limits.maxOutputBytes * 2))
      : await (options.signal ? runOwnedWorker : execFileAsync)(workerLaunchPath(worker), ["run", "--plan", planPath], {
      encoding: "utf8",
      windowsHide: true,
      // The worker enforces the guest deadline internally. This separate
      // bounded grace covers cold Wasmtime component compilation and receipt
      // serialization without weakening the guest execution policy.
      timeout: plan.limits.timeoutMs + WORKER_SUPERVISION_GRACE_MS,
      maxBuffer: Math.max(1024 * 1024, plan.limits.maxOutputBytes * 2),
      env: {},
      ...(options.signal ? { signal: options.signal } : {}),
    });
  } catch (error) {
    if (error.code === "WASM_CANCELLED" || error.code === "WASM_ISOLATION_REQUIRED") throw error;
    if (error.code === "ENOENT") {
      throw new SandboxError(
        `Wasm worker is unavailable at ${worker}. Build it with npm run wasm:worker:build.`,
        { code: "WASM_WORKER_UNAVAILABLE", exitCode: 3 },
      );
    }
    const parsed = (() => {
      try { return JSON.parse(String(error.stdout ?? "").trim()); } catch { return null; }
    })();
    if (parsed?.schema === wasmContractVersions.receipt) result = { stdout: error.stdout };
    else {
      throw new SandboxError(String(error.stderr || error.message || "Wasm worker failed").trim(), {
        code: "WASM_WORKER_FAILED",
        exitCode: 1,
      });
    }
  }

  let receipt;
  try {
    receipt = JSON.parse(String(result.stdout).trim());
  } catch {
    throw new SandboxError("Wasm worker did not return a valid execution receipt.", {
      code: "WASM_RECEIPT_INVALID",
      exitCode: 1,
    });
  }
  if (receipt.schema !== wasmContractVersions.receipt || receipt.invocationId !== plan.invocationId) {
    throw new SandboxError("Wasm worker receipt does not match its invocation plan.", {
      code: "WASM_RECEIPT_MISMATCH",
      exitCode: 1,
    });
  }

  const persisted = await persistSignedExecutionReceipt(receipt, { stateRoot });
  const signedReceipt = persisted.receipt;
  const audit = {
    schema: wasmContractVersions.audit,
    eventId: signedReceipt.receiptId,
    occurredAt: signedReceipt.finishedAt,
    type: "wasm.command.completed",
    subject: { invocationId: plan.invocationId, artifactDigest: plan.artifact.digest },
    outcome: signedReceipt.outcome,
    policyDigest: signedReceipt.policyDigest,
    receiptDigest: signedReceipt.evidence.receiptDigest,
    receiptKeyId: signedReceipt.evidence.keyId,
  };
  await atomicJson(path.join(stateRoot, "audit", `${plan.invocationId}.json`), audit);
  return Object.freeze({ ...signedReceipt, receiptPath: persisted.receiptPath });
}
