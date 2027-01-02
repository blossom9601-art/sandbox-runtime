// Modified 2027-01-01 for the reviewed Community source build.
import { confinedVersion, isolationRequested, runConfined } from "./isolated-linux.js";
import { createHash } from "node:crypto";
import { spawn } from "node:child_process";
import {
  chmod,
  lstat,
  mkdir,
  open,
  rm,
} from "node:fs/promises";
import path from "node:path";
import { SandboxError } from "../errors.js";
import { persistSignedExecutionReceipt } from "./evidence.js";
import { wasmHttpGatewaySchemas } from "./http-function-gateway.js";
import { resolveStagedWasmHttpFunctionArtifact } from "./http-function-provider-file.js";
import { wasmHttpFunctionSchemas } from "./http-function-state-store.js";
import { resolveWasmWorker } from "./worker.js";
import { workerLaunchPath } from "./runtime-profiles.js";

const MAX_PLAN_BYTES = 64 * 1024;
const MAX_WORKER_OUTPUT_BYTES = 4 * 1024 * 1024;
const MAX_ARTIFACT_BYTES = 256 * 1024 * 1024;
const WORKER_GRACE_MS = 2_000;
const DIGEST = /^sha256:[a-f0-9]{64}$/u;

export class WasmHttpNativeInvokerError extends SandboxError {
  constructor(message, { code = "WASM_HTTP_NATIVE_INVOKER_ERROR", executionStarted = false, details } = {}) {
    super(message, { code, exitCode: 2, details });
    this.name = "WasmHttpNativeInvokerError";
    this.executionStarted = executionStarted;
  }
}

function fail(message, code, executionStarted = false, details) {
  throw new WasmHttpNativeInvokerError(message, { code, executionStarted, details });
}

async function ensureDirectory(directory) {
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const metadata = await lstat(directory);
  if (!metadata.isDirectory() || metadata.isSymbolicLink()) fail("Native invoker plan directory is unsafe.", "WASM_HTTP_NATIVE_PLAN_DIRECTORY_UNSAFE");
  await chmod(directory, 0o700);
}

async function artifactDescriptor(stateRoot, artifactDigest) {
  if (!DIGEST.test(artifactDigest)) fail("Native invoker artifact digest is invalid.", "WASM_HTTP_NATIVE_ARTIFACT_INVALID");
  const filename = resolveStagedWasmHttpFunctionArtifact(stateRoot, artifactDigest);
  const metadata = await lstat(filename).catch((error) => fail(`Staged HTTP Function artifact is unavailable: ${error.message}`, "WASM_HTTP_NATIVE_ARTIFACT_UNAVAILABLE"));
  if (!metadata.isFile() || metadata.isSymbolicLink() || metadata.size < 8 || metadata.size > MAX_ARTIFACT_BYTES) {
    fail("Staged HTTP Function artifact is unsafe or outside its byte bound.", "WASM_HTTP_NATIVE_ARTIFACT_INVALID");
  }
  const handle = await open(filename, "r");
  try {
    const opened = await handle.stat();
    if (opened.dev !== metadata.dev || opened.ino !== metadata.ino || opened.size !== metadata.size) {
      fail("Staged HTTP Function artifact changed while opening.", "WASM_HTTP_NATIVE_ARTIFACT_INVALID");
    }
    const hash = createHash("sha256");
    for await (const chunk of handle.createReadStream()) hash.update(chunk);
    if (`sha256:${hash.digest("hex")}` !== artifactDigest) fail("Staged HTTP Function artifact violates its content address.", "WASM_HTTP_NATIVE_ARTIFACT_INVALID");
  } finally {
    await handle.close().catch(() => {});
  }
  return { path: filename, digest: artifactDigest, bytes: metadata.size };
}

function workerRequest(request) {
  return {
    schema: "sandbox.wasm.http-request/v1",
    requestId: request.requestId,
    method: request.method,
    scheme: request.scheme,
    authority: request.authority,
    pathWithQuery: request.pathWithQuery,
    headers: request.headers,
    bodyBase64: request.bodyBase64,
  };
}

function buildPlan(dispatch, artifact, now) {
  const timeoutMs = Math.max(1, Math.min(dispatch.function.limits.timeoutMs, Date.parse(dispatch.deadlineAt) - now));
  return {
    schema: "sandbox.wasm.worker-plan/v1",
    invocationId: dispatch.invocationId,
    createdAt: new Date(now).toISOString(),
    artifact,
    workload: { kind: "function", profile: "verified-function" },
    engine: { name: "wasmtime", embedding: "rust-library", wasi: "0.2" },
    isolationClass: "wasm-hardened-process",
    limits: {
      timeoutMs,
      memoryBytes: 128 * 1024 * 1024,
      fuel: 100_000_000,
      maxOutputBytes: dispatch.function.limits.responseBytes,
      maxRequestHeaders: 64,
      maxRequestHeaderBytes: 32 * 1024,
      maxRequestBodyBytes: dispatch.function.limits.requestBytes,
      maxResponseHeaders: 64,
      maxResponseHeaderBytes: 32 * 1024,
      maxResponseBodyBytes: dispatch.function.limits.responseBytes,
    },
    capabilities: { requested: [], granted: [] },
    request: workerRequest(dispatch.request),
  };
}

function waitForChildClose(child, timeoutMs = 5_000) {
  if (child.exitCode !== null || child.signalCode !== null) return Promise.resolve(true);
  return new Promise((resolve) => {
    let timer;
    const closed = () => {
      clearTimeout(timer);
      resolve(true);
    };
    child.once("close", closed);
    timer = setTimeout(() => {
      child.off("close", closed);
      resolve(child.exitCode !== null || child.signalCode !== null);
    }, timeoutMs);
  });
}

async function terminateProcessTree(child) {
  if (!child || child.pid === undefined || child.exitCode !== null || child.signalCode !== null) return true;
  if (process.platform === "win32") {
    const windowsRoot = process.env.SystemRoot ?? "C:\\Windows";
    const taskkill = path.join(windowsRoot, "System32", "taskkill.exe");
    await new Promise((resolve) => {
      const killer = spawn(taskkill, ["/PID", String(child.pid), "/T", "/F"], {
        windowsHide: true,
        shell: false,
        stdio: "ignore",
      });
      killer.once("error", () => resolve());
      killer.once("close", () => resolve());
    });
  } else {
    try { child.kill("SIGKILL"); } catch {}
  }
  return await waitForChildClose(child);
}

async function writePlan(stateRoot, plan) {
  const directory = path.join(path.resolve(stateRoot), "http-function-plans");
  await ensureDirectory(path.resolve(stateRoot));
  await ensureDirectory(directory);
  const identity = createHash("sha256").update(plan.invocationId).digest("hex");
  const filename = path.join(directory, `${identity}.json`);
  const bytes = Buffer.from(`${JSON.stringify(plan)}\n`);
  if (bytes.length > MAX_PLAN_BYTES) fail("Native HTTP Function plan exceeds the worker byte bound.", "WASM_HTTP_NATIVE_PLAN_TOO_LARGE");
  const handle = await open(filename, "wx", 0o600).catch((error) => {
    if (error.code === "EEXIST") fail("Native HTTP Function plan identity already exists.", "WASM_HTTP_NATIVE_PLAN_CONFLICT");
    throw error;
  });
  try {
    await handle.writeFile(bytes);
    await handle.sync();
  } finally {
    await handle.close();
  }
  return filename;
}

function collectWorker(worker, args, { timeoutMs, onChild }) {
  return new Promise((resolve, reject) => {
    const child = spawn(workerLaunchPath(worker), args, { windowsHide: true, shell: false, env: {}, stdio: ["ignore", "pipe", "pipe"] });
    onChild(child);
    const stdout = [];
    const stderr = [];
    let stdoutBytes = 0;
    let stderrBytes = 0;
    let overflow = false;
    const append = (chunks, chunk, kind) => {
      if (kind === "stdout") stdoutBytes += chunk.length;
      else stderrBytes += chunk.length;
      if (stdoutBytes + stderrBytes > MAX_WORKER_OUTPUT_BYTES) {
        overflow = true;
        void terminateProcessTree(child);
        return;
      }
      chunks.push(chunk);
    };
    child.stdout.on("data", (chunk) => append(stdout, Buffer.from(chunk), "stdout"));
    child.stderr.on("data", (chunk) => append(stderr, Buffer.from(chunk), "stderr"));
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      void terminateProcessTree(child);
    }, timeoutMs);
    child.once("error", (error) => { clearTimeout(timer); reject(error); });
    child.once("close", (code, signal) => {
      clearTimeout(timer);
      resolve({ code, signal, timedOut, overflow, stdout: Buffer.concat(stdout).toString("utf8"), stderr: Buffer.concat(stderr).toString("utf8") });
    });
  });
}

function parseSingleJson(text, code) {
  try {
    const value = JSON.parse(text.trim());
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("not an object");
    return value;
  } catch (error) {
    fail(`Native worker returned invalid JSON: ${error.message}`, code, true);
  }
}

export class WasmHttpNativeInvoker {
  #children = new Map();
  #confined = new Map();

  constructor({ stateRoot, worker = resolveWasmWorker(), workerArgs = [], clock = Date.now } = {}) {
    if (typeof stateRoot !== "string" || !path.isAbsolute(stateRoot) || typeof worker !== "string" || !path.isAbsolute(worker) || !Array.isArray(workerArgs) || workerArgs.some((entry) => typeof entry !== "string") || typeof clock !== "function") {
      fail("Native HTTP invoker configuration is invalid.", "WASM_HTTP_NATIVE_INVOKER_INVALID");
    }
    this.schema = wasmHttpFunctionSchemas.invoker;
    this.stateRoot = path.resolve(stateRoot);
    this.worker = path.resolve(worker);
    this.workerArgs = Object.freeze([...workerArgs]);
    this.clock = clock;
  }

  async probe() {
    try {
      const result = isolationRequested()?await confinedVersion():await collectWorker(this.worker, [...this.workerArgs, "version"], {
        timeoutMs: 5_000,
        onChild: () => {},
      });
      const descriptor = result.code === 0 && !result.overflow
        ? JSON.parse(result.stdout.trim())
        : null;
      const ready = descriptor?.schema === "sandbox.wasm.worker-version/v1" &&
        descriptor?.httpFunctions?.status === "supported" &&
        descriptor?.httpFunctions?.world === "wasi:http/proxy@0.2" &&
        descriptor?.httpFunctions?.capability === "wasm-http-function-v1" &&
        descriptor?.httpFunctions?.hostBinding === "wasmtime-wasi-http-p2" &&
        descriptor?.httpFunctions?.compatibilityAdapter === "none";
      return {
        schema: wasmHttpGatewaySchemas.nativeProbe,
        ready,
        standard: "wasi:http@0.2",
        capability: "wasm-http-function-v1",
        executionBoundary: "native-isolated-process",
        code: ready ? null : "WASM_HTTP_NATIVE_WORKER_UNSUPPORTED",
      };
    } catch {
      return {
        schema: wasmHttpGatewaySchemas.nativeProbe,
        ready: false,
        standard: "wasi:http@0.2",
        capability: "wasm-http-function-v1",
        executionBoundary: "native-isolated-process",
        code: "WASM_HTTP_NATIVE_WORKER_UNAVAILABLE",
      };
    }
  }

  async invoke(dispatch) {
    if (!dispatch || dispatch.schema !== wasmHttpFunctionSchemas.dispatch) fail("Native HTTP dispatch schema is invalid.", "WASM_HTTP_NATIVE_DISPATCH_INVALID");
    if (Date.parse(dispatch.deadlineAt) <= this.clock()) fail("Native HTTP dispatch deadline already expired.", "WASM_HTTP_NATIVE_DEADLINE_EXPIRED");
    const artifact = await artifactDescriptor(this.stateRoot, dispatch.function.artifactDigest);
    const plan = buildPlan(dispatch, artifact, this.clock());
    if(isolationRequested())return this.#isolatedHttp(plan);
    const planPath = await writePlan(this.stateRoot, plan);
    let executionStarted = false;
    try {
      const result = await collectWorker(this.worker, [...this.workerArgs, "run", "--plan", planPath], {
        timeoutMs: plan.limits.timeoutMs + WORKER_GRACE_MS,
        onChild: (child) => {
          executionStarted = true;
          this.#children.set(dispatch.invocationId, child);
        },
      });
      if (result.timedOut) {
        const timeoutError = new WasmHttpNativeInvokerError("Native HTTP worker process tree was terminated after its deadline.", {
          code: "WASM_HTTP_NATIVE_WORKER_TIMEOUT",
          executionStarted: true,
        });
        timeoutError.terminationConfirmed = true;
        throw timeoutError;
      }
      if (result.overflow) fail("Native HTTP worker output exceeded its byte bound.", "WASM_HTTP_NATIVE_OUTPUT_TOO_LARGE", true);
      if (result.stdout.trim() === "") fail("Native HTTP worker returned no receipt.", "WASM_HTTP_NATIVE_RECEIPT_MISSING", executionStarted);
      const receipt = parseSingleJson(result.stdout, "WASM_HTTP_NATIVE_RECEIPT_INVALID");
      if (receipt.schema !== "sandbox.execution-receipt/v1" || receipt.invocationId !== dispatch.invocationId) {
        fail("Native HTTP worker receipt identity is invalid.", "WASM_HTTP_NATIVE_RECEIPT_INVALID", true);
      }
      if (result.code !== receipt.exitCode) fail("Native HTTP worker process and receipt exit codes differ.", "WASM_HTTP_NATIVE_RECEIPT_INVALID", true);
      return (await persistSignedExecutionReceipt(receipt, { stateRoot: this.stateRoot })).receipt;
    } catch (error) {
      if (error instanceof WasmHttpNativeInvokerError) throw error;
      fail(`Native HTTP worker failed: ${error.message}`, "WASM_HTTP_NATIVE_WORKER_FAILED", executionStarted);
    } finally {
      this.#children.delete(dispatch.invocationId);
      await rm(planPath, { force: true }).catch(() => {});
    }
  }

  async #isolatedHttp(plan) {
    const id=plan.invocationId;
    if(this.#confined.has(id))fail("Request is already active.","WASM_HTTP_NATIVE_BUSY");
    const abort=new AbortController();
    let resolve,confirmed=false,started=false;
    const stopped=new Promise(done=>{resolve=done;});
    this.#confined.set(id,{abort,stopped});
    try {
      if(Buffer.byteLength(JSON.stringify(plan))>MAX_PLAN_BYTES)
        fail("HTTP plan exceeds bound.","WASM_HTTP_NATIVE_PLAN_TOO_LARGE");
      const handle=await open(plan.artifact.path,"r");
      let bytes;
      try {
        const meta=await handle.stat();
        if(!meta.isFile() || meta.size!==plan.artifact.bytes)fail("Artifact changed.","WASM_HTTP_NATIVE_ARTIFACT_INVALID");
        bytes=Buffer.alloc(meta.size);
        let offset=0;
        while(offset<meta.size){
          const {bytesRead}=await handle.read(bytes,offset,meta.size-offset,offset);
          if(!bytesRead)fail("Artifact truncated.","WASM_HTTP_NATIVE_ARTIFACT_INVALID");
          offset+=bytesRead;
        }
      } finally {await handle.close();}
      if("sha256:"+createHash("sha256").update(bytes).digest("hex")!==plan.artifact.digest)
        fail("Artifact changed.","WASM_HTTP_NATIVE_ARTIFACT_INVALID");
      abort.signal.throwIfAborted();
      started=true;
      const result=await runConfined(plan,bytes,abort.signal,plan.limits.timeoutMs+WORKER_GRACE_MS,MAX_WORKER_OUTPUT_BYTES);
      confirmed=true;
      const r=parseSingleJson(result.stdout,"WASM_HTTP_NATIVE_RECEIPT_INVALID");
      if(r.schema!=="sandbox.execution-receipt/v1" || r.invocationId!==id ||
          r.wasi!=="0.2" || r.exitCode!==result.code || r.artifactDigest!==plan.artifact.digest ||
          r.isolationClass!==plan.isolationClass || !Array.isArray(r.capabilitiesGranted) || r.capabilitiesGranted.length)
        fail("Invalid HTTP worker receipt.","WASM_HTTP_NATIVE_RECEIPT_INVALID",true);
      return (await persistSignedExecutionReceipt(r,{stateRoot:this.stateRoot})).receipt;
    } catch(error) {
      if(error instanceof WasmHttpNativeInvokerError)throw error;
      confirmed=confirmed || error.terminationConfirmed===true;
      fail("Isolated HTTP invocation did not complete.","WASM_HTTP_NATIVE_WORKER_FAILED",started);
    } finally {
      this.#confined.delete(id);
      resolve(!started||confirmed);
    }
  }

  async cancel(invocationId) {
    const active=this.#confined.get(invocationId);
    if(active){
      active.abort.abort();
      return {schema:wasmHttpGatewaySchemas.cancel,confirmed:await active.stopped};
    }
    const child = this.#children.get(invocationId);
    const confirmed = child ? await terminateProcessTree(child) : false;
    return {
      schema: wasmHttpGatewaySchemas.cancel,
      confirmed,
    };
  }
}
