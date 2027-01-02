import { execFile, spawn } from "node:child_process";
import { access, open, stat } from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import { SandboxError } from "../../errors.js";
import { RuntimeProbeCache } from "./runtime-probe-cache.js";

const execFileAsync = promisify(execFile);
const MAX_EXEC_PID_FILE_BYTES = 64;

async function readExecPid(filename) {
  if (!filename) return null;
  let handle;
  try {
    handle = await open(filename, "r");
    const buffer = Buffer.alloc(MAX_EXEC_PID_FILE_BYTES + 1);
    const { bytesRead } = await handle.read(buffer, 0, buffer.length, 0);
    if (bytesRead > MAX_EXEC_PID_FILE_BYTES) return null;
    const value = buffer.subarray(0, bytesRead).toString("utf8").trim();
    if (!/^[1-9][0-9]*$/u.test(value)) return null;
    const pid = Number(value);
    return Number.isSafeInteger(pid) && pid <= 0x7fffffff ? pid : null;
  } catch {
    return null;
  } finally {
    await handle?.close();
  }
}

function spawnIgnoringOutput(executable, args, options) {
  return new Promise((resolve, reject) => {
    const child = spawn(executable, args, {
      cwd: options.cwd,
      env: options.env,
      gid: options.gid,
      uid: options.uid,
      windowsHide: options.windowsHide,
      shell: false,
      stdio: ["ignore", "ignore", "ignore"],
    });
    let timedOut = false;
    const timeout = Number(options.timeout) > 0
      ? setTimeout(() => {
        timedOut = true;
        child.kill("SIGKILL");
      }, Number(options.timeout))
      : null;
    timeout?.unref();
    child.once("error", (error) => {
      if (timeout) clearTimeout(timeout);
      reject(error);
    });
    child.once("close", (code, signal) => {
      if (timeout) clearTimeout(timeout);
      if (code === 0 && signal === null) {
        resolve({ stdout: "", stderr: "" });
        return;
      }
      const error = new Error("Low-level OCI runtime command failed.");
      error.code = Number.isInteger(code) ? code : null;
      error.signal = signal ?? null;
      error.killed = timedOut;
      reject(error);
    });
  });
}

export class CrunBackendError extends SandboxError {
  constructor(message, { code = "CRUN_BACKEND_ERROR", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "CrunBackendError";
  }
}

function containerId(value) {
  const normalized = String(value ?? "").trim();
  if (!/^[a-z0-9][a-z0-9._-]{0,127}$/.test(normalized)) {
    throw new CrunBackendError("OCI container ID is invalid.", {
      code: "CRUN_CONTAINER_ID_INVALID",
    });
  }
  return normalized;
}

function signalName(value) {
  const normalized = String(value ?? "SIGTERM").trim().toUpperCase();
  if (!/^SIG[A-Z0-9]+$/.test(normalized) && !/^\d{1,3}$/.test(normalized)) {
    throw new CrunBackendError("OCI signal is invalid.", {
      code: "CRUN_SIGNAL_INVALID",
    });
  }
  return normalized;
}

function stateReportsContainerMissing(error) {
  // Text from a killed/truncated command is not a completed state observation.
  // In particular, never let a timeout authorize replacement-worker launch or
  // claim that a post-signal container has stopped and disappeared.
  if (!Number.isInteger(error?.code) || error.code < 1 || error.code > 255 ||
      error.killed === true || (error.signal !== undefined && error.signal !== null)) {
    return false;
  }
  const stderr = String(error?.stderr ?? "").slice(0, 4096).toLowerCase();
  return /\bno such container\b/u.test(stderr) ||
    /^error opening file [`'][^\r\n`']+\/status['`]: no such file or directory\s*$/u.test(stderr) ||
    /^cannot open directory [`'][^\r\n`']+['`]: no such file or directory\s*$/u.test(stderr) ||
    /\b(?:cannot|could not) find container\b/u.test(stderr) ||
    /\bcontainer[^\r\n]{0,256}\b(?:does not exist|not found)\b/u.test(stderr);
}

// Only a completed kill of this exact private state path can trigger
// reconciliation. A failed signal is never proof of a stopped workload.
function signalStatusDisappeared(error, root, id) {
  if (error?.code !== 1 || error.killed === true || error.signal != null) return false;
  const message = String(error.stderr ?? "");
  if (message.length > 4096) return false;
  const match = /^error opening file [`']([^`'\r\n]+)['`]: no such file or directory\s*$/iu.exec(message);
  return match?.[1] === path.join(root, id, "status");
}

export class CrunBackend {
  constructor({
    executable,
    root,
    executor = execFileAsync,
    timeoutMs = 30_000,
    maxBuffer = 4 * 1024 * 1024,
  } = {}) {
    if (!executable || !path.isAbsolute(executable)) {
      throw new CrunBackendError("crun executable must be an absolute path.", {
        code: "CRUN_EXECUTABLE_PATH_REQUIRED",
      });
    }
    if (!root || !path.isAbsolute(root)) {
      throw new CrunBackendError("crun state root must be an absolute path.", {
        code: "CRUN_STATE_ROOT_REQUIRED",
      });
    }
    this.executable = path.resolve(executable);
    this.root = path.resolve(root);
    this.executor = executor;
    this.timeoutMs = timeoutMs;
    this.maxBuffer = maxBuffer;
    this.probeCache = new RuntimeProbeCache();
  }

  descriptor(version = "unknown") {
    return Object.freeze({
      schema: "sandbox.native.oci-backend/v1",
      id: "crun",
      version,
      runtimeSpec: "1.1.0",
    });
  }

  async #invoke(args, {
    timeoutMs = this.timeoutMs,
    ignoreOutput = false,
    acceptProcessExit = false,
    processPidFile = null,
  } = {}) {
    try {
      const executor = ignoreOutput && this.executor === execFileAsync
        ? spawnIgnoringOutput
        : this.executor;
      const result = await executor(this.executable, [
        "--root",
        this.root,
        ...args,
      ], {
        encoding: "utf8",
        timeout: timeoutMs,
        maxBuffer: this.maxBuffer,
        windowsHide: true,
        shell: false,
        ...(ignoreOutput ? { stdio: ["ignore", "ignore", "ignore"] } : {}),
      });
      return {
        stdout: String(result?.stdout ?? ""),
        stderr: String(result?.stderr ?? ""),
        exitCode: 0,
        signal: null,
        processPid: acceptProcessExit
          ? await readExecPid(processPidFile)
          : null,
      };
    } catch (error) {
      // A previously observed executable is no longer a reliable capability
      // after an actual command fails. This never retries the command itself.
      if (args[0] !== "--version") this.probeCache.invalidate();
      const processPid = acceptProcessExit
        ? await readExecPid(processPidFile)
        : null;
      if (
        acceptProcessExit &&
        processPid !== null &&
        Number.isInteger(error.code) &&
        error.code >= 0 &&
        error.code <= 255 &&
        (error.signal === undefined || error.signal === null) &&
        error.killed !== true
      ) {
        return {
          stdout: String(error.stdout ?? ""),
          stderr: String(error.stderr ?? ""),
          exitCode: error.code,
          signal: null,
          processPid,
        };
      }
      const missingContainer = ["state", "delete"].includes(args[0]) &&
        stateReportsContainerMissing(error);
      throw new CrunBackendError("Low-level OCI runtime command failed.", {
        code: missingContainer
          ? "CRUN_CONTAINER_NOT_FOUND"
          : error.code === "ENOENT"
          ? "CRUN_EXECUTABLE_NOT_FOUND"
          : error.killed
            ? "CRUN_COMMAND_TIMEOUT"
            : acceptProcessExit
              ? "CRUN_EXEC_FAILED"
            : "CRUN_COMMAND_FAILED",
        details: {
          operation: args[0],
          ...(args[0] === "kill" && signalStatusDisappeared(error, this.root, args[1])
            ? { signalStatusDisappeared: true } : {}),
          exitCode: Number.isInteger(error.code) ? error.code : null,
          signal: error.signal ?? null,
        },
      });
    }
  }

  async probe() {
    // Detect executable/config changes even during a cached observation. These
    // metadata checks do not replace per-workload executor qualification.
    let fingerprint;
    try {
      const info = await stat(this.executable, { bigint: true });
      fingerprint = [this.executable, this.root, info.dev, info.ino, info.size,
        info.mtimeNs, info.ctimeNs, info.mode].join(":");
    } catch { fingerprint = `${this.executable}:${this.root}:missing`; }
    if (fingerprint !== this.probeFingerprint) {
      this.probeCache.invalidate(); this.probeFingerprint = fingerprint;
    }
    return await this.probeCache.read(() => this.#observeProbe());
  }

  async #observeProbe() {
    try {
      await access(this.executable);
      const result = await this.#invoke(["--version"]);
      const version = /crun version\s+([^\s]+)/i.exec(result.stdout)?.[1]
        ?? /crun\s+version\s+([^\s]+)/i.exec(result.stdout)?.[1]
        ?? "unknown";
      return Object.freeze({
        available: true,
        backend: this.descriptor(version),
      });
    } catch (error) {
      return Object.freeze({
        available: false,
        backend: this.descriptor(),
        error: {
          code: error.code ?? "CRUN_PROBE_FAILED",
          message: "Low-level OCI runtime is unavailable.",
        },
      });
    }
  }

  async launchBatch(idValue, bundlePath, { pidFile } = {}) {
    const id = containerId(idValue);
    const bundle = path.resolve(bundlePath);
    if (!pidFile || !path.isAbsolute(pidFile)) {
      throw new CrunBackendError("Batch run needs a private PID file.", { code: "CRUN_BATCH_PID_REQUIRED" });
    }
    await access(path.join(bundle, "config.json"));
    await this.#invoke(["run", "--detach", "--bundle", bundle, "--pid-file", pidFile, id],
      { ignoreOutput: true });
    return this.inspectBatch(id, bundle, pidFile);
  }

  async inspectBatch(id, bundle, pidFile) {
    const [state, pid] = await Promise.all([this.state(id), readExecPid(pidFile)]);
    if (state.status !== "running" || !pid || state.pid !== pid || state.bundle !== bundle) {
      throw new CrunBackendError("Cannot attest the detached process.", { code: "CRUN_BATCH_STATE_INVALID" });
    }
    return state;
  }

  async create(idValue, bundlePath, { pidFile = null } = {}) {
    const id = containerId(idValue);
    const bundle = path.resolve(bundlePath);
    await access(path.join(bundle, "config.json"));
    const args = ["create", "--bundle", bundle];
    if (pidFile) args.push("--pid-file", path.resolve(pidFile));
    args.push(id);
    await this.#invoke(args, { ignoreOutput: true });
    return await this.state(id);
  }

  async start(idValue) {
    const id = containerId(idValue);
    await this.#invoke(["start", id], { ignoreOutput: true });
    return await this.state(id);
  }

  // For an owned crun run the worker, not the short-lived OCI status file,
  // provides the authoritative exit receipt. This operation only delivers
  // one signal. It never reports a container state or retries on failure.
  async deliverSignal(idValue, signal = "SIGTERM") {
    await this.#invoke(["kill", containerId(idValue), signalName(signal)]);
  }

  async kill(idValue, signal = "SIGTERM") {
    const id = containerId(idValue);
    await this.deliverSignal(id, signal);
    try {
      return await this.state(id);
    } catch (error) {
      if (error?.code !== "CRUN_CONTAINER_NOT_FOUND") throw error;
      return Object.freeze({
        id,
        status: "stopped",
        pid: null,
        bundle: null,
        runtimeStateRemoved: true,
      });
    }
  }

  async delete(idValue, { force = false } = {}) {
    const id = containerId(idValue);
    await this.#invoke(["delete", ...(force ? ["--force"] : []), id]);
    return Object.freeze({ id, deleted: true });
  }

  async state(idValue) {
    const id = containerId(idValue);
    const result = await this.#invoke(["state", id]);
    let state;
    try {
      state = JSON.parse(result.stdout);
    } catch {
      throw new CrunBackendError("Low-level OCI runtime returned invalid state.", {
        code: "CRUN_STATE_INVALID",
        details: { containerId: id },
      });
    }
    if (!state || typeof state !== "object" || Array.isArray(state)) {
      throw new CrunBackendError("Low-level OCI runtime returned invalid state.", {
        code: "CRUN_STATE_INVALID",
        details: { containerId: id },
      });
    }
    const pid = state.pid ?? null;
    const status = typeof state.status === "string" ? state.status.toLowerCase() : "unknown";
    const validPid = Number.isInteger(pid) && pid >= 0 && pid <= 0x7fffffff;
    const needsPid = ["created", "running", "paused"].includes(status);
    const validBundle = state.bundle === undefined || state.bundle === null ||
      (typeof state.bundle === "string" && state.bundle.length > 0 && path.isAbsolute(state.bundle));
    if (state.id !== id || !["created", "running", "stopped", "paused"].includes(status) ||
        (pid !== null && !validPid) || (needsPid && (!validPid || pid === 0)) || !validBundle) {
      throw new CrunBackendError("Low-level OCI runtime state is inconsistent.", {
        code: "CRUN_STATE_INVALID",
        details: { containerId: id },
      });
    }
    return Object.freeze({
      id,
      status,
      pid: validPid && pid > 0 ? pid : null,
      bundle: state.bundle ? path.resolve(state.bundle) : null,
    });
  }

  async exec(idValue, processSpecPath, {
    timeoutMs = this.timeoutMs,
    pidFile,
  } = {}) {
    const id = containerId(idValue);
    const processSpec = path.resolve(processSpecPath);
    if (!pidFile || !path.isAbsolute(pidFile)) {
      throw new CrunBackendError("crun exec PID file must be an absolute path.", {
        code: "CRUN_EXEC_PID_FILE_REQUIRED",
      });
    }
    const resolvedPidFile = path.resolve(pidFile);
    await access(processSpec);
    const result = await this.#invoke([
      "exec",
      "--pid-file",
      resolvedPidFile,
      "--process",
      processSpec,
      id,
    ], {
      timeoutMs,
      acceptProcessExit: true,
      processPidFile: resolvedPidFile,
    });
    if (!Number.isSafeInteger(result.processPid) || result.processPid < 1) {
      throw new CrunBackendError("Low-level OCI exec did not prove process creation.", {
        code: "CRUN_EXEC_FAILED",
      });
    }
    return Object.freeze({
      id,
      stdout: result.stdout,
      stderr: result.stderr,
      exitCode: result.exitCode,
      signal: result.signal,
      processPid: result.processPid,
    });
  }
}
