// Modified 2027-01-01 for the reviewed Community source build.
import { spawn } from "node:child_process";
import { randomUUID } from "node:crypto";
import {
  mkdir,
  readFile,
  rename,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import { SandboxError } from "../../errors.js";

const CONTAINER_ID = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const TERMINAL_SESSION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const RUNTIME_GENERATION = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

export class SandshimWorkerError extends SandboxError {
  constructor(message, { code = "SANDSHIM_WORKER_ERROR", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "SandshimWorkerError";
  }
}

function absolute(value, field) {
  if (!value || !path.isAbsolute(value)) {
    throw new SandshimWorkerError(`${field} must be an absolute path.`, {
      code: "SANDSHIM_WORKER_PATH_INVALID",
      details: { field },
    });
  }
  return path.resolve(value);
}

function containerId(value) {
  const id = String(value ?? "").trim();
  if (!CONTAINER_ID.test(id)) {
    throw new SandshimWorkerError("Worker container ID is invalid.", {
      code: "SANDSHIM_WORKER_CONTAINER_ID_INVALID",
    });
  }
  return id;
}

function runtimeGeneration(value) {
  const generation = String(value ?? "").trim();
  if (!RUNTIME_GENERATION.test(generation)) {
    throw new SandshimWorkerError("Worker runtime generation is invalid.", {
      code: "SANDSHIM_WORKER_GENERATION_INVALID",
    });
  }
  return generation;
}

function workerEnvironment() {
  const keys = [
    "PATH",
    "Path",
    "SystemRoot",
    "WINDIR",
    "ComSpec",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "TZ",
  ];
  return Object.fromEntries(keys
    .filter((key) => typeof process.env[key] === "string")
    .map((key) => [key, process.env[key]]));
}

function processAlive(pid) {
  if (!Number.isSafeInteger(pid) || pid < 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch {
    return false;
  }
}

async function linuxProcessStartIdentity(pid) {
  if (process.platform !== "linux" || !Number.isSafeInteger(pid) || pid < 1) {
    return null;
  }
  try {
    const value = await readFile(`/proc/${pid}/stat`, "utf8");
    const commandEnd = value.lastIndexOf(")");
    if (commandEnd < 0) return null;
    const fields = value.slice(commandEnd + 1).trim().split(/\s+/);
    const startTime = fields[19];
    return /^\d+$/.test(startTime ?? "")
      ? `linux-proc-starttime:${startTime}`
      : null;
  } catch {
    return null;
  }
}

async function workerProcessObservation(state) {
  const active = ["starting", "running"].includes(state?.status);
  const processPresent = active && processAlive(state?.workerPid);
  const observedIdentity = processPresent
    ? await linuxProcessStartIdentity(state.workerPid)
    : null;
  const identityRequired = process.platform === "linux";
  const identityMatches = !active
    ? null
    : processPresent && (
      !identityRequired || (
        typeof state?.workerStartIdentity === "string" &&
        state.workerStartIdentity === observedIdentity
      )
    );
  return Object.freeze({
    active,
    processPresent,
    identityRequired,
    observedIdentity,
    identityMatches,
    workerAlive: active && processPresent && identityMatches !== false,
  });
}

function wait(delayMs) {
  return new Promise((resolve) => setTimeout(resolve, delayMs));
}

class SandshimTerminalConnection {
  #buffer = "";
  #queue = [];
  #waiters = [];
  #failure = null;
  #exited = false;

  constructor(child, plan) {
    this.child = child;
    this.plan = plan;
    this.maxWireBytes = plan.maxFrameBytes;
    // The write callback and the stream's error event both fire when a PTY
    // worker exits concurrently with a command. A lost pipe is session-local.
    for (const pipe of [child.stdin, child.stdout, child.stderr]) {
      pipe.on("error", () => this.#fail("SANDSHIM_TERMINAL_PIPE_FAILED"));
    }
    child.stdout.setEncoding("utf8");
    child.stdout.on("data", (chunk) => this.#accept(chunk));
    let stderrBytes = 0;
    child.stderr.on("data", (chunk) => {
      stderrBytes += Buffer.byteLength(chunk);
      if (stderrBytes > 64 * 1024) {
        this.#fail("SANDSHIM_TERMINAL_STDERR_LIMIT");
      }
    });
    child.once("error", () => this.#fail("SANDSHIM_TERMINAL_WORKER_LAUNCH_FAILED"));
    child.once("exit", () => {
      this.#exited = true;
      this.#flushWaiters();
    });
  }

  get alive() {
    return !this.#exited && !this.#failure && this.child.exitCode === null;
  }

  #fail(code) {
    if (!this.#failure) {
      this.#failure = new SandshimWorkerError(
        "Native terminal worker protocol failed closed.",
        { code },
      );
    }
    if (!this.#exited && !this.child.killed) this.child.kill("SIGKILL");
    this.#flushWaiters();
  }

  #flushWaiters() {
    while (this.#waiters.length > 0) {
      const waiter = this.#waiters.shift();
      if (this.#failure) waiter.reject(this.#failure);
      else if (this.#queue.length > 0) waiter.resolve(this.#queue.shift());
      else if (this.#exited) waiter.reject(new SandshimWorkerError(
        "Native terminal worker exited without a complete protocol event.",
        { code: "SANDSHIM_TERMINAL_WORKER_ORPHANED" },
      ));
      else {
        this.#waiters.unshift(waiter);
        break;
      }
    }
  }

  #accept(chunk) {
    this.#buffer += chunk;
    let newline;
    while ((newline = this.#buffer.indexOf("\n")) >= 0) {
      const line = this.#buffer.slice(0, newline);
      this.#buffer = this.#buffer.slice(newline + 1);
      if (!line) continue;
      if (Buffer.byteLength(line) > this.maxWireBytes) {
        this.#fail("SANDSHIM_TERMINAL_FRAME_LIMIT");
        return;
      }
      let event;
      try {
        event = JSON.parse(line);
      } catch {
        this.#fail("SANDSHIM_TERMINAL_PROTOCOL_INVALID");
        return;
      }
      if (
        !event || typeof event !== "object" || Array.isArray(event) ||
        event.schema !== "sandbox.native.terminal-worker-event/v1" ||
        event.sessionId !== this.plan.sessionId ||
        event.containerId !== this.plan.containerId ||
        event.runtimeGeneration !== this.plan.runtimeGeneration
      ) {
        this.#fail("SANDSHIM_TERMINAL_PROTOCOL_IDENTITY_MISMATCH");
        return;
      }
      // The manager drains in order. Do not retain arbitrary worker output when
      // its consumer is slow, even when individual frames are within bounds.
      if (this.#queue.length >= Math.min(256, Math.max(8, Math.floor(2 ** 20 / this.maxWireBytes)))) {
        this.#fail("SANDSHIM_TERMINAL_BACKLOG_LIMIT");
        return;
      }
      this.#queue.push(Object.freeze(event));
      this.#flushWaiters();
    }
    if (Buffer.byteLength(this.#buffer) > this.maxWireBytes) {
      this.#fail("SANDSHIM_TERMINAL_FRAME_LIMIT");
    }
  }

  async write(command) {
    if (!this.alive) {
      throw new SandshimWorkerError("Native terminal worker is not live.", {
        code: "SANDSHIM_TERMINAL_WORKER_ORPHANED",
      });
    }
    const frame = `${JSON.stringify(command)}\n`;
    if (Buffer.byteLength(frame) > this.maxWireBytes) {
      throw new SandshimWorkerError("Native terminal command exceeds its bound.", {
        code: "SANDSHIM_TERMINAL_FRAME_LIMIT",
      });
    }
    await new Promise((resolve, reject) => {
      this.child.stdin.write(frame, (error) => error ? reject(error) : resolve());
    });
  }

  async nextEvent({ timeoutMs = 10_000 } = {}) {
    if (this.#failure) throw this.#failure;
    if (this.#queue.length > 0) return this.#queue.shift();
    if (this.#exited) {
      throw new SandshimWorkerError("Native terminal worker is not live.", {
        code: "SANDSHIM_TERMINAL_WORKER_ORPHANED",
      });
    }
    return await new Promise((resolve, reject) => {
      const waiter = { resolve, reject };
      this.#waiters.push(waiter);
      const timer = setTimeout(() => {
        const index = this.#waiters.indexOf(waiter);
        if (index >= 0) this.#waiters.splice(index, 1);
        reject(new SandshimWorkerError("Native terminal worker response timed out.", {
          code: "SANDSHIM_TERMINAL_RESPONSE_TIMEOUT",
        }));
      }, Math.max(1, Math.min(30_000, Number(timeoutMs) || 10_000)));
      waiter.resolve = (value) => {
        clearTimeout(timer);
        resolve(value);
      };
      waiter.reject = (error) => {
        clearTimeout(timer);
        reject(error);
      };
    });
  }

  async waitForExit({ timeoutMs = 10_000 } = {}) {
    if (this.#exited) return;
    await new Promise((resolve, reject) => {
      const timer = setTimeout(() => reject(new SandshimWorkerError(
        "Native terminal worker exit timed out.",
        { code: "SANDSHIM_TERMINAL_EXIT_TIMEOUT" },
      )), Math.max(1, Math.min(30_000, Number(timeoutMs) || 10_000)));
      this.child.once("exit", () => {
        clearTimeout(timer);
        resolve();
      });
    });
  }

  async terminate({ timeoutMs = 5_000 } = {}) {
    if (!this.#exited) this.child.kill("SIGKILL");
    await this.waitForExit({ timeoutMs });
  }
}

async function readJson(filename) {
  try {
    return JSON.parse(await readFile(filename, "utf8"));
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw new SandshimWorkerError("Worker state is corrupt or unreadable.", {
      code: "SANDSHIM_WORKER_STATE_INVALID",
    });
  }
}

async function readText(filename) {
  try {
    return await readFile(filename, "utf8");
  } catch (error) {
    if (error.code === "ENOENT") return "";
    throw new SandshimWorkerError("Worker log is unreadable.", {
      code: "SANDSHIM_WORKER_LOG_INVALID",
    });
  }
}

export class SandshimWorkerLauncher {
  constructor({
    root,
    executable,
    crunExecutable,
    runtimeRoot = null,
    maxLogBytes = 16 * 1024 * 1024,
    spawnImpl = spawn,
  } = {}) {
    this.root = absolute(root, "root");
    this.executable = absolute(executable, "executable");
    this.crunExecutable = absolute(crunExecutable, "crunExecutable");
    this.runtimeRoot = absolute(
      runtimeRoot ?? path.join(this.root, "runtime", "crun"),
      "runtimeRoot",
    );
    if (
      !Number.isSafeInteger(maxLogBytes) ||
      maxLogBytes < 64 * 1024 ||
      maxLogBytes > 1024 * 1024 * 1024
    ) {
      throw new SandshimWorkerError("Worker log limit is invalid.", {
        code: "SANDSHIM_WORKER_LOG_LIMIT_INVALID",
      });
    }
    this.maxLogBytes = maxLogBytes;
    if (typeof spawnImpl !== "function") {
      throw new SandshimWorkerError("Worker spawn implementation is invalid.", {
        code: "SANDSHIM_WORKER_SPAWN_INVALID",
      });
    }
    this.spawnImpl = spawnImpl;
    this.workersRoot = path.join(this.root, "lifecycle", "workers");
    this.terminalsRoot = path.join(this.root, "lifecycle", "terminals");
  }

  paths(idValue) {
    const id = containerId(idValue);
    const stateRoot = path.join(this.workersRoot, id);
    return Object.freeze({
      containerId: id,
      stateRoot,
      planPath: path.join(stateRoot, "plan.json"),
      pidFile: path.join(stateRoot, "container.pid"),
      statePath: path.join(stateRoot, "state.json"),
      resultPath: path.join(stateRoot, "result.json"),
      stdoutPath: path.join(stateRoot, "stdout.log"),
      stderrPath: path.join(stateRoot, "stderr.log"),
    });
  }

  async inspect(idValue) {
    const paths = this.paths(idValue);
    const [plan, observedState, observedResult] = await Promise.all([
      readJson(paths.planPath),
      readJson(paths.statePath),
      readJson(paths.resultPath),
    ]);
    const generation = plan?.runtimeGeneration ?? null;
    const planGenerationValid = typeof generation === "string" &&
      RUNTIME_GENERATION.test(generation);
    const planStateGenerationMatch = planGenerationValid &&
      observedState?.runtimeGeneration === generation;
    const planResultGenerationMatch = !observedResult || (
      planGenerationValid && observedResult.runtimeGeneration === generation
    );
    const generationConsistent = planStateGenerationMatch &&
      planResultGenerationMatch &&
      (observedState?.status !== "exited" || Boolean(observedResult));
    const process = await workerProcessObservation(observedState);
    const trustedState = generationConsistent &&
      (!process.active || process.workerAlive)
      ? observedState
      : null;
    return Object.freeze({
      paths,
      runtimeGeneration: generation,
      planRuntimeGeneration: generation,
      stateRuntimeGeneration: observedState?.runtimeGeneration ?? null,
      resultRuntimeGeneration: observedResult?.runtimeGeneration ?? null,
      planGenerationValid,
      planStateGenerationMatch,
      planResultGenerationMatch,
      generationConsistent,
      workerAlive: process.workerAlive,
      workerProcessPresent: process.processPresent,
      workerIdentityRequired: process.identityRequired,
      workerIdentityMatches: process.identityMatches,
      observedWorkerStartIdentity: process.observedIdentity,
      observedStatus: observedState?.status ?? null,
      state: trustedState,
      result: generationConsistent && observedState?.status === "exited"
        ? observedResult
        : null,
    });
  }

  async waitForState(
    idValue,
    {
      statuses = ["running", "exited"],
      timeoutMs = 10_000,
      runtimeGeneration: generationValue = null,
    } = {},
  ) {
    const paths = this.paths(idValue);
    const generation = generationValue === null
      ? null
      : runtimeGeneration(generationValue);
    if (generation !== null) {
      const plan = await readJson(paths.planPath);
      if (plan?.runtimeGeneration !== generation) {
        throw new SandshimWorkerError(
          "Worker plan belongs to another runtime generation.",
          { code: "SANDSHIM_WORKER_GENERATION_CONFLICT" },
        );
      }
    }
    const allowed = new Set(statuses);
    const deadline = Date.now() + Math.max(1, Math.min(300_000, timeoutMs));
    while (Date.now() < deadline) {
      const state = await readJson(paths.statePath);
      if (state && generation !== null && state.runtimeGeneration !== generation) {
        throw new SandshimWorkerError(
          "Worker state belongs to another runtime generation.",
          { code: "SANDSHIM_WORKER_GENERATION_CONFLICT" },
        );
      }
      if (state && allowed.has(state.status)) {
        const process = await workerProcessObservation(state);
        if (process.active && !process.workerAlive) {
          throw new SandshimWorkerError(
            process.processPresent
              ? "The worker process identity does not match its durable state."
              : "Durable worker state is active but its process is not live.",
            {
              code: process.processPresent
                ? "SANDSHIM_WORKER_IDENTITY_MISMATCH"
                : "SANDSHIM_WORKER_ORPHANED",
            },
          );
        }
        const result = state.status === "exited"
          ? await readJson(paths.resultPath)
          : null;
        if (state.status === "exited" && !result) {
          await wait(25);
          continue;
        }
        if (
          result && generation !== null &&
          result.runtimeGeneration !== generation
        ) {
          throw new SandshimWorkerError(
            "Worker result belongs to another runtime generation.",
            { code: "SANDSHIM_WORKER_GENERATION_CONFLICT" },
          );
        }
        return Object.freeze({
          state,
          result,
          paths,
        });
      }
      await wait(25);
    }
    throw new SandshimWorkerError("Native shim worker state timed out.", {
      code: "SANDSHIM_WORKER_STATE_TIMEOUT",
    });
  }

  async waitForExit(
    idValue,
    { timeoutMs = 30_000, runtimeGeneration = null } = {},
  ) {
    return await this.waitForState(idValue, {
      statuses: ["exited"],
      timeoutMs,
      runtimeGeneration,
    });
  }

  async readLogs(idValue, { tailBytes = 1024 * 1024 } = {}) {
    const paths = this.paths(idValue);
    const limit = Math.max(1, Math.min(16 * 1024 * 1024, Number(tailBytes) || 1024 * 1024));
    const streams = [];
    for (const [stream, filename] of [
      ["stdout", paths.stdoutPath],
      ["stderr", paths.stderrPath],
    ]) {
      const rotated = `${filename}.1`;
      const combined = `${await readText(rotated)}${await readText(filename)}`;
      if (!combined) continue;
      streams.push(Object.freeze({
        schema: "sandbox.native.log/v1",
        timestamp: null,
        stream,
        source: "main-process",
        data: Buffer.from(combined).subarray(-limit).toString("utf8"),
      }));
    }
    return Object.freeze(streams);
  }

  async startTerminal({ plan, processDocument, startupTimeoutMs = 10_000 } = {}) {
    if (
      process.platform !== "linux" ||
      plan?.schema !== "sandbox.native.terminal-worker-plan/v1" ||
      !CONTAINER_ID.test(String(plan?.containerId ?? "")) ||
      !TERMINAL_SESSION_ID.test(String(plan?.sessionId ?? "")) ||
      runtimeGeneration(plan?.runtimeGeneration) !== plan.runtimeGeneration ||
      plan?.crunExecutable !== this.crunExecutable ||
      path.basename(plan.crunExecutable) !== "crun" ||
      plan?.runtimeRoot !== this.runtimeRoot ||
      !path.isAbsolute(plan.sessionRoot) ||
      !path.isAbsolute(plan.planPath) ||
      !path.isAbsolute(plan.processPath) ||
      path.resolve(plan.sessionRoot) !== path.resolve(
        this.terminalsRoot,
        plan.containerId,
        plan.sessionId,
      ) ||
      path.resolve(plan.planPath) !== path.join(path.resolve(plan.sessionRoot), "plan.json") ||
      path.resolve(plan.processPath) !== path.join(path.resolve(plan.sessionRoot), "process.json") ||
      path.resolve(plan.pidFile) !== path.join(path.resolve(plan.sessionRoot), "exec.pid") ||
      path.resolve(plan.consoleSocket) !== path.join(path.resolve(plan.sessionRoot), "console.sock") ||
      path.resolve(plan.resultPath) !== path.join(path.resolve(plan.sessionRoot), "result.json") ||
      !Number.isSafeInteger(plan.maxFrameBytes) ||
      plan.maxFrameBytes < 1024 || plan.maxFrameBytes > 1024 * 1024 ||
      !Number.isSafeInteger(plan.initialConsoleSize?.height) ||
      plan.initialConsoleSize.height < 1 || plan.initialConsoleSize.height > 4096 ||
      !Number.isSafeInteger(plan.initialConsoleSize?.width) ||
      plan.initialConsoleSize.width < 1 || plan.initialConsoleSize.width > 4096
    ) {
      throw new SandshimWorkerError("Native terminal worker plan is outside its fixed boundary.", {
        code: "SANDSHIM_TERMINAL_PLAN_INVALID",
      });
    }
    const serializedProcess = `${JSON.stringify(processDocument)}\n`;
    const workerPlan = {
      schema: plan.schema,
      runtimeGeneration: plan.runtimeGeneration,
      sessionId: plan.sessionId,
      containerId: plan.containerId,
      crunExecutable: plan.crunExecutable,
      runtimeRoot: plan.runtimeRoot,
      processPath: plan.processPath,
      pidFile: plan.pidFile,
      consoleSocket: plan.consoleSocket,
      initialConsoleSize: plan.initialConsoleSize,
      maxFrameBytes: plan.maxFrameBytes,
    };
    const serializedPlan = `${JSON.stringify(workerPlan, null, 2)}\n`;
    if (
      Buffer.byteLength(serializedProcess) > 1024 * 1024 ||
      Buffer.byteLength(serializedPlan) > 256 * 1024
    ) {
      throw new SandshimWorkerError("Native terminal worker plan exceeds its bound.", {
        code: "SANDSHIM_TERMINAL_PLAN_LIMIT",
      });
    }
    let child = null;
    try {
      await mkdir(plan.sessionRoot, { recursive: true, mode: 0o700 });
      await writeFile(plan.processPath, serializedProcess, {
        encoding: "utf8",
        mode: 0o600,
        flag: "wx",
      });
      const temporaryPlan = path.join(
        plan.sessionRoot,
        `.terminal-plan-${randomUUID()}.tmp`,
      );
      await writeFile(temporaryPlan, serializedPlan, {
        encoding: "utf8",
        mode: 0o600,
        flag: "wx",
      });
      await rename(temporaryPlan, plan.planPath);
      child = this.spawnImpl(
        this.executable,
        ["terminal", "--plan", plan.planPath],
        {
          stdio: ["pipe", "pipe", "pipe"],
          windowsHide: true,
          shell: false,
          env: workerEnvironment(),
        },
      );
      const connection = new SandshimTerminalConnection(child, plan);
      const ready = await connection.nextEvent({ timeoutMs: startupTimeoutMs });
      if (
        ready.type !== "ready" ||
        ready.sequence !== 0 ||
        ready.streamId !== plan.sessionId ||
        !Number.isSafeInteger(ready.workerPid) || ready.workerPid < 1 ||
        !Number.isSafeInteger(ready.containerPid) || ready.containerPid < 1 ||
        typeof ready.workerStartIdentity !== "string" ||
        ready.receivedFd !== true || ready.isTty !== true
      ) {
        throw new SandshimWorkerError("Native terminal worker ready event is invalid.", {
          code: "SANDSHIM_TERMINAL_READY_INVALID",
          details: {
            type: ready?.type ?? null,
            errorCode: typeof ready?.code === "string" ? ready.code : null,
            sequence: ready?.sequence ?? null,
            streamIdMatches: ready?.streamId === plan.sessionId,
            workerPidValid: Number.isSafeInteger(ready?.workerPid) && ready.workerPid > 0,
            containerPidValid: Number.isSafeInteger(ready?.containerPid) && ready.containerPid > 0,
            workerStartIdentityPresent: typeof ready?.workerStartIdentity === "string",
            receivedFd: ready?.receivedFd ?? null,
            isTty: ready?.isTty ?? null,
          },
        });
      }
      const observedWorkerStartIdentity = await linuxProcessStartIdentity(
        ready.workerPid,
      );
      if (observedWorkerStartIdentity !== ready.workerStartIdentity) {
        throw new SandshimWorkerError(
          "Native terminal worker identity does not match its live process.",
          { code: "SANDSHIM_TERMINAL_WORKER_IDENTITY_MISMATCH" },
        );
      }
      return Object.freeze({ connection, ready, plan });
    } catch (error) {
      child?.kill("SIGKILL");
      await rm(plan.sessionRoot, { recursive: true, force: true });
      throw error;
    }
  }

  async removeTerminalArtifacts({
    plan,
    connection,
    expectedWorkerPid,
    expectedWorkerStartIdentity,
    expectedStreamId,
    expectedCloseSequence,
  } = {}) {
    if (!plan || !connection || connection.alive) {
      throw new SandshimWorkerError("Live terminal artifacts cannot be removed.", {
        code: "SANDSHIM_TERMINAL_ARTIFACTS_ACTIVE",
      });
    }
    const result = await readJson(plan.resultPath);
    if (
      result?.sessionId !== plan.sessionId ||
      result?.containerId !== plan.containerId ||
      result?.runtimeGeneration !== plan.runtimeGeneration ||
      result?.status !== "exited" ||
      result?.workerPid !== expectedWorkerPid ||
      result?.workerStartIdentity !== expectedWorkerStartIdentity ||
      result?.streamId !== expectedStreamId ||
      result?.closeSequence !== expectedCloseSequence ||
      result?.receivedFd !== true ||
      result?.isTty !== true ||
      result?.cleanup?.consoleSocketRemoved !== true ||
      result?.cleanup?.ptyClosed !== true ||
      result?.cleanup?.childReaped !== true
    ) {
      throw new SandshimWorkerError("Terminal artifacts are missing trusted close evidence.", {
        code: "SANDSHIM_TERMINAL_ARTIFACTS_UNTRUSTED",
      });
    }
    if (
      await linuxProcessStartIdentity(expectedWorkerPid) ===
      expectedWorkerStartIdentity
    ) {
      throw new SandshimWorkerError("Terminal worker identity is still live after close.", {
        code: "SANDSHIM_TERMINAL_ARTIFACTS_ACTIVE",
      });
    }
    await rm(plan.sessionRoot, { recursive: true, force: true });
    return Object.freeze({
      sessionId: plan.sessionId,
      containerId: plan.containerId,
      runtimeGeneration: plan.runtimeGeneration,
      removed: true,
      result: Object.freeze({ ...result }),
    });
  }

  async abortTerminal({ plan, connection, timeoutMs = 5_000 } = {}) {
    if (
      !plan || !connection ||
      path.resolve(plan.sessionRoot) !== path.resolve(
        this.terminalsRoot,
        plan.containerId,
        plan.sessionId,
      )
    ) {
      throw new SandshimWorkerError("Terminal abort target is invalid.", {
        code: "SANDSHIM_TERMINAL_ABORT_INVALID",
      });
    }
    await connection.terminate({ timeoutMs });
    await rm(plan.sessionRoot, { recursive: true, force: true });
    return Object.freeze({
      sessionId: plan.sessionId,
      containerId: plan.containerId,
      runtimeGeneration: plan.runtimeGeneration,
      removed: true,
      forced: true,
    });
  }

  async start({
    containerId: idValue,
    bundlePath,
    runtimeGeneration: generationValue,
    startupTimeoutMs = 10_000,
  } = {}) {
    const paths = this.paths(idValue);
    const bundle = absolute(bundlePath, "bundlePath");
    const generation = runtimeGeneration(generationValue);
    const [existingPlan, existingState, existingResult] = await Promise.all([
      readJson(paths.planPath),
      readJson(paths.statePath),
      readJson(paths.resultPath),
    ]);
    const process = await workerProcessObservation(existingState);
    if (process.active && process.processPresent) {
      if (
        existingPlan?.runtimeGeneration !== generation ||
        existingState?.runtimeGeneration !== generation ||
        (existingResult && existingResult.runtimeGeneration !== generation)
      ) {
        throw new SandshimWorkerError(
          "A live worker belongs to another runtime generation.",
          { code: "SANDSHIM_WORKER_GENERATION_CONFLICT" },
        );
      }
      if (!process.workerAlive) {
        throw new SandshimWorkerError(
          "The worker process identity does not match its durable state.",
          { code: "SANDSHIM_WORKER_IDENTITY_MISMATCH" },
        );
      }
      const observed = existingState.status === "starting"
        ? await this.waitForState(paths.containerId, {
            runtimeGeneration: generation,
            timeoutMs: startupTimeoutMs,
          })
        : { state: existingState, result: null };
      return Object.freeze({
        schema: "sandbox.native.shim-worker-launch/v1",
        started: false,
        reused: true,
        runtimeGeneration: generation,
        workerPid: existingState.workerPid,
        containerPid: observed.state.containerPid ?? null,
        state: observed.state,
        result: observed.result,
        paths,
      });
    }
    if (process.active) {
      throw new SandshimWorkerError(
        "Durable worker state is active but its process identity is not live.",
        { code: "SANDSHIM_WORKER_ORPHANED" },
      );
    }
    try {
      const config = await stat(path.join(bundle, "config.json"));
      if (!config.isFile()) throw new Error("not a file");
    } catch {
      throw new SandshimWorkerError("OCI bundle config is missing.", {
        code: "SANDSHIM_WORKER_BUNDLE_INVALID",
      });
    }
    await Promise.all([
      mkdir(paths.stateRoot, { recursive: true, mode: 0o700 }),
      mkdir(this.runtimeRoot, { recursive: true, mode: 0o700 }),
    ]);
    await Promise.all([
      rm(paths.pidFile, { force: true }),
      rm(paths.statePath, { force: true }),
      rm(paths.resultPath, { force: true }),
    ]);
    const plan = {
      schema: "sandbox.native.shim-worker-plan/v1",
      containerId: paths.containerId,
      runtimeGeneration: generation,
      stateRoot: paths.stateRoot,
      crunExecutable: this.crunExecutable,
      runtimeRoot: this.runtimeRoot,
      bundlePath: bundle,
      pidFile: paths.pidFile,
      statePath: paths.statePath,
      resultPath: paths.resultPath,
      stdoutPath: paths.stdoutPath,
      stderrPath: paths.stderrPath,
      maxLogBytes: this.maxLogBytes,
    };
    const temporary = path.join(paths.stateRoot, `.plan-${randomUUID()}.tmp`);
    await writeFile(temporary, `${JSON.stringify(plan, null, 2)}\n`, {
      encoding: "utf8",
      mode: 0o600,
      flag: "wx",
    });
    await rename(temporary, paths.planPath);

    const child = spawn(this.executable, ["run", "--plan", paths.planPath], {
      detached: true,
      stdio: "ignore",
      windowsHide: true,
      shell: false,
      env: workerEnvironment(),
    });
    let launchError = null;
    let exit = null;
    child.once("error", (error) => { launchError = error; });
    child.once("exit", (code, signal) => { exit = { code, signal }; });
    child.unref();

    const deadline = Date.now() + Math.max(1_000, Math.min(60_000, startupTimeoutMs));
    while (Date.now() < deadline) {
      if (launchError) {
        throw new SandshimWorkerError("Native shim worker could not be launched.", {
          code: "SANDSHIM_WORKER_LAUNCH_FAILED",
        });
      }
      const state = await readJson(paths.statePath);
      if (
        state && state.workerPid === child.pid &&
        state.runtimeGeneration !== generation
      ) {
        throw new SandshimWorkerError(
          "Launched worker state belongs to another runtime generation.",
          { code: "SANDSHIM_WORKER_GENERATION_CONFLICT" },
        );
      }
      if (
        state &&
        state.workerPid === child.pid &&
        ["running", "exited"].includes(state.status)
      ) {
        const process = await workerProcessObservation(state);
        if (process.active && !process.workerAlive) {
          throw new SandshimWorkerError(
            process.processPresent
              ? "The launched worker process identity does not match its state."
              : "The launched worker process is no longer live.",
            {
              code: process.processPresent
                ? "SANDSHIM_WORKER_IDENTITY_MISMATCH"
                : "SANDSHIM_WORKER_ORPHANED",
            },
          );
        }
        const result = state.status === "exited"
          ? await readJson(paths.resultPath)
          : null;
        if (state.status === "exited" && !result) {
          await wait(25);
          continue;
        }
        if (result && result.runtimeGeneration !== generation) {
          throw new SandshimWorkerError(
            "Launched worker result belongs to another runtime generation.",
            { code: "SANDSHIM_WORKER_GENERATION_CONFLICT" },
          );
        }
        return Object.freeze({
          schema: "sandbox.native.shim-worker-launch/v1",
          started: true,
          reused: false,
          runtimeGeneration: generation,
          workerPid: state.workerPid,
          containerPid: state.containerPid ?? null,
          state,
          result,
          paths,
        });
      }
      if (exit) {
        throw new SandshimWorkerError("Native shim worker exited during startup.", {
          code: "SANDSHIM_WORKER_EXITED",
          details: { exitCode: exit.code, signal: exit.signal },
        });
      }
      await wait(25);
    }
    throw new SandshimWorkerError("Native shim worker startup timed out.", {
      code: "SANDSHIM_WORKER_STARTUP_TIMEOUT",
    });
  }

  async removeArtifacts(idValue, { runtimeGeneration: generationValue } = {}) {
    const paths = this.paths(idValue);
    const generation = runtimeGeneration(generationValue);
    let exists = true;
    try {
      await stat(paths.stateRoot);
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
      exists = false;
    }
    if (!exists) {
      return Object.freeze({
        schema: "sandbox.native.shim-worker-artifact-removal/v1",
        containerId: paths.containerId,
        runtimeGeneration: generation,
        removed: false,
      });
    }
    const [plan, state, result] = await Promise.all([
      readJson(paths.planPath),
      readJson(paths.statePath),
      readJson(paths.resultPath),
    ]);
    if (
      plan?.runtimeGeneration !== generation ||
      (state && state.runtimeGeneration !== generation) ||
      (result && result.runtimeGeneration !== generation)
    ) {
      throw new SandshimWorkerError(
        "Worker artifacts belong to another runtime generation.",
        { code: "SANDSHIM_WORKER_GENERATION_CONFLICT" },
      );
    }
    const process = await workerProcessObservation(state);
    if (process.workerAlive || (process.active && process.processPresent)) {
      throw new SandshimWorkerError("Live worker artifacts cannot be removed.", {
        code: "SANDSHIM_WORKER_ACTIVE",
      });
    }
    await rm(paths.stateRoot, { recursive: true, force: true });
    return Object.freeze({
      schema: "sandbox.native.shim-worker-artifact-removal/v1",
      containerId: paths.containerId,
      runtimeGeneration: generation,
      removed: true,
    });
  }
}
