import path from "node:path";
import { SandboxError } from "../../errors.js";
import { terminalContractVersions } from "../terminal-contract.js";

const CONTROL_SCHEMA = "sandbox.native.terminal-worker-plan/v1";
const MAX_PROCESS_BYTES = 1024 * 1024;
const MAX_UNIX_SOCKET_BYTES = 100;
const CONTAINER_ID = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const SESSION_ID = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const RUNTIME_GENERATION = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;

export const terminalWorkerControlContract = Object.freeze({
  schema: CONTROL_SCHEMA,
  platform: "linux",
  ttyTransport: "bounded-ndjson-pty/v1",
  pipeTransport: null,
  nativeRuntimeApiOperation: true,
  capabilityAdvertised: true,
  capability: "exec-tty-only",
});

export class TerminalWorkerPlanError extends SandboxError {
  constructor(message, { code = "NATIVE_TERMINAL_WORKER_PLAN_INVALID", details } = {}) {
    super(message, { code, exitCode: 2, details });
    this.name = "TerminalWorkerPlanError";
  }
}

function fail(message, code, field) {
  throw new TerminalWorkerPlanError(message, {
    code,
    details: field ? { field } : undefined,
  });
}

function identifier(value, pattern, field) {
  const normalized = String(value ?? "");
  if (!pattern.test(normalized)) {
    fail(`${field} is invalid.`, "NATIVE_TERMINAL_ID_INVALID", field);
  }
  return normalized;
}

function linuxAbsolute(value, field) {
  const normalized = String(value ?? "");
  if (
    !path.posix.isAbsolute(normalized) ||
    normalized.includes("\0") ||
    path.posix.normalize(normalized) !== normalized
  ) {
    fail(
      `${field} must be a normalized absolute Linux path.`,
      "NATIVE_TERMINAL_PATH_INVALID",
      field,
    );
  }
  return normalized;
}

function assertOpenRequest(openRequest) {
  if (openRequest?.schema !== terminalContractVersions.open) {
    fail(
      "Terminal open request schema is unsupported.",
      "NATIVE_TERMINAL_OPEN_SCHEMA_INVALID",
      "schema",
    );
  }
  if (openRequest.mode !== "exec") {
    fail(
      "Init-process attachment requires a separate attach data plane.",
      "NATIVE_TERMINAL_ATTACH_UNIMPLEMENTED",
      "mode",
    );
  }
}

function cloneJson(value) {
  try {
    return JSON.parse(JSON.stringify(value));
  } catch {
    fail(
      "OCI process configuration is not JSON serializable.",
      "NATIVE_TERMINAL_PROCESS_INVALID",
      "process",
    );
  }
}

function deepFreeze(value) {
  if (!value || typeof value !== "object" || Object.isFrozen(value)) return value;
  for (const child of Object.values(value)) deepFreeze(child);
  return Object.freeze(value);
}

function validateBaseProcess(baseProcess) {
  if (!baseProcess || typeof baseProcess !== "object" || Array.isArray(baseProcess)) {
    fail(
      "The bundle must contain an OCI process configuration.",
      "NATIVE_TERMINAL_BASE_PROCESS_INVALID",
      "process",
    );
  }
  const uid = Number(baseProcess.user?.uid);
  const gid = Number(baseProcess.user?.gid);
  if (
    !Number.isSafeInteger(uid) || uid < 0 ||
    !Number.isSafeInteger(gid) || gid < 0
  ) {
    fail(
      "The bundle process user must contain bounded numeric uid and gid values.",
      "NATIVE_TERMINAL_BASE_USER_INVALID",
      "process.user",
    );
  }
  if (baseProcess.noNewPrivileges !== true) {
    fail(
      "Interactive exec is admitted only when noNewPrivileges is enabled.",
      "NATIVE_TERMINAL_PRIVILEGE_POLICY_DENIED",
      "process.noNewPrivileges",
    );
  }
}

export function compileTerminalExecProcess(openRequest, bundleConfig) {
  assertOpenRequest(openRequest);
  validateBaseProcess(bundleConfig?.process);
  const processDocument = cloneJson(bundleConfig.process);
  processDocument.terminal = openRequest.tty;
  processDocument.args = [...openRequest.args];
  processDocument.env = [...openRequest.env];
  processDocument.cwd = openRequest.cwd;
  if (openRequest.tty) {
    processDocument.consoleSize = {
      height: openRequest.consoleSize.height,
      width: openRequest.consoleSize.width,
    };
  } else {
    delete processDocument.consoleSize;
  }
  const serialized = JSON.stringify(processDocument);
  if (Buffer.byteLength(serialized, "utf8") > MAX_PROCESS_BYTES) {
    fail(
      "OCI exec process document exceeds the admitted bound.",
      "NATIVE_TERMINAL_PROCESS_TOO_LARGE",
      "process",
    );
  }
  return deepFreeze(processDocument);
}

export function createTerminalWorkerControlPlan(openRequest, {
  platform = process.platform,
  stateRoot,
  runtimeRoot,
  crunExecutable,
  runtimeGeneration,
} = {}) {
  assertOpenRequest(openRequest);
  if (platform !== "linux") {
    fail(
      "The crun terminal worker control plane is Linux-only.",
      "NATIVE_TERMINAL_PLATFORM_UNSUPPORTED",
      "platform",
    );
  }
  const containerId = identifier(openRequest.containerId, CONTAINER_ID, "containerId");
  const sessionId = identifier(openRequest.sessionId, SESSION_ID, "sessionId");
  const generation = identifier(
    runtimeGeneration,
    RUNTIME_GENERATION,
    "runtimeGeneration",
  );
  if (openRequest.tty !== true) {
    fail(
      "The native terminal worker currently admits exec TTY sessions only.",
      "NATIVE_TERMINAL_TTY_REQUIRED",
      "tty",
    );
  }
  const state = linuxAbsolute(stateRoot, "stateRoot");
  const runtime = linuxAbsolute(runtimeRoot, "runtimeRoot");
  const executable = linuxAbsolute(crunExecutable, "crunExecutable");
  if (path.posix.basename(executable) !== "crun") {
    fail(
      "Terminal worker execution is restricted to the fixed crun binary.",
      "NATIVE_TERMINAL_EXECUTABLE_DENIED",
      "crunExecutable",
    );
  }
  const sessionRoot = path.posix.join(
    state,
    "lifecycle",
    "terminals",
    containerId,
    sessionId,
  );
  const processPath = path.posix.join(sessionRoot, "process.json");
  const planPath = path.posix.join(sessionRoot, "plan.json");
  const pidFile = path.posix.join(sessionRoot, "exec.pid");
  const consoleSocket = path.posix.join(sessionRoot, "console.sock");
  const resultPath = path.posix.join(sessionRoot, "result.json");
  if (
    consoleSocket &&
    Buffer.byteLength(consoleSocket, "utf8") > MAX_UNIX_SOCKET_BYTES
  ) {
    fail(
      "PTY console socket path exceeds the conservative Unix-domain bound.",
      "NATIVE_TERMINAL_SOCKET_PATH_TOO_LONG",
      "stateRoot",
    );
  }
  return deepFreeze({
    schema: CONTROL_SCHEMA,
    platform: "linux",
    sessionId,
    containerId,
    runtimeGeneration: generation,
    crunExecutable: executable,
    runtimeRoot: runtime,
    sessionRoot,
    planPath,
    processPath,
    pidFile,
    consoleSocket,
    resultPath,
    tty: true,
    stdin: openRequest.stdin,
    initialConsoleSize: openRequest.consoleSize,
    maxFrameBytes: openRequest.maxFrameBytes,
    transport: terminalWorkerControlContract.ttyTransport,
    capability: terminalWorkerControlContract.capability,
  });
}
