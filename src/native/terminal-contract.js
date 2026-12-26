import { randomUUID } from "node:crypto";
import { SandboxError } from "../errors.js";
import { assertOperationContext } from "./contracts.js";

const CONTAINER_ID = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/;
const ENVIRONMENT_KEY = /^[A-Za-z_][A-Za-z0-9_]*$/;
const MAX_ARGUMENTS = 256;
const MAX_ARGUMENT_BYTES = 8192;
const MIN_FRAME_BYTES = 1024;
const MAX_FRAME_BYTES = 1024 * 1024;

export const terminalContractVersions = Object.freeze({
  open: "sandbox.native.terminal-open/v1",
  session: "sandbox.native.terminal-session/v1",
  resize: "sandbox.native.terminal-resize/v1",
  frame: "sandbox.native.terminal-frame/v1",
});

export const terminalSessionStates = Object.freeze([
  "opening",
  "attached",
  "closing",
  "closed",
  "failed",
]);

const transitions = Object.freeze({
  opening: new Set(["attached", "closed", "failed"]),
  attached: new Set(["closing", "closed", "failed"]),
  closing: new Set(["closed", "failed"]),
  closed: new Set(),
  failed: new Set(),
});

export class TerminalContractError extends SandboxError {
  constructor(message, { code = "NATIVE_TERMINAL_CONTRACT_INVALID", details } = {}) {
    super(message, { code, exitCode: 2, details });
    this.name = "TerminalContractError";
  }
}

function fail(message, field) {
  throw new TerminalContractError(message, { details: { field } });
}

function identifier(value, field, pattern = IDENTIFIER) {
  const normalized = String(value ?? "").trim();
  if (!pattern.test(normalized)) fail(`${field} is invalid.`, field);
  return normalized;
}

function terminalSize(input, { required = false } = {}) {
  if (input === undefined || input === null) {
    if (required) fail("consoleSize is required for a TTY.", "consoleSize");
    return null;
  }
  if (typeof input !== "object" || Array.isArray(input)) {
    fail("consoleSize must be an object.", "consoleSize");
  }
  const height = Number(input.height);
  const width = Number(input.width);
  if (
    !Number.isSafeInteger(height) || height < 1 || height > 4096 ||
    !Number.isSafeInteger(width) || width < 1 || width > 4096
  ) {
    fail("consoleSize height and width must be bounded positive integers.", "consoleSize");
  }
  return Object.freeze({ height, width });
}

function argumentsList(value, { required }) {
  if (value === undefined && !required) return Object.freeze([]);
  if (!Array.isArray(value) || value.length < 1 || value.length > MAX_ARGUMENTS) {
    fail("args must contain between 1 and 256 strings.", "args");
  }
  return Object.freeze(value.map((entry, index) => {
    if (
      typeof entry !== "string" || entry.length < 1 ||
      entry.length > MAX_ARGUMENT_BYTES || entry.includes("\0")
    ) {
      fail("Terminal argument is invalid.", `args[${index}]`);
    }
    return entry;
  }));
}

function environmentList(value = []) {
  if (!Array.isArray(value) || value.length > 256) {
    fail("env must be an array with at most 256 entries.", "env");
  }
  return Object.freeze(value.map((entry, index) => {
    if (typeof entry !== "string" || entry.includes("\0") || entry.length > 8192) {
      fail("Terminal environment entry is invalid.", `env[${index}]`);
    }
    const separator = entry.indexOf("=");
    if (separator < 1 || !ENVIRONMENT_KEY.test(entry.slice(0, separator))) {
      fail("Terminal environment key is invalid.", `env[${index}]`);
    }
    return entry;
  }));
}

function workingDirectory(value = "/") {
  const cwd = String(value);
  if (!cwd.startsWith("/") || cwd.includes("\0") || cwd.length > 4096) {
    fail("cwd must be a bounded absolute container path.", "cwd");
  }
  return cwd;
}

function frameLimit(value = 64 * 1024) {
  const limit = Number(value);
  if (!Number.isSafeInteger(limit) || limit < MIN_FRAME_BYTES || limit > MAX_FRAME_BYTES) {
    fail("maxFrameBytes is outside the supported bounds.", "maxFrameBytes");
  }
  return limit;
}

export function createTerminalOpenRequest(
  input,
  { idFactory = randomUUID } = {},
) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    fail("Terminal open request must be an object.", "request");
  }
  const context = assertOperationContext(input.context);
  const mode = String(input.mode ?? "");
  if (!new Set(["attach-init", "exec"]).has(mode)) {
    fail("mode must be attach-init or exec.", "mode");
  }
  const tty = input.tty === true;
  if (input.tty !== undefined && typeof input.tty !== "boolean") {
    fail("tty must be a boolean.", "tty");
  }
  const stdin = input.stdin === true;
  if (input.stdin !== undefined && typeof input.stdin !== "boolean") {
    fail("stdin must be a boolean.", "stdin");
  }
  const consoleSize = terminalSize(input.consoleSize, { required: tty });
  if (!tty && consoleSize) {
    fail("consoleSize is valid only when tty is true.", "consoleSize");
  }
  if (mode === "attach-init" && input.args !== undefined) {
    fail("attach-init cannot replace the init process arguments.", "args");
  }
  if (mode === "attach-init" && (input.env !== undefined || input.cwd !== undefined)) {
    fail("attach-init cannot replace init process environment or cwd.", "mode");
  }
  const args = argumentsList(input.args, { required: mode === "exec" });
  const maxFrameBytes = frameLimit(input.maxFrameBytes);
  return Object.freeze({
    schema: terminalContractVersions.open,
    sessionId: identifier(input.sessionId ?? idFactory(), "sessionId"),
    containerId: identifier(input.containerId, "containerId", CONTAINER_ID),
    mode,
    tty,
    stdin,
    consoleSize,
    args,
    env: mode === "exec" ? environmentList(input.env) : Object.freeze([]),
    cwd: mode === "exec" ? workingDirectory(input.cwd) : null,
    maxFrameBytes,
    transport: "sandshim-stream/v1",
    operation: context,
  });
}

export function createTerminalSession(openRequest) {
  if (openRequest?.schema !== terminalContractVersions.open) {
    fail("Terminal open schema is unsupported.", "schema");
  }
  return Object.freeze({
    schema: terminalContractVersions.session,
    id: identifier(openRequest.sessionId, "sessionId"),
    containerId: identifier(openRequest.containerId, "containerId", CONTAINER_ID),
    mode: openRequest.mode,
    state: "opening",
    revision: 1,
    tty: openRequest.tty,
    stdin: openRequest.stdin,
    consoleSize: openRequest.consoleSize,
    maxFrameBytes: openRequest.maxFrameBytes,
    streamId: null,
    lastResizeSequence: 0,
    exitCode: null,
    failure: null,
    lastOperation: openRequest.operation,
  });
}

export function transitionTerminalSession(
  session,
  nextState,
  { operation, streamId = null, exitCode = null, reason = null } = {},
) {
  if (session?.schema !== terminalContractVersions.session) {
    fail("Terminal session schema is unsupported.", "schema");
  }
  assertOperationContext(operation);
  if (!terminalSessionStates.includes(nextState) || !transitions[session.state]?.has(nextState)) {
    throw new TerminalContractError("Terminal session transition is invalid.", {
      details: { from: session.state, to: nextState },
    });
  }
  if (nextState === "attached" && !streamId) {
    fail("An attached session requires a stream identity.", "streamId");
  }
  if (exitCode !== null && !Number.isInteger(exitCode)) {
    fail("exitCode must be an integer or null.", "exitCode");
  }
  return Object.freeze({
    ...session,
    state: nextState,
    revision: session.revision + 1,
    streamId: nextState === "attached"
      ? identifier(streamId, "streamId")
      : session.streamId,
    exitCode: nextState === "closed" ? exitCode : null,
    failure: nextState === "failed"
      ? Object.freeze({ reason: identifier(reason ?? "terminal-failed", "reason") })
      : null,
    lastOperation: operation,
  });
}

export function createTerminalResizeRequest(input) {
  if (!input || typeof input !== "object" || Array.isArray(input)) {
    fail("Terminal resize request must be an object.", "request");
  }
  const sequence = Number(input.sequence);
  if (!Number.isSafeInteger(sequence) || sequence < 1) {
    fail("Resize sequence must be a positive integer.", "sequence");
  }
  return Object.freeze({
    schema: terminalContractVersions.resize,
    sessionId: identifier(input.sessionId, "sessionId"),
    sequence,
    consoleSize: terminalSize(input.consoleSize, { required: true }),
    operation: assertOperationContext(input.context),
  });
}

export function applyTerminalResize(session, resize) {
  if (session?.schema !== terminalContractVersions.session || session.state !== "attached") {
    fail("Only an attached terminal session can be resized.", "session");
  }
  if (!session.tty) fail("A non-TTY session cannot be resized.", "tty");
  if (resize?.schema !== terminalContractVersions.resize || resize.sessionId !== session.id) {
    fail("Resize request does not match the terminal session.", "sessionId");
  }
  if (resize.sequence <= session.lastResizeSequence) {
    fail("Resize sequence must increase monotonically.", "sequence");
  }
  return Object.freeze({
    ...session,
    revision: session.revision + 1,
    consoleSize: resize.consoleSize,
    lastResizeSequence: resize.sequence,
    lastOperation: resize.operation,
  });
}

export function createTerminalFrame(
  session,
  { direction, channel, sequence, data },
) {
  if (session?.schema !== terminalContractVersions.session || session.state !== "attached") {
    fail("Terminal frames require an attached session.", "session");
  }
  if (!new Set(["client-to-worker", "worker-to-client"]).has(direction)) {
    fail("Terminal frame direction is invalid.", "direction");
  }
  const allowed = direction === "client-to-worker"
    ? new Set(["stdin", "stdin-eof"])
    : new Set(session.tty ? ["stdout"] : ["stdout", "stderr"]);
  if (!allowed.has(channel)) fail("Terminal frame channel is invalid.", "channel");
  if (new Set(["stdin", "stdin-eof"]).has(channel) && !session.stdin) {
    fail("stdin was not admitted for this session.", "stdin");
  }
  const frameSequence = Number(sequence);
  if (!Number.isSafeInteger(frameSequence) || frameSequence < 1) {
    fail("Terminal frame sequence must be a positive integer.", "sequence");
  }
  const payload = data === undefined ? Buffer.alloc(0) : data;
  if (!Buffer.isBuffer(payload) || payload.byteLength > session.maxFrameBytes) {
    fail("Terminal frame payload exceeds the admitted bound.", "data");
  }
  if (channel === "stdin-eof" && payload.byteLength !== 0) {
    fail("stdin-eof cannot contain data.", "data");
  }
  return Object.freeze({
    schema: terminalContractVersions.frame,
    sessionId: session.id,
    streamId: session.streamId,
    direction,
    channel,
    sequence: frameSequence,
    encoding: "base64",
    data: payload.toString("base64"),
    byteLength: payload.byteLength,
  });
}
