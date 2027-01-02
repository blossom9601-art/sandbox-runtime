// Modified 2027-01-01 for the reviewed Community source build.
import { SandboxError } from "../../errors.js";
import { assertOperationContext } from "../contracts.js";
import {
  applyTerminalResize,
  createTerminalOpenRequest,
  createTerminalResizeRequest,
  createTerminalSession,
  terminalContractVersions,
  transitionTerminalSession,
} from "../terminal-contract.js";
import {
  compileTerminalExecProcess,
  createTerminalWorkerControlPlan,
} from "./terminal-worker-plan.js";

const MAX_READ_FRAMES = 128;
const MAX_READ_BYTES = 4 * 1024 * 1024;
const MAX_WAIT_MS = 30_000;

export class SandshimTerminalError extends SandboxError {
  constructor(message, { code = "SANDSHIM_TERMINAL_ERROR", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "SandshimTerminalError";
  }
}

function fail(message, code, details) {
  throw new SandshimTerminalError(message, { code, details });
}

function actorBinding(context) {
  const admitted = assertOperationContext(context);
  return Object.freeze({
    source: admitted.source,
    id: admitted.actor.id,
    type: admitted.actor.type,
  });
}

function sameActor(left, right) {
  return left.source === right.source && left.id === right.id && left.type === right.type;
}

function positiveInteger(value, field, maximum = Number.MAX_SAFE_INTEGER) {
  const number = Number(value);
  if (!Number.isSafeInteger(number) || number < 1 || number > maximum) {
    fail(`${field} is invalid.`, "SANDSHIM_TERMINAL_REQUEST_INVALID", { field });
  }
  return number;
}

function decodedFrame(frame, session, direction) {
  if (
    frame?.schema !== terminalContractVersions.frame ||
    frame.sessionId !== session.id ||
    frame.streamId !== session.streamId ||
    frame.direction !== direction ||
    frame.encoding !== "base64" ||
    typeof frame.data !== "string" ||
    !/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/u.test(frame.data)
  ) {
    fail("Terminal frame identity or encoding is invalid.", "SANDSHIM_TERMINAL_FRAME_INVALID");
  }
  const sequence = positiveInteger(frame.sequence, "frame.sequence");
  const data = Buffer.from(frame.data, "base64");
  if (
    frame.byteLength !== data.byteLength ||
    data.byteLength > session.maxFrameBytes
  ) {
    fail("Terminal frame exceeds its admitted bound.", "SANDSHIM_TERMINAL_FRAME_LIMIT");
  }
  const allowed = direction === "client-to-worker"
    ? new Set(["stdin", "stdin-eof"])
    : new Set(["stdout"]);
  if (!allowed.has(frame.channel)) {
    fail("Terminal frame channel is invalid.", "SANDSHIM_TERMINAL_FRAME_INVALID");
  }
  if (direction === "client-to-worker" && !session.stdin) {
    fail("Terminal stdin was not admitted.", "SANDSHIM_TERMINAL_STDIN_DENIED");
  }
  if (frame.channel === "stdin-eof" && data.byteLength !== 0) {
    fail("Terminal EOF frame cannot contain data.", "SANDSHIM_TERMINAL_FRAME_INVALID");
  }
  return Object.freeze({ frame: Object.freeze({ ...frame }), sequence, data });
}

function responseSession(entry) {
  return Object.freeze({
    ...entry.session,
    runtimeGeneration: entry.runtimeGeneration,
  });
}

export class SandshimTerminalManager {
  #sessions = new Map();

  constructor({ root, workerLauncher, platform = process.platform } = {}) {
    if (!root || !workerLauncher || platform !== "linux") {
      throw new SandshimTerminalError("Native terminal manager configuration is invalid.", {
        code: "SANDSHIM_TERMINAL_CONFIGURATION_INVALID",
      });
    }
    this.root = root;
    this.workerLauncher = workerLauncher;
    this.platform = platform;
  }

  #boundEntry(request, { requireAlive = true } = {}) {
    const context = actorBinding(request?.context);
    const entry = this.#sessions.get(String(request?.sessionId ?? ""));
    if (!entry) fail("Terminal session was not found.", "SANDSHIM_TERMINAL_SESSION_NOT_FOUND");
    if (
      request.containerId !== entry.session.containerId ||
      request.runtimeGeneration !== entry.runtimeGeneration ||
      request.streamId !== entry.session.streamId ||
      !sameActor(context, entry.actor)
    ) {
      fail("Terminal session binding does not match.", "SANDSHIM_TERMINAL_SESSION_MISMATCH");
    }
    if (requireAlive && !entry.connection.alive) {
      fail("Terminal worker ownership is no longer live.", "SANDSHIM_TERMINAL_WORKER_ORPHANED");
    }
    return entry;
  }

  async open({ request, record, bundleConfig }) {
    const admitted = createTerminalOpenRequest(request);
    if (admitted.mode !== "exec") {
      fail("Init-process attachment is not implemented.", "NATIVE_TERMINAL_ATTACH_UNIMPLEMENTED");
    }
    if (admitted.tty !== true) {
      fail("Only exec TTY sessions are currently supported.", "NATIVE_TERMINAL_TTY_REQUIRED");
    }
    if (
      record?.state !== "running" ||
      record.id !== admitted.containerId ||
      (request.runtimeGeneration !== undefined && request.runtimeGeneration !== record.runtimeGeneration) ||
      typeof record.runtimeGeneration !== "string"
    ) {
      fail("Terminal open requires the matching running generation.", "SANDSHIM_TERMINAL_CONTAINER_STATE_INVALID");
    }
    if (this.#sessions.has(admitted.sessionId)) {
      fail("Terminal session ID already exists.", "SANDSHIM_TERMINAL_SESSION_CONFLICT");
    }
    const processDocument = compileTerminalExecProcess(admitted, bundleConfig);
    const plan = createTerminalWorkerControlPlan(admitted, {
      platform: this.platform,
      stateRoot: this.root,
      runtimeRoot: this.workerLauncher.runtimeRoot,
      crunExecutable: this.workerLauncher.crunExecutable,
      runtimeGeneration: record.runtimeGeneration,
    });
    let session = createTerminalSession(admitted);
    const launched = await this.workerLauncher.startTerminal({
      plan,
      processDocument,
    });
    session = transitionTerminalSession(session, "attached", {
      operation: admitted.operation,
      streamId: launched.ready.streamId,
    });
    const entry = {
      actor: actorBinding(admitted.operation),
      runtimeGeneration: record.runtimeGeneration,
      session,
      plan,
      connection: launched.connection,
      workerPid: launched.ready.workerPid,
      workerStartIdentity: launched.ready.workerStartIdentity,
      execPid: launched.ready.containerPid,
      lastInputSequence: 0,
      lastOutputSequence: 0,
      lastCommandSequence: 0,
      lastWorkerEventSequence: 0,
      bufferedFrames: [],
      pendingEvents: [],
      exitEvent: null,
    };
    this.#sessions.set(session.id, entry);
    return Object.freeze({
      schema: "sandbox.native.terminal-open-result/v1",
      session: responseSession(entry),
      runtimeGeneration: entry.runtimeGeneration,
      streamId: entry.session.streamId,
      workerPid: entry.workerPid,
      workerStartIdentity: entry.workerStartIdentity,
      execPid: entry.execPid,
      receivedFd: launched.ready.receivedFd,
      isTty: launched.ready.isTty,
      capability: "exec-tty-only",
    });
  }

  async write(request) {
    const entry = this.#boundEntry(request);
    const decoded = decodedFrame(request.frame, entry.session, "client-to-worker");
    if (decoded.frame.channel === "stdin-eof") {
      fail("Use closeTerminal for terminal EOF and cleanup.", "SANDSHIM_TERMINAL_EOF_REQUIRES_CLOSE");
    }
    if (decoded.sequence !== entry.lastCommandSequence + 1) {
      fail("Terminal input sequence is stale or discontinuous.", "SANDSHIM_TERMINAL_SEQUENCE_INVALID");
    }
    await entry.connection.write({
      type: "stdin",
      sequence: decoded.sequence,
      data: decoded.frame.data,
    });
    entry.lastInputSequence = decoded.sequence;
    entry.lastCommandSequence = decoded.sequence;
    return Object.freeze({
      schema: "sandbox.native.terminal-write-result/v1",
      sessionId: entry.session.id,
      streamId: entry.session.streamId,
      runtimeGeneration: entry.runtimeGeneration,
      acceptedSequence: decoded.sequence,
      acceptedBytes: decoded.data.byteLength,
    });
  }

  #acceptEvent(entry, event) {
    const eventSequence = positiveInteger(event?.sequence, "event.sequence");
    if (eventSequence !== entry.lastWorkerEventSequence + 1) {
      fail("Terminal worker event sequence is stale or discontinuous.", "SANDSHIM_TERMINAL_EVENT_SEQUENCE_INVALID");
    }
    entry.lastWorkerEventSequence = eventSequence;
    if (event.type === "stdout") {
      const data = typeof event.data === "string"
        ? Buffer.from(event.data, "base64")
        : null;
      const frame = data && Object.freeze({
        schema: terminalContractVersions.frame,
        sessionId: entry.session.id,
        streamId: entry.session.streamId,
        direction: "worker-to-client",
        channel: "stdout",
        sequence: eventSequence,
        encoding: "base64",
        data: event.data,
        byteLength: data.byteLength,
      });
      const decoded = decodedFrame(frame, entry.session, "worker-to-client");
      if (decoded.sequence <= entry.lastOutputSequence) {
        fail("Terminal output sequence is stale or discontinuous.", "SANDSHIM_TERMINAL_SEQUENCE_INVALID");
      }
      entry.lastOutputSequence = decoded.sequence;
      entry.bufferedFrames.push(decoded.frame);
      return;
    }
    if (event.type === "exit") {
      if (
        !Number.isInteger(event.exitCode) &&
        !Number.isInteger(event.signal)
      ) {
        fail("Terminal exit event is invalid.", "SANDSHIM_TERMINAL_PROTOCOL_INVALID");
      }
      if (
        event.cleanup?.consoleSocketRemoved !== true ||
        event.cleanup?.ptyClosed !== true ||
        event.cleanup?.childReaped !== true
      ) {
        fail("Terminal exit cleanup evidence is incomplete.", "SANDSHIM_TERMINAL_CLEANUP_UNTRUSTED");
      }
      entry.exitEvent = event;
      return;
    }
    if (event.type === "resize-ack") {
      entry.pendingEvents.push(event);
      return;
    }
    if (event.type === "error") {
      fail("Native terminal worker reported failure.", "SANDSHIM_TERMINAL_WORKER_FAILED", {
        workerErrorCode: typeof event.code === "string" ? event.code : null,
        workerEventSequence: Number.isSafeInteger(event.sequence) ? event.sequence : null,
      });
    }
    fail("Native terminal worker event is invalid.", "SANDSHIM_TERMINAL_PROTOCOL_INVALID");
  }

  async read(request) {
    const entry = this.#boundEntry(request, { requireAlive: false });
    const maxFrames = positiveInteger(request.maxFrames ?? 16, "maxFrames", MAX_READ_FRAMES);
    const maxBytes = positiveInteger(request.maxBytes ?? 1024 * 1024, "maxBytes", MAX_READ_BYTES);
    const waitMs = Number(request.waitMs ?? 0);
    if (!Number.isSafeInteger(waitMs) || waitMs < 0 || waitMs > MAX_WAIT_MS) {
      fail("waitMs is invalid.", "SANDSHIM_TERMINAL_REQUEST_INVALID", { field: "waitMs" });
    }
    if (entry.bufferedFrames.length === 0 && !entry.exitEvent) {
      try {
        this.#acceptEvent(entry, await entry.connection.nextEvent({
          timeoutMs: waitMs > 0 ? waitMs : 1,
        }));
      } catch (error) {
        if (error?.code !== "SANDSHIM_TERMINAL_RESPONSE_TIMEOUT") {
          throw error;
        }
      }
    }
    while (
      entry.connection.alive &&
      entry.bufferedFrames.length < maxFrames &&
      entry.bufferedFrames.reduce((sum, frame) => sum + frame.byteLength, 0) < maxBytes
    ) {
      try {
        this.#acceptEvent(entry, await entry.connection.nextEvent({ timeoutMs: 1 }));
      } catch (error) {
        if (error?.code === "SANDSHIM_TERMINAL_RESPONSE_TIMEOUT") break;
        throw error;
      }
    }
    const frames = [];
    let bytes = 0;
    while (frames.length < maxFrames && entry.bufferedFrames.length > 0) {
      const next = entry.bufferedFrames[0];
      if (bytes + next.byteLength > maxBytes) break;
      frames.push(entry.bufferedFrames.shift());
      bytes += next.byteLength;
    }
    return Object.freeze({
      schema: "sandbox.native.terminal-read-result/v1",
      sessionId: entry.session.id,
      streamId: entry.session.streamId,
      runtimeGeneration: entry.runtimeGeneration,
      frames: Object.freeze(frames),
      bytes,
      exited: entry.exitEvent !== null,
      exitCode: entry.exitEvent?.exitCode ?? null,
    });
  }

  async resize(request) {
    const entry = this.#boundEntry(request);
    const resize = createTerminalResizeRequest(request);
    if (resize.sequence !== entry.lastCommandSequence + 1) {
      fail("Terminal resize sequence is stale or discontinuous.", "SANDSHIM_TERMINAL_SEQUENCE_INVALID");
    }
    const updated = applyTerminalResize(entry.session, resize);
    await entry.connection.write({
      type: "resize",
      sequence: resize.sequence,
      consoleSize: resize.consoleSize,
    });
    let acknowledgement = entry.pendingEvents.shift() ?? null;
    while (!acknowledgement) {
      const event = await entry.connection.nextEvent({
        timeoutMs: Math.max(1, Math.min(MAX_WAIT_MS, Number(request.timeoutMs) || 10_000)),
      });
      this.#acceptEvent(entry, event);
      acknowledgement = entry.pendingEvents.shift() ?? null;
    }
    if (
      acknowledgement.requestSequence !== resize.sequence ||
      acknowledgement.consoleSize?.height !== resize.consoleSize.height ||
      acknowledgement.consoleSize?.width !== resize.consoleSize.width
    ) {
      fail("Terminal resize acknowledgement is stale or mismatched.", "SANDSHIM_TERMINAL_RESIZE_ACK_INVALID");
    }
    entry.session = updated;
    entry.lastCommandSequence = resize.sequence;
    return Object.freeze({
      schema: "sandbox.native.terminal-resize-result/v1",
      session: responseSession(entry),
      acknowledgedSequence: resize.sequence,
    });
  }

  async close(request) {
    const entry = this.#boundEntry(request, { requireAlive: false });
    if (entry.session.state !== "attached") {
      fail("Only an attached terminal can be closed.", "SANDSHIM_TERMINAL_SESSION_STATE_INVALID");
    }
    const sequence = positiveInteger(request.sequence, "sequence");
    if (sequence !== entry.lastCommandSequence + 1) {
      fail("Terminal close sequence is stale or discontinuous.", "SANDSHIM_TERMINAL_SEQUENCE_INVALID");
    }
    entry.session = transitionTerminalSession(entry.session, "closing", {
      operation: request.context,
    });
    const timeoutMs = Math.max(
      1,
      Math.min(MAX_WAIT_MS, Number(request.timeoutMs) || 10_000),
    );
    try {
      if (!entry.exitEvent && !entry.connection.alive) {
        while (!entry.exitEvent) {
          this.#acceptEvent(entry, await entry.connection.nextEvent({ timeoutMs: 1 }));
        }
      }
      let closeSent = false;
      if (!entry.exitEvent) {
        await entry.connection.write({ type: "close", sequence });
        entry.lastCommandSequence = sequence;
        closeSent = true;
        while (!entry.exitEvent) {
          this.#acceptEvent(entry, await entry.connection.nextEvent({ timeoutMs }));
        }
      }
      if (
        (closeSent && entry.exitEvent.closeSequence !== sequence) ||
        (!closeSent && entry.exitEvent.closeSequence !== null)
      ) {
        fail("Terminal exit acknowledgement does not match close.", "SANDSHIM_TERMINAL_CLOSE_ACK_INVALID");
      }
      await entry.connection.waitForExit({ timeoutMs });
      const cleanup = await this.workerLauncher.removeTerminalArtifacts({
        plan: entry.plan,
        connection: entry.connection,
        expectedWorkerPid: entry.workerPid,
        expectedWorkerStartIdentity: entry.workerStartIdentity,
        expectedStreamId: entry.session.streamId,
        expectedCloseSequence: closeSent ? sequence : null,
      });
      entry.session = transitionTerminalSession(entry.session, "closed", {
        operation: request.context,
        exitCode: Number.isInteger(entry.exitEvent.exitCode)
          ? entry.exitEvent.exitCode
          : null,
      });
      this.#sessions.delete(entry.session.id);
      return Object.freeze({
        schema: "sandbox.native.terminal-close-result/v1",
        session: responseSession(entry),
        terminalResult: cleanup.result,
        cleanup,
      });
    } catch (error) {
      if (entry.session.state === "closing") {
        entry.session = transitionTerminalSession(entry.session, "failed", {
          operation: request.context,
          reason: String(error?.code ?? "terminal-close-failed")
            .replace(/[^A-Za-z0-9._-]/gu, "-")
            .slice(0, 128),
        });
      }
      try {
        await this.workerLauncher.abortTerminal({
          plan: entry.plan,
          connection: entry.connection,
          timeoutMs: Math.min(timeoutMs, 5_000),
        });
        this.#sessions.delete(entry.session.id);
      } catch (cleanupError) {
        throw new SandshimTerminalError(
          "Terminal close failed and bounded cleanup could not be proven.",
          {
            code: "SANDSHIM_TERMINAL_CLOSE_CLEANUP_FAILED",
            details: {
              operationErrorCode: error?.code ?? null,
              cleanupErrorCode: cleanupError?.code ?? null,
            },
          },
        );
      }
      throw error;
    }
  }
}
