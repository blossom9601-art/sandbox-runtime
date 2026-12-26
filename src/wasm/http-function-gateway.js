import { createHash } from "node:crypto";
import { SandboxError } from "../errors.js";
import {
  assertWasmHttpFunctionInvoker,
  selectWasmHttpFunction,
  wasmHttpFunctionLimits,
  wasmHttpFunctionSchemas,
} from "./http-function-state-store.js";

export const wasmHttpGatewaySchemas = Object.freeze({
  request: "sandbox.wasm.http-gateway-request/v1",
  result: "sandbox.wasm.http-gateway-result/v1",
  audit: "sandbox.wasm.http-gateway-audit/v1",
  nativeProbe: "sandbox.wasm.http-native-invoker-probe/v1",
  provider: "sandbox.wasm-http-function.provider/v1",
  providerApplyResult: "sandbox.wasm-http-function.provider.apply-result/v1",
  providerInspectResult: "sandbox.wasm-http-function.provider.inspect-result/v1",
  providerDeleteResult: "sandbox.wasm-http-function.provider.delete-result/v1",
  cancel: "sandbox.wasm.http-invoker-cancel/v1",
});

const STANDARD = "wasi:http@0.2";
const CAPABILITY = "wasm-http-function-v1";
const PROVIDER_OPERATIONS = Object.freeze(["apply", "inspect", "delete"]);
const NATIVE_BOUNDARY = "native-isolated-process";
const MAX_QUEUE_DEPTH = 256;
const MAX_DRAIN_MS = 300_000;
const NATIVE_DEADLINE_GRACE_MS = 250;

class WasmHttpGatewayError extends SandboxError {
  constructor(message, code, details) {
    super(message, { code, exitCode: 2, details });
    this.name = "WasmHttpGatewayError";
  }
}

function fail(message, code, details) {
  throw new WasmHttpGatewayError(message, code, details);
}

function exactKeys(value, keys, code) {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail("Object shape is invalid.", code);
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    fail("Object contains missing or unknown fields.", code);
  }
}

function safeInteger(value, minimum, maximum, code) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail("Integer is outside the admitted bound.", code);
  }
  return value;
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (value && typeof value === "object") {
    return Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonical(value[key])]));
  }
  return value;
}

function digest(value) {
  return `sha256:${createHash("sha256").update(JSON.stringify(canonical(value))).digest("hex")}`;
}

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function normalizeBody(body) {
  if (typeof body === "string") return Buffer.from(body, "utf8");
  if (Buffer.isBuffer(body)) return Buffer.from(body);
  if (body instanceof Uint8Array) return Buffer.from(body);
  fail("HTTP request body must be a string or byte sequence.", "WASM_HTTP_GATEWAY_BODY_INVALID");
}

function gatewayRequest(input, now) {
  exactKeys(input, [
    "schema",
    "requestId",
    "idempotencyKey",
    "scheme",
    "authority",
    "pathWithQuery",
    "method",
    "headers",
    "body",
    "timeoutMs",
  ], "WASM_HTTP_GATEWAY_REQUEST_INVALID");
  if (input.schema !== wasmHttpGatewaySchemas.request) {
    fail("HTTP Gateway request schema is unsupported.", "WASM_HTTP_GATEWAY_REQUEST_INVALID");
  }
  const timeoutMs = safeInteger(input.timeoutMs, 1, wasmHttpFunctionLimits.maxDeadlineMs, "WASM_HTTP_DEADLINE_INVALID");
  const body = normalizeBody(input.body);
  if (body.length > wasmHttpFunctionLimits.maxBodyBytes) {
    fail("HTTP request body exceeds the Gateway byte bound.", "WASM_HTTP_GATEWAY_BODY_TOO_LARGE");
  }
  return {
    schema: wasmHttpFunctionSchemas.request,
    requestId: input.requestId,
    idempotencyKey: input.idempotencyKey,
    scheme: input.scheme,
    authority: input.authority,
    pathWithQuery: input.pathWithQuery,
    method: input.method,
    headers: input.headers,
    bodyBase64: body.toString("base64"),
    deadlineAt: new Date(now + timeoutMs).toISOString(),
  };
}

function validateNativeProbe(probe) {
  exactKeys(probe, [
    "schema",
    "ready",
    "standard",
    "capability",
    "executionBoundary",
    "code",
  ], "WASM_HTTP_INVOKER_PROBE_INVALID");
  if (
    probe.schema !== wasmHttpGatewaySchemas.nativeProbe ||
    typeof probe.ready !== "boolean" ||
    probe.standard !== STANDARD ||
    probe.capability !== CAPABILITY ||
    probe.executionBoundary !== NATIVE_BOUNDARY ||
    (probe.ready ? probe.code !== null : typeof probe.code !== "string")
  ) {
    fail("Native HTTP invoker probe is invalid or non-standard.", "WASM_HTTP_INVOKER_PROBE_INVALID");
  }
  return Object.freeze(clone(probe));
}

function decodeHeaderValue(valueBase64) {
  if (typeof valueBase64 !== "string") fail("HTTP response header encoding is invalid.", "WASM_HTTP_INVOKER_RESULT_INVALID");
  const bytes = Buffer.from(valueBase64, "base64");
  if (bytes.toString("base64") !== valueBase64) fail("HTTP response header encoding is non-canonical.", "WASM_HTTP_INVOKER_RESULT_INVALID");
  let value;
  try {
    value = new TextDecoder("utf-8", { fatal: true }).decode(bytes);
  } catch {
    fail("HTTP response header is not UTF-8.", "WASM_HTTP_INVOKER_RESULT_INVALID");
  }
  if (value.includes("\r") || value.includes("\n")) fail("HTTP response header contains a line break.", "WASM_HTTP_INVOKER_RESULT_INVALID");
  return value;
}

function completionFromReceipt(receipt, dispatch) {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt) || receipt.schema !== "sandbox.execution-receipt/v1") {
    fail("Native invoker did not return an execution receipt.", "WASM_HTTP_INVOKER_RESULT_INVALID");
  }
  if (receipt.invocationId !== dispatch.invocationId) {
    fail("Native invoker receipt identity is invalid.", "WASM_HTTP_INVOKER_RESULT_INVALID");
  }
  if (receipt.outcome !== "succeeded") {
    const suffix = typeof receipt.outcome === "string"
      ? receipt.outcome.toUpperCase().replace(/[^A-Z0-9]+/gu, "_").slice(0, 96)
      : "INVALID_OUTCOME";
    return {
      schema: wasmHttpFunctionSchemas.completion,
      state: receipt.outcome === "timed_out" ? "timed_out" : "failed",
      response: null,
      failure: { code: `NATIVE_${suffix}`, retryable: false },
    };
  }
  const response = receipt.httpResponse;
  if (!response || response.schema !== "sandbox.wasm.http-response/v1" || response.requestId !== dispatch.request.requestId) {
    fail("Native invoker receipt lacks the matching wasi:http response.", "WASM_HTTP_INVOKER_RESULT_INVALID");
  }
  safeInteger(response.status, 100, 599, "WASM_HTTP_INVOKER_RESULT_INVALID");
  if (!Array.isArray(response.headers) || !Array.isArray(response.trailers) || response.trailers.length !== 0) {
    fail("Native response headers are invalid or contain unsupported trailers.", "WASM_HTTP_INVOKER_RESULT_INVALID");
  }
  const headers = Object.create(null);
  for (const header of response.headers) {
    exactKeys(header, ["name", "valueBase64"], "WASM_HTTP_INVOKER_RESULT_INVALID");
    if (typeof header.name !== "string" || header.name !== header.name.toLowerCase() || header.name in headers) {
      fail("Native response header name is invalid or duplicated.", "WASM_HTTP_INVOKER_RESULT_INVALID");
    }
    headers[header.name] = decodeHeaderValue(header.valueBase64);
  }
  if (typeof response.bodyBase64 !== "string") fail("Native response body is invalid.", "WASM_HTTP_INVOKER_RESULT_INVALID");
  const body = Buffer.from(response.bodyBase64, "base64");
  if (
    body.toString("base64") !== response.bodyBase64 ||
    body.length > wasmHttpFunctionLimits.maxBodyBytes ||
    body.length > dispatch.function.limits.responseBytes ||
    response.bodyBytes !== body.length ||
    response.bodyDigest !== `sha256:${createHash("sha256").update(body).digest("hex")}`
  ) {
    fail("Native response body evidence is inconsistent or too large.", "WASM_HTTP_INVOKER_RESULT_INVALID");
  }
  return {
    schema: wasmHttpFunctionSchemas.completion,
    state: "succeeded",
    response: { statusCode: response.status, headers, bodyBase64: response.bodyBase64 },
    failure: null,
  };
}

function resultFor(invocation) {
  return {
    schema: wasmHttpGatewaySchemas.result,
    invocationId: invocation.invocationId,
    state: invocation.state,
    coldStart: invocation.coldStart,
    completionAmbiguous: invocation.completionAmbiguous,
    recovery: invocation.recovery,
    response: invocation.response,
    failure: invocation.failure,
    automaticRetry: false,
  };
}

export class WasmHttpFunctionGateway {
  #accept = Promise.resolve();
  #pumps = new Map();
  #inFlight = new Map();
  #probe = null;
  #draining = false;

  constructor({ stateMachine, invoker, clock = Date.now, maxQueueDepth = MAX_QUEUE_DEPTH, auditSink = async () => {} } = {}) {
    if (!stateMachine || !["initialize", "snapshot", "submit", "admit", "complete", "markAmbiguous"].every((name) => typeof stateMachine[name] === "function")) {
      fail("HTTP Gateway state machine is invalid.", "WASM_HTTP_GATEWAY_STATE_INVALID");
    }
    assertWasmHttpFunctionInvoker(invoker);
    if (typeof invoker.probe !== "function" || typeof clock !== "function" || typeof auditSink !== "function") {
      fail("HTTP Gateway provider boundary is invalid.", "WASM_HTTP_GATEWAY_PROVIDER_INVALID");
    }
    safeInteger(maxQueueDepth, 1, 10_000, "WASM_HTTP_QUEUE_BOUND_INVALID");
    this.state = stateMachine;
    this.invoker = invoker;
    this.clock = clock;
    this.maxQueueDepth = maxQueueDepth;
    this.auditSink = auditSink;
  }

  async initialize() {
    await this.state.initialize();
    await this.refreshProbe();
    return this;
  }

  async refreshProbe() {
    try {
      this.#probe = validateNativeProbe(await this.invoker.probe());
    } catch (error) {
      this.#probe = Object.freeze({
        schema: wasmHttpGatewaySchemas.nativeProbe,
        ready: false,
        standard: STANDARD,
        capability: CAPABILITY,
        executionBoundary: NATIVE_BOUNDARY,
        code: error.code ?? "WASM_HTTP_INVOKER_PROBE_FAILED",
      });
    }
    return this.providerProbe();
  }

  providerProbe() {
    return Object.freeze({
      schema: wasmHttpGatewaySchemas.provider,
      ready: this.#probe?.ready === true,
      standard: STANDARD,
      capability: CAPABILITY,
      operations: this.#probe?.ready === true ? PROVIDER_OPERATIONS : Object.freeze([]),
    });
  }

  async #audit(type, { invocationId = null, functionId = null, request = null, outcome = null } = {}) {
    const metadata = request
      ? {
          requestId: request.requestId,
          scheme: request.scheme,
          authorityDigest: digest(request.authority),
          targetDigest: digest(request.pathWithQuery),
          method: request.method,
          headerNames: Object.keys(request.headers).sort(),
          bodyBytes: Buffer.from(request.bodyBase64, "base64").length,
        }
      : null;
    await this.auditSink(Object.freeze({
      schema: wasmHttpGatewaySchemas.audit,
      type,
      occurredAt: new Date(this.clock()).toISOString(),
      invocationId,
      functionId,
      requestMetadataDigest: metadata ? digest(metadata) : null,
      outcome,
    }));
  }

  #serialized(operation) {
    const pending = this.#accept.then(operation, operation);
    this.#accept = pending.catch(() => {});
    return pending;
  }

  async handle(input) {
    if (this.#draining) fail("HTTP Gateway is draining.", "WASM_HTTP_GATEWAY_DRAINING");
    if (!this.#probe) await this.refreshProbe();
    if (!this.#probe.ready) fail("Standard wasi:http native invoker is unavailable.", "WASM_HTTP_INVOKER_UNAVAILABLE", { code: this.#probe.code });
    const request = gatewayRequest(input, this.clock());
    const submitted = await this.#serialized(async () => {
      if (this.#draining) fail("HTTP Gateway is draining.", "WASM_HTTP_GATEWAY_DRAINING");
      const snapshot = await this.state.snapshot();
      const functionRecord = selectWasmHttpFunction(snapshot.functions, request);
      const pool = functionRecord
        ? snapshot.pools.find((entry) => entry.functionId === functionRecord.definition.functionId)
        : null;
      if (pool && pool.queuedInvocationIds.length >= this.maxQueueDepth) {
        fail("HTTP function queue is full.", "WASM_HTTP_QUEUE_FULL", { maximum: this.maxQueueDepth });
      }
      return await this.state.submit(request);
    });
    const functionId = submitted.invocation.functionId;
    await this.#audit("wasm.http.enqueued", {
      invocationId: submitted.invocation.invocationId,
      functionId,
      request,
      outcome: submitted.replayed ? "replayed" : "queued",
    });
    await this.#pump(functionId);
    const snapshot = await this.state.snapshot();
    const invocation = snapshot.invocations.find((entry) => entry.invocationId === submitted.invocation.invocationId);
    return Object.freeze(resultFor(invocation));
  }

  async #pump(functionId) {
    const active = this.#pumps.get(functionId);
    if (active) return await active;
    const pump = (async () => {
      while (true) {
        const dispatches = await this.state.admit(functionId);
        if (dispatches.length === 0) break;
        await Promise.all(dispatches.map(async (dispatch) => await this.#runDispatch(dispatch)));
      }
    })();
    this.#pumps.set(functionId, pump);
    try {
      await pump;
    } finally {
      this.#pumps.delete(functionId);
    }
  }

  async #runDispatch(dispatch) {
    const operation = this.#invokeDispatch(dispatch);
    this.#inFlight.set(dispatch.invocationId, { dispatch, operation });
    try {
      return await operation;
    } finally {
      this.#inFlight.delete(dispatch.invocationId);
    }
  }

  async #invokeDispatch(dispatch) {
    await this.#audit("wasm.http.dispatched", {
      invocationId: dispatch.invocationId,
      functionId: dispatch.function.functionId,
      request: dispatch.request,
      outcome: dispatch.coldStart ? "cold" : "warm",
    });
    const remaining = Math.max(0, Date.parse(dispatch.deadlineAt) - this.clock());
    let timer;
    const timedOut = new Promise((resolve) => { timer = setTimeout(() => resolve({ timeout: true }), remaining + NATIVE_DEADLINE_GRACE_MS); });
    const invocation = Promise.resolve().then(() => this.invoker.invoke(clone(dispatch)));
    invocation.catch(() => {});
    let raced;
    try {
      raced = await Promise.race([invocation.then((receipt) => ({ receipt })), timedOut]);
    } catch (error) {
      if (error?.terminationConfirmed === true) {
        await this.state.complete(dispatch.invocationId, {
          schema: wasmHttpFunctionSchemas.completion,
          state: "timed_out",
          response: null,
          failure: { code: "NATIVE_PROCESS_TREE_TERMINATED", retryable: false },
        });
        await this.#audit("wasm.http.completed", { invocationId: dispatch.invocationId, functionId: dispatch.function.functionId, request: dispatch.request, outcome: "timed_out" });
        return;
      }
      if (error?.executionStarted === false) {
        await this.state.complete(dispatch.invocationId, {
          schema: wasmHttpFunctionSchemas.completion,
          state: "failed",
          response: null,
          failure: { code: "NATIVE_ADMISSION_FAILED", retryable: false },
        });
        await this.#audit("wasm.http.completed", { invocationId: dispatch.invocationId, functionId: dispatch.function.functionId, request: dispatch.request, outcome: "native-admission-failed" });
        return;
      }
      await this.state.markAmbiguous(dispatch.invocationId);
      await this.#audit("wasm.http.ambiguous", { invocationId: dispatch.invocationId, functionId: dispatch.function.functionId, request: dispatch.request, outcome: "invoker-error" });
      return;
    } finally {
      clearTimeout(timer);
    }
    if (raced.timeout) {
      let confirmed = false;
      try {
        const cancellation = await this.invoker.cancel(dispatch.invocationId);
        confirmed = cancellation?.schema === wasmHttpGatewaySchemas.cancel && cancellation.confirmed === true;
      } catch {
        confirmed = false;
      }
      if (!confirmed) {
        await this.state.markAmbiguous(dispatch.invocationId);
        await this.#audit("wasm.http.ambiguous", { invocationId: dispatch.invocationId, functionId: dispatch.function.functionId, request: dispatch.request, outcome: "deadline-cancel-unconfirmed" });
        return;
      }
      await this.state.complete(dispatch.invocationId, {
        schema: wasmHttpFunctionSchemas.completion,
        state: "timed_out",
        response: null,
        failure: { code: "NATIVE_DEADLINE_EXCEEDED", retryable: false },
      });
      await this.#audit("wasm.http.completed", { invocationId: dispatch.invocationId, functionId: dispatch.function.functionId, request: dispatch.request, outcome: "timed_out" });
      return;
    }
    let completion;
    try {
      completion = completionFromReceipt(raced.receipt, dispatch);
    } catch {
      await this.state.markAmbiguous(dispatch.invocationId);
      await this.#audit("wasm.http.ambiguous", { invocationId: dispatch.invocationId, functionId: dispatch.function.functionId, request: dispatch.request, outcome: "invalid-receipt" });
      return;
    }
    await this.state.complete(dispatch.invocationId, completion);
    await this.#audit("wasm.http.completed", { invocationId: dispatch.invocationId, functionId: dispatch.function.functionId, request: dispatch.request, outcome: completion.state });
  }

  async drain({ timeoutMs = 30_000 } = {}) {
    safeInteger(timeoutMs, 1, MAX_DRAIN_MS, "WASM_HTTP_DRAIN_TIMEOUT_INVALID");
    this.#draining = true;
    const operations = [...this.#inFlight.values()].map((entry) => entry.operation);
    if (operations.length === 0) return Object.freeze({ drained: true, remaining: [] });
    let timer;
    const timeout = new Promise((resolve) => { timer = setTimeout(() => resolve(false), timeoutMs); });
    const drained = await Promise.race([Promise.allSettled(operations).then(() => true), timeout]);
    clearTimeout(timer);
    return Object.freeze({ drained, remaining: [...this.#inFlight.keys()].sort() });
  }
}

export class LocalWasmHttpFunctionProvider {
  constructor({ gateway, stateMachine } = {}) {
    if (!(gateway instanceof WasmHttpFunctionGateway) || !stateMachine) {
      fail("Local HTTP Function provider is invalid.", "WASM_HTTP_PROVIDER_INVALID");
    }
    this.gateway = gateway;
    this.state = stateMachine;
  }

  probe() {
    return this.gateway.providerProbe();
  }

  async apply(definition) {
    if (!this.probe().ready) fail("HTTP Function provider is not ready.", "WASM_HTTP_PROVIDER_NOT_READY");
    const before = await this.state.inspectFunction(definition?.functionId);
    const record = await this.state.registerFunction(definition);
    return Object.freeze({
      schema: wasmHttpGatewaySchemas.providerApplyResult,
      functionId: record.definition.functionId,
      revision: record.definition.revision,
      route: record.definition.route,
      artifactDigest: record.definition.artifactDigest,
      lifecycle: "active",
      replayed: before?.lifecycle === "active",
    });
  }

  async inspect(functionId) {
    const observed = await this.state.inspectFunction(functionId);
    if (!observed) return Object.freeze({
      schema: wasmHttpGatewaySchemas.providerInspectResult,
      found: false,
      functionId,
      revision: null,
      route: null,
      artifactDigest: null,
      lifecycle: "absent",
      pool: null,
      tombstone: null,
    });
    const definition = observed.function?.definition ?? null;
    return Object.freeze({
      schema: wasmHttpGatewaySchemas.providerInspectResult,
      found: true,
      functionId,
      revision: definition?.revision ?? observed.tombstone.functionRevision,
      route: definition?.route ?? null,
      artifactDigest: definition?.artifactDigest ?? null,
      lifecycle: observed.lifecycle,
      pool: observed.pool ? {
        status: observed.pool.status,
        queued: observed.pool.queuedInvocationIds.length,
        running: observed.pool.runningInvocationIds.length,
        ambiguous: observed.pool.ambiguousInvocationIds.length,
        admissionBlockedReason: observed.pool.admissionBlockedReason,
        metrics: observed.pool.metrics,
      } : null,
      tombstone: observed.tombstone ? {
        definitionDigest: observed.tombstone.definitionDigest,
        requestedAt: observed.tombstone.requestedAt,
        deletedAt: observed.tombstone.deletedAt,
        reason: observed.tombstone.reason,
      } : null,
    });
  }

  async delete(functionId) {
    const before = await this.state.inspectFunction(functionId);
    const tombstone = await this.state.deleteFunction(functionId);
    return Object.freeze({
      schema: wasmHttpGatewaySchemas.providerDeleteResult,
      functionId: tombstone.functionId,
      revision: tombstone.functionRevision,
      lifecycle: tombstone.state,
      definitionDigest: tombstone.definitionDigest,
      requestedAt: tombstone.requestedAt,
      deletedAt: tombstone.deletedAt,
      reason: tombstone.reason,
      replayed: before?.lifecycle === "draining" || before?.lifecycle === "deleted",
    });
  }
}
