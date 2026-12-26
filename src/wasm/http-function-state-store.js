import { createHash, randomUUID } from "node:crypto";
import {
  chmod,
  link,
  lstat,
  mkdir,
  open,
  readdir,
  realpath,
  rename,
  rm,
  unlink,
} from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { SandboxError } from "../errors.js";

export const wasmHttpFunctionSchemas = Object.freeze({
  function: "sandbox.wasm.http-function/v1",
  request: "sandbox.wasm.http-invocation-request/v1",
  invocation: "sandbox.wasm.http-invocation/v1",
  pool: "sandbox.wasm.http-pool/v1",
  state: "sandbox.wasm.http-runtime-state/v1",
  dispatch: "sandbox.wasm.http-dispatch/v1",
  completion: "sandbox.wasm.http-completion/v1",
  writerLock: "sandbox.wasm.http-writer-lock/v1",
  invoker: "sandbox.wasm.http-invoker/v1",
  tombstone: "sandbox.wasm.http-function-tombstone/v1",
});

export const wasmHttpFunctionLimits = Object.freeze({
  maxFunctions: 256,
  maxDeletedFunctions: 10_000,
  maxInvocations: 10_000,
  maxStateBytes: 16 * 1024 * 1024,
  maxBodyBytes: 1024 * 1024,
  maxHeaderCount: 64,
  maxHeaderBytes: 32 * 1024,
  maxHeaderValueBytes: 8 * 1024,
  maxDeadlineMs: 300_000,
  maxConcurrency: 64,
  minIdleTtlMs: 1_000,
  maxIdleTtlMs: 3_600_000,
});

const FUNCTION_ID_PATTERN = /^[a-z0-9](?:[a-z0-9._-]{0,126}[a-z0-9])?$/u;
const REQUEST_ID_PATTERN = /^[A-Za-z0-9](?:[A-Za-z0-9._:-]{0,126}[A-Za-z0-9])?$/u;
const IDEMPOTENCY_PATTERN = /^[A-Za-z0-9](?:[A-Za-z0-9._:-]{0,254}[A-Za-z0-9])?$/u;
const HEADER_NAME_PATTERN = /^[!#$%&'*+.^_`|~0-9a-z-]+$/u;
const ROUTE_PATTERN = /^\/[!$&'()*+,\-./0-9:;=@A-Z_a-z~]*$/u;
const METHOD_PATTERN = /^(?:DELETE|GET|HEAD|OPTIONS|PATCH|POST|PUT)$/u;
const DIGEST_PATTERN = /^sha256:[a-f0-9]{64}$/u;
const FAILURE_CODE_PATTERN = /^[A-Z][A-Z0-9_]{0,127}$/u;
const TERMINAL_STATES = new Set(["succeeded", "failed", "timed_out", "cancelled"]);
const ALL_STATES = new Set(["queued", "running", ...TERMINAL_STATES]);
const STORE_DIRECTORY = "http-functions";
const STATE_FILENAME = "state.json";
const LOCK_FILENAME = ".writer.lock";
const STATE_TEMP_PATTERN = /^\.state-[0-9a-f-]{36}\.tmp$/u;
const LOCK_CANDIDATE_PATTERN = /^\.writer\.lock\.candidate-([1-9][0-9]*)-([0-9a-f-]{36})$/u;
const LOCK_RECLAIM_PATTERN = /^\.writer\.lock\.reclaimed-[0-9a-f-]{36}$/u;
const MAX_CRASH_ARTIFACTS = 128;
const MAX_LOCK_BYTES = 4096;

export class WasmHttpFunctionError extends SandboxError {
  constructor(message, { code = "WASM_HTTP_FUNCTION_ERROR", details } = {}) {
    super(message, { code, exitCode: 2, details });
    this.name = "WasmHttpFunctionError";
  }
}

function fail(message, code, details) {
  throw new WasmHttpFunctionError(message, { code, details });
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

function timestamp(value, code) {
  if (typeof value !== "string" || value.length > 64) fail("Timestamp is invalid.", code);
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed) || new Date(parsed).toISOString() !== value) {
    fail("Timestamp must be canonical UTC ISO-8601.", code);
  }
  return parsed;
}

function nowTimestamp(clock) {
  return new Date(clock()).toISOString();
}

function validatePathPrefix(value) {
  if (
    typeof value !== "string" ||
    value.length < 1 ||
    value.length > 256 ||
    !value.startsWith("/") ||
    value.includes("?") ||
    value.includes("#") ||
    value.includes("%") ||
    value.includes("\\") ||
    value.includes("//") ||
    !ROUTE_PATTERN.test(value) ||
    value.split("/").some((segment) => segment === "." || segment === "..")
  ) {
    fail("HTTP function route prefix must be one canonical path.", "WASM_HTTP_ROUTE_INVALID");
  }
  return value;
}

function validateHost(value) {
  if (value === "*") return value;
  if (
    typeof value !== "string" || value.length < 1 || value.length > 255 ||
    value !== value.toLowerCase() || /[/\\@\s?#]/u.test(value)
  ) {
    fail("HTTP function route host is invalid or non-canonical.", "WASM_HTTP_ROUTE_HOST_INVALID");
  }
  try {
    const parsed = new URL(`http://${value}/`);
    if (parsed.hostname !== value || parsed.port !== "") throw new Error("non-canonical");
  } catch {
    fail("HTTP function route host is invalid or non-canonical.", "WASM_HTTP_ROUTE_HOST_INVALID");
  }
  return value;
}

function validateAuthority(value, scheme) {
  if (
    typeof value !== "string" || value.length < 1 || value.length > 255 ||
    value !== value.toLowerCase() || /[/\\@\s?#]/u.test(value)
  ) {
    fail("HTTP request authority is invalid or non-canonical.", "WASM_HTTP_REQUEST_AUTHORITY_INVALID");
  }
  try {
    const parsed = new URL(`${scheme}://${value}/`);
    if (parsed.host !== value || parsed.username !== "" || parsed.password !== "") throw new Error("non-canonical");
    return Object.freeze({ authority: value, hostname: parsed.hostname });
  } catch {
    fail("HTTP request authority is invalid or non-canonical.", "WASM_HTTP_REQUEST_AUTHORITY_INVALID");
  }
}

function validateMethods(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 7) {
    fail("HTTP function methods must contain from one through seven entries.", "WASM_HTTP_METHOD_INVALID");
  }
  const methods = value.map(validateMethod);
  const canonical = [...new Set(methods)].sort();
  if (canonical.length !== methods.length || canonical.some((method, index) => method !== methods[index])) {
    fail("HTTP function methods must be sorted and unique.", "WASM_HTTP_METHOD_INVALID");
  }
  return Object.freeze(methods);
}

function validateRoute(value) {
  const hasPathMatch = value && typeof value === "object" && !Array.isArray(value) && "pathMatch" in value;
  exactKeys(
    value,
    hasPathMatch ? ["host", "pathPrefix", "methods", "pathMatch"] : ["host", "pathPrefix", "methods"],
    "WASM_HTTP_ROUTE_INVALID",
  );
  if (hasPathMatch && value.pathMatch !== "exact") {
    fail("HTTP function route pathMatch is unsupported.", "WASM_HTTP_ROUTE_INVALID");
  }
  return Object.freeze({
    host: validateHost(value.host),
    pathPrefix: validatePathPrefix(value.pathPrefix),
    methods: validateMethods(value.methods),
    ...(hasPathMatch ? { pathMatch: "exact" } : {}),
  });
}

function validatePathWithQuery(value) {
  if (typeof value !== "string" || value.length < 1 || value.length > 8_192 || !value.startsWith("/") || value.includes("#") || value.includes("\\")) {
    fail("HTTP request target is invalid.", "WASM_HTTP_REQUEST_TARGET_INVALID");
  }
  const pathOnly = value.split("?", 1)[0];
  if (
    pathOnly.includes("//") ||
    pathOnly.split("/").some((segment) => segment === "." || segment === "..") ||
    /%(?:2f|5c|2e)/iu.test(pathOnly) ||
    /%(?![0-9a-f]{2})/iu.test(pathOnly)
  ) {
    fail("HTTP request target has an ambiguous path encoding.", "WASM_HTTP_REQUEST_TARGET_INVALID");
  }
  return value;
}

function routeMatches(route, request, hostname) {
  const pathOnly = request.pathWithQuery.split("?", 1)[0];
  const prefixMatches = route.pathMatch === "exact"
    ? pathOnly === route.pathPrefix
    : route.pathPrefix === "/" || pathOnly === route.pathPrefix || pathOnly.startsWith(`${route.pathPrefix}/`);
  return (route.host === "*" || route.host === hostname) && route.methods.includes(request.method) && prefixMatches;
}

export function selectWasmHttpFunction(functions, request) {
  const hostname = new URL(`${request.scheme}://${request.authority}/`).hostname;
  return functions
    .filter((entry) => routeMatches(entry.definition.route, request, hostname))
    .sort((left, right) => {
      const prefix = right.definition.route.pathPrefix.length - left.definition.route.pathPrefix.length;
      if (prefix !== 0) return prefix;
      const host = Number(right.definition.route.host === hostname) - Number(left.definition.route.host === hostname);
      if (host !== 0) return host;
      return left.definition.functionId.localeCompare(right.definition.functionId);
    })[0] ?? null;
}

function validateMethod(value) {
  if (typeof value !== "string" || !METHOD_PATTERN.test(value)) {
    fail("HTTP function method is invalid or non-canonical.", "WASM_HTTP_METHOD_INVALID");
  }
  return value;
}

function validateHeaders(value, code = "WASM_HTTP_HEADERS_INVALID") {
  if (!value || typeof value !== "object" || Array.isArray(value)) {
    fail("HTTP headers must be an object.", code);
  }
  const entries = Object.entries(value);
  if (entries.length > wasmHttpFunctionLimits.maxHeaderCount) {
    fail("HTTP header count exceeds the admitted bound.", code);
  }
  let bytes = 0;
  const normalized = [];
  for (const [name, headerValue] of entries.sort(([left], [right]) => left.localeCompare(right))) {
    if (
      name.length === 0 ||
      name.length > 128 ||
      name !== name.toLowerCase() ||
      !HEADER_NAME_PATTERN.test(name) ||
      ["__proto__", "constructor", "prototype"].includes(name) ||
      ["connection", "content-length", "host", "transfer-encoding", "upgrade"].includes(name)
    ) {
      fail("HTTP header name is invalid, non-canonical, or hop-by-hop.", code);
    }
    if (
      typeof headerValue !== "string" ||
      headerValue.includes("\r") ||
      headerValue.includes("\n") ||
      Buffer.byteLength(headerValue, "utf8") > wasmHttpFunctionLimits.maxHeaderValueBytes
    ) {
      fail("HTTP header value is invalid or too large.", code);
    }
    bytes += Buffer.byteLength(name, "ascii") + Buffer.byteLength(headerValue, "utf8");
    normalized.push([name, headerValue]);
  }
  if (bytes > wasmHttpFunctionLimits.maxHeaderBytes) {
    fail("HTTP headers exceed the aggregate byte bound.", code);
  }
  return Object.freeze(Object.fromEntries(normalized));
}

function validateBodyBase64(value, code = "WASM_HTTP_BODY_INVALID") {
  if (typeof value !== "string" || value.length > Math.ceil(wasmHttpFunctionLimits.maxBodyBytes / 3) * 4) {
    fail("HTTP body encoding exceeds the admitted bound.", code);
  }
  const bytes = Buffer.from(value, "base64");
  if (bytes.length > wasmHttpFunctionLimits.maxBodyBytes || bytes.toString("base64") !== value) {
    fail("HTTP body must be canonical bounded base64.", code);
  }
  return value;
}

function validateFunction(definition) {
  exactKeys(definition, [
    "schema",
    "functionId",
    "revision",
    "route",
    "artifactDigest",
    "limits",
    "maxConcurrency",
    "idleTtlMs",
  ], "WASM_HTTP_FUNCTION_INVALID");
  if (definition.schema !== wasmHttpFunctionSchemas.function) {
    fail("HTTP function schema is unsupported.", "WASM_HTTP_FUNCTION_SCHEMA_UNSUPPORTED");
  }
  if (typeof definition.functionId !== "string" || !FUNCTION_ID_PATTERN.test(definition.functionId)) {
    fail("HTTP function identity is invalid.", "WASM_HTTP_FUNCTION_ID_INVALID");
  }
  safeInteger(definition.revision, 1, Number.MAX_SAFE_INTEGER, "WASM_HTTP_FUNCTION_REVISION_INVALID");
  const route = validateRoute(definition.route);
  if (typeof definition.artifactDigest !== "string" || !DIGEST_PATTERN.test(definition.artifactDigest)) {
    fail("HTTP function artifact digest is invalid.", "WASM_HTTP_ARTIFACT_DIGEST_INVALID");
  }
  exactKeys(definition.limits, ["requestBytes", "responseBytes", "timeoutMs"], "WASM_HTTP_FUNCTION_LIMITS_INVALID");
  const limits = Object.freeze({
    requestBytes: safeInteger(definition.limits.requestBytes, 0, wasmHttpFunctionLimits.maxBodyBytes, "WASM_HTTP_FUNCTION_LIMITS_INVALID"),
    responseBytes: safeInteger(definition.limits.responseBytes, 1_024, wasmHttpFunctionLimits.maxBodyBytes, "WASM_HTTP_FUNCTION_LIMITS_INVALID"),
    timeoutMs: safeInteger(definition.limits.timeoutMs, 1, wasmHttpFunctionLimits.maxDeadlineMs, "WASM_HTTP_FUNCTION_LIMITS_INVALID"),
  });
  safeInteger(
    definition.maxConcurrency,
    1,
    wasmHttpFunctionLimits.maxConcurrency,
    "WASM_HTTP_CONCURRENCY_INVALID",
  );
  safeInteger(
    definition.idleTtlMs,
    wasmHttpFunctionLimits.minIdleTtlMs,
    wasmHttpFunctionLimits.maxIdleTtlMs,
    "WASM_HTTP_IDLE_TTL_INVALID",
  );
  return Object.freeze({ ...definition, route, limits });
}

export function normalizeWasmHttpFunctionDefinition(definition) {
  return validateFunction(definition);
}

function validateRequest(request, now, { enforceCurrentDeadline = true } = {}) {
  exactKeys(request, [
    "schema",
    "requestId",
    "idempotencyKey",
    "scheme",
    "authority",
    "pathWithQuery",
    "method",
    "headers",
    "bodyBase64",
    "deadlineAt",
  ], "WASM_HTTP_REQUEST_INVALID");
  if (request.schema !== wasmHttpFunctionSchemas.request) {
    fail("HTTP invocation request schema is unsupported.", "WASM_HTTP_REQUEST_SCHEMA_UNSUPPORTED");
  }
  if (typeof request.requestId !== "string" || !REQUEST_ID_PATTERN.test(request.requestId)) {
    fail("HTTP request identity is invalid.", "WASM_HTTP_REQUEST_ID_INVALID");
  }
  if (
    typeof request.idempotencyKey !== "string" ||
    !IDEMPOTENCY_PATTERN.test(request.idempotencyKey)
  ) {
    fail("HTTP idempotency identity is invalid.", "WASM_HTTP_IDEMPOTENCY_KEY_INVALID");
  }
  if (!["http", "https"].includes(request.scheme)) fail("HTTP request scheme is invalid.", "WASM_HTTP_REQUEST_SCHEME_INVALID");
  const authority = validateAuthority(request.authority, request.scheme).authority;
  const pathWithQuery = validatePathWithQuery(request.pathWithQuery);
  const method = validateMethod(request.method);
  const headers = validateHeaders(request.headers);
  const bodyBase64 = validateBodyBase64(request.bodyBase64);
  const deadline = timestamp(request.deadlineAt, "WASM_HTTP_DEADLINE_INVALID");
  if (
    enforceCurrentDeadline &&
    (deadline <= now || deadline - now > wasmHttpFunctionLimits.maxDeadlineMs)
  ) {
    fail("HTTP deadline is expired or exceeds the admitted horizon.", "WASM_HTTP_DEADLINE_INVALID");
  }
  return Object.freeze({
    schema: request.schema,
    requestId: request.requestId,
    idempotencyKey: request.idempotencyKey,
    scheme: request.scheme,
    authority,
    pathWithQuery,
    method,
    headers,
    bodyBase64,
    deadlineAt: request.deadlineAt,
  });
}

function validateCompletion(completion) {
  exactKeys(completion, ["schema", "state", "response", "failure"], "WASM_HTTP_COMPLETION_INVALID");
  if (completion.schema !== wasmHttpFunctionSchemas.completion) {
    fail("HTTP completion schema is unsupported.", "WASM_HTTP_COMPLETION_SCHEMA_UNSUPPORTED");
  }
  if (!TERMINAL_STATES.has(completion.state)) {
    fail("HTTP completion must be terminal.", "WASM_HTTP_COMPLETION_STATE_INVALID");
  }
  if (completion.state === "succeeded") {
    exactKeys(completion.response, ["statusCode", "headers", "bodyBase64"], "WASM_HTTP_RESPONSE_INVALID");
    safeInteger(completion.response.statusCode, 100, 599, "WASM_HTTP_RESPONSE_INVALID");
    const response = Object.freeze({
      statusCode: completion.response.statusCode,
      headers: validateHeaders(completion.response.headers, "WASM_HTTP_RESPONSE_HEADERS_INVALID"),
      bodyBase64: validateBodyBase64(completion.response.bodyBase64, "WASM_HTTP_RESPONSE_BODY_INVALID"),
    });
    if (completion.failure !== null) fail("Successful HTTP completion cannot contain failure data.", "WASM_HTTP_COMPLETION_INVALID");
    return Object.freeze({ schema: completion.schema, state: completion.state, response, failure: null });
  }
  if (completion.response !== null) fail("Failed HTTP completion cannot contain a response.", "WASM_HTTP_COMPLETION_INVALID");
  exactKeys(completion.failure, ["code", "retryable"], "WASM_HTTP_FAILURE_INVALID");
  if (typeof completion.failure.code !== "string" || !FAILURE_CODE_PATTERN.test(completion.failure.code)) {
    fail("HTTP failure code is invalid.", "WASM_HTTP_FAILURE_INVALID");
  }
  if (typeof completion.failure.retryable !== "boolean") {
    fail("HTTP failure retryability is invalid.", "WASM_HTTP_FAILURE_INVALID");
  }
  return Object.freeze({
    schema: completion.schema,
    state: completion.state,
    response: null,
    failure: Object.freeze({ ...completion.failure }),
  });
}

function canonicalize(value) {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (value && typeof value === "object") {
    return Object.fromEntries(
      Object.keys(value).sort().map((key) => [key, canonicalize(value[key])]),
    );
  }
  return value;
}

function digest(value) {
  return `sha256:${createHash("sha256").update(JSON.stringify(canonicalize(value))).digest("hex")}`;
}

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function emptyMetrics() {
  return {
    submitted: 0,
    admitted: 0,
    coldStarts: 0,
    warmStarts: 0,
    succeeded: 0,
    failed: 0,
    timedOut: 0,
    cancelled: 0,
    scaleToZero: 0,
    ambiguousRecoveries: 0,
  };
}

function emptyState(now) {
  return {
    schema: wasmHttpFunctionSchemas.state,
    revision: 0,
    updatedAt: new Date(now).toISOString(),
    functions: [],
    deletedFunctions: [],
    pools: [],
    invocations: [],
    requestIndex: [],
    idempotencyIndex: [],
  };
}

function deletionFor(state, functionId) {
  return state.deletedFunctions.find((entry) => entry.functionId === functionId) ?? null;
}

function maybeFinalizeDeletion(state, functionId, at) {
  const deletion = deletionFor(state, functionId);
  if (!deletion || deletion.state !== "draining") return deletion;
  const pool = state.pools.find((entry) => entry.functionId === functionId);
  if (!pool) fail("Draining HTTP function is missing its pool.", "WASM_HTTP_STATE_INVALID");
  if (pool.runningInvocationIds.length > 0 || pool.ambiguousInvocationIds.length > 0) {
    pool.admissionBlockedReason = "delete-draining";
    return deletion;
  }
  state.functions = state.functions.filter((entry) => entry.definition.functionId !== functionId);
  state.pools = state.pools.filter((entry) => entry.functionId !== functionId);
  deletion.state = "deleted";
  deletion.deletedAt = at;
  return deletion;
}

function poolFor(definition) {
  return {
    schema: wasmHttpFunctionSchemas.pool,
    functionId: definition.functionId,
    functionRevision: definition.revision,
    maxConcurrency: definition.maxConcurrency,
    idleTtlMs: definition.idleTtlMs,
    status: "zero",
    queuedInvocationIds: [],
    runningInvocationIds: [],
    ambiguousInvocationIds: [],
    admissionBlockedReason: null,
    warmSince: null,
    lastUsedAt: null,
    idleExpiresAt: null,
    metrics: emptyMetrics(),
  };
}

function assertUnique(values, code) {
  if (new Set(values).size !== values.length) fail("Persistent state contains duplicate identity.", code);
}

function validateMetrics(metrics) {
  exactKeys(metrics, Object.keys(emptyMetrics()), "WASM_HTTP_STATE_INVALID");
  for (const value of Object.values(metrics)) {
    safeInteger(value, 0, Number.MAX_SAFE_INTEGER, "WASM_HTTP_STATE_INVALID");
  }
}

function validatePersistedState(state) {
  exactKeys(state, [
    "schema",
    "revision",
    "updatedAt",
    "functions",
    "deletedFunctions",
    "pools",
    "invocations",
    "requestIndex",
    "idempotencyIndex",
  ], "WASM_HTTP_STATE_INVALID");
  if (state.schema !== wasmHttpFunctionSchemas.state) fail("HTTP state schema is unsupported.", "WASM_HTTP_STATE_SCHEMA_UNSUPPORTED");
  safeInteger(state.revision, 0, Number.MAX_SAFE_INTEGER, "WASM_HTTP_STATE_INVALID");
  timestamp(state.updatedAt, "WASM_HTTP_STATE_INVALID");
  if (
    !Array.isArray(state.functions) ||
    !Array.isArray(state.deletedFunctions) ||
    !Array.isArray(state.pools) ||
    !Array.isArray(state.invocations) ||
    !Array.isArray(state.requestIndex) ||
    !Array.isArray(state.idempotencyIndex) ||
    state.functions.length > wasmHttpFunctionLimits.maxFunctions ||
    state.deletedFunctions.length > wasmHttpFunctionLimits.maxDeletedFunctions ||
    state.invocations.length > wasmHttpFunctionLimits.maxInvocations
  ) {
    fail("HTTP state collection bounds are invalid.", "WASM_HTTP_STATE_INVALID");
  }

  const functions = new Map();
  for (const record of state.functions) {
    exactKeys(record, ["definition", "registeredAt"], "WASM_HTTP_STATE_INVALID");
    const definition = validateFunction(record.definition);
    timestamp(record.registeredAt, "WASM_HTTP_STATE_INVALID");
    if (functions.has(definition.functionId)) fail("HTTP state contains duplicate functions.", "WASM_HTTP_STATE_INVALID");
    functions.set(definition.functionId, definition);
  }

  const deletions = new Map();
  for (const tombstone of state.deletedFunctions) {
    exactKeys(tombstone, [
      "schema",
      "functionId",
      "functionRevision",
      "definitionDigest",
      "requestedAt",
      "deletedAt",
      "reason",
      "state",
    ], "WASM_HTTP_STATE_INVALID");
    if (
      tombstone.schema !== wasmHttpFunctionSchemas.tombstone ||
      typeof tombstone.functionId !== "string" ||
      !FUNCTION_ID_PATTERN.test(tombstone.functionId) ||
      typeof tombstone.definitionDigest !== "string" ||
      !DIGEST_PATTERN.test(tombstone.definitionDigest) ||
      tombstone.reason !== "control-plane-delete" ||
      !["draining", "deleted"].includes(tombstone.state)
    ) {
      fail("HTTP function deletion tombstone is invalid.", "WASM_HTTP_STATE_INVALID");
    }
    safeInteger(tombstone.functionRevision, 1, Number.MAX_SAFE_INTEGER, "WASM_HTTP_STATE_INVALID");
    timestamp(tombstone.requestedAt, "WASM_HTTP_STATE_INVALID");
    if (tombstone.state === "deleted") {
      if (tombstone.deletedAt === null) fail("Deleted HTTP function lacks its terminal timestamp.", "WASM_HTTP_STATE_INVALID");
      timestamp(tombstone.deletedAt, "WASM_HTTP_STATE_INVALID");
      if (functions.has(tombstone.functionId)) fail("Deleted HTTP function remains live.", "WASM_HTTP_STATE_INVALID");
    } else if (tombstone.deletedAt !== null || !functions.has(tombstone.functionId)) {
      fail("Draining HTTP function tombstone is inconsistent.", "WASM_HTTP_STATE_INVALID");
    }
    if (deletions.has(tombstone.functionId)) fail("HTTP state contains duplicate deletion tombstones.", "WASM_HTTP_STATE_INVALID");
    deletions.set(tombstone.functionId, tombstone);
  }

  const invocations = new Map();
  for (const invocation of state.invocations) {
    exactKeys(invocation, [
      "schema",
      "invocationId",
      "functionId",
      "functionRevision",
      "request",
      "requestDigest",
      "state",
      "queuedAt",
      "startedAt",
      "finishedAt",
      "attempt",
      "coldStart",
      "completionAmbiguous",
      "recovery",
      "response",
      "failure",
    ], "WASM_HTTP_STATE_INVALID");
    if (
      invocation.schema !== wasmHttpFunctionSchemas.invocation ||
      typeof invocation.invocationId !== "string" ||
      !REQUEST_ID_PATTERN.test(invocation.invocationId) ||
      !ALL_STATES.has(invocation.state)
    ) {
      fail("HTTP invocation state is invalid.", "WASM_HTTP_STATE_INVALID");
    }
    const definition = functions.get(invocation.functionId);
    const deleted = deletions.get(invocation.functionId);
    if (
      (!definition && !deleted) ||
      invocation.functionRevision !== (definition?.revision ?? deleted?.functionRevision)
    ) {
      fail("HTTP invocation function identity is invalid.", "WASM_HTTP_STATE_INVALID");
    }
    const request = validateRequest(invocation.request, 0, { enforceCurrentDeadline: false });
    if (
      (definition && selectWasmHttpFunction([{ definition }], request) === null) ||
      invocation.requestDigest !== digest(request)
    ) {
      fail("HTTP invocation request identity is invalid.", "WASM_HTTP_STATE_INVALID");
    }
    const queuedAt = timestamp(invocation.queuedAt, "WASM_HTTP_STATE_INVALID");
    const deadlineAt = timestamp(invocation.request.deadlineAt, "WASM_HTTP_STATE_INVALID");
    if (deadlineAt <= queuedAt || deadlineAt - queuedAt > wasmHttpFunctionLimits.maxDeadlineMs) {
      fail("HTTP invocation deadline and queue time are inconsistent.", "WASM_HTTP_STATE_INVALID");
    }
    const startedAt = invocation.startedAt === null
      ? null
      : timestamp(invocation.startedAt, "WASM_HTTP_STATE_INVALID");
    const finishedAt = invocation.finishedAt === null
      ? null
      : timestamp(invocation.finishedAt, "WASM_HTTP_STATE_INVALID");
    safeInteger(invocation.attempt, 0, Number.MAX_SAFE_INTEGER, "WASM_HTTP_STATE_INVALID");
    if (![true, false, null].includes(invocation.coldStart) || typeof invocation.completionAmbiguous !== "boolean") {
      fail("HTTP invocation execution metadata is invalid.", "WASM_HTTP_STATE_INVALID");
    }
    if (invocation.recovery !== null) {
      exactKeys(invocation.recovery, ["reason", "detectedAt"], "WASM_HTTP_STATE_INVALID");
      if (!["owner-restart-running-state-ambiguous", "invoker-result-ambiguous"].includes(invocation.recovery.reason)) {
        fail("HTTP invocation recovery reason is invalid.", "WASM_HTTP_STATE_INVALID");
      }
      timestamp(invocation.recovery.detectedAt, "WASM_HTTP_STATE_INVALID");
    }
    if (
      (invocation.state === "queued" &&
        (startedAt !== null || finishedAt !== null || invocation.attempt !== 0 ||
          invocation.coldStart !== null || invocation.completionAmbiguous || invocation.recovery !== null)) ||
      (invocation.state === "running" &&
        (startedAt === null || finishedAt !== null || invocation.attempt < 1 ||
          typeof invocation.coldStart !== "boolean" ||
          invocation.completionAmbiguous !== (invocation.recovery !== null))) ||
      (TERMINAL_STATES.has(invocation.state) &&
        (finishedAt === null || invocation.completionAmbiguous)) ||
      (startedAt !== null && startedAt < queuedAt) ||
      (finishedAt !== null && finishedAt < (startedAt ?? queuedAt))
    ) {
      fail("HTTP invocation timestamps do not match its state.", "WASM_HTTP_STATE_INVALID");
    }
    if (invocation.state === "succeeded") {
      validateCompletion({
        schema: wasmHttpFunctionSchemas.completion,
        state: "succeeded",
        response: invocation.response,
        failure: null,
      });
      if (invocation.failure !== null) fail("Successful invocation has failure data.", "WASM_HTTP_STATE_INVALID");
    } else if (TERMINAL_STATES.has(invocation.state)) {
      validateCompletion({
        schema: wasmHttpFunctionSchemas.completion,
        state: invocation.state,
        response: null,
        failure: invocation.failure,
      });
    } else if (invocation.response !== null || invocation.failure !== null) {
      fail("Non-terminal invocation contains completion data.", "WASM_HTTP_STATE_INVALID");
    }
    if (invocations.has(invocation.invocationId)) fail("HTTP state contains duplicate invocations.", "WASM_HTTP_STATE_INVALID");
    invocations.set(invocation.invocationId, invocation);
  }

  const pools = new Map();
  for (const pool of state.pools) {
    exactKeys(pool, [
      "schema",
      "functionId",
      "functionRevision",
      "maxConcurrency",
      "idleTtlMs",
      "status",
      "queuedInvocationIds",
      "runningInvocationIds",
      "ambiguousInvocationIds",
      "admissionBlockedReason",
      "warmSince",
      "lastUsedAt",
      "idleExpiresAt",
      "metrics",
    ], "WASM_HTTP_STATE_INVALID");
    const definition = functions.get(pool.functionId);
    if (
      pool.schema !== wasmHttpFunctionSchemas.pool ||
      !definition ||
      pool.functionRevision !== definition.revision ||
      pool.maxConcurrency !== definition.maxConcurrency ||
      pool.idleTtlMs !== definition.idleTtlMs ||
      !["zero", "warm"].includes(pool.status) ||
      !Array.isArray(pool.queuedInvocationIds) ||
      !Array.isArray(pool.runningInvocationIds) ||
      !Array.isArray(pool.ambiguousInvocationIds) ||
      pool.runningInvocationIds.length > pool.maxConcurrency
    ) {
      fail("HTTP pool state is invalid.", "WASM_HTTP_STATE_INVALID");
    }
    assertUnique(pool.queuedInvocationIds, "WASM_HTTP_STATE_INVALID");
    assertUnique(pool.runningInvocationIds, "WASM_HTTP_STATE_INVALID");
    assertUnique(pool.ambiguousInvocationIds, "WASM_HTTP_STATE_INVALID");
    for (const id of pool.queuedInvocationIds) {
      if (invocations.get(id)?.state !== "queued") fail("HTTP pool queue index is invalid.", "WASM_HTTP_STATE_INVALID");
    }
    for (const id of pool.runningInvocationIds) {
      if (invocations.get(id)?.state !== "running") fail("HTTP pool running index is invalid.", "WASM_HTTP_STATE_INVALID");
    }
    for (const id of pool.ambiguousInvocationIds) {
      const invocation = invocations.get(id);
      if (invocation?.state !== "running" || invocation.completionAmbiguous !== true) {
        fail("HTTP pool ambiguity index is invalid.", "WASM_HTTP_STATE_INVALID");
      }
    }
    const deletion = deletions.get(pool.functionId);
    if (
      (deletion?.state === "draining" && pool.admissionBlockedReason !== "delete-draining") ||
      (!deletion && (pool.ambiguousInvocationIds.length > 0) !==
        (["ambiguous-running-after-owner-restart", "ambiguous-invoker-result"].includes(pool.admissionBlockedReason)))
    ) {
      fail("HTTP pool admission fence is invalid.", "WASM_HTTP_STATE_INVALID");
    }
    for (const value of [pool.warmSince, pool.lastUsedAt, pool.idleExpiresAt]) {
      if (value !== null) timestamp(value, "WASM_HTTP_STATE_INVALID");
    }
    if (
      (pool.status === "zero" &&
        (pool.runningInvocationIds.length !== 0 || pool.warmSince !== null || pool.idleExpiresAt !== null)) ||
      (pool.status === "warm" && pool.warmSince === null) ||
      (pool.runningInvocationIds.length > 0 && pool.idleExpiresAt !== null)
    ) {
      fail("HTTP pool warmth metadata is inconsistent.", "WASM_HTTP_STATE_INVALID");
    }
    validateMetrics(pool.metrics);
    if (pools.has(pool.functionId)) fail("HTTP state contains duplicate pools.", "WASM_HTTP_STATE_INVALID");
    pools.set(pool.functionId, pool);
  }
  if (pools.size !== functions.size) fail("HTTP function and pool cardinality differs.", "WASM_HTTP_STATE_INVALID");
  for (const invocation of state.invocations) {
    const pool = pools.get(invocation.functionId);
    if (!pool) {
      if (deletions.get(invocation.functionId)?.state !== "deleted" || !TERMINAL_STATES.has(invocation.state)) {
        fail("HTTP invocation has no live pool or terminal deletion tombstone.", "WASM_HTTP_STATE_INVALID");
      }
      continue;
    }
    const queuedMembership = pool.queuedInvocationIds.includes(invocation.invocationId);
    const runningMembership = pool.runningInvocationIds.includes(invocation.invocationId);
    if (
      queuedMembership !== (invocation.state === "queued") ||
      runningMembership !== (invocation.state === "running") ||
      (queuedMembership && runningMembership)
    ) {
      fail("HTTP invocation is missing from or duplicated across pool indexes.", "WASM_HTTP_STATE_INVALID");
    }
  }

  const requestIds = [];
  for (const entry of state.requestIndex) {
    exactKeys(entry, ["requestId", "requestDigest", "invocationId"], "WASM_HTTP_STATE_INVALID");
    const invocation = invocations.get(entry.invocationId);
    if (
      !invocation ||
      entry.requestId !== invocation.request.requestId ||
      entry.requestDigest !== invocation.requestDigest
    ) {
      fail("HTTP request index is invalid.", "WASM_HTTP_STATE_INVALID");
    }
    requestIds.push(entry.requestId);
  }
  assertUnique(requestIds, "WASM_HTTP_STATE_INVALID");
  const idempotencyIds = [];
  for (const entry of state.idempotencyIndex) {
    exactKeys(entry, ["functionId", "idempotencyKey", "requestDigest", "invocationId"], "WASM_HTTP_STATE_INVALID");
    const invocation = invocations.get(entry.invocationId);
    if (
      !invocation ||
      entry.functionId !== invocation.functionId ||
      entry.idempotencyKey !== invocation.request.idempotencyKey ||
      entry.requestDigest !== invocation.requestDigest
    ) {
      fail("HTTP idempotency index is invalid.", "WASM_HTTP_STATE_INVALID");
    }
    idempotencyIds.push(`${entry.functionId}\0${entry.idempotencyKey}`);
  }
  assertUnique(idempotencyIds, "WASM_HTTP_STATE_INVALID");
  if (state.requestIndex.length !== state.invocations.length || state.idempotencyIndex.length !== state.invocations.length) {
    fail("HTTP persistent indexes are incomplete.", "WASM_HTTP_STATE_INVALID");
  }
  return state;
}

function processIsAlive(pid) {
  if (!Number.isSafeInteger(pid) || pid < 1) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    return error.code === "EPERM";
  }
}

function samePath(left, right) {
  const normalize = (value) => process.platform === "win32"
    ? path.normalize(value).toLowerCase()
    : path.normalize(value);
  return normalize(left) === normalize(right);
}

async function readBoundedRegularUtf8(
  filename,
  maximumBytes,
  { pathCode, sizeCode, permissionsCode },
) {
  const before = await lstat(filename);
  if (!before.isFile() || before.isSymbolicLink()) {
    fail("Persistent HTTP path is not a regular non-symlink file.", pathCode);
  }
  if (before.size > maximumBytes) fail("Persistent HTTP file exceeds its byte bound.", sizeCode);
  if (process.platform !== "win32" && (before.mode & 0o077) !== 0) {
    fail("Persistent HTTP file permissions are not owner-only.", permissionsCode);
  }
  const handle = await open(filename, "r");
  try {
    const opened = await handle.stat();
    if (
      !opened.isFile() ||
      opened.dev !== before.dev ||
      opened.ino !== before.ino ||
      opened.size > maximumBytes
    ) {
      fail("Persistent HTTP file identity changed while opening.", pathCode);
    }
    const buffer = Buffer.alloc(maximumBytes + 1);
    let offset = 0;
    while (offset < buffer.length) {
      const result = await handle.read(buffer, offset, buffer.length - offset, offset);
      if (result.bytesRead === 0) break;
      offset += result.bytesRead;
    }
    const after = await handle.stat();
    if (
      offset > maximumBytes ||
      offset !== opened.size ||
      after.size !== opened.size ||
      after.mtimeMs !== opened.mtimeMs ||
      after.ctimeMs !== opened.ctimeMs
    ) {
      fail("Persistent HTTP file changed while reading.", sizeCode);
    }
    try {
      return new TextDecoder("utf-8", { fatal: true }).decode(buffer.subarray(0, offset));
    } catch {
      fail("Persistent HTTP file is not valid UTF-8.", pathCode);
    }
  } finally {
    await handle.close();
  }
}

async function ensureOwnerOnlyDirectory(directory) {
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const metadata = await lstat(directory);
  if (!metadata.isDirectory() || metadata.isSymbolicLink()) {
    fail("HTTP state directory is not a real directory.", "WASM_HTTP_STATE_PATH_UNSAFE");
  }
  const canonical = await realpath(directory);
  if (!samePath(canonical, directory)) {
    fail("HTTP state directory traverses a symbolic link.", "WASM_HTTP_STATE_PATH_UNSAFE");
  }
  await chmod(directory, 0o700);
  const protectedMetadata = await lstat(directory);
  if (process.platform !== "win32" && (protectedMetadata.mode & 0o077) !== 0) {
    fail("HTTP state directory permissions are not owner-only.", "WASM_HTTP_STATE_PERMISSIONS");
  }
}

async function syncDirectory(directory) {
  if (process.platform === "win32") return;
  const handle = await open(directory, "r");
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

function validateLockOwner(owner) {
  exactKeys(owner, ["schema", "pid", "host", "nonce", "createdAt"], "WASM_HTTP_LOCK_INVALID");
  if (
    owner.schema !== wasmHttpFunctionSchemas.writerLock ||
    !Number.isSafeInteger(owner.pid) ||
    owner.pid < 1 ||
    typeof owner.host !== "string" ||
    owner.host.length < 1 ||
    owner.host.length > 255 ||
    typeof owner.nonce !== "string" ||
    !/^[0-9a-f-]{36}$/u.test(owner.nonce)
  ) {
    fail("HTTP writer lock owner is invalid.", "WASM_HTTP_LOCK_INVALID");
  }
  timestamp(owner.createdAt, "WASM_HTTP_LOCK_INVALID");
  return owner;
}

function delay(milliseconds) {
  return new Promise((resolve) => setTimeout(resolve, milliseconds));
}

function markTerminal(invocation, pool, completion, at) {
  invocation.state = completion.state;
  invocation.finishedAt = at;
  invocation.response = completion.response;
  invocation.failure = completion.failure;
  invocation.completionAmbiguous = false;
  pool.runningInvocationIds = pool.runningInvocationIds.filter((id) => id !== invocation.invocationId);
  pool.ambiguousInvocationIds = pool.ambiguousInvocationIds.filter((id) => id !== invocation.invocationId);
  if (pool.ambiguousInvocationIds.length === 0) pool.admissionBlockedReason = null;
  const metric = completion.state === "timed_out" ? "timedOut" : completion.state;
  pool.metrics[metric] += 1;
  pool.lastUsedAt = at;
  if (pool.runningInvocationIds.length === 0) {
    pool.idleExpiresAt = new Date(Date.parse(at) + pool.idleTtlMs).toISOString();
  }
}

/**
 * Durable HTTP Function admission and state only. A separate invoker must execute a dispatch
 * and return an exact completion contract; this module never instantiates a
 * component and does not claim wasi:http support.
 */
export class WasmHttpFunctionStateMachine {
  #operation = Promise.resolve();
  #initializing = null;
  #initialized = false;

  constructor({
    root,
    clock = Date.now,
    idFactory = randomUUID,
    lockTimeoutMs = 5_000,
    lockPollMs = 25,
  } = {}) {
    if (typeof root !== "string" || !path.isAbsolute(root)) {
      fail("HTTP function state root must be absolute.", "WASM_HTTP_STATE_ROOT_INVALID");
    }
    if (typeof clock !== "function" || typeof idFactory !== "function") {
      fail("HTTP function deterministic providers are invalid.", "WASM_HTTP_PROVIDER_INVALID");
    }
    safeInteger(lockTimeoutMs, 1, 120_000, "WASM_HTTP_LOCK_OPTIONS_INVALID");
    safeInteger(lockPollMs, 1, 1_000, "WASM_HTTP_LOCK_OPTIONS_INVALID");
    this.root = path.resolve(root);
    this.storeRoot = path.join(this.root, STORE_DIRECTORY);
    this.statePath = path.join(this.storeRoot, STATE_FILENAME);
    this.lockPath = path.join(this.storeRoot, LOCK_FILENAME);
    this.clock = clock;
    this.idFactory = idFactory;
    this.lockTimeoutMs = lockTimeoutMs;
    this.lockPollMs = lockPollMs;
  }

  async initialize() {
    if (this.#initialized) return this;
    if (this.#initializing) return await this.#initializing;
    this.#initializing = this.#enqueue(async () => {
      await ensureOwnerOnlyDirectory(this.root);
      await ensureOwnerOnlyDirectory(this.storeRoot);
      await this.#withWriterLock(async () => {
        await this.#cleanupCrashArtifacts();
        const metadata = await lstat(this.statePath).catch((error) => {
          if (error.code === "ENOENT") return null;
          throw error;
        });
        if (!metadata) await this.#writeState(emptyState(this.clock()));
        const state = await this.#readState();
        const detectedAt = nowTimestamp(this.clock);
        let recovered = false;
        for (const invocation of state.invocations.filter((entry) => entry.state === "running")) {
          if (invocation.completionAmbiguous) continue;
          const pool = state.pools.find((entry) => entry.functionId === invocation.functionId);
          invocation.completionAmbiguous = true;
          invocation.recovery = {
            reason: "owner-restart-running-state-ambiguous",
            detectedAt,
          };
          if (!pool.ambiguousInvocationIds.includes(invocation.invocationId)) {
            pool.ambiguousInvocationIds.push(invocation.invocationId);
          }
          pool.admissionBlockedReason = deletionFor(state, invocation.functionId)
            ? "delete-draining"
            : "ambiguous-running-after-owner-restart";
          pool.metrics.ambiguousRecoveries += 1;
          recovered = true;
        }
        if (recovered) await this.#commit(state);
      });
      this.#initialized = true;
      return this;
    });
    try {
      return await this.#initializing;
    } finally {
      this.#initializing = null;
    }
  }

  #enqueue(operation) {
    const pending = this.#operation.then(operation, operation);
    this.#operation = pending.catch(() => {});
    return pending;
  }

  async #ensureInitialized() {
    if (!this.#initialized) await this.initialize();
  }

  async #readLockOwner() {
    const metadata = await lstat(this.lockPath).catch((error) => {
      if (error.code === "ENOENT") return null;
      throw error;
    });
    if (!metadata) return null;
    const text = await readBoundedRegularUtf8(this.lockPath, MAX_LOCK_BYTES, {
      pathCode: "WASM_HTTP_LOCK_INVALID",
      sizeCode: "WASM_HTTP_LOCK_INVALID",
      permissionsCode: "WASM_HTTP_LOCK_PERMISSIONS",
    }).catch((error) => {
      // Another valid writer can release the hard-linked lock between this
      // method's lstat and open. Treat only that disappearance as no observed
      // owner; every malformed, replaced, or permission-invalid lock still
      // fails closed.
      if (error.code === "ENOENT") return null;
      throw error;
    });
    if (text === null) return null;
    try {
      return validateLockOwner(JSON.parse(text));
    } catch (error) {
      if (error instanceof WasmHttpFunctionError) throw error;
      fail("HTTP writer lock is corrupt.", "WASM_HTTP_LOCK_INVALID");
    }
  }

  async #reclaimStaleLock() {
    const observed = await this.#readLockOwner();
    if (!observed || observed.host !== os.hostname() || processIsAlive(observed.pid)) return false;
    const confirmed = await this.#readLockOwner();
    if (!confirmed || JSON.stringify(confirmed) !== JSON.stringify(observed)) return false;
    const tombstone = path.join(this.storeRoot, `.writer.lock.reclaimed-${randomUUID()}`);
    try {
      await rename(this.lockPath, tombstone);
    } catch (error) {
      if (["ENOENT", "EEXIST", "EACCES", "EPERM", "EBUSY"].includes(error.code)) return false;
      throw error;
    }
    const moved = JSON.parse(await readBoundedRegularUtf8(tombstone, MAX_LOCK_BYTES, {
      pathCode: "WASM_HTTP_LOCK_INVALID",
      sizeCode: "WASM_HTTP_LOCK_INVALID",
      permissionsCode: "WASM_HTTP_LOCK_PERMISSIONS",
    }));
    if (JSON.stringify(validateLockOwner(moved)) !== JSON.stringify(observed)) {
      fail("HTTP writer lock changed during stale reclamation.", "WASM_HTTP_LOCK_OWNERSHIP_LOST");
    }
    await rm(tombstone, { force: true });
    await syncDirectory(this.storeRoot);
    return true;
  }

  async #acquireWriterLock() {
    const deadline = Date.now() + this.lockTimeoutMs;
    while (true) {
      const nonce = randomUUID();
      const candidate = path.join(
        this.storeRoot,
        `.writer.lock.candidate-${process.pid}-${nonce}`,
      );
      let handle = null;
      try {
        handle = await open(candidate, "wx", 0o600);
        await handle.writeFile(`${JSON.stringify({
          schema: wasmHttpFunctionSchemas.writerLock,
          pid: process.pid,
          host: os.hostname(),
          nonce,
          createdAt: new Date().toISOString(),
        })}\n`, "utf8");
        await handle.sync();
        await handle.close();
        handle = null;
        await link(candidate, this.lockPath);
        await unlink(candidate);
        await syncDirectory(this.storeRoot);
        return { pid: process.pid, nonce };
      } catch (error) {
        if (handle) await handle.close().catch(() => {});
        await rm(candidate, { force: true }).catch(() => {});
        if (!["EEXIST", "EACCES", "EPERM", "EBUSY"].includes(error.code)) throw error;
      }
      if (await this.#reclaimStaleLock()) continue;
      if (Date.now() >= deadline) {
        const owner = await this.#readLockOwner();
        fail("Timed out waiting for the HTTP state writer lock.", "WASM_HTTP_LOCK_TIMEOUT", {
          timeoutMs: this.lockTimeoutMs,
          ownerPid: owner?.pid ?? null,
          ownerHost: owner?.host ?? null,
        });
      }
      await delay(Math.min(this.lockPollMs, Math.max(1, deadline - Date.now())));
    }
  }

  async #releaseWriterLock(owner) {
    const current = await this.#readLockOwner();
    if (!current || current.pid !== owner.pid || current.nonce !== owner.nonce) {
      fail("HTTP writer lock ownership was lost.", "WASM_HTTP_LOCK_OWNERSHIP_LOST");
    }
    await unlink(this.lockPath);
    await syncDirectory(this.storeRoot);
  }

  async #withWriterLock(callback) {
    const owner = await this.#acquireWriterLock();
    let callbackError = null;
    try {
      return await callback();
    } catch (error) {
      callbackError = error;
      throw error;
    } finally {
      try {
        await this.#releaseWriterLock(owner);
      } catch (error) {
        if (!callbackError) throw error;
      }
    }
  }

  async #cleanupCrashArtifacts() {
    const entries = (await readdir(this.storeRoot, { withFileTypes: true }))
      .sort((left, right) => left.name.localeCompare(right.name));
    let removed = 0;
    for (const entry of entries) {
      if (removed >= MAX_CRASH_ARTIFACTS) break;
      const target = path.join(this.storeRoot, entry.name);
      if (entry.isFile() && (STATE_TEMP_PATTERN.test(entry.name) || LOCK_RECLAIM_PATTERN.test(entry.name))) {
        await rm(target, { force: true });
        removed += 1;
        continue;
      }
      const candidate = entry.isFile() ? LOCK_CANDIDATE_PATTERN.exec(entry.name) : null;
      if (!candidate || processIsAlive(Number(candidate[1]))) continue;
      await rm(target, { force: true });
      removed += 1;
    }
  }

  async #readState() {
    await lstat(this.statePath).catch((error) => {
      if (error.code === "ENOENT") fail("HTTP state file is missing.", "WASM_HTTP_STATE_MISSING");
      throw error;
    });
    let parsed;
    try {
      parsed = JSON.parse(await readBoundedRegularUtf8(
        this.statePath,
        wasmHttpFunctionLimits.maxStateBytes,
        {
          pathCode: "WASM_HTTP_STATE_PATH_UNSAFE",
          sizeCode: "WASM_HTTP_STATE_TOO_LARGE",
          permissionsCode: "WASM_HTTP_STATE_PERMISSIONS",
        },
      ));
      // v1 state files written before function deletion was introduced are
      // upgraded in memory and become durable on the next committed mutation.
      if (parsed?.schema === wasmHttpFunctionSchemas.state && !("deletedFunctions" in parsed)) {
        parsed.deletedFunctions = [];
      }
    } catch (error) {
      if (error instanceof WasmHttpFunctionError) throw error;
      fail("HTTP state file is corrupt.", "WASM_HTTP_STATE_CORRUPT", { cause: error.code ?? "INVALID_JSON" });
    }
    return validatePersistedState(parsed);
  }

  async #writeState(state) {
    validatePersistedState(state);
    const contents = `${JSON.stringify(state, null, 2)}\n`;
    if (Buffer.byteLength(contents, "utf8") > wasmHttpFunctionLimits.maxStateBytes) {
      fail("HTTP state exceeds its byte bound.", "WASM_HTTP_STATE_TOO_LARGE");
    }
    const temporary = path.join(this.storeRoot, `.state-${randomUUID()}.tmp`);
    let handle = null;
    try {
      handle = await open(temporary, "wx", 0o600);
      await handle.writeFile(contents, "utf8");
      await handle.sync();
      await handle.close();
      handle = null;
      await rename(temporary, this.statePath);
      await chmod(this.statePath, 0o600);
      await syncDirectory(this.storeRoot);
    } catch (error) {
      if (handle) await handle.close().catch(() => {});
      await rm(temporary, { force: true }).catch(() => {});
      throw error;
    }
  }

  async #commit(state) {
    state.revision += 1;
    state.updatedAt = nowTimestamp(this.clock);
    await this.#writeState(state);
  }

  async #mutation(callback) {
    await this.#ensureInitialized();
    return await this.#enqueue(async () => await this.#withWriterLock(async () => {
      const state = await this.#readState();
      const result = await callback(state);
      if (result.changed) await this.#commit(state);
      return clone(result.value);
    }));
  }

  async snapshot() {
    await this.#ensureInitialized();
    return await this.#enqueue(async () => clone(await this.#readState()));
  }

  async registerFunction(definitionInput) {
    const definition = validateFunction(definitionInput);
    return await this.#mutation(async (state) => {
      if (deletionFor(state, definition.functionId)) {
        fail("Deleted or draining HTTP function identity cannot be reapplied.", "WASM_HTTP_FUNCTION_DELETING");
      }
      const routeConflict = state.functions.find(
        (entry) => entry.definition.route.host === definition.route.host &&
          entry.definition.route.pathPrefix === definition.route.pathPrefix &&
          entry.definition.route.methods.some((method) => definition.route.methods.includes(method)) &&
          entry.definition.functionId !== definition.functionId,
      );
      if (routeConflict) fail("HTTP route and method already belong to another function.", "WASM_HTTP_ROUTE_CONFLICT");
      const existing = state.functions.find((entry) => entry.definition.functionId === definition.functionId);
      if (existing) {
        if (digest(existing.definition) !== digest(definition)) {
          fail("HTTP function identity already has a different definition.", "WASM_HTTP_FUNCTION_CONFLICT");
        }
        return { changed: false, value: existing };
      }
      if (state.functions.length >= wasmHttpFunctionLimits.maxFunctions) {
        fail("HTTP function registry is full.", "WASM_HTTP_FUNCTION_LIMIT");
      }
      const record = { definition: clone(definition), registeredAt: nowTimestamp(this.clock) };
      state.functions.push(record);
      state.pools.push(poolFor(definition));
      return { changed: true, value: record };
    });
  }

  async submit(requestInput) {
    const request = validateRequest(requestInput, this.clock());
    return await this.#mutation(async (state) => {
      const selectedFunction = selectWasmHttpFunction(state.functions, request);
      if (!selectedFunction) fail("No HTTP function matches host, path prefix, and method.", "WASM_HTTP_ROUTE_NOT_FOUND");
      if (deletionFor(state, selectedFunction.definition.functionId)) {
        fail("HTTP function is draining for deletion.", "WASM_HTTP_FUNCTION_DELETING");
      }
      if (Date.parse(request.deadlineAt) - this.clock() > selectedFunction.definition.limits.timeoutMs) {
        fail("HTTP request deadline exceeds the function timeout.", "WASM_HTTP_FUNCTION_DEADLINE_EXCEEDED");
      }
      if (Buffer.from(request.bodyBase64, "base64").length > selectedFunction.definition.limits.requestBytes) {
        fail("HTTP request body exceeds the function byte limit.", "WASM_HTTP_FUNCTION_REQUEST_TOO_LARGE");
      }
      const requestDigest = digest(request);
      const requestReplay = state.requestIndex.find((entry) => entry.requestId === request.requestId);
      if (requestReplay) {
        if (requestReplay.requestDigest !== requestDigest) {
          fail("HTTP request identity was reused with different content.", "WASM_HTTP_REQUEST_ID_CONFLICT");
        }
        return {
          changed: false,
          value: { replayed: true, invocation: state.invocations.find((entry) => entry.invocationId === requestReplay.invocationId) },
        };
      }
      const idempotencyReplay = state.idempotencyIndex.find(
        (entry) => entry.functionId === selectedFunction.definition.functionId &&
          entry.idempotencyKey === request.idempotencyKey,
      );
      if (idempotencyReplay) {
        if (idempotencyReplay.requestDigest !== requestDigest) {
          fail("HTTP idempotency key was reused with different request identity.", "WASM_HTTP_IDEMPOTENCY_CONFLICT");
        }
        return {
          changed: false,
          value: { replayed: true, invocation: state.invocations.find((entry) => entry.invocationId === idempotencyReplay.invocationId) },
        };
      }
      if (state.invocations.length >= wasmHttpFunctionLimits.maxInvocations) {
        fail("HTTP invocation store is full.", "WASM_HTTP_INVOCATION_LIMIT");
      }
      const invocationId = this.idFactory();
      if (typeof invocationId !== "string" || !REQUEST_ID_PATTERN.test(invocationId) || state.invocations.some((entry) => entry.invocationId === invocationId)) {
        fail("HTTP invocation identity provider returned an invalid or duplicate identity.", "WASM_HTTP_INVOCATION_ID_INVALID");
      }
      const invocation = {
        schema: wasmHttpFunctionSchemas.invocation,
        invocationId,
        functionId: selectedFunction.definition.functionId,
        functionRevision: selectedFunction.definition.revision,
        request: clone(request),
        requestDigest,
        state: "queued",
        queuedAt: nowTimestamp(this.clock),
        startedAt: null,
        finishedAt: null,
        attempt: 0,
        coldStart: null,
        completionAmbiguous: false,
        recovery: null,
        response: null,
        failure: null,
      };
      const pool = state.pools.find((entry) => entry.functionId === invocation.functionId);
      pool.queuedInvocationIds.push(invocationId);
      pool.metrics.submitted += 1;
      state.invocations.push(invocation);
      state.requestIndex.push({ requestId: request.requestId, requestDigest, invocationId });
      state.idempotencyIndex.push({
        functionId: invocation.functionId,
        idempotencyKey: request.idempotencyKey,
        requestDigest,
        invocationId,
      });
      return { changed: true, value: { replayed: false, invocation } };
    });
  }

  async admit(functionId) {
    if (typeof functionId !== "string" || !FUNCTION_ID_PATTERN.test(functionId)) {
      fail("HTTP function identity is invalid.", "WASM_HTTP_FUNCTION_ID_INVALID");
    }
    return await this.#mutation(async (state) => {
      const functionRecord = state.functions.find((entry) => entry.definition.functionId === functionId);
      const pool = state.pools.find((entry) => entry.functionId === functionId);
      if (!functionRecord || !pool) fail("HTTP function is not registered.", "WASM_HTTP_FUNCTION_NOT_FOUND");
      if (pool.admissionBlockedReason !== null) return { changed: false, value: [] };
      const dispatches = [];
      let changed = false;
      const now = this.clock();
      while (pool.runningInvocationIds.length < pool.maxConcurrency && pool.queuedInvocationIds.length > 0) {
        const invocationId = pool.queuedInvocationIds.shift();
        const invocation = state.invocations.find((entry) => entry.invocationId === invocationId);
        if (!invocation || invocation.state !== "queued") fail("HTTP queue index changed unexpectedly.", "WASM_HTTP_STATE_INVALID");
        changed = true;
        if (Date.parse(invocation.request.deadlineAt) <= now) {
          invocation.state = "timed_out";
          invocation.finishedAt = new Date(now).toISOString();
          invocation.failure = { code: "DEADLINE_EXPIRED_IN_QUEUE", retryable: true };
          pool.metrics.timedOut += 1;
          continue;
        }
        const coldStart = pool.status === "zero";
        const at = new Date(now).toISOString();
        invocation.state = "running";
        invocation.startedAt = at;
        invocation.attempt += 1;
        invocation.coldStart = coldStart;
        pool.runningInvocationIds.push(invocation.invocationId);
        pool.status = "warm";
        pool.warmSince ??= at;
        pool.lastUsedAt = at;
        pool.idleExpiresAt = null;
        pool.metrics.admitted += 1;
        pool.metrics[coldStart ? "coldStarts" : "warmStarts"] += 1;
        dispatches.push({
          schema: wasmHttpFunctionSchemas.dispatch,
          invocationId: invocation.invocationId,
          requestDigest: invocation.requestDigest,
          deadlineAt: invocation.request.deadlineAt,
          coldStart,
          function: clone(functionRecord.definition),
          request: clone(invocation.request),
        });
      }
      return { changed, value: dispatches };
    });
  }

  async complete(invocationId, completionInput) {
    const completion = validateCompletion(completionInput);
    return await this.#mutation(async (state) => {
      const invocation = state.invocations.find((entry) => entry.invocationId === invocationId);
      if (!invocation) fail("HTTP invocation was not found.", "WASM_HTTP_INVOCATION_NOT_FOUND");
      if (invocation.state !== "running") fail("HTTP invocation transition is illegal.", "WASM_HTTP_TRANSITION_INVALID");
      if (invocation.completionAmbiguous) {
        fail("Ambiguous recovered invocation requires explicit resolution.", "WASM_HTTP_AMBIGUOUS_RESOLUTION_REQUIRED");
      }
      const pool = state.pools.find((entry) => entry.functionId === invocation.functionId);
      const at = nowTimestamp(this.clock);
      markTerminal(invocation, pool, completion, at);
      maybeFinalizeDeletion(state, invocation.functionId, at);
      return { changed: true, value: invocation };
    });
  }

  async markAmbiguous(invocationId) {
    return await this.#mutation(async (state) => {
      const invocation = state.invocations.find((entry) => entry.invocationId === invocationId);
      if (!invocation) fail("HTTP invocation was not found.", "WASM_HTTP_INVOCATION_NOT_FOUND");
      if (invocation.state !== "running" || invocation.completionAmbiguous) {
        fail("Only a confirmed running invocation can become ambiguous.", "WASM_HTTP_TRANSITION_INVALID");
      }
      const at = nowTimestamp(this.clock);
      const pool = state.pools.find((entry) => entry.functionId === invocation.functionId);
      invocation.completionAmbiguous = true;
      invocation.recovery = { reason: "invoker-result-ambiguous", detectedAt: at };
      pool.ambiguousInvocationIds.push(invocationId);
      pool.admissionBlockedReason = deletionFor(state, invocation.functionId)
        ? "delete-draining"
        : "ambiguous-invoker-result";
      pool.metrics.ambiguousRecoveries += 1;
      return { changed: true, value: invocation };
    });
  }

  async cancelQueued(invocationId) {
    return await this.#mutation(async (state) => {
      const invocation = state.invocations.find((entry) => entry.invocationId === invocationId);
      if (!invocation) fail("HTTP invocation was not found.", "WASM_HTTP_INVOCATION_NOT_FOUND");
      if (invocation.state !== "queued") fail("Only a queued invocation can be locally cancelled.", "WASM_HTTP_TRANSITION_INVALID");
      const pool = state.pools.find((entry) => entry.functionId === invocation.functionId);
      pool.queuedInvocationIds = pool.queuedInvocationIds.filter((id) => id !== invocationId);
      invocation.state = "cancelled";
      invocation.finishedAt = nowTimestamp(this.clock);
      invocation.failure = { code: "CANCELLED_BEFORE_DISPATCH", retryable: false };
      pool.metrics.cancelled += 1;
      return { changed: true, value: invocation };
    });
  }

  async resolveAmbiguous(invocationId, completionInput) {
    const completion = validateCompletion(completionInput);
    return await this.#mutation(async (state) => {
      const invocation = state.invocations.find((entry) => entry.invocationId === invocationId);
      if (!invocation) fail("HTTP invocation was not found.", "WASM_HTTP_INVOCATION_NOT_FOUND");
      if (invocation.state !== "running" || invocation.completionAmbiguous !== true) {
        fail("HTTP invocation is not an ambiguous recovered execution.", "WASM_HTTP_AMBIGUOUS_RESOLUTION_INVALID");
      }
      const pool = state.pools.find((entry) => entry.functionId === invocation.functionId);
      const at = nowTimestamp(this.clock);
      markTerminal(invocation, pool, completion, at);
      maybeFinalizeDeletion(state, invocation.functionId, at);
      return { changed: true, value: invocation };
    });
  }

  async sweep() {
    return await this.#mutation(async (state) => {
      const now = this.clock();
      const at = new Date(now).toISOString();
      const timedOut = [];
      const scaledToZero = [];
      let changed = false;
      for (const pool of state.pools) {
        const retained = [];
        for (const invocationId of pool.queuedInvocationIds) {
          const invocation = state.invocations.find((entry) => entry.invocationId === invocationId);
          if (invocation && invocation.state === "queued" && Date.parse(invocation.request.deadlineAt) <= now) {
            invocation.state = "timed_out";
            invocation.finishedAt = at;
            invocation.failure = { code: "DEADLINE_EXPIRED_IN_QUEUE", retryable: true };
            pool.metrics.timedOut += 1;
            timedOut.push(invocationId);
            changed = true;
          } else {
            retained.push(invocationId);
          }
        }
        pool.queuedInvocationIds = retained;
        if (
          pool.status === "warm" &&
          pool.runningInvocationIds.length === 0 &&
          pool.queuedInvocationIds.length === 0 &&
          pool.ambiguousInvocationIds.length === 0 &&
          pool.idleExpiresAt !== null &&
          Date.parse(pool.idleExpiresAt) <= now
        ) {
          pool.status = "zero";
          pool.warmSince = null;
          pool.idleExpiresAt = null;
          pool.metrics.scaleToZero += 1;
          scaledToZero.push(pool.functionId);
          changed = true;
        }
      }
      for (const deletion of state.deletedFunctions.filter((entry) => entry.state === "draining")) {
        const before = deletion.state;
        maybeFinalizeDeletion(state, deletion.functionId, at);
        if (before !== deletion.state) changed = true;
      }
      return { changed, value: { timedOut, scaledToZero } };
    });
  }

  async inspectFunction(functionId) {
    if (typeof functionId !== "string" || !FUNCTION_ID_PATTERN.test(functionId)) {
      fail("HTTP function identity is invalid.", "WASM_HTTP_FUNCTION_ID_INVALID");
    }
    const state = await this.snapshot();
    const deletion = deletionFor(state, functionId);
    if (deletion) return { lifecycle: deletion.state, tombstone: deletion, function: null, pool: state.pools.find((entry) => entry.functionId === functionId) ?? null };
    const functionRecord = state.functions.find((entry) => entry.definition.functionId === functionId);
    if (!functionRecord) return null;
    return {
      lifecycle: "active",
      tombstone: null,
      function: functionRecord,
      pool: state.pools.find((entry) => entry.functionId === functionId),
    };
  }

  async deleteFunction(functionId) {
    if (typeof functionId !== "string" || !FUNCTION_ID_PATTERN.test(functionId)) {
      fail("HTTP function identity is invalid.", "WASM_HTTP_FUNCTION_ID_INVALID");
    }
    return await this.#mutation(async (state) => {
      const existing = deletionFor(state, functionId);
      if (existing) return { changed: false, value: existing };
      const functionRecord = state.functions.find((entry) => entry.definition.functionId === functionId);
      const pool = state.pools.find((entry) => entry.functionId === functionId);
      if (!functionRecord || !pool) fail("HTTP function is not registered.", "WASM_HTTP_FUNCTION_NOT_FOUND");
      if (state.deletedFunctions.length >= wasmHttpFunctionLimits.maxDeletedFunctions) {
        fail("HTTP function deletion tombstone store is full.", "WASM_HTTP_TOMBSTONE_LIMIT");
      }
      const at = nowTimestamp(this.clock);
      for (const invocationId of [...pool.queuedInvocationIds]) {
        const invocation = state.invocations.find((entry) => entry.invocationId === invocationId);
        if (!invocation || invocation.state !== "queued") fail("HTTP queue index changed unexpectedly.", "WASM_HTTP_STATE_INVALID");
        invocation.state = "cancelled";
        invocation.finishedAt = at;
        invocation.failure = { code: "CANCELLED_FOR_FUNCTION_DELETE", retryable: false };
        pool.metrics.cancelled += 1;
      }
      pool.queuedInvocationIds = [];
      pool.admissionBlockedReason = "delete-draining";
      const tombstone = {
        schema: wasmHttpFunctionSchemas.tombstone,
        functionId,
        functionRevision: functionRecord.definition.revision,
        definitionDigest: digest(functionRecord.definition),
        requestedAt: at,
        deletedAt: null,
        reason: "control-plane-delete",
        state: "draining",
      };
      state.deletedFunctions.push(tombstone);
      maybeFinalizeDeletion(state, functionId, at);
      return { changed: true, value: tombstone };
    });
  }
}

export function assertWasmHttpFunctionInvoker(invoker) {
  if (
    !invoker ||
    typeof invoker !== "object" ||
    invoker.schema !== wasmHttpFunctionSchemas.invoker ||
    typeof invoker.invoke !== "function" ||
    typeof invoker.cancel !== "function"
  ) {
    fail("HTTP invoker does not implement the exact boundary contract.", "WASM_HTTP_INVOKER_INVALID");
  }
  return invoker;
}
