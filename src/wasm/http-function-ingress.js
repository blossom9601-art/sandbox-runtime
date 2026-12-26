import { createHash, randomUUID } from "node:crypto";
import { lstat, open } from "node:fs/promises";
import { createServer } from "node:https";
import { isIP } from "node:net";
import path from "node:path";
import { SandboxError } from "../errors.js";
import { wasmHttpGatewaySchemas } from "./http-function-gateway.js";
import { wasmHttpFunctionLimits } from "./http-function-state-store.js";

export const wasmHttpIngressSchemas = Object.freeze({
  policy: "sandbox.wasm.http-ingress-policy/v1",
  audit: "sandbox.wasm.http-ingress-audit/v1",
});

const MAX_POLICY_BYTES = 64 * 1024;
const MAX_PRINCIPALS = 256;
const MAX_ROUTES_PER_PRINCIPAL = 64;
const MAX_SCOPES = 32;
const MAX_DRAIN_MS = 300_000;
const INVOKE_SCOPE = "wasm:http:invoke";
const FINGERPRINT = /^sha256:[a-f0-9]{64}$/u;
const TENANT_ID = /^[a-z0-9](?:[a-z0-9._-]{0,126}[a-z0-9])?$/u;
const IDENTITY = /^[A-Za-z0-9](?:[A-Za-z0-9._:-]{0,126}[A-Za-z0-9])?$/u;
const IDEMPOTENCY = /^[A-Za-z0-9](?:[A-Za-z0-9._:-]{0,254}[A-Za-z0-9])?$/u;
const HOST = /^(?:\*|[a-z0-9](?:[a-z0-9.-]{0,253}[a-z0-9])?)$/u;
const PATH_PREFIX = /^\/[!$&'()*+,\-./0-9:;=@A-Z_a-z~]*$/u;
const METHODS = new Set(["DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"]);
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9a-z-]+$/u;
const HOST_CREDENTIAL_HEADERS = new Set([
  "api-key",
  "authorization",
  "cookie",
  "cookie2",
  "proxy-authorization",
  "set-cookie",
  "ssl-client-cert",
  "x-api-key",
  "x-auth-token",
  "x-client-cert",
  "x-forwarded-client-cert",
]);
const CONTROL_HEADERS = new Set([
  "connection",
  "content-length",
  "expect",
  "host",
  "idempotency-key",
  "keep-alive",
  "proxy-authenticate",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
  "x-correlation-id",
  "x-request-id",
]);
const RESPONSE_BLOCKED_HEADERS = new Set([
  "authorization",
  "connection",
  "content-length",
  "cookie",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "set-cookie",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);

class WasmHttpIngressError extends SandboxError {
  constructor(message, code, { statusCode = 500, details } = {}) {
    super(message, { code, exitCode: 2, details });
    this.name = "WasmHttpIngressError";
    this.statusCode = statusCode;
  }
}

function fail(message, code, options) {
  throw new WasmHttpIngressError(message, code, options);
}

function exactKeys(value, keys, code) {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail("Object shape is invalid.", code);
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    fail("Object contains missing or unknown fields.", code);
  }
}

function boundedInteger(value, minimum, maximum, code) {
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
  const bytes = Buffer.isBuffer(value) ? value : Buffer.from(JSON.stringify(canonical(value)));
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

function clone(value) {
  return JSON.parse(JSON.stringify(value));
}

function normalizeMethods(value) {
  if (!Array.isArray(value) || value.length < 1 || value.length > METHODS.size) {
    fail("Ingress route methods are invalid.", "WASM_HTTP_INGRESS_POLICY_INVALID");
  }
  const methods = value.map((method) => {
    if (typeof method !== "string" || !METHODS.has(method)) {
      fail("Ingress route method is invalid or non-canonical.", "WASM_HTTP_INGRESS_POLICY_INVALID");
    }
    return method;
  });
  if (new Set(methods).size !== methods.length || [...methods].sort().some((method, index) => method !== methods[index])) {
    fail("Ingress route methods must be sorted and unique.", "WASM_HTTP_INGRESS_POLICY_INVALID");
  }
  return Object.freeze(methods);
}

function normalizeRoute(route) {
  exactKeys(route, ["host", "pathPrefix", "methods"], "WASM_HTTP_INGRESS_POLICY_INVALID");
  if (typeof route.host !== "string" || route.host.length > 255 || !HOST.test(route.host)) {
    fail("Ingress route host is invalid or non-canonical.", "WASM_HTTP_INGRESS_POLICY_INVALID");
  }
  if (
    typeof route.pathPrefix !== "string" || route.pathPrefix.length > 256 ||
    !PATH_PREFIX.test(route.pathPrefix) || route.pathPrefix.includes("//") ||
    route.pathPrefix.includes("?") || route.pathPrefix.includes("#") || route.pathPrefix.includes("\\") ||
    route.pathPrefix.split("/").some((segment) => segment === "." || segment === "..")
  ) {
    fail("Ingress route prefix is invalid or ambiguous.", "WASM_HTTP_INGRESS_POLICY_INVALID");
  }
  return Object.freeze({
    host: route.host,
    pathPrefix: route.pathPrefix,
    methods: normalizeMethods(route.methods),
  });
}

function normalizePrincipal(principal) {
  exactKeys(principal, ["fingerprintSha256", "tenantId", "scopes", "routes"], "WASM_HTTP_INGRESS_POLICY_INVALID");
  if (typeof principal.fingerprintSha256 !== "string" || !FINGERPRINT.test(principal.fingerprintSha256)) {
    fail("Ingress principal fingerprint must be canonical SHA-256.", "WASM_HTTP_INGRESS_POLICY_INVALID");
  }
  if (typeof principal.tenantId !== "string" || !TENANT_ID.test(principal.tenantId)) {
    fail("Ingress tenant identity is invalid.", "WASM_HTTP_INGRESS_POLICY_INVALID");
  }
  if (!Array.isArray(principal.scopes) || principal.scopes.length < 1 || principal.scopes.length > MAX_SCOPES) {
    fail("Ingress principal scopes are invalid.", "WASM_HTTP_INGRESS_POLICY_INVALID");
  }
  const scopes = principal.scopes.map((scope) => {
    if (typeof scope !== "string" || scope.length < 1 || scope.length > 128 || !/^[a-z0-9][a-z0-9:._-]*$/u.test(scope)) {
      fail("Ingress scope is invalid or non-canonical.", "WASM_HTTP_INGRESS_POLICY_INVALID");
    }
    return scope;
  });
  if (new Set(scopes).size !== scopes.length || [...scopes].sort().some((scope, index) => scope !== scopes[index])) {
    fail("Ingress scopes must be sorted and unique.", "WASM_HTTP_INGRESS_POLICY_INVALID");
  }
  if (!Array.isArray(principal.routes) || principal.routes.length < 1 || principal.routes.length > MAX_ROUTES_PER_PRINCIPAL) {
    fail("Ingress principal routes are invalid.", "WASM_HTTP_INGRESS_POLICY_INVALID");
  }
  const routes = principal.routes.map(normalizeRoute);
  const routeKeys = routes.map((route) => JSON.stringify(route));
  if (new Set(routeKeys).size !== routeKeys.length) {
    fail("Ingress principal routes must be unique.", "WASM_HTTP_INGRESS_POLICY_INVALID");
  }
  return Object.freeze({
    fingerprintSha256: principal.fingerprintSha256,
    tenantId: principal.tenantId,
    scopes: Object.freeze(scopes),
    routes: Object.freeze(routes),
  });
}

export function normalizeWasmHttpIngressPolicy(policy) {
  exactKeys(policy, ["schema", "limits", "rateLimit", "principals"], "WASM_HTTP_INGRESS_POLICY_INVALID");
  if (policy.schema !== wasmHttpIngressSchemas.policy) {
    fail("Ingress policy schema is unsupported.", "WASM_HTTP_INGRESS_POLICY_INVALID");
  }
  exactKeys(policy.limits, ["requestBodyBytes", "responseBodyBytes", "headerBytes", "timeoutMs"], "WASM_HTTP_INGRESS_POLICY_INVALID");
  exactKeys(policy.rateLimit, ["windowMs", "maxRequests"], "WASM_HTTP_INGRESS_POLICY_INVALID");
  const limits = Object.freeze({
    requestBodyBytes: boundedInteger(policy.limits.requestBodyBytes, 0, wasmHttpFunctionLimits.maxBodyBytes, "WASM_HTTP_INGRESS_POLICY_INVALID"),
    responseBodyBytes: boundedInteger(policy.limits.responseBodyBytes, 1, wasmHttpFunctionLimits.maxBodyBytes, "WASM_HTTP_INGRESS_POLICY_INVALID"),
    headerBytes: boundedInteger(policy.limits.headerBytes, 1_024, wasmHttpFunctionLimits.maxHeaderBytes, "WASM_HTTP_INGRESS_POLICY_INVALID"),
    timeoutMs: boundedInteger(policy.limits.timeoutMs, 1, wasmHttpFunctionLimits.maxDeadlineMs, "WASM_HTTP_INGRESS_POLICY_INVALID"),
  });
  const rateLimit = Object.freeze({
    windowMs: boundedInteger(policy.rateLimit.windowMs, 1_000, 3_600_000, "WASM_HTTP_INGRESS_POLICY_INVALID"),
    maxRequests: boundedInteger(policy.rateLimit.maxRequests, 1, 100_000, "WASM_HTTP_INGRESS_POLICY_INVALID"),
  });
  if (!Array.isArray(policy.principals) || policy.principals.length < 1 || policy.principals.length > MAX_PRINCIPALS) {
    fail("Ingress policy principals are invalid.", "WASM_HTTP_INGRESS_POLICY_INVALID");
  }
  const principals = policy.principals.map(normalizePrincipal);
  const fingerprints = principals.map((principal) => principal.fingerprintSha256);
  if (new Set(fingerprints).size !== fingerprints.length) {
    fail("Ingress certificate fingerprints must be unique.", "WASM_HTTP_INGRESS_POLICY_INVALID");
  }
  return Object.freeze({ schema: policy.schema, limits, rateLimit, principals: Object.freeze(principals) });
}

async function readPolicyFile(filename) {
  if (typeof filename !== "string" || !path.isAbsolute(filename)) {
    fail("Ingress policy path must be absolute.", "WASM_HTTP_INGRESS_POLICY_FILE_UNSAFE");
  }
  const absolute = path.resolve(filename);
  const before = await lstat(absolute).catch((error) => fail(`Cannot inspect ingress policy: ${error.message}`, "WASM_HTTP_INGRESS_POLICY_FILE_UNSAFE"));
  if (!before.isFile() || before.isSymbolicLink() || before.size > MAX_POLICY_BYTES) {
    fail("Ingress policy must be a bounded regular non-symlink file.", "WASM_HTTP_INGRESS_POLICY_FILE_UNSAFE");
  }
  if (process.platform !== "win32" && (before.mode & 0o077) !== 0) {
    fail("Ingress policy file must be owner-only.", "WASM_HTTP_INGRESS_POLICY_FILE_UNSAFE");
  }
  const handle = await open(absolute, "r");
  try {
    const opened = await handle.stat();
    if (
      opened.dev !== before.dev || opened.ino !== before.ino || opened.size !== before.size ||
      opened.mtimeMs !== before.mtimeMs || opened.ctimeMs !== before.ctimeMs
    ) {
      fail("Ingress policy changed while opening.", "WASM_HTTP_INGRESS_POLICY_FILE_UNSAFE");
    }
    const bytes = await handle.readFile();
    const after = await handle.stat();
    if (
      bytes.length !== opened.size || bytes.length > MAX_POLICY_BYTES ||
      after.dev !== opened.dev || after.ino !== opened.ino || after.size !== opened.size ||
      after.mtimeMs !== opened.mtimeMs || after.ctimeMs !== opened.ctimeMs
    ) {
      fail("Ingress policy changed while reading or exceeded its bound.", "WASM_HTTP_INGRESS_POLICY_FILE_UNSAFE");
    }
    try {
      return JSON.parse(bytes.toString("utf8"));
    } catch (error) {
      fail(`Ingress policy is not valid JSON: ${error.message}`, "WASM_HTTP_INGRESS_POLICY_INVALID");
    }
  } finally {
    await handle.close();
  }
}

function validateTls(tls) {
  exactKeys(tls, ["key", "cert", "ca"], "WASM_HTTP_INGRESS_TLS_INVALID");
  for (const name of ["key", "cert", "ca"]) {
    const value = tls[name];
    if (!(typeof value === "string" || Buffer.isBuffer(value) || value instanceof Uint8Array)) {
      fail(`Ingress TLS ${name} is invalid.`, "WASM_HTTP_INGRESS_TLS_INVALID");
    }
  }
  return { key: tls.key, cert: tls.cert, ca: tls.ca };
}

function normalizeHostHeader(value) {
  if (typeof value !== "string" || value.length < 1 || value.length > 255 || value !== value.toLowerCase() || /[/\\@\s?#]/u.test(value)) {
    fail("HTTP Host is invalid or non-canonical.", "WASM_HTTP_INGRESS_HOST_INVALID", { statusCode: 400 });
  }
  try {
    const parsed = new URL(`https://${value}/`);
    if (parsed.host !== value || parsed.username || parsed.password) throw new Error("non-canonical");
    return { authority: value, hostname: parsed.hostname };
  } catch {
    fail("HTTP Host is invalid or non-canonical.", "WASM_HTTP_INGRESS_HOST_INVALID", { statusCode: 400 });
  }
}

function normalizeTarget(value) {
  if (typeof value !== "string" || value.length < 1 || value.length > 8_192 || !value.startsWith("/") || value.includes("#") || value.includes("\\")) {
    fail("HTTP request target is invalid.", "WASM_HTTP_INGRESS_TARGET_INVALID", { statusCode: 400 });
  }
  const pathOnly = value.split("?", 1)[0];
  if (
    pathOnly.includes("//") || pathOnly.split("/").some((segment) => segment === "." || segment === "..") ||
    /%(?:2f|5c|2e)/iu.test(pathOnly) || /%(?![0-9a-f]{2})/iu.test(pathOnly)
  ) {
    fail("HTTP request target is ambiguous.", "WASM_HTTP_INGRESS_TARGET_INVALID", { statusCode: 400 });
  }
  return { pathWithQuery: value, pathOnly };
}

function routeMatches(route, hostname, pathOnly, method) {
  const prefix = route.pathPrefix === "/" || pathOnly === route.pathPrefix || pathOnly.startsWith(`${route.pathPrefix}/`);
  return (route.host === "*" || route.host === hostname) && route.methods.includes(method) && prefix;
}

function selectAuthorizedRoute(routes, hostname, pathOnly, method) {
  const exact = routes.findIndex((route) => route.host === hostname && routeMatches(route, hostname, pathOnly, method));
  return exact === -1
    ? routes.findIndex((route) => route.host === "*" && routeMatches(route, hostname, pathOnly, method))
    : exact;
}

function certificateFingerprint(socket) {
  if (!socket.authorized) fail("mTLS client certificate is not authorized.", "WASM_HTTP_INGRESS_CLIENT_CERT_UNAUTHORIZED", { statusCode: 401 });
  const certificate = socket.getPeerCertificate(true);
  if (!certificate || !Buffer.isBuffer(certificate.raw) || certificate.raw.length === 0) {
    fail("mTLS client certificate is unavailable.", "WASM_HTTP_INGRESS_CLIENT_CERT_MISSING", { statusCode: 401 });
  }
  return digest(certificate.raw);
}

function requestIdentity(value, fallback, pattern, code) {
  const candidate = value === undefined ? fallback : value;
  if (typeof candidate !== "string" || !pattern.test(candidate)) {
    fail("HTTP request identity is invalid.", code, { statusCode: 400 });
  }
  return candidate;
}

function validateRawHeaders(rawHeaders, limit) {
  let bytes = 0;
  const names = new Set();
  for (let index = 0; index < rawHeaders.length; index += 2) {
    const name = rawHeaders[index]?.toLowerCase();
    if (!name || names.has(name)) {
      fail("Duplicate or invalid HTTP header name is forbidden.", "WASM_HTTP_INGRESS_DUPLICATE_HEADER", { statusCode: 400 });
    }
    names.add(name);
    bytes += Buffer.byteLength(rawHeaders[index], "latin1");
    bytes += Buffer.byteLength(rawHeaders[index + 1] ?? "", "latin1");
    bytes += 4;
  }
  if (bytes > limit) {
    fail("HTTP request headers exceed the ingress bound.", "WASM_HTTP_INGRESS_HEADERS_TOO_LARGE", { statusCode: 431 });
  }
}

function guestHeaders(request, limit) {
  const output = Object.create(null);
  for (const [name, value] of Object.entries(request.headers)) {
    if (HOST_CREDENTIAL_HEADERS.has(name) || CONTROL_HEADERS.has(name)) continue;
    if (!HEADER_NAME.test(name) || typeof value !== "string" || value.includes("\r") || value.includes("\n")) {
      fail("HTTP request header is invalid.", "WASM_HTTP_INGRESS_HEADER_INVALID", { statusCode: 400 });
    }
    output[name] = value;
  }
  return output;
}

function declaredContentLength(request, maximum) {
  const value = request.headers["content-length"];
  if (value === undefined) return null;
  if (typeof value !== "string" || !/^(?:0|[1-9][0-9]*)$/u.test(value)) {
    fail("Content-Length is invalid or non-canonical.", "WASM_HTTP_INGRESS_CONTENT_LENGTH_INVALID", { statusCode: 400 });
  }
  const length = Number(value);
  if (!Number.isSafeInteger(length) || length > maximum) {
    fail("HTTP request body exceeds the ingress bound.", "WASM_HTTP_INGRESS_BODY_TOO_LARGE", { statusCode: 413 });
  }
  return length;
}

async function readBody(request, maximum, timeoutMs) {
  const declared = declaredContentLength(request, maximum);
  return await new Promise((resolve, reject) => {
    const chunks = [];
    let length = 0;
    let settled = false;
    const cleanup = () => {
      clearTimeout(timer);
      request.off("data", onData);
      request.off("end", onEnd);
      request.off("aborted", onAborted);
      request.off("error", onError);
    };
    const settle = (operation, value) => {
      if (settled) return;
      settled = true;
      cleanup();
      operation(value);
    };
    const onData = (chunk) => {
      length += chunk.length;
      if (length > maximum || (declared !== null && length > declared)) {
        request.pause();
        settle(reject, new WasmHttpIngressError(
          "HTTP request body exceeds its declared or admitted bound.",
          "WASM_HTTP_INGRESS_BODY_TOO_LARGE",
          { statusCode: 413 },
        ));
        return;
      }
      chunks.push(Buffer.from(chunk));
    };
    const onEnd = () => {
      if (declared !== null && length !== declared) {
        settle(reject, new WasmHttpIngressError(
          "HTTP request body length does not match Content-Length.",
          "WASM_HTTP_INGRESS_CONTENT_LENGTH_MISMATCH",
          { statusCode: 400 },
        ));
        return;
      }
      settle(resolve, Buffer.concat(chunks, length));
    };
    const onAborted = () => settle(reject, new WasmHttpIngressError(
      "HTTP request body stream is incomplete.",
      "WASM_HTTP_INGRESS_BODY_INCOMPLETE",
      { statusCode: 400 },
    ));
    const onError = () => onAborted();
    const timer = setTimeout(() => {
      settle(reject, new WasmHttpIngressError(
        "HTTP request body deadline exceeded.",
        "WASM_HTTP_INGRESS_BODY_TIMEOUT",
        { statusCode: 408 },
      ));
      request.destroy();
    }, timeoutMs);
    timer.unref?.();
    request.on("data", onData);
    request.once("end", onEnd);
    request.once("aborted", onAborted);
    request.once("error", onError);
  });
}

function clockValue(clock) {
  const value = clock();
  if (!Number.isSafeInteger(value) || value < 0 || value > 8_640_000_000_000_000) {
    fail("Ingress clock returned an invalid timestamp.", "WASM_HTTP_INGRESS_CLOCK_INVALID");
  }
  return value;
}

function normalizeGatewayResponse(result, maximumBodyBytes, maximumHeaderBytes) {
  if (!result || result.schema !== wasmHttpGatewaySchemas.result) {
    fail("Gateway returned an invalid result.", "WASM_HTTP_INGRESS_GATEWAY_RESULT_INVALID");
  }
  if (result.state !== "succeeded") {
    const statusCode = result.state === "timed_out" ? 504 : result.completionAmbiguous === true ? 503 : 502;
    return { statusCode, headers: Object.create(null), body: Buffer.alloc(0), outcome: result.state };
  }
  const response = result.response;
  if (!response || !Number.isSafeInteger(response.statusCode) || response.statusCode < 200 || response.statusCode > 599) {
    fail("Gateway response status is invalid.", "WASM_HTTP_INGRESS_GATEWAY_RESULT_INVALID");
  }
  if (!response.headers || typeof response.headers !== "object" || Array.isArray(response.headers)) {
    fail("Gateway response headers are invalid.", "WASM_HTTP_INGRESS_GATEWAY_RESULT_INVALID");
  }
  if (Object.keys(response.headers).length > wasmHttpFunctionLimits.maxHeaderCount) {
    fail("Gateway response header count exceeds the ingress bound.", "WASM_HTTP_INGRESS_GATEWAY_RESULT_INVALID");
  }
  const headers = Object.create(null);
  let headerBytes = 0;
  for (const [name, value] of Object.entries(response.headers)) {
    if (RESPONSE_BLOCKED_HEADERS.has(name)) {
      fail("Gateway response contains a forbidden hop-by-hop or credential header.", "WASM_HTTP_INGRESS_GATEWAY_RESULT_INVALID");
    }
    if (!HEADER_NAME.test(name) || name !== name.toLowerCase() || typeof value !== "string" || value.includes("\r") || value.includes("\n")) {
      fail("Gateway response header is invalid.", "WASM_HTTP_INGRESS_GATEWAY_RESULT_INVALID");
    }
    headerBytes += Buffer.byteLength(name, "ascii") + Buffer.byteLength(value, "utf8") + 4;
    if (headerBytes > maximumHeaderBytes) {
      fail("Gateway response headers exceed the ingress bound.", "WASM_HTTP_INGRESS_GATEWAY_RESULT_INVALID");
    }
    headers[name] = value;
  }
  if (
    typeof response.bodyBase64 !== "string" ||
    response.bodyBase64.length > Math.ceil(maximumBodyBytes / 3) * 4
  ) fail("Gateway response body is invalid.", "WASM_HTTP_INGRESS_GATEWAY_RESULT_INVALID");
  const body = Buffer.from(response.bodyBase64, "base64");
  if (body.length > maximumBodyBytes || body.toString("base64") !== response.bodyBase64) {
    fail("Gateway response body exceeds the ingress bound or is non-canonical.", "WASM_HTTP_INGRESS_GATEWAY_RESULT_INVALID");
  }
  if ([204, 304].includes(response.statusCode) && body.length !== 0) {
    fail("Gateway returned a body for a bodyless status.", "WASM_HTTP_INGRESS_GATEWAY_RESULT_INVALID");
  }
  return { statusCode: response.statusCode, headers, body, outcome: "succeeded" };
}

function publicError(error) {
  if (error instanceof WasmHttpIngressError) return { statusCode: error.statusCode, code: error.code };
  const gatewayCodes = new Map([
    ["WASM_HTTP_FUNCTION_ROUTE_NOT_FOUND", 404],
    ["WASM_HTTP_QUEUE_FULL", 503],
    ["WASM_HTTP_GATEWAY_DRAINING", 503],
    ["WASM_HTTP_INVOKER_UNAVAILABLE", 503],
  ]);
  return { statusCode: gatewayCodes.get(error?.code) ?? 502, code: error?.code ?? "WASM_HTTP_INGRESS_GATEWAY_FAILED" };
}

function sendResponse(response, statusCode, headers, body, identity = {}) {
  if (response.headersSent || response.destroyed) return;
  const output = { ...headers };
  if (identity.requestId) output["x-request-id"] = identity.requestId;
  if (identity.correlationId) output["x-correlation-id"] = identity.correlationId;
  output["content-length"] = String(body.length);
  response.writeHead(statusCode, output);
  response.end(body);
}

export class WasmHttpFunctionIngress {
  #server = null;
  #policy = null;
  #draining = false;
  #active = 0;
  #activeIds = new Set();
  #sockets = new Set();
  #waiters = new Set();
  #buckets = new Map();
  #drainPromise = null;
  #serverClosePromise = null;

  constructor({ gateway, tls, policy, policyPath, auditSink = async () => {}, clock = Date.now, idFactory = randomUUID } = {}) {
    if (!gateway || typeof gateway.handle !== "function" || typeof gateway.drain !== "function") {
      fail("Ingress Gateway boundary is invalid.", "WASM_HTTP_INGRESS_GATEWAY_INVALID");
    }
    if ((policy === undefined) === (policyPath === undefined)) {
      fail("Provide exactly one ingress policy source.", "WASM_HTTP_INGRESS_POLICY_SOURCE_INVALID");
    }
    if (typeof auditSink !== "function" || typeof clock !== "function" || typeof idFactory !== "function") {
      fail("Ingress dependency boundary is invalid.", "WASM_HTTP_INGRESS_DEPENDENCY_INVALID");
    }
    this.gateway = gateway;
    this.tls = validateTls(tls);
    this.policyInput = policy;
    this.policyPath = policyPath;
    this.auditSink = auditSink;
    this.clock = clock;
    this.idFactory = idFactory;
  }

  async initialize() {
    if (this.#server) fail("Ingress is already started.", "WASM_HTTP_INGRESS_ALREADY_STARTED");
    const source = this.policyPath === undefined ? clone(this.policyInput) : await readPolicyFile(this.policyPath);
    this.#policy = normalizeWasmHttpIngressPolicy(source);
    return this;
  }

  policySnapshot() {
    if (!this.#policy) fail("Ingress is not initialized.", "WASM_HTTP_INGRESS_NOT_INITIALIZED");
    return clone(this.#policy);
  }

  async start({ host = "127.0.0.1", port = 0, allowNonLoopback = false } = {}) {
    if (!this.#policy) await this.initialize();
    if (this.#server) fail("Ingress is already started.", "WASM_HTTP_INGRESS_ALREADY_STARTED");
    if (
      typeof host !== "string" || host.length < 1 || !Number.isSafeInteger(port) || port < 0 || port > 65_535 ||
      typeof allowNonLoopback !== "boolean"
    ) {
      fail("Ingress listen address is invalid.", "WASM_HTTP_INGRESS_LISTEN_INVALID");
    }
    const ipVersion = isIP(host);
    const loopback = (ipVersion === 4 && host.startsWith("127.")) || (ipVersion === 6 && host === "::1");
    if (!loopback && !allowNonLoopback) {
      fail("Non-loopback ingress bind requires explicit opt-in.", "WASM_HTTP_INGRESS_NON_LOOPBACK_REQUIRES_OPT_IN");
    }
    this.#draining = false;
    this.#drainPromise = null;
    this.#serverClosePromise = null;
    const server = createServer({
      ...this.tls,
      requestCert: true,
      rejectUnauthorized: true,
      minVersion: "TLSv1.3",
      maxHeaderSize: this.#policy.limits.headerBytes,
    }, (request, response) => {
      this.#serve(request, response).catch(() => {
        if (!response.headersSent) sendResponse(response, 500, {}, Buffer.alloc(0));
        else response.destroy();
      });
    });
    this.#server = server;
    server.on("connection", (socket) => {
      this.#sockets.add(socket);
      socket.once("close", () => this.#sockets.delete(socket));
    });
    server.on("clientError", (_error, socket) => {
      if (!socket.destroyed) socket.end("HTTP/1.1 400 Bad Request\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
    });
    try {
      await new Promise((resolve, reject) => {
        server.once("error", reject);
        server.listen({ host, port, exclusive: true }, () => {
          server.off("error", reject);
          resolve();
        });
      });
    } catch (error) {
      for (const socket of this.#sockets) socket.destroy();
      this.#sockets.clear();
      if (server.listening) await new Promise((resolve) => server.close(() => resolve()));
      this.#server = null;
      throw error;
    }
    const address = server.address();
    return Object.freeze({ host: address.address, port: address.port, family: address.family, scheme: "https" });
  }

  address() {
    if (!this.#server) return null;
    const address = this.#server.address();
    return address ? Object.freeze({ host: address.address, port: address.port, family: address.family, scheme: "https" }) : null;
  }

  #authorize(request) {
    const fingerprintSha256 = certificateFingerprint(request.socket);
    const principal = this.#policy.principals.find((entry) => entry.fingerprintSha256 === fingerprintSha256);
    if (!principal || !principal.scopes.includes(INVOKE_SCOPE)) {
      fail("Client certificate is not authorized for invocation.", "WASM_HTTP_INGRESS_FORBIDDEN", { statusCode: 403 });
    }
    const host = normalizeHostHeader(request.headers.host);
    const target = normalizeTarget(request.url);
    const method = request.method;
    if (typeof method !== "string" || !METHODS.has(method)) {
      fail("HTTP request method is unsupported.", "WASM_HTTP_INGRESS_METHOD_NOT_ALLOWED", { statusCode: 405 });
    }
    const routeIndex = selectAuthorizedRoute(principal.routes, host.hostname, target.pathOnly, method);
    if (routeIndex === -1) fail("Client certificate is not authorized for this route.", "WASM_HTTP_INGRESS_FORBIDDEN", { statusCode: 403 });
    return { principal, routeIndex, fingerprintSha256, ...host, ...target, method };
  }

  #consumeRateLimit(fingerprintSha256, routeIndex) {
    const now = clockValue(this.clock);
    const key = `${fingerprintSha256}\0${routeIndex}`;
    let bucket = this.#buckets.get(key);
    if (!bucket || now >= bucket.resetAt) bucket = { count: 0, resetAt: now + this.#policy.rateLimit.windowMs };
    if (bucket.count >= this.#policy.rateLimit.maxRequests) {
      this.#buckets.set(key, bucket);
      return Math.max(1, Math.ceil((bucket.resetAt - now) / 1_000));
    }
    bucket.count += 1;
    this.#buckets.set(key, bucket);
    return null;
  }

  async #audit(type, fields) {
    await this.auditSink(Object.freeze({
      schema: wasmHttpIngressSchemas.audit,
      type,
      occurredAt: new Date(clockValue(this.clock)).toISOString(),
      requestId: fields.requestId ?? null,
      correlationId: fields.correlationId ?? null,
      idempotencyDigest: fields.idempotencyKey ? digest(fields.idempotencyKey) : null,
      principalDigest: fields.fingerprintSha256 ? digest(fields.fingerprintSha256) : null,
      routeDigest: fields.route ? digest(fields.route) : null,
      requestBodyDigest: fields.requestBody ? digest(fields.requestBody) : null,
      responseBodyDigest: fields.responseBody ? digest(fields.responseBody) : null,
      outcome: fields.outcome,
      statusCode: fields.statusCode,
    }));
  }

  async #serve(request, response) {
    this.#active += 1;
    const activeId = randomUUID();
    this.#activeIds.add(activeId);
    let audit = { outcome: "rejected", statusCode: 500 };
    try {
      if (this.#draining) fail("Ingress is draining.", "WASM_HTTP_INGRESS_DRAINING", { statusCode: 503 });
      validateRawHeaders(request.rawHeaders, this.#policy.limits.headerBytes);
      const authorization = this.#authorize(request);
      const requestId = requestIdentity(request.headers["x-request-id"], this.idFactory(), IDENTITY, "WASM_HTTP_INGRESS_REQUEST_ID_INVALID");
      const correlationId = requestIdentity(request.headers["x-correlation-id"], requestId, IDENTITY, "WASM_HTTP_INGRESS_CORRELATION_ID_INVALID");
      const idempotencyKey = requestIdentity(request.headers["idempotency-key"], this.idFactory(), IDEMPOTENCY, "WASM_HTTP_INGRESS_IDEMPOTENCY_KEY_INVALID");
      audit = {
        ...audit,
        requestId,
        correlationId,
        idempotencyKey,
        fingerprintSha256: authorization.fingerprintSha256,
        route: authorization.principal.routes[authorization.routeIndex],
      };
      const retryAfter = this.#consumeRateLimit(authorization.fingerprintSha256, authorization.routeIndex);
      if (retryAfter !== null) {
        audit.statusCode = 429;
        audit.outcome = "rate-limited";
        sendResponse(response, 429, { "retry-after": String(retryAfter) }, Buffer.alloc(0), { requestId, correlationId });
        return;
      }
      const headers = guestHeaders(request, this.#policy.limits.headerBytes);
      const body = await readBody(request, this.#policy.limits.requestBodyBytes, this.#policy.limits.timeoutMs);
      audit.requestBody = body;
      const result = await this.gateway.handle({
        schema: wasmHttpGatewaySchemas.request,
        requestId: `ingress:${digest(`${authorization.principal.tenantId}:${requestId}`).slice(7)}`,
        idempotencyKey: `ingress:${digest(`${authorization.principal.tenantId}:${idempotencyKey}`).slice(7)}`,
        scheme: "https",
        authority: authorization.authority,
        pathWithQuery: authorization.pathWithQuery,
        method: authorization.method,
        headers,
        body,
        timeoutMs: this.#policy.limits.timeoutMs,
      });
      const normalized = normalizeGatewayResponse(result, this.#policy.limits.responseBodyBytes, this.#policy.limits.headerBytes);
      audit.responseBody = normalized.body;
      audit.statusCode = normalized.statusCode;
      audit.outcome = normalized.outcome;
      const responseBody = authorization.method === "HEAD" ? Buffer.alloc(0) : normalized.body;
      sendResponse(response, normalized.statusCode, normalized.headers, responseBody, { requestId, correlationId });
    } catch (error) {
      const exposed = publicError(error);
      audit.statusCode = exposed.statusCode;
      audit.outcome = exposed.code;
      sendResponse(response, exposed.statusCode, {}, Buffer.alloc(0), audit);
    } finally {
      await this.#audit("wasm.http.ingress.completed", audit).catch(() => {});
      this.#active -= 1;
      this.#activeIds.delete(activeId);
      if (this.#active === 0) {
        for (const resolve of this.#waiters) resolve();
        this.#waiters.clear();
      }
    }
  }

  async drain({ timeoutMs = 30_000 } = {}) {
    boundedInteger(timeoutMs, 1, MAX_DRAIN_MS, "WASM_HTTP_INGRESS_DRAIN_TIMEOUT_INVALID");
    if (this.#drainPromise) return await this.#drainPromise;
    this.#drainPromise = this.#performDrain(timeoutMs);
    return await this.#drainPromise;
  }

  async #waitForActive(timeoutMs) {
    if (this.#active === 0) return true;
    return await new Promise((resolve) => {
      let settled = false;
      const finish = (value) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        this.#waiters.delete(onDrained);
        resolve(value);
      };
      const onDrained = () => finish(true);
      const timer = setTimeout(() => finish(false), timeoutMs);
      timer.unref?.();
      this.#waiters.add(onDrained);
    });
  }

  async #performDrain(timeoutMs) {
    this.#draining = true;
    const startedAt = Date.now();
    const server = this.#server;
    if (server?.listening) {
      this.#serverClosePromise = new Promise((resolve) => server.close(() => resolve()));
    }
    const localDrain = await this.#waitForActive(timeoutMs);
    const remainingMs = Math.max(1, timeoutMs - (Date.now() - startedAt));
    const gatewayDrain = await this.gateway.drain({ timeoutMs: remainingMs });
    if (localDrain && gatewayDrain.drained === true) await this.#serverClosePromise;
    const remaining = [
      ...(localDrain ? [] : [...this.#activeIds]),
      ...(gatewayDrain.remaining ?? []),
    ];
    return Object.freeze({
      drained: localDrain && gatewayDrain.drained === true,
      remaining: [...new Set(remaining)].sort(),
    });
  }

  async stop({ timeoutMs = 30_000 } = {}) {
    const result = await this.drain({ timeoutMs });
    if (!result.drained) {
      for (const socket of this.#sockets) socket.destroy();
      this.#server?.closeAllConnections?.();
    }
    const server = this.#server;
    if (server?.listening) await new Promise((resolve) => server.close(() => resolve()));
    await this.#serverClosePromise;
    this.#server = null;
    return result;
  }
}
