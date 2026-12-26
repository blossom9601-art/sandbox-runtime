import { createHash } from "node:crypto";
import { lstat, open, readFile } from "node:fs/promises";
import path from "node:path";
import { SandboxError } from "../errors.js";
import {
  canonicalJson,
  verifyExecutionReceipt,
  verifyReceiptChain,
  wasmEvidenceConstants,
} from "./evidence.js";
import { readWasmArtifact, wasmContractVersions } from "./contracts.js";
import { wasmHttpGatewaySchemas } from "./http-function-gateway.js";
import {
  executeWasmHttpProviderRequest,
  wasmHttpProviderRequestSchemas,
} from "./http-function-provider-file.js";
import { WasmHttpNativeInvoker } from "./http-function-native-invoker.js";
import { createLocalWasmHttpFunctionProvider } from "./http-function-provider-runtime.js";
import { wasmHttpFunctionSchemas } from "./http-function-state-store.js";
import { resolveWasmStateRoot, resolveWasmWorker } from "./worker.js";

const MANIFEST_SCHEMA = "sandbox.wasm.http-function-manifest/v1";
const REQUEST_SCHEMA = "sandbox.wasm.http-request/v1";
const ASSESSMENT_SCHEMA = "sandbox.wasm.http-function-assessment/v1";
const RESULT_SCHEMA = "sandbox.wasm.http-function-result/v1";
const WORLD = "wasi:http/proxy@0.2";
const HANDLER = "wasi:http/incoming-handler@0.2";
const HOST_UNAVAILABLE_CODE = "WASM_HTTP_INVOKER_UNAVAILABLE";
const LIMIT_UNREPRESENTABLE_CODE = "WASM_HTTP_LIMIT_UNREPRESENTABLE";
const MAX_MANIFEST_DOCUMENT_BYTES = 128 * 1024;
const MAX_REQUEST_DOCUMENT_BYTES = 2 * 1024 * 1024;
const MAX_SAFE_FUEL = 9_007_199_254_740_991;
const COMPONENT_HEADER = Buffer.from([0, 97, 115, 109, 13, 0, 1, 0]);
const HEADER_NAME = /^[!#$%&'*+.^_`|~0-9a-z-]+$/;
const FUNCTION_NAME = /^[a-z0-9](?:[a-z0-9-]{0,62}[a-z0-9])?$/;
const REQUEST_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const RFC_3339 = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$/;
const CONTROL_CHARACTER = /[\u0000-\u001f\u007f]/u;
const HOP_BY_HOP = new Set([
  "connection",
  "keep-alive",
  "proxy-authenticate",
  "proxy-authorization",
  "proxy-connection",
  "te",
  "trailer",
  "transfer-encoding",
  "upgrade",
]);
const NATIVE_PLAN_LIMITS = Object.freeze({
  memoryBytes: 128 * 1024 * 1024,
  fuel: 100_000_000,
  maxRequestHeaders: 64,
  maxRequestHeaderBytes: 32 * 1024,
  maxResponseHeaders: 64,
  maxResponseHeaderBytes: 32 * 1024,
  maxBodyBytes: 1024 * 1024,
});

export const wasmHttpFunctionConstants = Object.freeze({
  manifestSchema: MANIFEST_SCHEMA,
  requestSchema: REQUEST_SCHEMA,
  assessmentSchema: ASSESSMENT_SCHEMA,
  resultSchema: RESULT_SCHEMA,
  world: WORLD,
  handler: HANDLER,
  host: Object.freeze({
    status: "supported-through-durable-gateway",
    code: null,
    engineVersion: "47.0.2",
    requiredCrate: "wasmtime-wasi-http = 47.0.2",
    dependencyState: "locked-offline",
    hostBinding: "wasmtime-wasi-http-p2",
    compatibilityAdapter: "none",
  }),
  nativePlanLimits: NATIVE_PLAN_LIMITS,
  documentLimits: Object.freeze({
    manifestBytes: MAX_MANIFEST_DOCUMENT_BYTES,
    requestBytes: MAX_REQUEST_DOCUMENT_BYTES,
  }),
});

function contractError(message, code = "WASM_HTTP_CONTRACT_INVALID") {
  return new SandboxError(message, { code, exitCode: 2 });
}

function plainObject(value, field) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) {
    throw contractError(`${field} must be an object.`);
  }
  return value;
}

function exactFields(value, allowed, field) {
  const object = plainObject(value, field);
  const extras = Object.keys(object).filter((key) => !allowed.includes(key));
  if (extras.length > 0) {
    throw contractError(`${field} contains unknown fields: ${extras.sort().join(", ")}.`);
  }
  return object;
}

function requiredString(value, field, maximum = 8_192) {
  if (typeof value !== "string" || value.length < 1 || value.length > maximum) {
    throw contractError(`${field} must be a string from 1 through ${maximum} characters.`);
  }
  if (CONTROL_CHARACTER.test(value)) {
    throw contractError(`${field} contains a forbidden control character.`);
  }
  return value;
}

function boundedInteger(value, field, minimum, maximum) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    throw contractError(`${field} must be an integer from ${minimum} through ${maximum}.`);
  }
  return value;
}

function sha256(value) {
  return `sha256:${createHash("sha256").update(value).digest("hex")}`;
}

function normalizeManifest(input) {
  const manifest = exactFields(
    input,
    ["schema", "name", "component", "trigger", "limits", "capabilities"],
    "manifest",
  );
  if (manifest.schema !== MANIFEST_SCHEMA) {
    throw contractError(`manifest.schema must be ${MANIFEST_SCHEMA}.`);
  }
  const name = requiredString(manifest.name, "manifest.name", 64);
  if (!FUNCTION_NAME.test(name)) {
    throw contractError("manifest.name must be a lower-case DNS label.");
  }
  const component = exactFields(manifest.component, ["world", "handler"], "manifest.component");
  if (component.world !== WORLD || component.handler !== HANDLER) {
    throw contractError(`HTTP functions require ${WORLD} and ${HANDLER}.`);
  }
  const trigger = exactFields(manifest.trigger, ["protocol", "methods", "path"], "manifest.trigger");
  if (trigger.protocol !== "http") throw contractError("manifest.trigger.protocol must be http.");
  if (!Array.isArray(trigger.methods) || trigger.methods.length < 1 || trigger.methods.length > 9) {
    throw contractError("manifest.trigger.methods must contain from 1 through 9 methods.");
  }
  const methods = trigger.methods.map((method, index) => {
    const normalized = requiredString(method, `manifest.trigger.methods[${index}]`, 7);
    if (normalized !== normalized.toUpperCase()) {
      throw contractError(`manifest.trigger.methods[${index}] must use canonical upper-case.`);
    }
    if (!["DELETE", "GET", "HEAD", "OPTIONS", "PATCH", "POST", "PUT"].includes(normalized)) {
      throw contractError(`Unsupported HTTP method ${normalized}.`);
    }
    return normalized;
  });
  if (new Set(methods).size !== methods.length) {
    throw contractError("manifest.trigger.methods must not contain duplicates.");
  }
  const route = requiredString(trigger.path, "manifest.trigger.path", 2_048);
  if (!route.startsWith("/") || route.includes("?") || route.includes("#")) {
    throw contractError("manifest.trigger.path must be an absolute path without query or fragment.");
  }
  const limits = exactFields(
    manifest.limits,
    [
      "deadlineMs",
      "memoryBytes",
      "fuel",
      "maxRequestHeaders",
      "maxRequestHeaderBytes",
      "maxRequestBodyBytes",
      "maxResponseHeaders",
      "maxResponseHeaderBytes",
      "maxResponseBodyBytes",
    ],
    "manifest.limits",
  );
  const capabilities = exactFields(
    manifest.capabilities,
    ["outboundNetwork", "environment", "secrets", "filesystem"],
    "manifest.capabilities",
  );
  for (const [field, expected] of Object.entries({
    outboundNetwork: "deny",
    environment: "none",
    secrets: "none",
    filesystem: "none",
  })) {
    if (capabilities[field] !== expected) {
      throw contractError(`manifest.capabilities.${field} must be ${expected}.`);
    }
  }
  return Object.freeze({
    schema: MANIFEST_SCHEMA,
    name,
    component: Object.freeze({ world: WORLD, handler: HANDLER }),
    trigger: Object.freeze({ protocol: "http", methods: Object.freeze(methods), path: route }),
    limits: Object.freeze({
      deadlineMs: boundedInteger(limits.deadlineMs, "manifest.limits.deadlineMs", 1, 30_000),
      memoryBytes: boundedInteger(limits.memoryBytes, "manifest.limits.memoryBytes", 1_048_576, 4_294_967_296),
      fuel: boundedInteger(limits.fuel, "manifest.limits.fuel", 1_000, MAX_SAFE_FUEL),
      maxRequestHeaders: boundedInteger(limits.maxRequestHeaders, "manifest.limits.maxRequestHeaders", 0, 128),
      maxRequestHeaderBytes: boundedInteger(limits.maxRequestHeaderBytes, "manifest.limits.maxRequestHeaderBytes", 0, 32_768),
      maxRequestBodyBytes: boundedInteger(limits.maxRequestBodyBytes, "manifest.limits.maxRequestBodyBytes", 0, 1_048_576),
      maxResponseHeaders: boundedInteger(limits.maxResponseHeaders, "manifest.limits.maxResponseHeaders", 0, 128),
      maxResponseHeaderBytes: boundedInteger(limits.maxResponseHeaderBytes, "manifest.limits.maxResponseHeaderBytes", 0, 32_768),
      maxResponseBodyBytes: boundedInteger(limits.maxResponseBodyBytes, "manifest.limits.maxResponseBodyBytes", 1_024, 16_777_216),
    }),
    capabilities: Object.freeze({
      outboundNetwork: "deny",
      environment: "none",
      secrets: "none",
      filesystem: "none",
    }),
  });
}

function canonicalBase64(value) {
  if (typeof value !== "string") throw contractError("request.bodyBase64 must be a string.");
  if (value === "") return Buffer.alloc(0);
  if (!/^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/.test(value)) {
    throw contractError("request.bodyBase64 must use canonical base64.");
  }
  const decoded = Buffer.from(value, "base64");
  if (decoded.toString("base64") !== value) {
    throw contractError("request.bodyBase64 must use canonical base64.");
  }
  return decoded;
}

function normalizeRequest(input, manifest) {
  const request = exactFields(
    input,
    ["schema", "requestId", "receivedAt", "method", "scheme", "authority", "pathWithQuery", "headers", "bodyBase64"],
    "request",
  );
  if (request.schema !== REQUEST_SCHEMA) throw contractError(`request.schema must be ${REQUEST_SCHEMA}.`);
  const requestId = requiredString(request.requestId, "request.requestId", 128);
  if (!REQUEST_ID.test(requestId)) throw contractError("request.requestId has an invalid format.");
  const receivedAt = requiredString(request.receivedAt, "request.receivedAt", 64);
  if (!RFC_3339.test(receivedAt) || !Number.isFinite(Date.parse(receivedAt))) {
    throw contractError("request.receivedAt must be an RFC 3339 timestamp.");
  }
  const method = requiredString(request.method, "request.method", 7);
  if (method !== method.toUpperCase()) {
    throw contractError("request.method must use canonical upper-case.");
  }
  if (!manifest.trigger.methods.includes(method)) throw contractError(`HTTP method ${method} is not admitted by the manifest.`);
  if (!['http', 'https'].includes(request.scheme)) throw contractError("request.scheme must be http or https.");
  const authority = requiredString(request.authority, "request.authority", 255);
  if (authority !== authority.toLowerCase() || /[/\\@\s]/u.test(authority)) {
    throw contractError("request.authority must be canonical lower-case host[:port].");
  }
  try {
    const parsed = new URL(`${request.scheme}://${authority}/`);
    if (parsed.host !== authority || parsed.username !== "" || parsed.password !== "") throw new Error("non-canonical");
  } catch {
    throw contractError("request.authority has an invalid format.");
  }
  const pathWithQuery = requiredString(request.pathWithQuery, "request.pathWithQuery", 8_192);
  if (!pathWithQuery.startsWith("/") || pathWithQuery.includes("#")) {
    throw contractError("request.pathWithQuery must be absolute and must not contain a fragment.");
  }
  if (pathWithQuery.split("?", 1)[0] !== manifest.trigger.path) {
    throw contractError("request.pathWithQuery is outside the admitted trigger path.");
  }
  if (!Array.isArray(request.headers) || request.headers.length > manifest.limits.maxRequestHeaders) {
    throw contractError("request.headers exceeds the admitted header count.");
  }
  let headerBytes = 0;
  const seenHeaderNames = new Set();
  const headers = request.headers.map((entry, index) => {
    const header = exactFields(entry, ["name", "value"], `request.headers[${index}]`);
    const name = requiredString(header.name, `request.headers[${index}].name`, 128);
    const value = typeof header.value === "string" ? header.value : null;
    if (name !== name.toLowerCase()) {
      throw contractError(`request.headers[${index}].name must use canonical lower-case.`);
    }
    if (!HEADER_NAME.test(name) || HOP_BY_HOP.has(name)) {
      throw contractError(`request header ${name} is not admitted.`);
    }
    if (seenHeaderNames.has(name)) {
      throw contractError(`request header ${name} must not be duplicated.`);
    }
    seenHeaderNames.add(name);
    if (value === null || value.length > 8_192 || CONTROL_CHARACTER.test(value)) {
      throw contractError(`request.headers[${index}].value is invalid.`);
    }
    headerBytes += Buffer.byteLength(name) + Buffer.byteLength(value);
    return Object.freeze({ name, value });
  });
  if (headerBytes > manifest.limits.maxRequestHeaderBytes) {
    throw contractError("request.headers exceeds the admitted byte limit.");
  }
  const body = canonicalBase64(request.bodyBase64);
  if (body.length > manifest.limits.maxRequestBodyBytes) {
    throw contractError("request body exceeds the admitted byte limit.");
  }
  return Object.freeze({
    schema: REQUEST_SCHEMA,
    requestId,
    receivedAt,
    method,
    scheme: request.scheme,
    authority,
    pathWithQuery,
    headers: Object.freeze(headers),
    bodyBase64: request.bodyBase64,
  });
}

function assertRepresentableLimits(manifest) {
  for (const field of [
    "memoryBytes",
    "fuel",
    "maxRequestHeaders",
    "maxRequestHeaderBytes",
    "maxResponseHeaders",
    "maxResponseHeaderBytes",
  ]) {
    if (manifest.limits[field] !== NATIVE_PLAN_LIMITS[field]) {
      throw contractError(
        `manifest.limits.${field}=${manifest.limits[field]} cannot be represented by the current native plan; the required value is ${NATIVE_PLAN_LIMITS[field]}.`,
        LIMIT_UNREPRESENTABLE_CODE,
      );
    }
  }
  if (
    manifest.limits.maxRequestBodyBytes > NATIVE_PLAN_LIMITS.maxBodyBytes ||
    manifest.limits.maxResponseBodyBytes > NATIVE_PLAN_LIMITS.maxBodyBytes
  ) {
    throw contractError(
      `HTTP Function body limits cannot exceed ${NATIVE_PLAN_LIMITS.maxBodyBytes} bytes in the durable Gateway.`,
      LIMIT_UNREPRESENTABLE_CODE,
    );
  }
  return manifest;
}

function providerDefinition(manifest, artifactDigest) {
  const methods = [...manifest.trigger.methods].sort();
  const identityMaterial = {
    artifactDigest,
    name: manifest.name,
    route: { host: "*", pathPrefix: manifest.trigger.path, methods, pathMatch: "exact" },
    limits: manifest.limits,
    capabilities: manifest.capabilities,
  };
  const suffix = sha256(canonicalJson(identityMaterial)).slice(7, 23);
  const prefix = manifest.name.slice(0, 96 - suffix.length).replace(/-+$/u, "") || "function";
  return Object.freeze({
    schema: wasmHttpFunctionSchemas.function,
    functionId: `legacy-${prefix}-${suffix}`,
    revision: 1,
    route: Object.freeze({
      host: "*",
      pathPrefix: manifest.trigger.path,
      methods: Object.freeze(methods),
      pathMatch: "exact",
    }),
    artifactDigest,
    limits: Object.freeze({
      requestBytes: manifest.limits.maxRequestBodyBytes,
      responseBytes: manifest.limits.maxResponseBodyBytes,
      timeoutMs: manifest.limits.deadlineMs,
    }),
    maxConcurrency: 1,
    idleTtlMs: 1_000,
  });
}

function gatewayHeaders(headers) {
  return Object.freeze(Object.fromEntries(headers.map(({ name, value }) => [name, value])));
}

function durableRequestMaterial(request) {
  return Object.freeze({
    schema: wasmHttpFunctionSchemas.request,
    requestId: request.requestId,
    idempotencyKey: `legacy-${sha256(canonicalJson(request)).slice(7)}`,
    scheme: request.scheme,
    authority: request.authority,
    pathWithQuery: request.pathWithQuery,
    method: request.method,
    headers: gatewayHeaders(request.headers),
    bodyBase64: request.bodyBase64,
  });
}

function replayMaterialFromStored(request) {
  const { deadlineAt: _deadlineAt, ...material } = request;
  return material;
}

async function resultFromDurableInvocation({ stateRoot, definition, artifact, invocation, replayed }) {
  const persisted = await readVerifiedReceipt(stateRoot, invocation.invocationId);
  if (persisted.receipt.artifactDigest !== artifact.digest) {
    throw contractError("The durable invocation receipt artifact binding is invalid.", "WASM_HTTP_RECEIPT_UNAVAILABLE");
  }
  return Object.freeze({
    schema: RESULT_SCHEMA,
    status: invocation.state,
    replayed,
    functionId: definition.functionId,
    httpResponse: persisted.receipt.httpResponse ?? null,
    receipt: persisted.receipt,
    receiptPath: persisted.receiptPath,
    durability: Object.freeze({
      persistence: "durable",
      automaticRetry: false,
      automaticCleanup: false,
      replayIdentity: "requestId+exact-request",
      cleanup: `sandbox wasm function provider delete --request <owner-only-json> (functionId ${definition.functionId}, revision 1)`,
    }),
  });
}

async function readVerifiedReceipt(stateRoot, invocationId) {
  const chain = await verifyReceiptChain({ stateRoot });
  if (!chain.ok || !chain.receipts.some((entry) => entry.receiptId === `receipt:${invocationId}`)) {
    throw contractError("The durable invocation receipt is absent from the verified evidence chain.", "WASM_HTTP_RECEIPT_UNAVAILABLE");
  }
  const filename = path.join(path.resolve(stateRoot), "receipts", `${invocationId}.json`);
  const metadata = await lstat(filename).catch((error) => {
    throw contractError(`Cannot inspect the durable invocation receipt: ${error.message}`, "WASM_HTTP_RECEIPT_UNAVAILABLE");
  });
  if (!metadata.isFile() || metadata.isSymbolicLink() || metadata.size > 4 * 1024 * 1024) {
    throw contractError("The durable invocation receipt path is unsafe or too large.", "WASM_HTTP_RECEIPT_UNAVAILABLE");
  }
  const receipt = JSON.parse(await readFile(filename, "utf8"));
  if (receipt?.schema !== wasmContractVersions.receipt || receipt.invocationId !== invocationId) {
    throw contractError("The durable invocation receipt identity is invalid.", "WASM_HTTP_RECEIPT_UNAVAILABLE");
  }
  const publicKeyPath = path.join(
    path.resolve(stateRoot),
    "evidence",
    "keys",
    wasmEvidenceConstants.publicKeyFilename,
  );
  verifyExecutionReceipt(receipt, await readFile(publicKeyPath, "utf8"));
  return Object.freeze({ receipt, receiptPath: filename });
}

export async function readWasmHttpJsonFile(
  filename,
  field,
  { maximumBytes = MAX_MANIFEST_DOCUMENT_BYTES } = {},
) {
  if (!Number.isSafeInteger(maximumBytes) || maximumBytes < 2 || maximumBytes > MAX_REQUEST_DOCUMENT_BYTES) {
    throw contractError("HTTP function JSON document limit is invalid.");
  }
  const absolute = path.resolve(filename);
  const metadata = await lstat(absolute).catch((error) => {
    throw contractError(`Cannot inspect ${field}: ${error.message}`, "WASM_HTTP_DOCUMENT_UNREADABLE");
  });
  if (!metadata.isFile() || metadata.isSymbolicLink() || metadata.size > maximumBytes) {
    throw contractError(`${field} must be a regular non-symlink JSON file no larger than ${maximumBytes} bytes.`, "WASM_HTTP_DOCUMENT_UNREADABLE");
  }
  try {
    return JSON.parse(await readFile(absolute, "utf8"));
  } catch (error) {
    throw contractError(`${field} is not valid JSON: ${error.message}`, "WASM_HTTP_DOCUMENT_INVALID");
  }
}

async function inspectComponentEncoding(filename) {
  const absolute = path.resolve(filename);
  const before = await lstat(absolute);
  if (!before.isFile() || before.isSymbolicLink()) {
    throw contractError(
      "HTTP Function artifact must be a regular non-symlink WebAssembly Component file.",
      "WASM_HTTP_ARTIFACT_NOT_COMPONENT",
    );
  }
  const handle = await open(absolute, "r");
  try {
    const opened = await handle.stat();
    const header = Buffer.alloc(COMPONENT_HEADER.length);
    const { bytesRead } = await handle.read(header, 0, header.length, 0);
    if (
      bytesRead !== header.length ||
      opened.dev !== before.dev ||
      opened.ino !== before.ino ||
      !header.equals(COMPONENT_HEADER)
    ) {
      throw contractError(
        "HTTP Function artifact is not encoded as a WebAssembly Component.",
        "WASM_HTTP_ARTIFACT_NOT_COMPONENT",
      );
    }
  } finally {
    await handle.close();
  }
  return Object.freeze({
    componentEncoding: "validated",
    httpWorldExport: "validated-on-invoke-by-native-host",
  });
}

async function prepareAssessment(filename, manifestInput) {
  const [artifact, artifactCompatibility, manifest] = await Promise.all([
    readWasmArtifact(filename),
    inspectComponentEncoding(filename),
    Promise.resolve().then(() => assertRepresentableLimits(normalizeManifest(manifestInput))),
  ]);
  return { artifact, artifactCompatibility, manifest, definition: providerDefinition(manifest, artifact.digest) };
}

export async function assessWasmHttpFunction(
  filename,
  manifestInput,
  { stateRoot = resolveWasmStateRoot(), worker, clock = Date.now } = {},
) {
  const { artifact, artifactCompatibility, manifest, definition } = await prepareAssessment(filename, manifestInput);
  const invoker = new WasmHttpNativeInvoker({
    stateRoot: path.resolve(stateRoot),
    worker: worker ? path.resolve(worker) : resolveWasmWorker(),
    clock,
  });
  const probe = await invoker.probe();
  return Object.freeze({
    schema: ASSESSMENT_SCHEMA,
    artifact,
    artifactCompatibility,
    workloadKind: "function",
    component: manifest.component,
    trigger: manifest.trigger,
    limits: manifest.limits,
    capabilities: manifest.capabilities,
    durableDefinition: definition,
    policy: Object.freeze({
      decision: probe.ready ? "allow" : "block",
      code: probe.ready ? null : HOST_UNAVAILABLE_CODE,
      reason: probe.ready
        ? "The artifact can be staged and invoked through the durable standard wasi:http Gateway."
        : "The standard wasi:http native host is unavailable; execution remains fail-closed.",
    }),
    host: Object.freeze({
      ...wasmHttpFunctionConstants.host,
      status: probe.ready ? wasmHttpFunctionConstants.host.status : "unavailable",
      code: probe.ready ? null : HOST_UNAVAILABLE_CODE,
      ready: probe.ready,
    }),
    lifecycle: Object.freeze({
      persistence: "durable",
      automaticCleanup: false,
      replayIdentity: "requestId+exact-request",
      cleanup: `sandbox wasm function provider delete --request <owner-only-json> (functionId ${definition.functionId}, revision 1)`,
    }),
  });
}

export async function attemptWasmHttpFunction(
  filename,
  manifestInput,
  requestInput,
  { stateRoot = resolveWasmStateRoot(), worker, clock } = {},
) {
  const { artifact, manifest, definition } = await prepareAssessment(filename, manifestInput);
  const request = normalizeRequest(requestInput, manifest);
  const runtimeClock = clock ?? Date.now;
  const runtime = await createLocalWasmHttpFunctionProvider({
    stateRoot,
    ...(worker ? { worker } : {}),
    clock: runtimeClock,
  });
  if (!runtime.provider.probe().ready) {
    throw contractError(
      "The standard wasi:http native host is unavailable; legacy direct invocation remains fail-closed.",
      HOST_UNAVAILABLE_CODE,
    );
  }
  await executeWasmHttpProviderRequest(runtime.provider, "apply", {
    schema: wasmHttpProviderRequestSchemas.apply,
    request: { ...definition, artifactPath: artifact.path },
  }, { stateRoot });
  const before = await runtime.stateMachine.snapshot();
  const priorIndex = before.requestIndex.find((entry) => entry.requestId === request.requestId);
  const durableRequest = durableRequestMaterial(request);
  if (priorIndex) {
    const prior = before.invocations.find((entry) => entry.invocationId === priorIndex.invocationId);
    if (
      !prior ||
      prior.functionId !== definition.functionId ||
      canonicalJson(replayMaterialFromStored(prior.request)) !== canonicalJson(durableRequest)
    ) {
      throw contractError(
        "The legacy HTTP requestId was reused with different function or request content.",
        "WASM_HTTP_REQUEST_ID_CONFLICT",
      );
    }
    if (!["succeeded", "failed", "timed_out", "cancelled"].includes(prior.state)) {
      throw contractError(
        "The durable legacy HTTP invocation is not terminal and will not be retried automatically.",
        "WASM_HTTP_INVOCATION_IN_PROGRESS",
      );
    }
    return await resultFromDurableInvocation({ stateRoot, definition, artifact, invocation: prior, replayed: true });
  }
  const gatewayResult = await runtime.gateway.handle({
    schema: wasmHttpGatewaySchemas.request,
    requestId: durableRequest.requestId,
    idempotencyKey: durableRequest.idempotencyKey,
    scheme: durableRequest.scheme,
    authority: durableRequest.authority,
    pathWithQuery: durableRequest.pathWithQuery,
    method: durableRequest.method,
    headers: durableRequest.headers,
    body: canonicalBase64(request.bodyBase64),
    timeoutMs: manifest.limits.deadlineMs,
  });
  const after = await runtime.stateMachine.snapshot();
  const invocation = after.invocations.find((entry) => entry.invocationId === gatewayResult.invocationId);
  return await resultFromDurableInvocation({ stateRoot, definition, artifact, invocation, replayed: false });
}
