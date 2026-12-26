import { createHash, randomUUID } from "node:crypto";
import {
  chmod,
  link,
  lstat,
  mkdir,
  open,
  realpath,
  unlink,
} from "node:fs/promises";
import path from "node:path";
import { SandboxError } from "../errors.js";
import { normalizeWasmHttpFunctionDefinition } from "./http-function-state-store.js";

export const wasmHttpProviderRequestSchemas = Object.freeze({
  apply: "sandbox.wasm-http-function.provider.apply-request/v1",
  inspect: "sandbox.wasm-http-function.provider.inspect-request/v1",
  delete: "sandbox.wasm-http-function.provider.delete-request/v1",
});

const MAX_REQUEST_BYTES = 64 * 1024;
const MAX_ARTIFACT_BYTES = 256 * 1024 * 1024;
const COMPONENT_HEADER = Buffer.from([0, 97, 115, 109, 13, 0, 1, 0]);
const FUNCTION_ID = /^[a-z0-9](?:[a-z0-9._-]{0,126}[a-z0-9])?$/u;
const DIGEST = /^sha256:[a-f0-9]{64}$/u;

function fail(message, code, details) {
  throw new SandboxError(message, { code, exitCode: 2, details });
}

function exactKeys(value, keys, code) {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail("Provider request shape is invalid.", code);
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    fail("Provider request contains missing or unknown fields.", code);
  }
}

async function ensureDirectory(directory) {
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const metadata = await lstat(directory);
  if (!metadata.isDirectory() || metadata.isSymbolicLink() || await realpath(directory) !== path.resolve(directory)) {
    fail("Provider artifact directory is unsafe.", "WASM_HTTP_PROVIDER_ARTIFACT_DIRECTORY_UNSAFE");
  }
  await chmod(directory, 0o700);
}

async function readRegularBounded(filename, maximumBytes, code) {
  if (typeof filename !== "string" || !path.isAbsolute(filename)) fail("Provider file path must be absolute.", code);
  const absolute = path.resolve(filename);
  const before = await lstat(absolute).catch((error) => fail(`Cannot inspect provider file: ${error.message}`, code));
  if (!before.isFile() || before.isSymbolicLink() || before.size > maximumBytes) {
    fail("Provider file must be a bounded regular non-symlink file.", code);
  }
  if (process.platform !== "win32" && (before.mode & 0o077) !== 0) {
    fail("Provider file must be owner-only.", code);
  }
  const handle = await open(absolute, "r");
  try {
    const opened = await handle.stat();
    if (
      opened.dev !== before.dev || opened.ino !== before.ino || opened.size !== before.size ||
      opened.mtimeMs !== before.mtimeMs || opened.ctimeMs !== before.ctimeMs
    ) {
      fail("Provider file changed while opening.", code);
    }
    const bytes = await handle.readFile();
    const after = await handle.stat();
    if (
      bytes.length !== opened.size || bytes.length > maximumBytes ||
      after.dev !== opened.dev || after.ino !== opened.ino || after.size !== opened.size ||
      after.mtimeMs !== opened.mtimeMs || after.ctimeMs !== opened.ctimeMs
    ) {
      fail("Provider file changed while reading or exceeded its byte bound.", code);
    }
    return bytes;
  } finally {
    await handle.close();
  }
}

export async function readWasmHttpProviderRequestFile(filename) {
  const bytes = await readRegularBounded(filename, MAX_REQUEST_BYTES, "WASM_HTTP_PROVIDER_REQUEST_UNSAFE");
  try {
    return JSON.parse(bytes.toString("utf8"));
  } catch (error) {
    fail(`Provider request is not valid JSON: ${error.message}`, "WASM_HTTP_PROVIDER_REQUEST_INVALID");
  }
}

export function resolveStagedWasmHttpFunctionArtifact(stateRoot, artifactDigest) {
  if (typeof stateRoot !== "string" || !path.isAbsolute(stateRoot) || !DIGEST.test(artifactDigest)) {
    fail("Staged HTTP Function artifact identity is invalid.", "WASM_HTTP_PROVIDER_ARTIFACT_INVALID");
  }
  return path.join(path.resolve(stateRoot), "http-function-artifacts", `${artifactDigest.slice(7)}.wasm`);
}

async function stageArtifact(stateRoot, artifactPath, expectedDigest) {
  if (typeof stateRoot !== "string" || !path.isAbsolute(stateRoot) || typeof artifactPath !== "string" || !path.isAbsolute(artifactPath) || !DIGEST.test(expectedDigest)) {
    fail("HTTP Function artifact reference is invalid.", "WASM_HTTP_PROVIDER_ARTIFACT_INVALID");
  }
  const bytes = await readRegularBounded(artifactPath, MAX_ARTIFACT_BYTES, "WASM_HTTP_PROVIDER_ARTIFACT_INVALID");
  if (bytes.length < COMPONENT_HEADER.length || !bytes.subarray(0, COMPONENT_HEADER.length).equals(COMPONENT_HEADER)) {
    fail("HTTP Function artifact is not a WebAssembly Component.", "WASM_HTTP_PROVIDER_ARTIFACT_INVALID");
  }
  const actualDigest = `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
  if (actualDigest !== expectedDigest) fail("HTTP Function artifact digest does not match apply request.", "WASM_HTTP_PROVIDER_ARTIFACT_DIGEST_MISMATCH");
  const directory = path.join(path.resolve(stateRoot), "http-function-artifacts");
  await ensureDirectory(path.resolve(stateRoot));
  await ensureDirectory(directory);
  const target = resolveStagedWasmHttpFunctionArtifact(stateRoot, expectedDigest);
  const existing = await lstat(target).catch((error) => error.code === "ENOENT" ? null : Promise.reject(error));
  if (existing) {
    const staged = await readRegularBounded(target, MAX_ARTIFACT_BYTES, "WASM_HTTP_PROVIDER_STAGED_ARTIFACT_INVALID");
    if (`sha256:${createHash("sha256").update(staged).digest("hex")}` !== expectedDigest) {
      fail("Existing staged HTTP Function artifact violates its content address.", "WASM_HTTP_PROVIDER_STAGED_ARTIFACT_INVALID");
    }
    return target;
  }
  const temporary = path.join(directory, `.${expectedDigest.slice(7)}.${randomUUID()}.tmp`);
  let handle = null;
  try {
    handle = await open(temporary, "wx", 0o600);
    await handle.writeFile(bytes);
    await handle.sync();
    await handle.close();
    handle = null;
    try {
      await link(temporary, target);
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
      const staged = await readRegularBounded(target, MAX_ARTIFACT_BYTES, "WASM_HTTP_PROVIDER_STAGED_ARTIFACT_INVALID");
      if (`sha256:${createHash("sha256").update(staged).digest("hex")}` !== expectedDigest) {
        fail("Concurrent HTTP Function staging violated its content address.", "WASM_HTTP_PROVIDER_STAGED_ARTIFACT_INVALID");
      }
    }
    await chmod(target, 0o600);
    return target;
  } finally {
    if (handle) await handle.close().catch(() => {});
    await unlink(temporary).catch(() => {});
  }
}

function applyPayload(envelope) {
  exactKeys(envelope, ["schema", "request"], "WASM_HTTP_PROVIDER_REQUEST_INVALID");
  if (envelope.schema !== wasmHttpProviderRequestSchemas.apply) fail("Provider apply request schema is unsupported.", "WASM_HTTP_PROVIDER_REQUEST_INVALID");
  exactKeys(envelope.request, [
    "schema",
    "functionId",
    "revision",
    "route",
    "artifactDigest",
    "artifactPath",
    "limits",
    "maxConcurrency",
    "idleTtlMs",
  ], "WASM_HTTP_PROVIDER_REQUEST_INVALID");
  const { artifactPath, ...definition } = envelope.request;
  return { definition, artifactPath };
}

function identityPayload(envelope, operation) {
  exactKeys(envelope, ["schema", "request"], "WASM_HTTP_PROVIDER_REQUEST_INVALID");
  if (envelope.schema !== wasmHttpProviderRequestSchemas[operation]) fail(`Provider ${operation} request schema is unsupported.`, "WASM_HTTP_PROVIDER_REQUEST_INVALID");
  const fields = operation === "delete" ? ["functionId", "expectedRevision"] : ["functionId"];
  exactKeys(envelope.request, fields, "WASM_HTTP_PROVIDER_REQUEST_INVALID");
  if (typeof envelope.request.functionId !== "string" || !FUNCTION_ID.test(envelope.request.functionId)) {
    fail("Provider function identity is invalid.", "WASM_HTTP_PROVIDER_REQUEST_INVALID");
  }
  if (operation === "delete" && (!Number.isSafeInteger(envelope.request.expectedRevision) || envelope.request.expectedRevision < 1)) {
    fail("Provider expected revision is invalid.", "WASM_HTTP_PROVIDER_REQUEST_INVALID");
  }
  return envelope.request;
}

export async function executeWasmHttpProviderRequest(provider, operation, envelope, { stateRoot } = {}) {
  if (!provider || !["probe", "apply", "inspect", "delete"].every((name) => typeof provider[name] === "function")) {
    fail("HTTP Function provider boundary is invalid.", "WASM_HTTP_PROVIDER_INVALID");
  }
  if (operation === "probe") {
    exactKeys(envelope, ["schema"], "WASM_HTTP_PROVIDER_REQUEST_INVALID");
    if (envelope.schema !== wasmHttpGatewayProbeRequestSchema) fail("Provider probe request schema is unsupported.", "WASM_HTTP_PROVIDER_REQUEST_INVALID");
    return provider.probe();
  }
  if (operation === "apply") {
    const { definition, artifactPath } = applyPayload(envelope);
    const normalized = normalizeWasmHttpFunctionDefinition(definition);
    await stageArtifact(stateRoot, artifactPath, normalized.artifactDigest);
    return await provider.apply(normalized);
  }
  if (operation === "inspect") {
    const { functionId } = identityPayload(envelope, operation);
    return await provider.inspect(functionId);
  }
  if (operation === "delete") {
    const { functionId, expectedRevision } = identityPayload(envelope, operation);
    const current = await provider.inspect(functionId);
    if (!current.found) fail("HTTP Function is absent.", "WASM_HTTP_FUNCTION_NOT_FOUND");
    if (current.revision !== expectedRevision) fail("HTTP Function revision changed before delete.", "WASM_HTTP_PROVIDER_REVISION_CONFLICT", { expectedRevision, observedRevision: current.revision });
    return await provider.delete(functionId);
  }
  fail("HTTP Function provider operation is invalid.", "WASM_HTTP_PROVIDER_OPERATION_INVALID");
}

export const wasmHttpGatewayProbeRequestSchema = "sandbox.wasm-http-function.provider.probe-request/v1";
