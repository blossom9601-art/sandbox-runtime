import { createHash, createPublicKey, sign, verify } from "node:crypto";
import { lstat, open, readFile, readdir, realpath } from "node:fs/promises";
import path from "node:path";
import { SandboxError } from "./errors.js";

export const dockerfileOciBuildEquivalenceSchemas = Object.freeze({
  trustPolicy: "sandbox.dockerfile-oci-build-trust-policy/v1",
  receipt: "sandbox.dockerfile-oci-build-receipt/v1",
  verification: "sandbox.verified-dockerfile-oci-build-equivalence/v1",
});

const DIGEST = /^sha256:[a-f0-9]{64}$/u;
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const VERSION = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/u;
const REFERENCE = /^(?!.*:\/\/)(?!.*\s)(?<name>[A-Za-z0-9][A-Za-z0-9._/:+-]{0,1900})@(?<digest>sha256:[a-f0-9]{64})$/u;
const SECRET_FIELD = /(?:password|passwd|private.?key|secret|token|credential|cookie|authorization)/iu;
const MAX_JSON_BYTES = 1024 * 1024;
const MAX_CONFIG_BYTES = 2 * 1024 * 1024;
const MAX_MANIFEST_BYTES = 2 * 1024 * 1024;
const MAX_LAYER_COUNT = 256;
const MAX_LAYER_BYTES = 128 * 1024 * 1024 * 1024;
const MAX_CONTEXT_FILES = 2048;
const MAX_CONTEXT_DEPTH = 32;
const MAX_CONTEXT_PATH_BYTES = 1024;
const MAX_CONTEXT_FILE_BYTES = 16 * 1024 * 1024;
const MAX_CONTEXT_TOTAL_BYTES = 64 * 1024 * 1024;
const MAX_BUILD_ARGUMENTS = 128;
const MAX_BUILD_ARGUMENT_SOURCE_BYTES = 256 * 1024;
const MAX_BUILD_ARGUMENT_VALUE_BYTES = 8192;
const BUILD_ARGUMENT_NAME = /^[A-Za-z_][A-Za-z0-9_]{0,127}$/u;
const CONTEXT_SECRET_NAME = /(?:^|[._-])(?:password|passwd|private.?key|secret|token|credential)(?:$|[._-])/iu;
const SECRET_VALUE_MARKER = /(?:-----BEGIN [A-Z ]*PRIVATE KEY-----|\bBearer\s+[A-Za-z0-9._~+/-]+=*|(?:password|passwd|token|secret)\s*[:=])/iu;
const OCI_MANIFEST = "application/vnd.oci.image.manifest.v1+json";
const OCI_CONFIG = "application/vnd.oci.image.config.v1+json";
const OCI_LAYERS = new Set([
  "application/vnd.oci.image.layer.v1.tar",
  "application/vnd.oci.image.layer.v1.tar+gzip",
  "application/vnd.oci.image.layer.v1.tar+zstd",
  "application/vnd.oci.image.layer.nondistributable.v1.tar",
  "application/vnd.oci.image.layer.nondistributable.v1.tar+gzip",
  "application/vnd.oci.image.layer.nondistributable.v1.tar+zstd",
]);

function fail(message, code, details = undefined) {
  throw new SandboxError(message, { code, exitCode: 3, details });
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (!isObject(value)) return value;
  return Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonical(value[key])]));
}

function comparablePath(value) {
  const resolved = path.resolve(value);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

function pathInside(root, candidate) {
  const relative = path.relative(root, candidate);
  return relative.length > 0 && relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative);
}

export function canonicalDockerfileOciBuildJson(value) {
  return JSON.stringify(canonical(value));
}

export function dockerfileOciBuildDigest(value) {
  const bytes = Buffer.isBuffer(value) ? value : Buffer.from(canonicalDockerfileOciBuildJson(value));
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

function exact(value, required, optional, label, code = "DOCKERFILE_OCI_BUILD_RECEIPT_INVALID") {
  if (!isObject(value)) fail(`${label} must be an object.`, code);
  const allowed = new Set([...required, ...optional]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) fail(`${label}.${SECRET_FIELD.test(key) ? "<secret-shaped-field>" : key} is not supported.`, code);
  }
  for (const key of required) if (!(key in value)) fail(`${label}.${key} is required.`, code);
}

function rejectSecrets(value, location = "document", depth = 0, count = { value: 0 }) {
  count.value += 1;
  if (depth > 64 || count.value > 32768) fail(`${location} exceeds JSON bounds.`, "DOCKERFILE_OCI_BUILD_BOUNDS_EXCEEDED");
  if (Array.isArray(value)) {
    value.forEach((item, index) => rejectSecrets(item, `${location}.${index}`, depth + 1, count));
  } else if (isObject(value)) {
    for (const [key, item] of Object.entries(value)) {
      if (SECRET_FIELD.test(key) && key !== "publicKeyPem" && key !== "secretsUsed") {
        fail(`${location} contains a secret-shaped field.`, "DOCKERFILE_OCI_BUILD_SECRET_REJECTED");
      }
      rejectSecrets(item, `${location}.${key}`, depth + 1, count);
    }
  }
}

function isoTime(value, field) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u.test(value) || !Number.isFinite(Date.parse(value))) {
    fail(`${field} must be an ISO-8601 UTC timestamp.`, "DOCKERFILE_OCI_BUILD_TIME_INVALID");
  }
  return value;
}

function descriptor(value, field, { mediaTypes = null, maximum = MAX_LAYER_BYTES } = {}) {
  exact(value, ["mediaType", "digest", "size"], [], field);
  if (typeof value.mediaType !== "string" || (mediaTypes && !mediaTypes.has(value.mediaType)) ||
      !DIGEST.test(value.digest ?? "") || !Number.isSafeInteger(value.size) || value.size < 1 || value.size > maximum) {
    fail(`${field} is invalid.`, "DOCKERFILE_OCI_BUILD_GRAPH_INVALID");
  }
  return Object.freeze({ mediaType: value.mediaType, digest: value.digest, size: value.size });
}

function normalizePlatform(value, field = "receipt.statement.output.platform") {
  exact(value, ["os", "architecture"], [], field);
  if (value.os !== "linux" || !["amd64", "arm64"].includes(value.architecture)) {
    fail(`${field} supports linux/amd64 or linux/arm64 only.`, "DOCKERFILE_OCI_BUILD_BINDING_INVALID");
  }
  return Object.freeze({ os: value.os, architecture: value.architecture });
}

function normalizeTrustPolicy(value) {
  rejectSecrets(value, "trustPolicy");
  exact(value, ["schema", "policyId", "product", "audience", "maxReceiptAgeSeconds", "clockSkewSeconds", "allowedBuilders", "keys"], [], "trustPolicy", "DOCKERFILE_OCI_BUILD_TRUST_POLICY_INVALID");
  if (value.schema !== dockerfileOciBuildEquivalenceSchemas.trustPolicy || value.product !== "Sandbox" ||
      value.audience !== "sandbox.dockerfile-oci-build-equivalence" || !IDENTIFIER.test(value.policyId ?? "") ||
      !Number.isSafeInteger(value.maxReceiptAgeSeconds) || value.maxReceiptAgeSeconds < 60 || value.maxReceiptAgeSeconds > 604800 ||
      !Number.isSafeInteger(value.clockSkewSeconds) || value.clockSkewSeconds < 0 || value.clockSkewSeconds > 120 ||
      !Array.isArray(value.allowedBuilders) || value.allowedBuilders.length < 1 || value.allowedBuilders.length > 32 ||
      value.allowedBuilders.some((item) => !IDENTIFIER.test(item)) || new Set(value.allowedBuilders).size !== value.allowedBuilders.length ||
      !Array.isArray(value.keys) || value.keys.length < 1 || value.keys.length > 16) {
    fail("Dockerfile OCI build trust policy is invalid.", "DOCKERFILE_OCI_BUILD_TRUST_POLICY_INVALID");
  }
  const identities = new Set();
  const keys = value.keys.map((item, index) => {
    exact(item, ["issuer", "keyId", "algorithm", "publicKeyPem", "notBefore", "notAfter", "status"], [], `trustPolicy.keys.${index}`, "DOCKERFILE_OCI_BUILD_TRUST_POLICY_INVALID");
    const identity = `${item.issuer}/${item.keyId}`;
    if (!IDENTIFIER.test(item.issuer ?? "") || !IDENTIFIER.test(item.keyId ?? "") || identities.has(identity) ||
        item.algorithm !== "Ed25519" || item.status !== "active" || typeof item.publicKeyPem !== "string" ||
        !item.publicKeyPem.includes("-----BEGIN PUBLIC KEY-----") || /PRIVATE KEY/u.test(item.publicKeyPem)) {
      fail("Dockerfile OCI build trust key is invalid.", "DOCKERFILE_OCI_BUILD_TRUST_POLICY_INVALID");
    }
    const notBefore = isoTime(item.notBefore, `trustPolicy.keys.${index}.notBefore`);
    const notAfter = isoTime(item.notAfter, `trustPolicy.keys.${index}.notAfter`);
    if (Date.parse(notAfter) <= Date.parse(notBefore)) fail("Dockerfile OCI build trust key validity is invalid.", "DOCKERFILE_OCI_BUILD_TRUST_POLICY_INVALID");
    try {
      const key = createPublicKey(item.publicKeyPem);
      if (key.asymmetricKeyType !== "ed25519") throw new Error("not Ed25519");
    } catch {
      fail("Dockerfile OCI build trust key must be Ed25519.", "DOCKERFILE_OCI_BUILD_TRUST_POLICY_INVALID");
    }
    identities.add(identity);
    return Object.freeze({ ...item });
  });
  const normalized = {
    ...structuredClone(value),
    allowedBuilders: Object.freeze([...value.allowedBuilders].sort()),
    keys: Object.freeze(keys),
  };
  return Object.freeze({ ...normalized, policyDigest: dockerfileOciBuildDigest(normalized) });
}

function normalizeReceipt(value) {
  rejectSecrets(value, "receipt");
  exact(value, ["schema", "statement", "signature"], [], "receipt");
  exact(value.signature, ["algorithm", "keyId", "value"], [], "receipt.signature");
  exact(value.statement, ["receiptId", "issuer", "keyId", "issuedAt", "expiresAt", "audience", "builder", "buildInputs", "output"], [], "receipt.statement");
  exact(value.statement.builder, ["id", "version", "network", "reproducible"], [], "receipt.statement.builder");
  exact(value.statement.buildInputs, ["dockerfile", "contextDigest", "buildArgumentsDigest", "secretsUsed"], [], "receipt.statement.buildInputs");
  exact(value.statement.buildInputs.dockerfile, ["digest", "size"], [], "receipt.statement.buildInputs.dockerfile");
  exact(value.statement.output, ["reference", "descriptor", "platform"], [], "receipt.statement.output");
  const statement = value.statement;
  const reference = REFERENCE.exec(statement.output.reference ?? "");
  const outputDescriptor = descriptor(statement.output.descriptor, "receipt.statement.output.descriptor", {
    mediaTypes: new Set([OCI_MANIFEST]),
    maximum: MAX_MANIFEST_BYTES,
  });
  if (value.schema !== dockerfileOciBuildEquivalenceSchemas.receipt || !IDENTIFIER.test(statement.receiptId ?? "") ||
      !IDENTIFIER.test(statement.issuer ?? "") || !IDENTIFIER.test(statement.keyId ?? "") ||
      statement.audience !== "sandbox.dockerfile-oci-build-equivalence" || !IDENTIFIER.test(statement.builder.id ?? "") ||
      !VERSION.test(statement.builder.version ?? "") || statement.builder.network !== "disabled" || statement.builder.reproducible !== true ||
      !DIGEST.test(statement.buildInputs.dockerfile.digest ?? "") || !Number.isSafeInteger(statement.buildInputs.dockerfile.size) ||
      statement.buildInputs.dockerfile.size < 1 || statement.buildInputs.dockerfile.size > MAX_JSON_BYTES ||
      !DIGEST.test(statement.buildInputs.contextDigest ?? "") || !DIGEST.test(statement.buildInputs.buildArgumentsDigest ?? "") ||
      statement.buildInputs.secretsUsed !== false || !reference || reference.groups.digest !== outputDescriptor.digest ||
      value.signature.algorithm !== "Ed25519" || value.signature.keyId !== statement.keyId ||
      typeof value.signature.value !== "string" || !/^[A-Za-z0-9_-]{80,100}$/u.test(value.signature.value)) {
    fail("Dockerfile OCI build receipt identity or binding is invalid.", "DOCKERFILE_OCI_BUILD_RECEIPT_INVALID");
  }
  isoTime(statement.issuedAt, "receipt.statement.issuedAt");
  isoTime(statement.expiresAt, "receipt.statement.expiresAt");
  if (Date.parse(statement.expiresAt) <= Date.parse(statement.issuedAt)) fail("Dockerfile OCI build receipt validity is invalid.", "DOCKERFILE_OCI_BUILD_TIME_INVALID");
  return Object.freeze({
    ...structuredClone(value),
    statement: Object.freeze({
      ...structuredClone(statement),
      output: Object.freeze({
        reference: statement.output.reference,
        descriptor: outputDescriptor,
        platform: normalizePlatform(statement.output.platform),
      }),
    }),
  });
}

function verifyReceipt(receiptInput, policyInput, preview, now) {
  const receipt = normalizeReceipt(receiptInput);
  const policy = normalizeTrustPolicy(policyInput);
  const statement = receipt.statement;
  const current = now().getTime();
  const issuedAt = Date.parse(statement.issuedAt);
  const expiresAt = Date.parse(statement.expiresAt);
  const skew = policy.clockSkewSeconds * 1000;
  if (issuedAt > current + skew || expiresAt < current - skew || current - issuedAt > policy.maxReceiptAgeSeconds * 1000 + skew) {
    fail("Dockerfile OCI build receipt is stale or outside its validity window.", "DOCKERFILE_OCI_BUILD_RECEIPT_STALE");
  }
  if (!policy.allowedBuilders.includes(statement.builder.id)) fail("Dockerfile OCI builder is not allowed by policy.", "DOCKERFILE_OCI_BUILD_BUILDER_REJECTED");
  if (statement.buildInputs.dockerfile.digest !== preview.input.digest || statement.buildInputs.dockerfile.size !== preview.input.sizeBytes) {
    fail("Dockerfile bytes do not match the signed build input receipt.", "DOCKERFILE_OCI_BUILD_BINDING_INVALID");
  }
  const key = policy.keys.find((item) => item.issuer === statement.issuer && item.keyId === statement.keyId);
  if (!key || current < Date.parse(key.notBefore) - skew || current > Date.parse(key.notAfter) + skew) {
    fail("Dockerfile OCI build signer is unavailable or outside its validity window.", "DOCKERFILE_OCI_BUILD_SIGNATURE_INVALID");
  }
  let signature;
  try { signature = Buffer.from(receipt.signature.value, "base64url"); } catch { signature = Buffer.alloc(0); }
  if (signature.length !== 64 || !verify(null, Buffer.from(canonicalDockerfileOciBuildJson(statement)), createPublicKey(key.publicKeyPem), signature)) {
    fail("Dockerfile OCI build receipt signature is invalid.", "DOCKERFILE_OCI_BUILD_SIGNATURE_INVALID");
  }
  return { receipt, policy, receiptDigest: dockerfileOciBuildDigest(receipt) };
}

async function assertSafeRoot(root) {
  if (typeof root !== "string" || !path.isAbsolute(root) || root.includes("\0") || root.replaceAll("/", "\\").split("\\").includes("..")) {
    fail("OCI layout path must be absolute and traversal-free.", "DOCKERFILE_OCI_BUILD_LAYOUT_UNSAFE");
  }
  let info;
  try { info = await lstat(root); } catch { fail("OCI layout is unavailable.", "DOCKERFILE_OCI_BUILD_LAYOUT_UNSAFE"); }
  if (!info.isDirectory() || info.isSymbolicLink() || path.resolve(await realpath(root)).toLowerCase() !== path.resolve(root).toLowerCase()) {
    fail("OCI layout must be a real directory and not a link.", "DOCKERFILE_OCI_BUILD_LAYOUT_UNSAFE");
  }
  return path.resolve(root);
}

async function assertSafeInputRoot(root, label) {
  if (typeof root !== "string" || !path.isAbsolute(root) || root.includes("\0") || root.replaceAll("/", "\\").split("\\").includes("..")) {
    fail(`${label} path must be absolute and traversal-free.`, "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE");
  }
  const resolved = path.resolve(root);
  const basename = path.basename(resolved);
  if (basename.startsWith(".") || CONTEXT_SECRET_NAME.test(basename)) {
    fail(`${label} path is hidden or secret-shaped.`, "DOCKERFILE_OCI_BUILD_CONTEXT_PATH_REJECTED");
  }
  let info;
  try { info = await lstat(resolved); } catch { fail(`${label} is unavailable.`, "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE"); }
  if (!info.isDirectory() || info.isSymbolicLink() || comparablePath(await realpath(resolved)) !== comparablePath(resolved)) {
    fail(`${label} must be a real directory and not a link.`, "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE");
  }
  return { resolved, info };
}

function validateContextSegment(name) {
  if (typeof name !== "string" || name.length < 1 || name === "." || name === ".." || name.startsWith(".") ||
      name.includes("/") || name.includes("\\") || /[\0-\x1f\x7f]/u.test(name) || CONTEXT_SECRET_NAME.test(name)) {
    fail("Dockerfile build context contains a hidden, secret-shaped, or unsafe path.", "DOCKERFILE_OCI_BUILD_CONTEXT_PATH_REJECTED");
  }
}

async function readBoundedContextFile(root, filename, maximum) {
  if (!pathInside(root, filename)) fail("Dockerfile build context path escapes its root.", "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE");
  let before;
  try { before = await lstat(filename); } catch { fail("Dockerfile build context entry is unavailable.", "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE"); }
  if (!before.isFile() || before.isSymbolicLink() || before.size < 0 || before.size > maximum ||
      comparablePath(await realpath(filename)) !== comparablePath(filename)) {
    fail("Dockerfile build context entries must be bounded regular non-link files.", "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE");
  }
  let handle;
  try {
    handle = await open(filename, "r");
    const current = await handle.stat();
    if (!current.isFile() || current.size !== before.size || current.mtimeMs !== before.mtimeMs) {
      fail("Dockerfile build context changed while opening.", "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE");
    }
    const bytes = Buffer.alloc(current.size);
    let offset = 0;
    while (offset < bytes.length) {
      const read = await handle.read(bytes, offset, Math.min(1024 * 1024, bytes.length - offset), offset);
      if (read.bytesRead < 1) fail("Dockerfile build context was truncated.", "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE");
      offset += read.bytesRead;
    }
    const after = await handle.stat();
    if (after.size !== current.size || after.mtimeMs !== current.mtimeMs) {
      fail("Dockerfile build context changed while reading.", "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE");
    }
    return bytes;
  } finally { await handle?.close(); }
}

export async function rehashDockerfileBuildContext(contextDirectory) {
  const root = await assertSafeInputRoot(contextDirectory, "Dockerfile build context");
  const entries = [];
  let totalBytes = 0;

  async function walk(directory, relativeDirectory, depth) {
    if (depth > MAX_CONTEXT_DEPTH) fail("Dockerfile build context exceeds its depth bound.", "DOCKERFILE_OCI_BUILD_CONTEXT_BOUNDS_EXCEEDED");
    const before = await lstat(directory);
    if (!before.isDirectory() || before.isSymbolicLink() || comparablePath(await realpath(directory)) !== comparablePath(directory)) {
      fail("Dockerfile build context directories must not be links.", "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE");
    }
    let children;
    try { children = await readdir(directory, { withFileTypes: true }); } catch {
      fail("Dockerfile build context cannot be enumerated.", "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE");
    }
    children.sort((left, right) => Buffer.from(left.name).compare(Buffer.from(right.name)));
    for (const child of children) {
      validateContextSegment(child.name);
      const relative = relativeDirectory ? `${relativeDirectory}/${child.name}` : child.name;
      if (Buffer.byteLength(relative, "utf8") > MAX_CONTEXT_PATH_BYTES) {
        fail("Dockerfile build context path exceeds its bound.", "DOCKERFILE_OCI_BUILD_CONTEXT_BOUNDS_EXCEEDED");
      }
      const filename = path.join(directory, child.name);
      const info = await lstat(filename);
      if (info.isSymbolicLink()) fail("Dockerfile build context links are prohibited.", "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE");
      if (info.isDirectory()) {
        await walk(filename, relative, depth + 1);
        continue;
      }
      if (!info.isFile()) fail("Dockerfile build context special files are prohibited.", "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE");
      if (entries.length >= MAX_CONTEXT_FILES || info.size > MAX_CONTEXT_FILE_BYTES || totalBytes + info.size > MAX_CONTEXT_TOTAL_BYTES) {
        fail("Dockerfile build context exceeds file-count or byte bounds.", "DOCKERFILE_OCI_BUILD_CONTEXT_BOUNDS_EXCEEDED");
      }
      const bytes = await readBoundedContextFile(root.resolved, filename, MAX_CONTEXT_FILE_BYTES);
      totalBytes += bytes.length;
      entries.push(Object.freeze({ path: relative, size: bytes.length, digest: dockerfileOciBuildDigest(bytes) }));
    }
    const after = await lstat(directory);
    if (after.mtimeMs !== before.mtimeMs) fail("Dockerfile build context changed while enumerating.", "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE");
  }

  await walk(root.resolved, "", 0);
  const rootAfter = await lstat(root.resolved);
  if (rootAfter.mtimeMs !== root.info.mtimeMs) fail("Dockerfile build context changed during verification.", "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE");
  const manifest = {
    schema: "sandbox.dockerfile-build-context-manifest/v1",
    fileCount: entries.length,
    totalBytes,
    entries,
  };
  return Object.freeze({ schema: manifest.schema, fileCount: entries.length, totalBytes, digest: dockerfileOciBuildDigest(manifest) });
}

async function readSecureBuildArgumentSource(filename) {
  if (typeof filename !== "string" || !path.isAbsolute(filename) || filename.includes("\0") || filename.replaceAll("/", "\\").split("\\").includes("..")) {
    fail("Dockerfile build-argument source path must be absolute and traversal-free.", "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE");
  }
  const resolved = path.resolve(filename);
  const basename = path.basename(resolved);
  if (basename.startsWith(".") || CONTEXT_SECRET_NAME.test(basename)) {
    fail("Dockerfile build-argument source path is hidden or secret-shaped.", "DOCKERFILE_OCI_BUILD_ARGUMENTS_REJECTED");
  }
  let before;
  try { before = await lstat(resolved); } catch { fail("Dockerfile build-argument source is unavailable.", "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE"); }
  if (!before.isFile() || before.isSymbolicLink() || before.size < 2 || before.size > MAX_BUILD_ARGUMENT_SOURCE_BYTES ||
      comparablePath(await realpath(resolved)) !== comparablePath(resolved)) {
    fail("Dockerfile build-argument source must be a bounded regular non-link file.", "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE");
  }
  let handle;
  try {
    handle = await open(resolved, "r");
    const current = await handle.stat();
    if (!current.isFile() || current.size !== before.size || current.mtimeMs !== before.mtimeMs) {
      fail("Dockerfile build-argument source changed while opening.", "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE");
    }
    const bytes = Buffer.alloc(current.size);
    let offset = 0;
    while (offset < bytes.length) {
      const read = await handle.read(bytes, offset, bytes.length - offset, offset);
      if (read.bytesRead < 1) fail("Dockerfile build-argument source was truncated.", "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE");
      offset += read.bytesRead;
    }
    const after = await handle.stat();
    if (after.size !== current.size || after.mtimeMs !== current.mtimeMs) {
      fail("Dockerfile build-argument source changed while reading.", "DOCKERFILE_OCI_BUILD_INPUT_UNSAFE");
    }
    return bytes;
  } finally { await handle?.close(); }
}

export async function rehashDockerfileBuildArguments(buildArgumentsSource) {
  const bytes = await readSecureBuildArgumentSource(buildArgumentsSource);
  let document;
  try { document = JSON.parse(bytes.toString("utf8")); } catch {
    fail("Dockerfile build-argument source is not valid JSON.", "DOCKERFILE_OCI_BUILD_ARGUMENTS_INVALID");
  }
  exact(document, ["schema", "arguments"], [], "buildArguments", "DOCKERFILE_OCI_BUILD_ARGUMENTS_INVALID");
  if (document.schema !== "sandbox.dockerfile-build-arguments/v1" || !Array.isArray(document.arguments) || document.arguments.length > MAX_BUILD_ARGUMENTS) {
    fail("Dockerfile build-argument source is invalid or exceeds bounds.", "DOCKERFILE_OCI_BUILD_ARGUMENTS_INVALID");
  }
  const seen = new Set();
  const normalized = document.arguments.map((item, index) => {
    exact(item, ["name", "value"], [], `buildArguments.arguments.${index}`, "DOCKERFILE_OCI_BUILD_ARGUMENTS_INVALID");
    if (!BUILD_ARGUMENT_NAME.test(item.name ?? "") || seen.has(item.name) || SECRET_FIELD.test(item.name) ||
        typeof item.value !== "string" || Buffer.byteLength(item.value, "utf8") > MAX_BUILD_ARGUMENT_VALUE_BYTES ||
        item.value.includes("\0") || SECRET_VALUE_MARKER.test(item.value)) {
      fail("Dockerfile build-argument source contains duplicate, secret-shaped, or invalid input.", "DOCKERFILE_OCI_BUILD_ARGUMENTS_REJECTED");
    }
    seen.add(item.name);
    return { name: item.name, value: item.value };
  }).sort((left, right) => Buffer.from(left.name).compare(Buffer.from(right.name)));
  const canonicalSource = { schema: document.schema, arguments: normalized };
  return Object.freeze({ schema: document.schema, argumentCount: normalized.length, digest: dockerfileOciBuildDigest(canonicalSource) });
}

async function readSafeFile(root, relative, maximum, label) {
  const filename = path.resolve(root, relative);
  if (!filename.toLowerCase().startsWith(`${root.toLowerCase()}${path.sep}`)) fail(`${label} escapes the OCI layout.`, "DOCKERFILE_OCI_BUILD_LAYOUT_UNSAFE");
  let before;
  try { before = await lstat(filename); } catch { fail(`${label} is unavailable.`, "DOCKERFILE_OCI_BUILD_GRAPH_INCOMPLETE"); }
  if (!before.isFile() || before.isSymbolicLink() || before.size < 1 || before.size > maximum ||
      path.resolve(await realpath(filename)).toLowerCase() !== filename.toLowerCase()) {
    fail(`${label} must be a bounded regular non-link file.`, "DOCKERFILE_OCI_BUILD_LAYOUT_UNSAFE");
  }
  let handle;
  try {
    handle = await open(filename, "r");
    const current = await handle.stat();
    if (current.size !== before.size || current.mtimeMs !== before.mtimeMs) fail(`${label} changed while opening.`, "DOCKERFILE_OCI_BUILD_LAYOUT_UNSAFE");
    const bytes = Buffer.alloc(current.size);
    let offset = 0;
    while (offset < bytes.length) {
      const read = await handle.read(bytes, offset, Math.min(1024 * 1024, bytes.length - offset), offset);
      if (read.bytesRead < 1) fail(`${label} was truncated.`, "DOCKERFILE_OCI_BUILD_GRAPH_INCOMPLETE");
      offset += read.bytesRead;
    }
    const after = await handle.stat();
    if (after.size !== current.size || after.mtimeMs !== current.mtimeMs) fail(`${label} changed while reading.`, "DOCKERFILE_OCI_BUILD_LAYOUT_UNSAFE");
    return bytes;
  } finally { await handle?.close(); }
}

async function verifySafeFileDigest(root, relative, expected, label) {
  const filename = path.resolve(root, relative);
  if (!filename.toLowerCase().startsWith(`${root.toLowerCase()}${path.sep}`)) fail(`${label} escapes the OCI layout.`, "DOCKERFILE_OCI_BUILD_LAYOUT_UNSAFE");
  let before;
  try { before = await lstat(filename); } catch { fail(`${label} is unavailable.`, "DOCKERFILE_OCI_BUILD_GRAPH_INCOMPLETE"); }
  if (!before.isFile() || before.isSymbolicLink() || before.size !== expected.size || before.size > MAX_LAYER_BYTES ||
      path.resolve(await realpath(filename)).toLowerCase() !== filename.toLowerCase()) {
    fail(`${label} must be the exact bounded regular non-link blob.`, "DOCKERFILE_OCI_BUILD_LAYOUT_UNSAFE");
  }
  let handle;
  try {
    handle = await open(filename, "r");
    const current = await handle.stat();
    if (current.size !== before.size || current.mtimeMs !== before.mtimeMs) fail(`${label} changed while opening.`, "DOCKERFILE_OCI_BUILD_LAYOUT_UNSAFE");
    const hash = createHash("sha256");
    const chunk = Buffer.alloc(1024 * 1024);
    let offset = 0;
    while (offset < current.size) {
      const read = await handle.read(chunk, 0, Math.min(chunk.length, current.size - offset), offset);
      if (read.bytesRead < 1) fail(`${label} was truncated.`, "DOCKERFILE_OCI_BUILD_GRAPH_INCOMPLETE");
      hash.update(chunk.subarray(0, read.bytesRead));
      offset += read.bytesRead;
    }
    const after = await handle.stat();
    if (after.size !== current.size || after.mtimeMs !== current.mtimeMs) fail(`${label} changed while reading.`, "DOCKERFILE_OCI_BUILD_LAYOUT_UNSAFE");
    const actual = `sha256:${hash.digest("hex")}`;
    if (actual !== expected.digest) fail(`${label} bytes do not match their descriptor.`, "DOCKERFILE_OCI_BUILD_GRAPH_TAMPERED");
  } finally { await handle?.close(); }
}

async function verifyBlob(root, value, label, { bufferMaximum = 0 } = {}) {
  const normalized = descriptor(value, label);
  const relative = path.join("blobs", "sha256", normalized.digest.slice(7));
  if (bufferMaximum === 0) {
    await verifySafeFileDigest(root, relative, normalized, label);
    return { descriptor: normalized, bytes: null };
  }
  const bytes = await readSafeFile(root, relative, bufferMaximum, label);
  if (bytes.length !== normalized.size || dockerfileOciBuildDigest(bytes) !== normalized.digest) fail(`${label} bytes do not match their descriptor.`, "DOCKERFILE_OCI_BUILD_GRAPH_TAMPERED");
  return { descriptor: normalized, bytes };
}

function parseJson(bytes, label) {
  let value;
  try { value = JSON.parse(bytes.toString("utf8")); } catch { fail(`${label} is not valid JSON.`, "DOCKERFILE_OCI_BUILD_GRAPH_INVALID"); }
  rejectSecrets(value, label);
  return value;
}

function normalizeStringArray(value, field) {
  if (value === undefined || value === null) return null;
  if (!Array.isArray(value) || value.length < 1 || value.length > 128 || value.some((item) => typeof item !== "string" || item.length < 1 || item.length > 4096)) {
    fail(`${field} must be a bounded string array.`, "DOCKERFILE_OCI_BUILD_RUNTIME_MISMATCH");
  }
  return [...value];
}

function runtimeModelFromConfig(configDocument, layers) {
  if (!isObject(configDocument) || !isObject(configDocument.config) || !isObject(configDocument.rootfs) ||
      configDocument.rootfs.type !== "layers" || !Array.isArray(configDocument.rootfs.diff_ids) ||
      configDocument.rootfs.diff_ids.length !== layers.length || configDocument.rootfs.diff_ids.some((item) => !DIGEST.test(item)) ||
      configDocument.os !== "linux" || !["amd64", "arm64"].includes(configDocument.architecture)) {
    fail("OCI image config structure is invalid.", "DOCKERFILE_OCI_BUILD_GRAPH_INVALID");
  }
  const runtime = configDocument.config;
  if ((Array.isArray(runtime.Env) && runtime.Env.length > 0) || (isObject(runtime.Volumes) && Object.keys(runtime.Volumes).length > 0) ||
      (Array.isArray(runtime.OnBuild) && runtime.OnBuild.length > 0)) {
    fail("Built OCI config contains inherited runtime semantics outside the Dockerfile strict subset.", "DOCKERFILE_OCI_BUILD_HIDDEN_RUNTIME_SEMANTICS");
  }
  const healthcheck = runtime.Healthcheck === undefined || runtime.Healthcheck === null
    ? null
    : normalizeStringArray(runtime.Healthcheck?.Test, "OCI config Healthcheck.Test");
  const exposedContainerPorts = isObject(runtime.ExposedPorts) ? Object.keys(runtime.ExposedPorts).sort() : [];
  return Object.freeze({
    user: typeof runtime.User === "string" ? runtime.User : "",
    entrypoint: normalizeStringArray(runtime.Entrypoint, "OCI config Entrypoint"),
    command: normalizeStringArray(runtime.Cmd, "OCI config Cmd"),
    workingDirectory: typeof runtime.WorkingDir === "string" && runtime.WorkingDir.length > 0 ? runtime.WorkingDir : "/",
    stopSignal: typeof runtime.StopSignal === "string" && runtime.StopSignal.length > 0 ? runtime.StopSignal : "SIGTERM",
    exposedContainerPorts,
    healthcheck,
    platform: Object.freeze({ os: configDocument.os, architecture: configDocument.architecture }),
  });
}

function assertRuntimeEquivalent(preview, actual) {
  const expected = preview.workload.effectivePreview.process;
  const expectedPorts = [...preview.workload.declaredMetadata.exposedContainerPorts].sort();
  const expectedHealthcheck = preview.workload.declaredMetadata.healthcheckDisabled === true ? ["NONE"] : null;
  const comparisons = {
    user: [expected.user, actual.user],
    entrypoint: [expected.entrypoint, actual.entrypoint],
    command: [expected.command, actual.command],
    workingDirectory: [expected.workingDirectory, actual.workingDirectory],
    stopSignal: [expected.stopSignal, actual.stopSignal],
    exposedContainerPorts: [expectedPorts, actual.exposedContainerPorts],
    healthcheck: [expectedHealthcheck, actual.healthcheck],
  };
  const differences = Object.entries(comparisons)
    .filter(([, [left, right]]) => canonicalDockerfileOciBuildJson(left) !== canonicalDockerfileOciBuildJson(right))
    .map(([field]) => field);
  if (differences.length > 0) {
    fail("Built OCI runtime metadata is not equivalent to the strict Dockerfile declaration.", "DOCKERFILE_OCI_BUILD_RUNTIME_MISMATCH", { differences });
  }
}

async function verifyLayout(layoutRoot, output) {
  const root = await assertSafeRoot(layoutRoot);
  const layout = parseJson(await readSafeFile(root, "oci-layout", 4096, "OCI layout marker"), "OCI layout marker");
  exact(layout, ["imageLayoutVersion"], [], "OCI layout marker", "DOCKERFILE_OCI_BUILD_GRAPH_INVALID");
  if (layout.imageLayoutVersion !== "1.0.0") fail("OCI layout version is unsupported.", "DOCKERFILE_OCI_BUILD_GRAPH_INVALID");
  const index = parseJson(await readSafeFile(root, "index.json", MAX_JSON_BYTES, "OCI layout index"), "OCI layout index");
  exact(index, ["schemaVersion", "manifests"], ["mediaType", "annotations"], "OCI layout index", "DOCKERFILE_OCI_BUILD_GRAPH_INVALID");
  if (index.schemaVersion !== 2 || !Array.isArray(index.manifests) || index.manifests.length !== 1) {
    fail("OCI layout index must contain exactly one image manifest.", "DOCKERFILE_OCI_BUILD_GRAPH_INVALID");
  }
  const selected = index.manifests[0];
  const selectedDescriptor = descriptor({ mediaType: selected.mediaType, digest: selected.digest, size: selected.size }, "OCI layout index manifest", {
    mediaTypes: new Set([OCI_MANIFEST]), maximum: MAX_MANIFEST_BYTES,
  });
  if (canonicalDockerfileOciBuildJson(selectedDescriptor) !== canonicalDockerfileOciBuildJson(output.descriptor)) {
    fail("OCI layout subject does not match the signed build output.", "DOCKERFILE_OCI_BUILD_BINDING_INVALID");
  }
  if (selected.platform !== undefined && canonicalDockerfileOciBuildJson(normalizePlatform(selected.platform, "OCI layout index platform")) !== canonicalDockerfileOciBuildJson(output.platform)) {
    fail("OCI layout platform does not match the signed build output.", "DOCKERFILE_OCI_BUILD_BINDING_INVALID");
  }
  const manifestBlob = await verifyBlob(root, selectedDescriptor, "OCI image manifest", { bufferMaximum: MAX_MANIFEST_BYTES });
  const manifest = parseJson(manifestBlob.bytes, "OCI image manifest");
  exact(manifest, ["schemaVersion", "mediaType", "config", "layers"], ["annotations"], "OCI image manifest", "DOCKERFILE_OCI_BUILD_GRAPH_INVALID");
  if (manifest.schemaVersion !== 2 || manifest.mediaType !== OCI_MANIFEST || !Array.isArray(manifest.layers) || manifest.layers.length > MAX_LAYER_COUNT) {
    fail("OCI image manifest is invalid or exceeds graph bounds.", "DOCKERFILE_OCI_BUILD_GRAPH_INVALID");
  }
  const configDescriptor = descriptor(manifest.config, "OCI image config descriptor", { mediaTypes: new Set([OCI_CONFIG]), maximum: MAX_CONFIG_BYTES });
  const layers = manifest.layers.map((item, indexValue) => descriptor(item, `OCI image layer ${indexValue}`, { mediaTypes: OCI_LAYERS }));
  const configBlob = await verifyBlob(root, configDescriptor, "OCI image config", { bufferMaximum: MAX_CONFIG_BYTES });
  for (let indexValue = 0; indexValue < layers.length; indexValue += 1) await verifyBlob(root, layers[indexValue], `OCI image layer ${indexValue}`);
  const config = parseJson(configBlob.bytes, "OCI image config");
  const runtime = runtimeModelFromConfig(config, layers);
  if (canonicalDockerfileOciBuildJson(runtime.platform) !== canonicalDockerfileOciBuildJson(output.platform)) {
    fail("OCI config platform does not match the signed build output.", "DOCKERFILE_OCI_BUILD_BINDING_INVALID");
  }
  const graphCore = {
    layoutVersion: "1.0.0",
    manifest: selectedDescriptor,
    config: configDescriptor,
    layers,
    platform: runtime.platform,
  };
  return Object.freeze({ ...graphCore, graphDigest: dockerfileOciBuildDigest(graphCore), runtime });
}

export function signDockerfileOciBuildReceipt(statement, { privateKey } = {}) {
  if (!privateKey) fail("Dockerfile OCI build receipt signing requires a private key.", "DOCKERFILE_OCI_BUILD_SIGNATURE_INVALID");
  const unsigned = { schema: dockerfileOciBuildEquivalenceSchemas.receipt, statement, signature: { algorithm: "Ed25519", keyId: statement?.keyId, value: "A".repeat(86) } };
  normalizeReceipt(unsigned);
  return Object.freeze({
    schema: dockerfileOciBuildEquivalenceSchemas.receipt,
    statement: structuredClone(statement),
    signature: Object.freeze({ algorithm: "Ed25519", keyId: statement.keyId, value: sign(null, Buffer.from(canonicalDockerfileOciBuildJson(statement)), privateKey).toString("base64url") }),
  });
}

export async function verifyDockerfileOciBuildEquivalence({
  dockerfilePreview,
  buildContext,
  buildArgumentsSource,
  ociLayout,
  buildReceipt,
  trustPolicy,
  now = () => new Date(),
} = {}) {
  if (!isObject(dockerfilePreview) || dockerfilePreview.schema !== "sandbox.dockerfile-workload-ir-preview/v1" ||
      dockerfilePreview.sourceEquivalence?.status !== "VERIFIED_DECLARATIVE_SUBSET" || dockerfilePreview.guarantees?.claimsOciBuildArtifactEquivalence !== false) {
    fail("A verified strict Dockerfile preview is required.", "DOCKERFILE_OCI_BUILD_PREVIEW_INVALID");
  }
  const verifiedReceipt = verifyReceipt(buildReceipt, trustPolicy, dockerfilePreview, now);
  const [contextVerification, buildArgumentsVerification] = await Promise.all([
    rehashDockerfileBuildContext(buildContext),
    rehashDockerfileBuildArguments(buildArgumentsSource),
  ]);
  if (contextVerification.digest !== verifiedReceipt.receipt.statement.buildInputs.contextDigest ||
      buildArgumentsVerification.digest !== verifiedReceipt.receipt.statement.buildInputs.buildArgumentsDigest) {
    fail("Dockerfile context or build-argument content does not match the signed build input receipt.", "DOCKERFILE_OCI_BUILD_BINDING_INVALID");
  }
  const graph = await verifyLayout(ociLayout, verifiedReceipt.receipt.statement.output);
  assertRuntimeEquivalent(dockerfilePreview, graph.runtime);
  const core = {
    schema: dockerfileOciBuildEquivalenceSchemas.verification,
    status: "VERIFIED_BUILT_OCI_EQUIVALENCE",
    dockerfile: {
      inputDigest: dockerfilePreview.input.digest,
      inputSize: dockerfilePreview.input.sizeBytes,
      previewDigest: dockerfilePreview.previewDigest,
      canonicalModelDigest: dockerfilePreview.workload.canonicalModelDigest,
    },
    build: {
      receiptId: verifiedReceipt.receipt.statement.receiptId,
      receiptDigest: verifiedReceipt.receiptDigest,
      receiptIssuer: verifiedReceipt.receipt.statement.issuer,
      receiptKeyId: verifiedReceipt.receipt.statement.keyId,
      receiptIssuedAt: verifiedReceipt.receipt.statement.issuedAt,
      receiptExpiresAt: verifiedReceipt.receipt.statement.expiresAt,
      builder: structuredClone(verifiedReceipt.receipt.statement.builder),
      context: contextVerification,
      buildArguments: buildArgumentsVerification,
      trustPolicyDigest: verifiedReceipt.policy.policyDigest,
    },
    output: {
      reference: verifiedReceipt.receipt.statement.output.reference,
      descriptor: verifiedReceipt.receipt.statement.output.descriptor,
      platform: verifiedReceipt.receipt.statement.output.platform,
      graphDigest: graph.graphDigest,
      configDigest: graph.config.digest,
      layerDigests: Object.freeze(graph.layers.map((item) => item.digest)),
    },
    runtime: graph.runtime,
    guarantees: {
      sourceBytesVerified: true,
      signedBuildInputsVerified: true,
      contextContentRehashed: true,
      buildArgumentsSourceRehashed: true,
      secretValuesExposed: false,
      completeOciGraphRehashed: true,
      runtimeMetadataEquivalent: true,
      sourcePreviewIsRuntimeEvidence: false,
      runtimeExecutionVerified: false,
      executesBuild: false,
      pullsImages: false,
      opensNetwork: false,
      startsRuntime: false,
      admitted: false,
      signedHostCapabilityRequired: true,
      securityDowngrade: false,
    },
  };
  return Object.freeze({ ...core, equivalenceDigest: dockerfileOciBuildDigest(core) });
}

export async function readSecureDockerfileOciBuildJson(filename, label = "Dockerfile OCI build document") {
  if (typeof filename !== "string" || !path.isAbsolute(filename) || filename.includes("\0") || filename.replaceAll("/", "\\").split("\\").includes("..")) {
    fail(`${label} path must be absolute and traversal-free.`, "DOCKERFILE_OCI_BUILD_DOCUMENT_UNSAFE");
  }
  const resolved = path.resolve(filename);
  let info;
  try { info = await lstat(resolved); } catch { fail(`${label} is unavailable.`, "DOCKERFILE_OCI_BUILD_DOCUMENT_UNSAFE"); }
  if (!info.isFile() || info.isSymbolicLink() || info.size < 2 || info.size > MAX_JSON_BYTES || path.resolve(await realpath(resolved)).toLowerCase() !== resolved.toLowerCase()) {
    fail(`${label} must be a bounded regular non-link JSON file.`, "DOCKERFILE_OCI_BUILD_DOCUMENT_UNSAFE");
  }
  let value;
  try { value = JSON.parse(await readFile(resolved, "utf8")); } catch { fail(`${label} is not valid JSON.`, "DOCKERFILE_OCI_BUILD_DOCUMENT_UNSAFE"); }
  rejectSecrets(value, label);
  return value;
}
