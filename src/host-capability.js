import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign,
  verify,
} from "node:crypto";
import {
  lstat,
  open,
  readFile,
  realpath,
} from "node:fs/promises";
import path from "node:path";
import { SandboxError } from "./errors.js";

export const hostCapabilitySchemas = Object.freeze({
  publication: "sandbox.host-capability-publication/v1",
  trustPolicy: "sandbox.host-capability-trust-policy/v1",
  verification: "sandbox.verified-host-capability/v1",
});

const DIGEST = /^sha256:[a-f0-9]{64}$/u;
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u;
const FEATURE = /^[a-z0-9][a-z0-9._-]{0,63}$/u;
const SIGNATURE = /^[A-Za-z0-9_-]{80,128}$/u;
const SECRET_FIELD = /(?:password|private.?key|secret|token|credential|cookie|authorization)/iu;
const BACKENDS = new Set([
  "native-process",
  "native-container",
  "wasm-component",
]);
const MAX_JSON_BYTES = 256 * 1024;
const MAX_POLICY_VALIDITY_SECONDS = 3600;

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function fail(message, code, details = undefined) {
  throw new SandboxError(message, { code, exitCode: 3, details });
}

function rejectSecrets(value, prefix = "document") {
  if (Array.isArray(value)) {
    value.forEach((item, index) => rejectSecrets(item, `${prefix}[${index}]`));
    return;
  }
  if (!isObject(value)) return;
  for (const [key, item] of Object.entries(value)) {
    if (SECRET_FIELD.test(key)) {
      fail(`Host capability input rejected secret-shaped field ${prefix}.${key}.`,
        "HOST_CAPABILITY_SECRET_REJECTED");
    }
    rejectSecrets(item, `${prefix}.${key}`);
  }
}

export function canonicalHostCapabilityJson(value) {
  if (Array.isArray(value)) return value.map(canonicalHostCapabilityJson);
  if (!isObject(value)) return value;
  return Object.fromEntries(Object.keys(value).sort().map((key) => [
    key,
    canonicalHostCapabilityJson(value[key]),
  ]));
}

export function hostCapabilityDigest(value) {
  return `sha256:${createHash("sha256")
    .update(JSON.stringify(canonicalHostCapabilityJson(value)))
    .digest("hex")}`;
}

function exactKeys(value, required, optional, label) {
  if (!isObject(value)) fail(`${label} must be an object.`, "HOST_CAPABILITY_INVALID");
  const allowed = new Set([...required, ...optional]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) fail(`${label}.${key} is not supported.`, "HOST_CAPABILITY_INVALID");
  }
  for (const key of required) {
    if (!(key in value)) fail(`${label}.${key} is required.`, "HOST_CAPABILITY_INVALID");
  }
}

function isoTime(value, field) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u.test(value)) {
    fail(`${field} must be an ISO-8601 UTC timestamp.`, "HOST_CAPABILITY_INVALID");
  }
  const parsed = Date.parse(value);
  if (!Number.isFinite(parsed)) fail(`${field} is invalid.`, "HOST_CAPABILITY_INVALID");
  return parsed;
}

export function normalizeHostCapabilities(input) {
  if (!Array.isArray(input) || input.length < 1 || input.length > 32) {
    fail("Host capability publication must contain 1-32 backend records.", "HOST_CAPABILITY_INVALID");
  }
  const seen = new Set();
  return input.map((item, index) => {
    exactKeys(item, ["backend", "available", "features"], ["reason"], `capabilities[${index}]`);
    if (!BACKENDS.has(item.backend) || seen.has(item.backend) || typeof item.available !== "boolean" ||
        !Array.isArray(item.features) || item.features.length > 64 ||
        item.features.some((feature) => typeof feature !== "string" || !FEATURE.test(feature))) {
      fail("Host capability record is malformed or duplicated.", "HOST_CAPABILITY_INVALID");
    }
    if (item.reason !== undefined && item.reason !== null &&
        (typeof item.reason !== "string" || item.reason.length > 256)) {
      fail("Host capability reason is invalid.", "HOST_CAPABILITY_INVALID");
    }
    seen.add(item.backend);
    return Object.freeze({
      backend: item.backend,
      available: item.available,
      features: Object.freeze([...new Set(item.features)].sort()),
      reason: item.reason ?? null,
    });
  });
}

export function normalizeHostCapabilityTrustPolicy(input) {
  rejectSecrets(input);
  exactKeys(input,
    ["schema", "policyId", "product", "audience", "maxValiditySeconds", "clockSkewSeconds", "keys"],
    [], "trustPolicy");
  if (input.schema !== hostCapabilitySchemas.trustPolicy || input.product !== "Sandbox" ||
      input.audience !== "sandbox.native-admission" || !IDENTIFIER.test(input.policyId ?? "") ||
      !Number.isSafeInteger(input.maxValiditySeconds) || input.maxValiditySeconds < 60 ||
      input.maxValiditySeconds > MAX_POLICY_VALIDITY_SECONDS ||
      !Number.isSafeInteger(input.clockSkewSeconds) || input.clockSkewSeconds < 0 ||
      input.clockSkewSeconds > 120 || !Array.isArray(input.keys) ||
      input.keys.length < 1 || input.keys.length > 16) {
    fail("Host capability trust policy is invalid.", "HOST_CAPABILITY_TRUST_POLICY_INVALID");
  }
  const identities = new Set();
  const keys = input.keys.map((item, index) => {
    exactKeys(item, ["issuer", "keyId", "algorithm", "publicKeyPem", "notBefore", "notAfter", "status"],
      [], `trustPolicy.keys[${index}]`);
    const identity = `${item.issuer}/${item.keyId}`;
    if (!IDENTIFIER.test(item.issuer ?? "") || !IDENTIFIER.test(item.keyId ?? "") ||
        identities.has(identity) || item.algorithm !== "Ed25519" || item.status !== "active" ||
        typeof item.publicKeyPem !== "string" ||
        !item.publicKeyPem.includes("-----BEGIN PUBLIC KEY-----") ||
        /PRIVATE KEY/u.test(item.publicKeyPem)) {
      fail("Host capability trust key is invalid.", "HOST_CAPABILITY_TRUST_POLICY_INVALID");
    }
    const notBefore = isoTime(item.notBefore, `trustPolicy.keys[${index}].notBefore`);
    const notAfter = isoTime(item.notAfter, `trustPolicy.keys[${index}].notAfter`);
    if (notAfter <= notBefore) fail("Host capability trust key validity is invalid.", "HOST_CAPABILITY_TRUST_POLICY_INVALID");
    try {
      const key = createPublicKey(item.publicKeyPem);
      if (key.asymmetricKeyType !== "ed25519") throw new Error("not Ed25519");
    } catch {
      fail("Host capability trust key is not a valid Ed25519 public key.", "HOST_CAPABILITY_TRUST_POLICY_INVALID");
    }
    identities.add(identity);
    return Object.freeze({ ...item });
  });
  const normalized = Object.freeze({
    schema: hostCapabilitySchemas.trustPolicy,
    policyId: input.policyId,
    product: "Sandbox",
    audience: "sandbox.native-admission",
    maxValiditySeconds: input.maxValiditySeconds,
    clockSkewSeconds: input.clockSkewSeconds,
    keys: Object.freeze(keys),
  });
  return Object.freeze({ ...normalized, policyDigest: hostCapabilityDigest(normalized) });
}

function normalizeUnsignedPublication(input) {
  rejectSecrets(input);
  exactKeys(input, [
    "publicationId", "sequence", "issuer", "keyId", "issuedAt", "expiresAt",
    "audience", "candidate", "binding", "host", "capabilities",
  ], [], "publication");
  exactKeys(input.candidate, ["product", "version", "digest"], [], "publication.candidate");
  exactKeys(input.binding, ["intentDigest", "sourceDigest", "sourceReference"], [], "publication.binding");
  exactKeys(input.host, ["hostId", "backendCapabilityDigest"], [], "publication.host");
  if (!IDENTIFIER.test(input.publicationId ?? "") || !Number.isSafeInteger(input.sequence) ||
      input.sequence < 1 || input.sequence > Number.MAX_SAFE_INTEGER ||
      !IDENTIFIER.test(input.issuer ?? "") || !IDENTIFIER.test(input.keyId ?? "") ||
      input.audience !== "sandbox.native-admission" || input.candidate.product !== "Sandbox" ||
      typeof input.candidate.version !== "string" || !/^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/u.test(input.candidate.version) ||
      !DIGEST.test(input.candidate.digest ?? "") || !DIGEST.test(input.binding.intentDigest ?? "") ||
      !DIGEST.test(input.binding.sourceDigest ?? "") ||
      typeof input.binding.sourceReference !== "string" || input.binding.sourceReference.length < 1 ||
      input.binding.sourceReference.length > 2048 || !IDENTIFIER.test(input.host.hostId ?? "") ||
      !DIGEST.test(input.host.backendCapabilityDigest ?? "")) {
    fail("Host capability publication identity or binding is invalid.", "HOST_CAPABILITY_INVALID");
  }
  const normalizedCapabilities = normalizeHostCapabilities(input.capabilities);
  if (hostCapabilityDigest(normalizedCapabilities) !== input.host.backendCapabilityDigest) {
    fail("Host capability backend digest does not match its records.", "HOST_CAPABILITY_DIGEST_MISMATCH");
  }
  isoTime(input.issuedAt, "publication.issuedAt");
  isoTime(input.expiresAt, "publication.expiresAt");
  return Object.freeze({
    publicationId: input.publicationId,
    sequence: input.sequence,
    issuer: input.issuer,
    keyId: input.keyId,
    issuedAt: input.issuedAt,
    expiresAt: input.expiresAt,
    audience: "sandbox.native-admission",
    candidate: Object.freeze({ ...input.candidate }),
    binding: Object.freeze({ ...input.binding }),
    host: Object.freeze({ ...input.host }),
    capabilities: Object.freeze(normalizedCapabilities),
  });
}

export function publishHostCapabilities(input, { privateKey }) {
  const publication = normalizeUnsignedPublication(input);
  let key;
  try {
    key = privateKey?.type === "private" ? privateKey : createPrivateKey(privateKey);
    if (key.asymmetricKeyType !== "ed25519") throw new Error("not Ed25519");
  } catch {
    fail("Host capability signing key is not a valid Ed25519 private key.", "HOST_CAPABILITY_SIGNING_KEY_INVALID");
  }
  const signature = sign(null, Buffer.from(JSON.stringify(canonicalHostCapabilityJson(publication))), key)
    .toString("base64url");
  return Object.freeze({
    schema: hostCapabilitySchemas.publication,
    publication,
    signature: Object.freeze({ algorithm: "Ed25519", keyId: publication.keyId, value: signature }),
  });
}

export function verifyHostCapabilityPublication(envelope, {
  trustPolicy,
  expectedIntentDigest,
  expectedSourceDigest,
  expectedSourceReference,
  expectedCandidateDigest,
  now = () => new Date(),
  replayStore = null,
} = {}) {
  rejectSecrets(envelope);
  exactKeys(envelope, ["schema", "publication", "signature"], [], "envelope");
  exactKeys(envelope.signature, ["algorithm", "keyId", "value"], [], "envelope.signature");
  if (envelope.schema !== hostCapabilitySchemas.publication ||
      envelope.signature.algorithm !== "Ed25519" || !IDENTIFIER.test(envelope.signature.keyId ?? "") ||
      !SIGNATURE.test(envelope.signature.value ?? "")) {
    fail("Signed host capability envelope is malformed.", "HOST_CAPABILITY_INVALID");
  }
  const policy = normalizeHostCapabilityTrustPolicy(trustPolicy);
  const publication = normalizeUnsignedPublication(envelope.publication);
  if (publication.keyId !== envelope.signature.keyId) {
    fail("Host capability signature key ID does not match its publication.", "HOST_CAPABILITY_SIGNATURE_INVALID");
  }
  const trusted = policy.keys.find((key) => key.issuer === publication.issuer && key.keyId === publication.keyId);
  if (!trusted) fail("Host capability issuer or key is not trusted.", "HOST_CAPABILITY_UNTRUSTED_ISSUER");
  const instant = now();
  const nowMs = instant instanceof Date ? instant.getTime() : new Date(instant).getTime();
  if (!Number.isFinite(nowMs)) fail("Host capability verification clock is invalid.", "HOST_CAPABILITY_TIME_INVALID");
  const issuedAt = Date.parse(publication.issuedAt);
  const expiresAt = Date.parse(publication.expiresAt);
  const skew = policy.clockSkewSeconds * 1000;
  if (expiresAt <= issuedAt || expiresAt - issuedAt > policy.maxValiditySeconds * 1000 ||
      nowMs + skew < issuedAt || nowMs - skew > expiresAt ||
      issuedAt < Date.parse(trusted.notBefore) || expiresAt > Date.parse(trusted.notAfter)) {
    fail("Host capability publication is stale, premature, or exceeds its bounded validity.", "HOST_CAPABILITY_EXPIRED");
  }
  if (expectedIntentDigest !== publication.binding.intentDigest ||
      expectedSourceDigest !== publication.binding.sourceDigest ||
      expectedSourceReference !== publication.binding.sourceReference ||
      expectedCandidateDigest !== publication.candidate.digest) {
    fail("Host capability publication does not match the exact workload or product candidate.", "HOST_CAPABILITY_BINDING_MISMATCH");
  }
  const bytes = Buffer.from(JSON.stringify(canonicalHostCapabilityJson(publication)));
  if (!verify(null, bytes, createPublicKey(trusted.publicKeyPem), Buffer.from(envelope.signature.value, "base64url"))) {
    fail("Host capability signature verification failed.", "HOST_CAPABILITY_SIGNATURE_INVALID");
  }
  const publicationDigest = hostCapabilityDigest(envelope);
  const bindingDigest = hostCapabilityDigest({
    intentDigest: publication.binding.intentDigest,
    sourceDigest: publication.binding.sourceDigest,
    sourceReference: publication.binding.sourceReference,
    candidateDigest: publication.candidate.digest,
    backendCapabilityDigest: publication.host.backendCapabilityDigest,
  });
  if (replayStore) replayStore.claim({
    issuer: publication.issuer,
    keyId: publication.keyId,
    hostId: publication.host.hostId,
    publicationId: publication.publicationId,
    sequence: publication.sequence,
    publicationDigest,
    bindingDigest,
  });
  return Object.freeze({
    schema: hostCapabilitySchemas.verification,
    publicationId: publication.publicationId,
    sequence: publication.sequence,
    issuer: publication.issuer,
    keyId: publication.keyId,
    issuedAt: publication.issuedAt,
    expiresAt: publication.expiresAt,
    candidate: publication.candidate,
    binding: publication.binding,
    host: publication.host,
    capabilities: publication.capabilities,
    publicationDigest,
    trustPolicyId: policy.policyId,
    trustPolicyDigest: policy.policyDigest,
    bindingDigest,
    envelope: structuredClone(envelope),
  });
}

export class HostCapabilityReplayStore {
  constructor() {
    this.byPublication = new Map();
    this.latestSequence = new Map();
  }

  claim(record) {
    const identity = `${record.issuer}/${record.keyId}/${record.hostId}`;
    const publicationKey = `${identity}/${record.publicationId}`;
    const previous = this.byPublication.get(publicationKey);
    if (previous) {
      if (previous.publicationDigest !== record.publicationDigest || previous.bindingDigest !== record.bindingDigest) {
        fail("Host capability publication replay changed its signed identity or binding.", "HOST_CAPABILITY_REPLAYED");
      }
      return Object.freeze({ replay: true, idempotent: true });
    }
    const latest = this.latestSequence.get(identity) ?? 0;
    if (record.sequence <= latest) {
      fail("Host capability publication sequence was replayed or rolled back.", "HOST_CAPABILITY_REPLAYED");
    }
    this.byPublication.set(publicationKey, Object.freeze({ ...record }));
    this.latestSequence.set(identity, record.sequence);
    return Object.freeze({ replay: false, idempotent: false });
  }
}

export async function readSecureHostCapabilityJson(filename, label = "host capability") {
  const segments = String(filename).replaceAll("/", "\\").split("\\");
  if (!path.isAbsolute(filename) || segments.includes("..")) {
    fail(`${label} path must be absolute and traversal-free.`, "HOST_CAPABILITY_PATH_UNSAFE");
  }
  let stats;
  try {
    stats = await lstat(filename);
  } catch {
    fail(`${label} file is unavailable.`, "HOST_CAPABILITY_PATH_UNSAFE");
  }
  if (!stats.isFile() || stats.isSymbolicLink() || stats.size > MAX_JSON_BYTES) {
    fail(`${label} file must be a regular non-link JSON file no larger than 256 KiB.`, "HOST_CAPABILITY_PATH_UNSAFE");
  }
  const resolved = await realpath(filename);
  if (path.resolve(filename).toLowerCase() !== path.resolve(resolved).toLowerCase()) {
    fail(`${label} path resolved through an unsafe link.`, "HOST_CAPABILITY_PATH_UNSAFE");
  }
  const handle = await open(resolved, "r");
  let bytes;
  try {
    bytes = await handle.readFile();
  } finally {
    await handle.close();
  }
  if (bytes.length > MAX_JSON_BYTES) fail(`${label} file is too large.`, "HOST_CAPABILITY_PATH_UNSAFE");
  try {
    const value = JSON.parse(bytes.toString("utf8").replace(/^\uFEFF/u, ""));
    rejectSecrets(value);
    return value;
  } catch (error) {
    if (error instanceof SandboxError) throw error;
    fail(`${label} file is not valid JSON.`, "HOST_CAPABILITY_INVALID");
  }
}
