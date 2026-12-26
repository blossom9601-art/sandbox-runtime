import { createHash, createPublicKey, verify } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import path from "node:path";
import { TextDecoder } from "node:util";
import { SandboxError } from "./errors.js";

export const ociArtifactTrustSchemas = Object.freeze({
  trustPolicy: "sandbox.oci-artifact-trust-policy/v1",
  receipt: "sandbox.oci-referrer-trust-receipt/v1",
  decision: "sandbox.verified-oci-artifact-trust/v1",
});

const DIGEST = /^sha256:[a-f0-9]{64}$/u;
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u;
const SIGNATURE = /^[A-Za-z0-9_-]{86}$/u;
const REGISTRY = /^(?:localhost|[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)(?::[1-9][0-9]{0,4})?$/u;
const REPOSITORY = /^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*){0,31}$/u;
const MEDIA_TYPE = /^[A-Za-z0-9][A-Za-z0-9!#$&^_.+/-]{2,254}$/u;
const SUBJECT_REFERENCE = /^(?<registry>(?:localhost|[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)(?::[1-9][0-9]{0,4})?)\/(?<repository>[a-z0-9]+(?:[._-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*){0,31})@(?<digest>sha256:[a-f0-9]{64})$/u;
const SECRET_FIELD = /(?:password|passwd|private.?key|secret|token|credential|cookie|authorization)/iu;
const SECRET_VALUE = /(?:-----BEGIN [A-Z ]*PRIVATE KEY-----|\bBearer\s+[A-Za-z0-9._~+/-]+=*|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b)/u;
const REQUIRED_KINDS = Object.freeze(["provenance", "sbom", "signature"]);
const MAX_JSON_BYTES = 1024 * 1024;
const MAX_RECEIPT_AGE_SECONDS = 7 * 24 * 60 * 60;
const MAX_REFERRERS = 64;

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function fail(message, code, details = undefined) {
  throw new SandboxError(message, { code, exitCode: 3, details });
}

function exact(value, required, optional, label, code = "OCI_ARTIFACT_TRUST_INVALID") {
  if (!isObject(value)) fail(`${label} must be an object.`, code);
  const allowed = new Set([...required, ...optional]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      const display = SECRET_FIELD.test(key) ? "<secret-shaped-field>" : key;
      fail(`${label}.${display} is not supported.`, code);
    }
  }
  for (const key of required) if (!(key in value)) fail(`${label}.${key} is required.`, code);
}

export function canonicalOciArtifactTrustJson(value) {
  if (Array.isArray(value)) return value.map(canonicalOciArtifactTrustJson);
  if (!isObject(value)) return value;
  return Object.fromEntries(
    Object.keys(value).sort().map((key) => [key, canonicalOciArtifactTrustJson(value[key])]),
  );
}

export function ociArtifactTrustDigest(value) {
  return `sha256:${createHash("sha256")
    .update(JSON.stringify(canonicalOciArtifactTrustJson(value)))
    .digest("hex")}`;
}

function rejectSecrets(value, location = "document", depth = 0, count = { value: 0 }) {
  count.value += 1;
  if (depth > 32 || count.value > 4096) {
    fail("OCI trust document exceeds the object depth or node limit.", "OCI_ARTIFACT_TRUST_BOUNDS_EXCEEDED");
  }
  if (Array.isArray(value)) {
    value.forEach((item, index) => rejectSecrets(item, `${location}[${index}]`, depth + 1, count));
    return;
  }
  if (!isObject(value)) {
    if (typeof value === "string" && SECRET_VALUE.test(value)) {
      fail(`OCI trust document contains a secret-shaped value at ${location}.`, "OCI_ARTIFACT_TRUST_SECRET_REJECTED");
    }
    return;
  }
  for (const [key, item] of Object.entries(value)) {
    if (SECRET_FIELD.test(key)) {
      fail(`OCI trust document contains a secret-shaped field at ${location}.`, "OCI_ARTIFACT_TRUST_SECRET_REJECTED");
    }
    rejectSecrets(item, `${location}.${key}`, depth + 1, count);
  }
}

function timestamp(value, field) {
  if (typeof value !== "string" ||
      !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u.test(value) ||
      !Number.isFinite(Date.parse(value))) {
    fail(`${field} must be an ISO-8601 UTC timestamp.`, "OCI_ARTIFACT_TRUST_TIME_INVALID");
  }
  return value;
}

function digest(value, field) {
  if (!DIGEST.test(value ?? "")) {
    fail(`${field} must be a lowercase SHA-256 digest.`, "OCI_ARTIFACT_TRUST_BINDING_INVALID");
  }
  return value;
}

function mediaType(value, field) {
  if (typeof value !== "string" || !MEDIA_TYPE.test(value)) {
    fail(`${field} must be a bounded media type.`, "OCI_ARTIFACT_TRUST_MEDIA_TYPE_INVALID");
  }
  return value;
}

function identifier(value, field) {
  if (!IDENTIFIER.test(value ?? "")) {
    fail(`${field} is invalid.`, "OCI_ARTIFACT_TRUST_IDENTITY_INVALID");
  }
  return value;
}

function normalizeRepository(value, field) {
  exact(value, ["registry", "repository"], [], field, "OCI_ARTIFACT_TRUST_POLICY_INVALID");
  if (!REGISTRY.test(value.registry ?? "") || !REPOSITORY.test(value.repository ?? "")) {
    fail(`${field} is invalid.`, "OCI_ARTIFACT_TRUST_POLICY_INVALID");
  }
  return Object.freeze({ registry: value.registry, repository: value.repository });
}

function normalizeKey(value, field) {
  exact(
    value,
    ["issuer", "keyId", "algorithm", "publicKeyPem", "notBefore", "notAfter", "status"],
    [],
    field,
    "OCI_ARTIFACT_TRUST_POLICY_INVALID",
  );
  if (!IDENTIFIER.test(value.issuer ?? "") || !IDENTIFIER.test(value.keyId ?? "") ||
      value.algorithm !== "Ed25519" || value.status !== "active" ||
      typeof value.publicKeyPem !== "string" || !value.publicKeyPem.includes("-----BEGIN PUBLIC KEY-----") ||
      /PRIVATE KEY/u.test(value.publicKeyPem)) {
    fail(`${field} is invalid.`, "OCI_ARTIFACT_TRUST_POLICY_INVALID");
  }
  timestamp(value.notBefore, `${field}.notBefore`);
  timestamp(value.notAfter, `${field}.notAfter`);
  let key;
  try {
    key = createPublicKey(value.publicKeyPem);
    if (key.asymmetricKeyType !== "ed25519") throw new Error("not Ed25519");
  } catch {
    fail(`${field} must contain an Ed25519 public key.`, "OCI_ARTIFACT_TRUST_POLICY_INVALID");
  }
  return Object.freeze({ ...value, publicKey: key });
}

function normalizeRequiredReferrer(value, field) {
  exact(value, ["kind", "artifactTypes", "minimum", "maximum"], [], field, "OCI_ARTIFACT_TRUST_POLICY_INVALID");
  if (!REQUIRED_KINDS.includes(value.kind) || !Array.isArray(value.artifactTypes) ||
      value.artifactTypes.length < 1 || value.artifactTypes.length > 16 ||
      value.artifactTypes.some((item) => typeof item !== "string" || !MEDIA_TYPE.test(item)) ||
      !Number.isSafeInteger(value.minimum) || value.minimum < 1 || value.minimum > 8 ||
      !Number.isSafeInteger(value.maximum) || value.maximum < value.minimum || value.maximum > 8) {
    fail(`${field} is invalid.`, "OCI_ARTIFACT_TRUST_POLICY_INVALID");
  }
  const artifactTypes = [...new Set(value.artifactTypes)].sort();
  if (artifactTypes.length !== value.artifactTypes.length) {
    fail(`${field}.artifactTypes contains duplicates.`, "OCI_ARTIFACT_TRUST_POLICY_INVALID");
  }
  return Object.freeze({ ...value, artifactTypes: Object.freeze(artifactTypes) });
}

function normalizePolicy(value) {
  rejectSecrets(value);
  exact(
    value,
    ["schema", "policyId", "product", "audience", "maxReceiptAgeSeconds", "clockSkewSeconds", "minimumSequence", "allowedRepositories", "requiredReferrers", "keys", "revocations"],
    [],
    "trustPolicy",
    "OCI_ARTIFACT_TRUST_POLICY_INVALID",
  );
  if (value.schema !== ociArtifactTrustSchemas.trustPolicy || value.product !== "Sandbox" ||
      value.audience !== "sandbox.oci-artifact-trust" || !IDENTIFIER.test(value.policyId ?? "") ||
      !Number.isSafeInteger(value.maxReceiptAgeSeconds) || value.maxReceiptAgeSeconds < 60 ||
      value.maxReceiptAgeSeconds > MAX_RECEIPT_AGE_SECONDS ||
      !Number.isSafeInteger(value.clockSkewSeconds) || value.clockSkewSeconds < 0 || value.clockSkewSeconds > 120 ||
      !Number.isSafeInteger(value.minimumSequence) || value.minimumSequence < 1 ||
      !Array.isArray(value.allowedRepositories) || value.allowedRepositories.length < 1 || value.allowedRepositories.length > 64 ||
      !Array.isArray(value.requiredReferrers) || value.requiredReferrers.length !== REQUIRED_KINDS.length ||
      !Array.isArray(value.keys) || value.keys.length < 1 || value.keys.length > 16) {
    fail("OCI artifact trust policy is invalid.", "OCI_ARTIFACT_TRUST_POLICY_INVALID");
  }
  const allowedRepositories = value.allowedRepositories.map((item, index) =>
    normalizeRepository(item, `trustPolicy.allowedRepositories[${index}]`));
  const repositoryIds = allowedRepositories.map((item) => `${item.registry}/${item.repository}`);
  if (new Set(repositoryIds).size !== repositoryIds.length) {
    fail("OCI artifact trust policy repositories contain duplicates.", "OCI_ARTIFACT_TRUST_POLICY_INVALID");
  }
  const requiredReferrers = value.requiredReferrers.map((item, index) =>
    normalizeRequiredReferrer(item, `trustPolicy.requiredReferrers[${index}]`));
  const kinds = requiredReferrers.map((item) => item.kind).sort();
  if (JSON.stringify(kinds) !== JSON.stringify(REQUIRED_KINDS)) {
    fail("OCI artifact trust policy must define signature, SBOM, and provenance referrers exactly once.", "OCI_ARTIFACT_TRUST_POLICY_INVALID");
  }
  const keys = value.keys.map((item, index) => normalizeKey(item, `trustPolicy.keys[${index}]`));
  const keyIds = keys.map((item) => `${item.issuer}/${item.keyId}`);
  if (new Set(keyIds).size !== keyIds.length) {
    fail("OCI artifact trust policy keys contain duplicates.", "OCI_ARTIFACT_TRUST_POLICY_INVALID");
  }
  exact(value.revocations, ["keyIds", "digests"], [], "trustPolicy.revocations", "OCI_ARTIFACT_TRUST_POLICY_INVALID");
  if (!Array.isArray(value.revocations.keyIds) || value.revocations.keyIds.length > 64 ||
      value.revocations.keyIds.some((item) => !IDENTIFIER.test(item)) ||
      !Array.isArray(value.revocations.digests) || value.revocations.digests.length > 1024 ||
      value.revocations.digests.some((item) => !DIGEST.test(item)) ||
      new Set(value.revocations.keyIds).size !== value.revocations.keyIds.length ||
      new Set(value.revocations.digests).size !== value.revocations.digests.length) {
    fail("OCI artifact trust policy revocations are invalid.", "OCI_ARTIFACT_TRUST_POLICY_INVALID");
  }
  return Object.freeze({
    ...structuredClone(value),
    allowedRepositories: Object.freeze(allowedRepositories),
    requiredReferrers: Object.freeze(requiredReferrers),
    keys: Object.freeze(keys),
    policyDigest: ociArtifactTrustDigest(value),
  });
}

function normalizeSubject(value, field = "receipt.statement.subject") {
  exact(value, ["reference", "digest", "size", "mediaType"], [], field);
  const match = SUBJECT_REFERENCE.exec(value.reference ?? "");
  if (!match || match.groups.digest !== value.digest || !Number.isSafeInteger(value.size) ||
      value.size < 1 || value.size > Number.MAX_SAFE_INTEGER) {
    fail(`${field} must bind one digest-pinned OCI subject.`, "OCI_ARTIFACT_TRUST_BINDING_INVALID");
  }
  return Object.freeze({
    reference: value.reference,
    registry: match.groups.registry,
    repository: match.groups.repository,
    digest: digest(value.digest, `${field}.digest`),
    size: value.size,
    mediaType: mediaType(value.mediaType, `${field}.mediaType`),
  });
}

function normalizeReferrer(value, subjectDigest, field) {
  exact(value, ["kind", "digest", "size", "mediaType", "artifactType", "subjectDigest"], [], field);
  if (!REQUIRED_KINDS.includes(value.kind) || !Number.isSafeInteger(value.size) ||
      value.size < 1 || value.size > Number.MAX_SAFE_INTEGER || value.subjectDigest !== subjectDigest) {
    fail(`${field} is invalid or does not bind the subject.`, "OCI_ARTIFACT_TRUST_REFERRER_INVALID");
  }
  return Object.freeze({
    kind: value.kind,
    digest: digest(value.digest, `${field}.digest`),
    size: value.size,
    mediaType: mediaType(value.mediaType, `${field}.mediaType`),
    artifactType: mediaType(value.artifactType, `${field}.artifactType`),
    subjectDigest: digest(value.subjectDigest, `${field}.subjectDigest`),
  });
}

function normalizeEnvelope(value) {
  rejectSecrets(value);
  exact(value, ["schema", "statement", "signature"], [], "receipt");
  exact(
    value.statement,
    ["receiptId", "sequence", "issuer", "keyId", "issuedAt", "expiresAt", "audience", "referrersApi", "complete", "subject", "referrers"],
    [],
    "receipt.statement",
  );
  exact(value.signature, ["algorithm", "keyId", "value"], [], "receipt.signature");
  const statement = value.statement;
  if (value.schema !== ociArtifactTrustSchemas.receipt ||
      !IDENTIFIER.test(statement.receiptId ?? "") || !Number.isSafeInteger(statement.sequence) || statement.sequence < 1 ||
      !IDENTIFIER.test(statement.issuer ?? "") || !IDENTIFIER.test(statement.keyId ?? "") ||
      statement.audience !== "sandbox.oci-artifact-trust" || statement.referrersApi !== "oci-distribution-spec-v1.1" ||
      statement.complete !== true || value.signature.algorithm !== "Ed25519" ||
      value.signature.keyId !== statement.keyId || !SIGNATURE.test(value.signature.value ?? "")) {
    fail("OCI referrer trust receipt envelope is invalid.", "OCI_ARTIFACT_TRUST_RECEIPT_INVALID");
  }
  timestamp(statement.issuedAt, "receipt.statement.issuedAt");
  timestamp(statement.expiresAt, "receipt.statement.expiresAt");
  const subject = normalizeSubject(statement.subject);
  if (!Array.isArray(statement.referrers) || statement.referrers.length < REQUIRED_KINDS.length ||
      statement.referrers.length > MAX_REFERRERS) {
    fail("OCI referrer trust receipt has an invalid referrer count.", "OCI_ARTIFACT_TRUST_REFERRER_INVALID");
  }
  const referrers = statement.referrers.map((item, index) =>
    normalizeReferrer(item, subject.digest, `receipt.statement.referrers[${index}]`));
  if (new Set(referrers.map((item) => item.digest)).size !== referrers.length) {
    fail("OCI referrer trust receipt contains duplicate digests.", "OCI_ARTIFACT_TRUST_REFERRER_INVALID");
  }
  return Object.freeze({
    schema: value.schema,
    statement: Object.freeze({ ...structuredClone(statement), subject, referrers: Object.freeze(referrers) }),
    signature: Object.freeze({ ...value.signature }),
  });
}

export class OciArtifactTrustReplayStore {
  #sequences = new Map();

  accept(repository, issuer, keyId, sequence) {
    const scope = `${repository}/${issuer}/${keyId}`;
    const previous = this.#sequences.get(scope) ?? 0;
    if (sequence <= previous) {
      fail("OCI artifact trust receipt was replayed or rolled back.", "OCI_ARTIFACT_TRUST_REPLAY_REJECTED");
    }
    this.#sequences.set(scope, sequence);
  }
}

export function verifyOciArtifactTrustEnvelope(envelopeInput, {
  trustPolicy: policyInput,
  expectedSubjectDigest,
  expectedReference,
  replayStore = null,
  now = () => new Date(),
} = {}) {
  const envelope = normalizeEnvelope(envelopeInput);
  const policy = normalizePolicy(policyInput);
  const statement = envelope.statement;
  if (!DIGEST.test(expectedSubjectDigest ?? "") || statement.subject.digest !== expectedSubjectDigest ||
      typeof expectedReference !== "string" || statement.subject.reference !== expectedReference) {
    fail("OCI subject digest or reference does not match the expected image.", "OCI_ARTIFACT_TRUST_BINDING_MISMATCH");
  }
  if (!policy.allowedRepositories.some((item) =>
    item.registry === statement.subject.registry && item.repository === statement.subject.repository)) {
    fail("OCI subject repository is not allowed by policy.", "OCI_ARTIFACT_TRUST_REPOSITORY_UNAPPROVED");
  }
  const trusted = policy.keys.find((item) =>
    item.issuer === statement.issuer && item.keyId === statement.keyId);
  if (!trusted || policy.revocations.keyIds.includes(statement.keyId)) {
    fail("OCI referrer trust signer is absent, inactive, or revoked.", "OCI_ARTIFACT_TRUST_UNTRUSTED");
  }
  const nowMs = new Date(now()).getTime();
  const issuedAt = Date.parse(statement.issuedAt);
  const expiresAt = Date.parse(statement.expiresAt);
  const skew = policy.clockSkewSeconds * 1000;
  if (!Number.isFinite(nowMs) || statement.sequence < policy.minimumSequence ||
      issuedAt < Date.parse(trusted.notBefore) || issuedAt > Date.parse(trusted.notAfter) ||
      nowMs + skew < issuedAt || nowMs - issuedAt > policy.maxReceiptAgeSeconds * 1000 + skew ||
      expiresAt <= issuedAt || nowMs - skew >= expiresAt) {
    fail("OCI referrer trust receipt is stale, premature, expired, or below the sequence floor.", "OCI_ARTIFACT_TRUST_RECEIPT_EXPIRED");
  }
  for (const requirement of policy.requiredReferrers) {
    const matched = statement.referrers.filter((item) => item.kind === requirement.kind);
    if (matched.length < requirement.minimum || matched.length > requirement.maximum ||
        matched.some((item) => !requirement.artifactTypes.includes(item.artifactType))) {
      fail(`OCI ${requirement.kind} referrer requirement is not satisfied.`, "OCI_ARTIFACT_TRUST_REFERRER_POLICY_DENIED");
    }
  }
  if (statement.referrers.some((item) => policy.revocations.digests.includes(item.digest))) {
    fail("OCI referrer digest is revoked.", "OCI_ARTIFACT_TRUST_REFERRER_REVOKED");
  }
  const signatureBytes = Buffer.from(envelope.signature.value, "base64url");
  if (signatureBytes.length !== 64 || !verify(
    null,
    Buffer.from(JSON.stringify(canonicalOciArtifactTrustJson(envelopeInput.statement))),
    trusted.publicKey,
    signatureBytes,
  )) {
    fail("OCI referrer trust receipt signature is invalid.", "OCI_ARTIFACT_TRUST_SIGNATURE_INVALID");
  }
  replayStore?.accept(
    `${statement.subject.registry}/${statement.subject.repository}`,
    statement.issuer,
    statement.keyId,
    statement.sequence,
  );
  const verifiedReferrers = [...statement.referrers]
    .sort((left, right) => left.kind.localeCompare(right.kind) || left.digest.localeCompare(right.digest))
    .map((item) => Object.freeze({ ...item }));
  return Object.freeze({
    schema: ociArtifactTrustSchemas.decision,
    status: "VERIFIED",
    promotion: "NO_GO",
    admission: false,
    securityDowngrade: false,
    subject: Object.freeze({
      reference: statement.subject.reference,
      digest: statement.subject.digest,
      size: statement.subject.size,
      mediaType: statement.subject.mediaType,
    }),
    verifiedSigner: Object.freeze({
      issuer: statement.issuer,
      keyId: statement.keyId,
      policyId: policy.policyId,
      policyDigest: policy.policyDigest,
    }),
    verifiedReferrers: Object.freeze(verifiedReferrers),
    receiptDigest: ociArtifactTrustDigest(envelope),
    blockers: Object.freeze([
      "OCI_GRAPH_VERIFICATION_REQUIRED",
      "WORKLOAD_ADMISSION_REQUIRED",
      "SUPPORTED_HOST_ACCEPTANCE_REQUIRED",
    ]),
  });
}

export async function readSecureOciArtifactTrustJson(filename, label = "OCI artifact trust document") {
  if (typeof filename !== "string" || !path.isAbsolute(filename) || filename.includes("\0") ||
      filename.replaceAll("/", "\\").split("\\").includes("..")) {
    fail(`${label} path must be absolute and traversal-free.`, "OCI_ARTIFACT_TRUST_PATH_UNSAFE");
  }
  let before;
  try {
    before = await lstat(filename);
  } catch {
    fail(`${label} is unavailable.`, "OCI_ARTIFACT_TRUST_PATH_UNSAFE");
  }
  if (!before.isFile() || before.isSymbolicLink() || before.size < 2 || before.size > MAX_JSON_BYTES) {
    fail(`${label} must be a bounded regular non-link JSON file.`, "OCI_ARTIFACT_TRUST_PATH_UNSAFE");
  }
  const resolved = await realpath(filename);
  if (path.resolve(resolved).toLowerCase() !== path.resolve(filename).toLowerCase()) {
    fail(`${label} resolved through a link.`, "OCI_ARTIFACT_TRUST_PATH_UNSAFE");
  }
  const noFollow = fsConstants.O_NOFOLLOW ?? 0;
  const handle = await open(resolved, fsConstants.O_RDONLY | noFollow);
  let bytes;
  try {
    const during = await handle.stat();
    if (!during.isFile() || during.size !== before.size || during.size > MAX_JSON_BYTES) {
      fail(`${label} changed before reading.`, "OCI_ARTIFACT_TRUST_PATH_UNSAFE");
    }
    bytes = await handle.readFile();
    const after = await handle.stat();
    if (after.size !== during.size || after.mtimeMs !== during.mtimeMs) {
      fail(`${label} changed while reading.`, "OCI_ARTIFACT_TRUST_PATH_UNSAFE");
    }
  } finally {
    await handle.close();
  }
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes).replace(/^\uFEFF/u, "");
  } catch {
    fail(`${label} must be valid UTF-8.`, "OCI_ARTIFACT_TRUST_INVALID");
  }
  try {
    const value = JSON.parse(text);
    rejectSecrets(value);
    return value;
  } catch (error) {
    if (error instanceof SandboxError) throw error;
    fail(`${label} is not valid JSON.`, "OCI_ARTIFACT_TRUST_INVALID");
  }
}
