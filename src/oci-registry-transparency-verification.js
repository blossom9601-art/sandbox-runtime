import { createHash, createPublicKey, verify } from "node:crypto";
import { TextDecoder } from "node:util";
import { SandboxError } from "./errors.js";
import {
  canonicalOciArtifactTrustJson,
  ociArtifactTrustDigest,
  readSecureOciArtifactTrustJson,
} from "./oci-artifact-trust.js";
import { verifyOciArtifactPayloadSet } from "./oci-artifact-payload-verification.js";

export const ociRegistryTransparencySchemas = Object.freeze({
  policy: "sandbox.oci-registry-transparency-policy/v1",
  evidence: "sandbox.oci-registry-transparency-evidence/v1",
  decision: "sandbox.verified-oci-registry-transparency/v1",
});

const DIGEST = /^sha256:[a-f0-9]{64}$/u;
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u;
const SEMVER = /^(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)\.(?:0|[1-9][0-9]*)(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$/u;
const REGISTRY = /^(?:localhost|[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)(?::[1-9][0-9]{0,4})?$/u;
const REPOSITORY = /^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*){0,31}$/u;
const REFERENCE = /^(?<registry>(?:localhost|[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)(?::[1-9][0-9]{0,4})?)\/(?<repository>[a-z0-9]+(?:[._-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*){0,31})@(?<digest>sha256:[a-f0-9]{64})$/u;
const MEDIA_TYPE = /^[A-Za-z0-9][A-Za-z0-9!#$&^_.+/-]{2,254}$/u;
const BASE64URL_SIGNATURE = /^[A-Za-z0-9_-]{86}$/u;
const SECRET_FIELD = /(?:password|passwd|private.?key|secret|token|credential|cookie|authorization)/iu;
const SECRET_VALUE = /(?:-----BEGIN [A-Z ]*PRIVATE KEY-----|\bBearer\s+[A-Za-z0-9._~+/-]+=*|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b)/u;
const AUTHORITY_KINDS = Object.freeze(["sigstore-rekor-v0.3-subset", "notation-rfc3161-v1-subset"]);
const REQUIRED_KINDS = Object.freeze(["provenance", "sbom", "signature"]);
const MAX_REFERRERS = 64;
const MAX_NODES = 8192;
const MAX_DEPTH = 40;

function fail(message, code, details = undefined) {
  throw new SandboxError(message, { code, exitCode: 3, details });
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function exact(value, required, optional, label, code = "OCI_REGISTRY_TRANSPARENCY_INVALID") {
  if (!isObject(value)) fail(`${label} must be an object.`, code);
  const allowed = new Set([...required, ...optional]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) fail(`${label}.${SECRET_FIELD.test(key) ? "<secret-shaped-field>" : key} is not supported.`, code);
  }
  for (const key of required) if (!(key in value)) fail(`${label}.${key} is required.`, code);
}

function rejectSecrets(value, label = "document", depth = 0, count = { value: 0 }) {
  count.value += 1;
  if (depth > MAX_DEPTH || count.value > MAX_NODES) fail(`${label} exceeds JSON bounds.`, "OCI_REGISTRY_TRANSPARENCY_BOUNDS_EXCEEDED");
  if (Array.isArray(value)) return value.forEach((item, index) => rejectSecrets(item, `${label}[${index}]`, depth + 1, count));
  if (!isObject(value)) {
    if (typeof value === "string" && (value.length > 65536 || SECRET_VALUE.test(value))) fail(`${label} contains a secret-shaped or oversized value.`, "OCI_REGISTRY_TRANSPARENCY_SECRET_REJECTED");
    return;
  }
  for (const [key, item] of Object.entries(value)) {
    if (SECRET_FIELD.test(key)) fail(`${label} contains a secret-shaped field.`, "OCI_REGISTRY_TRANSPARENCY_SECRET_REJECTED");
    rejectSecrets(item, `${label}.${key}`, depth + 1, count);
  }
}

function timestamp(value, label) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u.test(value) || !Number.isFinite(Date.parse(value))) {
    fail(`${label} must be an ISO-8601 UTC timestamp.`, "OCI_REGISTRY_TRANSPARENCY_TIME_INVALID");
  }
  return value;
}

function digest(value, label) {
  if (!DIGEST.test(value ?? "")) fail(`${label} must be a lowercase SHA-256 digest.`, "OCI_REGISTRY_TRANSPARENCY_BINDING_INVALID");
  return value;
}

function identifier(value, label) {
  if (!IDENTIFIER.test(value ?? "")) fail(`${label} is invalid.`, "OCI_REGISTRY_TRANSPARENCY_IDENTITY_INVALID");
  return value;
}

export function canonicalOciRegistryTransparencyJson(value) {
  return canonicalOciArtifactTrustJson(value);
}

export function ociRegistryTransparencyDigest(value) {
  return ociArtifactTrustDigest(value);
}

function canonicalBytes(value) {
  return Buffer.from(JSON.stringify(canonicalOciRegistryTransparencyJson(value)));
}

function sha256Bytes(value) {
  return createHash("sha256").update(value).digest();
}

function digestBytes(value) {
  return `sha256:${sha256Bytes(value).toString("hex")}`;
}

function normalizeDescriptor(value, subjectDigest, label) {
  exact(value, ["kind", "digest", "size", "mediaType", "artifactType", "subjectDigest"], [], label);
  if (!REQUIRED_KINDS.includes(value.kind) || !DIGEST.test(value.digest ?? "") || !Number.isSafeInteger(value.size) || value.size < 1 ||
      value.size > Number.MAX_SAFE_INTEGER || !MEDIA_TYPE.test(value.mediaType ?? "") || !MEDIA_TYPE.test(value.artifactType ?? "") || value.subjectDigest !== subjectDigest) {
    fail(`${label} is invalid or cross-subject.`, "OCI_REGISTRY_TRANSPARENCY_GRAPH_INVALID");
  }
  return Object.freeze({ ...value });
}

function normalizeSubject(value, label) {
  exact(value, ["reference", "digest", "size", "mediaType"], [], label);
  const match = REFERENCE.exec(value.reference ?? "");
  if (!match || match.groups.digest !== value.digest || !Number.isSafeInteger(value.size) || value.size < 1 || !MEDIA_TYPE.test(value.mediaType ?? "")) {
    fail(`${label} is not one digest-pinned OCI subject.`, "OCI_REGISTRY_TRANSPARENCY_BINDING_INVALID");
  }
  return Object.freeze({ ...value, registry: match.groups.registry, repository: match.groups.repository });
}

function normalizePolicy(value) {
  rejectSecrets(value, "transparency policy");
  exact(value, ["schema", "policyId", "product", "audience", "maxEvidenceAgeSeconds", "clockSkewSeconds", "minimumSequence", "allowedRepositories", "authorities", "revocations"], [], "transparency policy", "OCI_REGISTRY_TRANSPARENCY_POLICY_INVALID");
  if (value.schema !== ociRegistryTransparencySchemas.policy || value.product !== "Sandbox" || value.audience !== "sandbox.oci-registry-transparency" ||
      !IDENTIFIER.test(value.policyId ?? "") || !Number.isSafeInteger(value.maxEvidenceAgeSeconds) || value.maxEvidenceAgeSeconds < 60 || value.maxEvidenceAgeSeconds > 604800 ||
      !Number.isSafeInteger(value.clockSkewSeconds) || value.clockSkewSeconds < 0 || value.clockSkewSeconds > 300 ||
      !Number.isSafeInteger(value.minimumSequence) || value.minimumSequence < 1 || !Array.isArray(value.allowedRepositories) || value.allowedRepositories.length < 1 || value.allowedRepositories.length > 32 ||
      !Array.isArray(value.authorities) || value.authorities.length < 1 || value.authorities.length > 16) {
    fail("OCI registry transparency policy identity or bounds are invalid.", "OCI_REGISTRY_TRANSPARENCY_POLICY_INVALID");
  }
  const allowedRepositories = value.allowedRepositories.map((item, index) => {
    exact(item, ["registry", "repository"], [], `transparency policy.allowedRepositories[${index}]`, "OCI_REGISTRY_TRANSPARENCY_POLICY_INVALID");
    if (!REGISTRY.test(item.registry ?? "") || !REPOSITORY.test(item.repository ?? "")) fail("Transparency policy repository is invalid.", "OCI_REGISTRY_TRANSPARENCY_POLICY_INVALID");
    return Object.freeze({ ...item });
  });
  if (new Set(allowedRepositories.map((item) => `${item.registry}/${item.repository}`)).size !== allowedRepositories.length) fail("Transparency policy contains duplicate repositories.", "OCI_REGISTRY_TRANSPARENCY_POLICY_INVALID");
  const authorities = value.authorities.map((item, index) => {
    exact(item, ["authorityId", "keyId", "kind", "algorithm", "publicKeyPem", "notBefore", "notAfter", "status"], [], `transparency policy.authorities[${index}]`, "OCI_REGISTRY_TRANSPARENCY_POLICY_INVALID");
    if (!IDENTIFIER.test(item.authorityId ?? "") || !IDENTIFIER.test(item.keyId ?? "") || !AUTHORITY_KINDS.includes(item.kind) || item.algorithm !== "Ed25519" ||
        item.status !== "active" || typeof item.publicKeyPem !== "string" || !item.publicKeyPem.includes("-----BEGIN PUBLIC KEY-----") || /PRIVATE KEY/u.test(item.publicKeyPem)) {
      fail("Transparency authority is invalid.", "OCI_REGISTRY_TRANSPARENCY_POLICY_INVALID");
    }
    timestamp(item.notBefore, "transparency authority.notBefore");
    timestamp(item.notAfter, "transparency authority.notAfter");
    let publicKey;
    try {
      publicKey = createPublicKey(item.publicKeyPem);
      if (publicKey.asymmetricKeyType !== "ed25519") throw new Error("not Ed25519");
    } catch {
      fail("Transparency authority key must be Ed25519.", "OCI_REGISTRY_TRANSPARENCY_POLICY_INVALID");
    }
    return Object.freeze({ ...item, publicKey });
  });
  if (new Set(authorities.map((item) => `${item.authorityId}/${item.keyId}/${item.kind}`)).size !== authorities.length) fail("Transparency policy contains duplicate authorities.", "OCI_REGISTRY_TRANSPARENCY_POLICY_INVALID");
  exact(value.revocations, ["keyIds", "evidenceIds", "digests"], [], "transparency policy.revocations", "OCI_REGISTRY_TRANSPARENCY_POLICY_INVALID");
  for (const [key, list] of Object.entries(value.revocations)) {
    if (!Array.isArray(list) || list.length > 128 || list.some((item) => key === "digests" ? !DIGEST.test(item) : !IDENTIFIER.test(item))) fail("Transparency revocation list is invalid.", "OCI_REGISTRY_TRANSPARENCY_POLICY_INVALID");
    if (new Set(list).size !== list.length) fail("Transparency revocation list contains duplicates.", "OCI_REGISTRY_TRANSPARENCY_POLICY_INVALID");
  }
  return Object.freeze({ ...structuredClone(value), allowedRepositories: Object.freeze(allowedRepositories), authorities: Object.freeze(authorities), policyDigest: ociRegistryTransparencyDigest(value) });
}

function normalizeGraph(value, expectedSubject) {
  exact(value, ["api", "registry", "repository", "observedAt", "subject", "referrers", "graphDigest"], [], "registry graph");
  timestamp(value.observedAt, "registry graph.observedAt");
  if (value.api !== "oci-distribution-spec-v1.1" || !REGISTRY.test(value.registry ?? "") || !REPOSITORY.test(value.repository ?? "") ||
      !Array.isArray(value.referrers) || value.referrers.length < 3 || value.referrers.length > MAX_REFERRERS) fail("Offline registry graph identity or bounds are invalid.", "OCI_REGISTRY_TRANSPARENCY_GRAPH_INVALID");
  const subject = normalizeSubject(value.subject, "registry graph.subject");
  if (subject.reference !== expectedSubject.reference || subject.digest !== expectedSubject.digest || subject.size !== expectedSubject.size || subject.mediaType !== expectedSubject.mediaType ||
      value.registry !== subject.registry || value.repository !== subject.repository) fail("Offline registry graph is cross-subject or cross-repository.", "OCI_REGISTRY_TRANSPARENCY_BINDING_INVALID");
  const referrers = value.referrers.map((item, index) => normalizeDescriptor(item, subject.digest, `registry graph.referrers[${index}]`));
  if (new Set(referrers.map((item) => item.digest)).size !== referrers.length) fail("Offline registry graph contains duplicate referrers.", "OCI_REGISTRY_TRANSPARENCY_GRAPH_INVALID");
  const normalized = {
    api: value.api,
    registry: value.registry,
    repository: value.repository,
    observedAt: value.observedAt,
    subject: { reference: subject.reference, digest: subject.digest, size: subject.size, mediaType: subject.mediaType },
    referrers: [...referrers].sort((left, right) => left.kind.localeCompare(right.kind) || left.digest.localeCompare(right.digest)),
  };
  if (value.graphDigest !== ociRegistryTransparencyDigest(normalized)) fail("Offline registry graph digest is invalid.", "OCI_REGISTRY_TRANSPARENCY_GRAPH_TAMPERED");
  return Object.freeze({ ...normalized, graphDigest: value.graphDigest });
}

function normalizeBinding(value, expectedCandidateVersion, payloadDecision, payloadSetInput, graph) {
  exact(value, ["candidateVersion", "candidateDigest", "subject", "registryGraphDigest", "receiptDigest", "payloadSetDigest", "payloadDecisionDigest"], [], "transparency binding");
  const subject = normalizeSubject(value.subject, "transparency binding.subject");
  const expectedPayloadSetDigest = ociRegistryTransparencyDigest(payloadSetInput);
  const expectedPayloadDecisionDigest = ociRegistryTransparencyDigest(payloadDecision);
  if (!SEMVER.test(value.candidateVersion ?? "") || value.candidateVersion !== expectedCandidateVersion || value.candidateDigest !== payloadDecision.subject.digest ||
      subject.reference !== payloadDecision.subject.reference || subject.digest !== payloadDecision.subject.digest || subject.size !== payloadDecision.subject.size || subject.mediaType !== payloadDecision.subject.mediaType ||
      value.registryGraphDigest !== graph.graphDigest || value.receiptDigest !== payloadDecision.receiptDigest || value.payloadSetDigest !== expectedPayloadSetDigest || value.payloadDecisionDigest !== expectedPayloadDecisionDigest) {
    fail("Transparency evidence is not bound to the exact candidate, subject, receipt, payload set and decision.", "OCI_REGISTRY_TRANSPARENCY_BINDING_INVALID");
  }
  return Object.freeze({ ...structuredClone(value), subject: Object.freeze({ reference: subject.reference, digest: subject.digest, size: subject.size, mediaType: subject.mediaType }) });
}

function merkleRootFromInclusion(leaf, index, treeSize, hashes) {
  if (!Number.isSafeInteger(index) || index < 0 || !Number.isSafeInteger(treeSize) || treeSize < 1 || index >= treeSize || !Array.isArray(hashes) || hashes.length > 64) {
    fail("Sigstore inclusion proof bounds are invalid.", "OCI_REGISTRY_TRANSPARENCY_PROOF_INVALID");
  }
  let node = leaf;
  let position = index;
  let last = treeSize - 1;
  for (const item of hashes) {
    if (!/^[a-f0-9]{64}$/u.test(item ?? "")) fail("Sigstore inclusion proof hash is invalid.", "OCI_REGISTRY_TRANSPARENCY_PROOF_INVALID");
    const sibling = Buffer.from(item, "hex");
    if ((position & 1) === 1 || position === last) {
      node = sha256Bytes(Buffer.concat([Buffer.from([1]), sibling, node]));
      while ((position & 1) === 0 && position !== 0) {
        position >>= 1;
        last >>= 1;
      }
    } else {
      node = sha256Bytes(Buffer.concat([Buffer.from([1]), node, sibling]));
    }
    position >>= 1;
    last >>= 1;
  }
  if (last !== 0) fail("Sigstore inclusion proof is incomplete.", "OCI_REGISTRY_TRANSPARENCY_PROOF_INVALID");
  return node;
}

function normalizeProof(value, kind, binding, issuedAt, authority, evidenceCore) {
  const bindingBytes = canonicalBytes(binding);
  const bindingDigest = digestBytes(bindingBytes);
  let signatureValue;
  if (kind === "sigstore-rekor-v0.3-subset") {
    exact(value, ["format", "logIndex", "integratedTime", "bindingDigest", "leafHash", "checkpoint", "inclusionHashes", "signedEntryTimestamp"], [], "transparency proof");
    exact(value.checkpoint, ["origin", "treeSize", "rootHash"], [], "transparency proof.checkpoint");
    timestamp(value.integratedTime, "transparency proof.integratedTime");
    if (value.format !== "sigstore-rekor-bundle/v0.3-subset" || value.bindingDigest !== bindingDigest || value.integratedTime !== issuedAt ||
        !IDENTIFIER.test(value.checkpoint.origin ?? "") || value.checkpoint.treeSize < 1 || !Number.isSafeInteger(value.checkpoint.treeSize)) fail("Sigstore transparency proof identity is invalid.", "OCI_REGISTRY_TRANSPARENCY_PROOF_INVALID");
    const leaf = sha256Bytes(Buffer.concat([Buffer.from([0]), bindingBytes]));
    if (value.leafHash !== `sha256:${leaf.toString("hex")}`) fail("Sigstore transparency leaf does not bind the evidence.", "OCI_REGISTRY_TRANSPARENCY_PROOF_INVALID");
    const root = merkleRootFromInclusion(leaf, value.logIndex, value.checkpoint.treeSize, value.inclusionHashes);
    if (value.checkpoint.rootHash !== `sha256:${root.toString("hex")}`) fail("Sigstore transparency inclusion root is invalid.", "OCI_REGISTRY_TRANSPARENCY_PROOF_INVALID");
    signatureValue = value.signedEntryTimestamp;
  } else {
    exact(value, ["format", "serialNumber", "genTime", "bindingDigest", "messageImprint", "timestampSignature"], [], "timestamp proof");
    timestamp(value.genTime, "timestamp proof.genTime");
    if (value.format !== "notation-timestamp/v1-subset" || !IDENTIFIER.test(value.serialNumber ?? "") || value.genTime !== issuedAt || value.bindingDigest !== bindingDigest || value.messageImprint !== bindingDigest) {
      fail("Notation timestamp proof is invalid.", "OCI_REGISTRY_TRANSPARENCY_PROOF_INVALID");
    }
    signatureValue = value.timestampSignature;
  }
  if (!BASE64URL_SIGNATURE.test(signatureValue ?? "") || !verify(null, canonicalBytes(evidenceCore), authority.publicKey, Buffer.from(signatureValue, "base64url"))) {
    fail("Transparency or timestamp authority signature is invalid.", "OCI_REGISTRY_TRANSPARENCY_SIGNATURE_INVALID");
  }
  return Object.freeze({ ...structuredClone(value) });
}

function evidenceCore(value) {
  const proof = { ...value.statement.proof };
  delete proof.signedEntryTimestamp;
  delete proof.timestampSignature;
  return { schema: value.schema, statement: { ...value.statement, proof } };
}

export class OciRegistryTransparencyReplayStore {
  #scopes = new Map();

  accept(repository, authorityId, keyId, sequence, evidenceId) {
    const scope = `${repository}/${authorityId}/${keyId}`;
    const previous = this.#scopes.get(scope);
    if (previous && (sequence <= previous.sequence || evidenceId === previous.evidenceId)) fail("OCI registry transparency evidence was replayed or rolled back.", "OCI_REGISTRY_TRANSPARENCY_REPLAY_REJECTED");
    this.#scopes.set(scope, { sequence, evidenceId });
  }
}

export function verifyOciRegistryTransparencyEvidence(evidenceInput, {
  transparencyPolicy: policyInput,
  receipt,
  trustPolicy,
  payloadSet,
  expectedCandidateVersion,
  expectedSubjectDigest,
  expectedReference,
  replayStore = null,
  now = () => new Date(),
} = {}) {
  rejectSecrets(evidenceInput, "transparency evidence");
  exact(evidenceInput, ["schema", "statement"], [], "transparency evidence");
  exact(evidenceInput.statement, ["evidenceId", "sequence", "authorityId", "keyId", "kind", "issuedAt", "expiresAt", "audience", "binding", "registryGraph", "proof"], [], "transparency evidence.statement");
  const statement = evidenceInput.statement;
  if (evidenceInput.schema !== ociRegistryTransparencySchemas.evidence || !IDENTIFIER.test(statement.evidenceId ?? "") || !Number.isSafeInteger(statement.sequence) || statement.sequence < 1 ||
      !IDENTIFIER.test(statement.authorityId ?? "") || !IDENTIFIER.test(statement.keyId ?? "") || !AUTHORITY_KINDS.includes(statement.kind) || statement.audience !== "sandbox.oci-registry-transparency" || !SEMVER.test(expectedCandidateVersion ?? "")) {
    fail("OCI registry transparency evidence identity is invalid.", "OCI_REGISTRY_TRANSPARENCY_INVALID");
  }
  timestamp(statement.issuedAt, "transparency evidence.statement.issuedAt");
  timestamp(statement.expiresAt, "transparency evidence.statement.expiresAt");
  const policy = normalizePolicy(policyInput);
  const authority = policy.authorities.find((item) => item.authorityId === statement.authorityId && item.keyId === statement.keyId && item.kind === statement.kind);
  if (!authority || policy.revocations.keyIds.includes(statement.keyId) || policy.revocations.evidenceIds.includes(statement.evidenceId)) fail("Transparency authority or evidence is untrusted or revoked.", "OCI_REGISTRY_TRANSPARENCY_UNTRUSTED");
  const nowMs = new Date(now()).getTime();
  const issuedAtMs = Date.parse(statement.issuedAt);
  const expiresAtMs = Date.parse(statement.expiresAt);
  const skew = policy.clockSkewSeconds * 1000;
  if (!Number.isFinite(nowMs) || statement.sequence < policy.minimumSequence || issuedAtMs < Date.parse(authority.notBefore) || issuedAtMs > Date.parse(authority.notAfter) ||
      nowMs + skew < issuedAtMs || nowMs - issuedAtMs > policy.maxEvidenceAgeSeconds * 1000 + skew || expiresAtMs <= issuedAtMs || nowMs - skew >= expiresAtMs) {
    fail("Transparency evidence is stale, premature, expired, or below the sequence floor.", "OCI_REGISTRY_TRANSPARENCY_EXPIRED");
  }
  const payloadDecision = verifyOciArtifactPayloadSet(payloadSet, { receipt, trustPolicy, expectedSubjectDigest, expectedReference, now });
  const graph = normalizeGraph(statement.registryGraph, payloadDecision.subject);
  if (!policy.allowedRepositories.some((item) => item.registry === graph.registry && item.repository === graph.repository)) fail("Offline registry graph repository is not approved.", "OCI_REGISTRY_TRANSPARENCY_REPOSITORY_UNAPPROVED");
  const expectedReferrers = payloadDecision.verifiedPayloads.map((item) => {
    const receiptItem = receipt.statement.referrers.find((candidate) => candidate.kind === item.kind);
    return receiptItem;
  }).sort((left, right) => left.kind.localeCompare(right.kind) || left.digest.localeCompare(right.digest));
  if (graph.referrers.length !== expectedReferrers.length || graph.referrers.some((item, index) => JSON.stringify(canonicalOciRegistryTransparencyJson(item)) !== JSON.stringify(canonicalOciRegistryTransparencyJson(expectedReferrers[index])))) {
    fail("Offline registry graph is incomplete or does not match the signed payload descriptor set.", "OCI_REGISTRY_TRANSPARENCY_GRAPH_MISMATCH");
  }
  if (Date.parse(graph.observedAt) > issuedAtMs + skew || issuedAtMs - Date.parse(graph.observedAt) > policy.maxEvidenceAgeSeconds * 1000 + skew) fail("Offline registry graph observation is stale or after the transparency proof.", "OCI_REGISTRY_TRANSPARENCY_EXPIRED");
  const binding = normalizeBinding(statement.binding, expectedCandidateVersion, payloadDecision, payloadSet, graph);
  if (policy.revocations.digests.some((item) => [binding.candidateDigest, binding.registryGraphDigest, binding.receiptDigest, binding.payloadSetDigest, binding.payloadDecisionDigest].includes(item))) fail("A transparency-bound digest is revoked.", "OCI_REGISTRY_TRANSPARENCY_UNTRUSTED");
  const proof = normalizeProof(statement.proof, statement.kind, binding, statement.issuedAt, authority, evidenceCore(evidenceInput));
  replayStore?.accept(`${graph.registry}/${graph.repository}`, statement.authorityId, statement.keyId, statement.sequence, statement.evidenceId);
  return Object.freeze({
    schema: ociRegistryTransparencySchemas.decision,
    status: "SOURCE_VERIFIED_NO_GO",
    promotion: "NO_GO",
    admission: false,
    externalRegistryContact: false,
    securityDowngrade: false,
    candidate: Object.freeze({ version: binding.candidateVersion, digest: binding.candidateDigest }),
    subject: payloadDecision.subject,
    receiptDigest: binding.receiptDigest,
    payloadSetDigest: binding.payloadSetDigest,
    payloadDecisionDigest: binding.payloadDecisionDigest,
    registryGraphDigest: binding.registryGraphDigest,
    evidenceDigest: ociRegistryTransparencyDigest(evidenceInput),
    verifiedAuthority: Object.freeze({ authorityId: statement.authorityId, keyId: statement.keyId, kind: statement.kind, policyId: policy.policyId, policyDigest: policy.policyDigest }),
    verifiedReferrers: Object.freeze(graph.referrers.map((item) => Object.freeze({ ...item }))),
    verifiedPayloads: payloadDecision.verifiedPayloads,
    proof: Object.freeze({ format: proof.format, issuedAt: statement.issuedAt, expiresAt: statement.expiresAt, sequence: statement.sequence }),
    blockers: Object.freeze(["REAL_REGISTRY_ENUMERATION_REQUIRED", "PRODUCTION_SIGNER_CUSTODY_RECEIPT_REQUIRED", "OWNER_OPERATED_RECEIPT_REQUIRED", "WORKLOAD_ADMISSION_REQUIRED", "SUPPORTED_HOST_ACCEPTANCE_REQUIRED"]),
  });
}

export async function readSecureOciRegistryTransparencyJson(filename, label = "OCI registry transparency document") {
  const value = await readSecureOciArtifactTrustJson(filename, label);
  rejectSecrets(value, label);
  return value;
}
