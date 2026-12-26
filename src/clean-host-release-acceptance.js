import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign,
  verify,
} from "node:crypto";
import { lstat, open, realpath } from "node:fs/promises";
import path from "node:path";
import { SandboxError } from "./errors.js";

const DIGEST = /^sha256:[a-f0-9]{64}$/u;
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u;
const FILE_NAME = /^[A-Za-z0-9][A-Za-z0-9._+-]{0,127}$/u;
const SEMVER = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/u;
const SIGNATURE = /^[A-Za-z0-9_-]{80,128}$/u;
const SECRET_FIELD = /(?:password|private.?key|secret|token|credential|cookie|authorization)/iu;
const MAX_JSON_BYTES = 1024 * 1024;
const MAX_RECEIPT_AGE_SECONDS = 86400;

const ARTIFACT_KINDS = Object.freeze(["package", "sbom", "provenance"]);
const COMMON_CHECKS = Object.freeze([
  "supply-chain.package-signature",
  "supply-chain.sbom-signature",
  "supply-chain.provenance-signature",
  "install.clean-host",
  "upgrade.previous-supported",
  "rollback.previous-supported",
  "cleanup.no-residue",
  "backup.create",
  "restore.round-trip",
]);
const MAC_CHECKS = Object.freeze({
  "selinux-enforcing": "mac.selinux-enforcing",
  "apparmor-enforce": "mac.apparmor-enforce",
  "windows-acl": "mac.windows-acl",
});

export const cleanHostReleaseAcceptanceSchemas = Object.freeze({
  plan: "sandbox.clean-host-release-acceptance-plan/v1",
  platformObservation: "sandbox.clean-host-platform-observation/v1",
  observation: "sandbox.clean-host-release-acceptance-observation/v1",
  attestation: "sandbox.release-artifact-attestation/v1",
  receipt: "sandbox.clean-host-release-acceptance-receipt/v1",
  trustPolicy: "sandbox.clean-host-release-acceptance-trust-policy/v1",
  decision: "sandbox.clean-host-release-acceptance-decision/v1",
});

function object(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function fail(message, code, details = undefined) {
  throw new SandboxError(message, { code, exitCode: 3, details });
}

function exact(value, required, optional, label, code = "CLEAN_HOST_ACCEPTANCE_INVALID") {
  if (!object(value)) fail(`${label} must be an object.`, code);
  const allowed = new Set([...required, ...optional]);
  for (const key of Object.keys(value)) if (!allowed.has(key)) fail(`${label}.${key} is not supported.`, code);
  for (const key of required) if (!(key in value)) fail(`${label}.${key} is required.`, code);
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (!object(value)) return value;
  return Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonical(value[key])]));
}

export function cleanHostReleaseAcceptanceDigest(value) {
  return `sha256:${createHash("sha256").update(JSON.stringify(canonical(value))).digest("hex")}`;
}

function rejectSecrets(value, prefix = "document") {
  if (Array.isArray(value)) return value.forEach((item, index) => rejectSecrets(item, `${prefix}[${index}]`));
  if (!object(value)) return;
  for (const [key, item] of Object.entries(value)) {
    if (SECRET_FIELD.test(key)) fail(`Clean-host acceptance rejected secret-shaped field ${prefix}.${key}.`, "CLEAN_HOST_ACCEPTANCE_SECRET_REJECTED");
    rejectSecrets(item, `${prefix}.${key}`);
  }
}

function digest(value, field) {
  if (!DIGEST.test(value ?? "")) fail(`${field} must be a SHA-256 digest.`, "CLEAN_HOST_ACCEPTANCE_BINDING_INVALID");
  return value;
}

function identifier(value, field) {
  if (!IDENTIFIER.test(value ?? "")) fail(`${field} is invalid.`, "CLEAN_HOST_ACCEPTANCE_IDENTITY_INVALID");
  return value;
}

function timestamp(value, field) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u.test(value) || !Number.isFinite(Date.parse(value))) {
    fail(`${field} must be an ISO-8601 UTC timestamp.`, "CLEAN_HOST_ACCEPTANCE_TIME_INVALID");
  }
  return value;
}

function normalizeCandidate(value, field = "candidate") {
  exact(value, ["product", "version", "digest"], [], field);
  if (value.product !== "Sandbox" || !SEMVER.test(value.version ?? "")) fail(`${field} must identify an exact Sandbox semantic-version candidate.`, "CLEAN_HOST_ACCEPTANCE_CANDIDATE_INVALID");
  return Object.freeze({ product: "Sandbox", version: value.version, digest: digest(value.digest, `${field}.digest`) });
}

function normalizeHost(value, field = "host") {
  exact(value, ["id", "os", "kernel", "arch"], [], field);
  return Object.freeze(Object.fromEntries(Object.entries(value).map(([key, item]) => [key, identifier(item, `${field}.${key}`)])));
}

function normalizeArtifact(value, expectedKind, field) {
  exact(value, ["kind", "name", "sha256", "mediaType"], [], field);
  if (value.kind !== expectedKind || !FILE_NAME.test(value.name ?? "") || typeof value.mediaType !== "string" || value.mediaType.length < 3 || value.mediaType.length > 128) {
    fail(`${field} is not the required ${expectedKind} artifact.`, "CLEAN_HOST_ACCEPTANCE_ARTIFACT_INVALID");
  }
  return Object.freeze({ ...value, sha256: digest(value.sha256, `${field}.sha256`) });
}

function normalizeArtifactSet(value, field = "artifacts") {
  exact(value, ARTIFACT_KINDS, [], field);
  return Object.freeze(Object.fromEntries(ARTIFACT_KINDS.map((kind) => [kind, normalizeArtifact(value[kind], kind, `${field}.${kind}`)])));
}

function requiredChecks(macPolicy) {
  const macCheck = MAC_CHECKS[macPolicy];
  if (!macCheck) fail("macPolicy must be selinux-enforcing, apparmor-enforce or windows-acl.", "CLEAN_HOST_ACCEPTANCE_MAC_POLICY_INVALID");
  return Object.freeze([...COMMON_CHECKS, macCheck]);
}

export function requiredCleanHostReleaseAcceptanceChecks(macPolicy) {
  return requiredChecks(macPolicy);
}

export function createCleanHostReleaseAcceptancePlan({ campaignId, candidate, host, macPolicy, artifacts, baselineDigest, previousVersion, backupScopeDigest }) {
  rejectSecrets({ campaignId, candidate, host, macPolicy, artifacts, baselineDigest, previousVersion, backupScopeDigest });
  const normalizedCandidate = normalizeCandidate(candidate);
  if (!SEMVER.test(previousVersion ?? "") || previousVersion === normalizedCandidate.version) fail("previousVersion must be a distinct supported semantic version.", "CLEAN_HOST_ACCEPTANCE_VERSION_INVALID");
  const checks = requiredChecks(macPolicy);
  const body = Object.freeze({
    schema: cleanHostReleaseAcceptanceSchemas.plan,
    campaignId: identifier(campaignId, "campaignId"),
    status: "NOT_RUN",
    promotion: "NO_GO",
    candidate: normalizedCandidate,
    host: normalizeHost(host),
    macPolicy,
    artifacts: normalizeArtifactSet(artifacts),
    bindings: Object.freeze({
      baselineDigest: digest(baselineDigest, "baselineDigest"),
      backupScopeDigest: digest(backupScopeDigest, "backupScopeDigest"),
      previousVersion,
    }),
    requiredChecks: checks.map((id) => Object.freeze({ id, required: true })),
    execution: Object.freeze({
      runner: "tools/clean-host-release-acceptance-runner.mjs",
      explicitConfirmation: "EXECUTE-SANDBOX-CLEAN-HOST-ACCEPTANCE",
      shellEvaluation: false,
      outboundNetworkRequired: false,
      newOutputRequired: true,
    }),
  });
  return Object.freeze({ ...body, planDigest: cleanHostReleaseAcceptanceDigest(body) });
}

function normalizePlan(value) {
  rejectSecrets(value);
  exact(value, ["schema", "campaignId", "status", "promotion", "candidate", "host", "macPolicy", "artifacts", "bindings", "requiredChecks", "execution", "planDigest"], [], "plan");
  if (value.schema !== cleanHostReleaseAcceptanceSchemas.plan || value.status !== "NOT_RUN" || value.promotion !== "NO_GO") fail("Clean-host acceptance plan is invalid.", "CLEAN_HOST_ACCEPTANCE_PLAN_INVALID");
  identifier(value.campaignId, "plan.campaignId");
  normalizeCandidate(value.candidate, "plan.candidate");
  normalizeHost(value.host, "plan.host");
  normalizeArtifactSet(value.artifacts, "plan.artifacts");
  exact(value.bindings, ["baselineDigest", "backupScopeDigest", "previousVersion"], [], "plan.bindings");
  digest(value.bindings.baselineDigest, "plan.bindings.baselineDigest");
  digest(value.bindings.backupScopeDigest, "plan.bindings.backupScopeDigest");
  if (!SEMVER.test(value.bindings.previousVersion ?? "") || value.bindings.previousVersion === value.candidate.version) fail("Plan version binding is invalid.", "CLEAN_HOST_ACCEPTANCE_VERSION_INVALID");
  const checks = requiredChecks(value.macPolicy);
  if (!Array.isArray(value.requiredChecks) || value.requiredChecks.length !== checks.length || value.requiredChecks.some((item, index) => !object(item) || item.id !== checks[index] || item.required !== true || Object.keys(item).length !== 2)) fail("Plan required checks changed.", "CLEAN_HOST_ACCEPTANCE_PLAN_INVALID");
  exact(value.execution, ["runner", "explicitConfirmation", "shellEvaluation", "outboundNetworkRequired", "newOutputRequired"], [], "plan.execution");
  if (value.execution.runner !== "tools/clean-host-release-acceptance-runner.mjs" || value.execution.explicitConfirmation !== "EXECUTE-SANDBOX-CLEAN-HOST-ACCEPTANCE" || value.execution.shellEvaluation !== false || value.execution.outboundNetworkRequired !== false || value.execution.newOutputRequired !== true) fail("Plan execution contract changed.", "CLEAN_HOST_ACCEPTANCE_PLAN_INVALID");
  const { planDigest, ...body } = value;
  if (planDigest !== cleanHostReleaseAcceptanceDigest(body)) fail("Plan digest mismatch.", "CLEAN_HOST_ACCEPTANCE_PLAN_DIGEST_MISMATCH");
  return Object.freeze(structuredClone(value));
}

function normalizeKey(item, field) {
  exact(item, ["issuer", "keyId", "algorithm", "publicKeyPem", "notBefore", "notAfter", "status"], [], field);
  if (!IDENTIFIER.test(item.issuer ?? "") || !IDENTIFIER.test(item.keyId ?? "") || item.algorithm !== "Ed25519" || item.status !== "active" || typeof item.publicKeyPem !== "string" || !item.publicKeyPem.includes("-----BEGIN PUBLIC KEY-----") || /PRIVATE KEY/u.test(item.publicKeyPem)) fail(`${field} is invalid.`, "CLEAN_HOST_ACCEPTANCE_TRUST_POLICY_INVALID");
  timestamp(item.notBefore, `${field}.notBefore`);
  timestamp(item.notAfter, `${field}.notAfter`);
  try { if (createPublicKey(item.publicKeyPem).asymmetricKeyType !== "ed25519") throw new Error("not Ed25519"); } catch { fail(`${field} must contain an Ed25519 public key.`, "CLEAN_HOST_ACCEPTANCE_TRUST_POLICY_INVALID"); }
  return Object.freeze({ ...item });
}

function normalizePolicy(value) {
  rejectSecrets(value);
  exact(value, ["schema", "policyId", "product", "audience", "maxReceiptAgeSeconds", "clockSkewSeconds", "minimumSequence", "keys", "allowedTargets"], [], "trustPolicy");
  if (value.schema !== cleanHostReleaseAcceptanceSchemas.trustPolicy || value.product !== "Sandbox" || value.audience !== "sandbox.clean-host-release-acceptance" || !IDENTIFIER.test(value.policyId ?? "") || !Number.isSafeInteger(value.maxReceiptAgeSeconds) || value.maxReceiptAgeSeconds < 60 || value.maxReceiptAgeSeconds > MAX_RECEIPT_AGE_SECONDS || !Number.isSafeInteger(value.clockSkewSeconds) || value.clockSkewSeconds < 0 || value.clockSkewSeconds > 120 || !Number.isSafeInteger(value.minimumSequence) || value.minimumSequence < 1 || !Array.isArray(value.keys) || value.keys.length < 1 || value.keys.length > 16 || !Array.isArray(value.allowedTargets) || value.allowedTargets.length < 1 || value.allowedTargets.length > 64) fail("Clean-host trust policy is invalid.", "CLEAN_HOST_ACCEPTANCE_TRUST_POLICY_INVALID");
  const keys = value.keys.map((item, index) => normalizeKey(item, `trustPolicy.keys[${index}]`));
  const allowedTargets = value.allowedTargets.map((item, index) => {
    exact(item, ["host", "macPolicies"], [], `trustPolicy.allowedTargets[${index}]`);
    if (!Array.isArray(item.macPolicies) || item.macPolicies.length < 1 || item.macPolicies.some((policy) => !(policy in MAC_CHECKS))) fail("Target MAC policy allowlist is invalid.", "CLEAN_HOST_ACCEPTANCE_TRUST_POLICY_INVALID");
    return Object.freeze({ host: normalizeHost(item.host, `trustPolicy.allowedTargets[${index}].host`), macPolicies: Object.freeze([...new Set(item.macPolicies)]) });
  });
  return Object.freeze({ ...value, keys: Object.freeze(keys), allowedTargets: Object.freeze(allowedTargets), policyDigest: cleanHostReleaseAcceptanceDigest(value) });
}

function normalizeAttestationEnvelope(value, kind) {
  exact(value, ["schema", "attestation", "signature"], [], `${kind}Attestation`);
  exact(value.attestation, ["attestationId", "sequence", "issuer", "keyId", "issuedAt", "audience", "kind", "candidateDigest", "subjectDigest"], [], `${kind}Attestation.attestation`);
  exact(value.signature, ["algorithm", "keyId", "value"], [], `${kind}Attestation.signature`);
  const body = value.attestation;
  if (value.schema !== cleanHostReleaseAcceptanceSchemas.attestation || body.audience !== "sandbox.release-artifact" || body.kind !== kind || !IDENTIFIER.test(body.attestationId ?? "") || !Number.isSafeInteger(body.sequence) || body.sequence < 1 || !IDENTIFIER.test(body.issuer ?? "") || !IDENTIFIER.test(body.keyId ?? "") || value.signature.algorithm !== "Ed25519" || value.signature.keyId !== body.keyId || !SIGNATURE.test(value.signature.value ?? "")) fail(`Signed ${kind} attestation is invalid.`, "CLEAN_HOST_ACCEPTANCE_ATTESTATION_INVALID");
  timestamp(body.issuedAt, `${kind}Attestation.attestation.issuedAt`);
  digest(body.candidateDigest, `${kind}Attestation.attestation.candidateDigest`);
  digest(body.subjectDigest, `${kind}Attestation.attestation.subjectDigest`);
  return Object.freeze(structuredClone(value));
}

export function signReleaseArtifactAttestation(input, { signingKey }) {
  const envelope = normalizeAttestationEnvelope({ schema: cleanHostReleaseAcceptanceSchemas.attestation, attestation: input, signature: { algorithm: "Ed25519", keyId: input?.keyId, value: "A".repeat(86) } }, input?.kind);
  let key;
  try { key = signingKey?.type === "private" ? signingKey : createPrivateKey(signingKey); if (key.asymmetricKeyType !== "ed25519") throw new Error("not Ed25519"); } catch { fail("Artifact attestation signing key is invalid.", "CLEAN_HOST_ACCEPTANCE_SIGNING_KEY_INVALID"); }
  return Object.freeze({ ...envelope, signature: Object.freeze({ algorithm: "Ed25519", keyId: input.keyId, value: sign(null, Buffer.from(JSON.stringify(canonical(input))), key).toString("base64url") }) });
}

function normalizeUnsignedReceipt(value, plan) {
  exact(value, ["receiptId", "sequence", "issuer", "keyId", "issuedAt", "audience", "planDigest", "campaignId", "candidate", "host", "macPolicy", "supplyChain", "checks", "artifacts", "status"], [], "receipt");
  if (!IDENTIFIER.test(value.receiptId ?? "") || !Number.isSafeInteger(value.sequence) || value.sequence < 1 || !IDENTIFIER.test(value.issuer ?? "") || !IDENTIFIER.test(value.keyId ?? "") || value.audience !== "sandbox.clean-host-release-acceptance" || !DIGEST.test(value.planDigest ?? "") || !IDENTIFIER.test(value.campaignId ?? "") || !(value.macPolicy in MAC_CHECKS) || !["PASSED", "FAILED", "NOT_RUN"].includes(value.status)) fail("Clean-host receipt identity is invalid.", "CLEAN_HOST_ACCEPTANCE_RECEIPT_INVALID");
  timestamp(value.issuedAt, "receipt.issuedAt");
  normalizeCandidate(value.candidate, "receipt.candidate");
  normalizeHost(value.host, "receipt.host");
  exact(value.supplyChain, ARTIFACT_KINDS, [], "receipt.supplyChain");
  for (const kind of ARTIFACT_KINDS) normalizeAttestationEnvelope(value.supplyChain[kind], kind);
  const checks = requiredChecks(value.macPolicy);
  if (!Array.isArray(value.checks) || value.checks.length !== checks.length) fail("Receipt must contain every check exactly once.", "CLEAN_HOST_ACCEPTANCE_CHECKS_INCOMPLETE");
  const seen = new Set();
  for (const [index, item] of value.checks.entries()) {
    exact(item, ["id", "status", "evidenceDigest"], ["reasonCode"], `receipt.checks[${index}]`);
    if (!checks.includes(item.id) || seen.has(item.id) || !["PASSED", "FAILED", "NOT_RUN"].includes(item.status) || !DIGEST.test(item.evidenceDigest ?? "") || (item.reasonCode !== undefined && !IDENTIFIER.test(item.reasonCode))) fail("Receipt check is invalid or duplicated.", "CLEAN_HOST_ACCEPTANCE_CHECKS_INCOMPLETE");
    seen.add(item.id);
  }
  if (!Array.isArray(value.artifacts) || value.artifacts.length < 1 || value.artifacts.length > 64) fail("Receipt evidence artifacts are required.", "CLEAN_HOST_ACCEPTANCE_ARTIFACT_INVALID");
  for (const [index, item] of value.artifacts.entries()) {
    exact(item, ["name", "sha256", "mediaType"], [], `receipt.artifacts[${index}]`);
    if (!FILE_NAME.test(item.name ?? "") || !DIGEST.test(item.sha256 ?? "") || typeof item.mediaType !== "string" || item.mediaType.length > 128) fail("Receipt evidence artifact is invalid.", "CLEAN_HOST_ACCEPTANCE_ARTIFACT_INVALID");
  }
  const derived = value.checks.every((item) => item.status === "PASSED") ? "PASSED" : value.checks.some((item) => item.status === "FAILED") ? "FAILED" : "NOT_RUN";
  if (derived !== value.status) fail("Receipt status contradicts its checks.", "CLEAN_HOST_ACCEPTANCE_STATUS_MISMATCH");
  if (plan && (value.planDigest !== plan.planDigest || value.campaignId !== plan.campaignId || JSON.stringify(value.candidate) !== JSON.stringify(plan.candidate) || JSON.stringify(value.host) !== JSON.stringify(plan.host) || value.macPolicy !== plan.macPolicy)) fail("Receipt does not match the exact plan, candidate, host and MAC policy.", "CLEAN_HOST_ACCEPTANCE_BINDING_MISMATCH");
  return Object.freeze(structuredClone(value));
}

export function signCleanHostReleaseAcceptanceReceipt(input, { signingKey, plan }) {
  const receipt = normalizeUnsignedReceipt(input, normalizePlan(plan));
  let key;
  try { key = signingKey?.type === "private" ? signingKey : createPrivateKey(signingKey); if (key.asymmetricKeyType !== "ed25519") throw new Error("not Ed25519"); } catch { fail("Clean-host receipt signing key is invalid.", "CLEAN_HOST_ACCEPTANCE_SIGNING_KEY_INVALID"); }
  return Object.freeze({ schema: cleanHostReleaseAcceptanceSchemas.receipt, receipt, signature: Object.freeze({ algorithm: "Ed25519", keyId: receipt.keyId, value: sign(null, Buffer.from(JSON.stringify(canonical(receipt))), key).toString("base64url") }) });
}

export class CleanHostReleaseAcceptanceReplayStore {
  #sequences = new Map();
  accept(scope, issuer, keyId, sequence) {
    const id = `${scope}/${issuer}/${keyId}`;
    const previous = this.#sequences.get(id) ?? 0;
    if (sequence <= previous) fail("Clean-host evidence was replayed or rolled back.", "CLEAN_HOST_ACCEPTANCE_REPLAY_REJECTED");
    this.#sequences.set(id, sequence);
  }
}

function verifyFreshSignature({ body, signature, trusted, policy, nowMs, audienceCode }) {
  const issuedAt = Date.parse(body.issuedAt);
  const skew = policy.clockSkewSeconds * 1000;
  if (body.sequence < policy.minimumSequence || issuedAt < Date.parse(trusted.notBefore) || issuedAt > Date.parse(trusted.notAfter) || nowMs + skew < issuedAt || nowMs - issuedAt > policy.maxReceiptAgeSeconds * 1000 + skew) fail(`${audienceCode} is stale, premature or below the sequence floor.`, "CLEAN_HOST_ACCEPTANCE_RECEIPT_EXPIRED");
  if (!verify(null, Buffer.from(JSON.stringify(canonical(body))), createPublicKey(trusted.publicKeyPem), Buffer.from(signature, "base64url"))) fail(`${audienceCode} signature is invalid.`, "CLEAN_HOST_ACCEPTANCE_SIGNATURE_INVALID");
}

export function finalizeCleanHostReleaseAcceptance(envelope, { trustPolicy, plan: planInput, replayStore = null, now = () => new Date() } = {}) {
  rejectSecrets(envelope);
  exact(envelope, ["schema", "receipt", "signature"], [], "envelope");
  exact(envelope.signature, ["algorithm", "keyId", "value"], [], "envelope.signature");
  if (envelope.schema !== cleanHostReleaseAcceptanceSchemas.receipt || envelope.signature.algorithm !== "Ed25519" || !IDENTIFIER.test(envelope.signature.keyId ?? "") || !SIGNATURE.test(envelope.signature.value ?? "")) fail("Clean-host receipt envelope is malformed.", "CLEAN_HOST_ACCEPTANCE_RECEIPT_INVALID");
  const plan = normalizePlan(planInput);
  const policy = normalizePolicy(trustPolicy);
  const receipt = normalizeUnsignedReceipt(envelope.receipt, plan);
  const target = policy.allowedTargets.find((item) => JSON.stringify(item.host) === JSON.stringify(receipt.host) && item.macPolicies.includes(receipt.macPolicy));
  if (!target) fail("Host or mandatory-access-control policy is not approved.", "CLEAN_HOST_ACCEPTANCE_HOST_UNAPPROVED");
  const nowMs = new Date(now()).getTime();
  if (!Number.isFinite(nowMs)) fail("Verification clock is invalid.", "CLEAN_HOST_ACCEPTANCE_TIME_INVALID");
  for (const kind of ARTIFACT_KINDS) {
    const signed = normalizeAttestationEnvelope(receipt.supplyChain[kind], kind);
    const body = signed.attestation;
    if (body.candidateDigest !== plan.candidate.digest || body.subjectDigest !== plan.artifacts[kind].sha256) fail(`${kind} attestation does not bind the planned candidate and artifact.`, "CLEAN_HOST_ACCEPTANCE_BINDING_MISMATCH");
    const trusted = policy.keys.find((item) => item.issuer === body.issuer && item.keyId === body.keyId);
    if (!trusted) fail(`${kind} attestation signer is not trusted.`, "CLEAN_HOST_ACCEPTANCE_UNTRUSTED");
    verifyFreshSignature({ body, signature: signed.signature.value, trusted, policy, nowMs, audienceCode: `${kind} attestation` });
    replayStore?.accept(`artifact:${kind}:${receipt.host.id}`, body.issuer, body.keyId, body.sequence);
  }
  const trusted = policy.keys.find((item) => item.issuer === receipt.issuer && item.keyId === receipt.keyId);
  if (!trusted || envelope.signature.keyId !== receipt.keyId) fail("Clean-host receipt signer is not trusted.", "CLEAN_HOST_ACCEPTANCE_UNTRUSTED");
  verifyFreshSignature({ body: receipt, signature: envelope.signature.value, trusted, policy, nowMs, audienceCode: "Clean-host receipt" });
  replayStore?.accept(`receipt:${receipt.host.id}`, receipt.issuer, receipt.keyId, receipt.sequence);
  return Object.freeze({
    schema: cleanHostReleaseAcceptanceSchemas.decision,
    campaignId: plan.campaignId,
    planDigest: plan.planDigest,
    receiptDigest: cleanHostReleaseAcceptanceDigest(envelope),
    candidate: plan.candidate,
    host: plan.host,
    macPolicy: plan.macPolicy,
    status: receipt.status,
    promotion: receipt.status === "PASSED" ? "GO" : "NO_GO",
    verifiedSigner: Object.freeze({ issuer: receipt.issuer, keyId: receipt.keyId, policyId: policy.policyId, policyDigest: policy.policyDigest }),
    verifiedSupplyChain: Object.freeze(Object.fromEntries(ARTIFACT_KINDS.map((kind) => [kind, Object.freeze({ subjectDigest: plan.artifacts[kind].sha256, attestationDigest: cleanHostReleaseAcceptanceDigest(receipt.supplyChain[kind]) })]))),
    checks: receipt.checks,
    artifacts: receipt.artifacts,
  });
}

export async function readSecureCleanHostReleaseAcceptanceJson(filename, label = "clean-host acceptance document") {
  if (typeof filename !== "string" || !path.isAbsolute(filename) || filename.includes("\0") || filename.replaceAll("/", "\\").split("\\").includes("..")) fail(`${label} path must be absolute and traversal-free.`, "CLEAN_HOST_ACCEPTANCE_PATH_UNSAFE");
  let stats;
  try { stats = await lstat(filename); } catch { fail(`${label} is unavailable.`, "CLEAN_HOST_ACCEPTANCE_PATH_UNSAFE"); }
  if (!stats.isFile() || stats.isSymbolicLink() || stats.size < 2 || stats.size > MAX_JSON_BYTES) fail(`${label} must be a bounded regular non-link JSON file.`, "CLEAN_HOST_ACCEPTANCE_PATH_UNSAFE");
  const resolved = await realpath(filename);
  if (path.resolve(resolved).toLowerCase() !== path.resolve(filename).toLowerCase()) fail(`${label} resolved through a link.`, "CLEAN_HOST_ACCEPTANCE_PATH_UNSAFE");
  const handle = await open(resolved, "r");
  let bytes;
  try { bytes = await handle.readFile(); } finally { await handle.close(); }
  try { const value = JSON.parse(bytes.toString("utf8").replace(/^\uFEFF/u, "")); rejectSecrets(value); return value; } catch (error) { if (error instanceof SandboxError) throw error; fail(`${label} is not valid JSON.`, "CLEAN_HOST_ACCEPTANCE_INVALID"); }
}
