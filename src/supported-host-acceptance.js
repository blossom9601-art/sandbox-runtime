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
const SEMVER = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/u;
const SIGNATURE = /^[A-Za-z0-9_-]{80,128}$/u;
const SECRET_FIELD = /(?:password|private.?key|secret|token|credential|cookie|authorization)/iu;
const MAX_JSON_BYTES = 1024 * 1024;
const MAX_RECEIPT_AGE_SECONDS = 86400;

export const supportedHostAcceptanceSchemas = Object.freeze({
  plan: "sandbox.supported-host-acceptance-plan/v1",
  observation: "sandbox.supported-host-acceptance-observation/v1",
  receipt: "sandbox.supported-host-acceptance-receipt/v1",
  trustPolicy: "sandbox.supported-host-acceptance-trust-policy/v1",
  decision: "sandbox.supported-host-acceptance-decision/v1",
});

const REQUIRED_CHECKS = Object.freeze({
  "linux-crun": Object.freeze([
    "namespace.pid-mount-uts-ipc",
    "namespace.user",
    "namespace.network",
    "cgroup-v2.cpu-memory-pids-io",
    "seccomp.default-deny",
    "capabilities.drop-all",
    "filesystem.read-only-root",
    "filesystem.no-host-traversal",
    "network.default-deny",
    "secret.non-disclosure",
    "lifecycle.create-start-stop-delete",
    "cleanup.no-residue",
  ]),
  "windows-hcs": Object.freeze([
    "hcs.compute-system-isolation",
    "hcs.job-object-resource-limits",
    "hcs.process-namespace",
    "hcs.network-default-deny",
    "filesystem.read-only-root",
    "filesystem.no-host-traversal",
    "capabilities.least-privilege",
    "secret.non-disclosure",
    "lifecycle.create-start-stop-delete",
    "cleanup.no-residue",
  ]),
});

function object(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function fail(message, code, details = undefined) {
  throw new SandboxError(message, { code, exitCode: 3, details });
}

function exact(value, required, optional, label, code = "HOST_ACCEPTANCE_INVALID") {
  if (!object(value)) fail(`${label} must be an object.`, code);
  const allowed = new Set([...required, ...optional]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) fail(`${label}.${key} is not supported.`, code);
  }
  for (const key of required) {
    if (!(key in value)) fail(`${label}.${key} is required.`, code);
  }
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (!object(value)) return value;
  return Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonical(value[key])]));
}

export function supportedHostAcceptanceDigest(value) {
  return `sha256:${createHash("sha256").update(JSON.stringify(canonical(value))).digest("hex")}`;
}

function rejectSecrets(value, prefix = "document") {
  if (Array.isArray(value)) return value.forEach((item, index) => rejectSecrets(item, `${prefix}[${index}]`));
  if (!object(value)) return;
  for (const [key, item] of Object.entries(value)) {
    if (SECRET_FIELD.test(key)) {
      fail(`Supported-host acceptance input rejected secret-shaped field ${prefix}.${key}.`, "HOST_ACCEPTANCE_SECRET_REJECTED");
    }
    rejectSecrets(item, `${prefix}.${key}`);
  }
}

function digest(value, field) {
  if (!DIGEST.test(value ?? "")) fail(`${field} must be a SHA-256 digest.`, "HOST_ACCEPTANCE_BINDING_INVALID");
  return value;
}

function identifier(value, field) {
  if (!IDENTIFIER.test(value ?? "")) fail(`${field} is invalid.`, "HOST_ACCEPTANCE_IDENTITY_INVALID");
  return value;
}

function timestamp(value, field) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u.test(value) || !Number.isFinite(Date.parse(value))) {
    fail(`${field} must be an ISO-8601 UTC timestamp.`, "HOST_ACCEPTANCE_TIME_INVALID");
  }
  return value;
}

function hostIdentity(value, field = "host") {
  exact(value, ["id", "os", "kernel", "arch"], [], field);
  return Object.freeze({
    id: identifier(value.id, `${field}.id`),
    os: identifier(value.os, `${field}.os`),
    kernel: identifier(value.kernel, `${field}.kernel`),
    arch: identifier(value.arch, `${field}.arch`),
  });
}

function candidate(value, field = "candidate") {
  exact(value, ["product", "version", "digest"], [], field);
  if (value.product !== "Sandbox" || !SEMVER.test(value.version ?? "")) {
    fail(`${field} is not an exact Sandbox semantic-version candidate.`, "HOST_ACCEPTANCE_CANDIDATE_INVALID");
  }
  return Object.freeze({ product: "Sandbox", version: value.version, digest: digest(value.digest, `${field}.digest`) });
}

function binding(value, field = "bindings") {
  exact(value, ["irDigest", "intentDigest", "sourceDigest", "executorQualificationDigest", "executorDigest"], [], field);
  return Object.freeze(Object.fromEntries(Object.entries(value).map(([key, item]) => [key, digest(item, `${field}.${key}`)])));
}

function executorBindingsFromIr(ir) {
  const verification = ir?.nativeExecutorQualification;
  if (!object(ir) || !DIGEST.test(ir.irDigest ?? "") || !DIGEST.test(ir.intentDigest ?? "") ||
      !DIGEST.test(ir.source?.digest ?? "") || verification?.schema !== "sandbox.verified-native-executor/v1" ||
      !DIGEST.test(verification.qualificationDigest ?? "") || !DIGEST.test(verification.executor?.sha256 ?? "")) {
    fail("An executor-qualified admitted Workload IR is required.", "HOST_ACCEPTANCE_IR_UNQUALIFIED");
  }
  return Object.freeze({
    irDigest: ir.irDigest,
    intentDigest: ir.intentDigest,
    sourceDigest: ir.source.digest,
    executorQualificationDigest: verification.qualificationDigest,
    executorDigest: verification.executor.sha256,
  });
}

export function createSupportedHostAcceptancePlan({ campaignId, backend, candidate: candidateInput, ir, host }) {
  // Workload IR has a legitimate, schema-defined `secretLeases` field. The
  // acceptance plan never persists the IR, only its validated content hashes,
  // so secret-shaped rejection applies to every value copied into the plan.
  rejectSecrets({ campaignId, backend, candidate: candidateInput, host });
  if (!(backend in REQUIRED_CHECKS)) fail("Supported-host backend must be linux-crun or windows-hcs.", "HOST_ACCEPTANCE_BACKEND_INVALID");
  const normalizedCandidate = candidate(candidateInput);
  if (ir.nativeExecutorQualification.candidate?.digest !== normalizedCandidate.digest ||
      ir.nativeExecutorQualification.candidate?.version !== normalizedCandidate.version) {
    fail("Executor qualification and acceptance candidate do not match exactly.", "HOST_ACCEPTANCE_BINDING_MISMATCH");
  }
  const body = Object.freeze({
    schema: supportedHostAcceptanceSchemas.plan,
    campaignId: identifier(campaignId, "campaignId"),
    status: "NOT_RUN",
    promotion: "NO_GO",
    backend,
    candidate: normalizedCandidate,
    bindings: executorBindingsFromIr(ir),
    host: hostIdentity(host),
    requiredChecks: REQUIRED_CHECKS[backend].map((id) => Object.freeze({ id, required: true })),
    execution: Object.freeze({
      runner: "tools/supported-host-acceptance-runner.mjs",
      explicitConfirmation: "EXECUTE-SANDBOX-HOST-ACCEPTANCE",
      shellEvaluation: false,
      outboundNetworkRequired: false,
      immutableInputsRequired: true,
    }),
  });
  return Object.freeze({ ...body, planDigest: supportedHostAcceptanceDigest(body) });
}

function normalizePlan(plan) {
  rejectSecrets(plan);
  exact(plan, ["schema", "campaignId", "status", "promotion", "backend", "candidate", "bindings", "host", "requiredChecks", "execution", "planDigest"], [], "plan");
  if (plan.schema !== supportedHostAcceptanceSchemas.plan || plan.status !== "NOT_RUN" || plan.promotion !== "NO_GO" || !(plan.backend in REQUIRED_CHECKS)) {
    fail("Supported-host acceptance plan is invalid.", "HOST_ACCEPTANCE_PLAN_INVALID");
  }
  identifier(plan.campaignId, "plan.campaignId");
  candidate(plan.candidate, "plan.candidate");
  binding(plan.bindings, "plan.bindings");
  hostIdentity(plan.host, "plan.host");
  const expected = REQUIRED_CHECKS[plan.backend];
  if (!Array.isArray(plan.requiredChecks) || plan.requiredChecks.length !== expected.length ||
      plan.requiredChecks.some((item, index) => !object(item) || item.id !== expected[index] || item.required !== true)) {
    fail("Supported-host acceptance required checks were changed.", "HOST_ACCEPTANCE_PLAN_INVALID");
  }
  exact(plan.execution, ["runner", "explicitConfirmation", "shellEvaluation", "outboundNetworkRequired", "immutableInputsRequired"], [], "plan.execution");
  if (plan.execution.runner !== "tools/supported-host-acceptance-runner.mjs" ||
      plan.execution.explicitConfirmation !== "EXECUTE-SANDBOX-HOST-ACCEPTANCE" ||
      plan.execution.shellEvaluation !== false || plan.execution.outboundNetworkRequired !== false ||
      plan.execution.immutableInputsRequired !== true) {
    fail("Supported-host acceptance execution contract was changed.", "HOST_ACCEPTANCE_PLAN_INVALID");
  }
  const { planDigest, ...body } = plan;
  if (planDigest !== supportedHostAcceptanceDigest(body)) fail("Supported-host acceptance plan digest mismatch.", "HOST_ACCEPTANCE_PLAN_DIGEST_MISMATCH");
  return Object.freeze(structuredClone(plan));
}

function normalizePolicy(input) {
  rejectSecrets(input);
  exact(input, ["schema", "policyId", "product", "audience", "maxReceiptAgeSeconds", "clockSkewSeconds", "minimumSequence", "keys", "allowedHosts"], [], "trustPolicy");
  if (input.schema !== supportedHostAcceptanceSchemas.trustPolicy || input.product !== "Sandbox" ||
      input.audience !== "sandbox.supported-host-acceptance" || !IDENTIFIER.test(input.policyId ?? "") ||
      !Number.isSafeInteger(input.maxReceiptAgeSeconds) || input.maxReceiptAgeSeconds < 60 || input.maxReceiptAgeSeconds > MAX_RECEIPT_AGE_SECONDS ||
      !Number.isSafeInteger(input.clockSkewSeconds) || input.clockSkewSeconds < 0 || input.clockSkewSeconds > 120 ||
      !Number.isSafeInteger(input.minimumSequence) || input.minimumSequence < 1 || !Array.isArray(input.keys) || input.keys.length < 1 || input.keys.length > 16 ||
      !Array.isArray(input.allowedHosts) || input.allowedHosts.length < 1 || input.allowedHosts.length > 64) {
    fail("Supported-host acceptance trust policy is invalid.", "HOST_ACCEPTANCE_TRUST_POLICY_INVALID");
  }
  const keys = input.keys.map((item, index) => {
    exact(item, ["issuer", "keyId", "algorithm", "publicKeyPem", "notBefore", "notAfter", "status"], [], `trustPolicy.keys[${index}]`);
    if (!IDENTIFIER.test(item.issuer ?? "") || !IDENTIFIER.test(item.keyId ?? "") || item.algorithm !== "Ed25519" || item.status !== "active" ||
        typeof item.publicKeyPem !== "string" || !item.publicKeyPem.includes("-----BEGIN PUBLIC KEY-----") || /PRIVATE KEY/u.test(item.publicKeyPem)) {
      fail("Supported-host acceptance trust key is invalid.", "HOST_ACCEPTANCE_TRUST_POLICY_INVALID");
    }
    timestamp(item.notBefore, `trustPolicy.keys[${index}].notBefore`);
    timestamp(item.notAfter, `trustPolicy.keys[${index}].notAfter`);
    try {
      const key = createPublicKey(item.publicKeyPem);
      if (key.asymmetricKeyType !== "ed25519") throw new Error("not Ed25519");
    } catch {
      fail("Supported-host acceptance key must be Ed25519.", "HOST_ACCEPTANCE_TRUST_POLICY_INVALID");
    }
    return Object.freeze({ ...item });
  });
  const allowedHosts = input.allowedHosts.map((item, index) => {
    exact(item, ["host", "backends"], [], `trustPolicy.allowedHosts[${index}]`);
    const normalizedHost = hostIdentity(item.host, `trustPolicy.allowedHosts[${index}].host`);
    if (!Array.isArray(item.backends) || item.backends.length < 1 || item.backends.some((backend) => !(backend in REQUIRED_CHECKS))) {
      fail("Supported-host backend allowlist is invalid.", "HOST_ACCEPTANCE_TRUST_POLICY_INVALID");
    }
    return Object.freeze({ host: normalizedHost, backends: Object.freeze([...new Set(item.backends)]) });
  });
  return Object.freeze({ ...input, keys: Object.freeze(keys), allowedHosts: Object.freeze(allowedHosts), policyDigest: supportedHostAcceptanceDigest(input) });
}

function normalizeUnsignedReceipt(input) {
  rejectSecrets(input);
  exact(input, ["receiptId", "sequence", "issuer", "keyId", "issuedAt", "audience", "planDigest", "campaignId", "candidate", "bindings", "host", "backend", "checks", "artifacts", "status"], [], "receipt");
  if (!IDENTIFIER.test(input.receiptId ?? "") || !Number.isSafeInteger(input.sequence) || input.sequence < 1 ||
      !IDENTIFIER.test(input.issuer ?? "") || !IDENTIFIER.test(input.keyId ?? "") || input.audience !== "sandbox.supported-host-acceptance" ||
      !DIGEST.test(input.planDigest ?? "") || !IDENTIFIER.test(input.campaignId ?? "") || !(input.backend in REQUIRED_CHECKS) ||
      !["PASSED", "FAILED", "NOT_RUN"].includes(input.status)) {
    fail("Supported-host acceptance receipt identity is invalid.", "HOST_ACCEPTANCE_RECEIPT_INVALID");
  }
  timestamp(input.issuedAt, "receipt.issuedAt");
  candidate(input.candidate, "receipt.candidate");
  binding(input.bindings, "receipt.bindings");
  hostIdentity(input.host, "receipt.host");
  const required = REQUIRED_CHECKS[input.backend];
  if (!Array.isArray(input.checks) || input.checks.length !== required.length) fail("Acceptance receipt must contain every required check exactly once.", "HOST_ACCEPTANCE_CHECKS_INCOMPLETE");
  const seen = new Set();
  for (const [index, item] of input.checks.entries()) {
    exact(item, ["id", "status", "evidenceDigest"], ["reasonCode"], `receipt.checks[${index}]`);
    if (!required.includes(item.id) || seen.has(item.id) || !["PASSED", "FAILED", "NOT_RUN"].includes(item.status) || !DIGEST.test(item.evidenceDigest ?? "") ||
        (item.reasonCode !== undefined && !IDENTIFIER.test(item.reasonCode))) {
      fail("Supported-host acceptance check is invalid.", "HOST_ACCEPTANCE_CHECKS_INCOMPLETE");
    }
    seen.add(item.id);
  }
  if (!Array.isArray(input.artifacts) || input.artifacts.length < 1 || input.artifacts.length > 64) fail("Acceptance receipt artifacts are required.", "HOST_ACCEPTANCE_ARTIFACT_INVALID");
  for (const [index, item] of input.artifacts.entries()) {
    exact(item, ["name", "sha256", "mediaType"], [], `receipt.artifacts[${index}]`);
    if (!/^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$/u.test(item.name ?? "") || !DIGEST.test(item.sha256 ?? "") || typeof item.mediaType !== "string" || item.mediaType.length > 128) {
      fail("Acceptance receipt artifact is invalid.", "HOST_ACCEPTANCE_ARTIFACT_INVALID");
    }
  }
  const everyPassed = input.checks.every((item) => item.status === "PASSED");
  const anyFailed = input.checks.some((item) => item.status === "FAILED");
  const derivedStatus = everyPassed ? "PASSED" : anyFailed ? "FAILED" : "NOT_RUN";
  if (input.status !== derivedStatus) fail("Acceptance receipt status does not match its checks.", "HOST_ACCEPTANCE_STATUS_MISMATCH");
  return Object.freeze(structuredClone(input));
}

export function signSupportedHostAcceptanceReceipt(input, { privateKey }) {
  const receipt = normalizeUnsignedReceipt(input);
  let key;
  try {
    key = privateKey?.type === "private" ? privateKey : createPrivateKey(privateKey);
    if (key.asymmetricKeyType !== "ed25519") throw new Error("not Ed25519");
  } catch {
    fail("Supported-host receipt signing key is invalid.", "HOST_ACCEPTANCE_SIGNING_KEY_INVALID");
  }
  return Object.freeze({
    schema: supportedHostAcceptanceSchemas.receipt,
    receipt,
    signature: Object.freeze({
      algorithm: "Ed25519",
      keyId: receipt.keyId,
      value: sign(null, Buffer.from(JSON.stringify(canonical(receipt))), key).toString("base64url"),
    }),
  });
}

export class SupportedHostAcceptanceReplayStore {
  #sequences = new Map();

  accept(issuer, keyId, hostId, sequence) {
    const key = `${issuer}/${keyId}/${hostId}`;
    const previous = this.#sequences.get(key) ?? 0;
    if (sequence <= previous) fail("Supported-host acceptance receipt was replayed or rolled back.", "HOST_ACCEPTANCE_REPLAY_REJECTED");
    this.#sequences.set(key, sequence);
  }
}

export function finalizeSupportedHostAcceptance(envelope, { trustPolicy, plan: planInput, replayStore = null, now = () => new Date() } = {}) {
  rejectSecrets(envelope);
  exact(envelope, ["schema", "receipt", "signature"], [], "envelope");
  exact(envelope.signature, ["algorithm", "keyId", "value"], [], "envelope.signature");
  if (envelope.schema !== supportedHostAcceptanceSchemas.receipt || envelope.signature.algorithm !== "Ed25519" ||
      !IDENTIFIER.test(envelope.signature.keyId ?? "") || !SIGNATURE.test(envelope.signature.value ?? "")) {
    fail("Supported-host acceptance envelope is malformed.", "HOST_ACCEPTANCE_RECEIPT_INVALID");
  }
  const plan = normalizePlan(planInput);
  const policy = normalizePolicy(trustPolicy);
  const receipt = normalizeUnsignedReceipt(envelope.receipt);
  if (receipt.planDigest !== plan.planDigest || receipt.campaignId !== plan.campaignId || receipt.backend !== plan.backend ||
      JSON.stringify(receipt.candidate) !== JSON.stringify(plan.candidate) || JSON.stringify(receipt.bindings) !== JSON.stringify(plan.bindings) ||
      JSON.stringify(receipt.host) !== JSON.stringify(plan.host)) {
    fail("Supported-host acceptance receipt does not match the exact plan, candidate, host and bindings.", "HOST_ACCEPTANCE_BINDING_MISMATCH");
  }
  const trusted = policy.keys.find((item) => item.issuer === receipt.issuer && item.keyId === receipt.keyId);
  if (!trusted || envelope.signature.keyId !== receipt.keyId) fail("Supported-host acceptance signer is not trusted.", "HOST_ACCEPTANCE_UNTRUSTED");
  const hostApproval = policy.allowedHosts.find((item) => JSON.stringify(item.host) === JSON.stringify(receipt.host) && item.backends.includes(receipt.backend));
  if (!hostApproval) fail("Supported host and backend are not approved by policy.", "HOST_ACCEPTANCE_HOST_UNAPPROVED");
  const nowMs = new Date(now()).getTime();
  const issuedAt = Date.parse(receipt.issuedAt);
  const skew = policy.clockSkewSeconds * 1000;
  if (!Number.isFinite(nowMs) || receipt.sequence < policy.minimumSequence || issuedAt < Date.parse(trusted.notBefore) || issuedAt > Date.parse(trusted.notAfter) ||
      nowMs + skew < issuedAt || nowMs - issuedAt > policy.maxReceiptAgeSeconds * 1000 + skew) {
    fail("Supported-host acceptance receipt is stale, premature or below the sequence floor.", "HOST_ACCEPTANCE_RECEIPT_EXPIRED");
  }
  if (!verify(null, Buffer.from(JSON.stringify(canonical(receipt))), createPublicKey(trusted.publicKeyPem), Buffer.from(envelope.signature.value, "base64url"))) {
    fail("Supported-host acceptance signature is invalid.", "HOST_ACCEPTANCE_SIGNATURE_INVALID");
  }
  replayStore?.accept(receipt.issuer, receipt.keyId, receipt.host.id, receipt.sequence);
  const receiptDigest = supportedHostAcceptanceDigest(envelope);
  return Object.freeze({
    schema: supportedHostAcceptanceSchemas.decision,
    campaignId: plan.campaignId,
    planDigest: plan.planDigest,
    receiptDigest,
    candidate: plan.candidate,
    bindings: plan.bindings,
    host: plan.host,
    backend: plan.backend,
    status: receipt.status,
    promotion: receipt.status === "PASSED" ? "GO" : "NO_GO",
    verifiedSigner: Object.freeze({ issuer: receipt.issuer, keyId: receipt.keyId, policyId: policy.policyId, policyDigest: policy.policyDigest }),
    checks: receipt.checks,
    artifacts: receipt.artifacts,
  });
}

export async function readSecureSupportedHostAcceptanceJson(filename, label = "supported-host acceptance document") {
  if (typeof filename !== "string" || !path.isAbsolute(filename) || filename.includes("\0") || filename.replaceAll("/", "\\").split("\\").includes("..")) {
    fail(`${label} path must be absolute and traversal-free.`, "HOST_ACCEPTANCE_PATH_UNSAFE");
  }
  let stats;
  try { stats = await lstat(filename); } catch { fail(`${label} is unavailable.`, "HOST_ACCEPTANCE_PATH_UNSAFE"); }
  if (!stats.isFile() || stats.isSymbolicLink() || stats.size < 2 || stats.size > MAX_JSON_BYTES) fail(`${label} must be a bounded regular non-link JSON file.`, "HOST_ACCEPTANCE_PATH_UNSAFE");
  const resolved = await realpath(filename);
  if (path.resolve(resolved).toLowerCase() !== path.resolve(filename).toLowerCase()) fail(`${label} resolved through a link.`, "HOST_ACCEPTANCE_PATH_UNSAFE");
  const handle = await open(resolved, "r");
  let bytes;
  try { bytes = await handle.readFile(); } finally { await handle.close(); }
  try {
    const value = JSON.parse(bytes.toString("utf8").replace(/^\uFEFF/u, ""));
    rejectSecrets(value);
    return value;
  } catch (error) {
    if (error instanceof SandboxError) throw error;
    fail(`${label} is not valid JSON.`, "HOST_ACCEPTANCE_INVALID");
  }
}

export function requiredSupportedHostAcceptanceChecks(backend) {
  if (!(backend in REQUIRED_CHECKS)) fail("Supported-host backend is invalid.", "HOST_ACCEPTANCE_BACKEND_INVALID");
  return REQUIRED_CHECKS[backend];
}
