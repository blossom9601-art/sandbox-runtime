import {
  createHash,
  createPrivateKey,
  createPublicKey,
  sign,
  verify,
} from "node:crypto";
import { execFile } from "node:child_process";
import { lstat, open, readFile, realpath } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { SandboxError } from "./errors.js";

const execFileAsync = promisify(execFile);
const DIGEST = /^sha256:[a-f0-9]{64}$/u;
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u;
const FEATURE = /^[a-z0-9][a-z0-9._-]{0,63}$/u;
const SEMVER = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/u;
const SIGNATURE = /^[A-Za-z0-9_-]{80,128}$/u;
const SECRET_FIELD = /(?:password|private.?key|secret|token|credential|cookie|authorization)/iu;
const MAX_JSON_BYTES = 256 * 1024;
const MAX_VALIDITY_SECONDS = 3600;

export const nativeExecutorQualificationSchemas = Object.freeze({
  qualification: "sandbox.native-executor-qualification/v1",
  trustPolicy: "sandbox.native-executor-trust-policy/v1",
  verification: "sandbox.verified-native-executor/v1",
  admittedIr: "sandbox.native-executor-admitted-ir/v1",
});

function object(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function fail(message, code, details = undefined) {
  throw new SandboxError(message, { code, exitCode: 3, details });
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (!object(value)) return value;
  return Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonical(value[key])]));
}

export function nativeExecutorQualificationDigest(value) {
  return `sha256:${createHash("sha256").update(JSON.stringify(canonical(value))).digest("hex")}`;
}

function exact(value, required, optional, label) {
  if (!object(value)) fail(`${label} must be an object.`, "NATIVE_EXECUTOR_QUALIFICATION_INVALID");
  const allowed = new Set([...required, ...optional]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) fail(`${label}.${key} is not supported.`, "NATIVE_EXECUTOR_QUALIFICATION_INVALID");
  }
  for (const key of required) {
    if (!(key in value)) fail(`${label}.${key} is required.`, "NATIVE_EXECUTOR_QUALIFICATION_INVALID");
  }
}

function rejectSecrets(value, prefix = "document") {
  if (Array.isArray(value)) return value.forEach((item, index) => rejectSecrets(item, `${prefix}[${index}]`));
  if (!object(value)) return;
  for (const [key, item] of Object.entries(value)) {
    if (SECRET_FIELD.test(key)) {
      fail(`Native executor input rejected secret-shaped field ${prefix}.${key}.`, "NATIVE_EXECUTOR_SECRET_REJECTED");
    }
    rejectSecrets(item, `${prefix}.${key}`);
  }
}

function instant(value, field) {
  if (typeof value !== "string" || !/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{3})?Z$/u.test(value)) {
    fail(`${field} must be an ISO-8601 UTC timestamp.`, "NATIVE_EXECUTOR_QUALIFICATION_INVALID");
  }
  const milliseconds = Date.parse(value);
  if (!Number.isFinite(milliseconds)) fail(`${field} is invalid.`, "NATIVE_EXECUTOR_QUALIFICATION_INVALID");
  return milliseconds;
}

function absoluteExecutable(value, field) {
  if (typeof value !== "string" || !path.isAbsolute(value) || value.includes("\0") ||
      String(value).replaceAll("/", "\\").split("\\").includes("..")) {
    fail(`${field} must be an absolute traversal-free path.`, "NATIVE_EXECUTOR_PATH_UNSAFE");
  }
  return path.resolve(value);
}

function isWindowsMappedDriveAlias(requested, resolved) {
  return process.platform === "win32" &&
    /^[A-Za-z]:[\\/]/u.test(requested) &&
    /^\\\\/u.test(resolved);
}

function resolvedPathMatches(requested, resolved) {
  return path.resolve(resolved).toLowerCase() === path.resolve(requested).toLowerCase() ||
    isWindowsMappedDriveAlias(requested, resolved);
}

function featureSet(value, field) {
  if (!Array.isArray(value) || value.length < 1 || value.length > 64 ||
      value.some((item) => typeof item !== "string" || !FEATURE.test(item))) {
    fail(`${field} is invalid.`, "NATIVE_EXECUTOR_FEATURES_INVALID");
  }
  return Object.freeze([...new Set(value)].sort());
}

function platform(value, field) {
  exact(value, ["os", "kernel", "arch"], [], field);
  if (!IDENTIFIER.test(value.os ?? "") || typeof value.kernel !== "string" || value.kernel.length < 1 ||
      value.kernel.length > 128 || !IDENTIFIER.test(value.arch ?? "")) {
    fail(`${field} is invalid.`, "NATIVE_EXECUTOR_PLATFORM_INVALID");
  }
  return Object.freeze({ os: value.os, kernel: value.kernel, arch: value.arch });
}

function normalizePolicy(input) {
  rejectSecrets(input);
  exact(input, ["schema", "policyId", "product", "audience", "maxValiditySeconds", "clockSkewSeconds", "keys", "approvedExecutors"], [], "trustPolicy");
  if (input.schema !== nativeExecutorQualificationSchemas.trustPolicy || input.product !== "Sandbox" ||
      input.audience !== "sandbox.native-executor" || !IDENTIFIER.test(input.policyId ?? "") ||
      !Number.isSafeInteger(input.maxValiditySeconds) || input.maxValiditySeconds < 60 ||
      input.maxValiditySeconds > MAX_VALIDITY_SECONDS || !Number.isSafeInteger(input.clockSkewSeconds) ||
      input.clockSkewSeconds < 0 || input.clockSkewSeconds > 120 || !Array.isArray(input.keys) ||
      input.keys.length < 1 || input.keys.length > 16 || !Array.isArray(input.approvedExecutors) ||
      input.approvedExecutors.length < 1 || input.approvedExecutors.length > 16) {
    fail("Native executor trust policy is invalid.", "NATIVE_EXECUTOR_TRUST_POLICY_INVALID");
  }
  const identities = new Set();
  const keys = input.keys.map((item, index) => {
    exact(item, ["issuer", "keyId", "algorithm", "publicKeyPem", "notBefore", "notAfter", "status"], [], `trustPolicy.keys[${index}]`);
    const identity = `${item.issuer}/${item.keyId}`;
    if (!IDENTIFIER.test(item.issuer ?? "") || !IDENTIFIER.test(item.keyId ?? "") || identities.has(identity) ||
        item.algorithm !== "Ed25519" || item.status !== "active" || typeof item.publicKeyPem !== "string" ||
        !item.publicKeyPem.includes("-----BEGIN PUBLIC KEY-----") || /PRIVATE KEY/u.test(item.publicKeyPem)) {
      fail("Native executor trust key is invalid.", "NATIVE_EXECUTOR_TRUST_POLICY_INVALID");
    }
    instant(item.notBefore, `trustPolicy.keys[${index}].notBefore`);
    instant(item.notAfter, `trustPolicy.keys[${index}].notAfter`);
    try {
      const key = createPublicKey(item.publicKeyPem);
      if (key.asymmetricKeyType !== "ed25519") throw new Error("not Ed25519");
    } catch {
      fail("Native executor trust key must be Ed25519.", "NATIVE_EXECUTOR_TRUST_POLICY_INVALID");
    }
    identities.add(identity);
    return Object.freeze({ ...item });
  });
  const approvals = input.approvedExecutors.map((item, index) => {
    exact(item, ["identity", "executablePath", "version", "sha256", "platform", "requiredFeatures"], [], `trustPolicy.approvedExecutors[${index}]`);
    if (!IDENTIFIER.test(item.identity ?? "") || !SEMVER.test(item.version ?? "") || !DIGEST.test(item.sha256 ?? "")) {
      fail("Approved native executor identity is invalid.", "NATIVE_EXECUTOR_TRUST_POLICY_INVALID");
    }
    return Object.freeze({
      identity: item.identity,
      executablePath: absoluteExecutable(item.executablePath, `trustPolicy.approvedExecutors[${index}].executablePath`),
      version: item.version,
      sha256: item.sha256,
      platform: platform(item.platform, `trustPolicy.approvedExecutors[${index}].platform`),
      requiredFeatures: featureSet(item.requiredFeatures, `trustPolicy.approvedExecutors[${index}].requiredFeatures`),
    });
  });
  const normalized = Object.freeze({ ...input, keys: Object.freeze(keys), approvedExecutors: Object.freeze(approvals) });
  return Object.freeze({ ...normalized, policyDigest: nativeExecutorQualificationDigest(normalized) });
}

function normalizeUnsigned(input) {
  rejectSecrets(input);
  exact(input, ["qualificationId", "issuer", "keyId", "issuedAt", "expiresAt", "audience", "candidate", "binding", "executor", "platform", "features", "trustPolicyId"], [], "qualification");
  exact(input.candidate, ["product", "version", "digest"], [], "qualification.candidate");
  exact(input.binding, ["irDigest", "intentDigest", "sourceDigest"], [], "qualification.binding");
  exact(input.executor, ["identity", "executablePath", "version", "sha256"], [], "qualification.executor");
  if (!IDENTIFIER.test(input.qualificationId ?? "") || !IDENTIFIER.test(input.issuer ?? "") ||
      !IDENTIFIER.test(input.keyId ?? "") || input.audience !== "sandbox.native-executor" ||
      input.candidate?.product !== "Sandbox" || !SEMVER.test(input.candidate?.version ?? "") ||
      !DIGEST.test(input.candidate?.digest ?? "") || !DIGEST.test(input.binding?.irDigest ?? "") ||
      !DIGEST.test(input.binding?.intentDigest ?? "") || !DIGEST.test(input.binding?.sourceDigest ?? "") ||
      !IDENTIFIER.test(input.executor?.identity ?? "") || !SEMVER.test(input.executor?.version ?? "") ||
      !DIGEST.test(input.executor?.sha256 ?? "") || !IDENTIFIER.test(input.trustPolicyId ?? "")) {
    fail("Native executor qualification identity or binding is invalid.", "NATIVE_EXECUTOR_QUALIFICATION_INVALID");
  }
  instant(input.issuedAt, "qualification.issuedAt");
  instant(input.expiresAt, "qualification.expiresAt");
  return Object.freeze({
    ...input,
    candidate: Object.freeze({ ...input.candidate }),
    binding: Object.freeze({ ...input.binding }),
    executor: Object.freeze({ ...input.executor, executablePath: absoluteExecutable(input.executor.executablePath, "qualification.executor.executablePath") }),
    platform: platform(input.platform, "qualification.platform"),
    features: featureSet(input.features, "qualification.features"),
  });
}

export function signNativeExecutorQualification(input, { privateKey }) {
  const qualification = normalizeUnsigned(input);
  let key;
  try {
    key = privateKey?.type === "private" ? privateKey : createPrivateKey(privateKey);
    if (key.asymmetricKeyType !== "ed25519") throw new Error("not Ed25519");
  } catch {
    fail("Native executor signing key is invalid.", "NATIVE_EXECUTOR_SIGNING_KEY_INVALID");
  }
  return Object.freeze({
    schema: nativeExecutorQualificationSchemas.qualification,
    qualification,
    signature: Object.freeze({
      algorithm: "Ed25519",
      keyId: qualification.keyId,
      value: sign(null, Buffer.from(JSON.stringify(canonical(qualification))), key).toString("base64url"),
    }),
  });
}

export function verifyNativeExecutorQualificationEnvelope(envelope, {
  trustPolicy,
  expectedIrDigest,
  expectedIntentDigest,
  expectedSourceDigest,
  expectedCandidateDigest,
  now = () => new Date(),
} = {}) {
  rejectSecrets(envelope);
  exact(envelope, ["schema", "qualification", "signature"], [], "envelope");
  exact(envelope.signature, ["algorithm", "keyId", "value"], [], "envelope.signature");
  if (envelope.schema !== nativeExecutorQualificationSchemas.qualification ||
      envelope.signature.algorithm !== "Ed25519" || !IDENTIFIER.test(envelope.signature.keyId ?? "") ||
      !SIGNATURE.test(envelope.signature.value ?? "")) {
    fail("Native executor qualification envelope is malformed.", "NATIVE_EXECUTOR_QUALIFICATION_INVALID");
  }
  const policy = normalizePolicy(trustPolicy);
  const qualification = normalizeUnsigned(envelope.qualification);
  if (qualification.trustPolicyId !== policy.policyId || qualification.keyId !== envelope.signature.keyId) {
    fail("Native executor qualification trust binding is invalid.", "NATIVE_EXECUTOR_UNTRUSTED");
  }
  const trusted = policy.keys.find((item) => item.issuer === qualification.issuer && item.keyId === qualification.keyId);
  if (!trusted) fail("Native executor issuer or key is not trusted.", "NATIVE_EXECUTOR_UNTRUSTED");
  const approval = policy.approvedExecutors.find((item) =>
    item.identity === qualification.executor.identity && item.executablePath === qualification.executor.executablePath &&
    item.version === qualification.executor.version && item.sha256 === qualification.executor.sha256 &&
    item.platform.os === qualification.platform.os && item.platform.kernel === qualification.platform.kernel &&
    item.platform.arch === qualification.platform.arch);
  if (!approval) fail("Native executor is not exactly approved by policy.", "NATIVE_EXECUTOR_NOT_APPROVED");
  if (approval.requiredFeatures.some((feature) => !qualification.features.includes(feature))) {
    fail("Native executor is missing a required feature.", "NATIVE_EXECUTOR_FEATURES_INSUFFICIENT");
  }
  const nowMs = new Date(now()).getTime();
  const issuedAt = Date.parse(qualification.issuedAt);
  const expiresAt = Date.parse(qualification.expiresAt);
  const skew = policy.clockSkewSeconds * 1000;
  if (!Number.isFinite(nowMs) || expiresAt <= issuedAt || expiresAt - issuedAt > policy.maxValiditySeconds * 1000 ||
      nowMs + skew < issuedAt || nowMs - skew > expiresAt || issuedAt < Date.parse(trusted.notBefore) ||
      expiresAt > Date.parse(trusted.notAfter)) {
    fail("Native executor qualification is stale, premature, or overlong.", "NATIVE_EXECUTOR_QUALIFICATION_EXPIRED");
  }
  if (qualification.binding.irDigest !== expectedIrDigest || qualification.binding.intentDigest !== expectedIntentDigest ||
      qualification.binding.sourceDigest !== expectedSourceDigest || qualification.candidate.digest !== expectedCandidateDigest) {
    fail("Native executor qualification does not match the exact candidate and Workload IR.", "NATIVE_EXECUTOR_BINDING_MISMATCH");
  }
  if (!verify(null, Buffer.from(JSON.stringify(canonical(qualification))), createPublicKey(trusted.publicKeyPem), Buffer.from(envelope.signature.value, "base64url"))) {
    fail("Native executor qualification signature is invalid.", "NATIVE_EXECUTOR_SIGNATURE_INVALID");
  }
  return Object.freeze({ qualification, policy, approval });
}

async function inspectApprovedExecutable(executablePath, expectedSha256, inspector = null) {
  let stats;
  try { stats = await lstat(executablePath); } catch { fail("Approved native executor is unavailable.", "NATIVE_EXECUTOR_PATH_UNSAFE"); }
  if (!stats.isFile() || stats.isSymbolicLink() || stats.size > 256 * 1024 * 1024) {
    fail("Approved native executor must be a bounded regular non-link file.", "NATIVE_EXECUTOR_PATH_UNSAFE");
  }
  const resolved = await realpath(executablePath);
  if (!resolvedPathMatches(executablePath, resolved)) {
    fail("Approved native executor resolved through a link.", "NATIVE_EXECUTOR_PATH_UNSAFE");
  }
  const bytes = await readFile(resolved);
  const digest = `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
  if (digest !== expectedSha256) fail("Native executor binary digest changed.", "NATIVE_EXECUTOR_DIGEST_MISMATCH");
  const observed = inspector ? await inspector(resolved) : await execFileAsync(resolved, ["--version"], {
    encoding: "utf8", timeout: 5000, maxBuffer: 64 * 1024, windowsHide: true, shell: false,
  });
  return Object.freeze({ digest, versionOutput: String(observed?.stdout ?? observed ?? "").slice(0, 4096) });
}

export async function verifyNativeExecutorQualification(envelope, options = {}) {
  const verified = verifyNativeExecutorQualificationEnvelope(envelope, options);
  const actualPlatform = options.platform ?? { os: process.platform, kernel: os.release(), arch: process.arch };
  if (verified.qualification.platform.os !== actualPlatform.os || verified.qualification.platform.kernel !== actualPlatform.kernel ||
      verified.qualification.platform.arch !== actualPlatform.arch) {
    fail("Native executor platform does not match the approved OS, kernel, and architecture.", "NATIVE_EXECUTOR_PLATFORM_MISMATCH");
  }
  const observed = await inspectApprovedExecutable(verified.qualification.executor.executablePath, verified.qualification.executor.sha256, options.inspector);
  const version = observed.versionOutput.match(/(?:^|\s|v)(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)(?:\s|$)/u)?.[1];
  if (version !== verified.qualification.executor.version) {
    fail("Native executor reported an unapproved version.", "NATIVE_EXECUTOR_VERSION_MISMATCH");
  }
  const qualificationDigest = nativeExecutorQualificationDigest(envelope);
  return Object.freeze({
    schema: nativeExecutorQualificationSchemas.verification,
    qualificationId: verified.qualification.qualificationId,
    issuer: verified.qualification.issuer,
    keyId: verified.qualification.keyId,
    issuedAt: verified.qualification.issuedAt,
    expiresAt: verified.qualification.expiresAt,
    candidate: verified.qualification.candidate,
    binding: verified.qualification.binding,
    executor: verified.qualification.executor,
    platform: verified.qualification.platform,
    features: verified.qualification.features,
    trustPolicyId: verified.policy.policyId,
    trustPolicyDigest: verified.policy.policyDigest,
    qualificationDigest,
    envelope: structuredClone(envelope),
  });
}

export async function readSecureNativeExecutorJson(filename, label = "native executor document") {
  absoluteExecutable(filename, `${label} path`);
  let stats;
  try { stats = await lstat(filename); } catch { fail(`${label} is unavailable.`, "NATIVE_EXECUTOR_PATH_UNSAFE"); }
  if (!stats.isFile() || stats.isSymbolicLink() || stats.size > MAX_JSON_BYTES) {
    fail(`${label} must be a regular non-link JSON file no larger than 256 KiB.`, "NATIVE_EXECUTOR_PATH_UNSAFE");
  }
  const resolved = await realpath(filename);
  if (!resolvedPathMatches(filename, resolved)) {
    fail(`${label} resolved through a link.`, "NATIVE_EXECUTOR_PATH_UNSAFE");
  }
  const handle = await open(resolved, "r");
  let bytes;
  try { bytes = await handle.readFile(); } finally { await handle.close(); }
  try {
    const value = JSON.parse(bytes.toString("utf8").replace(/^\uFEFF/u, ""));
    rejectSecrets(value);
    return value;
  } catch (error) {
    if (error instanceof SandboxError) throw error;
    fail(`${label} is not valid JSON.`, "NATIVE_EXECUTOR_QUALIFICATION_INVALID");
  }
}
