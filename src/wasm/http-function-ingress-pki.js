import { createHash, X509Certificate } from "node:crypto";
import { lstat, open } from "node:fs/promises";
import path from "node:path";
import { createSecureContext } from "node:tls";
import { SandboxError } from "../errors.js";
import { normalizeWasmHttpIngressPolicy } from "./http-function-ingress.js";
import {
  checkWasmHttpIngressService,
  wasmHttpIngressServiceSchemas,
} from "./http-function-ingress-service.js";

export const wasmHttpIngressPkiSchemas = Object.freeze({
  request: "sandbox.wasm.http-ingress-pki-lifecycle-request/v1",
  preflight: "sandbox.wasm.http-ingress-pki-preflight/v1",
});

const MAX_REQUEST_BYTES = 64 * 1024;
const MAX_CONFIG_BYTES = 64 * 1024;
const MAX_POLICY_BYTES = 64 * 1024;
const MAX_PRIVATE_KEY_BYTES = 64 * 1024;
const MAX_CERTIFICATE_BYTES = 256 * 1024;
const MAX_CA_BYTES = 1024 * 1024;
const MAX_ROTATIONS = 256;
const MAX_REVOKED = 256;
const MAX_MINIMUM_REMAINING_MS = 366 * 24 * 60 * 60 * 1000;
const FINGERPRINT = /^sha256:[a-f0-9]{64}$/u;
const CERTIFICATE_BLOCK = /-----BEGIN CERTIFICATE-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END CERTIFICATE-----/gu;
const PRIVATE_KEY_BLOCK = /-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----\r?\n(?:[A-Za-z0-9+/=]+\r?\n)+-----END (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----/gu;

class WasmHttpIngressPkiError extends SandboxError {
  constructor(message, code) {
    super(message, { code, exitCode: 2 });
    this.name = "WasmHttpIngressPkiError";
  }
}

function fail(message, code) {
  throw new WasmHttpIngressPkiError(message, code);
}

function exactKeys(value, keys, code) {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail("Object shape is invalid.", code);
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    fail("Object contains missing or unknown fields.", code);
  }
}

function canonicalPath(value, code) {
  if (typeof value !== "string" || value.length > 32_768 || !path.isAbsolute(value) || path.resolve(value) !== value) {
    fail("Lifecycle path must be absolute and canonical.", code);
  }
  return value;
}

async function readBoundedRegular(filename, maximumBytes, { code, ownerOnly = true, expectedOwnerUid } = {}) {
  const absolute = canonicalPath(filename, code);
  const before = await lstat(absolute).catch(() => fail("Lifecycle file is unavailable.", code));
  if (!before.isFile() || before.isSymbolicLink() || before.size < 1 || before.size > maximumBytes) {
    fail("Lifecycle file must be a bounded regular non-symlink file.", code);
  }
  if (ownerOnly && process.platform !== "win32" && (before.mode & 0o077) !== 0) {
    fail("Lifecycle file permissions are not owner-only.", code);
  }
  if (expectedOwnerUid !== undefined && before.uid !== expectedOwnerUid) {
    fail("Lifecycle file ownership does not match the operator request.", code);
  }
  const handle = await open(absolute, "r").catch(() => fail("Lifecycle file cannot be opened.", code));
  try {
    const opened = await handle.stat();
    if (
      opened.dev !== before.dev || opened.ino !== before.ino || opened.size !== before.size ||
      opened.mtimeMs !== before.mtimeMs || opened.ctimeMs !== before.ctimeMs
    ) {
      fail("Lifecycle file changed while opening.", code);
    }
    const bytes = await handle.readFile();
    const after = await handle.stat();
    if (
      bytes.length !== opened.size || bytes.length > maximumBytes ||
      after.dev !== opened.dev || after.ino !== opened.ino || after.size !== opened.size ||
      after.mtimeMs !== opened.mtimeMs || after.ctimeMs !== opened.ctimeMs
    ) {
      fail("Lifecycle file changed while reading or exceeded its byte bound.", code);
    }
    return bytes;
  } finally {
    await handle.close();
  }
}

function parseJson(bytes, code) {
  try {
    const text = bytes.toString("utf8");
    if (Buffer.byteLength(text, "utf8") !== bytes.length || text.includes("\u0000")) throw new Error("encoding");
    const value = JSON.parse(text);
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("shape");
    return value;
  } catch {
    fail("Lifecycle JSON is invalid.", code);
  }
}

function fingerprint(certificate) {
  return `sha256:${createHash("sha256").update(certificate.raw).digest("hex")}`;
}

function digest(bytes) {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

function matchCanonicalPemBlocks(bytes, expression, kind, code) {
  const text = bytes.toString("ascii");
  if (!Buffer.from(text, "ascii").equals(bytes) || text.includes("\u0000")) fail(`${kind} PEM encoding is invalid.`, code);
  const blocks = [...text.matchAll(expression)].map((match) => match[0]);
  if (blocks.length < 1) fail(`${kind} PEM does not contain admitted material.`, code);
  let remainder = text;
  for (const block of blocks) remainder = remainder.replace(block, "");
  if (remainder.trim().length !== 0) fail(`${kind} PEM contains non-PEM data.`, code);
  return blocks;
}

function inspectCertificateBundle(bytes, { code, now, minimumRemainingValidityMs }) {
  const blocks = matchCanonicalPemBlocks(bytes, CERTIFICATE_BLOCK, "Certificate", code);
  const certificates = blocks.map((block) => {
    try {
      return new X509Certificate(block);
    } catch {
      fail("Certificate PEM contains an invalid certificate.", code);
    }
  });
  const fingerprints = certificates.map(fingerprint);
  if (new Set(fingerprints).size !== fingerprints.length) fail("Certificate PEM contains duplicate certificates.", code);
  for (const certificate of certificates) {
    const validFrom = Date.parse(certificate.validFrom);
    const validTo = Date.parse(certificate.validTo);
    if (!Number.isFinite(validFrom) || !Number.isFinite(validTo) || validFrom > now || validTo <= now + minimumRemainingValidityMs) {
      fail("Certificate is outside the admitted validity window.", code);
    }
  }
  return Object.freeze({ certificates: Object.freeze(certificates), fingerprints: Object.freeze(fingerprints) });
}

function inspectPrivateKey(bytes) {
  const blocks = matchCanonicalPemBlocks(bytes, PRIVATE_KEY_BLOCK, "Private key", "WASM_HTTP_INGRESS_PKI_KEY_INVALID");
  if (blocks.length !== 1) fail("Private key PEM must contain exactly one key.", "WASM_HTTP_INGRESS_PKI_KEY_INVALID");
}

function normalizeConfig(value) {
  exactKeys(value, ["schema", "stateRoot", "worker", "bind", "tls", "policyPath", "shutdown"], "WASM_HTTP_INGRESS_PKI_CONFIG_INVALID");
  if (value.schema !== wasmHttpIngressServiceSchemas.config) fail("Ingress config schema is unsupported.", "WASM_HTTP_INGRESS_PKI_CONFIG_INVALID");
  exactKeys(value.bind, ["host", "port", "allowNonLoopback"], "WASM_HTTP_INGRESS_PKI_CONFIG_INVALID");
  exactKeys(value.tls, ["keyPath", "certPath", "caPath"], "WASM_HTTP_INGRESS_PKI_CONFIG_INVALID");
  exactKeys(value.shutdown, ["drainTimeoutMs"], "WASM_HTTP_INGRESS_PKI_CONFIG_INVALID");
  return Object.freeze({
    ...value,
    stateRoot: canonicalPath(value.stateRoot, "WASM_HTTP_INGRESS_PKI_CONFIG_INVALID"),
    worker: canonicalPath(value.worker, "WASM_HTTP_INGRESS_PKI_CONFIG_INVALID"),
    policyPath: canonicalPath(value.policyPath, "WASM_HTTP_INGRESS_PKI_CONFIG_INVALID"),
    tls: Object.freeze({
      keyPath: canonicalPath(value.tls.keyPath, "WASM_HTTP_INGRESS_PKI_CONFIG_INVALID"),
      certPath: canonicalPath(value.tls.certPath, "WASM_HTTP_INGRESS_PKI_CONFIG_INVALID"),
      caPath: canonicalPath(value.tls.caPath, "WASM_HTTP_INGRESS_PKI_CONFIG_INVALID"),
    }),
  });
}

function normalizeFingerprint(value) {
  if (typeof value !== "string" || !FINGERPRINT.test(value)) {
    fail("Certificate fingerprint must be canonical SHA-256.", "WASM_HTTP_INGRESS_PKI_REQUEST_INVALID");
  }
  return value;
}

function normalizeRequest(value) {
  exactKeys(value, [
    "schema", "phase", "currentConfigPath", "candidateConfigPath", "minimumRemainingValidityMs", "rotations", "revokedFingerprints",
  ], "WASM_HTTP_INGRESS_PKI_REQUEST_INVALID");
  if (value.schema !== wasmHttpIngressPkiSchemas.request || !["overlap", "revoke"].includes(value.phase)) {
    fail("PKI lifecycle request schema or phase is unsupported.", "WASM_HTTP_INGRESS_PKI_REQUEST_INVALID");
  }
  if (!Number.isSafeInteger(value.minimumRemainingValidityMs) || value.minimumRemainingValidityMs < 0 || value.minimumRemainingValidityMs > MAX_MINIMUM_REMAINING_MS) {
    fail("Minimum remaining validity is outside the admitted bound.", "WASM_HTTP_INGRESS_PKI_REQUEST_INVALID");
  }
  if (!Array.isArray(value.rotations) || value.rotations.length < 1 || value.rotations.length > MAX_ROTATIONS) {
    fail("Certificate rotations are outside the admitted bound.", "WASM_HTTP_INGRESS_PKI_REQUEST_INVALID");
  }
  const rotations = value.rotations.map((rotation) => {
    exactKeys(rotation, ["fromFingerprintSha256", "toFingerprintSha256", "fromCertificatePath", "toCertificatePath"], "WASM_HTTP_INGRESS_PKI_REQUEST_INVALID");
    const fromFingerprintSha256 = normalizeFingerprint(rotation.fromFingerprintSha256);
    const toFingerprintSha256 = normalizeFingerprint(rotation.toFingerprintSha256);
    if (fromFingerprintSha256 === toFingerprintSha256) fail("Rotation fingerprints must differ.", "WASM_HTTP_INGRESS_PKI_REQUEST_INVALID");
    return Object.freeze({
      fromFingerprintSha256,
      toFingerprintSha256,
      fromCertificatePath: canonicalPath(rotation.fromCertificatePath, "WASM_HTTP_INGRESS_PKI_REQUEST_INVALID"),
      toCertificatePath: canonicalPath(rotation.toCertificatePath, "WASM_HTTP_INGRESS_PKI_REQUEST_INVALID"),
    });
  });
  const from = rotations.map((rotation) => rotation.fromFingerprintSha256);
  const to = rotations.map((rotation) => rotation.toFingerprintSha256);
  if (new Set(from).size !== from.length || new Set(to).size !== to.length || from.some((entry) => to.includes(entry))) {
    fail("Certificate rotations contain duplicate or ambiguous fingerprints.", "WASM_HTTP_INGRESS_PKI_REQUEST_INVALID");
  }
  if (!Array.isArray(value.revokedFingerprints) || value.revokedFingerprints.length > MAX_REVOKED) {
    fail("Revoked fingerprints are outside the admitted bound.", "WASM_HTTP_INGRESS_PKI_REQUEST_INVALID");
  }
  const revokedFingerprints = value.revokedFingerprints.map(normalizeFingerprint);
  if (new Set(revokedFingerprints).size !== revokedFingerprints.length || [...revokedFingerprints].sort().some((entry, index) => entry !== revokedFingerprints[index])) {
    fail("Revoked fingerprints must be sorted and unique.", "WASM_HTTP_INGRESS_PKI_REQUEST_INVALID");
  }
  if (value.phase === "overlap" && revokedFingerprints.length !== 0) {
    fail("Overlap phase cannot revoke fingerprints.", "WASM_HTTP_INGRESS_PKI_REQUEST_INVALID");
  }
  if (value.phase === "revoke" && from.some((entry) => !revokedFingerprints.includes(entry))) {
    fail("Revoke phase must explicitly list every retiring fingerprint.", "WASM_HTTP_INGRESS_PKI_REQUEST_INVALID");
  }
  const currentConfigPath = canonicalPath(value.currentConfigPath, "WASM_HTTP_INGRESS_PKI_REQUEST_INVALID");
  const candidateConfigPath = canonicalPath(value.candidateConfigPath, "WASM_HTTP_INGRESS_PKI_REQUEST_INVALID");
  if (currentConfigPath === candidateConfigPath) fail("Candidate config must be separately staged.", "WASM_HTTP_INGRESS_PKI_REQUEST_INVALID");
  return Object.freeze({ ...value, currentConfigPath, candidateConfigPath, rotations: Object.freeze(rotations), revokedFingerprints: Object.freeze(revokedFingerprints) });
}

function stableEqual(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function authorizationEqual(left, right) {
  const routeKeys = (principal) => principal.routes.map((route) => JSON.stringify(route)).sort();
  return left.tenantId === right.tenantId && stableEqual(left.scopes, right.scopes) && stableEqual(routeKeys(left), routeKeys(right));
}

function validateOperationalIdentity(current, candidate) {
  if (
    current.stateRoot !== candidate.stateRoot || current.worker !== candidate.worker ||
    !stableEqual(current.bind, candidate.bind) || !stableEqual(current.shutdown, candidate.shutdown)
  ) {
    fail("Candidate config changes fields outside the admitted PKI transition.", "WASM_HTTP_INGRESS_PKI_SCOPE_INVALID");
  }
  const currentFiles = [current.policyPath, current.tls.keyPath, current.tls.certPath, current.tls.caPath];
  const candidateFiles = [candidate.policyPath, candidate.tls.keyPath, candidate.tls.certPath, candidate.tls.caPath];
  if (candidateFiles.some((filename) => currentFiles.includes(filename)) || new Set(candidateFiles).size !== candidateFiles.length) {
    fail("Candidate PKI material must be staged at distinct paths.", "WASM_HTTP_INGRESS_PKI_STAGE_INVALID");
  }
}

function validatePolicyTransition(request, currentPolicy, candidatePolicy) {
  if (!stableEqual(currentPolicy.limits, candidatePolicy.limits) || !stableEqual(currentPolicy.rateLimit, candidatePolicy.rateLimit)) {
    fail("Candidate policy changes fields outside the admitted certificate transition.", "WASM_HTTP_INGRESS_PKI_POLICY_INVALID");
  }
  const current = new Map(currentPolicy.principals.map((principal) => [principal.fingerprintSha256, principal]));
  const candidate = new Map(candidatePolicy.principals.map((principal) => [principal.fingerprintSha256, principal]));
  for (const revoked of request.revokedFingerprints) {
    if (candidate.has(revoked)) fail("Candidate policy still admits an explicitly revoked certificate.", "WASM_HTTP_INGRESS_PKI_REVOKED_ADMITTED");
  }
  const rotationFingerprints = new Set(request.rotations.flatMap((rotation) => [rotation.fromFingerprintSha256, rotation.toFingerprintSha256]));
  for (const [candidateFingerprint, candidatePrincipal] of candidate) {
    if (!rotationFingerprints.has(candidateFingerprint)) {
      const existing = current.get(candidateFingerprint);
      if (!existing || !authorizationEqual(existing, candidatePrincipal)) {
        fail("Candidate policy contains an unrelated principal change.", "WASM_HTTP_INGRESS_PKI_POLICY_INVALID");
      }
    }
  }
  for (const [currentFingerprint, currentPrincipal] of current) {
    if (!rotationFingerprints.has(currentFingerprint)) {
      const retained = candidate.get(currentFingerprint);
      if (!retained || !authorizationEqual(currentPrincipal, retained)) {
        fail("Candidate policy contains an unrelated principal change.", "WASM_HTTP_INGRESS_PKI_POLICY_INVALID");
      }
    }
  }
  for (const rotation of request.rotations) {
    const oldCurrent = current.get(rotation.fromFingerprintSha256);
    const newCandidate = candidate.get(rotation.toFingerprintSha256);
    if (!oldCurrent || !newCandidate || !authorizationEqual(oldCurrent, newCandidate)) {
      fail("Certificate rotation changes tenant, scope, or route authorization.", "WASM_HTTP_INGRESS_PKI_POLICY_INVALID");
    }
    if (request.phase === "overlap") {
      const oldCandidate = candidate.get(rotation.fromFingerprintSha256);
      if (!oldCandidate || !authorizationEqual(oldCurrent, oldCandidate) || current.has(rotation.toFingerprintSha256)) {
        fail("Overlap policy must retain the old certificate and add only its replacement.", "WASM_HTTP_INGRESS_PKI_OVERLAP_REQUIRED");
      }
    } else {
      const newCurrent = current.get(rotation.toFingerprintSha256);
      if (!newCurrent || !authorizationEqual(oldCurrent, newCurrent) || candidate.has(rotation.fromFingerprintSha256)) {
        fail("Revoke policy requires a previously overlapped replacement and removal of the old certificate.", "WASM_HTTP_INGRESS_PKI_REVOKE_INVALID");
      }
    }
  }
}

async function inspectRotationCertificates(request, candidateAuthorities, now, ownerUid) {
  for (const rotation of request.rotations) {
    const [fromBytes, toBytes] = await Promise.all([
      readBoundedRegular(rotation.fromCertificatePath, MAX_CERTIFICATE_BYTES, { code: "WASM_HTTP_INGRESS_PKI_CLIENT_CERT_UNSAFE", expectedOwnerUid: ownerUid }),
      readBoundedRegular(rotation.toCertificatePath, MAX_CERTIFICATE_BYTES, { code: "WASM_HTTP_INGRESS_PKI_CLIENT_CERT_UNSAFE", expectedOwnerUid: ownerUid }),
    ]);
    const fromBundle = inspectCertificateBundle(fromBytes, {
      code: "WASM_HTTP_INGRESS_PKI_CLIENT_CERT_INVALID", now, minimumRemainingValidityMs: 0,
    });
    const toBundle = inspectCertificateBundle(toBytes, {
      code: "WASM_HTTP_INGRESS_PKI_CLIENT_CERT_INVALID", now, minimumRemainingValidityMs: request.minimumRemainingValidityMs,
    });
    if (fromBundle.certificates.length !== 1 || toBundle.certificates.length !== 1 ||
        fromBundle.fingerprints[0] !== rotation.fromFingerprintSha256 || toBundle.fingerprints[0] !== rotation.toFingerprintSha256) {
      fail("Rotation certificate does not match its declared fingerprint.", "WASM_HTTP_INGRESS_PKI_CLIENT_CERT_INVALID");
    }
    if (fromBundle.certificates[0].ca || toBundle.certificates[0].ca) {
      fail("Rotation certificate must be an end-entity certificate.", "WASM_HTTP_INGRESS_PKI_CLIENT_CERT_INVALID");
    }
    for (const certificate of [fromBundle.certificates[0], toBundle.certificates[0]]) {
      const trusted = candidateAuthorities.some((authority) => certificate.checkIssued(authority) && certificate.verify(authority.publicKey));
      if (!trusted) fail("Rotation certificate is not issued by a staged client authority.", "WASM_HTTP_INGRESS_PKI_CLIENT_CERT_INVALID");
    }
  }
}

async function loadStagedConfig(filename, now, minimumRemainingValidityMs, ownerUid) {
  const configBytes = await readBoundedRegular(filename, MAX_CONFIG_BYTES, { code: "WASM_HTTP_INGRESS_PKI_CONFIG_UNSAFE", expectedOwnerUid: ownerUid });
  const config = normalizeConfig(parseJson(configBytes, "WASM_HTTP_INGRESS_PKI_CONFIG_INVALID"));
  const [key, cert, ca, policyBytes] = await Promise.all([
    readBoundedRegular(config.tls.keyPath, MAX_PRIVATE_KEY_BYTES, { code: "WASM_HTTP_INGRESS_PKI_KEY_UNSAFE", expectedOwnerUid: ownerUid }),
    readBoundedRegular(config.tls.certPath, MAX_CERTIFICATE_BYTES, { code: "WASM_HTTP_INGRESS_PKI_CERT_UNSAFE", expectedOwnerUid: ownerUid }),
    readBoundedRegular(config.tls.caPath, MAX_CA_BYTES, { code: "WASM_HTTP_INGRESS_PKI_CA_UNSAFE", expectedOwnerUid: ownerUid }),
    readBoundedRegular(config.policyPath, MAX_POLICY_BYTES, { code: "WASM_HTTP_INGRESS_PKI_POLICY_UNSAFE", expectedOwnerUid: ownerUid }),
  ]);
  inspectPrivateKey(key);
  const certificates = inspectCertificateBundle(cert, {
    code: "WASM_HTTP_INGRESS_PKI_CERT_INVALID", now, minimumRemainingValidityMs,
  });
  const authorities = inspectCertificateBundle(ca, {
    code: "WASM_HTTP_INGRESS_PKI_CA_INVALID", now, minimumRemainingValidityMs,
  });
  if (certificates.certificates[0].ca || authorities.certificates.some((certificate) => !certificate.ca)) {
    fail("Staged server leaf or client authority certificate has an invalid CA role.", "WASM_HTTP_INGRESS_PKI_TLS_INVALID");
  }
  if (certificates.fingerprints.some((entry) => authorities.fingerprints.includes(entry))) {
    fail("Staged TLS bundles contain a duplicate certificate.", "WASM_HTTP_INGRESS_PKI_TLS_INVALID");
  }
  try {
    createSecureContext({ key, cert, ca, minVersion: "TLSv1.3" });
  } catch {
    fail("Staged TLS key, certificate, or CA material is invalid or mismatched.", "WASM_HTTP_INGRESS_PKI_TLS_INVALID");
  }
  const policy = normalizeWasmHttpIngressPolicy(parseJson(policyBytes, "WASM_HTTP_INGRESS_PKI_POLICY_INVALID"));
  return Object.freeze({ config, configDigest: digest(configBytes), policy, policyDigest: digest(policyBytes), certificates, authorities });
}

export async function preflightWasmHttpIngressPki(requestPath, { clock = Date.now } = {}) {
  if (typeof clock !== "function") fail("Lifecycle clock boundary is invalid.", "WASM_HTTP_INGRESS_PKI_CLOCK_INVALID");
  const requestFilename = canonicalPath(requestPath, "WASM_HTTP_INGRESS_PKI_REQUEST_UNSAFE");
  const requestMetadata = await lstat(requestFilename).catch(() => fail("Lifecycle file is unavailable.", "WASM_HTTP_INGRESS_PKI_REQUEST_UNSAFE"));
  if (typeof process.getuid === "function" && requestMetadata.uid !== process.getuid()) {
    fail("Lifecycle request is not owned by the executing operator.", "WASM_HTTP_INGRESS_PKI_REQUEST_UNSAFE");
  }
  const ownerUid = requestMetadata.uid;
  const requestBytes = await readBoundedRegular(requestFilename, MAX_REQUEST_BYTES, {
    code: "WASM_HTTP_INGRESS_PKI_REQUEST_UNSAFE", expectedOwnerUid: ownerUid,
  });
  const request = normalizeRequest(parseJson(requestBytes, "WASM_HTTP_INGRESS_PKI_REQUEST_INVALID"));
  const now = clock();
  if (!Number.isFinite(now)) fail("Lifecycle clock is invalid.", "WASM_HTTP_INGRESS_PKI_CLOCK_INVALID");
  const [current, candidate, currentReadiness, candidateReadiness] = await Promise.all([
    loadStagedConfig(request.currentConfigPath, now, 0, ownerUid),
    loadStagedConfig(request.candidateConfigPath, now, request.minimumRemainingValidityMs, ownerUid),
    checkWasmHttpIngressService(request.currentConfigPath),
    checkWasmHttpIngressService(request.candidateConfigPath),
  ]);
  if (!currentReadiness.ready || !candidateReadiness.ready) fail("Current or candidate ingress worker is not ready.", "WASM_HTTP_INGRESS_PKI_NOT_READY");
  validateOperationalIdentity(current.config, candidate.config);
  validatePolicyTransition(request, current.policy, candidate.policy);
  await inspectRotationCertificates(request, candidate.authorities.certificates, now, ownerUid);
  const leaf = candidate.certificates.certificates[0];
  return Object.freeze({
    schema: wasmHttpIngressPkiSchemas.preflight,
    ready: true,
    phase: request.phase,
    tls: Object.freeze({
      minimumVersion: "TLSv1.3",
      mutual: true,
      certificateDigest: fingerprint(leaf),
      validFrom: new Date(leaf.validFrom).toISOString(),
      validTo: new Date(leaf.validTo).toISOString(),
      minimumRemainingValidityMs: request.minimumRemainingValidityMs,
      certificateCount: candidate.certificates.certificates.length,
      authorityCount: candidate.authorities.certificates.length,
    }),
    policy: Object.freeze({
      currentDigest: current.policyDigest,
      candidateDigest: candidate.policyDigest,
      currentPrincipals: current.policy.principals.length,
      candidatePrincipals: candidate.policy.principals.length,
      rotations: request.rotations.length,
      revoked: request.revokedFingerprints.length,
      authorizationPreserved: true,
    }),
    lifecycle: Object.freeze({
      hotReload: false,
      check: "complete",
      stage: "complete",
      nextStep: "drain-current",
      orderedSteps: Object.freeze(["drain-current", "restart-candidate", "post-restart-mtls-probe"]),
    }),
    config: Object.freeze({ currentDigest: current.configDigest, candidateDigest: candidate.configDigest }),
  });
}
