import { generateKeyPairSync } from "node:crypto";
import {
  compileWorkloadIntent,
  createNativeWorkloadAdmission,
  hostCapabilityDigest,
  publishHostCapabilities,
  verifyHostCapabilityPublication,
  workloadIntentDigest,
} from "../../src/index.js";

const keys = generateKeyPairSync("ed25519");
const publicKeyPem = keys.publicKey.export({ format: "pem", type: "spki" }).toString();
export const nativeCapabilityCandidateDigest = `sha256:${"d".repeat(64)}`;
export const nativeCapabilityTrustPolicy = Object.freeze({
  schema: "sandbox.host-capability-trust-policy/v1",
  policyId: "sandbox-test-owner-policy",
  product: "Sandbox",
  audience: "sandbox.native-admission",
  maxValiditySeconds: 3600,
  clockSkewSeconds: 30,
  keys: Object.freeze([Object.freeze({
    issuer: "sandbox-test-owner",
    keyId: "sandbox-test-ed25519-1",
    algorithm: "Ed25519",
    publicKeyPem,
    notBefore: "2026-08-01T00:00:00.000Z",
    notAfter: "2026-09-01T00:00:00.000Z",
    status: "active",
  })]),
});

export const nativeContainerCapability = Object.freeze({
  backend: "native-container",
  available: true,
  features: Object.freeze([
    "cgroup-v2",
    "default-deny-network",
    "flight-recorder",
    "process-monitor",
    "rootfs-mount",
    "seccomp",
    "user-namespace",
  ]),
});

export function admittedNativeIr({
  name = "native-app",
  namespace = "tests",
  reference = "example.test/app:1",
  digest = `sha256:${"a".repeat(64)}`,
  admitted = true,
  filesystem = { root: { readOnly: true }, mounts: [] },
} = {}) {
  const intent = {
    version: "sandbox.nulltechnology.io/v1alpha1",
    workload: { name, namespace },
    source: { type: "oci", reference, digest },
    intent: {
      trust: "untrusted",
      tenancy: "multi-tenant",
      compatibility: "full-linux",
      isolation: "container",
      minimumIsolation: "container",
      allowSecurityDowngrade: false,
      dataClassification: "internal",
      privileged: false,
    },
    resources: {
      cpu: { request: 1, limit: 1 },
      memory: { request: "128Mi", limit: "128Mi" },
      pids: { limit: 64 },
    },
    filesystem,
    network: { defaultPolicy: "deny", ingress: [], egress: [] },
    audit: { flightRecorder: "required" },
  };
  const records = [{
      ...nativeContainerCapability,
      available: admitted,
      reason: admitted ? null : "fixture backend unavailable",
  }];
  const intentDigest = workloadIntentDigest(intent);
  const publication = publishHostCapabilities({
    publicationId: "sandbox-test-native-capability",
    sequence: 1,
    issuer: "sandbox-test-owner",
    keyId: "sandbox-test-ed25519-1",
    issuedAt: "2026-08-12T00:00:00.000Z",
    expiresAt: "2026-08-12T01:00:00.000Z",
    audience: "sandbox.native-admission",
    candidate: {
      product: "Sandbox",
      version: "1.22.2",
      digest: nativeCapabilityCandidateDigest,
    },
    binding: { intentDigest, sourceDigest: digest, sourceReference: reference },
    host: {
      hostId: "sandbox-test-host",
      backendCapabilityDigest: hostCapabilityDigest(records),
    },
    capabilities: records,
  }, { privateKey: keys.privateKey });
  const capabilityVerification = verifyHostCapabilityPublication(publication, {
    trustPolicy: nativeCapabilityTrustPolicy,
    expectedIntentDigest: intentDigest,
    expectedSourceDigest: digest,
    expectedSourceReference: reference,
    expectedCandidateDigest: nativeCapabilityCandidateDigest,
    now: () => new Date("2026-08-12T00:30:00.000Z"),
  });
  return compileWorkloadIntent(intent, {
    capabilityVerification,
  });
}

export function nativeAdmission(label, options = {}) {
  const safeLabel = String(label).replace(/[^A-Za-z0-9._:-]/g, "-").slice(0, 80);
  return createNativeWorkloadAdmission(admittedNativeIr(options), {
    nonce: `admission:${safeLabel}:00000001`,
  });
}
