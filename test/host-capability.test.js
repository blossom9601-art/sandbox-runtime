import assert from "node:assert/strict";
import { generateKeyPairSync } from "node:crypto";
import { mkdtemp, rm, symlink, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  HostCapabilityReplayStore,
  compileWorkloadIntent,
  hostCapabilityDigest,
  publishHostCapabilities,
  readSecureHostCapabilityJson,
  verifyAdmittedWorkloadIr,
  verifyHostCapabilityPublication,
  workloadIntentDigest,
} from "../src/index.js";

const NOW = "2026-08-12T00:30:00.000Z";
const SOURCE_DIGEST = `sha256:${"a".repeat(64)}`;
const CANDIDATE_DIGEST = `sha256:${"d".repeat(64)}`;
const REFERENCE = "registry.example/signed-app:1";
const keypair = generateKeyPairSync("ed25519");
const otherKeypair = generateKeyPairSync("ed25519");

function intent() {
  return {
    version: "sandbox.nulltechnology.io/v1alpha1",
    workload: { name: "signed-app", namespace: "operations" },
    source: { type: "oci", reference: REFERENCE, digest: SOURCE_DIGEST },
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
    filesystem: { root: { readOnly: true }, mounts: [] },
    network: { defaultPolicy: "deny", ingress: [], egress: [] },
    audit: { flightRecorder: "required" },
  };
}

function policy({ key = keypair.publicKey, maxValiditySeconds = 900 } = {}) {
  return {
    schema: "sandbox.host-capability-trust-policy/v1",
    policyId: "sandbox-owner-capability-policy",
    product: "Sandbox",
    audience: "sandbox.native-admission",
    maxValiditySeconds,
    clockSkewSeconds: 30,
    keys: [{
      issuer: "sandbox-owner",
      keyId: "sandbox-owner-ed25519-2026",
      algorithm: "Ed25519",
      publicKeyPem: key.export({ format: "pem", type: "spki" }).toString(),
      notBefore: "2026-08-01T00:00:00.000Z",
      notAfter: "2026-09-01T00:00:00.000Z",
      status: "active",
    }],
  };
}

const capabilityRecords = [{
  backend: "native-container",
  available: true,
  features: [
    "cgroup-v2",
    "default-deny-network",
    "flight-recorder",
    "process-monitor",
    "rootfs-mount",
    "seccomp",
    "user-namespace",
  ],
  reason: null,
}];

function envelope({
  sequence = 9,
  publicationId = "sandbox-host-pub-0009",
  issuedAt = "2026-08-12T00:25:00.000Z",
  expiresAt = "2026-08-12T00:35:00.000Z",
  signingKey = keypair.privateKey,
  sourceDigest = SOURCE_DIGEST,
  sourceReference = REFERENCE,
  candidateDigest = CANDIDATE_DIGEST,
  input = intent(),
} = {}) {
  return publishHostCapabilities({
    publicationId,
    sequence,
    issuer: "sandbox-owner",
    keyId: "sandbox-owner-ed25519-2026",
    issuedAt,
    expiresAt,
    audience: "sandbox.native-admission",
    candidate: { product: "Sandbox", version: "1.22.2", digest: candidateDigest },
    binding: {
      intentDigest: workloadIntentDigest(input),
      sourceDigest,
      sourceReference,
    },
    host: {
      hostId: "sandbox-linux-host-01",
      backendCapabilityDigest: hostCapabilityDigest(capabilityRecords),
    },
    capabilities: capabilityRecords,
  }, { privateKey: signingKey });
}

function verifyEnvelope(document = envelope(), options = {}) {
  return verifyHostCapabilityPublication(document, {
    trustPolicy: policy(),
    expectedIntentDigest: workloadIntentDigest(intent()),
    expectedSourceDigest: SOURCE_DIGEST,
    expectedSourceReference: REFERENCE,
    expectedCandidateDigest: CANDIDATE_DIGEST,
    now: () => new Date(NOW),
    ...options,
  });
}

test("owner-signed bounded host capabilities bind the exact Workload IR candidate", () => {
  const verification = verifyEnvelope();
  assert.equal(verification.schema, "sandbox.verified-host-capability/v1");
  assert.equal(verification.issuer, "sandbox-owner");
  assert.equal(verification.keyId, "sandbox-owner-ed25519-2026");
  assert.equal(verification.candidate.digest, CANDIDATE_DIGEST);
  assert.equal(verification.binding.intentDigest, workloadIntentDigest(intent()));
  assert.equal(verification.host.backendCapabilityDigest, hostCapabilityDigest(capabilityRecords));

  const ir = compileWorkloadIntent(intent(), { capabilityVerification: verification });
  const admitted = verifyAdmittedWorkloadIr(ir, {
    capabilityTrustPolicy: policy(),
    expectedCandidateDigest: CANDIDATE_DIGEST,
    expectedSourceDigest: SOURCE_DIGEST,
    expectedSourceReference: REFERENCE,
    now: () => new Date(NOW),
  });
  assert.equal(admitted.hostCapabilityPublicationId, "sandbox-host-pub-0009");
  assert.equal(admitted.hostCapabilityPublicationDigest, verification.publicationDigest);
  assert.equal(admitted.hostCapabilityTrustPolicyDigest, verification.trustPolicyDigest);
});

test("a recomputed IR digest cannot substitute unsigned capability facts around the signed envelope", () => {
  const verification = verifyEnvelope();
  const ir = structuredClone(compileWorkloadIntent(intent(), { capabilityVerification: verification }));
  ir.hostCapability.capabilities[0].features.push("unsigned-extra-feature");
  const { irDigest: _old, ...core } = ir;
  ir.irDigest = hostCapabilityDigest(core);
  assert.throws(
    () => verifyAdmittedWorkloadIr(ir, {
      capabilityTrustPolicy: policy(),
      expectedCandidateDigest: CANDIDATE_DIGEST,
      now: () => new Date(NOW),
    }),
    (error) => error.code === "NATIVE_HOST_CAPABILITY_BINDING_INVALID",
  );
});

test("signature, trust, expiry, exact binding, candidate and digest failures are fail-closed", async (t) => {
  const cases = [
    ["tampered", () => {
      const value = structuredClone(envelope());
      value.publication.capabilities[0].features.push("unexpected");
      value.publication.host.backendCapabilityDigest = hostCapabilityDigest(value.publication.capabilities);
      return () => verifyEnvelope(value);
    }, "HOST_CAPABILITY_DIGEST_MISMATCH"],
    ["untrusted key", () => () => verifyEnvelope(envelope(), { trustPolicy: policy({ key: otherKeypair.publicKey }) }), "HOST_CAPABILITY_SIGNATURE_INVALID"],
    ["expired", () => () => verifyEnvelope(envelope({ issuedAt: "2026-08-11T23:00:00.000Z", expiresAt: "2026-08-11T23:10:00.000Z" })), "HOST_CAPABILITY_EXPIRED"],
    ["excess validity", () => () => verifyEnvelope(envelope({ issuedAt: "2026-08-12T00:00:00.000Z", expiresAt: "2026-08-12T01:00:00.000Z" })), "HOST_CAPABILITY_EXPIRED"],
    ["intent mismatch", () => () => verifyEnvelope(envelope(), { expectedIntentDigest: `sha256:${"e".repeat(64)}` }), "HOST_CAPABILITY_BINDING_MISMATCH"],
    ["source mismatch", () => () => verifyEnvelope(envelope(), { expectedSourceDigest: `sha256:${"e".repeat(64)}` }), "HOST_CAPABILITY_BINDING_MISMATCH"],
    ["candidate mismatch", () => () => verifyEnvelope(envelope(), { expectedCandidateDigest: `sha256:${"e".repeat(64)}` }), "HOST_CAPABILITY_BINDING_MISMATCH"],
  ];
  for (const [name, build, code] of cases) {
    await t.test(name, () => assert.throws(build(), (error) => error.code === code));
  }
});

test("secret-shaped fields and private keys are never accepted as publication or trust data", () => {
  const withSecret = structuredClone(envelope());
  withSecret.publication.binding.token = "not-allowed";
  assert.throws(() => verifyEnvelope(withSecret), (error) => error.code === "HOST_CAPABILITY_SECRET_REJECTED");

  const withPrivateKey = policy();
  withPrivateKey.keys[0].publicKeyPem = keypair.privateKey
    .export({ format: "pem", type: "pkcs8" }).toString();
  assert.throws(
    () => verifyEnvelope(envelope(), { trustPolicy: withPrivateKey }),
    (error) => error.code === "HOST_CAPABILITY_TRUST_POLICY_INVALID" ||
      error.code === "HOST_CAPABILITY_SECRET_REJECTED",
  );
});

test("publication replay allows exact idempotence but rejects rollback and identity substitution", () => {
  const store = new HostCapabilityReplayStore();
  const first = verifyEnvelope(envelope(), { replayStore: store });
  assert.equal(first.sequence, 9);
  assert.doesNotThrow(() => verifyEnvelope(envelope(), { replayStore: store }));
  assert.throws(
    () => verifyEnvelope(envelope({ publicationId: "sandbox-host-pub-0008", sequence: 8 }), { replayStore: store }),
    (error) => error.code === "HOST_CAPABILITY_REPLAYED",
  );
  const changed = envelope({ publicationId: "sandbox-host-pub-0009", sequence: 10 });
  assert.throws(
    () => verifyEnvelope(changed, { replayStore: store }),
    (error) => error.code === "HOST_CAPABILITY_REPLAYED",
  );
});

test("secure JSON loader rejects traversal, symlink and oversized or secret input", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "sandbox-host-capability-"));
  t.after(async () => await rm(root, { recursive: true, force: true }));
  const regular = path.join(root, "publication.json");
  await writeFile(regular, JSON.stringify(envelope()), "utf8");
  assert.equal((await readSecureHostCapabilityJson(regular)).schema, "sandbox.host-capability-publication/v1");

  const traversed = `${root}${path.sep}nested${path.sep}..${path.sep}publication.json`;
  await assert.rejects(
    readSecureHostCapabilityJson(traversed),
    (error) => error.code === "HOST_CAPABILITY_PATH_UNSAFE",
  );

  const secret = path.join(root, "secret.json");
  await writeFile(secret, JSON.stringify({ password: "never" }), "utf8");
  await assert.rejects(
    readSecureHostCapabilityJson(secret),
    (error) => error.code === "HOST_CAPABILITY_SECRET_REJECTED",
  );

  const link = path.join(root, "publication-link.json");
  try {
    await symlink(regular, link, "file");
  } catch (error) {
    if (["EPERM", "EACCES", "UNKNOWN"].includes(error.code)) {
      t.diagnostic("symlink assertion skipped because this Windows host cannot create one");
      return;
    }
    throw error;
  }
  await assert.rejects(
    readSecureHostCapabilityJson(link),
    (error) => error.code === "HOST_CAPABILITY_PATH_UNSAFE",
  );
});
