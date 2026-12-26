import assert from "node:assert/strict";
import { createHash, generateKeyPairSync } from "node:crypto";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  createOperationContext,
  createNativeWorkloadAdmission,
  nativeExecutorQualificationSchemas,
  NativeLifecycleStore,
  NativeRuntimeApi,
  SandshimSupervisor,
  signNativeExecutorQualification,
  verifyNativeExecutorQualification,
  verifyNativeWorkloadAdmission,
} from "../src/index.js";
import {
  admittedNativeIr,
  nativeAdmission,
  nativeCapabilityCandidateDigest,
  nativeCapabilityTrustPolicy,
} from "./helpers/native-admission.js";

const IMAGE_DIGEST = `sha256:${"a".repeat(64)}`;
const BUNDLE_DIGEST = `sha256:${"b".repeat(64)}`;
const REFERENCE = "example.test/app:1";

function context(label) {
  return createOperationContext({
    operationId: `op-${label}`,
    requestId: `req-${label}`,
    actor: { id: "admission-test", type: "service" },
  });
}

async function fixture(t, { qualifiedExecutor = false } = {}) {
  const root = await mkdtemp(path.join(os.tmpdir(), "sandbox-native-admission-"));
  t.after(async () => await rm(root, { recursive: true, force: true }));
  const calls = [];
  let executorFixture = null;
  let supervisor;
  const backend = {
    executable: null,
    async probe() {
      return {
        available: true,
        backend: {
          schema: "sandbox.native.oci-backend/v1",
          id: "crun",
          version: "fixture-1",
          runtimeSpec: "1.1.0",
        },
      };
    },
    async create(id) {
      calls.push(["create", id]);
      return { id, status: "created", pid: null };
    },
    async start(id) {
      const recorder = await supervisor.flightRecorder.readAndVerify();
      assert.equal(recorder.entries.at(-1).type, "native.start.admitted");
      calls.push(["start", id]);
      return { id, status: "running", pid: 4242 };
    },
    async delete(id) { calls.push(["delete", id]); return { id, deleted: true }; },
    async kill(id) { return { id, status: "stopped", pid: null }; },
    async state(id) { return { id, status: "created", pid: null }; },
  };
  if (qualifiedExecutor) {
    const executablePath = path.join(root, process.platform === "win32" ? "crun.exe" : "crun");
    await writeFile(executablePath, "release-qualified crun fixture\n", { mode: 0o700 });
    const sha256 = `sha256:${createHash("sha256").update(await readFile(executablePath)).digest("hex")}`;
    const keys = generateKeyPairSync("ed25519");
    const platform = { os: process.platform, kernel: os.release(), arch: process.arch };
    const policy = {
      schema: nativeExecutorQualificationSchemas.trustPolicy,
      policyId: "sandbox-native-executor-test-policy",
      product: "Sandbox", audience: "sandbox.native-executor", maxValiditySeconds: 3600, clockSkewSeconds: 30,
      keys: [{ issuer: "sandbox-owner", keyId: "sandbox-owner-executor-key", algorithm: "Ed25519", publicKeyPem: keys.publicKey.export({ format: "pem", type: "spki" }).toString(), notBefore: "2026-08-01T00:00:00.000Z", notAfter: "2026-09-01T00:00:00.000Z", status: "active" }],
      approvedExecutors: [{ identity: "crun-transitional", executablePath, version: "1.27.0", sha256, platform, requiredFeatures: ["cgroup-v2", "oci-1.1", "seccomp"] }],
    };
    backend.executable = executablePath;
    executorFixture = { executablePath, sha256, keys, platform, policy };
  }
  const rootfsService = {
    async probe() { return { available: true }; },
    async inspectImage(reference) {
      return reference === REFERENCE
        ? { reference, manifest: { digest: IMAGE_DIGEST } }
        : null;
    },
    async createSnapshot({ snapshotId }) { return { id: snapshotId }; },
    async compileSpec({ containerId }) {
      const bundlePath = path.join(root, "bundles", containerId);
      await mkdir(bundlePath, { recursive: true });
      await writeFile(path.join(bundlePath, "config.json"), "{}\n", "utf8");
      return { bundlePath, configDigest: BUNDLE_DIGEST };
    },
    async removeBundle() { return { removed: true }; },
    async deleteSnapshot() { return { removed: true }; },
  };
  supervisor = new SandshimSupervisor({
    root,
    backend,
    rootfsService,
    lifecycleStore: new NativeLifecycleStore({ root }),
    hostCapabilityTrustPolicy: nativeCapabilityTrustPolicy,
    hostCapabilityCandidateDigest: nativeCapabilityCandidateDigest,
    hostCapabilityClock: () => new Date("2026-08-12T00:30:00.000Z"),
    ...(executorFixture ? {
      nativeExecutorTrustPolicy: executorFixture.policy,
      nativeExecutorCandidateDigest: nativeCapabilityCandidateDigest,
      nativeExecutorClock: () => new Date("2026-08-12T00:30:00.000Z"),
      nativeExecutorInspector: async () => ({ stdout: "crun version 1.27.0\n" }),
      nativeExecutorQualificationRequired: true,
    } : {}),
  });
  const qualifiedAdmission = async (label) => {
    const ir = admittedNativeIr();
    const envelope = signNativeExecutorQualification({
      qualificationId: `sandbox-executor-${label}`,
      issuer: "sandbox-owner", keyId: "sandbox-owner-executor-key",
      issuedAt: "2026-08-12T00:00:00.000Z", expiresAt: "2026-08-12T01:00:00.000Z",
      audience: "sandbox.native-executor",
      candidate: { product: "Sandbox", version: "1.22.2", digest: nativeCapabilityCandidateDigest },
      binding: { irDigest: ir.irDigest, intentDigest: ir.intentDigest, sourceDigest: ir.source.digest },
      executor: { identity: "crun-transitional", executablePath: executorFixture.executablePath, version: "1.27.0", sha256: executorFixture.sha256 },
      platform: executorFixture.platform, features: ["cgroup-v2", "oci-1.1", "seccomp"], trustPolicyId: executorFixture.policy.policyId,
    }, { privateKey: executorFixture.keys.privateKey });
    const receipt = await verifyNativeExecutorQualification(envelope, {
      trustPolicy: executorFixture.policy, expectedIrDigest: ir.irDigest, expectedIntentDigest: ir.intentDigest,
      expectedSourceDigest: ir.source.digest, expectedCandidateDigest: nativeCapabilityCandidateDigest,
      now: () => new Date("2026-08-12T00:30:00.000Z"), platform: executorFixture.platform,
      inspector: async () => ({ stdout: "crun version 1.27.0\n" }),
    });
    return createNativeWorkloadAdmission({ ...ir, nativeExecutorQualification: receipt }, { nonce: `admission:${label}:00000001` });
  };
  return { api: new NativeRuntimeApi({ implementation: supervisor }), calls, root, supervisor, qualifiedAdmission };
}

function createRequest(label, binding = nativeAdmission(label)) {
  return {
    context: context(label),
    containerId: `app-${label}`,
    reference: REFERENCE,
    workloadAdmission: binding,
    spec: { name: `app-${label}`, image: REFERENCE },
  };
}

test("native create/start require the exact admitted IR and record before backend start", async (t) => {
  const { api, calls, supervisor } = await fixture(t);
  const created = await api.createContainer(createRequest("bound"));
  assert.equal(created.container.workloadAdmission.irDigest, nativeAdmission("bound").irDigest);
  let recorded = await supervisor.flightRecorder.readAndVerify();
  assert.deepEqual(recorded.entries.map((entry) => entry.type), ["native.create.admitted"]);
  assert.equal(recorded.entries[0].payload.hostCapabilityPublicationId, "sandbox-test-native-capability");
  assert.match(recorded.entries[0].payload.hostCapabilityPublicationDigest, /^sha256:/u);

  const running = await api.startContainer({
    context: context("bound-start"),
    containerId: "app-bound",
    workloadAdmission: nativeAdmission("bound-start"),
  });
  assert.equal(running.container.state, "running");
  recorded = await supervisor.flightRecorder.readAndVerify();
  assert.deepEqual(recorded.entries.map((entry) => entry.type), [
    "native.create.admitted",
    "native.start.admitted",
  ]);
  assert.deepEqual(calls.filter(([operation]) => operation === "start"), [["start", "app-bound"]]);
});

test("absent, digest mismatch, denied, and tampered IR fail before backend create", async (t) => {
  const scenarios = [
    ["absent", null, "NATIVE_WORKLOAD_ADMISSION_ABSENT"],
    ["digest-mismatch", {
      ...nativeAdmission("digest-mismatch"),
      irDigest: `sha256:${"f".repeat(64)}`,
    }, "NATIVE_WORKLOAD_IR_DIGEST_MISMATCH"],
    ["denied", (() => {
      const ir = admittedNativeIr({ admitted: false });
      return {
        schema: "sandbox.native.workload-admission/v1",
        nonce: "admission:denied:00000001",
        irDigest: ir.irDigest,
        workloadIr: ir,
      };
    })(), "NATIVE_WORKLOAD_IR_NOT_ADMITTED"],
    ["tampered", (() => {
      const binding = structuredClone(nativeAdmission("tampered"));
      binding.workloadIr.effective.network.defaultPolicy = "allow";
      return binding;
    })(), "NATIVE_WORKLOAD_IR_TAMPERED"],
  ];
  for (const [label, binding, code] of scenarios) {
    await t.test(label, async (t) => {
      const { api, calls } = await fixture(t);
      await assert.rejects(api.createContainer(createRequest(label, binding)), (error) => error.code === code);
      assert.equal(calls.some(([operation]) => operation === "create"), false);
    });
  }
});

test("source mismatch, binding replay, and Flight Recorder tamper fail closed", async (t) => {
  await t.test("source mismatch", async (t) => {
    const { api, calls } = await fixture(t);
    const binding = nativeAdmission("wrong-source", { digest: `sha256:${"c".repeat(64)}` });
    await assert.rejects(
      api.createContainer(createRequest("wrong-source", binding)),
      (error) => error.code === "NATIVE_WORKLOAD_SOURCE_MISMATCH",
    );
    assert.equal(calls.some(([operation]) => operation === "create"), false);
  });

  await t.test("replay", async (t) => {
    const { api, calls } = await fixture(t);
    const binding = nativeAdmission("single-use");
    await api.createContainer(createRequest("first", binding));
    await assert.rejects(
      api.createContainer(createRequest("second", binding)),
      (error) => error.code === "FLIGHT_RECORDER_REPLAYED",
    );
    assert.equal(calls.filter(([operation]) => operation === "create").length, 1);
  });

  await t.test("recorder tamper", async (t) => {
    const { api, calls, root } = await fixture(t);
    await api.createContainer(createRequest("tamper-chain"));
    const file = path.join(root, "flight-recorder", "flight-recorder.jsonl");
    const entry = JSON.parse((await readFile(file, "utf8")).trim());
    entry.payload.action = "modified";
    await writeFile(file, `${JSON.stringify(entry)}\n`, "utf8");
    await assert.rejects(
      api.startContainer({
        context: context("tamper-chain-start"),
        containerId: "app-tamper-chain",
        workloadAdmission: nativeAdmission("tamper-chain-start"),
      }),
      (error) => error.code === "FLIGHT_RECORDER_TAMPERED",
    );
    assert.equal(calls.some(([operation]) => operation === "start"), false);
  });
});

test("binding verifier exposes only the immutable admission identity", () => {
  const verified = verifyNativeWorkloadAdmission(nativeAdmission("verify"), {
    expectedSourceDigest: IMAGE_DIGEST,
    expectedSourceReference: REFERENCE,
  });
  assert.equal(verified.backend, "native-container");
  assert.equal(verified.sourceDigest, IMAGE_DIGEST);
  assert.match(verified.irDigest, /^sha256:[a-f0-9]{64}$/);
});

test("release-qualified mode rejects absence and tamper before backend and records executor identity", async (t) => {
  const { api, calls, supervisor, qualifiedAdmission } = await fixture(t, { qualifiedExecutor: true });
  await assert.rejects(api.createContainer(createRequest("missing-executor")), { code: "NATIVE_EXECUTOR_QUALIFICATION_ABSENT" });
  assert.equal(calls.length, 0);
  const binding = await qualifiedAdmission("qualified-executor");
  await api.createContainer(createRequest("qualified-executor", binding));
  const recorder = await supervisor.flightRecorder.readAndVerify();
  assert.equal(recorder.entries[0].payload.nativeExecutorIdentity, "crun-transitional");
  assert.equal(recorder.entries[0].payload.nativeExecutorVersion, "1.27.0");
  assert.match(recorder.entries[0].payload.nativeExecutorQualificationDigest, /^sha256:/u);
  assert.deepEqual(calls, [["create", "app-qualified-executor"]]);
});
