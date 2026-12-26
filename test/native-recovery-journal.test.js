import assert from "node:assert/strict";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import {
  captureOperationOwner,
  createOperationContext,
  LinuxProcessIdentityReader,
  NativeLifecycleStore,
  NativeRecoveryJournal,
  operationOwnerSchema,
} from "../src/index.js";

const BOOT_A = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
const BOOT_B = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";

async function temporaryDirectory(t, prefix) {
  const directory = await mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(async () => await rm(directory, { recursive: true, force: true }));
  return directory;
}

function operationOwner({
  pid = 4321,
  bootId = BOOT_A,
  processStartIdentity = "1000",
  platform = "linux",
  verification = "verified",
} = {}) {
  return Object.freeze({
    schema: operationOwnerSchema,
    platform,
    pid,
    verification,
    bootId: verification === "verified" ? bootId : null,
    processStartIdentity: verification === "verified" ? processStartIdentity : null,
    reason: verification === "verified" ? null : "platform-unsupported",
    capturedAt: "2026-08-08T00:00:00.000Z",
  });
}

function operationContext(label) {
  return createOperationContext({
    operationId: `op-${label}`,
    requestId: `req-${label}`,
    correlationId: `corr-${label}`,
    idempotencyKey: null,
    actor: { id: "recovery-test", type: "service" },
  });
}

async function pendingStore(t, label, owner) {
  const root = await temporaryDirectory(t, `sandbox-recovery-${label}-`);
  const store = new NativeLifecycleStore({
    root,
    operationOwnerProvider: async () => owner,
  });
  await store.beginOperation({
    context: operationContext(label),
    verb: "start",
    containerId: `container-${label}`,
    requestHash: `request-${label}`,
  });
  return { root, store };
}

function identityReader({ bootId = BOOT_A, processStartIdentity = "1000" } = {}) {
  const calls = { boot: 0, process: 0 };
  return {
    calls,
    async readBootId() {
      calls.boot += 1;
      return bootId;
    },
    async readProcessStartIdentity() {
      calls.process += 1;
      return processStartIdentity;
    },
  };
}

function procStat(pid, startIdentity) {
  return `${pid} (fixture process) S ${Array(18).fill("0").join(" ")} ${startIdentity} 0\n`;
}

test("Linux identity capture reads only fixed boot and pid stat paths", async () => {
  const paths = [];
  const reader = new LinuxProcessIdentityReader({
    readFileImpl: async (filename) => {
      paths.push(filename);
      if (filename === "/proc/sys/kernel/random/boot_id") return `${BOOT_A}\n`;
      if (filename === "/proc/4321/stat") return procStat(4321, "998877");
      throw Object.assign(new Error("unexpected path"), { code: "ENOENT" });
    },
  });
  const owner = await captureOperationOwner({
    platform: "linux",
    pid: 4321,
    identityReader: reader,
    now: () => "2026-08-08T00:00:00.000Z",
  });
  assert.equal(owner.verification, "verified");
  assert.equal(owner.bootId, BOOT_A);
  assert.equal(owner.processStartIdentity, "998877");
  assert.deepEqual(paths, [
    "/proc/sys/kernel/random/boot_id",
    "/proc/4321/stat",
  ]);
});

test("live Linux proc identity classifies the current operation owner as active", {
  skip: process.platform !== "linux",
}, async (t) => {
  const root = await temporaryDirectory(t, "sandbox-recovery-linux-live-");
  const store = new NativeLifecycleStore({ root });
  await store.beginOperation({
    context: operationContext("linux-live"),
    verb: "probe",
    containerId: "container-linux-live",
    requestHash: "linux-live-probe",
  });
  const recovery = new NativeRecoveryJournal({ lifecycleStore: store });
  const scan = await recovery.inspectPending();
  assert.equal(scan.active.length, 1);
  assert.equal(scan.active[0].owner.pid, process.pid);
  assert.equal(scan.active[0].owner.verification, "verified");
  assert.equal(scan.candidates.length, 0);
  assert.equal(scan.uncertain.length, 0);
});

test("active owner remains pending and is never a reconciliation candidate", async (t) => {
  const owner = operationOwner();
  const { store } = await pendingStore(t, "active", owner);
  const reader = identityReader();
  const recovery = new NativeRecoveryJournal({
    lifecycleStore: store,
    platform: "linux",
    identityReader: reader,
  });
  const result = await recovery.markProvenInterrupted();
  assert.equal(result.active.length, 1);
  assert.equal(result.candidates.length, 0);
  assert.equal(result.interrupted.length, 0);
  assert.equal(result.mutationReplayAttempted, false);
  assert.equal((await store.pendingOperations())[0].status, "pending");
});

test("same-boot PID reuse is proven and marked interrupted without replay", async (t) => {
  const owner = operationOwner({ processStartIdentity: "1000" });
  const { root, store } = await pendingStore(t, "pid-reuse", owner);
  const recovery = new NativeRecoveryJournal({
    lifecycleStore: store,
    platform: "linux",
    identityReader: identityReader({ processStartIdentity: "2000" }),
  });
  const result = await recovery.markProvenInterrupted();
  assert.equal(result.candidates[0].reason, "pid-reused");
  assert.equal(result.interrupted[0].status, "interrupted");
  assert.equal(result.mutationReplayAttempted, false);
  assert.equal((await store.pendingOperations()).length, 0);
  const state = JSON.parse(await readFile(
    path.join(root, "lifecycle", "state.json"),
    "utf8",
  ));
  assert.equal(state.operations["op-pid-reuse"].status, "interrupted");
  assert.equal(state.operations["op-pid-reuse"].recovery.reason, "pid-reused");
  assert.equal(state.operations["op-pid-reuse"].result, null);
});

test("boot change is sufficient proof and does not inspect a reused PID", async (t) => {
  const { store } = await pendingStore(t, "boot-change", operationOwner());
  const reader = identityReader({ bootId: BOOT_B, processStartIdentity: "9999" });
  const recovery = new NativeRecoveryJournal({
    lifecycleStore: store,
    platform: "linux",
    identityReader: reader,
  });
  const result = await recovery.markProvenInterrupted();
  assert.equal(result.candidates[0].reason, "boot-changed");
  assert.equal(result.interrupted.length, 1);
  assert.equal(reader.calls.process, 0);
});

test("missing same-boot owner process is marked interrupted", async (t) => {
  const { store } = await pendingStore(t, "process-exit", operationOwner());
  const recovery = new NativeRecoveryJournal({
    lifecycleStore: store,
    platform: "linux",
    identityReader: identityReader({ processStartIdentity: null }),
  });
  const result = await recovery.markProvenInterrupted();
  assert.equal(result.candidates[0].reason, "owner-process-exited");
  assert.equal(result.interrupted.length, 1);
});

test("Windows and unverifiable owner identity fail closed", async (t) => {
  const owner = operationOwner({ platform: "win32", verification: "unverifiable" });
  const { store } = await pendingStore(t, "windows", owner);
  const reader = {
    async readBootId() { throw new Error("must not read Linux identity"); },
    async readProcessStartIdentity() { throw new Error("must not read Linux identity"); },
  };
  const recovery = new NativeRecoveryJournal({
    lifecycleStore: store,
    platform: "win32",
    identityReader: reader,
  });
  const result = await recovery.markProvenInterrupted();
  assert.equal(result.uncertain[0].reason, "owner-identity-unverifiable");
  assert.equal(result.candidates.length, 0);
  assert.equal(result.interrupted.length, 0);
  assert.equal((await store.pendingOperations()).length, 1);
});

test("corrupt operation owner journal fails closed before recovery", async (t) => {
  const { root, store } = await pendingStore(t, "corrupt", operationOwner());
  const statePath = path.join(root, "lifecycle", "state.json");
  const state = JSON.parse(await readFile(statePath, "utf8"));
  state.operations["op-corrupt"].owner.pid = "not-a-pid";
  await writeFile(statePath, `${JSON.stringify(state)}\n`, "utf8");

  const corruptStore = new NativeLifecycleStore({ root });
  const recovery = new NativeRecoveryJournal({ lifecycleStore: corruptStore });
  await assert.rejects(
    recovery.inspectPending(),
    (error) => error.code === "NATIVE_OPERATION_JOURNAL_CORRUPT" &&
      error.details.operationId === "op-corrupt" &&
      error.details.reason === "owner-identity-invalid",
  );
  assert.equal((await readFile(statePath, "utf8")).includes("not-a-pid"), true);
});
