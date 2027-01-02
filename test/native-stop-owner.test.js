import assert from "node:assert/strict";
import path from "node:path";
import test from "node:test";
import { CrunBackend } from "../src/native/backend/crun-backend.js";
import { SandshimSupervisor } from "../src/native/shim/sandshim-supervisor.js";
import { createContainerRecord, createOperationContext, transitionContainerState } from "../src/native/contracts.js";

// No OCI binary, privileged socket or filesystem involved. The isolated VM suite
// separately exercises the installed native worker and checks its durable receipt.
function stopFixture(change = () => {}, { delivered = false, waitError = null } = {}) {
  const root = path.resolve("native-worker-test");
  const id = "worker-race";
  const request = { containerId: id, context: createOperationContext({
    actor: { type: "operator", id: "test", roles: ["native-runtime-operator"] },
  }) };
  const operation = request.context;
  const runtimeGeneration = "0a74308a-f238-40d9-ae77-7bea2695b945";
  const created = createContainerRecord({
    id, name: id, operation, runtimeGeneration, rootless: false,
    backend: { id: "sandbox-native", version: "1.0.0" },
    image: { reference: "example.test/job:1", digest: "sha256:" + "a".repeat(64) },
  });
  const running = transitionContainerState(
    transitionContainerState(created, "created", { operation }),
    "running", { operation, pid: 7001 },
  );
  const owner = { runtimeGeneration, containerId: id, containerPid: running.pid,
    workerPid: 6001, workerStartIdentity: "linux-proc-starttime:4831" };
  const history = [];
  const leases = [];
  const signals = [];
  const backend = new CrunBackend({ root, executable: process.execPath,
    executor: async (_file, args) => {
      signals.push(args.slice(2));
      if (delivered && args[2] === 'kill') return { stdout: '', stderr: '' };
      if (delivered && args[2] === 'state') throw Object.assign(new Error('intermediate OCI state'), { code: 1, stderr: 'process state changed' });
      throw Object.assign(new Error("gone"), { code: 1,
        stderr: "error opening file '" + path.join(root, id, "status") + "': No such file or directory\n" });
    },
  });
  const workerLauncher = { inspect: async () => {
    const ended = signals.length !== 0;
    const observed = {
      runtimeGeneration, generationConsistent: true, workerIdentityRequired: true,
      workerIdentityMatches: !ended, workerAlive: !ended, workerProcessPresent: !ended,
      state: { ...owner, schema: "sandbox.native.shim-worker-state/v1", status: ended ? "exited" : "running" },
      result: ended ? { ...owner, schema: "sandbox.native.shim-worker-result/v1", status: "exited", exitCode: 23 } : null,
    };
    if (ended) change(observed);
    return observed;
  }};
  if (delivered) workerLauncher.waitForExit = async (name, options) => {
    assert.equal(name, id);
    assert.equal(options.runtimeGeneration, runtimeGeneration);
    if (waitError) throw waitError;
    return workerLauncher.inspect(id);
  };
  const lifecycleStore = {
    beginOperation: async () => ({ replayed: false }),
    inspectContainer: async () => running,
    eventHead: async () => null,
    commit: async item => history.push(item),
  };
  const supervisor = new SandshimSupervisor({
    root, backend, workerLauncher, lifecycleStore, rootfsService: {},
    recoveryJournal: {
      markProvenInterrupted: assert.fail, inspectPending: assert.fail,
      reconciliationCandidates: assert.fail, markReconciled: assert.fail,
    },
    portPublisher: { release: async name => leases.push(name) },
  });
  supervisor.initialize = async () => ({ probe: { available: true } });
  return { invoke: () => supervisor.stopContainer(request), kill: () => supervisor.killContainer(request), history, signals, leases };
}

test("stop converges one natural exit and keeps the worker's actual exit code", async () => {
  const run = stopFixture();
  const { container } = await run.invoke();
  assert.equal(container.state, "exited");
  assert.equal(container.exitCode, 23);
  assert.deepEqual(run.signals, [["kill", "worker-race", "SIGTERM"]]);
  assert.deepEqual(run.leases, ["worker-race"]);
  assert.deepEqual(run.history.map(c => c.container.state), ["exited"]);
});

for (const [why, change] of [
  ["missing receipt", r => r.result = null],
  ["wrong generation", r => r.result.runtimeGeneration = "older"],
  ["wrong workload", r => r.state.containerId = r.result.containerId = "other"],
  ["live worker", r => r.workerAlive = true],
  ["reused PID", r => r.state.workerStartIdentity = r.result.workerStartIdentity = "linux-proc-starttime:1"],
  ["replacement worker", r => r.state.workerPid = r.result.workerPid = 6002],
  ["other process", r => r.state.containerPid = r.result.containerPid = 7002],
  ["no exit code", r => r.result.exitCode = null],
]) {
  test("stop retains leases when it cannot verify a natural exit: " + why, async () => {
    const run = stopFixture(change);
    await assert.rejects(run.invoke(), e => ["CRUN_COMMAND_FAILED", "SANDSHIM_WORKER_STATE_UNTRUSTED"].includes(e.code));
    assert.deepEqual(run.leases, []);
    assert.equal(run.signals.length, 1);
    assert.deepEqual(run.history.map(c => [c.status,c.container]), [["failed",undefined]]);
  });
}

test("a late durable receipt is reconciled without repeating the signal", async () => {
  let observations = 0;
  const run = stopFixture(o => {
    ++observations;
    if (observations === 1) {
      o.state.status = "running";
      o.workerAlive = o.workerProcessPresent = o.workerIdentityMatches = true;
      o.result = null;
    }
    if (observations === 2) o.result = null;
  });
  assert.equal((await run.invoke()).container.exitCode, 23);
  assert.equal(observations, 3);
  assert.equal(run.signals.length, 1);
  assert.deepEqual(run.leases, ["worker-race"]);
});
test("an intervening owner change terminates reconciliation immediately", async () => {
  let observations = 0;
  const run = stopFixture(o => {
    if (++observations === 1) o.result = null;
    else if (observations === 2) o.state.workerPid = o.result.workerPid = 6002;
  });
  await assert.rejects(run.invoke(), e => e.code === "CRUN_COMMAND_FAILED");
  assert.equal(observations, 2);
  assert.equal(run.signals.length, 1);
  assert.deepEqual(run.leases, []);
});

test("owned stop confirms the durable exit without racing an extra crun state", async () => {
  const run = stopFixture(() => {}, { delivered: true });
  const { container } = await run.invoke();
  assert.equal(container.state, "stopped");
  assert.equal(container.exitCode, 23);
  assert.deepEqual(run.signals, [["kill", "worker-race", "SIGTERM"]]);
  assert.deepEqual(run.leases, ["worker-race"]);
  assert.equal(run.history.filter(c => c.status === 'completed').length, 1);
});

test("successful signal delivery without a receipt never releases the worker's ports", async () => {
  const waitError = Object.assign(new Error("wait failed"), { code: "SANDSHIM_WORKER_GENERATION_CONFLICT" });
  const run = stopFixture(() => {}, { delivered: true, waitError });
  await assert.rejects(run.invoke(), e => e.code === waitError.code);
  assert.deepEqual(run.signals, [["kill", "worker-race", "SIGTERM"]]);
  assert.deepEqual(run.leases, []);
  assert.deepEqual(run.history.map(c => c.status), ["failed"]);
});

for (const [why, change] of [
  ["missing result", r => r.result = null],
  ["nonterminal state", r => r.state.status = "running"],
  ["other generation", r => r.result.runtimeGeneration = "newer"],
  ["other name", r => r.result.containerId = "replacement"],
  ["other worker", r => r.result.workerPid = r.state.workerPid = 6143],
  ["reused worker ID", r => r.result.workerStartIdentity = r.state.workerStartIdentity = "linux-proc-starttime:002"],
  ["wrong container process", r => r.result.containerPid = r.state.containerPid = 9098],
  ["out of range exit", r => r.result.exitCode = 300],
]) {
  test("stop with a delivered signal holds leases for " + why, async () => {
    const run = stopFixture(change, { delivered: true });
    await assert.rejects(run.invoke(), e => e.code === "SANDSHIM_WORKER_EXIT_UNTRUSTED");
    assert.equal(run.signals.length, 1);
    assert.deepEqual(run.leases, []);
    assert.deepEqual(run.history.map(c => c.status), ["failed"]);
  });
}

test("forced stop binds the PID before the stopping transition clears it", async () => {
  const run = stopFixture(() => {}, { delivered: true });
  const { container } = await run.kill();
  assert.equal(container.state, "exited");
  assert.equal(container.exitCode, 23);
  assert.deepEqual(run.signals, [["kill","worker-race","SIGKILL"]]);
  assert.deepEqual(run.leases, ["worker-race"]);
  assert.deepEqual(run.history.map(c => c.container.state), ["stopping","exited"]);
});
