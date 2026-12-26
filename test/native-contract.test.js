import assert from "node:assert/strict";
import test from "node:test";
import {
  assertContainerRecord,
  createContainerRecord,
  createLifecycleEvent,
  createOperationContext,
  NativeRuntimeApi,
  transitionContainerState,
  verifyLifecycleEvent,
} from "../src/index.js";

const fixedNow = () => new Date("2026-08-08T00:00:00.000Z");

function operation(overrides = {}) {
  return createOperationContext({
    operationId: "op-001",
    requestId: "req-001",
    correlationId: "corr-001",
    actor: {
      id: "stackliner-controller",
      type: "service",
      roles: ["orchestrator"],
    },
    requestedAt: fixedNow(),
    ...overrides,
  });
}

function container(context = operation()) {
  return createContainerRecord({
    id: "ctr-001",
    name: "api",
    image: {
      reference: "registry.example.test/api:1.0",
      digest: `sha256:${"a".repeat(64)}`,
    },
    backend: { id: "sandbox-native", version: "0.1.0" },
    rootless: true,
    networkIds: ["net-001"],
    volumeIds: ["vol-001"],
    operation: context,
    createdAt: fixedNow(),
  });
}

test("operation and container contracts retain audit identity", () => {
  const context = operation();
  const record = container(context);
  assert.equal(record.state, "creating");
  assert.equal(record.image.digest, `sha256:${"a".repeat(64)}`);
  assert.equal(record.rootless, true);
  assert.equal(record.lastOperation.correlationId, "corr-001");
  assert.equal(Object.isFrozen(record), true);
});

test("legacy container records without the additive network field remain readable", () => {
  const legacy = structuredClone(container());
  delete legacy.network;
  assert.equal(assertContainerRecord(legacy), legacy);
  const created = transitionContainerState(legacy, "created", {
    operation: operation({ operationId: "op-legacy-network" }),
    now: fixedNow,
  });
  assert.deepEqual(created.network, {
    schema: "sandbox.native.container-network/v1",
    requestedPorts: [],
    publishedPorts: [],
  });
});

test("container state transitions are explicit and revisioned", () => {
  const context = operation({ operationId: "op-002" });
  const created = transitionContainerState(container(), "created", {
    operation: context,
    now: fixedNow,
  });
  const running = transitionContainerState(created, "running", {
    operation: context,
    pid: 412,
    now: fixedNow,
  });
  assert.equal(running.state, "running");
  assert.equal(running.pid, 412);
  assert.equal(running.revision, 3);
  assert.throws(
    () => transitionContainerState(running, "deleted", {
      operation: context,
      now: fixedNow,
    }),
    (error) => error.code === "NATIVE_CONTRACT_INVALID",
  );
});

test("deletion preserves a tombstone only after its audit event exists", () => {
  const context = operation({ operationId: "op-delete" });
  const created = transitionContainerState(container(), "created", {
    operation: context,
    now: fixedNow,
  });
  const deleting = transitionContainerState(created, "deleting", {
    operation: context,
    now: fixedNow,
  });
  assert.throws(
    () => transitionContainerState(deleting, "deleted", {
      operation: context,
      now: fixedNow,
    }),
    (error) => error.code === "NATIVE_CONTRACT_INVALID",
  );
  const event = createLifecycleEvent({
    type: "container.deleted",
    containerId: deleting.id,
    beforeState: "deleting",
    afterState: "deleted",
    operation: context,
  }, { now: fixedNow, idFactory: () => "event-delete" });
  const deleted = transitionContainerState(deleting, "deleted", {
    operation: context,
    reason: "requested",
    auditEvent: event,
    now: fixedNow,
  });
  assert.equal(deleted.state, "deleted");
  assert.equal(deleted.tombstone.finalEventHash, event.hash);
});

test("lifecycle events form a tamper-evident append-only chain", () => {
  const context = operation();
  const first = createLifecycleEvent({
    type: "container.creating",
    containerId: "ctr-001",
    afterState: "creating",
    operation: context,
  }, { now: fixedNow, idFactory: () => "event-001" });
  const second = createLifecycleEvent({
    type: "container.created",
    containerId: "ctr-001",
    beforeState: "creating",
    afterState: "created",
    operation: context,
    previousEvent: first,
  }, { now: fixedNow, idFactory: () => "event-002" });

  assert.equal(second.sequence, 2);
  assert.equal(second.previousHash, first.hash);
  assert.equal(verifyLifecycleEvent(second, first), true);
  assert.throws(
    () => verifyLifecycleEvent({
      ...second,
      payload: { changed: true },
    }, first),
    (error) => error.code === "NATIVE_CONTRACT_INVALID",
  );
});

test("native API fails closed and never falls back implicitly", async () => {
  const context = operation();
  const unavailable = new NativeRuntimeApi();
  await assert.rejects(
    unavailable.createContainer({ context, container: container(context) }),
    (error) => error.code === "NATIVE_RUNTIME_NOT_IMPLEMENTED",
  );

  const implemented = new NativeRuntimeApi({
    implementation: {
      healthCheck: async ({ context: requestContext }) => ({
        ok: true,
        operationId: requestContext.operationId,
      }),
    },
  });
  assert.deepEqual(await implemented.healthCheck({ context }), {
    ok: true,
    operationId: "op-001",
  });
});
