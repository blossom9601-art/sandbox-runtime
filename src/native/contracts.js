import { createHash, randomUUID } from "node:crypto";
import { SandboxError } from "../errors.js";

export const nativeContractVersions = Object.freeze({
  operation: "sandbox.native.operation/v1",
  container: "sandbox.native.container/v1",
  event: "sandbox.native.event/v1",
  api: "sandbox.native.api/v1",
});

export const containerStates = Object.freeze([
  "creating",
  "created",
  "running",
  "stopping",
  "stopped",
  "exited",
  "deleting",
  "deleted",
  "failed",
]);

const stateTransitions = Object.freeze({
  creating: new Set(["created", "failed", "deleting"]),
  created: new Set(["running", "exited", "deleting", "failed"]),
  running: new Set(["stopping", "stopped", "exited", "failed"]),
  stopping: new Set(["stopped", "exited", "failed"]),
  stopped: new Set(["running", "deleting", "failed"]),
  exited: new Set(["running", "deleting", "failed"]),
  deleting: new Set(["deleted", "failed"]),
  deleted: new Set(),
  failed: new Set(["deleting"]),
});

function contractError(message, details) {
  return new SandboxError(message, {
    code: "NATIVE_CONTRACT_INVALID",
    exitCode: 2,
    details,
  });
}

function isRecord(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function requiredIdentifier(value, field) {
  const normalized = String(value ?? "").trim();
  if (!/^[A-Za-z0-9][A-Za-z0-9._:@/-]{0,127}$/.test(normalized)) {
    throw contractError(`${field} is not a valid identifier.`, { field });
  }
  return normalized;
}

function optionalIdentifier(value, field) {
  return value === undefined || value === null
    ? null
    : requiredIdentifier(value, field);
}

function isoTimestamp(value, field) {
  const date = value instanceof Date ? value : new Date(value);
  if (Number.isNaN(date.getTime())) {
    throw contractError(`${field} must be an ISO-8601 timestamp.`, { field });
  }
  return date.toISOString();
}

function stringList(value, field) {
  if (value === undefined) return [];
  if (!Array.isArray(value)) {
    throw contractError(`${field} must be an array.`, { field });
  }
  return value.map((entry, index) =>
    requiredIdentifier(entry, `${field}[${index}]`));
}

function optionalPath(value, field) {
  if (value === undefined || value === null) return null;
  const normalized = String(value);
  if (!normalized || normalized.includes("\0") || normalized.length > 4096) {
    throw contractError(`${field} is not a valid path.`, { field });
  }
  return normalized;
}

function nativeNetwork(value, field = "network") {
  // Container records persisted before native publication support did not have
  // a network object. Treat that exact legacy shape as an empty v1 network so
  // the additive field does not invalidate an existing lifecycle store.
  if (value === undefined || value === null) {
    return Object.freeze({
      schema: "sandbox.native.container-network/v1",
      requestedPorts: Object.freeze([]),
      publishedPorts: Object.freeze([]),
    });
  }
  if (!isRecord(value) || value.schema !== "sandbox.native.container-network/v1") {
    throw contractError(`${field} schema is missing or unsupported.`, { field });
  }
  if (!Array.isArray(value.requestedPorts) || !Array.isArray(value.publishedPorts)) {
    throw contractError(`${field} port lists must be arrays.`, { field });
  }
  const requestedPorts = value.requestedPorts.map((mapping, index) => {
    if (!isRecord(mapping)) {
      throw contractError(`${field}.requestedPorts[${index}] is invalid.`, { field });
    }
    const hostPort = Number(mapping.hostPort);
    const targetPort = Number(mapping.targetPort);
    if (
      mapping.protocol !== "tcp" ||
      !["127.0.0.1", "::1"].includes(mapping.hostIp) ||
      !Number.isSafeInteger(hostPort) || hostPort < 0 || hostPort > 65535 ||
      !Number.isSafeInteger(targetPort) || targetPort < 1 || targetPort > 65535 ||
      !["fixed", "dynamic"].includes(mapping.allocation) ||
      (mapping.allocation === "dynamic") !== (hostPort === 0)
    ) {
      throw contractError(`${field}.requestedPorts[${index}] is invalid.`, { field });
    }
    return Object.freeze({
      protocol: "tcp",
      hostIp: mapping.hostIp,
      hostPort,
      targetPort,
      allocation: mapping.allocation,
    });
  });
  const publishedPorts = value.publishedPorts.map((mapping, index) => {
    if (!isRecord(mapping)) {
      throw contractError(`${field}.publishedPorts[${index}] is invalid.`, { field });
    }
    const hostPort = Number(mapping.hostPort);
    const targetPort = Number(mapping.targetPort);
    const expectedAddress = `tcp://${mapping.hostIp === "::1" ? `[${mapping.hostIp}]` : mapping.hostIp}:${hostPort}`;
    if (
      mapping.protocol !== "tcp" ||
      !["127.0.0.1", "::1"].includes(mapping.hostIp) ||
      !Number.isSafeInteger(hostPort) || hostPort < 1 || hostPort > 65535 ||
      !Number.isSafeInteger(targetPort) || targetPort < 1 || targetPort > 65535 ||
      !["fixed", "dynamic"].includes(mapping.allocation) ||
      mapping.address !== expectedAddress
    ) {
      throw contractError(`${field}.publishedPorts[${index}] is invalid.`, { field });
    }
    return Object.freeze({
      protocol: "tcp",
      hostIp: mapping.hostIp,
      hostPort,
      targetPort,
      address: mapping.address,
      allocation: mapping.allocation,
    });
  });
  return Object.freeze({
    schema: "sandbox.native.container-network/v1",
    requestedPorts: Object.freeze(requestedPorts),
    publishedPorts: Object.freeze(publishedPorts),
  });
}

function freezeContext(context) {
  Object.freeze(context.actor.roles);
  Object.freeze(context.actor);
  return Object.freeze(context);
}

export function createOperationContext(
  input = {},
  { now = () => new Date(), idFactory = randomUUID } = {},
) {
  if (!isRecord(input)) {
    throw contractError("Operation context must be an object.", {
      field: "context",
    });
  }
  if (!isRecord(input.actor)) {
    throw contractError("Operation context requires an actor.", {
      field: "actor",
    });
  }

  const requestId = requiredIdentifier(
    input.requestId ?? idFactory(),
    "requestId",
  );
  const roles = input.actor.roles ?? [];
  if (!Array.isArray(roles)) {
    throw contractError("actor.roles must be an array.", {
      field: "actor.roles",
    });
  }

  return freezeContext({
    schema: nativeContractVersions.operation,
    operationId: requiredIdentifier(
      input.operationId ?? idFactory(),
      "operationId",
    ),
    requestId,
    correlationId: requiredIdentifier(
      input.correlationId ?? requestId,
      "correlationId",
    ),
    idempotencyKey: optionalIdentifier(
      input.idempotencyKey,
      "idempotencyKey",
    ),
    source: requiredIdentifier(input.source ?? "api", "source"),
    actor: {
      id: requiredIdentifier(input.actor.id, "actor.id"),
      type: requiredIdentifier(input.actor.type ?? "service", "actor.type"),
      roles: roles.map((role, index) =>
        requiredIdentifier(role, `actor.roles[${index}]`)),
    },
    requestedAt: isoTimestamp(input.requestedAt ?? now(), "requestedAt"),
  });
}

export function assertOperationContext(context) {
  if (!isRecord(context) || context.schema !== nativeContractVersions.operation) {
    throw contractError("Operation context schema is missing or unsupported.", {
      expected: nativeContractVersions.operation,
      actual: context?.schema,
    });
  }
  requiredIdentifier(context.operationId, "operationId");
  requiredIdentifier(context.requestId, "requestId");
  requiredIdentifier(context.correlationId, "correlationId");
  requiredIdentifier(context.source, "source");
  if (!isRecord(context.actor)) {
    throw contractError("Operation context actor is missing.", {
      field: "actor",
    });
  }
  requiredIdentifier(context.actor.id, "actor.id");
  requiredIdentifier(context.actor.type, "actor.type");
  stringList(context.actor.roles, "actor.roles");
  isoTimestamp(context.requestedAt, "requestedAt");
  return context;
}

function normalizeImage(image) {
  if (!isRecord(image)) {
    throw contractError("Container image metadata is required.", {
      field: "image",
    });
  }
  const digest = String(image.digest ?? "").toLowerCase();
  if (!/^sha256:[a-f0-9]{64}$/.test(digest)) {
    throw contractError("image.digest must be a pinned sha256 digest.", {
      field: "image.digest",
    });
  }
  return Object.freeze({
    reference: requiredIdentifier(image.reference, "image.reference"),
    digest,
  });
}

function normalizeBackend(backend) {
  if (!isRecord(backend)) {
    throw contractError("Native backend metadata is required.", {
      field: "backend",
    });
  }
  return Object.freeze({
    id: requiredIdentifier(backend.id, "backend.id"),
    version: requiredIdentifier(backend.version, "backend.version"),
  });
}

function normalizeWorkloadAdmission(value) {
  // Legacy state can be inspected and removed, but start/restart fail closed in
  // the supervisor until a verified v1 binding exists.
  if (value === undefined || value === null) return null;
  if (
    !isRecord(value) ||
    value.schema !== "sandbox.native.bound-workload-ir/v1" ||
    typeof value.workloadId !== "string" ||
    !/^sha256:[a-f0-9]{64}$/.test(value.irDigest ?? "") ||
    !/^sha256:[a-f0-9]{64}$/.test(value.intentDigest ?? "") ||
    !/^sha256:[a-f0-9]{64}$/.test(value.sourceDigest ?? "") ||
    !/^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/.test(value.hostCapabilityPublicationId ?? "") ||
    !Number.isSafeInteger(value.hostCapabilitySequence) || value.hostCapabilitySequence < 1 ||
    !/^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/.test(value.hostCapabilityIssuer ?? "") ||
    !/^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/.test(value.hostCapabilityKeyId ?? "") ||
    !/^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/.test(value.hostCapabilityHostId ?? "") ||
    !/^sha256:[a-f0-9]{64}$/.test(value.hostCapabilityPublicationDigest ?? "") ||
    !/^sha256:[a-f0-9]{64}$/.test(value.hostCapabilityTrustPolicyDigest ?? "") ||
    !/^sha256:[a-f0-9]{64}$/.test(value.hostCapabilityBindingDigest ?? "") ||
    typeof value.hostCapabilityExpiresAt !== "string" ||
    !Number.isFinite(Date.parse(value.hostCapabilityExpiresAt)) ||
    value.backend !== "native-container"
  ) {
    throw contractError("workloadAdmission is invalid.", { field: "workloadAdmission" });
  }
  requiredIdentifier(value.workloadId, "workloadAdmission.workloadId");
  return Object.freeze({
    schema: value.schema,
    workloadId: value.workloadId,
    irDigest: value.irDigest,
    intentDigest: value.intentDigest,
    sourceDigest: value.sourceDigest,
    backend: value.backend,
    hostCapabilityPublicationId: value.hostCapabilityPublicationId,
    hostCapabilitySequence: value.hostCapabilitySequence,
    hostCapabilityIssuer: value.hostCapabilityIssuer,
    hostCapabilityKeyId: value.hostCapabilityKeyId,
    hostCapabilityHostId: value.hostCapabilityHostId,
    hostCapabilityPublicationDigest: value.hostCapabilityPublicationDigest,
    hostCapabilityTrustPolicyDigest: value.hostCapabilityTrustPolicyDigest,
    hostCapabilityBindingDigest: value.hostCapabilityBindingDigest,
    hostCapabilityExpiresAt: value.hostCapabilityExpiresAt,
  });
}

export function createContainerRecord(
  input,
  { now = () => new Date() } = {},
) {
  if (!isRecord(input)) {
    throw contractError("Container record input must be an object.", {
      field: "container",
    });
  }
  const operation = assertOperationContext(input.operation);
  const timestamp = isoTimestamp(input.createdAt ?? now(), "createdAt");
  const rootless = input.rootless;
  if (typeof rootless !== "boolean") {
    throw contractError("rootless must be explicitly true or false.", {
      field: "rootless",
    });
  }

  const record = {
    schema: nativeContractVersions.container,
    id: requiredIdentifier(input.id, "id"),
    name: requiredIdentifier(input.name ?? input.id, "name"),
    state: "creating",
    revision: 1,
    pid: null,
    image: normalizeImage(input.image),
    backend: normalizeBackend(input.backend),
    workloadAdmission: normalizeWorkloadAdmission(input.workloadAdmission),
    rootless,
    bundleDigest: input.bundleDigest
      ? normalizeImage({
          reference: "bundle",
          digest: input.bundleDigest,
        }).digest
      : null,
    bundlePath: optionalPath(input.bundlePath, "bundlePath"),
    pidFile: optionalPath(input.pidFile, "pidFile"),
    runtimeGeneration: optionalIdentifier(
      input.runtimeGeneration,
      "runtimeGeneration",
    ),
    snapshotId: optionalIdentifier(input.snapshotId, "snapshotId"),
    networkIds: Object.freeze(stringList(input.networkIds, "networkIds")),
    network: nativeNetwork(input.network ?? {
      schema: "sandbox.native.container-network/v1",
      requestedPorts: [],
      publishedPorts: [],
    }),
    volumeIds: Object.freeze(stringList(input.volumeIds, "volumeIds")),
    createdAt: timestamp,
    updatedAt: timestamp,
    terminalAt: null,
    exitCode: null,
    failure: null,
    tombstone: null,
    lastOperation: operation,
  };
  return Object.freeze(record);
}

export function assertContainerRecord(record) {
  if (!isRecord(record) || record.schema !== nativeContractVersions.container) {
    throw contractError("Container record schema is missing or unsupported.", {
      expected: nativeContractVersions.container,
      actual: record?.schema,
    });
  }
  requiredIdentifier(record.id, "id");
  requiredIdentifier(record.name, "name");
  if (!containerStates.includes(record.state)) {
    throw contractError(`Unknown container state "${record.state}".`, {
      field: "state",
    });
  }
  if (!Number.isSafeInteger(record.revision) || record.revision < 1) {
    throw contractError("revision must be a positive integer.", {
      field: "revision",
    });
  }
  if (
    record.pid !== null &&
    (!Number.isSafeInteger(record.pid) || record.pid < 1)
  ) {
    throw contractError("pid must be a positive integer or null.", {
      field: "pid",
    });
  }
  if (record.state === "running" && record.pid === null) {
    throw contractError("A running container record requires a pid.", {
      field: "pid",
    });
  }
  if (record.state === "deleted") {
    if (!isRecord(record.tombstone)) {
      throw contractError("A deleted container must retain a tombstone.", {
        field: "tombstone",
      });
    }
    isoTimestamp(record.tombstone.deletedAt, "tombstone.deletedAt");
    if (!/^sha256:[a-f0-9]{64}$/.test(record.tombstone.finalEventHash ?? "")) {
      throw contractError("Container tombstone requires a final event hash.", {
        field: "tombstone.finalEventHash",
      });
    }
  }
  normalizeImage(record.image);
  normalizeBackend(record.backend);
  normalizeWorkloadAdmission(record.workloadAdmission);
  optionalPath(record.bundlePath, "bundlePath");
  optionalPath(record.pidFile, "pidFile");
  optionalIdentifier(record.runtimeGeneration, "runtimeGeneration");
  if (typeof record.rootless !== "boolean") {
    throw contractError("rootless must be explicitly true or false.", {
      field: "rootless",
    });
  }
  stringList(record.networkIds, "networkIds");
  nativeNetwork(record.network);
  stringList(record.volumeIds, "volumeIds");
  isoTimestamp(record.createdAt, "createdAt");
  isoTimestamp(record.updatedAt, "updatedAt");
  assertOperationContext(record.lastOperation);
  return record;
}

export function transitionContainerState(
  record,
  nextState,
  {
    operation,
    reason = null,
    exitCode = null,
    pid = null,
    auditEvent = null,
    network = record.network,
    now = () => new Date(),
  } = {},
) {
  assertContainerRecord(record);
  assertOperationContext(operation);
  if (!containerStates.includes(nextState)) {
    throw contractError(`Unknown container state "${nextState}".`, {
      field: "state",
    });
  }
  if (!stateTransitions[record.state].has(nextState)) {
    throw contractError(
      `Container state cannot transition from ${record.state} to ${nextState}.`,
      { from: record.state, to: nextState },
    );
  }
  if (exitCode !== null && !Number.isInteger(exitCode)) {
    throw contractError("exitCode must be an integer or null.", {
      field: "exitCode",
    });
  }
  if (
    nextState === "running" &&
    (!Number.isSafeInteger(pid) || pid < 1)
  ) {
    throw contractError("A running state transition requires a positive pid.", {
      field: "pid",
    });
  }
  if (nextState === "deleted") {
    if (!auditEvent) {
      throw contractError("Deletion requires a durable lifecycle event.", {
        field: "auditEvent",
      });
    }
    verifyLifecycleEvent(auditEvent);
    if (
      auditEvent.aggregateId !== record.id ||
      auditEvent.transition?.from !== record.state ||
      auditEvent.transition?.to !== "deleted" ||
      auditEvent.operation?.operationId !== operation.operationId
    ) {
      throw contractError("Deletion event does not match the state transition.", {
        field: "auditEvent",
      });
    }
  }

  const terminal = ["exited", "deleted", "failed"].includes(nextState);
  const timestamp = isoTimestamp(now(), "updatedAt");
  const updated = {
    ...record,
    state: nextState,
    revision: record.revision + 1,
    pid: nextState === "running" ? pid : null,
    updatedAt: timestamp,
    terminalAt: terminal ? timestamp : null,
    exitCode,
    failure:
      nextState === "failed"
        ? Object.freeze({ reason: String(reason ?? "unspecified") })
        : null,
    tombstone:
      nextState === "deleted"
        ? Object.freeze({
            deletedAt: timestamp,
            reason: String(reason ?? "requested"),
            finalEventHash: auditEvent.hash,
          })
        : null,
    lastOperation: operation,
    network: nativeNetwork(network),
  };
  return Object.freeze(updated);
}

function canonicalize(value) {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (!isRecord(value)) return value;
  return Object.fromEntries(
    Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort()
      .map((key) => [key, canonicalize(value[key])]),
  );
}

function eventHash(event) {
  const canonical = JSON.stringify(canonicalize(event));
  return `sha256:${createHash("sha256").update(canonical).digest("hex")}`;
}

export function createLifecycleEvent(
  {
    type,
    containerId,
    beforeState = null,
    afterState,
    operation,
    payload = {},
    previousEvent = null,
  },
  { now = () => new Date(), idFactory = randomUUID } = {},
) {
  assertOperationContext(operation);
  if (previousEvent) verifyLifecycleEvent(previousEvent);
  if (beforeState !== null && !containerStates.includes(beforeState)) {
    throw contractError("beforeState is invalid.", { beforeState });
  }
  if (!containerStates.includes(afterState)) {
    throw contractError("afterState is invalid.", { afterState });
  }
  if (!isRecord(payload)) {
    throw contractError("Lifecycle event payload must be an object.", {
      field: "payload",
    });
  }

  const unsigned = {
    schema: nativeContractVersions.event,
    id: requiredIdentifier(idFactory(), "event.id"),
    sequence: previousEvent ? previousEvent.sequence + 1 : 1,
    aggregateType: "container",
    aggregateId: requiredIdentifier(containerId, "containerId"),
    type: requiredIdentifier(type, "type"),
    occurredAt: isoTimestamp(now(), "occurredAt"),
    operation,
    transition: Object.freeze({ from: beforeState, to: afterState }),
    payload: Object.freeze({ ...payload }),
    previousHash: previousEvent?.hash ?? null,
  };
  return Object.freeze({ ...unsigned, hash: eventHash(unsigned) });
}

export function verifyLifecycleEvent(event, previousEvent = null) {
  if (!isRecord(event) || event.schema !== nativeContractVersions.event) {
    throw contractError("Lifecycle event schema is missing or unsupported.", {
      expected: nativeContractVersions.event,
      actual: event?.schema,
    });
  }
  if (!Number.isSafeInteger(event.sequence) || event.sequence < 1) {
    throw contractError("Lifecycle event sequence is invalid.", {
      field: "sequence",
    });
  }
  assertOperationContext(event.operation);
  const { hash, ...unsigned } = event;
  if (hash !== eventHash(unsigned)) {
    throw contractError("Lifecycle event integrity check failed.", {
      field: "hash",
    });
  }
  if (previousEvent) {
    verifyLifecycleEvent(previousEvent);
    if (
      event.sequence !== previousEvent.sequence + 1 ||
      event.previousHash !== previousEvent.hash
    ) {
      throw contractError("Lifecycle event chain is not contiguous.", {
        field: "previousHash",
      });
    }
  } else if (event.sequence === 1 && event.previousHash !== null) {
    throw contractError("First lifecycle event cannot have a previous hash.", {
      field: "previousHash",
    });
  }
  return true;
}
