import { createHash, randomUUID } from "node:crypto";
import { AsyncLocalStorage } from "node:async_hooks";
import {
  appendFile,
  mkdir,
  open,
  readdir,
  readFile,
  rename,
  rm,
  rmdir,
  stat,
  unlink,
} from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { SandboxError } from "../errors.js";
import {
  assertContainerRecord,
  assertOperationContext,
  verifyLifecycleEvent,
} from "./contracts.js";
import {
  captureOperationOwner,
  validOperationOwner,
  validRecoveryEvidence,
} from "./recovery-journal.js";

const STATE_SCHEMA_PREFIX = "sandbox.native.lifecycle-state/v";
const STATE_SCHEMA_VERSION = 1;
const STATE_SCHEMA = `${STATE_SCHEMA_PREFIX}${STATE_SCHEMA_VERSION}`;
const LOCK_SCHEMA = "sandbox.native.lifecycle-writer-lock/v1";
const LOCK_NONCE_PATTERN = /^[0-9a-f-]{36}$/;
const STATE_TEMP_PATTERN = /^\.state-[0-9a-f-]{36}\.tmp$/;
const LOCK_CANDIDATE_PATTERN =
  /^\.writer\.lock\.candidate-([1-9][0-9]*)-([0-9a-f-]{36})$/;
const RECLAIMED_LOCK_PATTERN = /^\.writer\.lock\.reclaimed-[0-9a-f-]{36}$/;
const MAX_CRASH_ARTIFACT_CLEANUP = 128;

// This table is intentionally empty while v1 is current. New schema versions
// must add a deterministic vN -> vN+1 migration here before the current
// version is advanced. A missing migration always fails closed.
const STATE_MIGRATIONS = new Map();

export class NativeLifecycleStoreError extends SandboxError {
  constructor(message, { code = "NATIVE_LIFECYCLE_STORE_ERROR", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "NativeLifecycleStoreError";
  }
}

function emptyState() {
  return {
    schema: STATE_SCHEMA,
    revision: 0,
    containers: {},
    events: [],
    operations: {},
    idempotency: {},
  };
}

function schemaVersion(schema) {
  if (typeof schema !== "string" || !schema.startsWith(STATE_SCHEMA_PREFIX)) {
    return null;
  }
  const value = schema.slice(STATE_SCHEMA_PREFIX.length);
  if (!/^[1-9][0-9]*$/.test(value)) return null;
  const version = Number(value);
  return Number.isSafeInteger(version) ? version : null;
}

function migrateState(input) {
  const initialVersion = schemaVersion(input?.schema);
  if (initialVersion === null) {
    throw new NativeLifecycleStoreError("Lifecycle state schema is invalid.", {
      code: "NATIVE_LIFECYCLE_STATE_INVALID",
      details: { actualSchema: input?.schema ?? null },
    });
  }
  if (initialVersion > STATE_SCHEMA_VERSION) {
    throw new NativeLifecycleStoreError(
      "Lifecycle state schema is newer than this runtime supports.",
      {
        code: "NATIVE_LIFECYCLE_SCHEMA_UNSUPPORTED",
        details: {
          actualSchema: input.schema,
          supportedSchema: STATE_SCHEMA,
        },
      },
    );
  }

  let state = input;
  let version = initialVersion;
  while (version < STATE_SCHEMA_VERSION) {
    const migration = STATE_MIGRATIONS.get(version);
    if (!migration) {
      throw new NativeLifecycleStoreError(
        "Lifecycle state does not have a supported migration path.",
        {
          code: "NATIVE_LIFECYCLE_MIGRATION_UNSUPPORTED",
          details: { fromVersion: version, toVersion: STATE_SCHEMA_VERSION },
        },
      );
    }
    state = migration(state);
    version += 1;
    state.schema = `${STATE_SCHEMA_PREFIX}${version}`;
  }
  return { state, migrated: version !== initialVersion };
}

async function processStartIdentity(pid) {
  if (process.platform !== "linux") return null;
  try {
    const text = await readFile(`/proc/${pid}/stat`, "utf8");
    const closingParenthesis = text.lastIndexOf(")");
    if (closingParenthesis < 0) return null;
    // Fields after the executable name begin at proc field 3. starttime is 22.
    return text.slice(closingParenthesis + 1).trim().split(/\s+/)[19] ?? null;
  } catch (error) {
    if (error.code === "ENOENT" || error.code === "ESRCH") return null;
    return null;
  }
}

function processIsAlive(pid) {
  try {
    process.kill(pid, 0);
    return true;
  } catch (error) {
    if (error.code === "ESRCH") return false;
    // EPERM means the process exists but is owned by another principal.
    return true;
  }
}

function validLockOwner(owner) {
  return owner?.schema === LOCK_SCHEMA &&
    Number.isSafeInteger(owner.pid) && owner.pid > 0 &&
    typeof owner.host === "string" && owner.host.length > 0 &&
    typeof owner.nonce === "string" && LOCK_NONCE_PATTERN.test(owner.nonce);
}

function operationJournalError(operationId, reason) {
  return new NativeLifecycleStoreError("Operation journal entry is corrupt.", {
    code: "NATIVE_OPERATION_JOURNAL_CORRUPT",
    details: { operationId, reason },
  });
}

function assertOperationJournalEntry(operation, operationId) {
  if (
    !operation || operation.schema !== "sandbox.native.operation-journal/v1" ||
    operation.operationId !== operationId ||
    typeof operation.verb !== "string" || operation.verb.length === 0 ||
    typeof operation.containerId !== "string" || operation.containerId.length === 0 ||
    typeof operation.requestHash !== "string" || operation.requestHash.length === 0 ||
    !["pending", "completed", "failed", "interrupted"].includes(operation.status) ||
    typeof operation.startedAt !== "string"
  ) {
    throw operationJournalError(operationId, "entry-shape-invalid");
  }
  try {
    assertOperationContext(operation.context);
  } catch {
    throw operationJournalError(operationId, "operation-context-invalid");
  }
  if (operation.owner !== undefined && !validOperationOwner(operation.owner)) {
    throw operationJournalError(operationId, "owner-identity-invalid");
  }
  if (operation.status === "pending" && operation.completedAt !== null) {
    throw operationJournalError(operationId, "pending-completion-invalid");
  }
  if (operation.status !== "pending" && typeof operation.completedAt !== "string") {
    throw operationJournalError(operationId, "completion-missing");
  }
  if (
    operation.status === "interrupted" &&
    (
      !validRecoveryEvidence(operation.recovery, operation.owner) ||
      !["pending", "completed"].includes(operation.recovery.reconciliation?.status) ||
      (operation.recovery.reconciliation.status === "pending" &&
        operation.recovery.reconciliation.completedAt !== null) ||
      (operation.recovery.reconciliation.status === "completed" &&
        typeof operation.recovery.reconciliation.completedAt !== "string")
    )
  ) {
    throw operationJournalError(operationId, "recovery-evidence-invalid");
  }
}

function sameOperationOwner(left, right) {
  return validOperationOwner(left) && validOperationOwner(right) &&
    left.schema === right.schema &&
    left.platform === right.platform &&
    left.pid === right.pid &&
    left.verification === right.verification &&
    left.bootId === right.bootId &&
    left.processStartIdentity === right.processStartIdentity &&
    left.capturedAt === right.capturedAt &&
    left.reason === right.reason;
}

async function exists(filename) {
  try {
    await stat(filename);
    return true;
  } catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
}

async function syncDirectory(directory) {
  // Windows has no portable directory fsync through Node. Atomic rename still
  // provides process-crash consistency there; POSIX additionally persists the
  // directory entry so a completed commit survives a host crash after rename.
  if (process.platform === "win32") return;
  const handle = await open(directory, "r");
  try {
    await handle.sync();
  } finally {
    await handle.close();
  }
}

function canonicalize(value) {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.keys(value)
      .filter((key) => value[key] !== undefined && key !== "context")
      .sort()
      .map((key) => [key, canonicalize(value[key])]),
  );
}

function normalizedContainerId(value) {
  const normalized = String(value ?? "");
  if (!/^[a-z0-9][a-z0-9._-]{0,127}$/.test(normalized)) {
    throw new NativeLifecycleStoreError("Container ID is invalid.", {
      code: "NATIVE_CONTAINER_ID_INVALID",
    });
  }
  return normalized;
}

export function lifecycleRequestHash(value) {
  return `sha256:${createHash("sha256")
    .update(JSON.stringify(canonicalize(value)))
    .digest("hex")}`;
}

export class NativeLifecycleStore {
  #operation = Promise.resolve();
  #initializing = null;
  #ready = false;
  #writer = new AsyncLocalStorage();

  constructor({
    root,
    maxEvents = 1_000_000,
    lockTimeoutMs = 5_000,
    lockPollMs = 25,
    operationOwnerProvider = captureOperationOwner,
    durabilityObserver = null,
  } = {}) {
    if (!root) {
      throw new NativeLifecycleStoreError("Lifecycle store root is required.", {
        code: "NATIVE_LIFECYCLE_ROOT_REQUIRED",
      });
    }
    this.root = path.resolve(root);
    this.lifecycleRoot = path.join(this.root, "lifecycle");
    this.logsRoot = path.join(this.lifecycleRoot, "logs");
    this.statePath = path.join(this.lifecycleRoot, "state.json");
    this.lockPath = path.join(this.lifecycleRoot, ".writer.lock");
    this.lockOwnerPath = path.join(this.lockPath, "owner.json");
    this.maxEvents = maxEvents;
    if (typeof operationOwnerProvider !== "function") {
      throw new NativeLifecycleStoreError("Operation owner provider is invalid.", {
        code: "NATIVE_OPERATION_OWNER_PROVIDER_INVALID",
      });
    }
    this.operationOwnerProvider = operationOwnerProvider;
    if (durabilityObserver !== null && typeof durabilityObserver !== "function") {
      throw new NativeLifecycleStoreError("Lifecycle durability observer is invalid.", {
        code: "NATIVE_LIFECYCLE_DURABILITY_OBSERVER_INVALID",
      });
    }
    this.durabilityObserver = durabilityObserver;
    if (!Number.isSafeInteger(lockTimeoutMs) || lockTimeoutMs < 1 || lockTimeoutMs > 120_000) {
      throw new NativeLifecycleStoreError("Lifecycle lock timeout is invalid.", {
        code: "NATIVE_LIFECYCLE_LOCK_OPTIONS_INVALID",
      });
    }
    if (!Number.isSafeInteger(lockPollMs) || lockPollMs < 1 || lockPollMs > 1_000) {
      throw new NativeLifecycleStoreError("Lifecycle lock poll interval is invalid.", {
        code: "NATIVE_LIFECYCLE_LOCK_OPTIONS_INVALID",
      });
    }
    this.lockTimeoutMs = lockTimeoutMs;
    this.lockPollMs = lockPollMs;
  }

  // Only initial migration and crash cleanup require an extra writer lock.
  // Never cache records. Every operation still loads and verifies the journal.
  async ensureReady() {
    if (this.#writer.getStore()?.active) return;
    if (!this.#ready || this.#initializing) await this.initialize();
  }

  async initialize() {
    if (this.#initializing) return await this.#initializing;
    this.#ready = false;
    this.#initializing = (async () => {
      await Promise.all([
        mkdir(this.lifecycleRoot, { recursive: true, mode: 0o700 }),
        mkdir(this.logsRoot, { recursive: true, mode: 0o700 }),
      ]);
      await this.#withWriterLock(async () => {
        await this.#cleanupCrashArtifacts();
        if (!(await exists(this.statePath))) await this.#write(emptyState());
        const loaded = await this.#load();
        if (loaded.migrated) await this.#write(loaded.state);
      });
      this.#ready = true;
      return this;
    })();
    try {
      return await this.#initializing;
    } finally {
      this.#initializing = null;
    }
  }

  async #load() {
    let state;
    try {
      state = JSON.parse(await readFile(this.statePath, "utf8"));
    } catch (error) {
      throw new NativeLifecycleStoreError("Lifecycle state is corrupt.", {
        code: "NATIVE_LIFECYCLE_STATE_CORRUPT",
        details: { cause: error.code ?? "INVALID_JSON" },
      });
    }
    const migrated = migrateState(state);
    state = migrated.state;
    if (
      state.schema !== STATE_SCHEMA ||
      !Number.isSafeInteger(state.revision) ||
      !state.containers ||
      !Array.isArray(state.events) ||
      !state.operations ||
      !state.idempotency
    ) {
      throw new NativeLifecycleStoreError("Lifecycle state schema is invalid.", {
        code: "NATIVE_LIFECYCLE_STATE_INVALID",
      });
    }
    for (const record of Object.values(state.containers)) assertContainerRecord(record);
    let previousByContainer = new Map();
    for (const event of state.events) {
      const previous = previousByContainer.get(event.aggregateId) ?? null;
      verifyLifecycleEvent(event, previous);
      previousByContainer.set(event.aggregateId, event);
    }
    for (const [operationId, operation] of Object.entries(state.operations)) {
      assertOperationJournalEntry(operation, operationId);
    }
    for (const [key, operationId] of Object.entries(state.idempotency)) {
      if (
        typeof key !== "string" || key.length === 0 ||
        typeof operationId !== "string" || !state.operations[operationId]
      ) {
        throw operationJournalError(operationId, "idempotency-index-invalid");
      }
    }
    return { state, migrated: migrated.migrated };
  }

  async #read() {
    return (await this.#load()).state;
  }

  async #write(state) {
    const temporary = path.join(
      this.lifecycleRoot,
      `.state-${randomUUID()}.tmp`,
    );
    let handle = null;
    try {
      handle = await open(temporary, "wx", 0o600);
      await this.#observeDurability("state-temporary-opened");
      await handle.writeFile(`${JSON.stringify(state, null, 2)}\n`, "utf8");
      await handle.sync();
      await handle.close();
      handle = null;
      await this.#observeDurability("state-temporary-synced");
      await rename(temporary, this.statePath);
      await syncDirectory(this.lifecycleRoot);
      await this.#observeDurability("state-canonical-synced");
    } catch (error) {
      if (handle) await handle.close().catch(() => {});
      await rm(temporary, { force: true }).catch(() => {});
      throw error;
    }
  }

  async #observeDurability(point) {
    if (this.durabilityObserver) await this.durabilityObserver(point);
  }

  async #cleanupCrashArtifacts() {
    const entries = (await readdir(this.lifecycleRoot, { withFileTypes: true }))
      .sort((left, right) => left.name.localeCompare(right.name));
    let removed = 0;
    for (const entry of entries) {
      if (removed >= MAX_CRASH_ARTIFACT_CLEANUP) break;
      const target = path.join(this.lifecycleRoot, entry.name);
      if (entry.isFile() && STATE_TEMP_PATTERN.test(entry.name)) {
        await rm(target, { force: true });
        removed += 1;
        continue;
      }
      if (entry.isDirectory() && RECLAIMED_LOCK_PATTERN.test(entry.name)) {
        await rm(target, { recursive: true, force: true });
        removed += 1;
        continue;
      }
      const candidate = entry.isDirectory()
        ? LOCK_CANDIDATE_PATTERN.exec(entry.name)
        : null;
      if (!candidate) continue;
      const pid = Number(candidate[1]);
      if (!Number.isSafeInteger(pid) || processIsAlive(pid)) continue;
      await rm(target, { recursive: true, force: true });
      removed += 1;
    }
    return removed;
  }

  async #readLockOwner() {
    try {
      return JSON.parse(await readFile(this.lockOwnerPath, "utf8"));
    } catch (error) {
      if (
        ["ENOENT", "EACCES", "EPERM", "EBUSY"].includes(error.code) ||
        error instanceof SyntaxError
      ) {
        // A missing, partially written, or temporarily share-locked owner file
        // is never stale proof. The bounded acquisition loop will retry it.
        return null;
      }
      throw error;
    }
  }

  async #reclaimProvenStaleLock() {
    const observed = await this.#readLockOwner();
    if (!validLockOwner(observed) || observed.host !== os.hostname()) return false;

    let stale = !processIsAlive(observed.pid);
    if (!stale && observed.processStartIdentity) {
      const actualIdentity = await processStartIdentity(observed.pid);
      stale = actualIdentity !== null && actualIdentity !== observed.processStartIdentity;
    }
    if (!stale) return false;

    // Re-read immediately before the atomic rename. This prevents one waiter
    // from deleting a lock that another owner replaced after stale detection.
    const confirmed = await this.#readLockOwner();
    if (
      !validLockOwner(confirmed) ||
      confirmed.host !== observed.host ||
      confirmed.pid !== observed.pid ||
      confirmed.nonce !== observed.nonce ||
      confirmed.processStartIdentity !== observed.processStartIdentity
    ) {
      return false;
    }

    const tombstone = path.join(
      this.lifecycleRoot,
      `.writer.lock.reclaimed-${randomUUID()}`,
    );
    try {
      await rename(this.lockPath, tombstone);
    } catch (error) {
      if (["ENOENT", "EEXIST", "EACCES", "EPERM", "EBUSY"].includes(error.code)) {
        return false;
      }
      throw error;
    }
    await rm(tombstone, {
      recursive: true,
      force: true,
      maxRetries: 5,
      retryDelay: 10,
    });
    return true;
  }

  async #acquireWriterLock() {
    const deadline = Date.now() + this.lockTimeoutMs;
    while (true) {
      const nonce = randomUUID();
      const candidatePath = path.join(
        this.lifecycleRoot,
        `.writer.lock.candidate-${process.pid}-${nonce}`,
      );
      let promoted = false;
      let candidateCreated = false;
      try {
        await mkdir(candidatePath, { mode: 0o700 });
        candidateCreated = true;
        const candidateOwnerPath = path.join(candidatePath, "owner.json");
        let ownerHandle = null;
        try {
          ownerHandle = await open(candidateOwnerPath, "wx", 0o600);
          await ownerHandle.writeFile(
            `${JSON.stringify({
              schema: LOCK_SCHEMA,
              pid: process.pid,
              host: os.hostname(),
              nonce,
              processStartIdentity: await processStartIdentity(process.pid),
              createdAt: new Date().toISOString(),
            })}\n`,
            "utf8",
          );
          await ownerHandle.sync();
          await ownerHandle.close();
          ownerHandle = null;
          await syncDirectory(candidatePath);
          await this.#observeDurability("lock-candidate-synced");
        } catch (error) {
          if (ownerHandle) await ownerHandle.close().catch(() => {});
          throw error;
        }
        await rename(candidatePath, this.lockPath);
        promoted = true;
        await syncDirectory(this.lifecycleRoot);
        await this.#observeDurability("lock-canonical-synced");
        return { nonce, pid: process.pid };
      } catch (error) {
        if (promoted || candidateCreated) {
          await rm(promoted ? this.lockPath : candidatePath, {
            recursive: true,
            force: true,
          }).catch(() => {});
        }
        if (
          !["EEXIST", "ENOTEMPTY", "EACCES", "EPERM", "EBUSY"].includes(error.code)
        ) {
          throw error;
        }
      }

      if (await this.#reclaimProvenStaleLock()) continue;
      if (Date.now() >= deadline) {
        const owner = await this.#readLockOwner();
        throw new NativeLifecycleStoreError(
          "Timed out waiting for the lifecycle writer lock.",
          {
            code: "NATIVE_LIFECYCLE_LOCK_TIMEOUT",
            details: {
              timeoutMs: this.lockTimeoutMs,
              ownerPid: validLockOwner(owner) ? owner.pid : null,
              ownerHost: validLockOwner(owner) ? owner.host : null,
            },
          },
        );
      }
      await delay(Math.min(this.lockPollMs, Math.max(1, deadline - Date.now())));
    }
  }

  async #releaseWriterLock(owner) {
    const deadline = Date.now() + Math.min(1_000, this.lockTimeoutMs);
    let current = await this.#readLockOwner();
    while (current === null && Date.now() < deadline) {
      await delay(Math.min(this.lockPollMs, Math.max(1, deadline - Date.now())));
      current = await this.#readLockOwner();
    }
    if (
      !validLockOwner(current) ||
      current.pid !== owner.pid ||
      current.nonce !== owner.nonce
    ) {
      throw new NativeLifecycleStoreError("Lifecycle writer lock ownership was lost.", {
        code: "NATIVE_LIFECYCLE_LOCK_OWNERSHIP_LOST",
      });
    }
    for (const action of [
      () => unlink(this.lockOwnerPath),
      () => rmdir(this.lockPath),
    ]) {
      while (true) {
        try {
          await action();
          break;
        } catch (error) {
          if (
            !["EACCES", "EPERM", "EBUSY", "ENOTEMPTY"].includes(error.code) ||
            Date.now() >= deadline
          ) {
            throw error;
          }
          await delay(Math.min(this.lockPollMs, Math.max(1, deadline - Date.now())));
        }
      }
    }
    await syncDirectory(this.lifecycleRoot);
  }

  async #withWriterLock(callback) {
    const owner = await this.#acquireWriterLock();
    let callbackError = null;
    try {
      return await callback();
    } catch (error) {
      callbackError = error;
      throw error;
    } finally {
      try {
        await this.#releaseWriterLock(owner);
      } catch (releaseError) {
        if (!callbackError) throw releaseError;
      }
    }
  }

  // Reuse the filesystem writer lease for a sequence of supervisor
  // transitions. Each state is still reread, synced and published separately.
  async withWriterSession(callback) {
    if (this.#writer.getStore()?.active) return callback();
    const run = this.#operation.catch(() => {}).then(async () => {
      await this.ensureReady();
      return this.#withWriterLock(async () => {
        const scope = {active:true, tail:Promise.resolve()};
        try {
          return await this.#writer.run(scope, callback);
        } finally {
          scope.active = false;
          await scope.tail.catch(() => {});
        }
      });
    });
    this.#operation = run;
    return run;
  }

  async #writeInOrder(callback) {
    const scope = this.#writer.getStore();
    if (scope?.active) {
      scope.tail = scope.tail.catch(() => {}).then(callback);
      return scope.tail;
    }
    const operation = this.#operation.catch(() => {}).then(async () => {
      await this.ensureReady();
      return this.#withWriterLock(callback);
    });
    this.#operation = operation;
    return await operation;
  }

  async #mutate(mutator) {
    return this.#writeInOrder(async () => {
      const state = await this.#read();
      const result = await mutator(state);
      state.revision += 1;
      await this.#write(state);
      return result;
    });
  }

  async beginOperation({ context, verb, containerId, requestHash }) {
    assertOperationContext(context);
    return await this.#mutate(async (state) => {
      const idempotencyKey = context.idempotencyKey;
      const existingId = idempotencyKey
        ? state.idempotency[idempotencyKey]
        : context.operationId;
      const existing = state.operations[existingId];
      if (existing) {
        if (existing.requestHash !== requestHash || existing.verb !== verb) {
          throw new NativeLifecycleStoreError(
            "Idempotency key was already used for another request.",
            {
              code: "NATIVE_IDEMPOTENCY_CONFLICT",
              details: { operationId: existing.operationId },
            },
          );
        }
        return Object.freeze({ replayed: true, operation: existing });
      }
      const owner = await this.operationOwnerProvider();
      if (!validOperationOwner(owner)) {
        throw new NativeLifecycleStoreError("Operation owner identity is invalid.", {
          code: "NATIVE_OPERATION_OWNER_INVALID",
        });
      }
      const record = {
        schema: "sandbox.native.operation-journal/v1",
        operationId: context.operationId,
        idempotencyKey,
        verb,
        containerId,
        requestHash,
        status: "pending",
        owner,
        context,
        result: null,
        error: null,
        startedAt: new Date().toISOString(),
        completedAt: null,
      };
      state.operations[context.operationId] = record;
      if (idempotencyKey) state.idempotency[idempotencyKey] = context.operationId;
      return Object.freeze({ replayed: false, operation: record });
    });
  }

  async pendingOperations() {
    await this.ensureReady();
    const state = await this.#read();
    return Object.freeze(Object.values(state.operations)
      .filter((operation) => operation.status === "pending")
      .sort((left, right) => left.startedAt.localeCompare(right.startedAt))
      .map((operation) => Object.freeze(structuredClone(operation))));
  }

  async markOperationInterrupted({ operationId, expectedOwner, evidence }) {
    if (
      typeof operationId !== "string" || operationId.length === 0 ||
      !validOperationOwner(expectedOwner) ||
      !validRecoveryEvidence(evidence, expectedOwner)
    ) {
      throw new NativeLifecycleStoreError("Recovery evidence is invalid.", {
        code: "NATIVE_RECOVERY_EVIDENCE_INVALID",
      });
    }
    return await this.#mutate(async (state) => {
      const operation = state.operations[operationId];
      if (!operation) {
        throw new NativeLifecycleStoreError("Operation journal entry is missing.", {
          code: "NATIVE_OPERATION_NOT_FOUND",
          details: { operationId },
        });
      }
      if (operation.status !== "pending" || !sameOperationOwner(operation.owner, expectedOwner)) {
        throw new NativeLifecycleStoreError(
          "Operation changed after recovery evidence was collected.",
          {
            code: "NATIVE_RECOVERY_JOURNAL_CONFLICT",
            details: { operationId, status: operation.status },
          },
        );
      }
      operation.status = "interrupted";
      operation.recovery = {
        ...structuredClone(evidence),
        reconciliation: {
          status: "pending",
          completedAt: null,
        },
      };
      operation.error = {
        code: "NATIVE_OPERATION_INTERRUPTED",
        message: "The operation owner ended before the mutation was durably completed.",
      };
      operation.completedAt = new Date().toISOString();
      return Object.freeze(structuredClone(operation));
    });
  }

  async recoveryCandidates() {
    await this.ensureReady();
    const state = await this.#read();
    return Object.freeze(Object.values(state.operations)
      .filter((operation) =>
        operation.status === "interrupted" &&
        operation.recovery?.reconciliation?.status === "pending")
      .sort((left, right) => left.startedAt.localeCompare(right.startedAt))
      .map((operation) => Object.freeze(structuredClone(operation))));
  }

  async markOperationRecoveryReconciled({ operationId }) {
    if (typeof operationId !== "string" || operationId.length === 0) {
      throw new NativeLifecycleStoreError("Recovery operation ID is invalid.", {
        code: "NATIVE_RECOVERY_EVIDENCE_INVALID",
      });
    }
    return await this.#mutate(async (state) => {
      const operation = state.operations[operationId];
      if (!operation) {
        throw new NativeLifecycleStoreError("Operation journal entry is missing.", {
          code: "NATIVE_OPERATION_NOT_FOUND",
          details: { operationId },
        });
      }
      if (
        operation.status !== "interrupted" ||
        operation.recovery?.reconciliation?.status !== "pending"
      ) {
        throw new NativeLifecycleStoreError(
          "Operation recovery state changed before reconciliation completed.",
          {
            code: "NATIVE_RECOVERY_JOURNAL_CONFLICT",
            details: { operationId, status: operation.status },
          },
        );
      }
      operation.recovery.reconciliation = {
        status: "completed",
        completedAt: new Date().toISOString(),
      };
      return Object.freeze(structuredClone(operation));
    });
  }

  async commit({
    operationId,
    container = null,
    event = null,
    createdEvent = null,
    status = "completed",
    result = null,
    error = null,
  }) {
    return await this.#mutate(async (state) => {
      const operation = state.operations[operationId];
      if (!operation) {
        throw new NativeLifecycleStoreError("Operation journal entry is missing.", {
          code: "NATIVE_OPERATION_NOT_FOUND",
          details: { operationId },
        });
      }
      if (container) assertContainerRecord(container);
      // Detached OCI run has a single externally observable result. Journal
      // both linked transitions in the same fsync, or publish neither.
      if (createdEvent) {
        const prior = state.containers[container?.id];
        if (!event || operation.verb !== "launchBatch" || operation.status !== "pending" ||
            prior?.state !== "creating" || prior.runtimeGeneration !== container.runtimeGeneration ||
            container.state !== "running" || createdEvent.aggregateId !== container.id ||
            createdEvent.transition.to !== "created" || event.transition.from !== "created") {
          throw new NativeLifecycleStoreError("Unexpected launch sequence.", {
            code: "NATIVE_EVENT_STATE_MISMATCH",
          });
        }
        verifyLifecycleEvent(createdEvent, state.events.findLast(item => item.aggregateId === container.id));
        state.events.push(createdEvent);
      }
      if (event) {
        if (state.events.length >= this.maxEvents) {
          throw new NativeLifecycleStoreError("Lifecycle event capacity is exhausted.", {
            code: "NATIVE_EVENT_CAPACITY_EXHAUSTED",
          });
        }
        const previous = [...state.events]
          .reverse()
          .find((candidate) => candidate.aggregateId === event.aggregateId) ?? null;
        verifyLifecycleEvent(event, previous);
        if (
          !container ||
          event.aggregateId !== container.id ||
          event.transition.to !== container.state
        ) {
          throw new NativeLifecycleStoreError(
            "Lifecycle event and container state do not match.",
            { code: "NATIVE_EVENT_STATE_MISMATCH" },
          );
        }
        state.events.push(event);
      }
      if (container) state.containers[container.id] = container;
      operation.status = status;
      operation.result = result;
      operation.error = error;
      operation.completedAt = status === "pending" ? null : new Date().toISOString();
      return Object.freeze({ ...operation });
    });
  }

  async eventHead(containerId) {
    await this.ensureReady();
    const state = await this.#read();
    return [...state.events]
      .reverse()
      .find((event) => event.aggregateId === containerId) ?? null;
  }

  async inspectContainer(containerId) {
    await this.ensureReady();
    const state = await this.#read();
    return state.containers[containerId]
      ? Object.freeze({ ...state.containers[containerId] })
      : null;
  }

  async listContainers({ includeDeleted = false } = {}) {
    await this.ensureReady();
    const state = await this.#read();
    return Object.freeze(Object.values(state.containers)
      .filter((record) => includeDeleted || record.state !== "deleted")
      .sort((left, right) => left.id.localeCompare(right.id))
      .map((record) => Object.freeze({ ...record })));
  }

  async events({ containerId = null, afterSequence = 0, limit = 1000 } = {}) {
    await this.ensureReady();
    const state = await this.#read();
    return Object.freeze(state.events
      .filter((event) =>
        (!containerId || event.aggregateId === containerId) &&
        event.sequence > afterSequence)
      .slice(0, Math.max(1, Math.min(10_000, Number(limit) || 1000))));
  }

  async appendLog(containerId, entry) {
    const id = normalizedContainerId(containerId);
    const data = String(entry.data ?? "");
    if (Buffer.byteLength(data) > 1024 * 1024) {
      throw new NativeLifecycleStoreError("Log entry exceeds 1 MiB.", {
        code: "NATIVE_LOG_ENTRY_LIMIT",
      });
    }
    await this.#writeInOrder(async () => {
      await appendFile(
        path.join(this.logsRoot, `${id}.ndjson`),
        `${JSON.stringify({
          schema: "sandbox.native.log/v1",
          timestamp: entry.timestamp ?? new Date().toISOString(),
          stream: entry.stream === "stderr" ? "stderr" : "stdout",
          source: entry.source ?? "runtime",
          data,
        })}\n`,
        { encoding: "utf8", mode: 0o600 },
      );
    });
  }

  async readLogs(containerId, { tail = 100 } = {}) {
    const id = normalizedContainerId(containerId);
    const filename = path.join(this.logsRoot, `${id}.ndjson`);
    try {
      const text = await readFile(filename, "utf8");
      const limit = Math.max(1, Math.min(10_000, Number(tail) || 100));
      return Object.freeze(text.trim().split("\n")
        .filter(Boolean)
        .slice(-limit)
        .map((line) => Object.freeze(JSON.parse(line))));
    } catch (error) {
      if (error.code === "ENOENT") return Object.freeze([]);
      throw new NativeLifecycleStoreError("Container log is corrupt or unreadable.", {
        code: "NATIVE_LOG_CORRUPT",
      });
    }
  }
}
