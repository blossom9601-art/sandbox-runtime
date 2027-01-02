// Modified 2027-01-01 for the reviewed Community source build.
import { compatibilityConflict, compatibilityReason } from "../../execution-constraints.js";
import { randomUUID } from "node:crypto";
import { mkdir, open, realpath, rm, writeFile } from "node:fs/promises";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { SandboxError } from "../../errors.js";
import { HostCapabilityReplayStore } from "../../host-capability.js";
import { FlightRecorder } from "../../flight-recorder.js";
import { verifyNativeExecutorQualification } from "../../native-executor-qualification.js";
import {
  assertOperationContext,
  createContainerRecord,
  createLifecycleEvent,
  createOperationContext,
  transitionContainerState,
} from "../contracts.js";
import {
  lifecycleRequestHash,
  NativeLifecycleStore,
} from "../lifecycle-store.js";
import { NativeRecoveryJournal } from "../recovery-journal.js";
import { normalizeNativePortMappings } from "../port-publisher.js";
import { verifyNativeWorkloadAdmission } from "../workload-admission.js";

const CONTAINER_ID = /^[a-z0-9][a-z0-9._-]{0,127}$/;
const ENVIRONMENT_KEY = /^[A-Za-z_][A-Za-z0-9_]*$/;
const MAX_EXEC_BUNDLE_CONFIG_BYTES = 64 * 1024;

export class SandshimSupervisorError extends SandboxError {
  constructor(message, { code = "SANDSHIM_SUPERVISOR_ERROR", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "SandshimSupervisorError";
  }
}

function containerId(value) {
  const normalized = String(value ?? "").trim();
  if (!CONTAINER_ID.test(normalized)) {
    throw new SandshimSupervisorError("Container ID is invalid.", {
      code: "SANDSHIM_CONTAINER_ID_INVALID",
    });
  }
  return normalized;
}

function operationError(error) {
  return Object.freeze({
    code: String(error?.code ?? "SANDSHIM_OPERATION_FAILED"),
    message: "Native lifecycle operation failed.",
  });
}

function isExplicitBackendNotFound(error) {
  return error?.code === "CRUN_CONTAINER_NOT_FOUND";
}

function stateResult(record) {
  return Object.freeze({
    schema: "sandbox.native.lifecycle-result/v1",
    container: record,
  });
}

function statsUnavailable(reason) {
  return new SandshimSupervisorError("Native container stats are temporarily unavailable.", {
    code: "NATIVE_RUNTIME_TEMPORARILY_UNAVAILABLE",
    details: { operation: "stats", reason },
  });
}

function workerExitPayload(result) {
  const payload = {
    executionMode: "native-worker",
    signal: Number.isInteger(result?.signal) ? result.signal : null,
    oomKilled: result?.oomKilled === true,
  };
  const evidence = result?.oomEvidence;
  const allowedStatuses = new Set([
    "observed",
    "cgroup-unavailable",
    "final-read-unavailable",
    "platform-unsupported",
    "self-test-not-observed",
  ]);
  if (
    evidence?.source === "cgroup-v2-memory.events" &&
    allowedStatuses.has(evidence.status)
  ) {
    payload.oomEvidence = {
      source: evidence.source,
      status: evidence.status,
      oomKillDelta: Number.isSafeInteger(evidence.oomKillDelta)
        ? evidence.oomKillDelta
        : null,
      oomGroupKillDelta: Number.isSafeInteger(evidence.oomGroupKillDelta)
        ? evidence.oomGroupKillDelta
        : null,
      exitWasKillCompatible: evidence.exitWasKillCompatible === true,
    };
  }
  return payload;
}

function processArguments(request) {
  const input = request.args ?? request.command;
  if (!Array.isArray(input) || input.length < 1 || input.length > 256) {
    throw new SandshimSupervisorError(
      "Exec requires between 1 and 256 argument strings.",
      { code: "SANDSHIM_EXEC_ARGUMENTS_INVALID" },
    );
  }
  return input.map((value) => {
    if (typeof value !== "string" || value.includes("\0") || value.length > 8192) {
      throw new SandshimSupervisorError("Exec argument is invalid.", {
        code: "SANDSHIM_EXEC_ARGUMENT_INVALID",
      });
    }
    return value;
  });
}

function processEnvironment(input = {}) {
  const entries = Array.isArray(input)
    ? input
    : Object.entries(input).map(([key, value]) => `${key}=${String(value)}`);
  if (entries.length > 256) {
    throw new SandshimSupervisorError("Exec environment is too large.", {
      code: "SANDSHIM_EXEC_ENVIRONMENT_LIMIT",
    });
  }
  return entries.map((entry) => {
    if (typeof entry !== "string" || entry.includes("\0") || entry.length > 8192) {
      throw new SandshimSupervisorError("Exec environment entry is invalid.", {
        code: "SANDSHIM_EXEC_ENVIRONMENT_INVALID",
      });
    }
    const separator = entry.indexOf("=");
    if (separator < 1 || !ENVIRONMENT_KEY.test(entry.slice(0, separator))) {
      throw new SandshimSupervisorError("Exec environment key is invalid.", {
        code: "SANDSHIM_EXEC_ENVIRONMENT_INVALID",
      });
    }
    return entry;
  });
}

function processUser(input) {
  if (typeof input === "string") {
    const match = /^(\d+)(?::(\d+))?$/u.exec(input);
    if (!match) {
      throw new SandshimSupervisorError("Exec user is invalid.", {
        code: "SANDSHIM_EXEC_USER_INVALID",
      });
    }
    input = {
      uid: Number(match[1]),
      gid: Number(match[2] ?? match[1]),
    };
  }
  const uid = input?.uid;
  const gid = input?.gid;
  if (
    !Number.isSafeInteger(uid) || uid < 0 ||
    !Number.isSafeInteger(gid) || gid < 0 ||
    uid > 0xffffffff || gid > 0xffffffff
  ) {
    throw new SandshimSupervisorError("Exec user is invalid.", {
      code: "SANDSHIM_EXEC_USER_INVALID",
    });
  }
  return { uid, gid };
}

async function readBoundedExecConfig(filename) {
  const handle = await open(filename, "r");
  const chunks = [];
  let total = 0;
  try {
    while (total <= MAX_EXEC_BUNDLE_CONFIG_BYTES) {
      const buffer = Buffer.allocUnsafe(
        Math.min(4096, MAX_EXEC_BUNDLE_CONFIG_BYTES + 1 - total),
      );
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      chunks.push(buffer.subarray(0, bytesRead));
      total += bytesRead;
    }
  } finally {
    await handle.close();
  }
  if (total > MAX_EXEC_BUNDLE_CONFIG_BYTES) {
    throw new SandshimSupervisorError("Admitted OCI process user is unavailable.", {
      code: "SANDSHIM_EXEC_ADMITTED_USER_INVALID",
    });
  }
  return Buffer.concat(chunks, total).toString("utf8");
}

async function admittedExecUser(record, requestedUser) {
  let admitted;
  try {
    if (!path.isAbsolute(record.bundlePath)) throw new Error("bundle path is relative");
    const bundle = await realpath(record.bundlePath);
    const configFile = await realpath(path.join(bundle, "config.json"));
    if (!configFile.startsWith(`${bundle}${path.sep}`)) {
      throw new Error("config escaped bundle");
    }
    const config = JSON.parse(await readBoundedExecConfig(configFile));
    admitted = processUser(config?.process?.user);
  } catch (error) {
    if (error?.code === "SANDSHIM_EXEC_ADMITTED_USER_INVALID") throw error;
    throw new SandshimSupervisorError("Admitted OCI process user is unavailable.", {
      code: "SANDSHIM_EXEC_ADMITTED_USER_INVALID",
    });
  }
  if (requestedUser === undefined || requestedUser === null) return admitted;
  const requested = processUser(requestedUser);
  if (requested.uid !== admitted.uid || requested.gid !== admitted.gid) {
    throw new SandshimSupervisorError("Exec user override exceeds the admitted OCI identity.", {
      code: "SANDSHIM_EXEC_USER_OVERRIDE_DENIED",
    });
  }
  return admitted;
}

async function admittedTerminalBundleConfig(record) {
  try {
    if (!path.isAbsolute(record.bundlePath)) throw new Error("bundle path is relative");
    const bundle = await realpath(record.bundlePath);
    const configFile = await realpath(path.join(bundle, "config.json"));
    if (!configFile.startsWith(`${bundle}${path.sep}`)) {
      throw new Error("config escaped bundle");
    }
    const config = JSON.parse(await readBoundedExecConfig(configFile));
    if (!config?.process || typeof config.process !== "object") {
      throw new Error("process is missing");
    }
    return config;
  } catch {
    throw new SandshimSupervisorError(
      "Admitted OCI terminal process configuration is unavailable.",
      { code: "SANDSHIM_TERMINAL_BUNDLE_INVALID" },
    );
  }
}

function processCwd(value = "/") {
  const cwd = String(value);
  if (!cwd.startsWith("/") || cwd.includes("\0") || cwd.length > 4096) {
    throw new SandshimSupervisorError("Exec working directory is invalid.", {
      code: "SANDSHIM_EXEC_CWD_INVALID",
    });
  }
  return cwd;
}

export class SandshimSupervisor {
  #operation = Promise.resolve();
  #initializing = null;
  #backendDescriptor = null;
  #recoverySummary = Object.freeze({
    schema: "sandbox.native.recovery-health/v1",
    status: "not-scanned",
    lastScanAt: null,
    scans: 0,
    active: 0,
    candidates: 0,
    uncertain: 0,
    interrupted: 0,
    reconciled: 0,
    conflicts: 0,
    errorCode: null,
  });

  constructor({
    root,
    backend,
    rootfsService,
    lifecycleStore = null,
    workerLauncher = null,
    terminalManager = null,
    statsReader = null,
    recoveryJournal = null,
    portPublisher = null,
    flightRecorder = null,
    hostCapabilityTrustPolicy = null,
    hostCapabilityCandidateDigest = null,
    hostCapabilityClock = undefined,
    hostCapabilityReplayStore = null,
    nativeExecutorTrustPolicy = null,
    nativeExecutorCandidateDigest = null,
    nativeExecutorClock = undefined,
    nativeExecutorInspector = null,
    nativeExecutorQualificationRequired = false,
  } = {}) {
    if (!root || !path.isAbsolute(root) || !backend || !rootfsService) {
      throw new SandshimSupervisorError(
        "sandshim requires an absolute root, OCI backend, and rootfs service.",
        { code: "SANDSHIM_CONFIGURATION_INVALID" },
      );
    }
    this.root = path.resolve(root);
    this.backend = backend;
    this.rootfsService = rootfsService;
    this.workerLauncher = workerLauncher;
    if (terminalManager !== null && workerLauncher === null) {
      throw new SandshimSupervisorError("Terminal manager requires the fixed native worker.", {
        code: "SANDSHIM_CONFIGURATION_INVALID",
      });
    }
    this.terminalManager = terminalManager;
    if (statsReader !== null && typeof statsReader?.snapshot !== "function") {
      throw new SandshimSupervisorError("Stats reader configuration is invalid.", {
        code: "SANDSHIM_CONFIGURATION_INVALID",
      });
    }
    this.statsReader = statsReader;
    this.lifecycleStore = lifecycleStore ?? new NativeLifecycleStore({
      root: this.root,
    });
    this.recoveryJournal = recoveryJournal ?? new NativeRecoveryJournal({
      lifecycleStore: this.lifecycleStore,
    });
    this.portPublisher = portPublisher;
    this.flightRecorder = flightRecorder ?? new FlightRecorder({
      root: path.join(this.root, "flight-recorder"),
    });
    this.hostCapabilityTrustPolicy = hostCapabilityTrustPolicy;
    this.hostCapabilityCandidateDigest = hostCapabilityCandidateDigest;
    this.hostCapabilityClock = hostCapabilityClock;
    this.hostCapabilityReplayStore = hostCapabilityReplayStore ?? new HostCapabilityReplayStore();
    this.nativeExecutorTrustPolicy = nativeExecutorTrustPolicy;
    this.nativeExecutorCandidateDigest = nativeExecutorCandidateDigest;
    this.nativeExecutorClock = nativeExecutorClock;
    this.nativeExecutorInspector = nativeExecutorInspector;
    this.nativeExecutorQualificationRequired = nativeExecutorQualificationRequired === true;
    if (this.nativeExecutorQualificationRequired &&
        (this.nativeExecutorTrustPolicy === null || this.nativeExecutorCandidateDigest === null)) {
      throw new SandshimSupervisorError("Release-qualified native execution requires an executor trust policy and candidate digest.", {
        code: "SANDSHIM_NATIVE_EXECUTOR_POLICY_REQUIRED",
      });
    }
    if (
      typeof this.flightRecorder?.append !== "function" ||
      typeof this.flightRecorder?.readAndVerify !== "function"
    ) {
      throw new SandshimSupervisorError("Flight Recorder configuration is invalid.", {
        code: "SANDSHIM_CONFIGURATION_INVALID",
      });
    }
    if (
      typeof this.recoveryJournal?.markProvenInterrupted !== "function" ||
      typeof this.recoveryJournal?.inspectPending !== "function" ||
      typeof this.recoveryJournal?.reconciliationCandidates !== "function" ||
      typeof this.recoveryJournal?.markReconciled !== "function"
    ) {
      throw new SandshimSupervisorError("Recovery journal configuration is invalid.", {
        code: "SANDSHIM_CONFIGURATION_INVALID",
      });
    }
    this.processRoot = path.join(this.root, "lifecycle", "process");
    this.pidRoot = path.join(this.root, "lifecycle", "pids");
  }

  async #verifyWorkloadAdmission(request, {
    expectedSourceDigest,
    expectedSourceReference,
    expectedIrDigest = null,
  }) {
    const verified = verifyNativeWorkloadAdmission(request?.workloadAdmission, {
      expectedSourceDigest,
      expectedSourceReference,
      ...(expectedIrDigest === null ? {} : { expectedDigest: expectedIrDigest }),
      ...(this.hostCapabilityTrustPolicy === null
        ? {}
        : { capabilityTrustPolicy: this.hostCapabilityTrustPolicy }),
      ...(this.hostCapabilityCandidateDigest === null
        ? {}
        : { expectedCandidateDigest: this.hostCapabilityCandidateDigest }),
      ...(this.hostCapabilityClock === undefined
        ? {}
        : { now: this.hostCapabilityClock }),
      capabilityReplayStore: this.hostCapabilityReplayStore,
      nativeExecutorQualificationRequired: this.nativeExecutorQualificationRequired,
    });
    let executor = null;
    if (this.nativeExecutorQualificationRequired) {
      executor = await verifyNativeExecutorQualification(verified.nativeExecutorQualification.envelope, {
        trustPolicy: this.nativeExecutorTrustPolicy,
        expectedIrDigest: verified.irDigest,
        expectedIntentDigest: verified.intentDigest,
        expectedSourceDigest: verified.sourceDigest,
        expectedCandidateDigest: this.nativeExecutorCandidateDigest,
        ...(this.nativeExecutorClock === undefined ? {} : { now: this.nativeExecutorClock }),
        ...(this.nativeExecutorInspector === null ? {} : { inspector: this.nativeExecutorInspector }),
      });
      if (executor.qualificationDigest !== verified.nativeExecutorQualificationDigest ||
          executor.trustPolicyDigest !== verified.nativeExecutorTrustPolicyDigest ||
          path.resolve(executor.executor.executablePath) !== path.resolve(this.backend.executable ?? "") ||
          executor.executor.identity !== verified.nativeExecutorIdentity ||
          executor.executor.sha256 !== verified.nativeExecutorSha256) {
        throw new SandshimSupervisorError("Native executor identity does not match the release-qualified backend boundary.", {
          code: "NATIVE_EXECUTOR_QUALIFICATION_INVALID",
        });
      }
    }
    return { verified, executor };
  }

  async #recordWorkloadAdmission(request, operation, {
    action,
    containerId: id,
    ...binding
  }) {
    const existingRecorder = await this.flightRecorder.readAndVerify();
    const requestedCapability = request?.workloadAdmission?.workloadIr?.hostCapability;
    for (const entry of existingRecorder.entries) {
      const payload = entry?.payload;
      if (
        payload?.hostCapabilityIssuer === requestedCapability?.issuer &&
        payload?.hostCapabilityKeyId === requestedCapability?.keyId &&
        payload?.hostCapabilityHostId === requestedCapability?.host?.hostId &&
        Number.isSafeInteger(payload?.hostCapabilitySequence) &&
        typeof payload?.hostCapabilityIssuer === "string" &&
        typeof payload?.hostCapabilityKeyId === "string" &&
        typeof payload?.hostCapabilityHostId === "string" &&
        typeof payload?.hostCapabilityPublicationId === "string" &&
        typeof payload?.hostCapabilityPublicationDigest === "string" &&
        typeof payload?.hostCapabilityBindingDigest === "string"
      ) {
        this.hostCapabilityReplayStore.claim({
          sequence: payload.hostCapabilitySequence,
          issuer: payload.hostCapabilityIssuer,
          keyId: payload.hostCapabilityKeyId,
          hostId: payload.hostCapabilityHostId,
          publicationId: payload.hostCapabilityPublicationId,
          publicationDigest: payload.hostCapabilityPublicationDigest,
          bindingDigest: payload.hostCapabilityBindingDigest,
        });
      }
    }
    const { verified, executor } = await this.#verifyWorkloadAdmission(request, binding);
    await this.flightRecorder.append({
      type: `native.${action}.admitted`,
      workloadId: verified.workloadId,
      decisionDigest: verified.irDigest,
      replayKey: verified.nonce,
      payload: {
        action,
        containerId: id,
        operationId: operation.operationId,
        intentDigest: verified.intentDigest,
        sourceDigest: verified.sourceDigest,
        backend: verified.backend,
        hostCapabilityPublicationId: verified.hostCapabilityPublicationId,
        hostCapabilitySequence: verified.hostCapabilitySequence,
        hostCapabilityIssuer: verified.hostCapabilityIssuer,
        hostCapabilityKeyId: verified.hostCapabilityKeyId,
        hostCapabilityHostId: verified.hostCapabilityHostId,
        hostCapabilityPublicationDigest: verified.hostCapabilityPublicationDigest,
        hostCapabilityTrustPolicyDigest: verified.hostCapabilityTrustPolicyDigest,
        hostCapabilityBindingDigest: verified.hostCapabilityBindingDigest,
        hostCapabilityExpiresAt: verified.hostCapabilityExpiresAt,
        nativeExecutorQualificationId: executor?.qualificationId ?? null,
        nativeExecutorQualificationDigest: executor?.qualificationDigest ?? null,
        nativeExecutorTrustPolicyDigest: executor?.trustPolicyDigest ?? null,
        nativeExecutorIdentity: executor?.executor.identity ?? null,
        nativeExecutorPath: executor?.executor.executablePath ?? null,
        nativeExecutorVersion: executor?.executor.version ?? null,
        nativeExecutorSha256: executor?.executor.sha256 ?? null,
        nativeExecutorPlatform: executor?.platform ?? null,
        nativeExecutorFeatures: executor?.features ?? null,
      },
    });
    return Object.freeze({
      schema: "sandbox.native.bound-workload-ir/v1",
      workloadId: verified.workloadId,
      irDigest: verified.irDigest,
      intentDigest: verified.intentDigest,
      sourceDigest: verified.sourceDigest,
      backend: verified.backend,
      hostCapabilityPublicationId: verified.hostCapabilityPublicationId,
      hostCapabilitySequence: verified.hostCapabilitySequence,
      hostCapabilityIssuer: verified.hostCapabilityIssuer,
      hostCapabilityKeyId: verified.hostCapabilityKeyId,
      hostCapabilityHostId: verified.hostCapabilityHostId,
      hostCapabilityPublicationDigest: verified.hostCapabilityPublicationDigest,
      hostCapabilityTrustPolicyDigest: verified.hostCapabilityTrustPolicyDigest,
      hostCapabilityBindingDigest: verified.hostCapabilityBindingDigest,
      hostCapabilityExpiresAt: verified.hostCapabilityExpiresAt,
      nativeExecutorQualificationId: executor?.qualificationId ?? null,
      nativeExecutorQualificationDigest: executor?.qualificationDigest ?? null,
      nativeExecutorTrustPolicyDigest: executor?.trustPolicyDigest ?? null,
      nativeExecutorIdentity: executor?.executor.identity ?? null,
      nativeExecutorPath: executor?.executor.executablePath ?? null,
      nativeExecutorVersion: executor?.executor.version ?? null,
      nativeExecutorSha256: executor?.executor.sha256 ?? null,
    });
  }

  #rejectOperationReplay(operation, action) {
    if (!operation.replay) return;
    throw new SandshimSupervisorError(
      `Native ${action} rejected a replayed workload admission.`,
      { code: "NATIVE_WORKLOAD_ADMISSION_REPLAYED" },
    );
  }

  isOperationAvailable(operation) {
    if (operation === "launchBatch") return process.platform === "linux" && !this.workerLauncher &&
      typeof this.backend.launchBatch === "function" && typeof this.backend.inspectBatch === "function";
    if (operation === "stats") return this.statsReader !== null;
    if ([
      "openTerminal",
      "writeTerminal",
      "readTerminal",
      "resizeTerminal",
      "closeTerminal",
    ].includes(operation)) {
      return this.terminalManager !== null && this.workerLauncher !== null;
    }
    return true;
  }

  async initialize() {
    if (this.#initializing) return await this.#initializing;
    this.#initializing = (async () => {
      await Promise.all([
        mkdir(this.processRoot, { recursive: true, mode: 0o700 }),
        mkdir(this.pidRoot, { recursive: true, mode: 0o700 }),
        this.lifecycleStore.ensureReady?.() ?? this.lifecycleStore.initialize(),
        this.rootfsService.probe(),
      ]);
      const probe = await this.backend.probe();
      this.#backendDescriptor = probe.backend;
      await this.#recoverPendingOperations(probe);
      return Object.freeze({ probe });
    })();
    try {
      return await this.#initializing;
    } finally {
      this.#initializing = null;
    }
  }

  async #serialized(operation) {
    const current = this.#operation.catch(() => {}).then(operation);
    this.#operation = current;
    return await current;
  }

  recoverySummary() {
    return this.#recoverySummary;
  }

  #updateRecoverySummary({ scan = null, status, errorCode = null, reconciled = 0 }) {
    const conflict = errorCode === "NATIVE_RECOVERY_JOURNAL_CONFLICT" ? 1 : 0;
    this.#recoverySummary = Object.freeze({
      schema: "sandbox.native.recovery-health/v1",
      status,
      lastScanAt: new Date().toISOString(),
      scans: this.#recoverySummary.scans + 1,
      active: scan?.active?.length ?? 0,
      candidates: scan?.candidates?.length ?? 0,
      uncertain: scan?.uncertain?.length ?? 0,
      interrupted: this.#recoverySummary.interrupted +
        (scan?.interrupted?.length ?? 0),
      reconciled: this.#recoverySummary.reconciled + reconciled,
      conflicts: this.#recoverySummary.conflicts + conflict,
      errorCode,
    });
  }

  async #recoverPendingOperations(probe) {
    let scan;
    let persistedCandidates;
    try {
      scan = await this.recoveryJournal.markProvenInterrupted();
      persistedCandidates = await this.recoveryJournal.reconciliationCandidates();
    } catch (error) {
      this.#updateRecoverySummary({
        status: "degraded",
        errorCode: String(error?.code ?? "NATIVE_RECOVERY_SCAN_FAILED"),
      });
      return Object.freeze({
        degraded: true,
        blockedContainerIds: new Set(),
        recoveredContainerIds: new Set(),
      });
    }

    const blockedContainerIds = new Set([
      ...scan.active.map((entry) => entry.containerId),
      ...scan.uncertain.map((entry) => entry.containerId),
    ].filter(Boolean));
    const candidateContainerIds = new Set(
      persistedCandidates.map((entry) => entry.containerId).filter(Boolean),
    );
    let reconciled = [];
    let completedRecoveries = 0;
    let status = scan.uncertain.length > 0
      ? "attention-required"
      : scan.active.length > 0
        ? "active-operations"
        : persistedCandidates.length > 0
          ? "recovered"
          : "clean";
    let errorCode = null;

    if (candidateContainerIds.size > 0) {
      if (!probe?.available) {
        status = "degraded";
        errorCode = "SANDSHIM_BACKEND_UNAVAILABLE";
      } else {
        const context = createOperationContext({
          operationId: `startup-recovery-${randomUUID()}`,
          requestId: `startup-recovery-request-${randomUUID()}`,
          correlationId: `startup-recovery-correlation-${randomUUID()}`,
          idempotencyKey: null,
          actor: {
            id: "sandshim-recovery",
            type: "service",
            roles: ["runtime-supervisor"],
          },
          source: "sandshim-recovery",
        });
        reconciled = await this.#reconcileContainers(context, {
          includeContainerIds: candidateContainerIds,
        });
        const reconciledIds = new Set(reconciled);
        try {
          for (const operation of persistedCandidates) {
            const record = operation.containerId
              ? await this.lifecycleStore.inspectContainer(operation.containerId)
              : null;
            const stable = !record ||
              !["creating", "created", "running", "stopping"].includes(record.state);
            if (!stable && !reconciledIds.has(operation.containerId)) continue;
            await this.recoveryJournal.markReconciled(operation.operationId);
            completedRecoveries += 1;
          }
        } catch (error) {
          status = "degraded";
          errorCode = String(error?.code ?? "NATIVE_RECOVERY_JOURNAL_CONFLICT");
        }
      }
    }
    const summaryScan = {
      ...scan,
      candidates: persistedCandidates,
    };
    this.#updateRecoverySummary({
      scan: summaryScan,
      status,
      errorCode,
      reconciled: completedRecoveries,
    });
    return Object.freeze({
      degraded: status === "degraded",
      blockedContainerIds,
      recoveredContainerIds: candidateContainerIds,
      reconciled: Object.freeze(reconciled),
    });
  }

  async #requireBackend() {
    const { probe } = await this.initialize();
    if (!probe.available) {
      throw new SandshimSupervisorError(
        "The configured low-level OCI runtime is unavailable.",
        {
          code: "SANDSHIM_BACKEND_UNAVAILABLE",
          details: { backend: probe.backend?.id ?? "unknown" },
        },
      );
    }
    return probe.backend;
  }

  async #begin(request, verb, id) {
    assertOperationContext(request?.context);
    const started = await this.lifecycleStore.beginOperation({
      context: request.context,
      verb,
      containerId: id,
      requestHash: lifecycleRequestHash(request),
    });
    if (!started.replayed) return request.context;
    if (started.operation.status === "completed") {
      return Object.freeze({ replay: started.operation.result });
    }
    if (started.operation.status === "failed") {
      throw new SandshimSupervisorError(
        "The idempotent lifecycle operation previously failed.",
        {
          code: "SANDSHIM_OPERATION_PREVIOUSLY_FAILED",
          details: { operationId: started.operation.operationId },
        },
      );
    }
    throw new SandshimSupervisorError(
      "The lifecycle operation is already in progress or needs reconciliation.",
      {
        code: "SANDSHIM_OPERATION_IN_PROGRESS",
        details: { operationId: started.operation.operationId },
      },
    );
  }

  async #transition(
    record,
    nextState,
    operation,
    {
      status = "pending",
      result = null,
      reason = null,
      exitCode = null,
      pid = null,
      payload = {},
      error = null,
      network = record.network,
    } = {},
  ) {
    const previousEvent = await this.lifecycleStore.eventHead(record.id);
    const event = createLifecycleEvent({
      type: `container.${nextState}`,
      containerId: record.id,
      beforeState: record.state,
      afterState: nextState,
      operation,
      payload,
      previousEvent,
    });
    const updated = transitionContainerState(record, nextState, {
      operation,
      reason,
      exitCode,
      pid,
      auditEvent: nextState === "deleted" ? event : null,
      network,
    });
    await this.lifecycleStore.commit({
      operationId: operation.operationId,
      container: updated,
      event,
      status,
      result: result ?? (status === "completed" ? stateResult(updated) : null),
      error,
    });
    return updated;
  }

  async #fail(operation, record, error) {
    const failure = operationError(error);
    if (record && record.state !== "failed" && record.state !== "deleted") {
      try {
        record = await this.#releasePorts(record);
        return await this.#transition(record, "failed", operation, {
          status: "failed",
          reason: failure.code,
          payload: { errorCode: failure.code },
          error: failure,
        });
      } catch {
        // Preserve the original operation error if the state no longer permits failure.
      }
    }
    await this.lifecycleStore.commit({
      operationId: operation.operationId,
      status: "failed",
      error: failure,
    });
    return record;
  }

  async #record(id, { includeDeleted = false } = {}) {
    const record = await this.lifecycleStore.inspectContainer(containerId(id));
    if (!record || (!includeDeleted && record.state === "deleted")) {
      throw new SandshimSupervisorError("Native container was not found.", {
        code: "SANDSHIM_CONTAINER_NOT_FOUND",
        details: { containerId: String(id ?? "") },
      });
    }
    return record;
  }

  #runtimeGeneration(record) {
    if (typeof record?.runtimeGeneration !== "string" || !record.runtimeGeneration) {
      throw new SandshimSupervisorError(
        "Native worker runtime generation is unavailable.",
        { code: "SANDSHIM_RUNTIME_GENERATION_REQUIRED" },
      );
    }
    return record.runtimeGeneration;
  }

  async #publishPorts(record, { targetPid = record.pid } = {}) {
    const requestedPorts = record.network?.requestedPorts ?? [];
    if (requestedPorts.length === 0) {
      return Object.freeze({
        ...record,
        network: Object.freeze({
          schema: "sandbox.native.container-network/v1",
          requestedPorts,
          publishedPorts: Object.freeze([]),
        }),
      });
    }
    if (!this.portPublisher || typeof this.portPublisher.publish !== "function") {
      throw new SandshimSupervisorError(
        "Native port publication is unavailable.",
        { code: "NATIVE_PORT_PUBLISHER_UNAVAILABLE" },
      );
    }
    const activePorts = typeof this.portPublisher.inspect === "function"
      ? this.portPublisher.inspect(record.id)
      : [];
    const activeMatches = activePorts.length === requestedPorts.length &&
      activePorts.every((active, index) => {
        const requested = requestedPorts[index];
        return active.protocol === requested.protocol &&
          active.hostIp === requested.hostIp &&
          active.targetPort === requested.targetPort &&
          active.allocation === requested.allocation &&
          (requested.allocation === "dynamic" ||
            active.hostPort === requested.hostPort);
      });
    if (activeMatches) {
      return Object.freeze({
        ...record,
        network: Object.freeze({
          schema: "sandbox.native.container-network/v1",
          requestedPorts,
          publishedPorts: activePorts,
        }),
      });
    }
    if (typeof this.portPublisher.release === "function") {
      await this.portPublisher.release(record.id);
    }
    const publishedPorts = await this.portPublisher.publish(
      record.id,
      requestedPorts,
      { targetPid },
    );
    return Object.freeze({
      ...record,
      network: Object.freeze({
        schema: "sandbox.native.container-network/v1",
        requestedPorts,
        publishedPorts,
      }),
    });
  }

  async #releasePorts(record) {
    if (this.portPublisher && typeof this.portPublisher.release === "function") {
      await this.portPublisher.release(record.id);
    }
    return Object.freeze({
      ...record,
      network: Object.freeze({
        schema: "sandbox.native.container-network/v1",
        requestedPorts: record.network?.requestedPorts ?? Object.freeze([]),
        publishedPorts: Object.freeze([]),
      }),
    });
  }

  async #completeReconciledNetwork(record, operation) {
    const persisted = JSON.stringify(record.network) ===
        JSON.stringify((await this.lifecycleStore.inspectContainer(record.id))?.network)
      ? record
      : Object.freeze({
        ...record,
        revision: record.revision + 1,
        updatedAt: new Date().toISOString(),
        lastOperation: operation,
      });
    await this.lifecycleStore.commit({
      operationId: operation.operationId,
      container: persisted,
      status: "completed",
      result: stateResult(persisted),
    });
    return persisted;
  }

  #assertTrustedWorkerObservation(record, observed, { requireState = false } = {}) {
    const generation = this.#runtimeGeneration(record);
    const identityTrusted = observed?.workerIdentityRequired !== true ||
      observed.workerIdentityMatches === true;
    if (
      observed?.runtimeGeneration !== generation ||
      observed?.generationConsistent !== true ||
      (observed.state && observed.state.runtimeGeneration !== generation) ||
      (observed.result && observed.result.runtimeGeneration !== generation) ||
      (observed?.state?.status === "running" && (
        observed.workerAlive !== true || !identityTrusted
      )) ||
      (requireState && !observed?.state)
    ) {
      throw new SandshimSupervisorError(
        "Native worker state cannot be trusted for this runtime generation.",
        {
          code: "SANDSHIM_WORKER_STATE_UNTRUSTED",
          details: { containerId: record.id },
        },
      );
    }
    return observed;
  }

  async #convergeNaturalWorkerExit(record, operation, { complete = false } = {}) {
    if (!this.workerLauncher || record.state !== "running") {
      return Object.freeze({ record, converged: false });
    }
    const observed = this.#assertTrustedWorkerObservation(
      record,
      await this.workerLauncher.inspect(record.id),
      { requireState: true },
    );
    if (observed.state.status === "running") {
      const { workerPid, workerStartIdentity } = observed.state;
      return Object.freeze({ record, converged: false, workerPid, workerStartIdentity });
    }
    if (observed.state.status !== "exited") {
      throw new SandshimSupervisorError(
        "Native worker returned an invalid state.",
        { code: "SANDSHIM_WORKER_STATE_INVALID" },
      );
    }
    const result = observed.result ?? {};
    record = await this.#releasePorts(record);
    const updated = await this.#transition(record, "exited", operation, {
      status: complete ? "completed" : "pending",
      exitCode: Number.isInteger(result.exitCode) ? result.exitCode : null,
      payload: workerExitPayload(result),
    });
    return Object.freeze({ record: updated, converged: true });
  }

  async #startExecution(record, operation) {
    if (!this.workerLauncher) {
      let backendStarted = false;
      try {
        if (record.state !== "created") {
          try {
            await this.backend.delete(record.id, { force: true });
          } catch (error) {
            if (!isExplicitBackendNotFound(error)) throw error;
          }
          await this.backend.create(record.id, record.bundlePath, {
            pidFile: record.pidFile,
          });
        }
        const backendState = await this.backend.start(record.id);
        backendStarted = true;
        record = await this.#publishPorts(record, {
          targetPid: backendState.pid,
        });
        return await this.#transition(record, "running", operation, {
          status: "completed",
          pid: backendState.pid,
          network: record.network,
        });
      } catch (error) {
        await this.#releasePorts(record);
        if (backendStarted) {
          try { await this.backend.kill(record.id, "SIGKILL"); } catch {}
          try { await this.backend.delete(record.id, { force: true }); } catch {}
        }
        throw error;
      }
    }

    const generation = this.#runtimeGeneration(record);
    try {
      await this.backend.delete(record.id, { force: true });
    } catch (error) {
      if (!isExplicitBackendNotFound(error)) throw error;
    }
    let launched;
    try {
      launched = await this.workerLauncher.start({
        containerId: record.id,
        bundlePath: record.bundlePath,
        runtimeGeneration: generation,
      });
    } catch (launchError) {
      await this.#releasePorts(record);
      try {
        await this.backend.delete(record.id, { force: true });
      } catch (cleanupError) {
        if (!isExplicitBackendNotFound(cleanupError)) {
          throw new SandshimSupervisorError(
            "Native worker launch rollback could not prove runtime cleanup.",
            {
              code: "SANDSHIM_WORKER_LAUNCH_ROLLBACK_FAILED",
              details: {
                launchErrorCode: launchError?.code ?? null,
                cleanupErrorCode: cleanupError?.code ?? null,
              },
            },
          );
        }
      }
      throw launchError;
    }
    if (
      launched?.runtimeGeneration !== generation ||
      launched?.state?.runtimeGeneration !== generation
    ) {
      throw new SandshimSupervisorError(
        "Native worker launch returned another runtime generation.",
        { code: "SANDSHIM_WORKER_GENERATION_CONFLICT" },
      );
    }
    if (launched.state.status === "running") {
      try {
        record = await this.#publishPorts(record, {
          targetPid: launched.state.containerPid,
        });
        return await this.#transition(record, "running", operation, {
          status: "completed",
          pid: launched.state.containerPid,
          payload: {
            executionMode: "native-worker",
            workerPid: launched.state.workerPid,
          },
          network: record.network,
        });
      } catch (error) {
        await this.#releasePorts(record);
        try { await this.backend.kill(record.id, "SIGKILL"); } catch {}
        try { await this.backend.delete(record.id, { force: true }); } catch {}
        throw error;
      }
    }
    if (launched.state.status === "exited") {
      const result = launched.result ?? {};
      if (launched.state.containerPid) {
        record = await this.#transition(record, "running", operation, {
          pid: launched.state.containerPid,
          payload: {
            executionMode: "native-worker",
            workerPid: launched.state.workerPid,
          },
          network: record.network,
        });
      }
      record = await this.#releasePorts(record);
      return await this.#transition(record, "exited", operation, {
        status: "completed",
        exitCode: Number.isInteger(result.exitCode) ? result.exitCode : null,
        payload: workerExitPayload(result),
      });
    }
    await this.#releasePorts(record);
    throw new SandshimSupervisorError("Native worker returned an invalid state.", {
      code: "SANDSHIM_WORKER_STATE_INVALID",
    });
  }

  async #signalExecution(id, signal) {
    if (this.workerLauncher && typeof this.backend.deliverSignal === "function") {
      // crun run owns cleanup of its state directory. Looking up that
      // directory between a successful kill and waitForExit can report a
      // spurious failure. The same generation must still finish below.
      await this.backend.deliverSignal(id, signal);
    } else {
      await this.backend.kill(id, signal);
    }
  }

  #confirmSignalledExit(record, active, observed) {
    const { state, result } = observed ?? {};
    const generation = this.#runtimeGeneration(record);
    const owned = value => value?.status === "exited" &&
      value.runtimeGeneration === generation && value.containerId === record.id &&
      value.containerPid === record.pid && value.workerPid === active.workerPid &&
      value.workerStartIdentity === active.workerStartIdentity;
    if (!Number.isSafeInteger(record.pid) || record.pid < 2 ||
        !Number.isSafeInteger(active.workerPid) || active.workerPid < 2 ||
        typeof active.workerStartIdentity !== "string" || !active.workerStartIdentity ||
        state?.schema !== "sandbox.native.shim-worker-state/v1" ||
        result?.schema !== "sandbox.native.shim-worker-result/v1" ||
        !owned(state) || !owned(result) || !Number.isInteger(result.exitCode) ||
        result.exitCode < 0 || result.exitCode > 255) {
      throw new SandshimSupervisorError("The active execution has no matching worker exit receipt.", {
        code: "SANDSHIM_WORKER_EXIT_UNTRUSTED", details: { containerId: record.id },
      });
    }
    return Object.freeze({ exitCode: result.exitCode, result });
  }

  async #requestStop(record, request, active) {
    // Keep worker ownership and port leases until the same generation exits.
    // A failed stop is an operation failure, not a failed workload.
    try {
      await this.#signalExecution(record.id, request.signal ?? "SIGTERM");
    } catch (error) {
      if (!this.workerLauncher || error?.code !== "CRUN_COMMAND_FAILED" ||
          error.details?.operation !== "kill" || error.details.signalStatusDisappeared !== true ||
          error.details.exitCode !== 1 || error.details.signal !== null) throw error;
      // crun run may reap a short job between our live check and the signal.
      // Never signal a second time. Only the same execution's durable worker
      // state AND exit receipt can prove that it finished on its own.
      const deadline = performance.now() + Math.min(1_000, Math.max(1, Number(request.timeoutMs) || 1_000));
      // The status entry, the durable result and /proc disappear at different
      // instants. Bounded re-observation is safe only for the very same owner.
      for (;;) {
        const current = this.#assertTrustedWorkerObservation(
          record, await this.workerLauncher.inspect(record.id), { requireState: true },
        );
        const { state, result } = current;
        if (state.schema !== "sandbox.native.shim-worker-state/v1" ||
            !["running", "exited"].includes(state.status) || state.containerId !== record.id ||
            !Number.isSafeInteger(record.pid) || record.pid <= 1 || state.containerPid !== record.pid ||
            !Number.isSafeInteger(state.workerPid) || state.workerPid <= 1 ||
            active.workerPid !== state.workerPid || active.workerStartIdentity !== state.workerStartIdentity ||
            (current.workerIdentityRequired && !state.workerStartIdentity) ||
            (current.workerProcessPresent === true && current.workerIdentityMatches !== true)) throw error;
        if (result != null && (
            result.status !== "exited" || result.schema !== "sandbox.native.shim-worker-result/v1" ||
            result.containerId !== record.id || result.containerPid !== record.pid ||
            result.workerPid !== state.workerPid || result.workerStartIdentity !== state.workerStartIdentity ||
            !Number.isInteger(result.exitCode) || result.exitCode < 0 || result.exitCode > 255
        )) throw error;
        if (result != null && state.status === "exited" &&
            current.workerAlive === false && current.workerProcessPresent === false) {
          return Object.freeze({ naturalExit: true, exitCode: result.exitCode, result });
        }
        if (performance.now() >= deadline) throw error;
        await delay(Math.min(35, Math.max(1, deadline - performance.now())));
      }
    }
    if (!this.workerLauncher) return this.#waitForWorkerExit(record, request, 0);
    try {
      return await this.#waitForWorkerExit(record, {
        ...request, timeoutMs: request.timeoutMs ?? 10_000,
      }, 0, active);
    } catch (error) {
      if (error.code !== "SANDSHIM_WORKER_STATE_TIMEOUT") throw error;
      const current = this.#assertTrustedWorkerObservation(
        record, await this.workerLauncher.inspect(record.id), { requireState: true },
      );
      if (current.state.status === "running") {
        throw new SandshimSupervisorError("Shutdown timed out. The container is still running.", {
          code: "SANDSHIM_STOP_TIMEOUT_RUNNING",
        });
      }
      if (current.state.status !== "exited" || !current.result) throw error;
      return this.#confirmSignalledExit(record, active, current);
    }
  }

  async #waitForWorkerExit(record, request, fallbackExitCode, active = null) {
    if (!this.workerLauncher) {
      const timeoutMs = Math.max(1, Math.min(300_000, Number(request.timeoutMs) || 30_000));
      const waitUntilStopped = async (budget) => {
        const deadline = performance.now() + budget;
        while (true) {
          try {
            const state = await this.backend.state(record.id);
            if (state.status === "stopped") return true;
          } catch (error) {
            if (isExplicitBackendNotFound(error)) return true;
            throw error;
          }
          if (performance.now() >= deadline) return false;
          await delay(Math.min(50, Math.max(1, deadline - performance.now())));
        }
      };
      if (await waitUntilStopped(timeoutMs)) {
        return Object.freeze({ exitCode: fallbackExitCode === 137 ? 137 : null, result: null });
      }
      // Stop/restart requests allow a bounded graceful shutdown, followed by a
      // forced termination. Never publish "stopped" on signal delivery alone.
      await this.backend.kill(record.id, "SIGKILL");
      if (!await waitUntilStopped(Math.min(timeoutMs, 5_000))) {
        throw new SandshimSupervisorError("The container did not stop within the shutdown deadline.", {
          code: "SANDSHIM_BACKEND_STOP_TIMEOUT",
        });
      }
      return Object.freeze({ exitCode: fallbackExitCode === 137 ? 137 : null, result: null });
    }
    const observed = await this.workerLauncher.waitForExit(record.id, {
      timeoutMs: Math.max(
        1,
        Math.min(300_000, Number(request.timeoutMs) || 30_000),
      ),
      runtimeGeneration: this.#runtimeGeneration(record),
    });
    if (active) return this.#confirmSignalledExit(record, active, observed);
    return Object.freeze({
      exitCode: Number.isInteger(observed.result?.exitCode)
        ? observed.result.exitCode
        : fallbackExitCode,
      result: observed.result ?? null,
    });
  }

  async #deleteRuntimeState(record, { force = false } = {}) {
    if (this.workerLauncher) {
      const observed = await this.workerLauncher.inspect(record.id);
      if (
        observed?.runtimeGeneration === this.#runtimeGeneration(record) &&
        observed?.generationConsistent === true &&
        observed?.state?.runtimeGeneration === record.runtimeGeneration &&
        observed?.state?.status === "exited" &&
        observed?.result?.runtimeGeneration === record.runtimeGeneration
      ) {
        // `crun run` owns and removes its OCI runtime state when the workload
        // exits. Bundle, snapshot, and durable lifecycle cleanup still happen
        // below, but issuing a second `crun delete` would fail on a healthy run.
        return Object.freeze({ id: record.id, deleted: true, owner: "native-worker" });
      }
    }
    try {
      return await this.backend.delete(record.id, { force });
    } catch (error) {
      // A completed missing-container response means only the OCI state is
      // absent. Continue the audited bundle/snapshot/lifecycle cleanup.
      if (!isExplicitBackendNotFound(error)) throw error;
      return Object.freeze({ id: record.id, deleted: true, owner: "already-absent" });
    }
  }

  async #archiveWorkerLogs(record) {
    if (!this.workerLauncher) return;
    const observed = await this.workerLauncher.inspect(record.id);
    const artifactsEmpty =
      observed?.runtimeGeneration === null &&
      observed?.observedStatus === null &&
      observed?.state === null &&
      observed?.result === null;
    if (artifactsEmpty) return;
    this.#assertTrustedWorkerObservation(record, observed, {
      requireState: true,
    });
    if (
      observed.state.status !== "exited" ||
      observed.workerAlive === true ||
      observed.workerProcessPresent === true
    ) {
      throw new SandshimSupervisorError(
        "Native worker logs cannot be archived while worker ownership is active.",
        { code: "SANDSHIM_WORKER_LOG_ARCHIVE_UNSAFE" },
      );
    }
    for (const entry of await this.workerLauncher.readLogs(record.id)) {
      await this.lifecycleStore.appendLog(record.id, {
        timestamp: entry.timestamp,
        stream: entry.stream,
        source: entry.source,
        data: entry.data,
      });
    }
  }

  async probe(request) {
    assertOperationContext(request?.context);
    const { probe } = await this.initialize();
    return Object.freeze({
      schema: "sandbox.native.sandshim-probe/v1",
      available: probe.available,
      observation: probe.observation ?? null,
      backend: probe.backend,
      imagePipeline: true,
      rootfsPipeline: true,
      lifecycleBackend: probe.available,
      persistence: true,
      nativeWorker: this.workerLauncher !== null,
      terminal: Object.freeze({
        available: this.terminalManager !== null,
        capability: this.terminalManager ? "exec-tty-only" : null,
        exec: this.terminalManager !== null,
        tty: this.terminalManager !== null,
        attachInit: false,
      }),
      stats: this.statsReader !== null,
    });
  }

  async getVersion(request) {
    assertOperationContext(request?.context);
    const { probe } = await this.initialize();
    return Object.freeze({
      schema: "sandbox.native.sandshim-version/v1",
      version: "0.4.0",
      backend: probe.backend,
      ociSpecVersion: "1.1.0",
      nativeWorker: this.workerLauncher !== null,
      terminalCapability: this.terminalManager ? "exec-tty-only" : null,
      stats: this.statsReader !== null,
    });
  }

  async pullImage(request) { return await this.rootfsService.pullImage(request); }
  async verifyImage(request) { return await this.rootfsService.verifyImage(request); }
  async inspectImage(request) { return await this.rootfsService.inspectImage(request); }
  async listImages(request) { return await this.rootfsService.listImages(request); }
  async removeImage(request) { return await this.rootfsService.removeImage(request); }
  async importImage(request) { return await this.rootfsService.importImage(request); }
  async exportImage(request) { return await this.rootfsService.exportImage(request); }
  async prepareRootfs(request) { return await this.rootfsService.prepareRootfs(request); }
  async createSnapshot(request) { return await this.rootfsService.createSnapshot(request); }
  async inspectSnapshot(request) { return await this.rootfsService.inspectSnapshot(request); }
  async deleteSnapshot(request) { return await this.rootfsService.deleteSnapshot(request); }
  async compileSpec(request) { return await this.rootfsService.compileSpec(request); }
  async removeBundle(request) { return await this.rootfsService.removeBundle(request); }

  async #creationSequence(operation, enabled) {
    return this.#serialized(() => enabled && process.platform === "linux" &&
      !this.workerLauncher && this.lifecycleStore.withWriterSession
      ? this.lifecycleStore.withWriterSession(operation) : operation());
  }

  async createContainer(request) {
    return this.#create(request, false);
  }

  async launchBatch(request) {
    const spec = request?.spec;
    const conflict=compatibilityConflict(request);
    if(conflict) throw new SandshimSupervisorError(compatibilityReason(conflict),{code:conflict});
    if (!this.isOperationAvailable("launchBatch") || request?.rootless ||
        !request?.containerId || request.containerId !== spec?.name ||
        request.workloadAdmission?.workloadIr?.workload?.name !== spec?.name ||
        request.reference !== spec?.image ||
        !["batch-v1","container-v1"].includes(spec?.security?.isolationProfile) ||
        spec.security.readOnlyRootFilesystem !== (spec.security.isolationProfile === "batch-v1") ||
        spec.security.network !== "none" || spec.security.noNewPrivileges !== true ||
        spec.security.capAdd?.length || !spec.security.capDrop?.includes("ALL") ||
        spec.ports?.length || spec.volumes?.length || spec.workspaces?.length || spec.managedData ||
        !/^start:[a-f0-9-]{36}$/.test(request.startNonce ?? "") ||
        request.startNonce === request.workloadAdmission?.nonce) {
      throw new SandshimSupervisorError("Invalid detached batch request.", {code:"SANDSHIM_BATCH_INVALID"});
    }
    return this.#create(request, true);
  }

  async #create(request, launch) {
    // The legacy compiler may set its internal rootless flag. It never
    // substitutes for an explicitly approved non-privileged service.
    const conflict=compatibilityConflict({...request,rootless:undefined});
    if(conflict) throw new SandshimSupervisorError(compatibilityReason(conflict),{code:conflict});
    return await this.#creationSequence(async () => {
      const id = containerId(request?.containerId ?? request?.id ?? request?.name);
      const operation = await this.#begin(request, launch ? "launchBatch" : "createContainer", id);
      this.#rejectOperationReplay(operation, "create");
      await this.#requireBackend();
      let record = null;
      let snapshot = null;
      let bundle = null;
      let backendCreateAttempted = false;
      try {
        const existing = await this.lifecycleStore.inspectContainer(id);
        if (existing && existing.state !== "deleted") {
          throw new SandshimSupervisorError("Container ID already exists.", {
            code: "SANDSHIM_CONTAINER_CONFLICT",
          });
        }
        const reference = String(
          request.reference ?? request.image ?? request.spec?.image ?? "",
        );
        const image = await this.rootfsService.inspectImage(reference);
        if (!image) {
          throw new SandshimSupervisorError("Native image was not found.", {
            code: "SANDSHIM_IMAGE_NOT_FOUND",
          });
        }
        const workloadAdmission = await this.#recordWorkloadAdmission(
          request,
          operation,
          {
            action: "create",
            containerId: id,
            expectedSourceDigest: image.manifest.digest,
            expectedSourceReference: reference,
          },
        );
        snapshot = await this.rootfsService.createSnapshot({
          ...request,
          reference,
          image,
          snapshotId: id,
        });
        bundle = await this.rootfsService.compileSpec({
          ...request,
          operation: request.context,
          reference,
          // Bind compilation to the inspected manifest and the snapshot
          // created under this writer lease, never to client-supplied paths.
          image,
          snapshot,
          snapshotId: snapshot.id,
          containerId: id,
        });
        const generation = randomUUID();
        const pidFile = path.join(this.pidRoot, launch ? generation + ".launch.pid" : `${id}.pid`);
        if (launch) {
          await this.#recordWorkloadAdmission({
            ...request, workloadAdmission:{...request.workloadAdmission,nonce:request.startNonce},
          }, operation, {
            action:"start", containerId:id, expectedSourceDigest:image.manifest.digest,
            expectedSourceReference:reference, expectedIrDigest:workloadAdmission.irDigest,
          });
        }
        record = createContainerRecord({
          id,
          name: request.name ?? request.spec?.name ?? id,
          image: {
            reference: image.reference ?? reference,
            digest: image.manifest.digest,
          },
          backend: this.#backendDescriptor,
          workloadAdmission,
          rootless: request.rootless === true,
          bundleDigest: bundle.configDigest,
          bundlePath: bundle.bundlePath,
          pidFile,
          snapshotId: snapshot.id,
          networkIds: request.networkIds,
          network: {
            schema: "sandbox.native.container-network/v1",
            requestedPorts: normalizeNativePortMappings(request.spec?.ports),
            publishedPorts: [],
          },
          volumeIds: request.volumeIds,
          runtimeGeneration: generation,
          operation: request.context,
        });
        const initialEvent = createLifecycleEvent({
          type: "container.creating",
          containerId: id,
          beforeState: null,
          afterState: "creating",
          operation: request.context,
          payload: { backend: this.#backendDescriptor.id },
        });
        await this.lifecycleStore.commit({
          operationId: operation.operationId,
          container: record,
          event: initialEvent,
          status: "pending",
        });
        if (launch) {
          // One OCI launch, two admission checks. A durable intent precedes
          // execution. Never retry a possibly successful launch as a new one.
          backendCreateAttempted = true;
          const running = await this.backend.launchBatch(id, bundle.bundlePath, {pidFile});
          const created = transitionContainerState(record, "created", {operation});
          const createdEvent = createLifecycleEvent({
            type: "container.created", containerId: id, beforeState: "creating",
            afterState: "created", operation, previousEvent: initialEvent,
          });
          const container = transitionContainerState(created, "running", {operation, pid: running.pid});
          const event = createLifecycleEvent({
            type: "container.running", containerId: id, beforeState: "created",
            afterState: "running", operation, previousEvent: createdEvent, payload: {launch: "detached"},
          });
          const result = stateResult(container);
          await this.lifecycleStore.commit({operationId: operation.operationId, container,
            createdEvent, event, result, status: "completed"});
          return result;
        }
        backendCreateAttempted = true;
        await this.backend.create(id, bundle.bundlePath, { pidFile });
        record = await this.#transition(record, "created", operation, {
          status: "completed",
        });
        return stateResult(record);
      } catch (error) {
        // Leave ambiguous launches for reconciliation. A collision must not
        // delete another runtime's process or discard its files.
        if (launch && backendCreateAttempted) {
          let absent = false;
          try { await this.backend.state(id); }
          catch (observation) { absent = observation.code === "CRUN_CONTAINER_NOT_FOUND"; }
          if (!absent) throw error;
          backendCreateAttempted = false;
          await rm(record.pidFile, {force: true}).catch(() => {});
        }
        if (backendCreateAttempted) {
          try { await this.backend.delete(id, { force: true }); } catch {}
        }
        try {
          if (bundle) await this.rootfsService.removeBundle({ containerId: id });
          if (snapshot) await this.rootfsService.deleteSnapshot({ snapshotId: snapshot.id });
        } catch {}
        await this.#fail(operation, record, error);
        throw error;
      }
    }, ["batch-v1","container-v1"].includes(request?.spec?.security?.isolationProfile));
  }

  async startContainer(request) {
    return await this.#creationSequence(async () => {
      const id = containerId(request?.containerId ?? request?.id);
      const operation = await this.#begin(request, "startContainer", id);
      this.#rejectOperationReplay(operation, "start");
      await this.#requireBackend();
      let record = await this.#record(id);
      let executionStarted = false;
      try {
        if (!["created", "stopped", "exited"].includes(record.state)) {
          throw new SandshimSupervisorError("Container cannot be started from its current state.", {
            code: "SANDSHIM_START_STATE_INVALID",
          });
        }
        if (!record.workloadAdmission) {
          throw new SandshimSupervisorError(
            "Container does not retain an admitted Workload IR binding.",
            { code: "NATIVE_WORKLOAD_ADMISSION_ABSENT" },
          );
        }
        await this.#recordWorkloadAdmission(request, operation, {
          action: "start",
          containerId: id,
          expectedSourceDigest: record.image.digest,
          expectedSourceReference: record.image.reference,
          expectedIrDigest: record.workloadAdmission.irDigest,
        });
        executionStarted = true;
        record = await this.#startExecution(record, operation);
        return stateResult(record);
      } catch (error) {
        // A rejected request is not evidence that the existing workload failed.
        await this.#fail(operation, executionStarted ? record : null, error);
        throw error;
      }
    }, true);
  }

  async stopContainer(request) {
    return await this.#serialized(async () => {
      const id = containerId(request?.containerId ?? request?.id);
      const operation = await this.#begin(request, "stopContainer", id);
      if (operation.replay) return operation.replay;
      await this.#requireBackend();
      let record = await this.#record(id);
      let executionStarted = false;
      try {
        const convergence = await this.#convergeNaturalWorkerExit(
          record,
          operation,
          { complete: true },
        );
        record = convergence.record;
        if (convergence.converged) return stateResult(record);
        if (record.state !== "running") {
          throw new SandshimSupervisorError("Only a running container can be stopped.", {
            code: "SANDSHIM_STOP_STATE_INVALID",
          });
        }
        if (!this.workerLauncher) record = await this.#transition(record, "stopping", operation);
        executionStarted = !this.workerLauncher;
        const observed = await this.#requestStop(record, request, convergence);
        executionStarted = true;
        if (this.workerLauncher && !observed.naturalExit) record = await this.#transition(record, "stopping", operation);
        record = await this.#releasePorts(record);
        record = await this.#transition(record, observed.naturalExit ? "exited" : "stopped", operation, {
          status: "completed",
          exitCode: !observed.naturalExit && Number.isInteger(request.exitCode)
            ? request.exitCode
            : observed.exitCode,
          payload: this.workerLauncher
            ? workerExitPayload(observed.result)
            : { executionMode: "backend" },
        });
        return stateResult(record);
      } catch (error) {
        await this.#fail(operation, executionStarted ? record : null, error);
        throw error;
      }
    });
  }

  async killContainer(request) {
    return await this.#serialized(async () => {
      const id = containerId(request?.containerId ?? request?.id);
      const operation = await this.#begin(request, "killContainer", id);
      if (operation.replay) return operation.replay;
      await this.#requireBackend();
      let record = await this.#record(id);
      let executionStarted = false;
      try {
        const convergence = await this.#convergeNaturalWorkerExit(
          record,
          operation,
          { complete: true },
        );
        record = convergence.record;
        if (convergence.converged) return stateResult(record);
        if (record.state !== "running") {
          throw new SandshimSupervisorError("Only a running container can be killed.", {
            code: "SANDSHIM_KILL_STATE_INVALID",
          });
        }
        executionStarted = true;
        record = await this.#transition(record, "stopping", operation);
        await this.#signalExecution(id, request.signal ?? "SIGKILL");
        // The stopping transition clears pid. Bind the exit to the immutable
        // running record, never to a newly observed process.
        const observed = await this.#waitForWorkerExit(convergence.record, request, 137, convergence);
        record = await this.#releasePorts(record);
        record = await this.#transition(record, "exited", operation, {
          status: "completed",
          exitCode: Number.isInteger(request.exitCode)
            ? request.exitCode
            : observed.exitCode,
          payload: this.workerLauncher
            ? workerExitPayload(observed.result)
            : { executionMode: "backend" },
        });
        return stateResult(record);
      } catch (error) {
        await this.#fail(operation, executionStarted ? record : null, error);
        throw error;
      }
    });
  }

  async restartContainer(request) {
    return await this.#serialized(async () => {
      const id = containerId(request?.containerId ?? request?.id);
      const operation = await this.#begin(request, "restartContainer", id);
      this.#rejectOperationReplay(operation, "restart");
      await this.#requireBackend();
      let record = await this.#record(id);
      let executionStarted = false;
      try {
        if (!["running", "created", "stopped", "exited"].includes(record.state)) {
          throw new SandshimSupervisorError("Container cannot be restarted from its current state.", {
            code: "SANDSHIM_RESTART_STATE_INVALID",
          });
        }
        if (!record.workloadAdmission) {
          throw new SandshimSupervisorError(
            "Container does not retain an admitted Workload IR binding.",
            { code: "NATIVE_WORKLOAD_ADMISSION_ABSENT" },
          );
        }
        // Persist verified admission before signaling the old process or releasing
        // its ports. Missing/replayed admission and audit failures must not stop it.
        await this.#recordWorkloadAdmission(request, operation, {
          action: "restart",
          containerId: id,
          expectedSourceDigest: record.image.digest,
          expectedSourceReference: record.image.reference,
          expectedIrDigest: record.workloadAdmission.irDigest,
        });
        executionStarted = true;
        const convergence = await this.#convergeNaturalWorkerExit(
          record,
          operation,
        );
        record = convergence.record;
        if (record.state === "running") {
          if (!this.workerLauncher) record = await this.#transition(record, "stopping", operation);
          executionStarted = !this.workerLauncher;
          const observed = await this.#requestStop(record, request, convergence);
          executionStarted = true;
          if (this.workerLauncher && !observed.naturalExit) record = await this.#transition(record, "stopping", operation);
          record = await this.#releasePorts(record);
          record = await this.#transition(record, observed.naturalExit ? "exited" : "stopped", operation, {
            exitCode: observed.exitCode,
            payload: this.workerLauncher
              ? workerExitPayload(observed.result)
              : { executionMode: "backend" },
          });
        }
        if (!["created", "stopped", "exited"].includes(record.state)) {
          throw new SandshimSupervisorError("Container cannot be restarted from its current state.", {
            code: "SANDSHIM_RESTART_STATE_INVALID",
          });
        }
        // Graceful shutdown may take long enough for the capability or executor
        // qualification to expire. Recheck without consuming the nonce twice.
        await this.#verifyWorkloadAdmission(request, {
          expectedSourceDigest: record.image.digest,
          expectedSourceReference: record.image.reference,
          expectedIrDigest: record.workloadAdmission.irDigest,
        });
        record = await this.#startExecution(record, operation);
        return stateResult(record);
      } catch (error) {
        await this.#fail(operation, executionStarted ? record : null, error);
        throw error;
      }
    });
  }

  async deleteContainer(request) {
    return await this.#serialized(async () => {
      const id = containerId(request?.containerId ?? request?.id);
      const operation = await this.#begin(request, "deleteContainer", id);
      if (operation.replay) return operation.replay;
      await this.#requireBackend();
      let record = await this.#record(id, { includeDeleted: true });
      let executionStarted = false;
      try {
        if (record.state === "deleted") {
          throw new SandshimSupervisorError("Container is already deleted.", {
            code: "SANDSHIM_CONTAINER_ALREADY_DELETED",
          });
        }
        const convergence = await this.#convergeNaturalWorkerExit(
          record,
          operation,
        );
        record = convergence.record;
        if (record.state === "running") {
          if (request.force !== true) {
            throw new SandshimSupervisorError("A running container requires force deletion.", {
              code: "SANDSHIM_DELETE_REQUIRES_FORCE",
            });
          }
          executionStarted = true;
          record = await this.#transition(record, "stopping", operation);
          await this.backend.kill(id, "SIGKILL");
          const observed = await this.#waitForWorkerExit(record, request, 137);
          record = await this.#releasePorts(record);
          record = await this.#transition(record, "stopped", operation, {
            exitCode: observed.exitCode,
            payload: this.workerLauncher
              ? workerExitPayload(observed.result)
              : { executionMode: "backend" },
          });
        }
        executionStarted = true;
        record = await this.#releasePorts(record);
        record = await this.#transition(record, "deleting", operation);
        await this.#deleteRuntimeState(record, { force: request.force === true });
        if (this.workerLauncher) {
          await this.#archiveWorkerLogs(record);
          await this.workerLauncher.removeArtifacts(id, {
            runtimeGeneration: this.#runtimeGeneration(record),
          });
        }
        await this.rootfsService.removeBundle({ containerId: id });
        if (record.snapshotId) {
          await this.rootfsService.deleteSnapshot({ snapshotId: record.snapshotId });
        }
        await rm(record.pidFile, { force: true });
        record = await this.#transition(record, "deleted", operation, {
          status: "completed",
          reason: request.reason ?? "requested",
        });
        return stateResult(record);
      } catch (error) {
        await this.#fail(operation, executionStarted ? record : null, error);
        throw error;
      }
    });
  }

  async inspectContainer(request) {
    assertOperationContext(request?.context);
    return stateResult(await this.#record(
      request?.containerId ?? request?.id,
      { includeDeleted: request.includeDeleted === true },
    ));
  }

  async listContainers(request) {
    assertOperationContext(request?.context);
    return Object.freeze({
      schema: "sandbox.native.container-list/v1",
      containers: await this.lifecycleStore.listContainers({
        includeDeleted: request.includeDeleted === true,
      }),
    });
  }

  async exec(request) {
    return await this.#serialized(async () => {
      const id = containerId(request?.containerId ?? request?.id);
      const operation = await this.#begin(request, "exec", id);
      if (operation.replay) return operation.replay;
      await this.#requireBackend();
      const record = await this.#record(id);
      if (record.state !== "running") {
        const error = new SandshimSupervisorError("Exec requires a running container.", {
          code: "SANDSHIM_EXEC_STATE_INVALID",
        });
        await this.#fail(operation, null, error);
        throw error;
      }
      const processToken = `${id}-${randomUUID()}`;
      const processPath = path.join(this.processRoot, `${processToken}.json`);
      const processPidPath = path.join(this.processRoot, `${processToken}.pid`);
      try {
        const processSpec = {
          terminal: false,
          args: processArguments(request),
          env: processEnvironment(request.env),
          cwd: processCwd(request.cwd),
          user: await admittedExecUser(record, request.user),
          noNewPrivileges: true,
        };
        await writeFile(processPath, `${JSON.stringify(processSpec)}\n`, {
          encoding: "utf8",
          mode: 0o600,
          flag: "wx",
        });
        const timeoutMs = Math.max(
          1,
          Math.min(300_000, Number(request.timeoutMs) || 30_000),
        );
        const result = await this.backend.exec(id, processPath, {
          timeoutMs,
          pidFile: processPidPath,
        });
        if (result.stdout) {
          await this.lifecycleStore.appendLog(id, {
            stream: "stdout",
            source: "exec",
            data: result.stdout,
          });
        }
        if (result.stderr) {
          await this.lifecycleStore.appendLog(id, {
            stream: "stderr",
            source: "exec",
            data: result.stderr,
          });
        }
        const response = Object.freeze({
          schema: "sandbox.native.exec-result/v1",
          containerId: id,
          stdout: result.stdout,
          stderr: result.stderr,
          exitCode: result.exitCode,
          signal: result.signal,
          processPid: result.processPid,
        });
        await this.lifecycleStore.commit({
          operationId: operation.operationId,
          status: "completed",
          result: response,
        });
        return response;
      } catch (error) {
        await this.#fail(operation, null, error);
        throw error;
      } finally {
        await Promise.all([
          rm(processPath, { force: true }),
          rm(processPidPath, { force: true }),
        ]);
      }
    });
  }

  async #terminalRecord(request, { requireRunning = true } = {}) {
    assertOperationContext(request?.context);
    const record = await this.#record(request?.containerId);
    if (
      request.runtimeGeneration !== undefined &&
      request.runtimeGeneration !== record.runtimeGeneration
    ) {
      throw new SandshimSupervisorError(
        "Terminal request belongs to another runtime generation.",
        { code: "SANDSHIM_TERMINAL_GENERATION_MISMATCH" },
      );
    }
    if (requireRunning && record.state !== "running") {
      throw new SandshimSupervisorError(
        "Terminal operation requires a running container.",
        { code: "SANDSHIM_TERMINAL_CONTAINER_STATE_INVALID" },
      );
    }
    if (requireRunning && this.workerLauncher) {
      const observed = this.#assertTrustedWorkerObservation(
        record,
        await this.workerLauncher.inspect(record.id),
        { requireState: true },
      );
      if (observed.state.status !== "running") {
        throw new SandshimSupervisorError(
          "Terminal operation has no live container worker ownership.",
          { code: "SANDSHIM_TERMINAL_CONTAINER_STATE_INVALID" },
        );
      }
    }
    return record;
  }

  async openTerminal(request) {
    return await this.#serialized(async () => {
      const record = await this.#terminalRecord(request);
      return await this.terminalManager.open({
        request,
        record,
        bundleConfig: await admittedTerminalBundleConfig(record),
      });
    });
  }

  async writeTerminal(request) {
    return await this.#serialized(async () => {
      await this.#terminalRecord(request);
      return await this.terminalManager.write(request);
    });
  }

  async readTerminal(request) {
    return await this.#serialized(async () => {
      await this.#terminalRecord(request, { requireRunning: false });
      return await this.terminalManager.read(request);
    });
  }

  async resizeTerminal(request) {
    return await this.#serialized(async () => {
      await this.#terminalRecord(request);
      return await this.terminalManager.resize(request);
    });
  }

  async closeTerminal(request) {
    return await this.#serialized(async () => {
      await this.#terminalRecord(request, { requireRunning: false });
      return await this.terminalManager.close(request);
    });
  }

  async logs(request) {
    assertOperationContext(request?.context);
    const id = containerId(request?.containerId ?? request?.id);
    await this.#record(id, { includeDeleted: request.includeDeleted === true });
    const lifecycleEntries = await this.lifecycleStore.readLogs(id, {
      tail: request.tail,
    });
    const workerEntries = this.workerLauncher
      ? await this.workerLauncher.readLogs(id, { tailBytes: request.tailBytes })
      : [];
    return Object.freeze({
      schema: "sandbox.native.logs/v1",
      containerId: id,
      entries: Object.freeze([...lifecycleEntries, ...workerEntries]),
    });
  }

  async stats(request) {
    assertOperationContext(request?.context);
    if (!this.statsReader) throw statsUnavailable("reader-unconfigured");
    const id = containerId(request?.containerId ?? request?.id);
    const before = await this.#record(id);
    if (
      before.state !== "running" ||
      !Number.isSafeInteger(before.pid) ||
      before.pid < 1
    ) {
      throw statsUnavailable("container-not-running");
    }
    const expectedRevision = before.revision;
    const expectedPid = before.pid;
    let snapshot;
    try {
      snapshot = await this.statsReader.snapshot(expectedPid);
    } catch {
      throw statsUnavailable("snapshot-failed");
    }
    const after = await this.lifecycleStore.inspectContainer(id);
    if (
      !after ||
      after.state !== "running" ||
      after.revision !== expectedRevision ||
      after.pid !== expectedPid
    ) {
      throw statsUnavailable("container-state-changed");
    }
    if (
      snapshot?.status !== "available" ||
      snapshot.containerPid !== expectedPid
    ) {
      throw statsUnavailable(snapshot?.reason ?? "snapshot-unavailable");
    }
    return Object.freeze({
      schema: "sandbox.native.stats-result/v1",
      containerId: id,
      containerRevision: expectedRevision,
      snapshot,
    });
  }

  async watchEvents(request) {
    assertOperationContext(request?.context);
    return Object.freeze({
      schema: "sandbox.native.event-list/v1",
      events: await this.lifecycleStore.events({
        containerId: request.containerId ?? null,
        afterSequence: request.afterSequence,
        limit: request.limit,
      }),
    });
  }

  async #reconcileContainers(
    context,
    { includeContainerIds = null, excludeContainerIds = new Set() } = {},
  ) {
    assertOperationContext(context);
    const reconciled = [];
    for (let record of await this.lifecycleStore.listContainers()) {
      if (
        !["creating", "created", "running", "stopping"].includes(record.state) ||
        (includeContainerIds && !includeContainerIds.has(record.id)) ||
        excludeContainerIds.has(record.id)
      ) {
        continue;
      }
        const reconciliationContext = {
          ...context,
          operationId: `reconcile-${randomUUID()}`,
          idempotencyKey: null,
        };
        const operation = await this.lifecycleStore.beginOperation({
          context: reconciliationContext,
          verb: "reconcile",
          containerId: record.id,
          requestHash: lifecycleRequestHash({ containerId: record.id }),
        });
        if (operation.replayed) continue;
        try {
          const worker = this.workerLauncher
            ? await this.workerLauncher.inspect(record.id)
            : null;
          const workerArtifactsObserved = worker && (
            worker.runtimeGeneration !== null ||
            worker.observedStatus !== null ||
            worker.state !== null ||
            worker.result !== null
          );
          if (this.workerLauncher && workerArtifactsObserved) {
            this.#assertTrustedWorkerObservation(record, worker, {
              requireState: true,
            });
            if (worker.state.status === "running") {
              record = await this.#publishPorts(record, {
                targetPid: worker.state.containerPid,
              });
              if (record.state === "created") {
                record = await this.#transition(record, "running", reconciliationContext, {
                  status: "completed",
                  pid: worker.state.containerPid,
                  payload: {
                    executionMode: "native-worker",
                    workerPid: worker.state.workerPid,
                  },
                  network: record.network,
                });
              } else if (["running", "stopping"].includes(record.state)) {
                record = await this.#completeReconciledNetwork(
                  record,
                  reconciliationContext,
                );
              } else {
                throw new SandshimSupervisorError(
                  "Native worker state conflicts with the lifecycle record.",
                  { code: "SANDSHIM_WORKER_STATE_CONFLICT" },
                );
              }
              reconciled.push(record.id);
              continue;
            }
            if (
              worker.state.status !== "exited" ||
              !["created", "running", "stopping"].includes(record.state)
            ) {
              throw new SandshimSupervisorError(
                "Native worker state conflicts with the lifecycle record.",
                { code: "SANDSHIM_WORKER_STATE_CONFLICT" },
              );
            }
            if (record.state === "created" && worker.state.containerPid) {
              record = await this.#publishPorts(record, {
                targetPid: worker.state.containerPid,
              });
              record = await this.#transition(record, "running", reconciliationContext, {
                pid: worker.state.containerPid,
                payload: {
                  executionMode: "native-worker",
                  workerPid: worker.state.workerPid,
                },
                network: record.network,
              });
            }
            record = await this.#releasePorts(record);
            record = await this.#transition(record, "exited", reconciliationContext, {
              status: "completed",
              exitCode: Number.isInteger(worker.result?.exitCode)
                ? worker.result.exitCode
                : null,
              payload: workerExitPayload(worker.result),
            });
            reconciled.push(record.id);
            continue;
          }
          if (
            this.workerLauncher &&
            ["running", "stopping"].includes(record.state)
          ) {
            throw new SandshimSupervisorError(
              "A running lifecycle record has no trusted native worker evidence.",
              { code: "SANDSHIM_WORKER_STATE_UNTRUSTED" },
            );
          }
          const backendState = await this.backend.state(record.id);
          if (record.state === "creating" && backendState.status === "running" &&
              record.pidFile === path.join(this.pidRoot, record.runtimeGeneration + ".launch.pid")) {
            const live = await this.backend.inspectBatch(record.id, record.bundlePath, record.pidFile);
            record = await this.#transition(record, "created", reconciliationContext);
            record = await this.#transition(record, "running", reconciliationContext,
              {status:"completed",pid:live.pid,payload:{launch:"detached",recovered:true}});
          } else if (record.state === "creating" && backendState.status === "created") {
            record = await this.#transition(record, "created", reconciliationContext, {
              status: "completed",
            });
          } else if (
            record.state === "created" && backendState.status === "running"
          ) {
            record = await this.#publishPorts(record, {
              targetPid: backendState.pid,
            });
            record = await this.#transition(record, "running", reconciliationContext, {
              status: "completed",
              pid: backendState.pid,
              network: record.network,
            });
          } else if (
            ["running", "stopping"].includes(record.state) &&
            backendState.status === "stopped"
          ) {
            record = await this.#releasePorts(record);
            record = await this.#transition(record, "exited", reconciliationContext, {
              status: "completed",
              exitCode: null,
            });
          } else if (
            record.state === "running" && backendState.status === "running"
          ) {
            record = await this.#publishPorts(record, {
              targetPid: backendState.pid,
            });
            record = await this.#completeReconciledNetwork(
              record,
              reconciliationContext,
            );
          } else {
            await this.lifecycleStore.commit({
              operationId: reconciliationContext.operationId,
              status: "completed",
              result: stateResult(record),
            });
          }
          reconciled.push(record.id);
        } catch (error) {
          // A missing observation/persistence file is not proof that the process
          // exited. Preserve the last observed lifecycle state and its ports;
          // record the failed observation so the next reconciliation can retry.
          const observationUnavailable = error?.code === "ENOENT" &&
            ["running", "stopping"].includes(record.state);
          await this.#fail(reconciliationContext, observationUnavailable ? null : record, error);
        }
      }
    return reconciled;
  }

  async reconcile(request) {
    return await this.#serialized(async () => {
      assertOperationContext(request?.context);
      await this.#requireBackend();
      const { probe } = await this.initialize();
      const recovery = await this.#recoverPendingOperations(probe);
      if (recovery.degraded) {
        throw new SandshimSupervisorError(
          "Lifecycle recovery is degraded and reconciliation is fail-closed.",
          {
            code: "SANDSHIM_RECOVERY_DEGRADED",
            details: { recovery: this.#recoverySummary },
          },
        );
      }
      const excluded = new Set([
        ...recovery.blockedContainerIds,
        ...recovery.recoveredContainerIds,
      ]);
      const reconciled = [
        ...(recovery.reconciled ?? []),
        ...await this.#reconcileContainers(request.context, {
          excludeContainerIds: excluded,
        }),
      ];
      return Object.freeze({
        schema: "sandbox.native.reconcile-result/v1",
        reconciled: Object.freeze(reconciled),
        recovery: this.#recoverySummary,
      });
    });
  }

  async healthCheck(request) {
    assertOperationContext(request?.context);
    const { probe } = await this.initialize();
    const containers = await this.lifecycleStore.listContainers();
    return Object.freeze({
      schema: "sandbox.native.health/v1",
      healthy: probe.available && this.#recoverySummary.status !== "degraded",
      observation: probe.observation ?? null,
      backend: probe.backend,
      nativeWorker: this.workerLauncher !== null,
      terminal: Object.freeze({
        available: this.terminalManager !== null,
        capability: this.terminalManager ? "exec-tty-only" : null,
        attachInit: false,
      }),
      recovery: this.#recoverySummary,
      containers: Object.freeze({
        total: containers.length,
        running: containers.filter((record) => record.state === "running").length,
        failed: containers.filter((record) => record.state === "failed").length,
      }),
    });
  }
}
