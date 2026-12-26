import { readFile } from "node:fs/promises";
import { SandboxError } from "../errors.js";

export const operationOwnerSchema = "sandbox.native.operation-owner/v1";
export const recoveryEvidenceSchema = "sandbox.native.recovery-evidence/v1";

const LINUX_BOOT_ID_PATH = "/proc/sys/kernel/random/boot_id";
const BOOT_ID_PATTERN = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const START_IDENTITY_PATTERN = /^[0-9]+$/;

export class NativeRecoveryJournalError extends SandboxError {
  constructor(message, { code = "NATIVE_RECOVERY_JOURNAL_ERROR", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "NativeRecoveryJournalError";
  }
}

function normalizedPid(value) {
  if (!Number.isSafeInteger(value) || value < 1) {
    throw new NativeRecoveryJournalError("Process ID is invalid.", {
      code: "NATIVE_PROCESS_ID_INVALID",
    });
  }
  return value;
}

function normalizedBootId(value) {
  const bootId = String(value ?? "").trim().toLowerCase();
  if (!BOOT_ID_PATTERN.test(bootId)) {
    throw new NativeRecoveryJournalError("Linux boot identity is invalid.", {
      code: "NATIVE_BOOT_ID_INVALID",
    });
  }
  return bootId;
}

export function parseLinuxProcessStartIdentity(text) {
  const value = String(text ?? "");
  const closingParenthesis = value.lastIndexOf(")");
  if (closingParenthesis < 0) {
    throw new NativeRecoveryJournalError("Linux process stat is malformed.", {
      code: "NATIVE_PROCESS_STAT_INVALID",
    });
  }
  // /proc/<pid>/stat field 3 follows the closing executable-name parenthesis.
  // starttime is field 22, therefore offset 19 in this suffix.
  const fields = value.slice(closingParenthesis + 1).trim().split(/\s+/);
  const identity = fields[19];
  if (!START_IDENTITY_PATTERN.test(identity ?? "")) {
    throw new NativeRecoveryJournalError("Linux process start identity is invalid.", {
      code: "NATIVE_PROCESS_STAT_INVALID",
    });
  }
  return identity;
}

export class LinuxProcessIdentityReader {
  constructor({ readFileImpl = readFile } = {}) {
    if (typeof readFileImpl !== "function") {
      throw new NativeRecoveryJournalError("Process identity reader is invalid.", {
        code: "NATIVE_PROCESS_IDENTITY_READER_INVALID",
      });
    }
    this.readFileImpl = readFileImpl;
  }

  async readBootId() {
    return normalizedBootId(await this.readFileImpl(LINUX_BOOT_ID_PATH, "utf8"));
  }

  async readProcessStartIdentity(pid) {
    const normalized = normalizedPid(pid);
    try {
      const stat = await this.readFileImpl(`/proc/${normalized}/stat`, "utf8");
      return parseLinuxProcessStartIdentity(stat);
    } catch (error) {
      if (error.code === "ENOENT" || error.code === "ESRCH") return null;
      throw error;
    }
  }
}

export function validOperationOwner(owner) {
  if (
    !owner || owner.schema !== operationOwnerSchema ||
    !Number.isSafeInteger(owner.pid) || owner.pid < 1 ||
    typeof owner.platform !== "string" ||
    !["verified", "unverifiable"].includes(owner.verification) ||
    typeof owner.capturedAt !== "string"
  ) {
    return false;
  }
  if (owner.verification === "verified") {
    return owner.platform === "linux" &&
      BOOT_ID_PATTERN.test(owner.bootId ?? "") &&
      START_IDENTITY_PATTERN.test(owner.processStartIdentity ?? "");
  }
  return owner.bootId === null && owner.processStartIdentity === null &&
    typeof owner.reason === "string" && owner.reason.length > 0;
}

function sameOwnerIdentity(left, right) {
  return validOperationOwner(left) && validOperationOwner(right) &&
    left.platform === right.platform && left.pid === right.pid &&
    left.verification === right.verification && left.bootId === right.bootId &&
    left.processStartIdentity === right.processStartIdentity &&
    left.capturedAt === right.capturedAt && left.reason === right.reason;
}

export function validRecoveryEvidence(evidence, expectedOwner = null) {
  if (
    evidence?.schema !== recoveryEvidenceSchema ||
    !["boot-changed", "owner-process-exited", "pid-reused"].includes(evidence.reason) ||
    !validOperationOwner(evidence.owner) ||
    evidence.owner.verification !== "verified" ||
    evidence.owner.platform !== "linux" ||
    (expectedOwner && !sameOwnerIdentity(evidence.owner, expectedOwner))
  ) {
    return false;
  }
  if (!BOOT_ID_PATTERN.test(evidence.observedBootId ?? "")) return false;
  if (evidence.reason === "boot-changed") {
    return evidence.observedBootId !== evidence.owner.bootId &&
      evidence.observedProcessStartIdentity === null;
  }
  if (evidence.observedBootId !== evidence.owner.bootId) return false;
  if (evidence.reason === "owner-process-exited") {
    return evidence.observedProcessStartIdentity === null;
  }
  return START_IDENTITY_PATTERN.test(evidence.observedProcessStartIdentity ?? "") &&
    evidence.observedProcessStartIdentity !== evidence.owner.processStartIdentity;
}

export async function captureOperationOwner({
  platform = process.platform,
  pid = process.pid,
  identityReader = new LinuxProcessIdentityReader(),
  now = () => new Date().toISOString(),
} = {}) {
  normalizedPid(pid);
  const base = {
    schema: operationOwnerSchema,
    platform,
    pid,
    capturedAt: now(),
  };
  if (platform !== "linux") {
    return Object.freeze({
      ...base,
      verification: "unverifiable",
      bootId: null,
      processStartIdentity: null,
      reason: "platform-unsupported",
    });
  }
  try {
    const bootId = normalizedBootId(await identityReader.readBootId());
    const observedStartIdentity = await identityReader.readProcessStartIdentity(pid);
    const processStartIdentity = observedStartIdentity === null
      ? null
      : String(observedStartIdentity);
    if (processStartIdentity === null) {
      return Object.freeze({
        ...base,
        verification: "unverifiable",
        bootId: null,
        processStartIdentity: null,
        reason: "owner-process-not-found",
      });
    }
    if (!START_IDENTITY_PATTERN.test(processStartIdentity)) {
      throw new NativeRecoveryJournalError("Process start identity is invalid.", {
        code: "NATIVE_PROCESS_STAT_INVALID",
      });
    }
    return Object.freeze({
      ...base,
      verification: "verified",
      bootId,
      processStartIdentity,
      reason: null,
    });
  } catch {
    return Object.freeze({
      ...base,
      verification: "unverifiable",
      bootId: null,
      processStartIdentity: null,
      reason: "identity-read-failed",
    });
  }
}

function candidate(operation, reason, evidence) {
  return Object.freeze({
    operationId: operation.operationId,
    verb: operation.verb,
    containerId: operation.containerId,
    classification: "interrupted",
    reconciliationCandidate: true,
    reason,
    owner: operation.owner,
    evidence: Object.freeze({
      schema: recoveryEvidenceSchema,
      reason,
      owner: operation.owner,
      ...evidence,
    }),
  });
}

function uncertain(operation, reason) {
  return Object.freeze({
    operationId: operation.operationId,
    verb: operation.verb,
    containerId: operation.containerId,
    classification: "uncertain",
    reconciliationCandidate: false,
    reason,
    owner: operation.owner ?? null,
  });
}

export class NativeRecoveryJournal {
  constructor({
    lifecycleStore,
    platform = process.platform,
    identityReader = new LinuxProcessIdentityReader(),
  } = {}) {
    if (
      !lifecycleStore ||
      typeof lifecycleStore.pendingOperations !== "function" ||
      typeof lifecycleStore.recoveryCandidates !== "function" ||
      typeof lifecycleStore.markOperationRecoveryReconciled !== "function"
    ) {
      throw new NativeRecoveryJournalError("Lifecycle store is required.", {
        code: "NATIVE_RECOVERY_STORE_REQUIRED",
      });
    }
    this.lifecycleStore = lifecycleStore;
    this.platform = platform;
    this.identityReader = identityReader;
  }

  async inspectPending() {
    const operations = await this.lifecycleStore.pendingOperations();
    const active = [];
    const candidates = [];
    const uncertainEntries = [];
    let currentBootId = null;
    let bootReadAttempted = false;
    let bootReadFailed = false;

    const readCurrentBootId = async () => {
      if (!bootReadAttempted) {
        bootReadAttempted = true;
        try {
          currentBootId = normalizedBootId(await this.identityReader.readBootId());
        } catch {
          bootReadFailed = true;
        }
      }
      return currentBootId;
    };

    for (const operation of operations) {
      const owner = operation.owner;
      if (!validOperationOwner(owner)) {
        uncertainEntries.push(uncertain(operation, "owner-identity-missing-or-invalid"));
        continue;
      }
      if (
        this.platform !== "linux" ||
        owner.platform !== "linux" ||
        owner.verification !== "verified"
      ) {
        uncertainEntries.push(uncertain(operation, "owner-identity-unverifiable"));
        continue;
      }

      const observedBootId = await readCurrentBootId();
      if (bootReadFailed || !observedBootId) {
        uncertainEntries.push(uncertain(operation, "current-boot-identity-unavailable"));
        continue;
      }
      if (observedBootId !== owner.bootId) {
        candidates.push(candidate(operation, "boot-changed", {
          observedBootId,
          observedProcessStartIdentity: null,
        }));
        continue;
      }

      let observedProcessStartIdentity;
      try {
        observedProcessStartIdentity =
          await this.identityReader.readProcessStartIdentity(owner.pid);
      } catch {
        uncertainEntries.push(uncertain(operation, "current-process-identity-unavailable"));
        continue;
      }
      if (
        observedProcessStartIdentity !== null &&
        !START_IDENTITY_PATTERN.test(String(observedProcessStartIdentity))
      ) {
        uncertainEntries.push(uncertain(operation, "current-process-identity-unavailable"));
        continue;
      }
      if (observedProcessStartIdentity !== null) {
        observedProcessStartIdentity = String(observedProcessStartIdentity);
      }
      if (observedProcessStartIdentity === null) {
        candidates.push(candidate(operation, "owner-process-exited", {
          observedBootId,
          observedProcessStartIdentity: null,
        }));
      } else if (observedProcessStartIdentity !== owner.processStartIdentity) {
        candidates.push(candidate(operation, "pid-reused", {
          observedBootId,
          observedProcessStartIdentity,
        }));
      } else {
        active.push(Object.freeze({
          operationId: operation.operationId,
          verb: operation.verb,
          containerId: operation.containerId,
          classification: "active",
          reconciliationCandidate: false,
          reason: "owner-process-active",
          owner,
        }));
      }
    }

    return Object.freeze({
      schema: "sandbox.native.recovery-scan/v1",
      pending: operations.length,
      active: Object.freeze(active),
      candidates: Object.freeze(candidates),
      uncertain: Object.freeze(uncertainEntries),
      mutationReplayAttempted: false,
    });
  }

  async markProvenInterrupted() {
    const scan = await this.inspectPending();
    const interrupted = [];
    for (const entry of scan.candidates) {
      const operation = await this.lifecycleStore.markOperationInterrupted({
        operationId: entry.operationId,
        expectedOwner: entry.owner,
        evidence: entry.evidence,
      });
      interrupted.push(Object.freeze({
        operationId: operation.operationId,
        status: operation.status,
        reconciliationCandidate: true,
        reason: entry.reason,
      }));
    }
    return Object.freeze({
      ...scan,
      schema: "sandbox.native.recovery-result/v1",
      interrupted: Object.freeze(interrupted),
      mutationReplayAttempted: false,
    });
  }

  async reconciliationCandidates() {
    return await this.lifecycleStore.recoveryCandidates();
  }

  async markReconciled(operationId) {
    return await this.lifecycleStore.markOperationRecoveryReconciled({ operationId });
  }
}
