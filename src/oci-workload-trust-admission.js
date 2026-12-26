import { createHash } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import {
  chmodSync,
  closeSync,
  constants as syncFsConstants,
  existsSync,
  fsyncSync,
  lstatSync,
  openSync,
  readFileSync,
  realpathSync,
  renameSync,
  rmSync,
  writeFileSync,
} from "node:fs";
import { lstat, open, realpath } from "node:fs/promises";
import path from "node:path";
import { TextDecoder } from "node:util";
import { SandboxError } from "./errors.js";
import {
  ociArtifactTrustDigest,
  verifyOciArtifactTrustEnvelope,
} from "./oci-artifact-trust.js";

export const ociWorkloadTrustAdmissionSchemas = Object.freeze({
  decision: "sandbox.oci-workload-trust-admission/v1",
  replayLedger: "sandbox.oci-workload-trust-replay-ledger/v1",
});

const DIGEST = /^sha256:[a-f0-9]{64}$/u;
const IR_SCHEMA = "sandbox.nulltechnology.io/workload-ir/v1alpha1";
const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{2,127}$/u;
const IR_KEYS = new Set([
  "schema", "intentDigest", "workload", "source", "hostCapability", "effective",
  "decision", "nativeExecutorQualification", "irDigest",
]);
const TERMINAL_BLOCKERS = Object.freeze([
  "EXTERNAL_OWNER_TRUST_RECEIPT_REQUIRED",
  "REGISTRY_REFERRER_ENUMERATION_REQUIRED",
  "OCI_REFERRER_PAYLOAD_VERIFICATION_REQUIRED",
  "DURABLE_REPLAY_LEDGER_REQUIRED",
  "CLEAN_HOST_ACCEPTANCE_REQUIRED",
]);
const REPLAY_LEDGER_BLOCKER = "DURABLE_REPLAY_LEDGER_REQUIRED";
const MAX_REPLAY_LEDGER_BYTES = 4 * 1024 * 1024;
const MAX_REPLAY_LEDGER_ENTRIES = 16_384;
const MAX_IR_JSON_BYTES = 2 * 1024 * 1024;

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (!isObject(value)) return value;
  return Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonical(value[key])]));
}

function digest(value) {
  return `sha256:${createHash("sha256").update(JSON.stringify(canonical(value))).digest("hex")}`;
}

function fail(message, code, details = undefined) {
  throw new SandboxError(message, { code, exitCode: 3, details });
}

function verifyAdmissionCandidate(workloadIr) {
  if (!isObject(workloadIr) || workloadIr.schema !== IR_SCHEMA ||
      Object.keys(workloadIr).some((key) => !IR_KEYS.has(key)) ||
      !DIGEST.test(workloadIr.irDigest ?? "") || !DIGEST.test(workloadIr.intentDigest ?? "")) {
    fail("OCI trust admission requires a closed, versioned Workload IR.", "OCI_WORKLOAD_TRUST_IR_INVALID");
  }
  const { irDigest, nativeExecutorQualification: _qualification, ...coreWithoutQualification } = workloadIr;
  const core = "nativeExecutorQualification" in workloadIr
    ? { ...coreWithoutQualification, nativeExecutorQualification: workloadIr.nativeExecutorQualification }
    : coreWithoutQualification;
  const calculated = digest(core);
  if (calculated !== irDigest) {
    fail("Workload IR integrity verification failed before OCI trust binding.", "OCI_WORKLOAD_TRUST_IR_TAMPERED", {
      expected: irDigest,
      actual: calculated,
    });
  }
  if (workloadIr.source?.type !== "oci" || !DIGEST.test(workloadIr.source?.digest ?? "") ||
      typeof workloadIr.source?.reference !== "string" ||
      !workloadIr.source.reference.endsWith(`@${workloadIr.source.digest}`)) {
    fail("Workload IR must use an exact digest-pinned OCI source.", "OCI_WORKLOAD_TRUST_SOURCE_INVALID");
  }
  if (!IDENTIFIER.test(workloadIr.workload?.name ?? "") || !IDENTIFIER.test(workloadIr.workload?.namespace ?? "")) {
    fail("Workload IR identity is invalid.", "OCI_WORKLOAD_TRUST_IR_INVALID");
  }
  if (workloadIr.decision?.status !== "ADMITTED" || workloadIr.decision?.securityDowngrade !== false ||
      !Array.isArray(workloadIr.decision?.blockers) || workloadIr.decision.blockers.length !== 0 ||
      typeof workloadIr.decision?.selectedBackend !== "string" ||
      workloadIr.effective?.backend !== workloadIr.decision.selectedBackend) {
    fail("Workload IR is not a downgrade-free admission candidate.", "OCI_WORKLOAD_TRUST_DOWNGRADE_REJECTED");
  }
  return workloadIr;
}

export class OciWorkloadTrustAdmissionReplayStore {
  #sequences = new Map();

  accept(scope, sequence, bindingDigest) {
    if (typeof scope !== "string" || !Number.isSafeInteger(sequence) || sequence < 1 ||
        !DIGEST.test(bindingDigest ?? "")) {
      fail("OCI workload trust replay state is invalid.", "OCI_WORKLOAD_TRUST_REPLAY_STATE_INVALID");
    }
    const previous = this.#sequences.get(scope);
    if (previous && (sequence <= previous.sequence || previous.bindingDigest === bindingDigest)) {
      fail("OCI workload trust admission was replayed or rolled back.", "OCI_WORKLOAD_TRUST_REPLAY_REJECTED");
    }
    this.#sequences.set(scope, Object.freeze({ sequence, bindingDigest }));
  }
}

function validateReplayLedgerPath(filename) {
  if (typeof filename !== "string" || !path.isAbsolute(filename) || filename.includes("\0") ||
      filename.replaceAll("/", "\\").split("\\").includes("..")) {
    fail("OCI workload trust replay ledger path must be absolute and traversal-free.", "OCI_WORKLOAD_TRUST_REPLAY_LEDGER_PATH_UNSAFE");
  }
  const resolved = path.resolve(filename);
  const parent = path.dirname(resolved);
  let parentState;
  try {
    parentState = lstatSync(parent);
  } catch {
    fail("OCI workload trust replay ledger parent directory is unavailable.", "OCI_WORKLOAD_TRUST_REPLAY_LEDGER_PATH_UNSAFE");
  }
  if (!parentState.isDirectory() || parentState.isSymbolicLink() ||
      path.resolve(realpathSync(parent)).toLowerCase() !== parent.toLowerCase()) {
    fail("OCI workload trust replay ledger parent must be a canonical non-link directory.", "OCI_WORKLOAD_TRUST_REPLAY_LEDGER_PATH_UNSAFE");
  }
  if (existsSync(resolved)) {
    const state = lstatSync(resolved);
    if (!state.isFile() || state.isSymbolicLink() || state.size < 2 || state.size > MAX_REPLAY_LEDGER_BYTES ||
        path.resolve(realpathSync(resolved)).toLowerCase() !== resolved.toLowerCase()) {
      fail("OCI workload trust replay ledger must be a bounded canonical regular file.", "OCI_WORKLOAD_TRUST_REPLAY_LEDGER_PATH_UNSAFE");
    }
  }
  return resolved;
}

function replayLedgerCore(ledger) {
  return {
    schema: ledger.schema,
    generation: ledger.generation,
    entries: ledger.entries,
  };
}

function validateReplayLedger(ledger) {
  if (!isObject(ledger) || ledger.schema !== ociWorkloadTrustAdmissionSchemas.replayLedger ||
      !Number.isSafeInteger(ledger.generation) || ledger.generation < 0 ||
      !Array.isArray(ledger.entries) || ledger.entries.length > MAX_REPLAY_LEDGER_ENTRIES ||
      !DIGEST.test(ledger.ledgerDigest ?? "") ||
      Object.keys(ledger).some((key) => !["schema", "generation", "entries", "ledgerDigest"].includes(key))) {
    fail("OCI workload trust replay ledger is malformed.", "OCI_WORKLOAD_TRUST_REPLAY_LEDGER_TAMPERED");
  }
  const scopes = new Set();
  for (const entry of ledger.entries) {
    if (!isObject(entry) || Object.keys(entry).some((key) => !["scopeDigest", "sequence", "bindingDigest"].includes(key)) ||
        !DIGEST.test(entry.scopeDigest ?? "") || !Number.isSafeInteger(entry.sequence) || entry.sequence < 1 ||
        !DIGEST.test(entry.bindingDigest ?? "") || scopes.has(entry.scopeDigest)) {
      fail("OCI workload trust replay ledger entry is malformed or duplicated.", "OCI_WORKLOAD_TRUST_REPLAY_LEDGER_TAMPERED");
    }
    scopes.add(entry.scopeDigest);
  }
  if (digest(replayLedgerCore(ledger)) !== ledger.ledgerDigest) {
    fail("OCI workload trust replay ledger integrity verification failed.", "OCI_WORKLOAD_TRUST_REPLAY_LEDGER_TAMPERED");
  }
  return ledger;
}

function readReplayLedger(filename) {
  if (!existsSync(filename)) {
    const core = {
      schema: ociWorkloadTrustAdmissionSchemas.replayLedger,
      generation: 0,
      entries: [],
    };
    return { ...core, ledgerDigest: digest(core) };
  }
  let bytes;
  try {
    bytes = readFileSync(filename);
  } catch {
    fail("OCI workload trust replay ledger could not be read.", "OCI_WORKLOAD_TRUST_REPLAY_LEDGER_UNAVAILABLE");
  }
  if (bytes.byteLength < 2 || bytes.byteLength > MAX_REPLAY_LEDGER_BYTES) {
    fail("OCI workload trust replay ledger exceeds its size boundary.", "OCI_WORKLOAD_TRUST_REPLAY_LEDGER_TAMPERED");
  }
  let ledger;
  try {
    ledger = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(bytes));
  } catch {
    fail("OCI workload trust replay ledger is not valid UTF-8 JSON.", "OCI_WORKLOAD_TRUST_REPLAY_LEDGER_TAMPERED");
  }
  return validateReplayLedger(ledger);
}

function atomicWriteReplayLedger(filename, ledger) {
  const temporary = `${filename}.${process.pid}.${Date.now()}.tmp`;
  let handle;
  try {
    handle = openSync(temporary, syncFsConstants.O_CREAT | syncFsConstants.O_EXCL | syncFsConstants.O_WRONLY, 0o600);
    writeFileSync(handle, `${JSON.stringify(ledger, null, 2)}\n`, "utf8");
    fsyncSync(handle);
    closeSync(handle);
    handle = undefined;
    renameSync(temporary, filename);
    chmodSync(filename, 0o600);
  } catch (error) {
    if (handle !== undefined) {
      try { closeSync(handle); } catch {}
    }
    try { rmSync(temporary, { force: true }); } catch {}
    throw error;
  }
}

/**
 * Owner-local, transactionally replaced replay state for the offline OCI trust
 * binding boundary. The lock is deliberately fail-closed: operators must
 * inspect and remove a stale lock after a crashed writer rather than risk two
 * writers accepting the same receipt sequence.
 */
export class OciWorkloadTrustAdmissionDurableReplayStore {
  #filename;
  #lockFilename;

  constructor({ filename } = {}) {
    this.#filename = validateReplayLedgerPath(filename);
    this.#lockFilename = `${this.#filename}.lock`;
  }

  get durability() {
    return "local-transactional-v1";
  }

  accept(scope, sequence, bindingDigest) {
    if (typeof scope !== "string" || !Number.isSafeInteger(sequence) || sequence < 1 ||
        !DIGEST.test(bindingDigest ?? "")) {
      fail("OCI workload trust replay state is invalid.", "OCI_WORKLOAD_TRUST_REPLAY_STATE_INVALID");
    }
    let lock;
    try {
      lock = openSync(this.#lockFilename, syncFsConstants.O_CREAT | syncFsConstants.O_EXCL | syncFsConstants.O_WRONLY, 0o600);
      writeFileSync(lock, `${process.pid}\n`, "utf8");
      fsyncSync(lock);
    } catch (error) {
      if (error.code === "EEXIST") {
        fail("OCI workload trust replay ledger is locked; no admission decision was recorded.", "OCI_WORKLOAD_TRUST_REPLAY_LEDGER_LOCKED");
      }
      fail("OCI workload trust replay ledger lock could not be created.", "OCI_WORKLOAD_TRUST_REPLAY_LEDGER_UNAVAILABLE");
    }
    try {
      const ledger = readReplayLedger(this.#filename);
      const scopeDigest = digest(scope);
      const previous = ledger.entries.find((entry) => entry.scopeDigest === scopeDigest);
      if (previous && (sequence <= previous.sequence || previous.bindingDigest === bindingDigest)) {
        fail("OCI workload trust admission was replayed or rolled back.", "OCI_WORKLOAD_TRUST_REPLAY_REJECTED");
      }
      if (!previous && ledger.entries.length >= MAX_REPLAY_LEDGER_ENTRIES) {
        fail("OCI workload trust replay ledger entry limit was reached.", "OCI_WORKLOAD_TRUST_REPLAY_LEDGER_BOUNDS");
      }
      const entries = ledger.entries
        .filter((entry) => entry.scopeDigest !== scopeDigest)
        .concat({ scopeDigest, sequence, bindingDigest })
        .sort((left, right) => left.scopeDigest.localeCompare(right.scopeDigest));
      const core = {
        schema: ociWorkloadTrustAdmissionSchemas.replayLedger,
        generation: ledger.generation + 1,
        entries,
      };
      atomicWriteReplayLedger(this.#filename, { ...core, ledgerDigest: digest(core) });
    } finally {
      if (lock !== undefined) {
        try { closeSync(lock); } catch {}
      }
      try { rmSync(this.#lockFilename, { force: true }); } catch {}
    }
  }
}

export async function readSecureOciWorkloadIrJson(filename) {
  if (typeof filename !== "string" || !path.isAbsolute(filename) || filename.includes("\0") ||
      filename.replaceAll("/", "\\").split("\\").includes("..")) {
    fail("OCI Workload IR path must be absolute and traversal-free.", "OCI_WORKLOAD_TRUST_PATH_UNSAFE");
  }
  let before;
  try {
    before = await lstat(filename);
  } catch {
    fail("OCI Workload IR is unavailable.", "OCI_WORKLOAD_TRUST_PATH_UNSAFE");
  }
  if (!before.isFile() || before.isSymbolicLink() || before.size < 2 || before.size > MAX_IR_JSON_BYTES) {
    fail("OCI Workload IR must be a bounded regular non-link JSON file.", "OCI_WORKLOAD_TRUST_PATH_UNSAFE");
  }
  const resolved = await realpath(filename);
  if (path.resolve(resolved).toLowerCase() !== path.resolve(filename).toLowerCase()) {
    fail("OCI Workload IR resolved through a link.", "OCI_WORKLOAD_TRUST_PATH_UNSAFE");
  }
  const handle = await open(resolved, fsConstants.O_RDONLY | (fsConstants.O_NOFOLLOW ?? 0));
  let bytes;
  try {
    const during = await handle.stat();
    if (!during.isFile() || during.size !== before.size || during.size > MAX_IR_JSON_BYTES) {
      fail("OCI Workload IR changed before reading.", "OCI_WORKLOAD_TRUST_PATH_UNSAFE");
    }
    bytes = await handle.readFile();
    const after = await handle.stat();
    if (after.size !== during.size || after.mtimeMs !== during.mtimeMs) {
      fail("OCI Workload IR changed while reading.", "OCI_WORKLOAD_TRUST_PATH_UNSAFE");
    }
  } finally {
    await handle.close();
  }
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(bytes).replace(/^\uFEFF/u, "");
  } catch {
    fail("OCI Workload IR must be valid UTF-8.", "OCI_WORKLOAD_TRUST_IR_INVALID");
  }
  try {
    const value = JSON.parse(text);
    return value?.ir ?? value;
  } catch {
    fail("OCI Workload IR is not valid JSON.", "OCI_WORKLOAD_TRUST_IR_INVALID");
  }
}

export function verifyAndBindOciTrustToWorkloadIr(envelope, {
  trustPolicy,
  workloadIr,
  now,
  trustReplayStore = null,
  admissionReplayStore = null,
} = {}) {
  const ir = verifyAdmissionCandidate(workloadIr);
  const trust = verifyOciArtifactTrustEnvelope(envelope, {
    trustPolicy,
    expectedSubjectDigest: ir.source.digest,
    expectedReference: ir.source.reference,
    replayStore: trustReplayStore,
    ...(now === undefined ? {} : { now }),
  });
  if (trust.schema !== "sandbox.verified-oci-artifact-trust/v1" || trust.status !== "VERIFIED" ||
      trust.promotion !== "NO_GO" || trust.admission !== false || trust.securityDowngrade !== false ||
      trust.subject.digest !== ir.source.digest || trust.subject.reference !== ir.source.reference) {
    fail("Verified OCI trust result attempted to weaken admission policy.", "OCI_WORKLOAD_TRUST_DOWNGRADE_REJECTED");
  }
  const statement = envelope?.statement;
  if (!isObject(statement) || !IDENTIFIER.test(statement.receiptId ?? "") ||
      !Number.isSafeInteger(statement.sequence) || statement.sequence < 1) {
    fail("OCI trust receipt identity is unavailable for Workload IR binding.", "OCI_WORKLOAD_TRUST_RECEIPT_INVALID");
  }
  const trustDecisionDigest = ociArtifactTrustDigest(trust);
  const hasDurableReplayLedger = admissionReplayStore instanceof OciWorkloadTrustAdmissionDurableReplayStore;
  const blockers = TERMINAL_BLOCKERS.filter((blocker) =>
    blocker !== REPLAY_LEDGER_BLOCKER || !hasDurableReplayLedger);
  const bindingCore = {
    schema: ociWorkloadTrustAdmissionSchemas.decision,
    status: "BOUND_NO_GO",
    promotion: "NO_GO",
    admitted: false,
    securityDowngrade: false,
    workload: {
      id: `${ir.workload.namespace}/${ir.workload.name}`,
      irDigest: ir.irDigest,
      intentDigest: ir.intentDigest,
      selectedBackend: ir.decision.selectedBackend,
      source: {
        reference: ir.source.reference,
        digest: ir.source.digest,
      },
    },
    trust: {
      decisionDigest: trustDecisionDigest,
      receiptId: statement.receiptId,
      receiptDigest: trust.receiptDigest,
      sequence: statement.sequence,
      issuer: trust.verifiedSigner.issuer,
      keyId: trust.verifiedSigner.keyId,
      policyId: trust.verifiedSigner.policyId,
      policyDigest: trust.verifiedSigner.policyDigest,
      referrerDigests: trust.verifiedReferrers.map((item) => ({ kind: item.kind, digest: item.digest })),
    },
    blockers,
  };
  const bindingDigest = digest(bindingCore);
  admissionReplayStore?.accept(
    `${bindingCore.workload.id}/${ir.source.reference}/${trust.verifiedSigner.issuer}/${trust.verifiedSigner.keyId}`,
    statement.sequence,
    bindingDigest,
  );
  return Object.freeze({
    ...bindingCore,
    workload: Object.freeze({ ...bindingCore.workload, source: Object.freeze(bindingCore.workload.source) }),
    trust: Object.freeze({
      ...bindingCore.trust,
      referrerDigests: Object.freeze(bindingCore.trust.referrerDigests.map((item) => Object.freeze(item))),
    }),
    blockers: Object.freeze([...blockers]),
    bindingDigest,
  });
}
