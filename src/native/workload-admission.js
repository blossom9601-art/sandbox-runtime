// Modified 2027-01-01 for the reviewed Community source build.
import { compatibilityConflict, compatibilityReason } from "../execution-constraints.js";
import { createHash, randomUUID } from "node:crypto";
import { SandboxError } from "../errors.js";
import {
  hostCapabilityDigest,
  hostCapabilitySchemas,
  verifyHostCapabilityPublication,
} from "../host-capability.js";
import { nativeExecutorQualificationSchemas } from "../native-executor-qualification.js";

const DIGEST = /^sha256:[a-f0-9]{64}$/;
const NONCE = /^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/;
const BINDING_SCHEMA = "sandbox.native.workload-admission/v1";
const IR_SCHEMA = "sandbox.nulltechnology.io/workload-ir/v1alpha1";
const HOST_CAPABILITY_EVIDENCE_KEYS = new Set([
  "schema", "publicationId", "sequence", "issuer", "keyId", "issuedAt", "expiresAt",
  "candidate", "binding", "host", "capabilities", "publicationDigest", "trustPolicyId",
  "trustPolicyDigest", "bindingDigest", "envelope",
]);

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (!isObject(value)) return value;
  return Object.fromEntries(
    Object.keys(value).sort().map((key) => [key, canonical(value[key])]),
  );
}

function sha256(value) {
  return `sha256:${createHash("sha256")
    .update(JSON.stringify(canonical(value)))
    .digest("hex")}`;
}

function fail(message, code, details = undefined) {
  throw new SandboxError(message, { code, exitCode: 3, details });
}

export function verifyAdmittedWorkloadIr(ir, {
  expectedDigest = null,
  expectedBackend = "native-container",
  expectedSourceDigest = null,
  expectedSourceReference = null,
  capabilityTrustPolicy = null,
  expectedCandidateDigest = null,
  nativeExecutorQualificationRequired = false,
  now,
  capabilityReplayStore = null,
} = {}) {
  if (!isObject(ir) || ir.schema !== IR_SCHEMA || !DIGEST.test(ir.irDigest ?? "")) {
    fail("Native execution requires a versioned Workload IR.", "NATIVE_WORKLOAD_IR_ABSENT");
  }
  const { irDigest, nativeExecutorQualification = null, ...core } = ir;
  const calculated = sha256(core);
  if (calculated !== irDigest) {
    fail("Workload IR integrity verification failed.", "NATIVE_WORKLOAD_IR_TAMPERED", {
      expected: irDigest,
      actual: calculated,
    });
  }
  if (expectedDigest !== null && expectedDigest !== irDigest) {
    fail("Workload IR digest does not match the execution binding.", "NATIVE_WORKLOAD_IR_DIGEST_MISMATCH");
  }
  if (
    ir.decision?.status !== "ADMITTED" ||
    ir.decision?.selectedBackend !== expectedBackend ||
    ir.decision?.securityDowngrade !== false ||
    !Array.isArray(ir.decision?.blockers) ||
    ir.decision.blockers.length !== 0 ||
    ir.effective?.backend !== expectedBackend ||
    ir.effective?.audit?.flightRecorder !== "required"
  ) {
    fail("Workload IR was not admitted for the native container backend.", "NATIVE_WORKLOAD_IR_NOT_ADMITTED");
  }
  if (
    !DIGEST.test(ir.intentDigest ?? "") ||
    ir.source?.type !== "oci" ||
    !DIGEST.test(ir.source?.digest ?? "") ||
    typeof ir.source?.reference !== "string" ||
    !/^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$/.test(ir.workload?.name ?? "") ||
    !/^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$/.test(ir.workload?.namespace ?? "")
  ) {
    fail("Workload IR native identity is incomplete.", "NATIVE_WORKLOAD_IR_INVALID");
  }
  // Explicit profiles cannot enter the compatibility daemon, including launchBatch.
  // An unprivileged service must recompile the approved intent with its own mapping.
  const conflict=compatibilityConflict(ir);
  if(conflict)fail(compatibilityReason(conflict), conflict);
  const capability = ir.hostCapability;
  if (!isObject(capability) || capability.schema !== hostCapabilitySchemas.verification ||
      Object.keys(capability).some((key) => !HOST_CAPABILITY_EVIDENCE_KEYS.has(key)) ||
      !isObject(capability.envelope) || !DIGEST.test(capability.publicationDigest ?? "") ||
      !DIGEST.test(capability.trustPolicyDigest ?? "") ||
      !DIGEST.test(capability.bindingDigest ?? "") ||
      capability.binding?.intentDigest !== ir.intentDigest ||
      capability.binding?.sourceDigest !== ir.source.digest ||
      capability.binding?.sourceReference !== ir.source.reference ||
      (expectedCandidateDigest !== null && capability.candidate?.digest !== expectedCandidateDigest) ||
      capability.publicationId !== capability.envelope?.publication?.publicationId ||
      capability.sequence !== capability.envelope?.publication?.sequence ||
      capability.issuer !== capability.envelope?.publication?.issuer ||
      capability.keyId !== capability.envelope?.publication?.keyId ||
      capability.issuedAt !== capability.envelope?.publication?.issuedAt ||
      capability.expiresAt !== capability.envelope?.publication?.expiresAt ||
      hostCapabilityDigest(capability.candidate) !==
        hostCapabilityDigest(capability.envelope?.publication?.candidate) ||
      hostCapabilityDigest(capability.binding) !==
        hostCapabilityDigest(capability.envelope?.publication?.binding) ||
      hostCapabilityDigest(capability.host) !==
        hostCapabilityDigest(capability.envelope?.publication?.host) ||
      hostCapabilityDigest(capability.capabilities) !==
        capability.host?.backendCapabilityDigest ||
      hostCapabilityDigest(capability.capabilities) !==
        hostCapabilityDigest(capability.envelope?.publication?.capabilities) ||
      hostCapabilityDigest(capability.envelope) !== capability.publicationDigest) {
    fail("Workload IR is missing an exact signed host-capability binding.", "NATIVE_HOST_CAPABILITY_BINDING_INVALID");
  }
  let verifiedCapability = capability;
  if (capabilityTrustPolicy !== null) {
    verifiedCapability = verifyHostCapabilityPublication(capability.envelope, {
      trustPolicy: capabilityTrustPolicy,
      expectedIntentDigest: ir.intentDigest,
      expectedSourceDigest: ir.source.digest,
      expectedSourceReference: ir.source.reference,
      expectedCandidateDigest: expectedCandidateDigest ?? capability.candidate?.digest,
      ...(now === undefined ? {} : { now }),
      replayStore: capabilityReplayStore,
    });
    if (verifiedCapability.publicationDigest !== capability.publicationDigest ||
        verifiedCapability.trustPolicyDigest !== capability.trustPolicyDigest ||
        verifiedCapability.bindingDigest !== capability.bindingDigest ||
        hostCapabilityDigest(verifiedCapability.capabilities) !==
          hostCapabilityDigest(capability.capabilities)) {
      fail("Workload IR host-capability verification receipt was substituted.", "NATIVE_HOST_CAPABILITY_BINDING_INVALID");
    }
  }
  if (expectedSourceDigest !== null && ir.source.digest !== expectedSourceDigest) {
    fail("Workload IR source digest does not match the native image.", "NATIVE_WORKLOAD_SOURCE_MISMATCH");
  }
  if (expectedSourceReference !== null && ir.source.reference !== expectedSourceReference) {
    fail("Workload IR source reference does not match the native image.", "NATIVE_WORKLOAD_SOURCE_MISMATCH");
  }
  if (nativeExecutorQualificationRequired && nativeExecutorQualification === null) {
    fail("Native execution requires an exact release-qualified executor receipt.", "NATIVE_EXECUTOR_QUALIFICATION_ABSENT");
  }
  if (nativeExecutorQualification !== null) {
    if (!isObject(nativeExecutorQualification) ||
        nativeExecutorQualification.schema !== nativeExecutorQualificationSchemas.verification ||
        !DIGEST.test(nativeExecutorQualification.qualificationDigest ?? "") ||
        !DIGEST.test(nativeExecutorQualification.trustPolicyDigest ?? "") ||
        nativeExecutorQualification.binding?.irDigest !== ir.irDigest ||
        nativeExecutorQualification.binding?.intentDigest !== ir.intentDigest ||
        nativeExecutorQualification.binding?.sourceDigest !== ir.source.digest ||
        (expectedCandidateDigest !== null && expectedCandidateDigest !== undefined &&
          nativeExecutorQualification.candidate?.digest !== expectedCandidateDigest) ||
        typeof nativeExecutorQualification.executor?.identity !== "string" ||
        typeof nativeExecutorQualification.executor?.executablePath !== "string" ||
        !DIGEST.test(nativeExecutorQualification.executor?.sha256 ?? "") ||
        !isObject(nativeExecutorQualification.envelope)) {
      fail("Native executor qualification receipt is not bound to this Workload IR.", "NATIVE_EXECUTOR_QUALIFICATION_INVALID");
    }
  }
  return Object.freeze({
    schema: "sandbox.native.verified-workload-ir/v1",
    workloadId: `${ir.workload.namespace}/${ir.workload.name}`,
    irDigest,
    intentDigest: ir.intentDigest,
    sourceDigest: ir.source.digest,
    sourceReference: ir.source.reference,
    backend: expectedBackend,
    hostCapabilityPublicationId: capability.publicationId,
    hostCapabilitySequence: capability.sequence,
    hostCapabilityIssuer: capability.issuer,
    hostCapabilityKeyId: capability.keyId,
    hostCapabilityHostId: capability.host?.hostId,
    hostCapabilityPublicationDigest: capability.publicationDigest,
    hostCapabilityTrustPolicyDigest: capability.trustPolicyDigest,
    hostCapabilityBindingDigest: capability.bindingDigest,
    hostCapabilityExpiresAt: capability.expiresAt,
    nativeExecutorQualification,
    nativeExecutorQualificationId: nativeExecutorQualification?.qualificationId ?? null,
    nativeExecutorQualificationDigest: nativeExecutorQualification?.qualificationDigest ?? null,
    nativeExecutorTrustPolicyDigest: nativeExecutorQualification?.trustPolicyDigest ?? null,
    nativeExecutorIdentity: nativeExecutorQualification?.executor?.identity ?? null,
    nativeExecutorPath: nativeExecutorQualification?.executor?.executablePath ?? null,
    nativeExecutorVersion: nativeExecutorQualification?.executor?.version ?? null,
    nativeExecutorSha256: nativeExecutorQualification?.executor?.sha256 ?? null,
  });
}

export function createNativeWorkloadAdmission(ir, { nonce = randomUUID() } = {}) {
  const verified = verifyAdmittedWorkloadIr(ir);
  if (!NONCE.test(nonce)) {
    fail("Native workload admission nonce is invalid.", "NATIVE_WORKLOAD_ADMISSION_INVALID");
  }
  return Object.freeze({
    schema: BINDING_SCHEMA,
    nonce,
    irDigest: verified.irDigest,
    workloadIr: structuredClone(ir),
  });
}

export function verifyNativeWorkloadAdmission(binding, options = {}) {
  if (!isObject(binding) || binding.schema !== BINDING_SCHEMA) {
    fail("Native create/start requires an admitted Workload IR binding.", "NATIVE_WORKLOAD_ADMISSION_ABSENT");
  }
  if (!NONCE.test(binding.nonce ?? "") || !DIGEST.test(binding.irDigest ?? "")) {
    fail("Native workload admission binding is malformed.", "NATIVE_WORKLOAD_ADMISSION_INVALID");
  }
  if (options.expectedDigest !== undefined && options.expectedDigest !== null &&
      binding.irDigest !== options.expectedDigest) {
    fail("Workload IR digest does not match the container binding.", "NATIVE_WORKLOAD_IR_DIGEST_MISMATCH");
  }
  const { expectedDigest: _expectedDigest, ...irOptions } = options;
  const verified = verifyAdmittedWorkloadIr(binding.workloadIr, {
    ...irOptions,
    expectedDigest: binding.irDigest,
  });
  return Object.freeze({ ...verified, nonce: binding.nonce });
}

export const nativeWorkloadAdmissionSchema = BINDING_SCHEMA;
