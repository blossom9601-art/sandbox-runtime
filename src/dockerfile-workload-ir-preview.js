import { createHash } from "node:crypto";
import path from "node:path";
import {
  decodeCompatibilitySourceUtf8,
  parseDockerfileLogicalInstructions,
  readBoundedCompatibilitySourceFile,
  reportDockerfileCompatibility,
} from "./compatibility-source-report.js";
import { ValidationError } from "./errors.js";

export const dockerfileWorkloadIrPreviewSchemas = Object.freeze({
  document: "sandbox.dockerfile-workload-ir-preview/v1",
  workload: "sandbox.workload-ir-preview/v1",
  subset: "sandbox.dockerfile-runtime-only-subset/v1",
  target: "sandbox.nulltechnology.io/workload-ir/v1alpha1",
  canonicalModel: "sandbox.canonical-workload-runtime-model/v1",
  sourceEquivalence: "sandbox.dockerfile-source-equivalence/v1",
});

const DIGEST_PINNED_IMAGE = /^(?!.*:\/\/)(?!.*\$)(?!.*\s)(?![^/@]+:[^/@]+@)[a-zA-Z0-9][a-zA-Z0-9._/:+-]{0,1900}@sha256:[a-f0-9]{64}$/u;
const SAFE_USER = /^(?!(?:root|0)(?::|$))[A-Za-z0-9_.-]+(?::[A-Za-z0-9_.-]+)?$/iu;
const SECRET_VALUE = /(?:-----BEGIN [A-Z ]*PRIVATE KEY-----|\bBearer\s+[A-Za-z0-9._~+/-]+=*|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b|[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@|(?:password|passwd|secret|token|credential|private[_-]?key|api[_-]?key|authorization|cookie)\s*[=:]\s*\S+)/iu;
const ALLOWED = new Set(["FROM", "WORKDIR", "USER", "ENTRYPOINT", "CMD", "EXPOSE", "STOPSIGNAL", "HEALTHCHECK"]);
const SINGLETONS = new Set(["FROM", "WORKDIR", "USER", "ENTRYPOINT", "CMD", "STOPSIGNAL", "HEALTHCHECK"]);

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (isObject(value)) {
    return Object.fromEntries(Object.keys(value).sort().map((key) => [key, canonical(value[key])]));
  }
  return value;
}

function canonicalJson(value) {
  return JSON.stringify(canonical(value));
}

function digestBytes(value) {
  return `sha256:${createHash("sha256").update(value).digest("hex")}`;
}

function digest(value) {
  return digestBytes(canonicalJson(value));
}

function fail(messages) {
  throw new ValidationError([...new Set(messages)].sort());
}

function parseExecArray(operand, field, errors) {
  let values;
  try {
    values = JSON.parse(operand);
  } catch {
    errors.push(`${field} must use JSON exec form.`);
    return null;
  }
  if (!Array.isArray(values) || values.length < 1 || values.length > 128 ||
      values.some((value) => typeof value !== "string" || value.length < 1 ||
        Buffer.byteLength(value, "utf8") > 4096 || /[\u0000-\u001F\u007F]/u.test(value))) {
    errors.push(`${field} must be a bounded non-empty JSON string array.`);
    return null;
  }
  if (values.some((value) => SECRET_VALUE.test(value))) {
    errors.push(`${field} contains a secret-shaped value and is prohibited.`);
    return null;
  }
  return [...values];
}

function parseDockerfileRuntimeOnlyModel(text, options) {
  const report = reportDockerfileCompatibility(text, options);
  const parsed = parseDockerfileLogicalInstructions(text);
  const errors = [];
  const counts = new Map();
  for (const item of parsed.instructions) {
    counts.set(item.instruction, (counts.get(item.instruction) ?? 0) + 1);
    if (!ALLOWED.has(item.instruction)) {
      errors.push(`${item.instruction} is outside the runtime-only preview subset.`);
    }
  }
  for (const instruction of SINGLETONS) {
    if ((counts.get(instruction) ?? 0) > 1) {
      errors.push(`${instruction} may appear at most once in the runtime-only preview subset.`);
    }
  }
  if ((counts.get("FROM") ?? 0) !== 1 || report.stages.length !== 1) {
    errors.push("The runtime-only preview requires exactly one FROM stage.");
  }
  if (!report.compatible) {
    for (const blocker of report.blockers) errors.push(`Compatibility blocker: ${blocker}.`);
  }
  const from = report.stages[0]?.baseReference ?? null;
  if (typeof from !== "string" || !DIGEST_PINNED_IMAGE.test(from)) {
    errors.push("FROM must be one literal OCI reference pinned with @sha256.");
  }
  const user = report.finalStageRuntime?.user ?? null;
  if (typeof user !== "string" || !SAFE_USER.test(user)) {
    errors.push("USER must be one explicit non-root literal user or uid.");
  }
  const singleton = (name) => parsed.instructions.find((item) => item.instruction === name);
  const entrypointItem = singleton("ENTRYPOINT");
  const commandItem = singleton("CMD");
  const entrypoint = entrypointItem ? parseExecArray(entrypointItem.operand, "ENTRYPOINT", errors) : null;
  const command = commandItem ? parseExecArray(commandItem.operand, "CMD", errors) : null;
  if (!entrypoint && !command) errors.push("ENTRYPOINT or CMD is required for the runtime-only preview.");
  const healthcheck = singleton("HEALTHCHECK");
  if (healthcheck && healthcheck.operand.toUpperCase() !== "NONE") {
    errors.push("Only HEALTHCHECK NONE is permitted in the runtime-only preview subset.");
  }
  if (errors.length > 0) fail(errors);

  const sourceDigest = /@(sha256:[a-f0-9]{64})$/u.exec(from)?.[1] ?? null;
  const canonicalModel = {
    schema: dockerfileWorkloadIrPreviewSchemas.canonicalModel,
    source: { type: "oci", reference: from, digest: sourceDigest },
    intent: {
      trust: "untrusted",
      tenancy: "multi-tenant",
      compatibility: "full-linux",
      isolation: "container",
      minimumIsolation: "container",
      allowSecurityDowngrade: false,
      privileged: false,
    },
    effectivePreview: {
      backendMinimum: "native-container",
      process: {
        user,
        entrypoint,
        command,
        workingDirectory: report.finalStageRuntime.workdir ?? "/",
        init: true,
        stopSignal: report.finalStageRuntime.stopSignal ?? "SIGTERM",
      },
      resources: {
        cpu: { request: 1, limit: 1 },
        memory: { request: "256Mi", limit: "512Mi" },
        pids: { limit: 256 },
        source: "sandbox-conservative-preview-defaults",
      },
      filesystem: { root: { readOnly: true }, mounts: [] },
      network: { defaultPolicy: "deny", ingress: [], egress: [] },
      linuxSecurity: { capabilitiesDropped: ["ALL"], noNewPrivileges: true },
      identity: { secretLeases: [] },
      audit: {
        flightRecorder: "required",
        commandTrace: "metadata",
        fileTrace: "metadata",
        networkTrace: "metadata",
      },
    },
    declaredMetadata: {
      exposedContainerPorts: [...report.finalStageRuntime.exposedPorts],
      healthcheckDisabled: Boolean(healthcheck),
    },
  };
  return { report, canonicalModel };
}

export function previewDockerfileWorkloadIr(text, options = {}) {
  if (typeof text !== "string") fail(["Dockerfile source must be text."]);
  const sourceName = options.sourceName ?? "Dockerfile";
  const sourceBytes = options.sourceBytes ?? Buffer.byteLength(text, "utf8");
  const sourceDigest = options.sourceDigest ?? digestBytes(Buffer.from(text, "utf8"));
  const { report, canonicalModel } = parseDockerfileRuntimeOnlyModel(text, {
    sourceName,
    sourceBytes,
    sourceDigest,
  });
  const canonicalModelDigest = digest(canonicalModel);
  const { schema: canonicalModelSchema, ...canonicalModelBody } = canonicalModel;
  const workloadCore = {
    schema: dockerfileWorkloadIrPreviewSchemas.workload,
    workloadIrTargetSchema: dockerfileWorkloadIrPreviewSchemas.target,
    workload: { name: "dockerfile-runtime", namespace: "source-preview" },
    ...canonicalModelBody,
    canonicalModelSchema,
    canonicalModelDigest,
    decision: {
      status: "PREVIEW_ONLY",
      admitted: false,
      selectedBackend: null,
      securityDowngrade: false,
      blockers: [
        "OCI_BUILD_ARTIFACT_EQUIVALENCE_NOT_ESTABLISHED",
        "SIGNED_HOST_CAPABILITY_REQUIRED",
        "WORKLOAD_ADMISSION_REQUIRED",
      ],
    },
  };
  const workload = { ...workloadCore, irPreviewDigest: digest(workloadCore) };
  const core = {
    schema: dockerfileWorkloadIrPreviewSchemas.document,
    subset: dockerfileWorkloadIrPreviewSchemas.subset,
    format: "dockerfile",
    mode: "preview-only",
    runtimeDependency: false,
    input: {
      name: path.basename(sourceName),
      digest: sourceDigest,
      sizeBytes: sourceBytes,
      logicalInstructionCount: report.input.logicalInstructionCount,
    },
    workload,
    sourceEquivalence: {
      schema: dockerfileWorkloadIrPreviewSchemas.sourceEquivalence,
      status: "VERIFIED_DECLARATIVE_SUBSET",
      sourceDigest,
      canonicalModelDigest,
      scope: "literal runtime metadata only",
      ociBuildArtifactEquivalence: "NOT_ESTABLISHED",
    },
    guarantees: {
      executesBuild: false,
      pullsImages: false,
      startsRuntime: false,
      opensNetwork: false,
      readsReferencedFiles: false,
      resolvesEnvironment: false,
      emitsSecretValues: false,
      admitsWorkloadIr: false,
      claimsOciBuildArtifactEquivalence: false,
      securityDowngrade: false,
    },
  };
  return Object.freeze({ ...core, previewDigest: digest(core) });
}

export function verifyDockerfileWorkloadIrPreviewSource(text, claimedPreview, options = {}) {
  if (!isObject(claimedPreview) || claimedPreview.schema !== dockerfileWorkloadIrPreviewSchemas.document) {
    fail(["Claimed Dockerfile preview has an unsupported or missing schema."]);
  }
  const expected = previewDockerfileWorkloadIr(text, options);
  if (canonicalJson(expected) !== canonicalJson(claimedPreview)) {
    fail(["Claimed Dockerfile preview does not match the supplied source and canonical model."]);
  }
  return Object.freeze({
    schema: dockerfileWorkloadIrPreviewSchemas.sourceEquivalence,
    status: "VERIFIED_DECLARATIVE_SUBSET",
    sourceDigest: expected.input.digest,
    canonicalModelDigest: expected.workload.canonicalModelDigest,
    previewDigest: expected.previewDigest,
    admitted: false,
    ociBuildArtifactEquivalence: "NOT_ESTABLISHED",
  });
}

export async function loadDockerfileWorkloadIrPreview(filename) {
  const { resolved, buffer } = await readBoundedCompatibilitySourceFile(filename);
  const text = decodeCompatibilitySourceUtf8(buffer);
  return previewDockerfileWorkloadIr(text, {
    sourceName: path.basename(resolved),
    sourceBytes: buffer.length,
    sourceDigest: digestBytes(buffer),
  });
}
