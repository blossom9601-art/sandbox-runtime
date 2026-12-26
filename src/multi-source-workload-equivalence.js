import { createHash } from "node:crypto";
import { loadComposeWorkloadIrPreview } from "./compose-workload-ir-preview.js";
import { loadDockerfileWorkloadIrPreview } from "./dockerfile-workload-ir-preview.js";
import { loadKubernetesWorkloadIrPreview } from "./kubernetes-workload-ir-preview.js";
import { ValidationError } from "./errors.js";

export const multiSourceWorkloadEquivalenceSchemas = Object.freeze({
  receipt: "sandbox.multi-source-workload-equivalence/v1",
  portableModel: "sandbox.portable-runtime-equivalence-model/v1",
});

const LOADERS = Object.freeze({
  compose: loadComposeWorkloadIrPreview,
  dockerfile: loadDockerfileWorkloadIrPreview,
  kubernetes: loadKubernetesWorkloadIrPreview,
});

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

function digest(value) {
  return `sha256:${createHash("sha256").update(canonicalJson(value)).digest("hex")}`;
}

function fail(message) {
  throw new ValidationError([message]);
}

function oneWorkload(preview, format) {
  const workloads = format === "dockerfile"
    ? [preview.workload]
    : format === "compose"
      ? preview.services
      : preview.workloads;
  if (!Array.isArray(workloads) || workloads.length !== 1 || !isObject(workloads[0])) {
    fail(`${format} equivalence verification requires exactly one validated source workload.`);
  }
  const workload = workloads[0];
  if (workload.schema !== "sandbox.workload-ir-preview/v1" ||
      workload.workloadIrTargetSchema !== "sandbox.nulltechnology.io/workload-ir/v1alpha1" ||
      workload.decision?.status !== "PREVIEW_ONLY" ||
      workload.decision?.admitted !== false ||
      workload.decision?.selectedBackend !== null ||
      workload.decision?.securityDowngrade !== false) {
    fail(`${format} source did not produce a closed, non-admitted Workload IR preview.`);
  }
  return workload;
}

function portableModel(workload) {
  const security = workload.effectivePreview?.linuxSecurity;
  const identity = workload.effectivePreview?.identity;
  const metadata = workload.declaredMetadata;
  return canonical({
    schema: multiSourceWorkloadEquivalenceSchemas.portableModel,
    source: workload.source,
    intent: workload.intent,
    effectivePreview: {
      backendMinimum: workload.effectivePreview?.backendMinimum,
      process: workload.effectivePreview?.process,
      resources: workload.effectivePreview?.resources,
      filesystem: workload.effectivePreview?.filesystem,
      network: workload.effectivePreview?.network,
      linuxSecurity: {
        capabilitiesDropped: security?.capabilitiesDropped,
        noNewPrivileges: security?.noNewPrivileges,
        seccomp: security?.seccomp ?? null,
      },
      identity: {
        secretLeases: identity?.secretLeases,
        serviceAccount: identity?.serviceAccount ?? null,
      },
      audit: workload.effectivePreview?.audit,
    },
    declaredRuntimeMetadata: {
      exposedContainerPorts: metadata?.exposedContainerPorts ?? [],
      healthcheck: metadata?.healthcheckDisabled === true ? "disabled" : "unspecified",
    },
  });
}

function collectDifferences(left, right, location = "portableModel", output = []) {
  if (output.length >= 256) return output;
  if (canonicalJson(left) === canonicalJson(right)) return output;
  if (Array.isArray(left) && Array.isArray(right)) {
    if (left.length !== right.length) output.push(`${location}.length`);
    const count = Math.min(left.length, right.length);
    for (let index = 0; index < count && output.length < 256; index += 1) {
      collectDifferences(left[index], right[index], `${location}.${index}`, output);
    }
    return output;
  }
  if (isObject(left) && isObject(right)) {
    const keys = [...new Set([...Object.keys(left), ...Object.keys(right)])].sort();
    for (const key of keys) {
      if (output.length >= 256) break;
      if (!(key in left) || !(key in right)) output.push(`${location}.${key}`);
      else collectDifferences(left[key], right[key], `${location}.${key}`, output);
    }
    return output;
  }
  output.push(location);
  return output;
}

async function loadSource(source, format) {
  if (typeof source !== "string" || source.length < 1) fail("Equivalence source path is required.");
  const loader = LOADERS[format];
  if (!loader) fail("Equivalence format must be dockerfile, compose, or kubernetes.");
  const preview = await loader(source);
  const workload = oneWorkload(preview, format);
  const model = portableModel(workload);
  return {
    model,
    summary: {
      format,
      inputDigest: preview.input.digest,
      previewDigest: preview.previewDigest,
      workloadIrPreviewDigest: workload.irPreviewDigest,
      portableModelDigest: digest(model),
    },
  };
}

export async function verifyMultiSourceWorkloadEquivalence({
  leftSource,
  leftFormat,
  rightSource,
  rightFormat,
} = {}) {
  const left = await loadSource(leftSource, leftFormat);
  const right = await loadSource(rightSource, rightFormat);
  const differences = collectDifferences(left.model, right.model);
  const equivalent = differences.length === 0;
  const sources = [left.summary, right.summary].sort((a, b) =>
    `${a.format}/${a.inputDigest}`.localeCompare(`${b.format}/${b.inputDigest}`, "en"));
  const core = {
    schema: multiSourceWorkloadEquivalenceSchemas.receipt,
    mode: "source-preview-equivalence-only",
    status: equivalent ? "VERIFIED_EQUIVALENT_PREVIEW" : "DIFFERENT_PREVIEW",
    equivalent,
    sources,
    comparison: {
      portableModelSchema: multiSourceWorkloadEquivalenceSchemas.portableModel,
      leftPortableModelDigest: left.summary.portableModelDigest,
      rightPortableModelDigest: right.summary.portableModelDigest,
      differences,
    },
    decision: {
      admitted: false,
      selectedBackend: null,
      securityDowngrade: false,
      ociBuildArtifactEquivalence: "NOT_ESTABLISHED",
      promotion: "NO_GO",
      blockers: [
        "OCI_BUILD_ARTIFACT_EQUIVALENCE_NOT_ESTABLISHED",
        "SIGNED_HOST_CAPABILITY_REQUIRED",
        "WORKLOAD_ADMISSION_REQUIRED",
      ],
    },
    guarantees: {
      executesBuild: false,
      pullsImages: false,
      startsRuntime: false,
      opensNetwork: false,
      admitsWorkloadIr: false,
      selectsBackend: false,
      mutatesHost: false,
      emitsSourceValues: false,
    },
  };
  return Object.freeze({ ...core, receiptDigest: digest(core) });
}
