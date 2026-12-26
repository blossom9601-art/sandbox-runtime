import { createHash } from "node:crypto";
import {
  loadComposeWorkloadIrPreview,
} from "./compose-workload-ir-preview.js";
import {
  loadKubernetesWorkloadIrPreview,
} from "./kubernetes-workload-ir-preview.js";
import {
  loadDockerfileWorkloadIrPreview,
} from "./dockerfile-workload-ir-preview.js";
import {
  dockerfileOciBuildEquivalenceSchemas,
  verifyDockerfileOciBuildEquivalence,
} from "./dockerfile-oci-build-equivalence.js";
import {
  dockerfileOciBuildPlanSchemas,
  verifyDockerfileOciBuildPlanHandoff,
} from "./dockerfile-oci-build-plan.js";
import { SandboxError } from "./errors.js";
import {
  compileWorkloadIntent,
  normalizeWorkloadIntent,
} from "./workload-intent.js";

export const sourceWorkloadIrImportSchemas = Object.freeze({
  receipt: "sandbox.source-workload-intent-import/v1",
  result: "sandbox.source-workload-ir-import-result/v1",
});

const SUPPORTED_FORMATS = new Set(["compose", "dockerfile", "kubernetes"]);
const DIGEST = /^sha256:[a-f0-9]{64}$/u;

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

function digest(value) {
  return `sha256:${createHash("sha256")
    .update(JSON.stringify(canonical(value)))
    .digest("hex")}`;
}

function fail(message, code, details = undefined) {
  throw new SandboxError(message, { code, exitCode: 2, details });
}

function cpuQuantity(value, field) {
  if (typeof value === "number" && Number.isFinite(value)) return value;
  if (typeof value !== "string") fail(`${field} is not a supported CPU quantity.`, "SOURCE_IR_IMPORT_INVALID");
  const millicores = /^(\d+)m$/u.exec(value);
  if (millicores) return Number(millicores[1]) / 1000;
  if (/^\d+(?:\.\d+)?$/u.test(value)) return Number(value);
  fail(`${field} is not a supported CPU quantity.`, "SOURCE_IR_IMPORT_INVALID");
}

function selectWorkload(preview, format) {
  const workloads = format === "dockerfile"
    ? [preview.workload]
    : format === "compose"
      ? preview.services
      : preview.workloads;
  if (!Array.isArray(workloads) || workloads.length !== 1) {
    fail(
      "Source-to-IR admission currently requires exactly one workload per source document.",
      "SOURCE_IR_IMPORT_SINGLE_WORKLOAD_REQUIRED",
      { format, workloadCount: Array.isArray(workloads) ? workloads.length : 0 },
    );
  }
  return workloads[0];
}

function intentDocument(preview, workload, format, sourceOverride = null, buildEquivalence = null, buildPlanHandoff = null) {
  const resources = workload.effectivePreview.resources;
  const process = structuredClone(workload.effectivePreview.process);
  return {
    version: "sandbox.nulltechnology.io/v1alpha1",
    workload: {
      name: workload.workload.name,
      namespace: workload.workload.namespace,
      description: `Imported from ${format} source ${preview.input.name}`,
    },
    source: {
      type: sourceOverride?.type ?? workload.source.type,
      reference: sourceOverride?.reference ?? workload.source.reference,
      digest: sourceOverride?.digest ?? workload.source.digest,
      signature: { required: true, trustedKeys: [] },
    },
    intent: {
      ...structuredClone(workload.intent),
      startupSloMs: 5000,
      state: { mode: "ephemeral" },
      dataClassification: "internal",
    },
    resources: {
      cpu: {
        request: cpuQuantity(resources.cpu.request, "resources.cpu.request"),
        limit: cpuQuantity(resources.cpu.limit, "resources.cpu.limit"),
      },
      memory: {
        request: resources.memory.request,
        limit: resources.memory.limit,
      },
      pids: { limit: resources.pids.limit },
      gpu: { required: false },
    },
    filesystem: structuredClone(workload.effectivePreview.filesystem),
    network: structuredClone(workload.effectivePreview.network),
    identity: {
      serviceAccount: workload.effectivePreview.identity?.serviceAccount ?? null,
      secretLeases: structuredClone(workload.effectivePreview.identity?.secretLeases ?? []),
    },
    placement: {},
    lifecycle: {
      process,
      sourceBinding: {
        format,
        inputDigest: preview.input.digest,
        previewDigest: preview.previewDigest,
        workloadPreviewDigest: workload.irPreviewDigest,
        ...(buildEquivalence ? {
           buildEquivalenceDigest: buildEquivalence.equivalenceDigest,
           buildReceiptDigest: buildEquivalence.build.receiptDigest,
           ociGraphDigest: buildEquivalence.output.graphDigest,
           buildPlanDigest: buildPlanHandoff.planDigest,
           buildPlanHandoffDigest: buildPlanHandoff.verificationDigest,
         } : {}),
      },
    },
    audit: structuredClone(workload.effectivePreview.audit),
  };
}

async function loadPreview(filename, format) {
  if (!SUPPORTED_FORMATS.has(format)) {
    fail(
      "Source-to-IR import supports compose, dockerfile, or kubernetes.",
      "SOURCE_IR_IMPORT_FORMAT_UNSUPPORTED",
      { format },
    );
  }
  if (format === "compose") return await loadComposeWorkloadIrPreview(filename);
  if (format === "dockerfile") return await loadDockerfileWorkloadIrPreview(filename);
  return await loadKubernetesWorkloadIrPreview(filename);
}

export async function importSourceWorkloadIntent(filename, { format, dockerfileBuild = null } = {}) {
  if (typeof filename !== "string" || filename.length === 0) {
    fail("Source-to-IR import requires a source file.", "SOURCE_IR_IMPORT_INVALID");
  }
  if (format === "dockerfile" && (!isObject(dockerfileBuild) || typeof dockerfileBuild.ociLayout !== "string" ||
      typeof dockerfileBuild.buildContext !== "string" || typeof dockerfileBuild.buildArgumentsSource !== "string" ||
      !isObject(dockerfileBuild.buildPlan) || !isObject(dockerfileBuild.buildReceipt) || !isObject(dockerfileBuild.trustPolicy))) {
    fail(
      "Dockerfile import-to-IR requires an exact build plan, build context and argument sources, an offline OCI layout, signed build receipt, and build trust policy.",
      "SOURCE_IR_IMPORT_OCI_BUILD_EQUIVALENCE_REQUIRED",
    );
  }
  const preview = await loadPreview(filename, format);
  const workload = selectWorkload(preview, format);
  let buildEquivalence = null;
  let buildPlanHandoff = null;
  let sourceOverride = null;
  if (format === "dockerfile") {
    buildEquivalence = await verifyDockerfileOciBuildEquivalence({
      dockerfilePreview: preview,
      buildContext: dockerfileBuild.buildContext,
      buildArgumentsSource: dockerfileBuild.buildArgumentsSource,
      ociLayout: dockerfileBuild.ociLayout,
      buildReceipt: dockerfileBuild.buildReceipt,
      trustPolicy: dockerfileBuild.trustPolicy,
      ...(dockerfileBuild.now ? { now: dockerfileBuild.now } : {}),
    });
    buildPlanHandoff = await verifyDockerfileOciBuildPlanHandoff({
      buildPlan: dockerfileBuild.buildPlan,
      buildEquivalence,
      ociLayout: dockerfileBuild.ociLayout,
    });
    sourceOverride = {
      type: "oci",
      reference: buildEquivalence.output.reference,
      digest: buildEquivalence.output.descriptor.digest,
    };
  }
  const intent = normalizeWorkloadIntent(intentDocument(preview, workload, format, sourceOverride, buildEquivalence, buildPlanHandoff), {
    source: filename,
  });
  const core = {
    schema: sourceWorkloadIrImportSchemas.receipt,
    format,
    input: structuredClone(preview.input),
    sourcePreview: {
      schema: preview.schema,
      subset: preview.subset,
      previewDigest: preview.previewDigest,
      workloadPreviewDigest: workload.irPreviewDigest,
    },
    ...(buildEquivalence ? { buildEquivalence, buildPlanHandoff } : {}),
    intent,
    guarantees: {
      singleWorkload: true,
      immutableSourceDigest: true,
      executesBuild: false,
      pullsImages: false,
      startsRuntime: false,
      opensNetwork: false,
      importsSecrets: false,
      verifiesBuiltOciGraph: format === "dockerfile",
      verifiesBuildInputReceipt: format === "dockerfile",
      verifiesBuildPlanHandoff: format === "dockerfile",
      rehashesBuildContextContent: format === "dockerfile",
      rehashesBuildArgumentSource: format === "dockerfile",
      sourcePreviewIsRuntimeEvidence: false,
      runtimeExecutionVerified: false,
      admitted: false,
      signedHostCapabilityRequired: true,
      securityDowngrade: false,
    },
  };
  return Object.freeze({ ...core, importDigest: digest(core) });
}

export function verifySourceWorkloadIntentImport(receipt) {
  if (!isObject(receipt) || receipt.schema !== sourceWorkloadIrImportSchemas.receipt ||
      !DIGEST.test(receipt.importDigest ?? "")) {
    fail("Source-to-IR import receipt is invalid.", "SOURCE_IR_IMPORT_INVALID");
  }
  const { importDigest, ...core } = receipt;
  if (digest(core) !== importDigest) {
    fail("Source-to-IR import receipt integrity verification failed.", "SOURCE_IR_IMPORT_TAMPERED");
  }
  const { metadata, ...document } = receipt.intent;
  const normalized = normalizeWorkloadIntent(document, {
    source: metadata?.source ?? "<memory>",
  });
  if (digest(normalized) !== digest(receipt.intent)) {
    fail("Source-to-IR imported intent is not canonical.", "SOURCE_IR_IMPORT_TAMPERED");
  }
  if (receipt.guarantees?.admitted !== false ||
      receipt.guarantees?.signedHostCapabilityRequired !== true ||
      receipt.guarantees?.securityDowngrade !== false) {
    fail("Source-to-IR import receipt weakened its admission guarantees.", "SOURCE_IR_IMPORT_TAMPERED");
  }
  if (receipt.format === "dockerfile" && (
    receipt.buildEquivalence?.schema !== dockerfileOciBuildEquivalenceSchemas.verification ||
    receipt.buildEquivalence?.status !== "VERIFIED_BUILT_OCI_EQUIVALENCE" ||
    receipt.buildEquivalence?.guarantees?.completeOciGraphRehashed !== true ||
    receipt.buildEquivalence?.guarantees?.contextContentRehashed !== true ||
    receipt.buildEquivalence?.guarantees?.buildArgumentsSourceRehashed !== true ||
    receipt.buildEquivalence?.guarantees?.secretValuesExposed !== false ||
    receipt.buildEquivalence?.guarantees?.runtimeMetadataEquivalent !== true ||
    receipt.buildEquivalence?.guarantees?.sourcePreviewIsRuntimeEvidence !== false ||
    receipt.buildEquivalence?.guarantees?.runtimeExecutionVerified !== false ||
    receipt.buildPlanHandoff?.schema !== dockerfileOciBuildPlanSchemas.handoffVerification ||
    receipt.buildPlanHandoff?.status !== "VERIFIED_SOURCE_TO_BUILT_OCI_HANDOFF" ||
    receipt.buildPlanHandoff?.decision !== "NO_GO" ||
    receipt.buildPlanHandoff?.equivalenceDigest !== receipt.buildEquivalence?.equivalenceDigest ||
    receipt.buildPlanHandoff?.evidenceBoundary?.sourcePreview !== "DECLARATION_ONLY" ||
    receipt.buildPlanHandoff?.evidenceBoundary?.runtimeExecution !== "NOT_RUN" ||
    receipt.buildPlanHandoff?.guarantees?.sourcePreviewIsRuntimeEvidence !== false ||
    receipt.buildPlanHandoff?.guarantees?.runtimeExecutionVerified !== false ||
    receipt.buildEquivalence?.output?.reference !== receipt.intent.source.reference ||
    receipt.buildEquivalence?.output?.descriptor?.digest !== receipt.intent.source.digest ||
    receipt.guarantees?.verifiesBuiltOciGraph !== true || receipt.guarantees?.verifiesBuildInputReceipt !== true ||
    receipt.guarantees?.verifiesBuildPlanHandoff !== true || receipt.guarantees?.sourcePreviewIsRuntimeEvidence !== false ||
    receipt.guarantees?.runtimeExecutionVerified !== false ||
    receipt.guarantees?.rehashesBuildContextContent !== true || receipt.guarantees?.rehashesBuildArgumentSource !== true
  )) {
    fail("Dockerfile source import lacks exact built OCI equivalence.", "SOURCE_IR_IMPORT_TAMPERED");
  }
  return receipt;
}

export function compileImportedSourceWorkloadIr(receipt, { capabilityVerification } = {}) {
  verifySourceWorkloadIntentImport(receipt);
  if (capabilityVerification?.schema !== "sandbox.verified-host-capability/v1") {
    fail(
      "Source-to-IR compilation requires a verified signed host capability publication.",
      "SOURCE_IR_IMPORT_CAPABILITY_REQUIRED",
    );
  }
  const ir = compileWorkloadIntent(receipt.intent, { capabilityVerification });
  const core = {
    schema: sourceWorkloadIrImportSchemas.result,
    importDigest: receipt.importDigest,
    format: receipt.format,
    inputDigest: receipt.input.digest,
    ...(receipt.buildEquivalence ? { buildEquivalenceDigest: receipt.buildEquivalence.equivalenceDigest } : {}),
    ...(receipt.buildPlanHandoff ? {
      buildPlanDigest: receipt.buildPlanHandoff.planDigest,
      buildPlanHandoffDigest: receipt.buildPlanHandoff.verificationDigest,
    } : {}),
    admitted: ir.decision.status === "ADMITTED",
    ir,
  };
  return Object.freeze({ ...core, resultDigest: digest(core) });
}
