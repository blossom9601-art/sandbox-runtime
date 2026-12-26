import { lstat, readdir, realpath } from "node:fs/promises";
import path from "node:path";
import { SandboxError } from "./errors.js";
import {
  dockerfileOciBuildDigest,
  dockerfileOciBuildEquivalenceSchemas,
  rehashDockerfileBuildArguments,
  rehashDockerfileBuildContext,
} from "./dockerfile-oci-build-equivalence.js";
import { loadDockerfileWorkloadIrPreview } from "./dockerfile-workload-ir-preview.js";

export const dockerfileOciBuildPlanSchemas = Object.freeze({
  request: "sandbox.dockerfile-oci-build-plan-request/v1",
  plan: "sandbox.dockerfile-oci-build-execution-plan/v1",
  handoffVerification: "sandbox.dockerfile-oci-build-plan-handoff-verification/v1",
});

const IDENTIFIER = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/u;
const VERSION = /^\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?$/u;
const REPOSITORY = /^(?!.*:\/\/)(?!.*[\s@])(?=.{1,1901}$)[A-Za-z0-9][A-Za-z0-9._/:+-]*$/u;
const SECRET_FIELD = /(?:password|passwd|private.?key|secret|token|credential|cookie|authorization)/iu;
const REQUIRED_CAPABILITIES = Object.freeze([
  "build-arguments-sha256-v1",
  "context-sha256-manifest-v1",
  "network-disabled",
  "oci-layout-v1",
  "reproducible-output",
  "signed-receipt-v1",
]);
const REQUIRED_RECEIPT_BINDINGS = Object.freeze([
  "dockerfile.digest",
  "dockerfile.size",
  "contextDigest",
  "buildArgumentsDigest",
  "builder.id",
  "builder.version",
  "output.reference",
  "output.descriptor",
  "output.platform",
  "secretsUsed=false",
]);
const PLAN_EXTERNAL_GATES = Object.freeze([
  "builderExecution",
  "signedReceipt",
  "ociGraphVerification",
  "registryPublication",
  "runtimeExecution",
  "cleanHostAcceptance",
]);
const PLAN_GUARANTEES = Object.freeze({
  exactSourceContentBound: true,
  exactContextContentBound: true,
  exactBuildArgumentsBound: true,
  buildArgumentValuesEmitted: false,
  emptyOutputDestinationVerified: true,
  executesBuild: false,
  invokesBuilder: false,
  signsReceipt: false,
  pullsImages: false,
  opensNetwork: false,
  startsRuntime: false,
  admitted: false,
  securityDowngrade: false,
});
const DIGEST = /^sha256:[a-f0-9]{64}$/u;
const REFERENCE = /^(?!.*:\/\/)(?!.*\s)(?<repository>[A-Za-z0-9][A-Za-z0-9._/:+-]{0,1900})@(?<digest>sha256:[a-f0-9]{64})$/u;

function fail(message, code = "DOCKERFILE_OCI_BUILD_PLAN_INVALID", details = undefined) {
  throw new SandboxError(message, { code, exitCode: 3, details });
}

function object(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function exact(value, required, label) {
  if (!object(value)) fail(`${label} must be an object.`);
  const allowed = new Set(required);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) fail(`${label}.${SECRET_FIELD.test(key) ? "<secret-shaped-field>" : key} is not supported.`);
  }
  for (const key of required) if (!(key in value)) fail(`${label}.${key} is required.`);
}

function rejectSecrets(value, location = "buildPlan", depth = 0, count = { value: 0 }) {
  count.value += 1;
  if (depth > 64 || count.value > 32768) fail(`${location} exceeds JSON bounds.`, "DOCKERFILE_OCI_BUILD_PLAN_BOUNDS_EXCEEDED");
  if (Array.isArray(value)) {
    value.forEach((item, index) => rejectSecrets(item, `${location}.${index}`, depth + 1, count));
    return;
  }
  if (!object(value)) return;
  for (const [key, item] of Object.entries(value)) {
    if (SECRET_FIELD.test(key)) fail(`${location} contains a secret-shaped field.`, "DOCKERFILE_OCI_BUILD_PLAN_SECRET_REJECTED");
    rejectSecrets(item, `${location}.${key}`, depth + 1, count);
  }
}

function equal(left, right) {
  return JSON.stringify(left) === JSON.stringify(right);
}

function normalizePlanDocument(value) {
  rejectSecrets(value);
  exact(value, ["schema", "status", "decision", "inputs", "builder", "builderCapabilityDigest", "output", "receiptExpectations", "externalGates", "guarantees", "planDigest"], "buildPlan");
  exact(value.inputs, ["dockerfile", "context", "buildArguments"], "buildPlan.inputs");
  exact(value.inputs.dockerfile, ["digest", "size", "previewDigest", "canonicalModelDigest"], "buildPlan.inputs.dockerfile");
  exact(value.inputs.context, ["schema", "fileCount", "totalBytes", "digest"], "buildPlan.inputs.context");
  exact(value.inputs.buildArguments, ["schema", "argumentCount", "digest"], "buildPlan.inputs.buildArguments");
  exact(value.builder, ["id", "version", "network", "reproducible", "capabilities"], "buildPlan.builder");
  exact(value.output, ["ociLayoutPath", "repository", "platform", "expectedManifestMediaType"], "buildPlan.output");
  exact(value.receiptExpectations, ["schema", "audience", "issuer", "keyId", "algorithm", "maxValiditySeconds", "expectedReferenceForm", "requiredBindings"], "buildPlan.receiptExpectations");
  exact(value.externalGates, PLAN_EXTERNAL_GATES, "buildPlan.externalGates");
  exact(value.guarantees, Object.keys(PLAN_GUARANTEES), "buildPlan.guarantees");
  const { planDigest, ...core } = value;
  if (value.schema !== dockerfileOciBuildPlanSchemas.plan || value.status !== "PLANNED_NOT_EXECUTED" || value.decision !== "NO_GO" ||
      !DIGEST.test(planDigest ?? "") || dockerfileOciBuildDigest(core) !== planDigest ||
      value.inputs.context.schema !== "sandbox.dockerfile-build-context-manifest/v1" ||
      value.inputs.buildArguments.schema !== "sandbox.dockerfile-build-arguments/v1" ||
      ![value.inputs.dockerfile.digest, value.inputs.dockerfile.previewDigest, value.inputs.dockerfile.canonicalModelDigest,
        value.inputs.context.digest, value.inputs.buildArguments.digest, value.builderCapabilityDigest].every((item) => DIGEST.test(item ?? "")) ||
      !Number.isSafeInteger(value.inputs.dockerfile.size) || value.inputs.dockerfile.size < 1 || value.inputs.dockerfile.size > 1024 * 1024 ||
      !Number.isSafeInteger(value.inputs.context.fileCount) || value.inputs.context.fileCount < 0 || value.inputs.context.fileCount > 2048 ||
      !Number.isSafeInteger(value.inputs.context.totalBytes) || value.inputs.context.totalBytes < 0 || value.inputs.context.totalBytes > 64 * 1024 * 1024 ||
      !Number.isSafeInteger(value.inputs.buildArguments.argumentCount) || value.inputs.buildArguments.argumentCount < 0 || value.inputs.buildArguments.argumentCount > 128) {
    fail("Dockerfile OCI build plan identity or digest is invalid.", "DOCKERFILE_OCI_BUILD_PLAN_TAMPERED");
  }
  const request = normalizeRequest({
    schema: dockerfileOciBuildPlanSchemas.request,
    builder: value.builder,
    output: { ociLayoutPath: value.output.ociLayoutPath, repository: value.output.repository, platform: value.output.platform },
    receipt: {
      issuer: value.receiptExpectations.issuer,
      keyId: value.receiptExpectations.keyId,
      algorithm: value.receiptExpectations.algorithm,
      maxValiditySeconds: value.receiptExpectations.maxValiditySeconds,
    },
  });
  if (value.output.expectedManifestMediaType !== "application/vnd.oci.image.manifest.v1+json" ||
      value.receiptExpectations.schema !== dockerfileOciBuildEquivalenceSchemas.receipt ||
      value.receiptExpectations.audience !== "sandbox.dockerfile-oci-build-equivalence" ||
      value.receiptExpectations.expectedReferenceForm !== `${request.output.repository}@sha256:<64-lowercase-hex>` ||
      !equal(value.receiptExpectations.requiredBindings, REQUIRED_RECEIPT_BINDINGS) ||
      PLAN_EXTERNAL_GATES.some((gate) => value.externalGates[gate] !== "NOT_RUN") ||
      Object.entries(PLAN_GUARANTEES).some(([key, expected]) => value.guarantees[key] !== expected) ||
      dockerfileOciBuildDigest({ schema: "sandbox.dockerfile-oci-builder-capabilities/v1", builder: request.builder }) !== value.builderCapabilityDigest) {
    fail("Dockerfile OCI build plan weakened its closed execution boundary.", "DOCKERFILE_OCI_BUILD_PLAN_TAMPERED");
  }
  return Object.freeze(structuredClone(value));
}

function normalizePlatform(value) {
  exact(value, ["os", "architecture"], "builderRequest.output.platform");
  if (value.os !== "linux" || !["amd64", "arm64"].includes(value.architecture)) {
    fail("Builder output platform must be linux/amd64 or linux/arm64.");
  }
  return Object.freeze({ os: value.os, architecture: value.architecture });
}

function comparable(value) {
  const resolved = path.resolve(value);
  return process.platform === "win32" ? resolved.toLowerCase() : resolved;
}

function containsPath(parent, candidate) {
  const relative = path.relative(parent, candidate);
  return relative === "" || (relative !== ".." && !relative.startsWith(`..${path.sep}`) && !path.isAbsolute(relative));
}

async function normalizeEmptyOciDestination(value, contextDirectory) {
  if (typeof value !== "string" || !path.isAbsolute(value) || value.includes("\0") || value.replaceAll("/", "\\").split("\\").includes("..")) {
    fail("OCI layout destination must be an absolute traversal-free path.", "DOCKERFILE_OCI_BUILD_PLAN_OUTPUT_UNSAFE");
  }
  const resolved = path.resolve(value);
  const name = path.basename(resolved);
  if (name.startsWith(".") || SECRET_FIELD.test(name)) {
    fail("OCI layout destination must not be hidden or secret-shaped.", "DOCKERFILE_OCI_BUILD_PLAN_OUTPUT_UNSAFE");
  }
  let info;
  try { info = await lstat(resolved); } catch {
    fail("OCI layout destination must already exist as an empty directory.", "DOCKERFILE_OCI_BUILD_PLAN_OUTPUT_UNSAFE");
  }
  if (!info.isDirectory() || info.isSymbolicLink() || comparable(await realpath(resolved)) !== comparable(resolved)) {
    fail("OCI layout destination must be a real non-link directory.", "DOCKERFILE_OCI_BUILD_PLAN_OUTPUT_UNSAFE");
  }
  const context = path.resolve(contextDirectory);
  if (containsPath(context, resolved) || containsPath(resolved, context)) {
    fail("OCI layout destination and build context must not overlap.", "DOCKERFILE_OCI_BUILD_PLAN_OUTPUT_UNSAFE");
  }
  const before = await lstat(resolved);
  const children = await readdir(resolved);
  const after = await lstat(resolved);
  if (after.mtimeMs !== before.mtimeMs) {
    fail("OCI layout destination changed while checking emptiness.", "DOCKERFILE_OCI_BUILD_PLAN_OUTPUT_UNSAFE");
  }
  if (children.length !== 0) {
    fail("OCI layout destination must be empty before external builder execution.", "DOCKERFILE_OCI_BUILD_PLAN_OUTPUT_NOT_EMPTY");
  }
  return resolved;
}

function normalizeRequest(value) {
  exact(value, ["schema", "builder", "output", "receipt"], "builderRequest");
  exact(value.builder, ["id", "version", "network", "reproducible", "capabilities"], "builderRequest.builder");
  exact(value.output, ["ociLayoutPath", "repository", "platform"], "builderRequest.output");
  exact(value.receipt, ["issuer", "keyId", "algorithm", "maxValiditySeconds"], "builderRequest.receipt");
  const builder = value.builder;
  const receipt = value.receipt;
  if (value.schema !== dockerfileOciBuildPlanSchemas.request || !IDENTIFIER.test(builder.id ?? "") ||
      !VERSION.test(builder.version ?? "") || builder.network !== "disabled" || builder.reproducible !== true ||
      !Array.isArray(builder.capabilities) || builder.capabilities.length !== REQUIRED_CAPABILITIES.length ||
      new Set(builder.capabilities).size !== builder.capabilities.length ||
      [...builder.capabilities].sort().some((item, index) => item !== REQUIRED_CAPABILITIES[index])) {
    fail("Builder identity and capabilities do not satisfy the closed offline build contract.");
  }
  if (!REPOSITORY.test(value.output.repository ?? "") || !IDENTIFIER.test(receipt.issuer ?? "") ||
      !IDENTIFIER.test(receipt.keyId ?? "") || receipt.algorithm !== "Ed25519" ||
      !Number.isSafeInteger(receipt.maxValiditySeconds) || receipt.maxValiditySeconds < 60 || receipt.maxValiditySeconds > 86400) {
    fail("Builder output or receipt expectations are invalid.");
  }
  return {
    builder: Object.freeze({
      id: builder.id,
      version: builder.version,
      network: "disabled",
      reproducible: true,
      capabilities: REQUIRED_CAPABILITIES,
    }),
    output: Object.freeze({
      ociLayoutPath: value.output.ociLayoutPath,
      repository: value.output.repository,
      platform: normalizePlatform(value.output.platform),
    }),
    receipt: Object.freeze({
      issuer: receipt.issuer,
      keyId: receipt.keyId,
      algorithm: "Ed25519",
      maxValiditySeconds: receipt.maxValiditySeconds,
    }),
  };
}

export async function createDockerfileOciBuildExecutionPlan({
  dockerfileSource,
  buildContext,
  buildArgumentsSource,
  builderRequest,
} = {}) {
  const dockerfilePreview = await loadDockerfileWorkloadIrPreview(dockerfileSource);
  if (!object(dockerfilePreview) || dockerfilePreview.schema !== "sandbox.dockerfile-workload-ir-preview/v1" ||
      dockerfilePreview.sourceEquivalence?.status !== "VERIFIED_DECLARATIVE_SUBSET" ||
      dockerfilePreview.guarantees?.claimsOciBuildArtifactEquivalence !== false) {
    fail("A verified strict Dockerfile preview is required.", "DOCKERFILE_OCI_BUILD_PLAN_PREVIEW_INVALID");
  }
  const request = normalizeRequest(builderRequest);
  const [context, buildArguments, ociLayoutPath] = await Promise.all([
    rehashDockerfileBuildContext(buildContext),
    rehashDockerfileBuildArguments(buildArgumentsSource),
    normalizeEmptyOciDestination(request.output.ociLayoutPath, buildContext),
  ]);
  const core = {
    schema: dockerfileOciBuildPlanSchemas.plan,
    status: "PLANNED_NOT_EXECUTED",
    decision: "NO_GO",
    inputs: {
      dockerfile: Object.freeze({
        digest: dockerfilePreview.input.digest,
        size: dockerfilePreview.input.sizeBytes,
        previewDigest: dockerfilePreview.previewDigest,
        canonicalModelDigest: dockerfilePreview.workload.canonicalModelDigest,
      }),
      context,
      buildArguments,
    },
    builder: request.builder,
    builderCapabilityDigest: dockerfileOciBuildDigest({
      schema: "sandbox.dockerfile-oci-builder-capabilities/v1",
      builder: request.builder,
    }),
    output: Object.freeze({
      ociLayoutPath,
      repository: request.output.repository,
      platform: request.output.platform,
      expectedManifestMediaType: "application/vnd.oci.image.manifest.v1+json",
    }),
    receiptExpectations: Object.freeze({
      schema: dockerfileOciBuildEquivalenceSchemas.receipt,
      audience: "sandbox.dockerfile-oci-build-equivalence",
      issuer: request.receipt.issuer,
      keyId: request.receipt.keyId,
      algorithm: request.receipt.algorithm,
      maxValiditySeconds: request.receipt.maxValiditySeconds,
      expectedReferenceForm: `${request.output.repository}@sha256:<64-lowercase-hex>`,
      requiredBindings: Object.freeze([
        ...REQUIRED_RECEIPT_BINDINGS,
      ]),
    }),
    externalGates: Object.freeze({
      builderExecution: "NOT_RUN",
      signedReceipt: "NOT_RUN",
      ociGraphVerification: "NOT_RUN",
      registryPublication: "NOT_RUN",
      runtimeExecution: "NOT_RUN",
      cleanHostAcceptance: "NOT_RUN",
    }),
    guarantees: Object.freeze({
      exactSourceContentBound: true,
      exactContextContentBound: true,
      exactBuildArgumentsBound: true,
      buildArgumentValuesEmitted: false,
      emptyOutputDestinationVerified: true,
      executesBuild: false,
      invokesBuilder: false,
      signsReceipt: false,
      pullsImages: false,
      opensNetwork: false,
      startsRuntime: false,
      admitted: false,
      securityDowngrade: false,
    }),
  };
  return Object.freeze({ ...core, planDigest: dockerfileOciBuildDigest(core) });
}

export async function verifyDockerfileOciBuildPlanHandoff({ buildPlan, buildEquivalence, ociLayout } = {}) {
  const plan = normalizePlanDocument(buildPlan);
  if (!object(buildEquivalence) || buildEquivalence.schema !== dockerfileOciBuildEquivalenceSchemas.verification ||
      buildEquivalence.status !== "VERIFIED_BUILT_OCI_EQUIVALENCE" || !DIGEST.test(buildEquivalence.equivalenceDigest ?? "")) {
    fail("Verified Dockerfile OCI build equivalence is required.", "DOCKERFILE_OCI_BUILD_PLAN_EQUIVALENCE_REQUIRED");
  }
  const { equivalenceDigest, ...equivalenceCore } = buildEquivalence;
  if (dockerfileOciBuildDigest(equivalenceCore) !== equivalenceDigest) {
    fail("Dockerfile OCI build equivalence digest is invalid.", "DOCKERFILE_OCI_BUILD_PLAN_EQUIVALENCE_TAMPERED");
  }
  if (typeof ociLayout !== "string" || !path.isAbsolute(ociLayout) || ociLayout.includes("\0") ||
      ociLayout.replaceAll("/", "\\").split("\\").includes("..") || comparable(ociLayout) !== comparable(plan.output.ociLayoutPath)) {
    fail("OCI layout does not match the exact build-plan destination.", "DOCKERFILE_OCI_BUILD_PLAN_OUTPUT_MISMATCH");
  }
  let layoutInfo;
  try { layoutInfo = await lstat(ociLayout); } catch {
    fail("OCI layout is unavailable for build-plan handoff verification.", "DOCKERFILE_OCI_BUILD_PLAN_OUTPUT_UNSAFE");
  }
  if (!layoutInfo.isDirectory() || layoutInfo.isSymbolicLink() || comparable(await realpath(ociLayout)) !== comparable(ociLayout)) {
    fail("OCI layout must remain a real non-link directory.", "DOCKERFILE_OCI_BUILD_PLAN_OUTPUT_UNSAFE");
  }
  const reference = REFERENCE.exec(buildEquivalence.output?.reference ?? "");
  const receiptValiditySeconds = (Date.parse(buildEquivalence.build?.receiptExpiresAt) - Date.parse(buildEquivalence.build?.receiptIssuedAt)) / 1000;
  const expectedDockerfile = {
    digest: buildEquivalence.dockerfile?.inputDigest,
    size: buildEquivalence.dockerfile?.inputSize,
    previewDigest: buildEquivalence.dockerfile?.previewDigest,
    canonicalModelDigest: buildEquivalence.dockerfile?.canonicalModelDigest,
  };
  if (!reference || !Number.isFinite(receiptValiditySeconds) || receiptValiditySeconds <= 0 ||
      receiptValiditySeconds > plan.receiptExpectations.maxValiditySeconds ||
      !equal(plan.inputs.dockerfile, expectedDockerfile) ||
      !equal(plan.inputs.context, buildEquivalence.build?.context) ||
      !equal(plan.inputs.buildArguments, buildEquivalence.build?.buildArguments) ||
      !equal({ id: plan.builder.id, version: plan.builder.version, network: plan.builder.network, reproducible: plan.builder.reproducible }, buildEquivalence.build?.builder) ||
      plan.receiptExpectations.issuer !== buildEquivalence.build?.receiptIssuer ||
      plan.receiptExpectations.keyId !== buildEquivalence.build?.receiptKeyId ||
      reference.groups.repository !== plan.output.repository || reference.groups.digest !== buildEquivalence.output?.descriptor?.digest ||
      !equal(plan.output.platform, buildEquivalence.output?.platform) ||
      plan.output.expectedManifestMediaType !== buildEquivalence.output?.descriptor?.mediaType) {
    fail("Signed build receipt or OCI equivalence does not match the exact execution plan.", "DOCKERFILE_OCI_BUILD_PLAN_HANDOFF_MISMATCH");
  }
  const core = {
    schema: dockerfileOciBuildPlanSchemas.handoffVerification,
    status: "VERIFIED_SOURCE_TO_BUILT_OCI_HANDOFF",
    decision: "NO_GO",
    planDigest: plan.planDigest,
    builderCapabilityDigest: plan.builderCapabilityDigest,
    buildReceiptDigest: buildEquivalence.build.receiptDigest,
    equivalenceDigest,
    output: {
      reference: buildEquivalence.output.reference,
      descriptor: structuredClone(buildEquivalence.output.descriptor),
      graphDigest: buildEquivalence.output.graphDigest,
      platform: structuredClone(buildEquivalence.output.platform),
    },
    evidenceBoundary: {
      sourcePreview: "DECLARATION_ONLY",
      ownerReceipt: "SIGNATURE_VERIFIED",
      ociGraph: "LOCAL_BYTES_REHASHED",
      builderExecution: "OWNER_RECEIPT_ONLY",
      registryPublication: "NOT_RUN",
      runtimeExecution: "NOT_RUN",
      supportedHostContainment: "NOT_RUN",
      cleanHostAcceptance: "NOT_RUN",
      promotion: "NO_GO",
    },
    guarantees: {
      exactPlanDigestVerified: true,
      exactSourceBindingsVerified: true,
      exactBuilderIdentityVerified: true,
      exactReceiptExpectationsVerified: true,
      exactOciDestinationVerified: true,
      buildArgumentValuesEmitted: false,
      sourcePreviewIsRuntimeEvidence: false,
      runtimeExecutionVerified: false,
      registryPublicationVerified: false,
      admitted: false,
      securityDowngrade: false,
    },
  };
  return Object.freeze({ ...core, verificationDigest: dockerfileOciBuildDigest(core) });
}
