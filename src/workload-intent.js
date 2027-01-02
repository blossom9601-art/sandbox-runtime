// Modified 2027-01-01 for the reviewed Community source build.
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import path from "node:path";
import YAML from "yaml";
import { SandboxError, ValidationError } from "./errors.js";

export const workloadIntentVersion = "sandbox.nulltechnology.io/v1alpha1";
export const workloadIrVersion = "sandbox.nulltechnology.io/workload-ir/v1alpha1";
export const isolationBackends = Object.freeze([
  "native-process",
  "native-container",
  "wasm-component",
]);

const BACKEND_RANK = new Map(isolationBackends.map((backend, index) => [backend, index]));
const TOP_LEVEL_KEYS = new Set([
  "version",
  "workload",
  "source",
  "intent",
  "resources",
  "filesystem",
  "network",
  "identity",
  "placement",
  "lifecycle",
  "audit",
]);
const WORKLOAD_KEYS = new Set(["name", "namespace", "description"]);
const SOURCE_KEYS = new Set(["type", "reference", "digest", "signature"]);
const INTENT_KEYS = new Set([
  "trust",
  "tenancy",
  "compatibility",
  "isolation",
  "minimumIsolation",
  "allowSecurityDowngrade",
  "startupSloMs",
  "state",
  "dataClassification",
  "privileged",
  "runtimeMode",
]);
const AUDIT_KEYS = new Set([
  "flightRecorder",
  "commandTrace",
  "fileTrace",
  "networkTrace",
]);
const NAME = /^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$/;
const DIGEST = /^sha256:[a-f0-9]{64}$/;
const SOURCE_TYPES = new Set(["oci", "wasm", "native"]);
const TRUST = new Set(["trusted", "untrusted", "confidential"]);
const TENANCY = new Set(["single-tenant", "multi-tenant"]);
const COMPATIBILITY = new Set([
  "native-process",
  "full-linux",
  "wasi-preview2",
  "wasm-component",
]);
const ISOLATION = new Set([
  "auto",
  "process",
  "container",
  "hardware",
  "confidential",
]);
const MINIMUM_ISOLATION = new Set([
  "process",
  "container",
  "hardware",
  "confidential",
]);
const CLASSIFICATION = new Set([
  "public",
  "internal",
  "confidential",
  "restricted",
]);
const TRACE_LEVELS = new Set(["disabled", "metadata", "full", "required"]);

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function clone(value) {
  return structuredClone(value);
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (isObject(value)) {
    return Object.fromEntries(
      Object.keys(value)
        .sort()
        .map((key) => [key, canonical(value[key])]),
    );
  }
  return value;
}

function digest(value) {
  return `sha256:${createHash("sha256")
    .update(JSON.stringify(canonical(value)))
    .digest("hex")}`;
}

function rejectUnknown(value, allowed, field, errors) {
  if (!isObject(value)) return;
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) errors.push(`${field}.${key} is not supported.`);
  }
}

function requireObject(value, field, errors) {
  if (!isObject(value)) {
    errors.push(`${field} must be an object.`);
    return {};
  }
  return value;
}

function enumValue(value, allowed, field, fallback, errors) {
  const selected = value ?? fallback;
  if (!allowed.has(selected)) {
    errors.push(`${field} must be one of: ${[...allowed].join(", ")}.`);
  }
  return selected;
}

function boundedInteger(value, field, fallback, minimum, maximum, errors) {
  const selected = value ?? fallback;
  if (!Number.isInteger(selected) || selected < minimum || selected > maximum) {
    errors.push(`${field} must be an integer from ${minimum} through ${maximum}.`);
  }
  return selected;
}

function normalizeResources(value, errors) {
  const resources = requireObject(value, "resources", errors);
  const cpu = requireObject(resources.cpu, "resources.cpu", errors);
  const memory = requireObject(resources.memory, "resources.memory", errors);
  const pids = requireObject(resources.pids, "resources.pids", errors);
  const requestCpu = Number(cpu.request ?? 1);
  const limitCpu = Number(cpu.limit ?? requestCpu);
  if (!Number.isFinite(requestCpu) || requestCpu <= 0 || requestCpu > 256) {
    errors.push("resources.cpu.request must be greater than 0 and at most 256.");
  }
  if (!Number.isFinite(limitCpu) || limitCpu < requestCpu || limitCpu > 256) {
    errors.push("resources.cpu.limit must be at least request and at most 256.");
  }
  for (const [field, selected] of [
    ["resources.memory.request", memory.request],
    ["resources.memory.limit", memory.limit],
  ]) {
    if (typeof selected !== "string" || !/^[1-9][0-9]*(?:Mi|Gi)$/.test(selected)) {
      errors.push(`${field} must use a positive Mi or Gi quantity.`);
    }
  }
  const pidLimit = boundedInteger(pids.limit, "resources.pids.limit", 256, 16, 32768, errors);
  return {
    cpu: { request: requestCpu, limit: limitCpu },
    memory: { request: memory.request, limit: memory.limit },
    pids: { limit: pidLimit },
    gpu: { required: resources.gpu?.required === true },
  };
}

export function normalizeWorkloadIntent(input, { source = "<memory>" } = {}) {
  const errors = [];
  const document = requireObject(input, "document", errors);
  rejectUnknown(document, TOP_LEVEL_KEYS, "document", errors);
  if (document.version !== workloadIntentVersion) {
    errors.push(`version must be ${workloadIntentVersion}.`);
  }

  const workload = requireObject(document.workload, "workload", errors);
  rejectUnknown(workload, WORKLOAD_KEYS, "workload", errors);
  if (!NAME.test(workload.name ?? "")) errors.push("workload.name is invalid.");
  if (!NAME.test(workload.namespace ?? "")) errors.push("workload.namespace is invalid.");
  if (workload.description !== undefined &&
      (typeof workload.description !== "string" || workload.description.length > 1024)) {
    errors.push("workload.description must be a string no longer than 1024 characters.");
  }

  const sourceSpec = requireObject(document.source, "source", errors);
  rejectUnknown(sourceSpec, SOURCE_KEYS, "source", errors);
  const sourceType = enumValue(sourceSpec.type, SOURCE_TYPES, "source.type", "", errors);
  if (typeof sourceSpec.reference !== "string" ||
      sourceSpec.reference.length < 1 || sourceSpec.reference.length > 2048) {
    errors.push("source.reference must contain 1-2048 characters.");
  }
  if (!DIGEST.test(sourceSpec.digest ?? "")) {
    errors.push("source.digest must be an immutable sha256 digest.");
  }

  const intent = requireObject(document.intent, "intent", errors);
  rejectUnknown(intent, INTENT_KEYS, "intent", errors);
  const trust = enumValue(intent.trust, TRUST, "intent.trust", "untrusted", errors);
  const tenancy = enumValue(intent.tenancy, TENANCY, "intent.tenancy", "multi-tenant", errors);
  const compatibility = enumValue(
    intent.compatibility,
    COMPATIBILITY,
    "intent.compatibility",
    sourceType === "wasm" ? "wasm-component" : "full-linux",
    errors,
  );
  const isolation = enumValue(intent.isolation, ISOLATION, "intent.isolation", "auto", errors);
  const minimumIsolation = enumValue(
    intent.minimumIsolation,
    MINIMUM_ISOLATION,
    "intent.minimumIsolation",
    trust === "trusted" && tenancy === "single-tenant" ? "process" : "container",
    errors,
  );
  if (intent.allowSecurityDowngrade !== undefined &&
      typeof intent.allowSecurityDowngrade !== "boolean") {
    errors.push("intent.allowSecurityDowngrade must be boolean.");
  }
  if (intent.allowSecurityDowngrade === true) {
    errors.push("intent.allowSecurityDowngrade=true is prohibited; unmet isolation must fail closed.");
  }
  const startupSloMs = boundedInteger(
    intent.startupSloMs,
    "intent.startupSloMs",
    5000,
    1,
    300000,
    errors,
  );
  const dataClassification = enumValue(
    intent.dataClassification,
    CLASSIFICATION,
    "intent.dataClassification",
    "internal",
    errors,
  );
  if (intent.privileged !== undefined && typeof intent.privileged !== "boolean") {
    errors.push("intent.privileged must be boolean.");
  }

  const audit = requireObject(document.audit, "audit", errors);
  rejectUnknown(audit, AUDIT_KEYS, "audit", errors);
  const flightRecorder = enumValue(
    audit.flightRecorder,
    TRACE_LEVELS,
    "audit.flightRecorder",
    "required",
    errors,
  );
  const commandTrace = enumValue(
    audit.commandTrace,
    TRACE_LEVELS,
    "audit.commandTrace",
    "metadata",
    errors,
  );
  const fileTrace = enumValue(audit.fileTrace, TRACE_LEVELS, "audit.fileTrace", "metadata", errors);
  const networkTrace = enumValue(
    audit.networkTrace,
    TRACE_LEVELS,
    "audit.networkTrace",
    "metadata",
    errors,
  );
  if (flightRecorder !== "required") {
    errors.push("audit.flightRecorder must be required for this contract version.");
  }

  if (Object.hasOwn(intent, "runtimeMode")) {
    if (!["auto", "rootless-required", "rootful-approved"].includes(intent.runtimeMode) ||
        sourceType !== "oci" || !["auto", "container"].includes(isolation)) {
      errors.push("intent.runtimeMode requires an OCI container execution profile.");
    }
    if (!/^[1-9][0-9]{0,8}:[1-9][0-9]{0,8}$/.test(document.identity?.runAs ?? "")) {
      errors.push("identity.runAs must identify a non-root UID:GID.");
    }
  }
  const resources = normalizeResources(document.resources, errors);
  if (errors.length > 0) throw new ValidationError(errors);

  return Object.freeze({
    version: workloadIntentVersion,
    workload: Object.freeze({
      name: workload.name,
      namespace: workload.namespace,
      description: workload.description ?? "",
    }),
    source: Object.freeze({
      type: sourceType,
      reference: sourceSpec.reference,
      digest: sourceSpec.digest,
      signature: clone(sourceSpec.signature ?? { required: false, trustedKeys: [] }),
    }),
    intent: Object.freeze({
      trust,
      tenancy,
      compatibility,
      isolation,
      minimumIsolation,
      allowSecurityDowngrade: false,
      startupSloMs,
      state: clone(intent.state ?? { mode: "ephemeral" }),
      dataClassification,
      privileged: intent.privileged === true,
      ...(intent.runtimeMode ? {runtimeMode:intent.runtimeMode} : {}),
    }),
    resources: Object.freeze(resources),
    filesystem: clone(document.filesystem ?? { root: { readOnly: true }, mounts: [] }),
    network: clone(document.network ?? { defaultPolicy: "deny", ingress: [], egress: [] }),
    identity: clone(document.identity ?? { serviceAccount: null, secretLeases: [] }),
    placement: clone(document.placement ?? {}),
    lifecycle: clone(document.lifecycle ?? {}),
    audit: Object.freeze({ flightRecorder, commandTrace, fileTrace, networkTrace }),
    metadata: Object.freeze({ source }),
  });
}

export async function loadWorkloadIntent(filename) {
  const resolved = path.resolve(filename);
  let text;
  try {
    text = await readFile(resolved, "utf8");
  } catch (error) {
    throw new ValidationError([`Cannot read ${resolved}: ${error.message}`]);
  }
  let document;
  try {
    document = YAML.parse(text);
  } catch (error) {
    throw new ValidationError([`Cannot parse ${resolved}: ${error.message}`]);
  }
  return normalizeWorkloadIntent(document, { source: resolved });
}

function normalizeCapabilities(capabilities) {
  if (!Array.isArray(capabilities) || capabilities.length < 1 || capabilities.length > 32) {
    throw new SandboxError("Host capabilities must contain 1-32 backend records.", {
      code: "ISOLATION_CAPABILITIES_INVALID",
      exitCode: 2,
    });
  }
  const seen = new Set();
  return capabilities.map((item) => {
    if (!isObject(item) || !isolationBackends.includes(item.backend) || seen.has(item.backend) ||
        typeof item.available !== "boolean" || !Array.isArray(item.features) ||
        item.features.some((feature) => typeof feature !== "string" || !/^[a-z0-9][a-z0-9._-]{0,63}$/.test(feature))) {
      throw new SandboxError("A host capability record is malformed or duplicated.", {
        code: "ISOLATION_CAPABILITIES_INVALID",
        exitCode: 2,
      });
    }
    seen.add(item.backend);
    return Object.freeze({
      backend: item.backend,
      available: item.available,
      features: Object.freeze([...new Set(item.features)].sort()),
      reason: item.reason ?? null,
    });
  });
}

function requestedBackend(intent) {
  if (intent.intent.trust === "confidential" ||
      [intent.intent.isolation, intent.intent.minimumIsolation].some(
        mode => mode === "hardware" || mode === "confidential")) return null;
  if (intent.intent.isolation === "process") return "native-process";
  if (intent.intent.isolation === "container") return "native-container";
  if (intent.source.type === "wasm" &&
      ["wasi-preview2", "wasm-component"].includes(intent.intent.compatibility)) {
    return "wasm-component";
  }
  if (intent.source.type === "native" && intent.intent.trust === "trusted" &&
      intent.intent.tenancy === "single-tenant" &&
      intent.intent.minimumIsolation === "process") return "native-process";
  return "native-container";
}

function backendCompatible(intent, backend) {
  const compatible = {
    oci: new Set(["native-container"]),
    wasm: new Set(["wasm-component"]),
    native: new Set(["native-process", "native-container"]),
  };
  return compatible[intent.source.type].has(backend);
}

function requiredFeatures(intent, backend) {
  const backendFeatures = {
    "native-process": ["no-new-privileges", "process-monitor"],
    "native-container": [
      "cgroup-v2",
      "process-monitor",
      "rootfs-mount",
      "seccomp",
      "user-namespace",
    ],
    "wasm-component": ["epoch-interruption", "fuel", "wasi-preview2"],
  };
  const features = new Set(backendFeatures[backend]);
  if (intent.intent.runtimeMode) {
    features.add(intent.intent.runtimeMode === "rootful-approved" ? "rootful-approval-v1" : "rootless-service-v1");
  }
  features.add("flight-recorder");
  if ((intent.network.defaultPolicy ?? "deny") === "deny") features.add("default-deny-network");
  if (intent.intent.state?.checkpoint === "required") features.add("checkpoint");
  return [...features].sort();
}

function candidatesFor(intent, requested) {
  const requestedRank = BACKEND_RANK.get(requested);
  return isolationBackends.filter(
    (backend) => BACKEND_RANK.get(backend) >= requestedRank && backendCompatible(intent, backend),
  );
}

export function workloadIntentDigest(input) {
  const intent = input?.version === workloadIntentVersion && input.metadata
    ? input
    : normalizeWorkloadIntent(input);
  return digest({ ...intent, metadata: undefined });
}

export function compileWorkloadIntent(input, { capabilities, capabilityVerification = null } = {}) {
  const intent = input?.version === workloadIntentVersion && input.metadata
    ? input
    : normalizeWorkloadIntent(input);
  const hostCapabilities = normalizeCapabilities(
    capabilityVerification?.schema === "sandbox.verified-host-capability/v1"
      ? capabilityVerification.capabilities
      : capabilities,
  );
  const requested = requestedBackend(intent);
  const trace = [];
  let selected = null;
  let selectedFeatures = [];

  if (!BACKEND_RANK.has(requested)) {
    trace.push(Object.freeze({ backend: null, result: "DENY",
      reason: "no supported backend provides hardware or confidential isolation" }));
  } else if (intent.intent.privileged) {
    trace.push(Object.freeze({
      backend: null,
      result: "DENY",
      reason: "privileged workloads require a separately verified policy decision",
    }));
  } else {
    for (const backend of candidatesFor(intent, requested)) {
      const capability = hostCapabilities.find((item) => item.backend === backend);
      const required = requiredFeatures(intent, backend);
      const missing = capability
        ? required.filter((feature) => !capability.features.includes(feature))
        : required;
      const result = capability?.available === true && missing.length === 0
        ? "SELECT"
        : "REJECT";
      trace.push(Object.freeze({
        backend,
        result,
        reason: !capability
          ? "capability was not reported"
          : capability.available !== true
            ? capability.reason ?? "backend is unavailable"
            : missing.length > 0
              ? `missing features: ${missing.join(", ")}`
              : "all required features are available",
        requiredFeatures: Object.freeze(required),
      }));
      if (result === "SELECT") {
        selected = backend;
        selectedFeatures = required;
        break;
      }
    }
  }

  const intentDigest = workloadIntentDigest(intent);
  const decision = Object.freeze({
    status: selected ? "ADMITTED" : "DENIED",
    requestedBackend: requested,
    selectedBackend: selected,
    securityDowngrade: false,
    trace: Object.freeze(trace),
    blockers: Object.freeze(selected ? [] : [
      intent.intent.privileged
        ? "PRIVILEGED_POLICY_REQUIRED"
        : "NO_BACKEND_SATISFIES_MINIMUM_ISOLATION",
    ]),
  });
  const core = {
    schema: workloadIrVersion,
    intentDigest,
    workload: intent.workload,
    source: intent.source,
    hostCapability: capabilityVerification === null
      ? null
      : clone(capabilityVerification),
    effective: {
      backend: selected,
      ...(intent.intent.runtimeMode ? {runtimeMode:intent.intent.runtimeMode,
        selectedMode:selected ? intent.intent.runtimeMode === "rootful-approved" ? "rootful" : "rootless" : null} : {}),
      requiredFeatures: Object.freeze(selectedFeatures),
      resources: intent.resources,
      filesystem: intent.filesystem,
      network: intent.network,
      identity: intent.identity,
      lifecycle: intent.lifecycle,
      audit: intent.audit,
    },
    decision,
  };
  return Object.freeze({ ...core, irDigest: digest(core) });
}

export function explainWorkloadDecision(ir) {
  if (!isObject(ir) || ir.schema !== workloadIrVersion || !isObject(ir.decision)) {
    throw new SandboxError("Workload IR is invalid or unsupported.", {
      code: "WORKLOAD_IR_INVALID",
      exitCode: 2,
    });
  }
  return Object.freeze({
    schema: "sandbox.isolation-explanation/v1",
    status: ir.decision.status,
    workload: `${ir.workload.namespace}/${ir.workload.name}`,
    requestedBackend: ir.decision.requestedBackend,
    selectedBackend: ir.decision.selectedBackend,
    securityDowngrade: false,
    blockers: ir.decision.blockers,
    trace: ir.decision.trace,
    intentDigest: ir.intentDigest,
    irDigest: ir.irDigest,
    hostCapability: ir.hostCapability === null ? null : Object.freeze({
      publicationId: ir.hostCapability?.publicationId ?? null,
      issuer: ir.hostCapability?.issuer ?? null,
      keyId: ir.hostCapability?.keyId ?? null,
      expiresAt: ir.hostCapability?.expiresAt ?? null,
      candidate: ir.hostCapability?.candidate ?? null,
      publicationDigest: ir.hostCapability?.publicationDigest ?? null,
      trustPolicyDigest: ir.hostCapability?.trustPolicyDigest ?? null,
    }),
  });
}
