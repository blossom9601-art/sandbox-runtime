import { createHash } from "node:crypto";
import path from "node:path";
import YAML from "yaml";
import {
  decodeCompatibilitySourceUtf8,
  readBoundedCompatibilitySourceFile,
} from "./compatibility-source-report.js";
import { ValidationError } from "./errors.js";

export const kubernetesWorkloadIrPreviewSchemas = Object.freeze({
  document: "sandbox.kubernetes-workload-ir-preview/v1",
  workload: "sandbox.workload-ir-preview/v1",
  subset: "sandbox.kubernetes-supported-subset/v1",
  target: "sandbox.nulltechnology.io/workload-ir/v1alpha1",
});

const DOCUMENT_KEYS = new Set(["apiVersion", "kind", "metadata", "spec"]);
const METADATA_KEYS = new Set(["labels", "name", "namespace"]);
const DEPLOYMENT_SPEC_KEYS = new Set(["replicas", "selector", "template"]);
const SELECTOR_KEYS = new Set(["matchLabels"]);
const TEMPLATE_KEYS = new Set(["metadata", "spec"]);
const TEMPLATE_METADATA_KEYS = new Set(["labels"]);
const POD_SPEC_KEYS = new Set([
  "automountServiceAccountToken",
  "containers",
  "enableServiceLinks",
  "hostIPC",
  "hostNetwork",
  "hostPID",
  "restartPolicy",
  "securityContext",
]);
const POD_SECURITY_KEYS = new Set(["runAsNonRoot", "seccompProfile"]);
const SECCOMP_KEYS = new Set(["localhostProfile", "type"]);
const CONTAINER_KEYS = new Set([
  "args",
  "command",
  "image",
  "name",
  "resources",
  "securityContext",
  "workingDir",
]);
const CONTAINER_SECURITY_KEYS = new Set([
  "allowPrivilegeEscalation",
  "capabilities",
  "privileged",
  "readOnlyRootFilesystem",
  "runAsNonRoot",
  "runAsUser",
]);
const CAPABILITIES_KEYS = new Set(["drop"]);
const RESOURCES_KEYS = new Set(["limits", "requests"]);
const RESOURCE_VALUE_KEYS = new Set(["cpu", "memory"]);
const DNS_LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/u;
const CONTAINER_NAME = DNS_LABEL;
const IMAGE = /^(?!.*:\/\/)(?!.*\$)(?!.*\s)(?![^/@]+:[^/@]+@)[a-zA-Z0-9][a-zA-Z0-9._/:+-]{0,1900}@sha256:[a-f0-9]{64}$/u;
const LABEL_NAME = /^(?:[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?)?$/u;
const LABEL_KEY = /^(?:(?:[a-z0-9](?:[a-z0-9.-]{0,251}[a-z0-9])?)\/)?[A-Za-z0-9](?:[A-Za-z0-9_.-]{0,61}[A-Za-z0-9])?$/u;
const CPU = /^(?:[1-9][0-9]{0,4}m|[1-9][0-9]{0,1})$/u;
const MEMORY = /^(?:[1-9][0-9]{0,5})(?:Mi|Gi)$/u;
const SECRET_KEY = /(?:^|[_-])(?:password|passwd|secret|token|credential|private[_-]?key|api[_-]?key|authorization|cookie)(?:[_-]|$)/iu;
const SECRET_VALUE = /(?:-----BEGIN [A-Z ]*PRIVATE KEY-----|\bBearer\s+[A-Za-z0-9._~+/-]+=*|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b|[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@|\$\{[^}]*?(?:password|passwd|secret|token|credential|private[_-]?key|api[_-]?key)[^}]*\})/iu;
const SHELLS = new Set([
  "ash", "bash", "cmd", "cmd.exe", "dash", "fish", "ksh", "powershell",
  "powershell.exe", "pwsh", "sh", "zsh",
]);
const EXECUTION_WRAPPERS = new Set(["busybox", "doas", "env", "nohup", "setsid", "su", "sudo"]);
const MAXIMUM_DOCUMENTS = 32;
const MAXIMUM_ARGUMENTS = 128;
const MAXIMUM_ARGUMENT_BYTES = 4096;
const MAXIMUM_YAML_NODES = 8192;
const MAXIMUM_YAML_DEPTH = 32;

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

function sha256Bytes(value) {
  return `sha256:${createHash("sha256").update(value).digest("hex")}`;
}

function digest(value) {
  return sha256Bytes(JSON.stringify(canonical(value)));
}

function rejectUnknown(value, allowed, field, errors) {
  if (!isObject(value)) return;
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) {
      errors.push(`${field}.${SECRET_KEY.test(key) ? "<secret-shaped-key>" : key} is not supported.`);
    }
  }
}

function inspectSecretShape(value, field, errors) {
  if (Array.isArray(value)) {
    value.forEach((item, index) => inspectSecretShape(item, `${field}[${index}]`, errors));
    return;
  }
  if (isObject(value)) {
    for (const [key, item] of Object.entries(value)) {
      if (SECRET_KEY.test(key)) {
        errors.push(`A secret-shaped key is prohibited at ${field}.`);
        continue;
      }
      inspectSecretShape(item, `${field}.${key}`, errors);
    }
    return;
  }
  if (typeof value === "string" && SECRET_VALUE.test(value)) {
    errors.push(`${field} contains a secret-shaped value and is prohibited.`);
  }
}

function parseKubernetesYaml(text) {
  if (typeof text !== "string") throw new ValidationError(["Kubernetes source must be text."]);
  if (/\u0000|[\u0001-\u0008\u000B\u000C\u000E-\u001F\u007F]/u.test(text)) {
    throw new ValidationError(["Kubernetes source contains prohibited control characters."]);
  }
  const documents = YAML.parseAllDocuments(text, {
    maxAliasCount: 0,
    prettyErrors: false,
    uniqueKeys: true,
  });
  if (documents.length < 1 || documents.length > MAXIMUM_DOCUMENTS) {
    throw new ValidationError([`Kubernetes source must contain 1-${MAXIMUM_DOCUMENTS} YAML documents.`]);
  }
  const errors = [];
  let yamlNodeCount = 0;
  let yamlTooDeep = false;
  let hasAnchorOrAlias = false;
  for (const document of documents) {
    errors.push(...document.errors.map((error) => `Kubernetes YAML is invalid: ${error.message}`));
    errors.push(...document.warnings.map((warning) => `Kubernetes YAML is unsupported: ${warning.message}`));
    YAML.visit(document, {
      Node(_key, node, visitPath) {
        yamlNodeCount += 1;
        if (visitPath.length > MAXIMUM_YAML_DEPTH) yamlTooDeep = true;
        if (YAML.isAlias(node) || node?.anchor) hasAnchorOrAlias = true;
      },
    });
  }
  if (hasAnchorOrAlias) errors.push("Kubernetes anchors and aliases are prohibited.");
  if (yamlNodeCount > MAXIMUM_YAML_NODES || yamlTooDeep) {
    errors.push(`Kubernetes YAML cannot exceed ${MAXIMUM_YAML_NODES} nodes or depth ${MAXIMUM_YAML_DEPTH}.`);
  }
  if (errors.length > 0) throw new ValidationError([...new Set(errors)].sort());
  return documents.map((document) => document.toJS({ maxAliasCount: 0 }));
}

function boundedExecArray(value, field, errors) {
  if (value === undefined) return null;
  if (!Array.isArray(value) || value.length < 1 || value.length > MAXIMUM_ARGUMENTS ||
      value.some((item) => typeof item !== "string" || item.length < 1 ||
        Buffer.byteLength(item, "utf8") > MAXIMUM_ARGUMENT_BYTES ||
        /[\u0000-\u001F\u007F]/u.test(item))) {
    errors.push(`${field} must be a bounded non-empty string array; scalar and shell form are prohibited.`);
    return null;
  }
  return [...value];
}

function rejectShell(command, args, field, errors) {
  if (!command) return;
  const executable = path.posix.basename(command[0]).toLowerCase();
  const followingExecutables = [...command.slice(1), ...(args ?? [])]
    .map((item) => path.posix.basename(item).toLowerCase());
  if (typeof command[0] !== "string" || !command[0].startsWith("/") || command[0].includes("\\") ||
      command[0].includes("$") || command[0].split("/").includes("..")) {
    errors.push(`${field}[0] must be a literal absolute executable path without traversal.`);
  }
  if (SHELLS.has(executable) || EXECUTION_WRAPPERS.has(executable) || followingExecutables.some((item) => SHELLS.has(item)) ||
      command.slice(1).some((item) => ["-c", "-command", "/c"].includes(item.toLowerCase())) ||
      (args ?? []).some((item) => ["-c", "-command", "/c"].includes(item.toLowerCase()))) {
    errors.push(`${field} must not invoke a command shell or shell evaluation flag.`);
  }
}

function literalAbsolutePath(value, field, errors) {
  if (value === undefined) return "/";
  if (typeof value !== "string" || !value.startsWith("/") || value.includes("\\") || value.includes("$") ||
      value.split("/").includes("..") || /[\u0000-\u001F\u007F]/u.test(value)) {
    errors.push(`${field} must be a literal absolute path without traversal.`);
    return null;
  }
  return value.replace(/\/{2,}/gu, "/");
}

function safeLocalhostProfile(value, field, errors) {
  if (typeof value !== "string" || value.length > 255 || value.startsWith("/") || value.includes("\\") ||
      value.includes("$") || !value.endsWith(".json") || value.split("/").some((part) => !part || part === "." || part === "..") ||
      !/^[A-Za-z0-9._/-]+$/u.test(value)) {
    errors.push(`${field} must be a safe relative .json profile path without traversal or expansion.`);
    return null;
  }
  return value;
}

function validateLabels(value, field, errors, { required = false } = {}) {
  if (value === undefined && !required) return null;
  if (!isObject(value)) {
    errors.push(`${field} must be an object of bounded Kubernetes label strings.`);
    return null;
  }
  const keys = Object.keys(value).sort();
  if (keys.length < 1 || keys.length > 16) {
    errors.push(`${field} must contain 1-16 labels.`);
    return null;
  }
  for (const key of keys) {
    if (!LABEL_KEY.test(key) || typeof value[key] !== "string" || !LABEL_NAME.test(value[key])) {
      errors.push(`${field} contains an invalid label key or value.`);
      return null;
    }
  }
  return Object.fromEntries(keys.map((key) => [key, value[key]]));
}

function normalizeMetadata(value, field, errors, { labels = false } = {}) {
  if (!isObject(value)) {
    errors.push(`${field} must be an object.`);
    return { name: null, namespace: null, labels: null };
  }
  rejectUnknown(value, METADATA_KEYS, field, errors);
  if (typeof value.name !== "string" || !DNS_LABEL.test(value.name)) errors.push(`${field}.name must be a DNS label.`);
  const namespace = value.namespace ?? "default";
  if (typeof namespace !== "string" || !DNS_LABEL.test(namespace)) errors.push(`${field}.namespace must be a DNS label when present.`);
  return {
    name: typeof value.name === "string" && DNS_LABEL.test(value.name) ? value.name : null,
    namespace: typeof namespace === "string" && DNS_LABEL.test(namespace) ? namespace : null,
    labels: validateLabels(value.labels, `${field}.labels`, errors, { required: labels }),
  };
}

function normalizeSeccomp(value, field, errors) {
  if (!isObject(value)) {
    errors.push(`${field} must explicitly select RuntimeDefault or Localhost.`);
    return { type: null, localhostProfile: null };
  }
  rejectUnknown(value, SECCOMP_KEYS, field, errors);
  if (!new Set(["RuntimeDefault", "Localhost"]).has(value.type)) {
    errors.push(`${field}.type must be RuntimeDefault or Localhost.`);
    return { type: null, localhostProfile: null };
  }
  if (value.type === "RuntimeDefault" && value.localhostProfile !== undefined) {
    errors.push(`${field}.localhostProfile is prohibited for RuntimeDefault.`);
  }
  if (value.type === "Localhost") {
    return {
      type: "Localhost",
      localhostProfile: safeLocalhostProfile(value.localhostProfile, `${field}.localhostProfile`, errors),
    };
  }
  return { type: "RuntimeDefault", localhostProfile: null };
}

function cpuMillicores(value) {
  if (!CPU.test(value)) return null;
  return value.endsWith("m") ? Number(value.slice(0, -1)) : Number(value) * 1000;
}

function memoryBytes(value) {
  if (!MEMORY.test(value)) return null;
  const amount = Number(value.slice(0, -2));
  return amount * (value.endsWith("Gi") ? 1024 ** 3 : 1024 ** 2);
}

function normalizeResources(value, field, errors) {
  if (!isObject(value)) {
    errors.push(`${field} must provide explicit cpu and memory requests and limits.`);
    return null;
  }
  rejectUnknown(value, RESOURCES_KEYS, field, errors);
  for (const member of ["requests", "limits"]) {
    if (!isObject(value[member])) {
      errors.push(`${field}.${member} must provide cpu and memory.`);
      continue;
    }
    rejectUnknown(value[member], RESOURCE_VALUE_KEYS, `${field}.${member}`, errors);
    if (typeof value[member].cpu !== "string" || cpuMillicores(value[member].cpu) === null) {
      errors.push(`${field}.${member}.cpu must be 1-99999m or 1-99 whole cores.`);
    }
    if (typeof value[member].memory !== "string" || memoryBytes(value[member].memory) === null) {
      errors.push(`${field}.${member}.memory must be a bounded Mi or Gi quantity.`);
    }
  }
  const requestCpu = cpuMillicores(value.requests?.cpu);
  const limitCpu = cpuMillicores(value.limits?.cpu);
  const requestMemory = memoryBytes(value.requests?.memory);
  const limitMemory = memoryBytes(value.limits?.memory);
  if (requestCpu !== null && limitCpu !== null && (requestCpu > limitCpu || limitCpu > 64000)) {
    errors.push(`${field} cpu request must not exceed a 64-core limit.`);
  }
  if (requestMemory !== null && limitMemory !== null && (requestMemory > limitMemory || limitMemory > 256 * 1024 ** 3)) {
    errors.push(`${field} memory request must not exceed a 256Gi limit.`);
  }
  if ([requestCpu, limitCpu, requestMemory, limitMemory].some((item) => item === null)) return null;
  return {
    cpu: { request: value.requests.cpu, limit: value.limits.cpu },
    memory: { request: value.requests.memory, limit: value.limits.memory },
    pids: { limit: 256 },
    source: "kubernetes-explicit-preview-values",
  };
}

function normalizePodSpec(value, field, errors, expectedRestartPolicy) {
  if (!isObject(value)) {
    errors.push(`${field} must be an object.`);
    return null;
  }
  rejectUnknown(value, POD_SPEC_KEYS, field, errors);
  for (const key of ["automountServiceAccountToken", "enableServiceLinks", "hostIPC", "hostNetwork", "hostPID"]) {
    if (value[key] !== false) errors.push(`${field}.${key} must be explicitly false.`);
  }
  if (value.restartPolicy !== expectedRestartPolicy) {
    errors.push(`${field}.restartPolicy must be ${expectedRestartPolicy}.`);
  }
  if (!isObject(value.securityContext)) {
    errors.push(`${field}.securityContext must be an object.`);
  } else {
    rejectUnknown(value.securityContext, POD_SECURITY_KEYS, `${field}.securityContext`, errors);
    if (value.securityContext.runAsNonRoot !== true) errors.push(`${field}.securityContext.runAsNonRoot must be true.`);
  }
  const seccomp = normalizeSeccomp(value.securityContext?.seccompProfile, `${field}.securityContext.seccompProfile`, errors);
  if (!Array.isArray(value.containers) || value.containers.length !== 1) {
    errors.push(`${field}.containers must contain exactly one container in this supported subset.`);
    return null;
  }
  const container = value.containers[0];
  if (!isObject(container)) {
    errors.push(`${field}.containers[0] must be an object.`);
    return null;
  }
  rejectUnknown(container, CONTAINER_KEYS, `${field}.containers[0]`, errors);
  if (typeof container.name !== "string" || !CONTAINER_NAME.test(container.name)) {
    errors.push(`${field}.containers[0].name must be a DNS label.`);
  }
  if (typeof container.image !== "string" || !IMAGE.test(container.image)) {
    errors.push(`${field}.containers[0].image must be a literal OCI reference pinned with @sha256.`);
  }
  const command = boundedExecArray(container.command, `${field}.containers[0].command`, errors);
  const args = boundedExecArray(container.args, `${field}.containers[0].args`, errors);
  rejectShell(command, args, `${field}.containers[0].command`, errors);
  const workingDirectory = literalAbsolutePath(container.workingDir, `${field}.containers[0].workingDir`, errors);
  const security = container.securityContext;
  if (!isObject(security)) {
    errors.push(`${field}.containers[0].securityContext must be an object.`);
  } else {
    rejectUnknown(security, CONTAINER_SECURITY_KEYS, `${field}.containers[0].securityContext`, errors);
    if (security.allowPrivilegeEscalation !== false) errors.push(`${field}.containers[0].securityContext.allowPrivilegeEscalation must be false.`);
    if (security.privileged !== false) errors.push(`${field}.containers[0].securityContext.privileged must be explicitly false.`);
    if (security.readOnlyRootFilesystem !== true) errors.push(`${field}.containers[0].securityContext.readOnlyRootFilesystem must be true.`);
    if (security.runAsNonRoot !== true) errors.push(`${field}.containers[0].securityContext.runAsNonRoot must be true.`);
    if (!Number.isSafeInteger(security.runAsUser) || security.runAsUser < 1 || security.runAsUser > 2147483647) {
      errors.push(`${field}.containers[0].securityContext.runAsUser must be an explicit non-root integer uid.`);
    }
    if (!isObject(security.capabilities)) {
      errors.push(`${field}.containers[0].securityContext.capabilities must be an object.`);
    } else {
      rejectUnknown(security.capabilities, CAPABILITIES_KEYS, `${field}.containers[0].securityContext.capabilities`, errors);
      if (!Array.isArray(security.capabilities.drop) || security.capabilities.drop.length !== 1 || security.capabilities.drop[0] !== "ALL") {
        errors.push(`${field}.containers[0].securityContext.capabilities.drop must be exactly [ALL].`);
      }
    }
  }
  const resources = normalizeResources(container.resources, `${field}.containers[0].resources`, errors);
  const sourceDigest = typeof container.image === "string"
    ? /@(sha256:[a-f0-9]{64})$/u.exec(container.image)?.[1] ?? null
    : null;
  return {
    image: typeof container.image === "string" && IMAGE.test(container.image) ? container.image : null,
    sourceDigest,
    containerName: typeof container.name === "string" && CONTAINER_NAME.test(container.name) ? container.name : null,
    command,
    args,
    workingDirectory,
    runAsUser: Number.isSafeInteger(security?.runAsUser) && security.runAsUser > 0 ? String(security.runAsUser) : null,
    resources,
    seccomp,
  };
}

function workloadPreview({ apiVersion, kind, documentIndex, metadata, pod }) {
  const core = {
    schema: kubernetesWorkloadIrPreviewSchemas.workload,
    workloadIrTargetSchema: kubernetesWorkloadIrPreviewSchemas.target,
    origin: {
      format: "kubernetes",
      apiVersion,
      kind,
      documentIndex,
      objectName: metadata.name,
      containerName: pod.containerName,
    },
    workload: { name: metadata.name, namespace: metadata.namespace },
    source: { type: "oci", reference: pod.image, digest: pod.sourceDigest },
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
        user: pod.runAsUser,
        entrypoint: pod.command,
        command: pod.args,
        workingDirectory: pod.workingDirectory,
        init: true,
        stopSignal: "SIGTERM",
      },
      resources: pod.resources,
      filesystem: { root: { readOnly: true }, mounts: [] },
      network: { defaultPolicy: "deny", ingress: [], egress: [] },
      linuxSecurity: {
        capabilitiesDropped: ["ALL"],
        noNewPrivileges: true,
        seccomp: pod.seccomp,
      },
      identity: { secretLeases: [], serviceAccount: null },
      audit: {
        flightRecorder: "required",
        commandTrace: "metadata",
        fileTrace: "metadata",
        networkTrace: "metadata",
      },
    },
    decision: {
      status: "PREVIEW_ONLY",
      admitted: false,
      selectedBackend: null,
      securityDowngrade: false,
      blockers: [
        "KUBERNETES_SOURCE_EQUIVALENCE_REQUIRED",
        "SIGNED_HOST_CAPABILITY_REQUIRED",
        "WORKLOAD_ADMISSION_REQUIRED",
      ],
    },
  };
  return { ...core, irPreviewDigest: digest(core) };
}

function normalizeDocument(document, documentIndex, errors) {
  const field = `documents[${documentIndex - 1}]`;
  if (!isObject(document)) {
    errors.push(`${field} must be a Kubernetes object.`);
    return null;
  }
  rejectUnknown(document, DOCUMENT_KEYS, field, errors);
  const supported = (document.apiVersion === "v1" && document.kind === "Pod") ||
    (document.apiVersion === "apps/v1" && document.kind === "Deployment");
  if (!supported) errors.push(`${field} must be v1/Pod or apps/v1/Deployment.`);
  const metadata = normalizeMetadata(document.metadata, `${field}.metadata`, errors);
  if (document.kind === "Pod") {
    const pod = normalizePodSpec(document.spec, `${field}.spec`, errors, "Never");
    return pod ? workloadPreview({ apiVersion: "v1", kind: "Pod", documentIndex, metadata, pod }) : null;
  }
  if (document.kind === "Deployment") {
    if (!isObject(document.spec)) {
      errors.push(`${field}.spec must be an object.`);
      return null;
    }
    rejectUnknown(document.spec, DEPLOYMENT_SPEC_KEYS, `${field}.spec`, errors);
    if (document.spec.replicas !== 1) errors.push(`${field}.spec.replicas must be exactly 1.`);
    if (!isObject(document.spec.selector)) {
      errors.push(`${field}.spec.selector must be an object.`);
    } else {
      rejectUnknown(document.spec.selector, SELECTOR_KEYS, `${field}.spec.selector`, errors);
    }
    const selector = validateLabels(document.spec.selector?.matchLabels, `${field}.spec.selector.matchLabels`, errors, { required: true });
    const template = document.spec.template;
    if (!isObject(template)) {
      errors.push(`${field}.spec.template must be an object.`);
      return null;
    }
    rejectUnknown(template, TEMPLATE_KEYS, `${field}.spec.template`, errors);
    if (!isObject(template.metadata)) {
      errors.push(`${field}.spec.template.metadata must be an object.`);
    } else {
      rejectUnknown(template.metadata, TEMPLATE_METADATA_KEYS, `${field}.spec.template.metadata`, errors);
    }
    const templateLabels = validateLabels(template.metadata?.labels, `${field}.spec.template.metadata.labels`, errors, { required: true });
    if (selector && templateLabels && JSON.stringify(selector) !== JSON.stringify(templateLabels)) {
      errors.push(`${field}.spec.selector.matchLabels must exactly equal template metadata labels.`);
    }
    const pod = normalizePodSpec(template.spec, `${field}.spec.template.spec`, errors, "Always");
    return pod ? workloadPreview({ apiVersion: "apps/v1", kind: "Deployment", documentIndex, metadata, pod }) : null;
  }
  return null;
}

export function previewKubernetesWorkloadIr(text, options = {}) {
  const sourceName = options.sourceName ?? "kubernetes.yaml";
  const sourceBytes = options.sourceBytes ?? Buffer.byteLength(text, "utf8");
  const sourceDigest = options.sourceDigest ?? sha256Bytes(Buffer.from(text, "utf8"));
  const documents = parseKubernetesYaml(text);
  const errors = [];
  documents.forEach((document, index) => inspectSecretShape(document, `documents[${index}]`, errors));
  const workloads = documents.map((document, index) => normalizeDocument(document, index + 1, errors)).filter(Boolean);
  const identities = workloads.map((item) => `${item.workload.namespace}/${item.workload.name}`).sort();
  if (new Set(identities).size !== identities.length) errors.push("Kubernetes workload namespace/name identities must be unique across documents.");
  if (errors.length > 0) throw new ValidationError([...new Set(errors)].sort());
  const sortedWorkloads = [...workloads].sort((left, right) => {
    const a = `${left.workload.namespace}/${left.workload.name}/${left.origin.kind}`;
    const b = `${right.workload.namespace}/${right.workload.name}/${right.origin.kind}`;
    return a.localeCompare(b, "en");
  });
  const core = {
    schema: kubernetesWorkloadIrPreviewSchemas.document,
    subset: kubernetesWorkloadIrPreviewSchemas.subset,
    format: "kubernetes",
    mode: "preview-only",
    runtimeDependency: false,
    input: {
      name: path.basename(sourceName),
      digest: sourceDigest,
      sizeBytes: sourceBytes,
      documentCount: documents.length,
      workloadCount: sortedWorkloads.length,
    },
    workloads: sortedWorkloads,
    guarantees: {
      executesManifest: false,
      appliesAdmission: false,
      selectsBackend: false,
      pullsImages: false,
      opensNetwork: false,
      readsReferencedFiles: false,
      resolvesKubernetesDefaults: false,
      importsSecrets: false,
      admitsWorkloadIr: false,
      claimsKubernetesRuntimeCompatibility: false,
      securityDowngrade: false,
    },
  };
  return Object.freeze({ ...core, previewDigest: digest(core) });
}

export async function loadKubernetesWorkloadIrPreview(filename) {
  const { resolved, buffer } = await readBoundedCompatibilitySourceFile(filename);
  const text = decodeCompatibilitySourceUtf8(buffer);
  return previewKubernetesWorkloadIr(text, {
    sourceName: path.basename(resolved),
    sourceBytes: buffer.length,
    sourceDigest: sha256Bytes(buffer),
  });
}
