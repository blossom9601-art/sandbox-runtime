import { createHash } from "node:crypto";
import path from "node:path";
import YAML from "yaml";
import {
  decodeCompatibilitySourceUtf8,
  readBoundedCompatibilitySourceFile,
} from "./compatibility-source-report.js";
import { ValidationError } from "./errors.js";

export const composeWorkloadIrPreviewSchemas = Object.freeze({
  document: "sandbox.compose-workload-ir-preview/v1",
  service: "sandbox.workload-ir-preview/v1",
  subset: "sandbox.compose-supported-subset/v1",
  target: "sandbox.nulltechnology.io/workload-ir/v1alpha1",
});

const TOP_LEVEL_KEYS = new Set(["name", "services", "version"]);
const SERVICE_KEYS = new Set([
  "cap_drop",
  "command",
  "entrypoint",
  "image",
  "init",
  "network_mode",
  "privileged",
  "read_only",
  "security_opt",
  "stop_signal",
  "user",
  "working_dir",
]);
const NAME = /^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$/u;
const IMAGE = /^(?!.*:\/\/)(?!.*\$)(?!.*\s)(?![^/@]+:[^/@]+@)[a-zA-Z0-9][a-zA-Z0-9._/:+-]{0,1900}@sha256:[a-f0-9]{64}$/u;
const USER = /^(?!(?:root|0)(?::|$))[A-Za-z0-9_.-]+(?::[A-Za-z0-9_.-]+)?$/iu;
const SIGNAL = /^(?:SIG(?:TERM|INT|QUIT|HUP)|(?:1|2|3|15))$/iu;
const SECRET_KEY = /(?:^|[_-])(?:password|passwd|secret|token|credential|private[_-]?key|api[_-]?key|authorization|cookie)(?:[_-]|$)/iu;
const SECRET_VALUE = /(?:-----BEGIN [A-Z ]*PRIVATE KEY-----|\bBearer\s+[A-Za-z0-9._~+/-]+=*|\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\b|[a-z][a-z0-9+.-]*:\/\/[^\s/:@]+:[^\s/@]+@|\$\{[^}]*?(?:password|passwd|secret|token|credential|private[_-]?key|api[_-]?key)[^}]*\})/iu;
const MAXIMUM_SERVICES = 64;
const MAXIMUM_ARGUMENTS = 128;
const MAXIMUM_ARGUMENT_BYTES = 4096;
const MAXIMUM_YAML_NODES = 4096;
const MAXIMUM_YAML_DEPTH = 32;

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (isObject(value)) {
    return Object.fromEntries(
      Object.keys(value).sort().map((key) => [key, canonical(value[key])]),
    );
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
      const display = SECRET_KEY.test(key) ? "<secret-shaped-key>" : key;
      errors.push(`${field}.${display} is not supported.`);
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

function parseComposeYaml(text) {
  if (typeof text !== "string") throw new ValidationError(["Compose source must be text."]);
  if (/\u0000|[\u0001-\u0008\u000B\u000C\u000E-\u001F\u007F]/u.test(text)) {
    throw new ValidationError(["Compose source contains prohibited control characters."]);
  }
  const documents = YAML.parseAllDocuments(text, {
    maxAliasCount: 0,
    prettyErrors: false,
    uniqueKeys: true,
  });
  if (documents.length !== 1) {
    throw new ValidationError(["Compose source must contain exactly one YAML document."]);
  }
  const document = documents[0];
  if (document.errors.length > 0) {
    throw new ValidationError(document.errors.map((error) => `Compose YAML is invalid: ${error.message}`));
  }
  if (document.warnings.length > 0) {
    throw new ValidationError(document.warnings.map((warning) => `Compose YAML is unsupported: ${warning.message}`));
  }
  let hasAnchorOrAlias = false;
  let yamlNodeCount = 0;
  let yamlTooDeep = false;
  YAML.visit(document, {
    Node(_key, node, path) {
      yamlNodeCount += 1;
      if (path.length > MAXIMUM_YAML_DEPTH) yamlTooDeep = true;
      if (YAML.isAlias(node) || node?.anchor) hasAnchorOrAlias = true;
    },
  });
  if (hasAnchorOrAlias) {
    throw new ValidationError(["Compose anchors and aliases are prohibited."]);
  }
  if (yamlNodeCount > MAXIMUM_YAML_NODES || yamlTooDeep) {
    throw new ValidationError([
      `Compose YAML cannot exceed ${MAXIMUM_YAML_NODES} nodes or depth ${MAXIMUM_YAML_DEPTH}.`,
    ]);
  }
  return document.toJS({ maxAliasCount: 0 });
}

function execArray(value, field, errors) {
  if (value === undefined) return null;
  if (!Array.isArray(value) || value.length < 1 || value.length > MAXIMUM_ARGUMENTS ||
      value.some((item) => typeof item !== "string" || item.length < 1 ||
        Buffer.byteLength(item, "utf8") > MAXIMUM_ARGUMENT_BYTES ||
        /[\u0000-\u001F\u007F]/u.test(item))) {
    errors.push(`${field} must be a bounded non-empty JSON-style string array; shell form is prohibited.`);
    return null;
  }
  return [...value];
}

function literalPath(value, field, errors) {
  if (value === undefined) return "/";
  if (typeof value !== "string" || !value.startsWith("/") || value.includes("\\") ||
      value.includes("$") || value.split("/").includes("..") ||
      /[\u0000-\u001F\u007F]/u.test(value)) {
    errors.push(`${field} must be a literal absolute path without traversal.`);
    return null;
  }
  return value.replace(/\/{2,}/gu, "/");
}

function exactStringSet(value, expected, field, errors) {
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string")) {
    errors.push(`${field} must be [${expected.map((item) => JSON.stringify(item)).join(", ")}].`);
    return false;
  }
  const actual = [...new Set(value.map((item) => item.toLowerCase()))].sort();
  const wanted = [...expected].map((item) => item.toLowerCase()).sort();
  if (JSON.stringify(actual) !== JSON.stringify(wanted)) {
    errors.push(`${field} must be exactly [${expected.map((item) => JSON.stringify(item)).join(", ")}].`);
    return false;
  }
  return true;
}

function servicePreview(name, service, namespace, errors) {
  const field = `document.services.${name}`;
  if (!isObject(service)) {
    errors.push(`${field} must be an object.`);
    return null;
  }
  rejectUnknown(service, SERVICE_KEYS, field, errors);
  if (typeof service.image !== "string" || !IMAGE.test(service.image)) {
    errors.push(`${field}.image must be a literal OCI reference pinned with @sha256.`);
  }
  if (typeof service.user !== "string" || !USER.test(service.user)) {
    errors.push(`${field}.user must be an explicit non-root literal user or uid.`);
  }
  if (service.read_only !== true) errors.push(`${field}.read_only must be true.`);
  if (service.privileged !== false) errors.push(`${field}.privileged must be explicitly false.`);
  if (service.init !== true) errors.push(`${field}.init must be true.`);
  if (service.network_mode !== "none") errors.push(`${field}.network_mode must be "none".`);
  const capabilitiesDropped = exactStringSet(service.cap_drop, ["ALL"], `${field}.cap_drop`, errors);
  const noNewPrivileges = exactStringSet(service.security_opt, ["no-new-privileges:true"], `${field}.security_opt`, errors);
  const entrypoint = execArray(service.entrypoint, `${field}.entrypoint`, errors);
  const command = execArray(service.command, `${field}.command`, errors);
  const workingDirectory = literalPath(service.working_dir, `${field}.working_dir`, errors);
  const stopSignal = service.stop_signal ?? "SIGTERM";
  if (typeof stopSignal !== "string" || !SIGNAL.test(stopSignal)) {
    errors.push(`${field}.stop_signal must be SIGTERM, SIGINT, SIGQUIT, SIGHUP, 1, 2, 3, or 15.`);
  }

  const sourceDigest = typeof service.image === "string"
    ? /@(sha256:[a-f0-9]{64})$/u.exec(service.image)?.[1] ?? null
    : null;
  const core = {
    schema: composeWorkloadIrPreviewSchemas.service,
    workloadIrTargetSchema: composeWorkloadIrPreviewSchemas.target,
    workload: { name, namespace },
    source: {
      type: "oci",
      reference: typeof service.image === "string" && IMAGE.test(service.image) ? service.image : null,
      digest: sourceDigest,
    },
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
        user: typeof service.user === "string" && USER.test(service.user) ? service.user : null,
        entrypoint,
        command,
        workingDirectory,
        init: service.init === true,
        stopSignal: typeof stopSignal === "string" && SIGNAL.test(stopSignal) ? stopSignal.toUpperCase() : null,
      },
      resources: {
        cpu: { request: 1, limit: 1 },
        memory: { request: "256Mi", limit: "512Mi" },
        pids: { limit: 256 },
        source: "sandbox-conservative-preview-defaults",
      },
      filesystem: { root: { readOnly: service.read_only === true }, mounts: [] },
      network: { defaultPolicy: "deny", ingress: [], egress: [] },
      linuxSecurity: {
        capabilitiesDropped: capabilitiesDropped ? ["ALL"] : [],
        noNewPrivileges,
      },
      identity: { secretLeases: [] },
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
        "SIGNED_HOST_CAPABILITY_REQUIRED",
        "WORKLOAD_ADMISSION_REQUIRED",
      ],
    },
  };
  return { ...core, irPreviewDigest: digest(core) };
}

export function previewComposeWorkloadIr(text, options = {}) {
  if (typeof text !== "string") throw new ValidationError(["Compose source must be text."]);
  const sourceName = options.sourceName ?? "compose.yaml";
  const sourceBytes = options.sourceBytes ?? Buffer.byteLength(text, "utf8");
  const sourceDigest = options.sourceDigest ?? sha256Bytes(Buffer.from(text, "utf8"));
  const document = parseComposeYaml(text);
  const errors = [];
  if (!isObject(document)) throw new ValidationError(["Compose document must be an object."]);
  rejectUnknown(document, TOP_LEVEL_KEYS, "document", errors);
  inspectSecretShape(document, "document", errors);
  if (document.version !== undefined &&
      (typeof document.version !== "string" || !/^3(?:\.\d+)?$/u.test(document.version))) {
    errors.push("document.version, when present, must identify Compose 3.x as a string.");
  }
  const namespace = document.name ?? "compose";
  if (typeof namespace !== "string" || !NAME.test(namespace)) {
    errors.push("document.name must be a valid lowercase Sandbox namespace when present.");
  }
  if (!isObject(document.services)) {
    errors.push("document.services must be an object.");
    throw new ValidationError(errors);
  }
  const names = Object.keys(document.services).sort();
  if (names.length < 1 || names.length > MAXIMUM_SERVICES) {
    errors.push(`document.services must contain 1-${MAXIMUM_SERVICES} services.`);
  }
  const previews = [];
  for (const name of names) {
    if (!NAME.test(name)) errors.push(`document.services.${name} has an invalid service name.`);
    const preview = servicePreview(name, document.services[name], namespace, errors);
    if (preview) previews.push(preview);
  }
  if (errors.length > 0) throw new ValidationError([...new Set(errors)].sort());

  const core = {
    schema: composeWorkloadIrPreviewSchemas.document,
    subset: composeWorkloadIrPreviewSchemas.subset,
    format: "compose",
    mode: "preview-only",
    runtimeDependency: false,
    input: {
      name: path.basename(sourceName),
      digest: sourceDigest,
      sizeBytes: sourceBytes,
      serviceCount: previews.length,
    },
    services: previews,
    guarantees: {
      executesBuild: false,
      pullsImages: false,
      startsRuntime: false,
      opensNetwork: false,
      readsReferencedFiles: false,
      resolvesEnvironment: false,
      emitsSecretValues: false,
      admitsWorkloadIr: false,
      claimsKubernetesCompatibility: false,
      securityDowngrade: false,
    },
  };
  return Object.freeze({ ...core, previewDigest: digest(core) });
}

export async function loadComposeWorkloadIrPreview(filename) {
  const { resolved, buffer } = await readBoundedCompatibilitySourceFile(filename);
  const text = decodeCompatibilitySourceUtf8(buffer);
  return previewComposeWorkloadIr(text, {
    sourceName: path.basename(resolved),
    sourceBytes: buffer.length,
    sourceDigest: sha256Bytes(buffer),
  });
}
