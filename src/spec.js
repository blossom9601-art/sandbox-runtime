// Modified 2027-01-01 for the reviewed Community source build.
import { compatibilityConflict, compatibilityReason } from "./execution-constraints.js";
import { createHash } from "node:crypto";
import { readFile } from "node:fs/promises";
import { isIP } from "node:net";
import path from "node:path";
import { domainToASCII } from "node:url";
import YAML from "yaml";
import { ValidationError } from "./errors.js";

const NAME_PATTERN = /^[a-z0-9](?:[a-z0-9._-]{0,61}[a-z0-9])?$/;
const RUNTIMES = new Set(["auto", "sandbox", "wasm"]);
const NETWORK_MODES = new Set(["bridge", "none", "host"]);
const EGRESS_MODES = new Set(["allow", "deny", "restricted"]);
const NETWORK_PROFILES = new Map([
  ["open", "allow"],
  ["offline", "deny"],
  ["restricted", "restricted"],
]);
const EGRESS_PROTOCOLS = new Set(["tcp"]);
const ENV_NAME_PATTERN = /^[A-Za-z_][A-Za-z0-9_]*$/;
const SECRET_NAME_PATTERN = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/;

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function stringArray(value, field, errors) {
  if (value === undefined) return [];
  if (!Array.isArray(value) || value.some((item) => typeof item !== "string")) {
    errors.push(`${field} must be an array of strings.`);
    return [];
  }
  return [...value];
}

function stringMap(value, field, errors) {
  if (value === undefined) return {};
  if (!isObject(value)) {
    errors.push(`${field} must be an object.`);
    return {};
  }

  const result = {};
  for (const [key, item] of Object.entries(value)) {
    if (!["string", "number", "boolean"].includes(typeof item)) {
      errors.push(`${field}.${key} must be a string, number, or boolean.`);
      continue;
    }
    result[key] = String(item);
  }
  return result;
}

function managedWorkspaces(value, errors) {
  if (value === undefined) return [];
  if (!Array.isArray(value)) {
    errors.push("workspaces must be an array.");
    return [];
  }
  if (value.length > 16) {
    errors.push("workspaces cannot contain more than 16 entries.");
  }
  const names = new Set();
  const targets = new Set();
  return value.slice(0, 16).map((workspace, index) => {
    const field = `workspaces[${index}]`;
    if (!isObject(workspace)) {
      errors.push(`${field} must be an object.`);
      return { name: "", target: "", readOnly: false };
    }
    const name =
      typeof workspace.name === "string"
        ? workspace.name.trim()
        : "";
    const target =
      typeof workspace.target === "string"
        ? workspace.target.trim()
        : "";
    if (!NAME_PATTERN.test(name)) {
      errors.push(
        `${field}.name must contain 1-63 lowercase letters, numbers, dots, underscores, or hyphens.`,
      );
    } else if (names.has(name)) {
      errors.push(`${field}.name must be unique.`);
    }
    const targetSegments = target.split("/");
    if (
      target.length < 2 ||
      target.length > 1024 ||
      !target.startsWith("/") ||
      target.includes("\\") ||
      /[\u0000-\u001f:]/.test(target) ||
      targetSegments.some((segment) => segment === "." || segment === "..")
    ) {
      errors.push(
        `${field}.target must be an absolute, traversal-free container path.`,
      );
    } else if (targets.has(target)) {
      errors.push(`${field}.target must be unique.`);
    }
    if (
      workspace.readOnly !== undefined &&
      typeof workspace.readOnly !== "boolean"
    ) {
      errors.push(`${field}.readOnly must be boolean.`);
    }
    names.add(name);
    targets.add(target);
    return {
      name,
      target,
      readOnly: workspace.readOnly === true,
    };
  });
}

function secretMap(value, errors) {
  if (value === undefined) return {};
  if (!isObject(value)) {
    errors.push("secrets must be an object mapping environment names to Vault names.");
    return {};
  }
  const entries = Object.entries(value);
  if (entries.length > 128) {
    errors.push("secrets cannot contain more than 128 references.");
  }
  const result = {};
  for (const [environmentName, secretName] of entries.slice(0, 128)) {
    if (!ENV_NAME_PATTERN.test(environmentName)) {
      errors.push(
        `secrets.${environmentName} must use a valid environment variable name.`,
      );
      continue;
    }
    if (
      typeof secretName !== "string" ||
      !SECRET_NAME_PATTERN.test(secretName)
    ) {
      errors.push(
        `secrets.${environmentName} must reference a valid Vault secret name.`,
      );
      continue;
    }
    result[environmentName] = secretName;
  }
  return result;
}

function normalizeExecProbe(value, fieldName, errors, {
  recovery = false,
} = {}) {
  if (value === undefined || value === null) return null;
  if (!isObject(value)) {
    errors.push(`${fieldName} must be an object.`);
    return null;
  }
  const type = value.type ?? "exec";
  if (type !== "exec") {
    errors.push(`${fieldName}.type must be exec.`);
  }
  const command = stringArray(
    value.command,
    `${fieldName}.command`,
    errors,
  );
  if (command.length < 1 || command.length > 32) {
    errors.push(`${fieldName}.command must contain 1-32 arguments.`);
  }
  if (command.some((argument) => argument.length > 4096)) {
    errors.push(
      `${fieldName}.command arguments cannot exceed 4096 characters.`,
    );
  }
  const integer = (
    field,
    fallback,
    minimum,
    maximum,
  ) => {
    const parsed =
      value[field] === undefined
        ? fallback
        : Number(value[field]);
    if (
      !Number.isInteger(parsed) ||
      parsed < minimum ||
      parsed > maximum
    ) {
      errors.push(
        `${fieldName}.${field} must be an integer from ${minimum} to ${maximum}.`,
      );
    }
    return parsed;
  };
  const normalized = {
    type: "exec",
    command,
    initialDelaySeconds: integer(
      "initialDelaySeconds",
      0,
      0,
      300,
    ),
    timeoutSeconds: integer("timeoutSeconds", 5, 1, 60),
    periodSeconds: integer("periodSeconds", 1, 1, 60),
    failureThreshold: integer("failureThreshold", 3, 1, 10),
  };
  if (!recovery) return normalized;

  const recoveryValue = value.recovery ?? {};
  if (!isObject(recoveryValue)) {
    errors.push(`${fieldName}.recovery must be an object.`);
  }
  const recoveryObject = isObject(recoveryValue)
    ? recoveryValue
    : {};
  const policy = recoveryObject.policy ?? "restart";
  if (!["restart", "none"].includes(policy)) {
    errors.push(
      `${fieldName}.recovery.policy must be restart or none.`,
    );
  }
  const recoveryInteger = (
    field,
    fallback,
    minimum,
    maximum,
  ) => {
    const parsed =
      recoveryObject[field] === undefined
        ? fallback
        : Number(recoveryObject[field]);
    if (
      !Number.isInteger(parsed) ||
      parsed < minimum ||
      parsed > maximum
    ) {
      errors.push(
        `${fieldName}.recovery.${field} must be an integer from ${minimum} to ${maximum}.`,
      );
    }
    return parsed;
  };
  return {
    ...normalized,
    recovery: {
      policy: ["restart", "none"].includes(policy)
        ? policy
        : "restart",
      maxRestarts: recoveryInteger("maxRestarts", 3, 1, 20),
      windowSeconds: recoveryInteger(
        "windowSeconds",
        300,
        30,
        3600,
      ),
      cooldownSeconds: recoveryInteger(
        "cooldownSeconds",
        15,
        0,
        300,
      ),
    },
  };
}

function normalizeImage(value, name, errors, source) {
  if (typeof value === "string" && value.trim()) {
    return { name: value.trim(), build: null, pull: "missing" };
  }
  if (!isObject(value)) {
    errors.push("image must be a non-empty string or object.");
    return { name: "", build: null, pull: "missing" };
  }

  const buildValue =
    value.build === undefined || value.build === null
      ? null
      : String(value.build);
  const build =
    buildValue === null || path.isAbsolute(buildValue) || source === "<memory>"
      ? buildValue
      : path.resolve(path.dirname(source), buildValue);
  const imageName =
    typeof value.name === "string" && value.name.trim()
      ? value.name.trim()
      : build
        ? `sandbox/${name}:local`
        : "";
  if (!imageName) {
    errors.push("image.name is required when image.build is not set.");
  }

  const pull = value.pull ?? "missing";
  if (!["always", "missing", "never"].includes(pull)) {
    errors.push("image.pull must be one of: always, missing, never.");
  }
  return { name: imageName, build, pull };
}

function normalizedDomain(value, field, errors) {
  if (typeof value !== "string" || !value.trim()) {
    errors.push(`${field} must be a non-empty domain name.`);
    return null;
  }
  const text = value.trim().toLowerCase();
  const wildcard = text.startsWith("*.");
  const candidate = wildcard ? text.slice(2) : text;
  const ascii = domainToASCII(candidate);
  if (
    !ascii ||
    isIP(ascii) ||
    ascii.length > 253 ||
    ascii.split(".").some((label) =>
      !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(label))
  ) {
    errors.push(`${field} must be a valid DNS name with an optional "*." prefix.`);
    return null;
  }
  return `${wildcard ? "*." : ""}${ascii}`;
}

function normalizedCidr(value, field, errors) {
  if (typeof value !== "string") {
    errors.push(`${field} must be an IPv4 or IPv6 CIDR.`);
    return null;
  }
  const match = /^([^/]+)\/(\d+)$/.exec(value.trim());
  const family = match ? isIP(match[1]) : 0;
  const prefix = match ? Number(match[2]) : -1;
  if (
    !match ||
    family === 0 ||
    !Number.isInteger(prefix) ||
    prefix < 0 ||
    prefix > (family === 4 ? 32 : 128)
  ) {
    errors.push(`${field} must be an IPv4 or IPv6 CIDR with a valid prefix.`);
    return null;
  }
  return `${match[1].toLowerCase()}/${prefix}`;
}

function normalizeDestinations(value, errors) {
  if (value === undefined) return [];
  if (!Array.isArray(value)) {
    errors.push("networkPolicy.allow must be an array.");
    return [];
  }
  if (value.length > 64) {
    errors.push("networkPolicy.allow cannot contain more than 64 destinations.");
  }
  const result = [];
  for (const [index, item] of value.slice(0, 64).entries()) {
    const field = `networkPolicy.allow[${index}]`;
    if (!isObject(item)) {
      errors.push(`${field} must be an object.`);
      continue;
    }
    const hasDomain = item.domain !== undefined;
    const hasCidr = item.cidr !== undefined;
    if (hasDomain === hasCidr) {
      errors.push(`${field} must set exactly one of domain or cidr.`);
      continue;
    }
    const domain = hasDomain
      ? normalizedDomain(item.domain, `${field}.domain`, errors)
      : null;
    const cidr = hasCidr
      ? normalizedCidr(item.cidr, `${field}.cidr`, errors)
      : null;
    if (!Array.isArray(item.ports) || item.ports.length === 0) {
      errors.push(`${field}.ports must contain at least one TCP port.`);
    }
    const ports = [...new Set(
      (Array.isArray(item.ports) ? item.ports : [])
        .map(Number)
        .filter((port) => {
          const valid =
            Number.isInteger(port) && port >= 1 && port <= 65535;
          if (!valid) {
            errors.push(`${field}.ports must contain integers from 1 to 65535.`);
          }
          return valid;
        }),
    )].sort((left, right) => left - right);
    const protocolInput =
      item.protocols === undefined
        ? ["tcp"]
        : Array.isArray(item.protocols)
          ? item.protocols
          : [];
    const protocols = [...new Set(
      protocolInput.map((protocol) =>
        String(protocol).toLowerCase()),
    )].sort();
    if (
      !Array.isArray(item.protocols ?? []) &&
      item.protocols !== undefined
    ) {
      errors.push(`${field}.protocols must be an array.`);
    } else if (
      protocols.length === 0 ||
      protocols.some((protocol) => !EGRESS_PROTOCOLS.has(protocol))
    ) {
      errors.push(`${field}.protocols may contain only tcp in v0.7.`);
    }
    if ((domain || cidr) && ports.length > 0) {
      result.push({
        ...(domain ? { domain } : { cidr }),
        ports,
        protocols,
      });
    }
  }
  result.sort((left, right) =>
    JSON.stringify(left).localeCompare(JSON.stringify(right)));
  return [
    ...new Map(
      result.map((destination) => [
        JSON.stringify(destination),
        destination,
      ]),
    ).values(),
  ];
}

function policyHash(policy) {
  return createHash("sha256")
    .update(JSON.stringify(policy))
    .digest("hex");
}

export function normalizeSpec(input, { source = "<memory>" } = {}) {
  const errors = [];
  if (!isObject(input)) {
    throw new ValidationError(["The document root must be an object."]);
  }

  const conflict = compatibilityConflict(input);
  if (conflict) throw new ValidationError([conflict+": "+compatibilityReason(conflict)]);
  const apiVersion = String(input.apiVersion ?? "sandbox.stackliner.dev/v1alpha1");
  if (apiVersion !== "sandbox.stackliner.dev/v1alpha1") {
    errors.push(
      `apiVersion must be "sandbox.stackliner.dev/v1alpha1", received "${apiVersion}".`,
    );
  }
  if (input.kind !== undefined && input.kind !== "Sandbox") {
    errors.push('kind must be "Sandbox".');
  }

  const name = typeof input.name === "string" ? input.name.trim() : "";
  if (!NAME_PATTERN.test(name)) {
    errors.push(
      "name must contain 1-63 lowercase letters, numbers, dots, underscores, or hyphens.",
    );
  }

  const runtime = input.runtime ?? "auto";
  if (!RUNTIMES.has(runtime)) {
    errors.push("runtime must be one of: auto, sandbox, wasm.");
  }

  const resources = isObject(input.resources) ? input.resources : {};
  if (input.resources !== undefined && !isObject(input.resources)) {
    errors.push("resources must be an object.");
  }
  const cpus = resources.cpus == null ? null : String(resources.cpus);
  const memory =
    resources.memory == null ? null : String(resources.memory);

  const security = isObject(input.security) ? input.security : {};
  if (input.security !== undefined && !isObject(input.security)) {
    errors.push("security must be an object.");
  }
  if (security.privileged === true) {
    errors.push("security.privileged=true is not supported by Sandbox.");
  }

  const network = security.network ?? "bridge";
  if (!NETWORK_MODES.has(network)) {
    errors.push("security.network must be one of: bridge, none, host.");
  }

  const networkPolicy = isObject(input.networkPolicy)
    ? input.networkPolicy
    : {};
  if (input.networkPolicy !== undefined && !isObject(input.networkPolicy)) {
    errors.push("networkPolicy must be an object.");
  }
  const requestedProfile = networkPolicy.profile;
  if (
    requestedProfile !== undefined &&
    !NETWORK_PROFILES.has(requestedProfile)
  ) {
    errors.push(
      "networkPolicy.profile must be one of: open, offline, restricted.",
    );
  }
  const profileEgress = NETWORK_PROFILES.get(requestedProfile);
  const egress =
    networkPolicy.egress ??
    profileEgress ??
    (network === "none" ? "deny" : "allow");
  if (!EGRESS_MODES.has(egress)) {
    errors.push(
      "networkPolicy.egress must be one of: allow, deny, restricted.",
    );
  }
  if (
    profileEgress !== undefined &&
    networkPolicy.egress !== undefined &&
    profileEgress !== networkPolicy.egress
  ) {
    errors.push("networkPolicy.profile conflicts with networkPolicy.egress.");
  }
  if (networkPolicy.egress === "allow" && network === "none") {
    errors.push(
      'networkPolicy.egress="allow" conflicts with security.network="none".',
    );
  }
  if (["deny", "restricted"].includes(egress) && network === "host") {
    errors.push(
      `networkPolicy.egress="${egress}" cannot be enforced with security.network="host".`,
    );
  }
  if (egress === "restricted" && network === "none") {
    errors.push(
      'networkPolicy.egress="restricted" requires bridge networking managed by an enforcer.',
    );
  }
  const allow = normalizeDestinations(networkPolicy.allow, errors);
  if (egress === "restricted" && allow.length === 0) {
    errors.push(
      "networkPolicy.egress=\"restricted\" requires at least one allowed destination.",
    );
  }
  if (egress !== "restricted" && allow.length > 0) {
    errors.push(
      "networkPolicy.allow is valid only when egress is restricted.",
    );
  }

  const lifecycle = isObject(input.lifecycle) ? input.lifecycle : {};
  if (input.lifecycle !== undefined && !isObject(input.lifecycle)) {
    errors.push("lifecycle must be an object.");
  }
  const ttlSeconds =
    lifecycle.ttlSeconds == null ? null : Number(lifecycle.ttlSeconds);
  if (
    ttlSeconds !== null &&
    (!Number.isInteger(ttlSeconds) || ttlSeconds <= 0)
  ) {
    errors.push("lifecycle.ttlSeconds must be a positive integer.");
  }

  const availability = isObject(input.availability)
    ? input.availability
    : {};
  if (input.availability !== undefined && !isObject(input.availability)) {
    errors.push("availability must be an object.");
  }
  const availabilityGroup =
    availability.group === undefined
      ? name
      : typeof availability.group === "string"
        ? availability.group.trim()
        : "";
  if (
    availability.group !== undefined &&
    !NAME_PATTERN.test(availabilityGroup)
  ) {
    errors.push(
      "availability.group must contain 1-63 lowercase letters, numbers, dots, underscores, or hyphens.",
    );
  }
  const maxUnavailable =
    availability.maxUnavailable === undefined
      ? 1
      : Number(availability.maxUnavailable);
  if (
    !Number.isInteger(maxUnavailable) ||
    maxUnavailable < 1 ||
    maxUnavailable > 1000
  ) {
    errors.push(
      "availability.maxUnavailable must be an integer from 1 to 1000.",
    );
  }

  const image = normalizeImage(
    input.image,
    name || "unnamed",
    errors,
    source,
  );
  const command = stringArray(input.command, "command", errors);
  const ports = stringArray(input.ports, "ports", errors);
  const volumes = stringArray(input.volumes, "volumes", errors);
  const workspaces = managedWorkspaces(input.workspaces, errors);
  const env = stringMap(input.env, "env", errors);
  const secrets = secretMap(input.secrets, errors);
  for (const environmentName of Object.keys(secrets)) {
    if (Object.hasOwn(env, environmentName)) {
      errors.push(
        `Environment variable "${environmentName}" cannot be set in both env and secrets.`,
      );
    }
  }
  const labels = stringMap(input.labels, "labels", errors);
  const readiness = normalizeExecProbe(
    input.readiness,
    "readiness",
    errors,
  );
  const liveness = normalizeExecProbe(
    input.liveness,
    "liveness",
    errors,
    { recovery: true },
  );
  const capDrop = stringArray(
    security.capDrop,
    "security.capDrop",
    errors,
  );
  const capAdd = stringArray(security.capAdd, "security.capAdd", errors);
  const policy = input.recoveryPolicy;
  if (policy !== undefined) {
    if (!isObject(policy) || policy.schema !== "sandbox.recoverable/v1" ||
        Object.keys(policy).some(key => !["schema", "checkpointSeconds", "rehearsalSeconds", "targetSeconds", "driverRuntime"].includes(key)) ||
        (policy.driverRuntime !== undefined && (policy.driverRuntime !== "podman" || runtime !== "auto")) ||
        !Number.isInteger(policy.checkpointSeconds) || policy.checkpointSeconds < 5 || policy.checkpointSeconds > 3600 ||
        !Number.isInteger(policy.rehearsalSeconds) || policy.rehearsalSeconds < policy.checkpointSeconds || policy.rehearsalSeconds > 86400 ||
        !Number.isInteger(policy.targetSeconds) || policy.targetSeconds < 1 || policy.targetSeconds > 86400) {
      errors.push("Invalid recoveryPolicy. Checkpoint 5–3600s, rehearsal between checkpoint and 24h, target 1–86400s.");
    }
    if (!workspaces.length || !readiness || volumes.length || runtime === "wasm") {
      errors.push("Recoverable containers require managed workspaces and readiness, without host volumes.");
    }
  }

  if (errors.length > 0) throw new ValidationError(errors);

  return {
    apiVersion,
    kind: "Sandbox",
    name,
    runtime,
    image,
    command,
    env,
    secrets,
    ports,
    volumes,
    workspaces,
    ...(policy === undefined ? {} : { recoveryPolicy: { ...policy } }),
    resources: { cpus, memory },
    security: {
      readOnlyRootFilesystem: security.readOnlyRootFilesystem === true,
      noNewPrivileges: security.noNewPrivileges !== false,
      network,
      user:
        security.user === undefined || security.user === null
          ? null
          : String(security.user),
      capDrop,
      capAdd,
    },
    networkPolicy: {
      profile:
        requestedProfile ??
        (egress === "allow"
          ? "open"
          : egress === "deny"
            ? "offline"
            : "restricted"),
      egress,
      defaultAction: egress === "allow" ? "allow" : "deny",
      allow,
      policyHash: policyHash({
        egress,
        defaultAction: egress === "allow" ? "allow" : "deny",
        allow,
      }),
    },
    lifecycle: {
      removeOnExit: lifecycle.removeOnExit === true,
      ttlSeconds,
    },
    availability: {
      group: availabilityGroup,
      maxUnavailable,
    },
    readiness,
    liveness,
    labels,
    metadata: {
      source,
    },
  };
}

export async function loadSpec(filename, { expectedSha256 } = {}) {
  const resolved = path.resolve(filename);
  let bytes;
  try {
    bytes = await readFile(resolved);
  } catch (error) {
    throw new ValidationError([`Cannot read ${resolved}: ${error.message}`]);
  }

  if (expectedSha256 !== undefined &&
      createHash("sha256").update(bytes).digest("hex") !== expectedSha256) {
    throw new ValidationError(["Execution specification has changed since approval."]);
  }
  let document;
  try {
    const text = bytes.toString("utf8").replace(/^\uFEFF/u, "");
    document = /\.json$/i.test(resolved) ? JSON.parse(text) : YAML.parse(text);
  } catch (error) {
    throw new ValidationError([`Cannot parse ${resolved}: ${error.message}`]);
  }
  return normalizeSpec(document, { source: resolved });
}
