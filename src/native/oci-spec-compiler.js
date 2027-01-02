// Modified 2027-01-01 for the reviewed Community source build.
import { createHash, randomUUID } from "node:crypto";
import {
  lstat,
  mkdir,
  readFile,
  readdir,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import { SandboxError } from "../errors.js";
import { assertOperationContext } from "./contracts.js";
import { assertDescriptor, sha256Digest } from "./oci-utils.js";
import { consumeWeightMount } from './model-cache.js';
import { consumeVolumeMount } from './retained-volume.js';
import { consumeDeviceAdmission } from './device-authority.js';
import { managedDataMount } from './managed-data-mount.js';

const DEFAULT_CAPABILITIES = Object.freeze([
  "CAP_AUDIT_WRITE",
  "CAP_CHOWN",
  "CAP_DAC_OVERRIDE",
  "CAP_FOWNER",
  "CAP_FSETID",
  "CAP_KILL",
  "CAP_MKNOD",
  "CAP_NET_BIND_SERVICE",
  "CAP_NET_RAW",
  "CAP_SETFCAP",
  "CAP_SETGID",
  "CAP_SETPCAP",
  "CAP_SETUID",
  "CAP_SYS_CHROOT",
]);

export class OciSpecCompilerError extends SandboxError {
  constructor(message, { code = "OCI_SPEC_COMPILATION_FAILED", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "OciSpecCompilerError";
  }
}

function identifier(value, field) {
  const normalized = String(value ?? "").trim();
  if (!/^[a-z0-9][a-z0-9._-]{0,127}$/.test(normalized)) {
    throw new OciSpecCompilerError(`${field} is invalid.`, {
      code: "OCI_SPEC_ID_INVALID",
      details: { field },
    });
  }
  return normalized;
}

function canonicalize(value) {
  if (Array.isArray(value)) return value.map(canonicalize);
  if (!value || typeof value !== "object") return value;
  return Object.fromEntries(
    Object.keys(value)
      .filter((key) => value[key] !== undefined)
      .sort()
      .map((key) => [key, canonicalize(value[key])]),
  );
}

function canonicalBytes(value) {
  return Buffer.from(`${JSON.stringify(canonicalize(value), null, 2)}\n`);
}

function numericUser(value) {
  const normalized = String(value ?? "0:0").trim();
  const match = /^(\d+)(?::(\d+))?$/.exec(normalized);
  if (!match) {
    throw new OciSpecCompilerError(
      "Native OCI compilation currently requires a numeric user[:group].",
      { code: "OCI_SPEC_USER_UNRESOLVED" },
    );
  }
  const uid = Number(match[1]);
  const gid = Number(match[2] ?? match[1]);
  if (
    !Number.isSafeInteger(uid) ||
    !Number.isSafeInteger(gid) ||
    uid > 0xffffffff ||
    gid > 0xffffffff
  ) {
    throw new OciSpecCompilerError("OCI user or group is out of range.", {
      code: "OCI_SPEC_USER_INVALID",
    });
  }
  return { uid, gid };
}

function normalizedCapability(value) {
  const capability = String(value ?? "").trim().toUpperCase();
  if (capability === "ALL") return capability;
  const prefixed = capability.startsWith("CAP_")
    ? capability
    : `CAP_${capability}`;
  if (!/^CAP_[A-Z0-9_]+$/.test(prefixed)) {
    throw new OciSpecCompilerError("OCI capability name is invalid.", {
      code: "OCI_SPEC_CAPABILITY_INVALID",
    });
  }
  return prefixed;
}

function capabilities(security = {}) {
  const dropped = new Set((security.capDrop ?? []).map(normalizedCapability));
  const added = new Set((security.capAdd ?? []).map(normalizedCapability));
  if (added.has("ALL")) {
    throw new OciSpecCompilerError("capAdd=ALL is denied by the Native compiler.", {
      code: "OCI_SPEC_CAPABILITY_ALL_DENIED",
    });
  }
  let result = dropped.has("ALL")
    ? []
    : DEFAULT_CAPABILITIES.filter((capability) => !dropped.has(capability));
  result = [...new Set([...result, ...added])].sort();
  return Object.freeze({
    bounding: result,
    effective: result,
    inheritable: [],
    permitted: result,
    ambient: [],
  });
}

function memoryBytes(value) {
  if (value === null || value === undefined || value === "") return null;
  const match = /^(\d+(?:\.\d+)?)\s*(b|k|kb|ki|kib|m|mb|mi|mib|g|gb|gi|gib)?$/i.exec(
    String(value).trim(),
  );
  if (!match) {
    throw new OciSpecCompilerError("Memory limit is invalid.", {
      code: "OCI_SPEC_MEMORY_INVALID",
    });
  }
  const units = {
    b: 1,
    k: 1024,
    kb: 1024,
    ki: 1024,
    kib: 1024,
    m: 1024 ** 2,
    mb: 1024 ** 2,
    mi: 1024 ** 2,
    mib: 1024 ** 2,
    g: 1024 ** 3,
    gb: 1024 ** 3,
    gi: 1024 ** 3,
    gib: 1024 ** 3,
  };
  const bytes = Math.round(Number(match[1]) * (units[match[2]?.toLowerCase()] ?? 1));
  if (!Number.isSafeInteger(bytes) || bytes < 1) {
    throw new OciSpecCompilerError("Memory limit is out of range.", {
      code: "OCI_SPEC_MEMORY_INVALID",
    });
  }
  return bytes;
}

import { batchSeccomp, containerSeccomp, interactiveSeccomp, activatedServiceSeccomp } from "./batch-profile.js";

function resourceLimits(resources = {}, batch = false) {
  const cpus = resources.cpus === null || resources.cpus === undefined
    ? null
    : Number(resources.cpus);
  if (cpus !== null && (!Number.isFinite(cpus) || cpus <= 0 || cpus > 1024)) {
    throw new OciSpecCompilerError("CPU limit is invalid.", {
      code: "OCI_SPEC_CPU_INVALID",
    });
  }
  const memory = memoryBytes(resources.memory);
  const pids = resources.pids === undefined ? null : Number(resources.pids);
  if (pids !== null && (!Number.isSafeInteger(pids) || pids < 16 || pids > 32768)) {
    throw new OciSpecCompilerError("Process limit must be an integer from 16 through 32768.", {
      code: "OCI_SPEC_PIDS_INVALID",
    });
  }
  return {
    ...(cpus === null
      ? {}
      : { cpu: { period: 100_000, quota: Math.round(cpus * 100_000) } }),
    ...(memory === null ? {} : { memory: { limit: memory, ...(batch ? { swap: memory } : {}) } }),
    ...(pids === null ? {} : { pids: { limit: pids } }),
  };
}

function environment(spec, imageConfig) {
  const values = new Map();
  for (const entry of imageConfig?.config?.Env ?? []) {
    const normalized = String(entry);
    const equals = normalized.indexOf("=");
    if (normalized.includes("\0")) {
      throw new OciSpecCompilerError("Image environment contains NUL.", {
        code: "OCI_SPEC_ENV_INVALID",
      });
    }
    if (equals > 0) {
      const name = normalized.slice(0, equals);
      if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
        throw new OciSpecCompilerError("Image environment name is invalid.", {
          code: "OCI_SPEC_ENV_INVALID",
        });
      }
      values.set(name, normalized.slice(equals + 1));
    }
  }
  for (const [name, value] of Object.entries(spec.env ?? {})) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*$/.test(name)) {
      throw new OciSpecCompilerError("Environment variable name is invalid.", {
        code: "OCI_SPEC_ENV_INVALID",
      });
    }
    const normalized = String(value);
    if (normalized.includes("\0")) {
      throw new OciSpecCompilerError("Environment value contains NUL.", {
        code: "OCI_SPEC_ENV_INVALID",
      });
    }
    values.set(name, normalized);
  }
  return [...values.entries()]
    .sort(([left], [right]) => left.localeCompare(right))
    .map(([name, value]) => `${name}=${value}`);
}

function processArgs(spec, imageConfig) {
  if ((spec.command ?? []).length > 0) {
    const requested = spec.command.map(String);
    if (requested.some((argument) => argument.includes("\0"))) {
      throw new OciSpecCompilerError("OCI process args contain NUL.", {
        code: "OCI_SPEC_COMMAND_INVALID",
      });
    }
    return requested;
  }
  const entrypoint = imageConfig?.config?.Entrypoint ?? [];
  const command = imageConfig?.config?.Cmd ?? [];
  const result = [...entrypoint, ...command].map(String);
  if (result.length === 0) {
    throw new OciSpecCompilerError("OCI process args are not configured.", {
      code: "OCI_SPEC_COMMAND_REQUIRED",
    });
  }
  if (result.some((argument) => argument.includes("\0"))) {
    throw new OciSpecCompilerError("OCI image process args contain NUL.", {
      code: "OCI_SPEC_COMMAND_INVALID",
    });
  }
  return result;
}

function workingDirectory(value) {
  const directory = String(value || "/");
  if (!directory.startsWith("/") || directory.includes("\0")) {
    throw new OciSpecCompilerError("OCI working directory must be absolute.", {
      code: "OCI_SPEC_CWD_INVALID",
    });
  }
  return path.posix.normalize(directory);
}

function linuxNamespaces(security, rootless) {
  const namespaces = ["pid", "ipc", "uts", "mount", "cgroup"];
  if (security.network !== "host") namespaces.push("network");
  if (rootless) namespaces.push("user");
  return namespaces.sort().map((type) => ({ type }));
}

function canonicalId(value) {
  if (typeof value === "number") return value;
  return typeof value === "string" && /^(?:0|[1-9][0-9]*)$/.test(value) ? Number(value) : NaN;
}

export function validateRootlessMapping(values, field) {
  if (!Array.isArray(values) || values.length === 0) {
    throw new OciSpecCompilerError(`${field} is required for rootless mode.`, {
      code: "OCI_ROOTLESS_MAPPING_REQUIRED",
      details: { field },
    });
  }
  if(values.length>340) throw new OciSpecCompilerError("Too many rootless ranges.", {
    code: "OCI_ROOTLESS_MAPPING_INVALID", details:{field},
  });
  const allocated = [];
  return values.map((value) => {
    const containerID = canonicalId(value?.containerID);
    const hostID = canonicalId(value?.hostID);
    const size = canonicalId(value?.size);
    if (
      ![containerID, hostID, size].every(Number.isSafeInteger) ||
      containerID < 0 ||
      hostID <= 0 || size < 1 ||
      containerID + size > 0xffffffff || hostID + size > 0xffffffff ||
      allocated.some(other =>
        (containerID < other.containerID + other.size && other.containerID < containerID + size) ||
        (hostID < other.hostID + other.size && other.hostID < hostID + size))
    ) {
      throw new OciSpecCompilerError(`${field} entry is invalid.`, {
        code: "OCI_ROOTLESS_MAPPING_INVALID",
        details: { field },
      });
    }
    allocated.push({ containerID, hostID, size });
    return { containerID, hostID, size };
  });
}

async function directoryState(filename) {
  try {
    const state = await lstat(filename);
    return state.isDirectory() && !state.isSymbolicLink();
  } catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
}

export class OciSpecCompiler {
  constructor({ bundleRoot } = {}) {
    if (!bundleRoot) {
      throw new OciSpecCompilerError("OCI bundle root is required.", {
        code: "OCI_BUNDLE_ROOT_REQUIRED",
      });
    }
    this.bundleRoot = path.resolve(bundleRoot);
    this.temporaryRoot = path.join(this.bundleRoot, ".tmp");
  }

  async initialize() {
    await Promise.all([
      mkdir(this.bundleRoot, { recursive: true, mode: 0o700 }),
      mkdir(this.temporaryRoot, { recursive: true, mode: 0o700 }),
    ]);
    return this;
  }

  async compileSpec({
    containerId,
    spec,
    snapshot,
    image,
    imageConfig = {},
    operation,
    workloadAdmission,
    deviceAdmission,
    weightAdmission,
    volumeAdmission,
    rootless = false,
    uidMappings = [],
    gidMappings = [],
  } = {}) {
    await this.initialize();
    const id = identifier(containerId, "containerId");
    assertOperationContext(operation);
    if (!spec || typeof spec !== "object" || !snapshot?.rootfsPath) {
      throw new OciSpecCompilerError("Spec and snapshot metadata are required.", {
        code: "OCI_SPEC_INPUT_INVALID",
      });
    }
    if (!(await directoryState(snapshot.rootfsPath))) {
      throw new OciSpecCompilerError("Snapshot rootfs is missing or unsafe.", {
        code: "OCI_SPEC_ROOTFS_INVALID",
      });
    }
    if ((spec.volumes ?? []).length > 0 || (spec.workspaces ?? []).length > 0) {
      throw new OciSpecCompilerError(
        "Native host mounts require the P1-005 mount admission policy.",
        { code: "OCI_MOUNT_POLICY_REQUIRED" },
      );
    }
    if (Object.keys(spec.secrets ?? {}).length > 0) {
      throw new OciSpecCompilerError(
        "Native secret references require a transient injection provider.",
        { code: "OCI_SECRET_INJECTION_REQUIRED" },
      );
    }
    const manifest = assertDescriptor(image?.manifest, "image.manifest");
    if (
      snapshot.imageManifestDigest &&
      snapshot.imageManifestDigest !== manifest.digest
    ) {
      throw new OciSpecCompilerError("Snapshot does not match the image manifest.", {
        code: "OCI_SPEC_IMAGE_MISMATCH",
      });
    }
    const security = spec.security ?? {};
    const writable = security.isolationProfile === "container-v1";
    const activated = security.isolationProfile === "rootless-service-v1";
    const interactive = activated || security.isolationProfile === "rootless-interactive-v1";
    if (interactive && (!rootless || security.readOnlyRootFilesystem !== true ||
        security.noNewPrivileges !== true || security.network !== "none" ||
        security.capAdd?.length || !security.capDrop?.includes("ALL") ||
        spec.ports?.length || spec.managedData || !/^[1-9][0-9]*:[1-9][0-9]*$/.test(security.user))) {
      throw new OciSpecCompilerError("Rootless interactive isolation is not negotiable.", {
        code: "ROOTLESS_PROFILE_REQUIRED",
      });
    }
    if ((writable || snapshot.copyMode === "private-container") &&
        (!writable || snapshot.copyMode !== "private-container" ||
         security.readOnlyRootFilesystem !== false || security.noNewPrivileges !== true ||
         security.network !== "none" || security.capAdd?.length ||
         !security.capDrop?.includes("ALL") || spec.volumes?.length || spec.workspaces?.length ||
         spec.managedData || spec.ports?.length ||
         workloadAdmission?.workloadIr?.effective?.filesystem?.root?.readOnly !== false))
      throw new OciSpecCompilerError("A private writable root needs explicit admission.",
        { code: "OCI_SPEC_ROOTFS_INVALID" });
    if (snapshot.copyMode === "private-batch" &&
        (security.readOnlyRootFilesystem !== true || security.isolationProfile !== "batch-v1"))
      throw new OciSpecCompilerError("Batch snapshots require the read-only batch profile.",
        { code: "OCI_SPEC_ROOTFS_INVALID" });
    const rootfsPath = path.resolve(snapshot.rootfsPath);
    const specDigest = sha256Digest(canonicalBytes(spec));
    const user = numericUser(security.user ?? imageConfig?.config?.User ?? "0:0");
    if (spec.gpu?.required || spec.resources?.gpu?.required || spec.resources?.gpu?.count || spec.gpu?.count ||
        ((deviceAdmission !== undefined || weightAdmission !== undefined) && (!interactive || !rootless))) {
      throw new OciSpecCompilerError("A reserved device capability is required.", {code:"GPU_PERMIT_REQUIRED"});
    }
    if (spec.weights || spec.resources?.weights) {
      throw new OciSpecCompilerError("An admitted model package is required.", {code:"MODEL_PERMIT_REQUIRED"});
    }
    if (volumeAdmission !== undefined && (!interactive || !rootless || workloadAdmission !== undefined))
      throw new OciSpecCompilerError("Retained data needs the private rootless profile.", {code:"VOLUME_PERMIT_REQUIRED"});
    const retained = consumeVolumeMount(volumeAdmission,id,rootfsPath,security.user);
    const weights = consumeWeightMount(weightAdmission,id,rootfsPath,security.user);
    const gpuMounts = consumeDeviceAdmission(deviceAdmission,id,security.user,rootfsPath,deviceAdmission !== undefined);
    const dataMounts = await managedDataMount({bundleRoot:this.bundleRoot,containerId:id,spec,workloadAdmission,rootless,user});
    const config = {
      ociVersion: "1.1.0",
      process: {
        terminal: false,
        user,
        args: processArgs(spec, imageConfig),
        env: environment(spec, imageConfig),
        cwd: workingDirectory(imageConfig?.config?.WorkingDir),
        capabilities: capabilities(security),
        rlimits: [{ type: "RLIMIT_NOFILE", hard: 1024, soft: 1024 }],
        noNewPrivileges: security.noNewPrivileges !== false,
      },
      root: {
        path: rootfsPath,
        readonly: security.readOnlyRootFilesystem === true,
      },
      hostname: String(spec.name ?? id).slice(0, 63),
      mounts: [
        ...dataMounts,
        ...(interactive ? [{destination:"/tmp",type:"tmpfs",source:"tmpfs",
          options:["nosuid","nodev","noexec","size=16777216","mode=1777"]}] : []),
        { destination: "/proc", type: "proc", source: "proc" },
        {
          destination: "/dev",
          type: "tmpfs",
          source: "tmpfs",
          options: ["nosuid", "strictatime", "mode=755", "size=65536k"],
        },
        {
          destination: "/dev/pts",
          type: "devpts",
          source: "devpts",
          options: ["nosuid", "noexec", "newinstance", "ptmxmode=0666", "mode=0620"],
        },
        {
          destination: "/dev/shm",
          type: "tmpfs",
          source: "shm",
          options: ["nosuid", "noexec", "nodev", "mode=1777", "size=65536k"],
        },
        {
          destination: "/sys",
          type: "sysfs",
          source: "sysfs",
          options: ["nosuid", "noexec", "nodev", "ro"],
        },
        ...gpuMounts,
        ...weights,
        ...retained,
      ],
      linux: {
        namespaces: linuxNamespaces(security, rootless),
        resources: resourceLimits(spec.resources, writable || security.isolationProfile === "batch-v1"),
        ...(interactive ? { seccomp: (activated || gpuMounts.length) ? activatedServiceSeccomp() : interactiveSeccomp() } : writable ? { seccomp: containerSeccomp() } : security.isolationProfile === "batch-v1" ? { seccomp: batchSeccomp() } : {}),
        maskedPaths: [
          "/proc/acpi",
          "/proc/asound",
          "/proc/kcore",
          "/proc/keys",
          "/proc/latency_stats",
          "/proc/sched_debug",
          "/proc/scsi",
          "/proc/timer_list",
          "/proc/timer_stats",
          "/sys/firmware",
        ],
        readonlyPaths: [
          "/proc/bus",
          "/proc/fs",
          "/proc/irq",
          "/proc/sys",
          "/proc/sysrq-trigger",
        ],
        ...(rootless
          ? {
              uidMappings: validateRootlessMapping(uidMappings, "uidMappings"),
              gidMappings: validateRootlessMapping(gidMappings, "gidMappings"),
            }
          : {}),
      },
      annotations: {
        "dev.stackliner.sandbox.name": String(spec.name ?? id),
        "dev.stackliner.native.container-id": id,
        "dev.stackliner.native.image-digest": manifest.digest,
        "dev.stackliner.native.operation-id": operation.operationId,
        "dev.stackliner.native.snapshot-id": String(snapshot.id ?? "base"),
        "dev.stackliner.native.spec-digest": specDigest,
      },
    };
    const bytes = canonicalBytes(config);
    const digest = sha256Digest(bytes);
    const finalDirectory = path.join(this.bundleRoot, id);
    if (await directoryState(finalDirectory)) {
      const existing = await readFile(path.join(finalDirectory, "config.json"));
      if (sha256Digest(existing) !== digest) {
        throw new OciSpecCompilerError("OCI bundle already exists with other content.", {
          code: "OCI_BUNDLE_CONFLICT",
        });
      }
      return Object.freeze({
        schema: "sandbox.native.oci-bundle/v1",
        containerId: id,
        bundlePath: finalDirectory,
        rootfsPath,
        configDigest: digest,
        specDigest,
        deduplicated: true,
      });
    }
    const temporary = path.join(this.temporaryRoot, `${id}-${randomUUID()}`);
    await mkdir(temporary, { recursive: true, mode: 0o700 });
    try {
      await writeFile(path.join(temporary, "config.json"), bytes, {
        mode: 0o600,
        flag: "wx",
      });
      await writeFile(
        path.join(temporary, "bundle.json"),
        `${JSON.stringify({
          schema: "sandbox.native.bundle-metadata/v1",
          containerId: id,
          configDigest: digest,
          specDigest,
          imageManifestDigest: manifest.digest,
          snapshotId: snapshot.id ?? null,
          operationId: operation.operationId,
          createdAt: new Date().toISOString(),
        }, null, 2)}\n`,
        { encoding: "utf8", mode: 0o600, flag: "wx" },
      );
      await rename(temporary, finalDirectory);
    } catch (error) {
      await rm(temporary, { recursive: true, force: true });
      throw error;
    }
    return Object.freeze({
      schema: "sandbox.native.oci-bundle/v1",
      containerId: id,
      bundlePath: finalDirectory,
      rootfsPath,
      configDigest: digest,
      specDigest,
      deduplicated: false,
    });
  }

  async removeBundle(requestedId) {
    const id = identifier(
      requestedId?.containerId ?? requestedId,
      "containerId",
    );
    const directory = path.join(this.bundleRoot, id);
    const existed = await directoryState(directory);
    await rm(directory, { recursive: true, force: true });
    return Object.freeze({ removed: existed, containerId: id });
  }

  async garbageCollectOrphans() {
    await this.initialize();
    const removed = [];
    for (const name of await readdir(this.temporaryRoot)) {
      await rm(path.join(this.temporaryRoot, name), {
        recursive: true,
        force: true,
      });
      removed.push(name);
    }
    return Object.freeze({
      schema: "sandbox.native.bundle-gc/v1",
      removed: Object.freeze(removed.sort()),
    });
  }
}
