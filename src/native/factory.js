import { mkdir } from "node:fs/promises";
import path from "node:path";
import { SandboxError } from "../errors.js";
import { CrunBackend } from "./backend/crun-backend.js";
import { CgroupV2StatsReader } from "./cgroup-stats.js";
import { ContentAddressableStore } from "./content-store.js";
import {
  NativeImageMetadataStore,
  NativeImageService,
} from "./image-store.js";
import { NativeLifecycleStore } from "./lifecycle-store.js";
import { NativeRecoveryJournal } from "./recovery-journal.js";
import { OciSpecCompiler } from "./oci-spec-compiler.js";
import { OciRegistryClient } from "./registry-client.js";
import { NativeRootfsService } from "./rootfs-service.js";
import { SandshimSupervisor } from "./shim/sandshim-supervisor.js";
import { SandshimTerminalManager } from "./shim/sandshim-terminal.js";
import { SandshimWorkerLauncher } from "./shim/sandshim-worker.js";
import { NativeSnapshotManager } from "./snapshot-manager.js";
import { NativeRuntimeApi } from "./api.js";
import { NativePortPublisher } from "./port-publisher.js";
import { LinuxNetworkNamespaceRelay } from "./linux-network-namespace.js";

export class NativeRuntimeFactoryError extends SandboxError {
  constructor(message, { code = "NATIVE_RUNTIME_FACTORY_ERROR", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "NativeRuntimeFactoryError";
  }
}

export async function createNativeRuntime({
  root,
  crunExecutable,
  credentialsProvider = null,
  fetchImpl = globalThis.fetch,
  allowInsecureLocalhost = false,
  maxBlobBytes,
  backendExecutor,
  workerExecutable = null,
  workerMaxLogBytes,
  nsenterExecutable = null,
  cgroupStatsReader,
  recoveryJournal = null,
  hostCapabilityTrustPolicy = null,
  hostCapabilityCandidateDigest = null,
  nativeExecutorTrustPolicy = null,
  nativeExecutorCandidateDigest = null,
  nativeExecutorClock = undefined,
  nativeExecutorInspector = null,
  nativeExecutorQualificationRequired = false,
} = {}) {
  if (!root || !path.isAbsolute(root)) {
    throw new NativeRuntimeFactoryError("Native runtime root must be absolute.", {
      code: "NATIVE_RUNTIME_ROOT_REQUIRED",
    });
  }
  if (!crunExecutable || !path.isAbsolute(crunExecutable)) {
    throw new NativeRuntimeFactoryError("crun executable path must be absolute.", {
      code: "NATIVE_RUNTIME_CRUN_REQUIRED",
    });
  }
  if (nsenterExecutable && !path.isAbsolute(nsenterExecutable)) {
    throw new NativeRuntimeFactoryError("nsenter executable path must be absolute.", {
      code: "NATIVE_RUNTIME_NSENTER_PATH_INVALID",
    });
  }

  const resolvedRoot = path.resolve(root);
  const backendRoot = path.join(resolvedRoot, "runtime", "crun");
  const bundleRoot = path.join(resolvedRoot, "bundles");
  await Promise.all([
    mkdir(resolvedRoot, { recursive: true, mode: 0o700 }),
    mkdir(backendRoot, { recursive: true, mode: 0o700 }),
  ]);

  const contentStore = new ContentAddressableStore({
    root: resolvedRoot,
    ...(maxBlobBytes === undefined ? {} : { maxBlobBytes }),
  });
  const metadataStore = new NativeImageMetadataStore({ root: resolvedRoot });
  const registryClient = new OciRegistryClient({
    contentStore,
    fetchImpl,
    credentialsProvider,
    allowInsecureLocalhost,
  });
  const imageService = new NativeImageService({
    contentStore,
    metadataStore,
    registryClient,
  });
  const snapshotManager = new NativeSnapshotManager({
    root: resolvedRoot,
    contentStore,
  });
  const specCompiler = new OciSpecCompiler({ bundleRoot });
  const rootfsService = new NativeRootfsService({
    contentStore,
    imageService,
    snapshotManager,
    specCompiler,
  });
  const lifecycleStore = new NativeLifecycleStore({ root: resolvedRoot });
  const configuredRecoveryJournal = recoveryJournal ?? new NativeRecoveryJournal({
    lifecycleStore,
  });
  const backend = new CrunBackend({
    executable: path.resolve(crunExecutable),
    root: backendRoot,
    ...(backendExecutor ? { executor: backendExecutor } : {}),
  });
  const workerLauncher = workerExecutable
    ? new SandshimWorkerLauncher({
        root: resolvedRoot,
        executable: path.resolve(workerExecutable),
        crunExecutable: path.resolve(crunExecutable),
        runtimeRoot: backendRoot,
        ...(workerMaxLogBytes === undefined
          ? {}
          : { maxLogBytes: workerMaxLogBytes }),
      })
    : null;
  const statsCandidate = cgroupStatsReader === undefined
    ? new CgroupV2StatsReader()
    : cgroupStatsReader;
  let statsReader = null;
  let statsProbe = Object.freeze({
    schema: "sandbox.native.cgroup-v2-stats-probe/v1",
    available: false,
    reason: process.platform === "linux"
      ? "reader-unconfigured"
      : "platform-unsupported",
  });
  if (
    process.platform === "linux" &&
    typeof statsCandidate?.probe === "function" &&
    typeof statsCandidate?.snapshot === "function"
  ) {
    try {
      const observed = await statsCandidate.probe();
      if (
        observed?.schema === "sandbox.native.cgroup-v2-stats-probe/v1" &&
        observed.available === true
      ) {
        statsProbe = Object.freeze({
          schema: observed.schema,
          available: true,
          reason: null,
          controllers: Object.freeze([...(observed.controllers ?? [])]),
        });
        statsReader = statsCandidate;
      } else {
        statsProbe = Object.freeze({
          schema: "sandbox.native.cgroup-v2-stats-probe/v1",
          available: false,
          reason: String(observed?.reason ?? "cgroup-v2-unavailable"),
        });
      }
    } catch {
      statsProbe = Object.freeze({
        schema: "sandbox.native.cgroup-v2-stats-probe/v1",
        available: false,
        reason: "cgroup-v2-unavailable",
      });
    }
  }
  const terminalManager = process.platform === "linux" && workerLauncher
    ? new SandshimTerminalManager({
        root: resolvedRoot,
        workerLauncher,
      })
    : null;
  const namespaceRelay = process.platform === "linux"
    ? new LinuxNetworkNamespaceRelay({
        ...(nsenterExecutable
          ? { nsenterExecutable: path.resolve(nsenterExecutable) }
          : {}),
      })
    : null;
  const portPublisher = new NativePortPublisher({
    ...(namespaceRelay ? { namespaceRelay } : {}),
  });
  const supervisor = new SandshimSupervisor({
    root: resolvedRoot,
    backend,
    rootfsService,
    lifecycleStore,
    workerLauncher,
    terminalManager,
    statsReader,
    recoveryJournal: configuredRecoveryJournal,
    portPublisher,
    hostCapabilityTrustPolicy,
    hostCapabilityCandidateDigest,
    nativeExecutorTrustPolicy,
    nativeExecutorCandidateDigest,
    nativeExecutorClock,
    nativeExecutorInspector,
    nativeExecutorQualificationRequired,
  });
  await supervisor.initialize();
  const api = new NativeRuntimeApi({ implementation: supervisor });

  return Object.freeze({
    schema: "sandbox.native.runtime-components/v1",
    root: resolvedRoot,
    api,
    backend,
    contentStore,
    imageService,
    lifecycleStore,
    metadataStore,
    recoveryJournal: configuredRecoveryJournal,
    rootfsService,
    snapshotManager,
    specCompiler,
    statsProbe,
    statsReader,
    supervisor,
    terminalManager,
    workerLauncher,
    portPublisher,
    namespaceRelay,
  });
}
