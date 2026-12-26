#!/usr/bin/env node
import { createHash, randomUUID } from "node:crypto";
import {
  readFile,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import { createNativeRuntime } from "../src/native/factory.js";
import { readSecureNativeExecutorJson } from "../src/native-executor-qualification.js";
import { createOperationContext } from "../src/native/contracts.js";
import {
  SandshimRpcServer,
  sandshimIpcPaths,
} from "../src/native/shim/sandshim-rpc.js";
import {
  assessSandshimIpcTransportSecurity,
  ensureSandshimIpcFilesystem,
  sandshimIpcSecurityPolicies,
  sandshimRpcTransports,
} from "../src/native/shim/windows-ipc-security.js";

function configArgument(argv) {
  if (argv.length !== 2 || argv[0] !== "--config" || !path.isAbsolute(argv[1])) {
    throw Object.assign(new Error("sandshim daemon requires --config <absolute-path>."), {
      code: "SANDSHIM_DAEMON_ARGUMENT_INVALID",
    });
  }
  return path.resolve(argv[1]);
}

async function configuration(filename) {
  const bytes = await readFile(filename);
  if (bytes.length > 64 * 1024) {
    throw Object.assign(new Error("sandshim daemon configuration is too large."), {
      code: "SANDSHIM_DAEMON_CONFIG_LIMIT",
    });
  }
  const value = JSON.parse(bytes.toString("utf8"));
  if (
    value?.schema !== "sandbox.native.sandshim-daemon-config/v1" ||
    !path.isAbsolute(value.root ?? "") ||
    !path.isAbsolute(value.crunExecutable ?? "") ||
    (value.workerExecutable !== null &&
      value.workerExecutable !== undefined &&
      !path.isAbsolute(value.workerExecutable)) ||
    (value.nsenterExecutable !== null &&
      value.nsenterExecutable !== undefined &&
      !path.isAbsolute(value.nsenterExecutable)) ||
    !Number.isSafeInteger(value.reconcileIntervalMs) ||
    value.reconcileIntervalMs < 250 ||
    value.reconcileIntervalMs > 60_000 ||
    !Object.values(sandshimIpcSecurityPolicies).includes(value.ipcSecurityPolicy) ||
    !Object.values(sandshimRpcTransports).includes(value.rpcTransport) ||
    (value.nativeExecutorQualificationRequired !== undefined && typeof value.nativeExecutorQualificationRequired !== "boolean") ||
    (value.nativeExecutorQualificationRequired === true &&
      (!path.isAbsolute(value.nativeExecutorTrustPolicyPath ?? "") ||
       !/^sha256:[a-f0-9]{64}$/u.test(value.nativeExecutorCandidateDigest ?? "")))
  ) {
    throw Object.assign(new Error("sandshim daemon configuration is invalid."), {
      code: "SANDSHIM_DAEMON_CONFIG_INVALID",
    });
  }
  const hasOwner = value.hostCapabilityTrustPolicyPath != null || value.hostCapabilityCandidateDigest != null;
  if (hasOwner && (!path.isAbsolute(value.hostCapabilityTrustPolicyPath ?? "") ||
      !/^sha256:[a-f0-9]{64}$/.test(value.hostCapabilityCandidateDigest ?? "")))
    throw new Error("Incomplete desktop trust policy binding");
  return Object.freeze({
    hostCapabilityTrustPolicy: hasOwner ? await readSecureNativeExecutorJson(value.hostCapabilityTrustPolicyPath, "host capability policy") : null,
    hostCapabilityCandidateDigest: value.hostCapabilityCandidateDigest ?? null,
    root: path.resolve(value.root),
    crunExecutable: path.resolve(value.crunExecutable),
    reconcileIntervalMs: value.reconcileIntervalMs,
    workerExecutable: value.workerExecutable
      ? path.resolve(value.workerExecutable)
      : null,
    nsenterExecutable: value.nsenterExecutable
      ? path.resolve(value.nsenterExecutable)
      : null,
    workerMaxLogBytes: value.workerMaxLogBytes,
    ipcSecurityPolicy: value.ipcSecurityPolicy,
    rpcTransport: value.rpcTransport,
    nativeExecutorQualificationRequired: value.nativeExecutorQualificationRequired === true,
    nativeExecutorTrustPolicyPath: value.nativeExecutorTrustPolicyPath
      ? path.resolve(value.nativeExecutorTrustPolicyPath)
      : null,
    nativeExecutorCandidateDigest: value.nativeExecutorCandidateDigest ?? null,
  });
}

async function writeMetadata(paths, metadata) {
  const temporary = path.join(paths.ipcRoot, `.daemon-${randomUUID()}.tmp`);
  await writeFile(temporary, `${JSON.stringify(metadata, null, 2)}\n`, {
    encoding: "utf8",
    mode: 0o600,
    flag: "wx",
  });
  await rename(temporary, paths.metadataPath);
  await ensureSandshimIpcFilesystem({
    lifecycleRoot: paths.lifecycleRoot,
    ipcRoot: paths.ipcRoot,
    files: [paths.tokenPath, paths.configPath, paths.metadataPath],
  });
}

async function removeOwnedMetadata(paths) {
  try {
    const metadata = JSON.parse(await readFile(paths.metadataPath, "utf8"));
    if (metadata.pid === process.pid) await rm(paths.metadataPath, { force: true });
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
}

async function main() {
  const configPath = configArgument(process.argv.slice(2));
  const bootstrapIpcRoot = path.dirname(configPath);
  const bootstrapLifecycleRoot = path.dirname(bootstrapIpcRoot);
  await ensureSandshimIpcFilesystem({
    lifecycleRoot: bootstrapLifecycleRoot,
    ipcRoot: bootstrapIpcRoot,
    files: [
      path.join(bootstrapIpcRoot, "token"),
      configPath,
      path.join(bootstrapIpcRoot, "daemon.json"),
    ],
  });
  const config = await configuration(configPath);
  const paths = sandshimIpcPaths(config.root);
  if (path.resolve(configPath).toLowerCase() !== paths.configPath.toLowerCase()) {
    throw Object.assign(new Error("sandshim daemon configuration path is invalid."), {
      code: "SANDSHIM_DAEMON_CONFIG_PATH_INVALID",
    });
  }
  const ipcSecurity = await ensureSandshimIpcFilesystem({
    lifecycleRoot: paths.lifecycleRoot,
    ipcRoot: paths.ipcRoot,
    files: [paths.tokenPath, paths.configPath, paths.metadataPath],
  });
  const transportSecurity = assessSandshimIpcTransportSecurity({
    policy: config.ipcSecurityPolicy,
    transport: config.rpcTransport,
  });
  const token = (await readFile(paths.tokenPath, "utf8")).trim();
  const nativeExecutorTrustPolicy = config.nativeExecutorQualificationRequired
    ? await readSecureNativeExecutorJson(config.nativeExecutorTrustPolicyPath, "native executor trust policy")
    : null;
  const runtime = await createNativeRuntime({
    ...config,
    nativeExecutorTrustPolicy,
    nativeExecutorQualificationRequired: config.nativeExecutorQualificationRequired,
  });
  const startedAt = new Date().toISOString();
  let monitor = Object.freeze({
    status: "starting",
    lastAttemptAt: null,
    lastSuccessAt: null,
    errorCode: null,
    recovery: runtime.supervisor.recoverySummary(),
  });
  let reconciling = false;
  let stopping = false;
  let stopResolve;
  const stopped = new Promise((resolve) => { stopResolve = resolve; });

  const reconcile = async () => {
    if (reconciling || stopping) return;
    reconciling = true;
    const attemptedAt = new Date().toISOString();
    try {
      const result = await runtime.api.reconcile({
        context: createOperationContext({
          operationId: `daemon-reconcile-${randomUUID()}`,
          requestId: `daemon-request-${randomUUID()}`,
          actor: {
            id: "sandshim-daemon",
            type: "service",
            roles: ["runtime-supervisor"],
          },
          source: "sandshim-daemon",
        }),
      });
      monitor = Object.freeze({
        status: "healthy",
        lastAttemptAt: attemptedAt,
        lastSuccessAt: new Date().toISOString(),
        errorCode: null,
        reconciled: result.reconciled.length,
        recovery: result.recovery,
      });
    } catch (error) {
      monitor = Object.freeze({
        status: "degraded",
        lastAttemptAt: attemptedAt,
        lastSuccessAt: monitor.lastSuccessAt,
        errorCode: String(error?.code ?? "SANDSHIM_RECONCILE_FAILED"),
        recovery: runtime.supervisor.recoverySummary(),
      });
    } finally {
      reconciling = false;
    }
  };

  let server;
  let timer;
  const stop = async () => {
    if (stopping) return;
    stopping = true;
    if (timer) clearInterval(timer);
    if (server) await server.close();
    await runtime.portPublisher?.close();
    await removeOwnedMetadata(paths);
    stopResolve();
  };

  server = new SandshimRpcServer({
    endpoint: config.rpcTransport === sandshimRpcTransports.loopbackTcp
      ? { host: "127.0.0.1", port: 0 }
      : paths.endpoint,
    token,
    api: runtime.api,
    healthDetails: () => monitor,
    onShutdown: stop,
    ipcSecurityPolicy: config.ipcSecurityPolicy,
    rpcTransport: config.rpcTransport,
  });
  try {
    await server.listen();
    await writeMetadata(paths, {
      schema: "sandbox.native.sandshim-daemon/v1",
      pid: process.pid,
      startedAt,
      endpoint: server.endpoint,
      rpcTransport: config.rpcTransport,
      tokenFingerprint: `sha256:${createHash("sha256").update(token).digest("hex")}`,
      reconcileIntervalMs: config.reconcileIntervalMs,
      security: Object.freeze({
        filesystem: process.platform === "win32"
          ? ipcSecurity.filesystemDacl
          : ipcSecurity.filesystemMode,
        namedPipeDacl: transportSecurity.namedPipeDacl,
        namedPipeDaclEnforced: transportSecurity.namedPipeDaclEnforced,
        allServerInstancesVerified: transportSecurity.allServerInstancesVerified,
        productionReady: transportSecurity.productionReady,
        policy: transportSecurity.policy,
        transport: transportSecurity.transport,
        bindBeforePublish: transportSecurity.bindBeforePublish,
      }),
    });
  } catch (error) {
    await server.close().catch(() => {});
    throw error;
  }

  timer = setInterval(() => void reconcile(), config.reconcileIntervalMs);
  timer.unref();
  setImmediate(() => void reconcile());
  process.once("SIGTERM", () => void stop());
  process.once("SIGINT", () => void stop());
  await stopped;
}

main().catch((error) => {
  console.error("sandshim startup failed", String(error.code ?? "UNKNOWN").replace(/[^A-Z0-9_]/g, ""), error.stack?.split("\n").find(l=>l.includes("file:"))?.trim() ?? "");
  process.exitCode = 1;
});
