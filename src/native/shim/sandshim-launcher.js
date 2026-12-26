import { spawn } from "node:child_process";
import { randomBytes, randomUUID } from "node:crypto";
import {
  readFile,
  rename,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { SandboxError } from "../../errors.js";
import {
  SandshimRpcClient,
  sandshimIpcPaths,
} from "./sandshim-rpc.js";
import {
  assessSandshimIpcTransportSecurity,
  ensureSandshimIpcFilesystem,
  sandshimIpcSecurityPolicies,
  selectSandshimRpcTransport,
} from "./windows-ipc-security.js";

const DEFAULT_ENTRYPOINT = fileURLToPath(
  new URL("../../../bin/sandshim-daemon.js", import.meta.url),
);

export class SandshimLauncherError extends SandboxError {
  constructor(message, { code = "SANDSHIM_LAUNCHER_ERROR", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "SandshimLauncherError";
  }
}

function filteredEnvironment() {
  const allowed = [
    "PATH",
    "Path",
    "SystemRoot",
    "WINDIR",
    "ComSpec",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "TZ",
  ];
  return Object.fromEntries(
    allowed
      .filter((key) => typeof process.env[key] === "string")
      .map((key) => [key, process.env[key]]),
  );
}

async function ensureToken(paths) {
  await ensureSandshimIpcFilesystem({
    lifecycleRoot: paths.lifecycleRoot,
    ipcRoot: paths.ipcRoot,
    files: [paths.tokenPath],
  });
  try {
    const existing = (await readFile(paths.tokenPath, "utf8")).trim();
    if (existing.length < 32 || existing.length > 512) {
      throw new SandshimLauncherError("Existing sandshim token is invalid.", {
        code: "SANDSHIM_TOKEN_INVALID",
      });
    }
    return existing;
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  const token = randomBytes(32).toString("base64url");
  try {
    await writeFile(paths.tokenPath, `${token}\n`, {
      encoding: "utf8",
      mode: 0o600,
      flag: "wx",
    });
    await ensureSandshimIpcFilesystem({
      lifecycleRoot: paths.lifecycleRoot,
      ipcRoot: paths.ipcRoot,
      files: [paths.tokenPath],
    });
    return token;
  } catch (error) {
    if (error.code !== "EEXIST") throw error;
    const raced = (await readFile(paths.tokenPath, "utf8")).trim();
    if (raced.length < 32 || raced.length > 512) {
      throw new SandshimLauncherError("Concurrent sandshim token is invalid.", {
        code: "SANDSHIM_TOKEN_INVALID",
      });
    }
    return raced;
  }
}

async function writeConfiguration(paths, configuration) {
  const temporary = path.join(
    paths.ipcRoot,
    `.daemon-config-${randomUUID()}.tmp`,
  );
  await writeFile(temporary, `${JSON.stringify(configuration, null, 2)}\n`, {
    encoding: "utf8",
    mode: 0o600,
    flag: "wx",
  });
  await rename(temporary, paths.configPath);
  await ensureSandshimIpcFilesystem({
    lifecycleRoot: paths.lifecycleRoot,
    ipcRoot: paths.ipcRoot,
    files: [paths.tokenPath, paths.configPath],
  });
}

function wait(delayMs) {
  return new Promise((resolve) => setTimeout(resolve, delayMs));
}

async function existingDaemon(root) {
  try {
    const client = await SandshimRpcClient.fromRoot({ root, timeoutMs: 500 });
    const health = await client.daemonHealth();
    return { client, health };
  } catch (error) {
    if ([
      "ENOENT",
      "SANDSHIM_RPC_UNAVAILABLE",
      "SANDSHIM_RPC_TIMEOUT",
      "SANDSHIM_RPC_RESPONSE_MISSING",
    ].includes(error.code)) return null;
    throw error;
  }
}

export async function startSandshimDaemon({
  root,
  crunExecutable,
  nodeExecutable = process.execPath,
  entrypoint = DEFAULT_ENTRYPOINT,
  startupTimeoutMs = 10_000,
  reconcileIntervalMs = 5_000,
  workerExecutable = null,
  nsenterExecutable = null,
  workerMaxLogBytes = 16 * 1024 * 1024,
  ipcSecurityPolicy = sandshimIpcSecurityPolicies.strict,
} = {}) {
  const paths = sandshimIpcPaths(root);
  if (!crunExecutable || !path.isAbsolute(crunExecutable)) {
    throw new SandshimLauncherError("crun executable path must be absolute.", {
      code: "SANDSHIM_CRUN_PATH_REQUIRED",
    });
  }
  if (!path.isAbsolute(nodeExecutable) || !path.isAbsolute(entrypoint)) {
    throw new SandshimLauncherError(
      "sandshim Node executable and entrypoint must be absolute.",
      { code: "SANDSHIM_PROCESS_PATH_INVALID" },
    );
  }
  if (workerExecutable && !path.isAbsolute(workerExecutable)) {
    throw new SandshimLauncherError("Native worker executable path must be absolute.", {
      code: "SANDSHIM_WORKER_PATH_INVALID",
    });
  }
  if (nsenterExecutable && !path.isAbsolute(nsenterExecutable)) {
    throw new SandshimLauncherError("nsenter executable path must be absolute.", {
      code: "SANDSHIM_NSENTER_PATH_INVALID",
    });
  }
  if (
    !Number.isSafeInteger(workerMaxLogBytes) ||
    workerMaxLogBytes < 64 * 1024 ||
    workerMaxLogBytes > 1024 * 1024 * 1024
  ) {
    throw new SandshimLauncherError("Native worker log limit is invalid.", {
      code: "SANDSHIM_WORKER_LOG_LIMIT_INVALID",
    });
  }
  if (
    !Number.isSafeInteger(reconcileIntervalMs) ||
    reconcileIntervalMs < 250 ||
    reconcileIntervalMs > 60_000
  ) {
    throw new SandshimLauncherError("Reconcile interval is invalid.", {
      code: "SANDSHIM_RECONCILE_INTERVAL_INVALID",
    });
  }

  const rpcTransport = selectSandshimRpcTransport({ policy: ipcSecurityPolicy });
  assessSandshimIpcTransportSecurity({
    policy: ipcSecurityPolicy,
    transport: rpcTransport,
  });

  await ensureToken(paths);
  await ensureSandshimIpcFilesystem({
    lifecycleRoot: paths.lifecycleRoot,
    ipcRoot: paths.ipcRoot,
    files: [paths.tokenPath, paths.configPath, paths.metadataPath],
  });
  const existing = await existingDaemon(paths.root);
  if (existing) {
    return Object.freeze({
      schema: "sandbox.native.sandshim-launch/v1",
      started: false,
      reused: true,
      pid: existing.health.pid,
      health: existing.health,
      client: existing.client,
    });
  }

  await writeConfiguration(paths, {
    schema: "sandbox.native.sandshim-daemon-config/v1",
    root: paths.root,
    crunExecutable: path.resolve(crunExecutable),
    reconcileIntervalMs,
    workerExecutable: workerExecutable ? path.resolve(workerExecutable) : null,
    nsenterExecutable: nsenterExecutable ? path.resolve(nsenterExecutable) : null,
    workerMaxLogBytes,
    ipcSecurityPolicy,
    rpcTransport,
  });

  const child = spawn(path.resolve(nodeExecutable), [
    path.resolve(entrypoint),
    "--config",
    paths.configPath,
  ], {
    detached: true,
    stdio: "ignore",
    windowsHide: true,
    shell: false,
    env: filteredEnvironment(),
  });
  let launchError = null;
  let exit = null;
  child.once("error", (error) => { launchError = error; });
  child.once("exit", (code, signal) => { exit = { code, signal }; });
  child.unref();

  const deadline = Date.now() + Math.max(1_000, Math.min(60_000, startupTimeoutMs));
  while (Date.now() < deadline) {
    if (launchError) {
      throw new SandshimLauncherError("sandshim daemon could not be launched.", {
        code: "SANDSHIM_PROCESS_LAUNCH_FAILED",
      });
    }
    const connected = await existingDaemon(paths.root);
    if (connected) {
      const owned = connected.health.pid === child.pid;
      return Object.freeze({
        schema: "sandbox.native.sandshim-launch/v1",
        started: owned,
        reused: !owned,
        pid: connected.health.pid,
        health: connected.health,
        client: connected.client,
      });
    }
    if (exit) {
      throw new SandshimLauncherError("sandshim daemon exited during startup.", {
        code: "SANDSHIM_PROCESS_EXITED",
        details: { exitCode: exit.code, signal: exit.signal },
      });
    }
    await wait(50);
  }
  throw new SandshimLauncherError("sandshim daemon startup timed out.", {
    code: "SANDSHIM_STARTUP_TIMEOUT",
  });
}

export async function stopSandshimDaemon({ root } = {}) {
  const existing = await existingDaemon(root);
  if (!existing) {
    return Object.freeze({
      schema: "sandbox.native.sandshim-stop/v1",
      stopped: false,
      alreadyStopped: true,
    });
  }
  const result = await existing.client.shutdown();
  return Object.freeze({
    schema: "sandbox.native.sandshim-stop/v1",
    stopped: result.accepted === true,
    alreadyStopped: false,
    pid: result.pid,
  });
}
