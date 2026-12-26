import { spawn } from "node:child_process";
import {
  chmod,
  lstat,
  mkdir,
} from "node:fs/promises";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { SandboxError } from "../../errors.js";

const ACL_HELPER = fileURLToPath(
  new URL("../../../windows/security/Set-SandshimIpcAcl.ps1", import.meta.url),
);
const ALLOWED_FILES = new Set([
  "token",
  "daemon-config.json",
  "daemon.json",
]);
const OUTPUT_LIMIT = 64 * 1024;

export const sandshimIpcSecurityCapabilities = Object.freeze({
  schema: "sandbox.native.sandshim-ipc-security-capabilities/v1",
  windowsFilesystemDacl: "enforced",
  windowsNamedPipeDacl: "unverified",
  windowsNamedPipeDaclEnforced: false,
  windowsNamedPipeAllInstancesVerified: false,
  windowsNamedPipeCreationBoundary: "node-net-libuv-default-security-descriptor",
  windowsLoopbackAuthenticatedTransport: "enforced",
  windowsLoopbackBindBeforePublish: true,
  windowsLoopbackMutualHmac: true,
  posixFilesystemMode: "0700-directories/0600-files",
});

// Node net exposes only readableAll/writableAll through uv_pipe_chmod. On
// Windows libuv 1.52.1 that operation adds an Everyone ACE to the currently
// stored handle, while each current and future accept instance is created by
// CreateNamedPipeW with a null SECURITY_ATTRIBUTES pointer. A post-bind ACL
// change therefore cannot prove that every instance is protected.

export const sandshimIpcSecurityPolicies = Object.freeze({
  strict: "strict",
  developmentFallback: "development-authenticated-filesystem-fallback",
});

export const sandshimRpcTransports = Object.freeze({
  windowsNamedPipe: "windows-named-pipe",
  loopbackTcp: "authenticated-loopback-tcp",
  unixSocket: "unix-domain-socket",
});

export function selectSandshimRpcTransport({
  platform = process.platform,
  policy = sandshimIpcSecurityPolicies.strict,
} = {}) {
  if (!Object.values(sandshimIpcSecurityPolicies).includes(policy)) {
    throw new SandshimIpcSecurityError("IPC security policy is invalid.", {
      code: "SANDSHIM_IPC_SECURITY_POLICY_INVALID",
    });
  }
  if (platform !== "win32") return sandshimRpcTransports.unixSocket;
  return policy === sandshimIpcSecurityPolicies.strict
    ? sandshimRpcTransports.loopbackTcp
    : sandshimRpcTransports.windowsNamedPipe;
}

export class SandshimIpcSecurityError extends SandboxError {
  constructor(message, { code = "SANDSHIM_IPC_SECURITY_ERROR", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "SandshimIpcSecurityError";
  }
}

export function assessSandshimIpcTransportSecurity({
  platform = process.platform,
  policy = sandshimIpcSecurityPolicies.strict,
  transport = selectSandshimRpcTransport({ platform, policy }),
} = {}) {
  if (!Object.values(sandshimIpcSecurityPolicies).includes(policy)) {
    throw new SandshimIpcSecurityError("IPC security policy is invalid.", {
      code: "SANDSHIM_IPC_SECURITY_POLICY_INVALID",
    });
  }
  const windows = platform === "win32";
  if (!Object.values(sandshimRpcTransports).includes(transport)) {
    throw new SandshimIpcSecurityError("RPC transport is invalid.", {
      code: "SANDSHIM_RPC_TRANSPORT_INVALID",
    });
  }
  if (
    (windows && transport === sandshimRpcTransports.unixSocket) ||
    (!windows && transport !== sandshimRpcTransports.unixSocket)
  ) {
    throw new SandshimIpcSecurityError("RPC transport does not match the platform.", {
      code: "SANDSHIM_RPC_TRANSPORT_INVALID",
    });
  }
  const namedPipe = transport === sandshimRpcTransports.windowsNamedPipe;
  const loopback = transport === sandshimRpcTransports.loopbackTcp;
  const productionReady = !namedPipe;
  const report = Object.freeze({
    schema: "sandbox.native.sandshim-transport-security/v1",
    policy,
    platform,
    transport,
    filesystemCredentialProtection: "required",
    tokenAuthentication: "required",
    authentication: loopback ? "mutual-hmac-sha256-challenge" : "hmac-sha256-challenge",
    namedPipeDacl: namedPipe ? "unverified" : "not-used",
    namedPipeDaclEnforced: false,
    allServerInstancesVerified: !namedPipe,
    bindBeforePublish: loopback,
    loopbackAddressPinned: loopback ? "127.0.0.1" : null,
    productionReady,
    threatModel: Object.freeze({
      protectsAgainst: Object.freeze([
        "other-local-user-connect",
        "stale-endpoint-port-hijack-token-disclosure",
        "unauthenticated-request-or-response-forgery",
        "non-loopback-network-exposure",
      ]),
      trusted: Object.freeze([
        "same-windows-identity",
        "local-system",
        "local-administrators",
      ]),
      residual: Object.freeze([
        "local-denial-of-service",
        "compromise-of-trusted-identity",
      ]),
    }),
    evidence: Object.freeze({
      node: process.version,
      libuv: process.versions.uv,
      serverCreation: namedPipe
        ? "CreateNamedPipeW-default-security-descriptor"
        : loopback
          ? "kernel-selected-loopback-port-held-before-metadata-publish"
          : "unix-domain-socket-mode",
      postCreationAcl: namedPipe
        ? "not-used-does-not-cover-future-instances"
        : "not-applicable",
    }),
  });
  if (policy === sandshimIpcSecurityPolicies.strict && !productionReady) {
    throw new SandshimIpcSecurityError(
      "Windows named-pipe DACL is not enforced for every server instance.",
      {
        code: "SANDSHIM_NAMED_PIPE_DACL_UNVERIFIED",
        details: {
          namedPipeDacl: "unverified",
          allServerInstancesVerified: false,
        },
      },
    );
  }
  return report;
}

function absolute(value, label) {
  if (!value || !path.isAbsolute(value)) {
    throw new SandshimIpcSecurityError(`${label} must be absolute.`, {
      code: "SANDSHIM_IPC_SECURITY_PATH_INVALID",
    });
  }
  return path.resolve(value);
}

function validateTargets({ lifecycleRoot, ipcRoot, files = [] }) {
  const resolvedLifecycleRoot = absolute(lifecycleRoot, "Lifecycle root");
  const resolvedIpcRoot = absolute(ipcRoot, "IPC root");
  if (resolvedIpcRoot.toLowerCase() !==
      path.join(resolvedLifecycleRoot, "ipc").toLowerCase()) {
    throw new SandshimIpcSecurityError(
      "IPC root must be the lifecycle ipc directory.",
      { code: "SANDSHIM_IPC_SECURITY_PATH_INVALID" },
    );
  }
  const resolvedFiles = files.map((filename) => {
    const resolved = absolute(filename, "IPC file");
    if (
      path.dirname(resolved).toLowerCase() !== resolvedIpcRoot.toLowerCase() ||
      !ALLOWED_FILES.has(path.basename(resolved))
    ) {
      throw new SandshimIpcSecurityError(
        "IPC file is outside the approved security boundary.",
        { code: "SANDSHIM_IPC_SECURITY_PATH_INVALID" },
      );
    }
    return resolved;
  });
  return Object.freeze({
    lifecycleRoot: resolvedLifecycleRoot,
    ipcRoot: resolvedIpcRoot,
    files: Object.freeze(resolvedFiles),
  });
}

async function existingFiles(files) {
  const result = [];
  for (const filename of files) {
    try {
      const state = await lstat(filename);
      if (!state.isFile() || state.isSymbolicLink()) {
        throw new SandshimIpcSecurityError(
          "IPC security target must be a regular file.",
          { code: "SANDSHIM_IPC_SECURITY_TARGET_UNSAFE" },
        );
      }
      result.push(filename);
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
  }
  return result;
}

function windowsPowerShell() {
  const systemRoot = process.env.SystemRoot ?? process.env.WINDIR;
  if (!systemRoot || !path.win32.isAbsolute(systemRoot)) {
    throw new SandshimIpcSecurityError(
      "Windows system root is unavailable for IPC ACL enforcement.",
      { code: "SANDSHIM_IPC_ACL_TOOL_UNAVAILABLE" },
    );
  }
  return path.win32.join(
    path.win32.resolve(systemRoot),
    "System32",
    "WindowsPowerShell",
    "v1.0",
    "powershell.exe",
  );
}

async function runWindowsAclHelper(targets) {
  const executable = windowsPowerShell();
  const args = [
    "-NoLogo",
    "-NoProfile",
    "-NonInteractive",
    "-ExecutionPolicy",
    "Bypass",
    "-File",
    ACL_HELPER,
    "-LifecycleRoot",
    targets.lifecycleRoot,
    "-IpcRoot",
    targets.ipcRoot,
  ];
  const argumentByFilename = Object.freeze({
    "token": "-TokenPath",
    "daemon-config.json": "-ConfigPath",
    "daemon.json": "-MetadataPath",
  });
  for (const filename of targets.files) {
    args.push(argumentByFilename[path.basename(filename)], filename);
  }

  return await new Promise((resolve, reject) => {
    const child = spawn(executable, args, {
      shell: false,
      windowsHide: true,
      stdio: ["ignore", "pipe", "pipe"],
      env: {
        ...Object.fromEntries([
          "SystemRoot",
          "WINDIR",
          "TEMP",
          "TMP",
        ].filter((key) => typeof process.env[key] === "string")
          .map((key) => [key, process.env[key]])),
        // The fixed Windows PowerShell helper must load its own ACL cmdlets.
        // An inherited PowerShell 7/user module path can shadow Security and
        // prevent Get-Acl/Set-Acl from loading before ACL verification runs.
        PSModulePath: path.win32.join(path.win32.dirname(executable), "Modules"),
      },
    });
    let stdout = "";
    let stderr = "";
    let settled = false;
    const timer = setTimeout(() => {
      if (settled) return;
      settled = true;
      child.kill();
      reject(new SandshimIpcSecurityError(
        "Windows IPC ACL enforcement timed out.",
        { code: "SANDSHIM_IPC_ACL_FAILED" },
      ));
    }, 15_000);
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (chunk) => {
      stdout += chunk;
      if (Buffer.byteLength(stdout) > OUTPUT_LIMIT) child.kill();
    });
    child.stderr.on("data", (chunk) => {
      stderr += chunk;
      if (Buffer.byteLength(stderr) > OUTPUT_LIMIT) child.kill();
    });
    child.once("error", (error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(new SandshimIpcSecurityError(
        "Windows IPC ACL helper could not be started.",
        {
          code: "SANDSHIM_IPC_ACL_TOOL_UNAVAILABLE",
          details: { cause: String(error?.code ?? "SPAWN_FAILED") },
        },
      ));
    });
    child.once("close", (code, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (code !== 0 || signal || Buffer.byteLength(stdout) > OUTPUT_LIMIT ||
          Buffer.byteLength(stderr) > OUTPUT_LIMIT) {
        reject(new SandshimIpcSecurityError(
          "Windows IPC ACL could not be established.",
          {
            code: "SANDSHIM_IPC_ACL_FAILED",
            details: { exitCode: code, signal: signal ?? null },
          },
        ));
        return;
      }
      try {
        const report = JSON.parse(stdout.trim());
        if (
          report?.schema !== "sandbox.native.windows-ipc-acl/v1" ||
          report.filesystemDacl !== "enforced" ||
          report.namedPipeDacl !== "unverified"
        ) {
          throw new Error("invalid ACL report");
        }
        resolve(Object.freeze({ ...report }));
      } catch {
        reject(new SandshimIpcSecurityError(
          "Windows IPC ACL verification report is invalid.",
          { code: "SANDSHIM_IPC_ACL_FAILED" },
        ));
      }
    });
  });
}

export async function ensureSandshimIpcFilesystem({
  lifecycleRoot,
  ipcRoot,
  files = [],
  platform = process.platform,
  windowsAclRunner = runWindowsAclHelper,
} = {}) {
  const targets = validateTargets({ lifecycleRoot, ipcRoot, files });
  await mkdir(targets.lifecycleRoot, { recursive: true, mode: 0o700 });
  await mkdir(targets.ipcRoot, { recursive: true, mode: 0o700 });
  const presentFiles = await existingFiles(targets.files);
  if (platform === "win32") {
    try {
      return Object.freeze(await windowsAclRunner({
        ...targets,
        files: presentFiles,
      }));
    } catch (error) {
      if (error instanceof SandshimIpcSecurityError) throw error;
      throw new SandshimIpcSecurityError(
        "Windows IPC ACL could not be established.",
        {
          code: "SANDSHIM_IPC_ACL_FAILED",
          details: { cause: String(error?.code ?? "ACL_FAILED") },
        },
      );
    }
  }
  await chmod(targets.lifecycleRoot, 0o700);
  await chmod(targets.ipcRoot, 0o700);
  for (const filename of presentFiles) await chmod(filename, 0o600);
  return Object.freeze({
    schema: "sandbox.native.posix-ipc-mode/v1",
    filesystemMode: "enforced",
    namedPipeDacl: "not-applicable",
    securedFiles: Object.freeze(presentFiles.map((filename) => path.basename(filename))),
  });
}
