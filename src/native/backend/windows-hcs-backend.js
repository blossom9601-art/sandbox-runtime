import { execFile } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { promisify } from "node:util";
import { SandboxError } from "../../errors.js";
import {
  PowerShellHcsLifecycleAdapter,
  windowsHcsLifecycleContract,
} from "./windows-hcs-lifecycle-adapter.js";

const execFileAsync = promisify(execFile);

export const windowsHcsContract = Object.freeze({
  probeSchema: "sandbox.native.windows-hcs-probe/v1",
  backendSchema: "sandbox.native.windows-hcs-backend/v1",
  backendId: "windows-hcs",
  runtimeSpec: "oci-1.1/windows",
});

const blockerMessages = Object.freeze({
  PLATFORM_UNSUPPORTED: "Windows HCS is available only on Windows hosts.",
  ARCHITECTURE_UNSUPPORTED: "The first-party HCS backend currently requires x64 Windows.",
  WINDOWS_SKU_UNSUPPORTED: "Windows containers require Windows Server or Windows Pro/Enterprise.",
  WINDOWS_CONTAINER_FEATURE_UNKNOWN: "The Windows Containers feature state could not be verified.",
  WINDOWS_CONTAINER_FEATURE_DISABLED: "The Windows Containers feature is not enabled.",
  HCS_SERVICE_MISSING: "The Host Compute Service is not installed.",
  HCS_SERVICE_STOPPED: "The Host Compute Service is not running.",
  HCS_DIAGNOSTICS_MISSING: "HCS diagnostics tooling was not found.",
  ADMINISTRATOR_REQUIRED: "Administrator rights are required for HCS lifecycle operations.",
  HCS_LIFECYCLE_ADAPTER_UNAVAILABLE: "The first-party HCS lifecycle adapter is not installed.",
  HCS_LIFECYCLE_ADAPTER_NOT_READY: "The first-party HCS lifecycle adapter is installed but not ready.",
});

function asBoolean(value) {
  return value === true || String(value ?? "").toLowerCase() === "true";
}

function normalizedFeatureState(value) {
  const normalized = String(value ?? "unknown").trim().toLowerCase();
  if (["enabled", "enablepending"].includes(normalized)) return "enabled";
  if (["disabled", "disablepending", "removed"].includes(normalized)) return "disabled";
  return "unknown";
}

function supportedWindowsSku(evidence) {
  if (Number(evidence.productType) > 1) return true;
  const edition = `${evidence.editionId ?? ""} ${evidence.caption ?? ""}`.toLowerCase();
  return /\b(?:professional|pro|enterprise)\b/u.test(edition);
}

export function assessWindowsHcsEvidence(evidence = {}) {
  const platform = String(evidence.platform ?? process.platform).toLowerCase();
  const architecture = String(evidence.architecture ?? process.arch).toLowerCase();
  const featureState = normalizedFeatureState(evidence.containersFeatureState);
  const serviceInstalled = asBoolean(evidence.vmcomputeInstalled);
  const serviceRunning = String(evidence.vmcomputeState ?? "").toLowerCase() === "running";
  const diagnosticsAvailable = asBoolean(evidence.hcsdiagAvailable);
  const elevated = asBoolean(evidence.elevated);
  const lifecycleAdapterInstalled = asBoolean(
    evidence.lifecycleAdapterInstalled ?? evidence.lifecycleAdapterAvailable,
  );
  const lifecycleAdapterReady = asBoolean(
    evidence.lifecycleAdapterReady ?? evidence.lifecycleAdapterAvailable,
  );
  const blockers = [];

  if (platform !== "win32") blockers.push("PLATFORM_UNSUPPORTED");
  if (!new Set(["x64", "amd64"]).has(architecture)) {
    blockers.push("ARCHITECTURE_UNSUPPORTED");
  }
  if (platform === "win32" && !supportedWindowsSku(evidence)) {
    blockers.push("WINDOWS_SKU_UNSUPPORTED");
  }
  if (platform === "win32" && featureState === "unknown") {
    blockers.push("WINDOWS_CONTAINER_FEATURE_UNKNOWN");
  } else if (platform === "win32" && featureState !== "enabled") {
    blockers.push("WINDOWS_CONTAINER_FEATURE_DISABLED");
  }
  if (platform === "win32" && !serviceInstalled) blockers.push("HCS_SERVICE_MISSING");
  else if (platform === "win32" && !serviceRunning) blockers.push("HCS_SERVICE_STOPPED");
  if (platform === "win32" && !diagnosticsAvailable) blockers.push("HCS_DIAGNOSTICS_MISSING");
  if (platform === "win32" && !elevated) blockers.push("ADMINISTRATOR_REQUIRED");
  if (platform === "win32" && !lifecycleAdapterInstalled) {
    blockers.push("HCS_LIFECYCLE_ADAPTER_UNAVAILABLE");
  } else if (platform === "win32" && !lifecycleAdapterReady) {
    blockers.push("HCS_LIFECYCLE_ADAPTER_NOT_READY");
  }

  const hostEligible = platform === "win32" && blockers.every((code) =>
    code === "ADMINISTRATOR_REQUIRED" ||
      code === "HCS_LIFECYCLE_ADAPTER_UNAVAILABLE" ||
      code === "HCS_LIFECYCLE_ADAPTER_NOT_READY");
  const available = blockers.length === 0;
  return Object.freeze({
    schema: windowsHcsContract.probeSchema,
    backend: Object.freeze({
      schema: windowsHcsContract.backendSchema,
      id: windowsHcsContract.backendId,
      version: "0.1.0",
      runtimeSpec: windowsHcsContract.runtimeSpec,
    }),
    available,
    hostEligible,
    lifecycleReady: available,
    evidence: Object.freeze({
      platform,
      architecture,
      caption: evidence.caption ?? null,
      editionId: evidence.editionId ?? null,
      version: evidence.version ?? null,
      buildNumber: evidence.buildNumber ?? null,
      productType: Number.isFinite(Number(evidence.productType))
        ? Number(evidence.productType)
        : null,
      containersFeatureState: featureState,
      vmcomputeInstalled: serviceInstalled,
      vmcomputeState: evidence.vmcomputeState ?? null,
      hcsdiagAvailable: diagnosticsAvailable,
      hypervisorPresent: asBoolean(evidence.hypervisorPresent),
      elevated,
      lifecycleAdapterInstalled,
      lifecycleAdapterReady,
      lifecycleAdapterAvailable: lifecycleAdapterReady,
      lifecycleAdapterReason: evidence.lifecycleAdapterReason ?? null,
      lifecycleAdapterVersion: evidence.lifecycleAdapterVersion ?? null,
    }),
    blockers: Object.freeze(blockers.map((code) => Object.freeze({
      code,
      message: blockerMessages[code],
    }))),
    reason: available ? null : blockerMessages[blockers[0]],
  });
}

function defaultProbeScript() {
  const moduleDirectory = path.dirname(fileURLToPath(import.meta.url));
  return path.resolve(moduleDirectory, "../../../windows/hcs/Probe-SandboxHcs.ps1");
}

export async function probeWindowsHcsCapability({
  platform = process.platform,
  architecture = process.arch,
  powershellExecutable = "powershell.exe",
  script = defaultProbeScript(),
  executor = execFileAsync,
  timeoutMs = 15_000,
} = {}) {
  if (platform !== "win32") {
    return assessWindowsHcsEvidence({ platform, architecture });
  }
  try {
    const result = await executor(powershellExecutable, [
      "-NoLogo",
      "-NoProfile",
      "-NonInteractive",
      "-ExecutionPolicy",
      "Bypass",
      "-File",
      path.resolve(script),
    ], {
      encoding: "utf8",
      windowsHide: true,
      shell: false,
      timeout: timeoutMs,
      maxBuffer: 256 * 1024,
    });
    const evidence = JSON.parse(String(result?.stdout ?? "{}"));
    return assessWindowsHcsEvidence({
      ...evidence,
      platform,
      architecture,
    });
  } catch (error) {
    const assessed = assessWindowsHcsEvidence({ platform, architecture });
    return Object.freeze({
      ...assessed,
      probeError: Object.freeze({
        code: error?.code === "ENOENT"
          ? "POWERSHELL_NOT_FOUND"
          : error instanceof SyntaxError
            ? "HCS_PROBE_INVALID_JSON"
            : error?.killed
              ? "HCS_PROBE_TIMEOUT"
              : "HCS_PROBE_FAILED",
        message: "Windows HCS capability evidence could not be collected.",
      }),
    });
  }
}

export class WindowsHcsBackendError extends SandboxError {
  constructor(message, { code = "WINDOWS_HCS_BACKEND_ERROR", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "WindowsHcsBackendError";
  }
}

export class WindowsHcsBackend {
  constructor({ lifecycleAdapter = null, probe = probeWindowsHcsCapability } = {}) {
    this.lifecycleAdapter = lifecycleAdapter;
    this.probeCapability = probe;
  }

  descriptor() {
    return Object.freeze({
      schema: windowsHcsContract.backendSchema,
      id: windowsHcsContract.backendId,
      version: "0.1.0",
      runtimeSpec: windowsHcsContract.runtimeSpec,
    });
  }

  async probe() {
    const observed = await this.probeCapability();
    const hostEvidence = {
      ...(observed.evidence ?? observed),
      platform: observed.evidence?.platform ?? process.platform,
      architecture: observed.evidence?.architecture ?? process.arch,
    };
    let adapterProbe = Object.freeze({
      installed: this.lifecycleAdapter !== null,
      ready: this.lifecycleAdapter !== null && asBoolean(
        hostEvidence.lifecycleAdapterReady ?? hostEvidence.lifecycleAdapterAvailable,
      ),
      reason: this.lifecycleAdapter
        ? "adapter-readiness-supplied-by-host-probe"
        : "adapter-missing",
      descriptor: this.lifecycleAdapter?.descriptor?.() ?? null,
    });
    if (this.lifecycleAdapter && typeof this.lifecycleAdapter.probe === "function") {
      adapterProbe = await this.lifecycleAdapter.probe({ hostReady: false });
      const preliminary = assessWindowsHcsEvidence({
        ...hostEvidence,
        lifecycleAdapterInstalled: adapterProbe.installed,
        lifecycleAdapterReady: false,
      });
      if (preliminary.hostEligible && hostEvidence.elevated === true &&
          adapterProbe.installed === true && adapterProbe.runtimeInstalled === true) {
        adapterProbe = await this.lifecycleAdapter.probe({ hostReady: true });
      }
    }
    return assessWindowsHcsEvidence({
      ...hostEvidence,
      lifecycleAdapterInstalled: adapterProbe.installed === true,
      lifecycleAdapterReady: adapterProbe.ready === true,
      lifecycleAdapterReason: adapterProbe.reason ?? null,
      lifecycleAdapterVersion: adapterProbe.descriptor?.version ?? null,
    });
  }

  async #invoke(operation, ...args) {
    const capability = await this.probe();
    if (!capability.available || !this.lifecycleAdapter) {
      throw new WindowsHcsBackendError(
        "Windows HCS lifecycle operation is unavailable on this host.",
        {
          code: "WINDOWS_HCS_BACKEND_UNAVAILABLE",
          details: {
            operation,
            blockers: capability.blockers.map(({ code }) => code),
          },
        },
      );
    }
    const implementation = this.lifecycleAdapter[operation];
    if (typeof implementation !== "function") {
      throw new WindowsHcsBackendError("The HCS lifecycle adapter does not implement this operation.", {
        code: "WINDOWS_HCS_OPERATION_UNSUPPORTED",
        details: { operation },
      });
    }
    return await implementation.call(this.lifecycleAdapter, ...args);
  }

  async create(...args) { return await this.#invoke("create", ...args); }
  async start(...args) { return await this.#invoke("start", ...args); }
  async inspect(...args) { return await this.#invoke("inspect", ...args); }
  async stop(...args) { return await this.#invoke("stop", ...args); }
  async remove(...args) { return await this.#invoke("remove", ...args); }
  async list(...args) { return await this.#invoke("list", ...args); }
  async exec(...args) { return await this.#invoke("exec", ...args); }
  async state(...args) { return await this.inspect(...args); }
  async kill(id, signal = "SIGTERM") {
    const normalized = String(signal).toUpperCase();
    if (!new Set(["SIGTERM", "SIGKILL"]).has(normalized)) {
      throw new WindowsHcsBackendError("The Windows stop signal is unsupported.", {
        code: "WINDOWS_HCS_SIGNAL_UNSUPPORTED",
      });
    }
    return await this.stop(id, { force: normalized === "SIGKILL" });
  }
  async delete(...args) { return await this.remove(...args); }
}

function defaultSystemPowerShell() {
  const systemRoot = process.env.SystemRoot ?? process.env.WINDIR ?? "C:\\Windows";
  return path.win32.resolve(systemRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
}

export function createDefaultWindowsHcsLifecycleAdapter({
  powershellExecutable = defaultSystemPowerShell(),
  script = path.resolve(path.dirname(fileURLToPath(import.meta.url)),
    "../../../windows/hcs/Invoke-SandboxHcsLifecycle.ps1"),
  runhcsExecutable = path.resolve(path.dirname(fileURLToPath(import.meta.url)),
    "../../../windows/hcs/bin/runhcs.exe"),
  workRoot,
  executor,
  timeoutMs,
} = {}) {
  return new PowerShellHcsLifecycleAdapter({
    powershellExecutable,
    script,
    runhcsExecutable,
    ...(workRoot ? { workRoot } : {}),
    ...(executor ? { executor } : {}),
    ...(timeoutMs ? { timeoutMs } : {}),
  });
}

export async function probeDefaultWindowsHcsBackendCapability(options = {}) {
  const platform = options.platform ?? process.platform;
  if (platform !== "win32") {
    // Do not construct the Windows-only lifecycle adapter on Linux/macOS.
    // Its absolute Windows executable checks are intentionally strict, but
    // they must not turn an unsupported optional backend into a failed
    // cross-platform `sandbox doctor` invocation.
    return await probeWindowsHcsCapability({
      ...options,
      platform,
    });
  }
  const backend = new WindowsHcsBackend({
    lifecycleAdapter: options.lifecycleAdapter ?? createDefaultWindowsHcsLifecycleAdapter(options),
    probe: options.probe ?? (() => probeWindowsHcsCapability(options)),
  });
  return await backend.probe();
}

export { PowerShellHcsLifecycleAdapter, windowsHcsLifecycleContract };
