import { execFile } from "node:child_process";
import {
  access,
  lstat,
  mkdir,
  mkdtemp,
  readFile,
  realpath,
  rm,
  stat,
  writeFile,
} from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { promisify } from "node:util";
import { SandboxError } from "../../errors.js";

const execFileAsync = promisify(execFile);
const REQUEST_SCHEMA = "sandbox.native.windows-hcs-request/v1";
const RESPONSE_SCHEMA = "sandbox.native.windows-hcs-response/v1";
const MAX_DOCUMENT_BYTES = 1024 * 1024;
const MAX_BUFFER_BYTES = 4 * 1024 * 1024;
const CONTAINER_ID = /^[a-z0-9][a-z0-9._-]{0,127}$/u;
const WINDOWS_ABSOLUTE_PATH = /^[a-zA-Z]:\\[^\0]*$/u;
const OPERATIONS = new Set([
  "probe",
  "create",
  "start",
  "inspect",
  "exec",
  "stop",
  "remove",
  "list",
]);

export const windowsHcsLifecycleContract = Object.freeze({
  requestSchema: REQUEST_SCHEMA,
  responseSchema: RESPONSE_SCHEMA,
  adapterId: "sandbox-runhcs-powershell",
  adapterVersion: "0.1.0",
  operations: Object.freeze([...OPERATIONS].filter((value) => value !== "probe")),
});

export class WindowsHcsLifecycleAdapterError extends SandboxError {
  constructor(message, { code = "WINDOWS_HCS_ADAPTER_ERROR", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "WindowsHcsLifecycleAdapterError";
  }
}

function adapterError(message, code, details) {
  return new WindowsHcsLifecycleAdapterError(message, { code, details });
}

function containerId(value) {
  const normalized = String(value ?? "").trim();
  if (!CONTAINER_ID.test(normalized)) {
    throw adapterError("Windows container ID is invalid.", "WINDOWS_HCS_CONTAINER_ID_INVALID");
  }
  return normalized;
}

function boundedString(value, field, { allowEmpty = false, max = 32768 } = {}) {
  if (typeof value !== "string" || value.includes("\0") || value.length > max ||
      (!allowEmpty && value.length === 0)) {
    throw adapterError("Windows OCI document contains an invalid string.",
      "WINDOWS_HCS_OCI_SPEC_INVALID", { field });
  }
  return value;
}

function windowsAbsolutePath(value, field) {
  const normalized = boundedString(value, field);
  if (!WINDOWS_ABSOLUTE_PATH.test(normalized) || normalized.startsWith("\\\\")) {
    throw adapterError("Windows OCI paths must be absolute drive paths.",
      "WINDOWS_HCS_OCI_PATH_INVALID", { field });
  }
  return normalized;
}

function stringArray(value, field, { min = 0, max = 128 } = {}) {
  if (!Array.isArray(value) || value.length < min || value.length > max) {
    throw adapterError("Windows OCI array is outside its admitted bounds.",
      "WINDOWS_HCS_OCI_SPEC_INVALID", { field });
  }
  return value.map((entry, index) => boundedString(entry, `${field}[${index}]`, {
    allowEmpty: true,
  }));
}

function validateProcess(processSpec, { field = "process" } = {}) {
  if (!processSpec || typeof processSpec !== "object" || Array.isArray(processSpec)) {
    throw adapterError("Windows OCI process is required.",
      "WINDOWS_HCS_OCI_SPEC_INVALID", { field });
  }
  if (processSpec.terminal === true) {
    throw adapterError("Interactive terminals are not admitted by the HCS adapter.",
      "WINDOWS_HCS_OCI_FEATURE_UNSUPPORTED", { field: `${field}.terminal` });
  }
  const args = stringArray(processSpec.args, `${field}.args`, { min: 1 });
  const cwd = windowsAbsolutePath(processSpec.cwd, `${field}.cwd`);
  const env = stringArray(processSpec.env ?? [], `${field}.env`, { max: 256 });
  for (const [index, entry] of env.entries()) {
    if (!/^[A-Za-z_][A-Za-z0-9_]*=/u.test(entry)) {
      throw adapterError("Windows OCI environment entry is invalid.",
        "WINDOWS_HCS_OCI_SPEC_INVALID", { field: `${field}.env[${index}]` });
    }
  }
  return Object.freeze({ args: Object.freeze(args), cwd, env: Object.freeze(env) });
}

function validateWindowsSpec(spec) {
  if (!spec || typeof spec !== "object" || Array.isArray(spec)) {
    throw adapterError("Windows OCI config.json is invalid.", "WINDOWS_HCS_OCI_SPEC_INVALID");
  }
  if (typeof spec.ociVersion !== "string" || !/^1\.(?:0|1)(?:\.[0-9]+)?$/u.test(spec.ociVersion)) {
    throw adapterError("Only OCI 1.0 and 1.1 Windows bundles are admitted.",
      "WINDOWS_HCS_OCI_VERSION_UNSUPPORTED");
  }
  if (spec.linux !== undefined || spec.hooks !== undefined ||
      (Array.isArray(spec.mounts) && spec.mounts.length > 0)) {
    throw adapterError("Linux, hook, and host-mount configuration is not admitted on HCS.",
      "WINDOWS_HCS_OCI_FEATURE_UNSUPPORTED");
  }
  if (!spec.windows || typeof spec.windows !== "object" || Array.isArray(spec.windows)) {
    throw adapterError("The OCI Windows section is required.", "WINDOWS_HCS_OCI_SPEC_INVALID");
  }
  if (spec.windows.hyperv !== undefined || spec.windows.network !== undefined) {
    throw adapterError("Hyper-V and ambient network configuration are not admitted by this gate.",
      "WINDOWS_HCS_OCI_FEATURE_UNSUPPORTED");
  }
  const layerFolders = stringArray(spec.windows.layerFolders, "windows.layerFolders", {
    min: 1,
    max: 128,
  }).map((entry, index) => windowsAbsolutePath(entry, `windows.layerFolders[${index}]`));
  const rootPath = boundedString(spec.root?.path, "root.path");
  if (path.win32.isAbsolute(rootPath) || rootPath.split(/[\\/]+/u).includes("..")) {
    throw adapterError("The OCI root path must remain relative to the bundle.",
      "WINDOWS_HCS_OCI_PATH_INVALID", { field: "root.path" });
  }
  const process = validateProcess(spec.process);
  return Object.freeze({
    ociVersion: spec.ociVersion,
    layerFolders: Object.freeze(layerFolders),
    rootPath,
    process,
  });
}

async function readBoundedJson(filename, { code, label }) {
  const metadata = await stat(filename);
  if (!metadata.isFile() || metadata.size < 2 || metadata.size > MAX_DOCUMENT_BYTES) {
    throw adapterError(`${label} is outside its admitted bounds.`, code);
  }
  try {
    return JSON.parse(await readFile(filename, "utf8"));
  } catch (error) {
    throw adapterError(`${label} is not valid JSON.`, code, { cause: error?.name ?? null });
  }
}

async function validateRegularFile(filename, code) {
  const metadata = await lstat(filename);
  if (!metadata.isFile() || metadata.isSymbolicLink()) {
    throw adapterError("HCS adapter file must be a regular file.", code);
  }
  return path.resolve(filename);
}

function contained(parent, child) {
  const relative = path.relative(parent, child);
  return relative !== "" && !relative.startsWith(`..${path.sep}`) && relative !== ".." &&
    !path.isAbsolute(relative);
}

export class PowerShellHcsLifecycleAdapter {
  constructor({
    powershellExecutable,
    script,
    runhcsExecutable,
    workRoot = path.join(os.tmpdir(), "sandbox-hcs-adapter"),
    executor = execFileAsync,
    timeoutMs = 30_000,
    maxBuffer = MAX_BUFFER_BYTES,
  } = {}) {
    for (const [field, value] of Object.entries({
      powershellExecutable,
      script,
      runhcsExecutable,
      workRoot,
    })) {
      if (!value || !path.isAbsolute(value)) {
        throw adapterError("HCS adapter paths must be absolute.",
          "WINDOWS_HCS_ADAPTER_PATH_REQUIRED", { field });
      }
    }
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs < 1_000 || timeoutMs > 300_000) {
      throw adapterError("HCS adapter timeout is invalid.", "WINDOWS_HCS_ADAPTER_TIMEOUT_INVALID");
    }
    this.powershellExecutable = path.resolve(powershellExecutable);
    this.script = path.resolve(script);
    this.runhcsExecutable = path.resolve(runhcsExecutable);
    this.workRoot = path.resolve(workRoot);
    this.executor = executor;
    this.timeoutMs = timeoutMs;
    this.maxBuffer = maxBuffer;
  }

  descriptor() {
    return Object.freeze({
      id: windowsHcsLifecycleContract.adapterId,
      version: windowsHcsLifecycleContract.adapterVersion,
      operations: windowsHcsLifecycleContract.operations,
    });
  }

  async probe({ hostReady = false } = {}) {
    let scriptInstalled = false;
    let runtimeInstalled = false;
    try {
      await validateRegularFile(this.script, "WINDOWS_HCS_ADAPTER_SCRIPT_INVALID");
      scriptInstalled = true;
    } catch {}
    try {
      await validateRegularFile(this.runhcsExecutable, "WINDOWS_HCS_RUNHCS_INVALID");
      runtimeInstalled = true;
    } catch {}
    const installed = scriptInstalled;
    if (!hostReady || !installed || !runtimeInstalled) {
      return Object.freeze({
        installed,
        ready: false,
        runtimeInstalled,
        descriptor: this.descriptor(),
        reason: !installed
          ? "adapter-script-missing"
          : !runtimeInstalled
            ? "runhcs-missing"
            : "host-not-ready",
      });
    }
    try {
      const response = await this.#request("probe", {});
      return Object.freeze({
        installed: true,
        ready: response.ready === true,
        runtimeInstalled: true,
        descriptor: this.descriptor(),
        reason: response.ready === true ? null : "adapter-probe-failed",
      });
    } catch (error) {
      return Object.freeze({
        installed: true,
        ready: false,
        runtimeInstalled: true,
        descriptor: this.descriptor(),
        reason: error.code ?? "adapter-probe-failed",
      });
    }
  }

  async #request(operation, payload, { timeoutMs = this.timeoutMs } = {}) {
    if (!OPERATIONS.has(operation)) {
      throw adapterError("HCS operation is unsupported.", "WINDOWS_HCS_OPERATION_UNSUPPORTED", {
        operation,
      });
    }
    await Promise.all([
      validateRegularFile(this.script, "WINDOWS_HCS_ADAPTER_SCRIPT_INVALID"),
      validateRegularFile(this.runhcsExecutable, "WINDOWS_HCS_RUNHCS_INVALID"),
      mkdir(this.workRoot, { recursive: true, mode: 0o700 }),
    ]);
    const operationRoot = await mkdtemp(path.join(this.workRoot, "request-"));
    if (!contained(this.workRoot, operationRoot)) {
      throw adapterError("HCS request root escaped its managed directory.",
        "WINDOWS_HCS_ADAPTER_WORK_ROOT_INVALID");
    }
    const requestPath = path.join(operationRoot, "request.json");
    const responsePath = path.join(operationRoot, "response.json");
    let primaryError = null;
    try {
      const request = {
        schema: REQUEST_SCHEMA,
        operation,
        runhcsExecutable: this.runhcsExecutable,
        ...payload,
      };
      await writeFile(requestPath, JSON.stringify(request), {
        encoding: "utf8",
        flag: "wx",
        mode: 0o600,
      });
      await this.executor(this.powershellExecutable, [
        "-NoLogo",
        "-NoProfile",
        "-NonInteractive",
        "-ExecutionPolicy",
        "Bypass",
        "-File",
        this.script,
        "-RequestPath",
        requestPath,
        "-ResponsePath",
        responsePath,
      ], {
        encoding: "utf8",
        windowsHide: true,
        shell: false,
        timeout: timeoutMs,
        maxBuffer: this.maxBuffer,
      });
      const response = await readBoundedJson(responsePath, {
        code: "WINDOWS_HCS_RESPONSE_INVALID",
        label: "HCS adapter response",
      });
      if (response.schema !== RESPONSE_SCHEMA || response.operation !== operation ||
          response.ok !== true) {
        throw adapterError("HCS adapter rejected the lifecycle operation.",
          response.code ?? "WINDOWS_HCS_COMMAND_FAILED", {
            operation,
            exitCode: Number.isInteger(response.exitCode) ? response.exitCode : null,
          });
      }
      return response;
    } catch (error) {
      primaryError = error;
      if (error instanceof WindowsHcsLifecycleAdapterError) throw error;
      throw adapterError("HCS lifecycle invocation failed.",
        error?.killed ? "WINDOWS_HCS_COMMAND_TIMEOUT" : "WINDOWS_HCS_COMMAND_FAILED", {
          operation,
          exitCode: Number.isInteger(error?.code) ? error.code : null,
        });
    } finally {
      try {
        await rm(operationRoot, { recursive: true, force: true, maxRetries: 2 });
      } catch (cleanupError) {
        if (!primaryError) {
          throw adapterError("HCS request cleanup failed.",
            "WINDOWS_HCS_ADAPTER_CLEANUP_FAILED", { operation });
        }
      }
    }
  }

  async create(idValue, bundlePath) {
    const id = containerId(idValue);
    if (!bundlePath || !path.isAbsolute(bundlePath)) {
      throw adapterError("Windows OCI bundle path must be absolute.",
        "WINDOWS_HCS_BUNDLE_PATH_REQUIRED");
    }
    const bundle = await realpath(bundlePath);
    const configPath = await realpath(path.join(bundle, "config.json"));
    if (!contained(bundle, configPath)) {
      throw adapterError("Windows OCI config escaped the bundle.",
        "WINDOWS_HCS_OCI_PATH_INVALID");
    }
    const spec = await readBoundedJson(configPath, {
      code: "WINDOWS_HCS_OCI_SPEC_INVALID",
      label: "Windows OCI config",
    });
    validateWindowsSpec(spec);
    const response = await this.#request("create", { id, bundlePath: bundle });
    return Object.freeze({ id, status: String(response.status ?? "created") });
  }

  async start(idValue) {
    const id = containerId(idValue);
    const response = await this.#request("start", { id });
    return Object.freeze({ id, status: String(response.status ?? "running") });
  }

  async inspect(idValue) {
    const id = containerId(idValue);
    const response = await this.#request("inspect", { id });
    const state = response.state;
    if (!state || state.id !== id || !["created", "running", "stopped"].includes(state.status)) {
      throw adapterError("HCS adapter returned inconsistent state.", "WINDOWS_HCS_STATE_INVALID", {
        id,
      });
    }
    return Object.freeze({
      id,
      status: state.status,
      pid: Number.isSafeInteger(state.pid) && state.pid > 0 ? state.pid : null,
      bundle: typeof state.bundle === "string" ? state.bundle : null,
    });
  }

  async exec(idValue, processSpecPath, { timeoutMs = this.timeoutMs } = {}) {
    const id = containerId(idValue);
    if (!processSpecPath || !path.isAbsolute(processSpecPath)) {
      throw adapterError("HCS exec process document must be absolute.",
        "WINDOWS_HCS_EXEC_SPEC_PATH_REQUIRED");
    }
    const processPath = await validateRegularFile(await realpath(processSpecPath),
      "WINDOWS_HCS_EXEC_SPEC_INVALID");
    validateProcess(await readBoundedJson(processPath, {
      code: "WINDOWS_HCS_EXEC_SPEC_INVALID",
      label: "HCS exec process document",
    }), { field: "exec.process" });
    const response = await this.#request("exec", { id, processSpecPath: processPath }, {
      timeoutMs,
    });
    return Object.freeze({
      id,
      stdout: String(response.stdout ?? ""),
      stderr: String(response.stderr ?? ""),
      exitCode: Number.isInteger(response.exitCode) ? response.exitCode : 0,
      signal: null,
      processPid: Number.isSafeInteger(response.processPid) && response.processPid > 0
        ? response.processPid
        : null,
    });
  }

  async stop(idValue, { force = false } = {}) {
    const id = containerId(idValue);
    const response = await this.#request("stop", { id, force: force === true });
    return Object.freeze({ id, status: String(response.status ?? "stopped") });
  }

  async remove(idValue, { force = false } = {}) {
    const id = containerId(idValue);
    await this.#request("remove", { id, force: force === true });
    return Object.freeze({ id, deleted: true });
  }

  async list() {
    const response = await this.#request("list", {});
    if (!Array.isArray(response.containers) || response.containers.length > 10_000) {
      throw adapterError("HCS adapter returned an invalid container list.",
        "WINDOWS_HCS_STATE_INVALID");
    }
    return Object.freeze(response.containers.map((entry) => Object.freeze({ ...entry })));
  }
}

