import { createHash, X509Certificate } from "node:crypto";
import { lstat, open, realpath } from "node:fs/promises";
import { isIP } from "node:net";
import path from "node:path";
import { createSecureContext } from "node:tls";
import { SandboxError } from "../errors.js";
import { WasmHttpNativeInvoker } from "./http-function-native-invoker.js";
import { createLocalWasmHttpFunctionProvider } from "./http-function-provider-runtime.js";
import {
  WasmHttpFunctionIngress,
  normalizeWasmHttpIngressPolicy,
} from "./http-function-ingress.js";

export const wasmHttpIngressServiceSchemas = Object.freeze({
  config: "sandbox.wasm.http-ingress-service-config/v1",
  readiness: "sandbox.wasm.http-ingress-service-readiness/v1",
  shutdown: "sandbox.wasm.http-ingress-service-shutdown/v1",
});

const MAX_CONFIG_BYTES = 64 * 1024;
const MAX_POLICY_BYTES = 64 * 1024;
const MAX_PRIVATE_KEY_BYTES = 64 * 1024;
const MAX_CERTIFICATE_BYTES = 256 * 1024;
const MAX_CA_BYTES = 1024 * 1024;
const MAX_WORKER_BYTES = 512 * 1024 * 1024;
const MAX_DRAIN_MS = 300_000;

class WasmHttpIngressServiceError extends SandboxError {
  constructor(message, code, details) {
    super(message, { code, exitCode: 2, details });
    this.name = "WasmHttpIngressServiceError";
  }
}

function fail(message, code, details) {
  throw new WasmHttpIngressServiceError(message, code, details);
}

function exactKeys(value, keys, code) {
  if (!value || typeof value !== "object" || Array.isArray(value)) fail("Object shape is invalid.", code);
  const actual = Object.keys(value).sort();
  const expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key, index) => key !== expected[index])) {
    fail("Object contains missing or unknown fields.", code);
  }
}

function boundedInteger(value, minimum, maximum, code) {
  if (!Number.isSafeInteger(value) || value < minimum || value > maximum) {
    fail("Integer is outside the admitted bound.", code);
  }
  return value;
}

function digest(bytes) {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

function absolutePath(value, code) {
  if (typeof value !== "string" || !path.isAbsolute(value) || value.length > 32_768 || path.resolve(value) !== value) {
    fail("Service path must be absolute and canonical.", code);
  }
  return value;
}

async function readBoundedRegular(filename, maximumBytes, { code, ownerOnly = false } = {}) {
  const absolute = absolutePath(filename, code);
  const before = await lstat(absolute).catch(() => fail("Service file is unavailable.", code));
  if (!before.isFile() || before.isSymbolicLink() || before.size < 1 || before.size > maximumBytes) {
    fail("Service file must be a bounded regular non-symlink file.", code);
  }
  if (ownerOnly && process.platform !== "win32" && (before.mode & 0o077) !== 0) {
    fail("Service file permissions are not owner-only.", code);
  }
  const handle = await open(absolute, "r").catch(() => fail("Service file cannot be opened.", code));
  try {
    const opened = await handle.stat();
    if (
      opened.dev !== before.dev || opened.ino !== before.ino || opened.size !== before.size ||
      opened.mtimeMs !== before.mtimeMs || opened.ctimeMs !== before.ctimeMs
    ) {
      fail("Service file changed while opening.", code);
    }
    const bytes = await handle.readFile();
    const after = await handle.stat();
    if (
      bytes.length !== opened.size || bytes.length > maximumBytes ||
      after.dev !== opened.dev || after.ino !== opened.ino || after.size !== opened.size ||
      after.mtimeMs !== opened.mtimeMs || after.ctimeMs !== opened.ctimeMs
    ) {
      fail("Service file changed while reading or exceeded its byte bound.", code);
    }
    return bytes;
  } finally {
    await handle.close();
  }
}

function parseJson(bytes, code) {
  try {
    const value = JSON.parse(bytes.toString("utf8"));
    if (!value || typeof value !== "object" || Array.isArray(value)) throw new Error("root must be an object");
    return value;
  } catch (error) {
    fail(`Service JSON is invalid: ${error.message}`, code);
  }
}

function normalizeConfig(config) {
  exactKeys(config, ["schema", "stateRoot", "worker", "bind", "tls", "policyPath", "shutdown"], "WASM_HTTP_INGRESS_SERVICE_CONFIG_INVALID");
  if (config.schema !== wasmHttpIngressServiceSchemas.config) {
    fail("Ingress service config schema is unsupported.", "WASM_HTTP_INGRESS_SERVICE_CONFIG_INVALID");
  }
  exactKeys(config.bind, ["host", "port", "allowNonLoopback"], "WASM_HTTP_INGRESS_SERVICE_CONFIG_INVALID");
  exactKeys(config.tls, ["keyPath", "certPath", "caPath"], "WASM_HTTP_INGRESS_SERVICE_CONFIG_INVALID");
  exactKeys(config.shutdown, ["drainTimeoutMs"], "WASM_HTTP_INGRESS_SERVICE_CONFIG_INVALID");
  const stateRoot = absolutePath(config.stateRoot, "WASM_HTTP_INGRESS_SERVICE_CONFIG_INVALID");
  const worker = absolutePath(config.worker, "WASM_HTTP_INGRESS_SERVICE_CONFIG_INVALID");
  const policyPath = absolutePath(config.policyPath, "WASM_HTTP_INGRESS_SERVICE_CONFIG_INVALID");
  const tls = Object.freeze({
    keyPath: absolutePath(config.tls.keyPath, "WASM_HTTP_INGRESS_SERVICE_CONFIG_INVALID"),
    certPath: absolutePath(config.tls.certPath, "WASM_HTTP_INGRESS_SERVICE_CONFIG_INVALID"),
    caPath: absolutePath(config.tls.caPath, "WASM_HTTP_INGRESS_SERVICE_CONFIG_INVALID"),
  });
  if (typeof config.bind.host !== "string" || isIP(config.bind.host) === 0 || typeof config.bind.allowNonLoopback !== "boolean") {
    fail("Ingress service bind must use an explicit IP address.", "WASM_HTTP_INGRESS_SERVICE_CONFIG_INVALID");
  }
  boundedInteger(config.bind.port, 0, 65_535, "WASM_HTTP_INGRESS_SERVICE_CONFIG_INVALID");
  const loopback = (isIP(config.bind.host) === 4 && config.bind.host.startsWith("127.")) || config.bind.host === "::1";
  if (!loopback && !config.bind.allowNonLoopback) {
    fail("Non-loopback service bind requires explicit opt-in.", "WASM_HTTP_INGRESS_SERVICE_CONFIG_INVALID");
  }
  return Object.freeze({
    schema: config.schema,
    stateRoot,
    worker,
    bind: Object.freeze({ ...config.bind, loopback }),
    tls,
    policyPath,
    shutdown: Object.freeze({
      drainTimeoutMs: boundedInteger(config.shutdown.drainTimeoutMs, 1, MAX_DRAIN_MS, "WASM_HTTP_INGRESS_SERVICE_CONFIG_INVALID"),
    }),
  });
}

async function inspectWorker(filename) {
  const before = await lstat(filename).catch(() => fail("Configured worker is unavailable.", "WASM_HTTP_INGRESS_SERVICE_WORKER_UNSAFE"));
  if (!before.isFile() || before.isSymbolicLink() || before.size < 1 || before.size > MAX_WORKER_BYTES) {
    fail("Configured worker must be a bounded regular non-symlink file.", "WASM_HTTP_INGRESS_SERVICE_WORKER_UNSAFE");
  }
  const resolved = await realpath(filename);
  if (process.platform !== "win32" && resolved !== filename) {
    fail("Configured worker path does not resolve canonically.", "WASM_HTTP_INGRESS_SERVICE_WORKER_UNSAFE");
  }
  return Object.freeze({ bytes: before.size });
}

function validatePemMaterial(key, cert, ca) {
  const keyText = key.toString("utf8");
  const certText = cert.toString("utf8");
  const caText = ca.toString("utf8");
  if (!/-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----/u.test(keyText)) {
    fail("TLS private key file does not contain a PEM private key.", "WASM_HTTP_INGRESS_SERVICE_TLS_INVALID");
  }
  if (!certText.includes("-----BEGIN CERTIFICATE-----") || !caText.includes("-----BEGIN CERTIFICATE-----")) {
    fail("TLS certificate files must contain PEM certificates.", "WASM_HTTP_INGRESS_SERVICE_TLS_INVALID");
  }
  try {
    createSecureContext({ key, cert, ca, minVersion: "TLSv1.3" });
    const leaf = new X509Certificate(cert);
    const now = Date.now();
    if (Date.parse(leaf.validFrom) > now || Date.parse(leaf.validTo) <= now) {
      fail("TLS server certificate is outside its validity period.", "WASM_HTTP_INGRESS_SERVICE_TLS_INVALID");
    }
    return Object.freeze({
      key,
      cert,
      ca,
      certificateDigest: digest(leaf.raw),
      validFrom: new Date(leaf.validFrom).toISOString(),
      validTo: new Date(leaf.validTo).toISOString(),
    });
  } catch (error) {
    if (error instanceof WasmHttpIngressServiceError) throw error;
    fail("TLS key, certificate, or CA material is invalid or mismatched.", "WASM_HTTP_INGRESS_SERVICE_TLS_INVALID");
  }
}

async function loadServiceConfig(filename) {
  const configBytes = await readBoundedRegular(filename, MAX_CONFIG_BYTES, {
    code: "WASM_HTTP_INGRESS_SERVICE_CONFIG_UNSAFE",
    ownerOnly: true,
  });
  const config = normalizeConfig(parseJson(configBytes, "WASM_HTTP_INGRESS_SERVICE_CONFIG_INVALID"));
  const [key, cert, ca, policyBytes, worker] = await Promise.all([
    readBoundedRegular(config.tls.keyPath, MAX_PRIVATE_KEY_BYTES, { code: "WASM_HTTP_INGRESS_SERVICE_TLS_KEY_UNSAFE", ownerOnly: true }),
    readBoundedRegular(config.tls.certPath, MAX_CERTIFICATE_BYTES, { code: "WASM_HTTP_INGRESS_SERVICE_TLS_CERT_UNSAFE" }),
    readBoundedRegular(config.tls.caPath, MAX_CA_BYTES, { code: "WASM_HTTP_INGRESS_SERVICE_TLS_CA_UNSAFE" }),
    readBoundedRegular(config.policyPath, MAX_POLICY_BYTES, { code: "WASM_HTTP_INGRESS_SERVICE_POLICY_UNSAFE", ownerOnly: true }),
    inspectWorker(config.worker),
  ]);
  const policy = normalizeWasmHttpIngressPolicy(parseJson(policyBytes, "WASM_HTTP_INGRESS_SERVICE_POLICY_INVALID"));
  const tls = validatePemMaterial(key, cert, ca);
  return Object.freeze({
    config,
    configDigest: digest(configBytes),
    policy,
    policyDigest: digest(policyBytes),
    tls,
    worker,
  });
}

function readiness(loaded, probe, address = null) {
  const routes = loaded.policy.principals.reduce((total, principal) => total + principal.routes.length, 0);
  return Object.freeze({
    schema: wasmHttpIngressServiceSchemas.readiness,
    ready: probe.ready === true,
    standard: "wasi:http@0.2",
    capability: "wasm-http-function-v1",
    tls: Object.freeze({
      minimumVersion: "TLSv1.3",
      mutual: true,
      certificateDigest: loaded.tls.certificateDigest,
      validFrom: loaded.tls.validFrom,
      validTo: loaded.tls.validTo,
    }),
    policy: Object.freeze({
      digest: loaded.policyDigest,
      principals: loaded.policy.principals.length,
      routes,
    }),
    configDigest: loaded.configDigest,
    bind: Object.freeze({
      loopback: loaded.config.bind.loopback,
      allowNonLoopback: loaded.config.bind.allowNonLoopback,
      port: address?.port ?? loaded.config.bind.port,
    }),
    worker: Object.freeze({ ready: probe.ready === true, code: probe.code, bytes: loaded.worker.bytes }),
  });
}

export async function checkWasmHttpIngressService(filename) {
  const loaded = await loadServiceConfig(filename);
  const invoker = new WasmHttpNativeInvoker({ stateRoot: loaded.config.stateRoot, worker: loaded.config.worker });
  const probe = await invoker.probe();
  return readiness(loaded, probe);
}

function addSignalListener(target, signal, handler) {
  if (!target || typeof target.once !== "function" || typeof target.removeListener !== "function") {
    fail("Ingress service signal target is invalid.", "WASM_HTTP_INGRESS_SERVICE_SIGNAL_INVALID");
  }
  target.once(signal, handler);
  return () => target.removeListener(signal, handler);
}

export async function serveWasmHttpIngressService(filename, {
  signalTarget = process,
  onReady = async () => {},
  onShutdown = async () => {},
  auditSink,
} = {}) {
  if (typeof onReady !== "function" || typeof onShutdown !== "function" || (auditSink !== undefined && typeof auditSink !== "function")) {
    fail("Ingress service callback boundary is invalid.", "WASM_HTTP_INGRESS_SERVICE_CALLBACK_INVALID");
  }
  const loaded = await loadServiceConfig(filename);
  const runtime = await createLocalWasmHttpFunctionProvider({
    stateRoot: loaded.config.stateRoot,
    worker: loaded.config.worker,
  });
  const probe = runtime.gateway.providerProbe();
  if (!probe.ready) fail("Native wasi:http provider is not ready.", "WASM_HTTP_INGRESS_SERVICE_NOT_READY", { code: probe.code });
  const ingress = new WasmHttpFunctionIngress({
    gateway: runtime.gateway,
    tls: { key: loaded.tls.key, cert: loaded.tls.cert, ca: loaded.tls.ca },
    policy: loaded.policy,
    ...(auditSink ? { auditSink } : {}),
  });
  let settleSignal;
  const signal = new Promise((resolve) => { settleSignal = resolve; });
  const remove = [
    addSignalListener(signalTarget, "SIGINT", () => settleSignal("SIGINT")),
    addSignalListener(signalTarget, "SIGTERM", () => settleSignal("SIGTERM")),
  ];
  let started = false;
  try {
    const address = await ingress.start({
      host: loaded.config.bind.host,
      port: loaded.config.bind.port,
      allowNonLoopback: loaded.config.bind.allowNonLoopback,
    });
    started = true;
    const ready = readiness(loaded, probe, address);
    await onReady(ready);
    const received = await signal;
    const drain = await ingress.stop({ timeoutMs: loaded.config.shutdown.drainTimeoutMs });
    const shutdown = Object.freeze({
      schema: wasmHttpIngressServiceSchemas.shutdown,
      signal: received,
      drained: drain.drained,
      remaining: drain.remaining,
    });
    await onShutdown(shutdown);
    return shutdown;
  } finally {
    for (const cleanup of remove) cleanup();
    if (started) await ingress.stop({ timeoutMs: loaded.config.shutdown.drainTimeoutMs }).catch(() => {});
  }
}
