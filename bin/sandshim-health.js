#!/usr/bin/env node
import { realpathSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { SandshimRpcClient } from "../src/native/shim/sandshim-rpc.js";

const HEALTH_SCHEMA = "sandbox.native.sandshim-health-check/v1";

function healthError(message, code) {
  return Object.assign(new Error(message), { code });
}

function posixAbsolute(value) {
  return typeof value === "string" &&
    value.startsWith("/") &&
    !value.includes("\0");
}

export function parseHealthArguments(argv) {
  let root = null;
  let waitMs = 0;
  let waitSeen = false;
  for (let index = 0; index < argv.length; index += 1) {
    const argument = argv[index];
    if (argument === "--root" && root === null) {
      root = argv[++index];
      continue;
    }
    if (argument === "--wait-ms" && !waitSeen) {
      waitSeen = true;
      const value = Number(argv[++index]);
      if (!Number.isSafeInteger(value) || value < 0 || value > 300_000) {
        throw healthError(
          "sandshim health wait must be an integer from 0 to 300000 milliseconds.",
          "SANDSHIM_HEALTH_WAIT_INVALID",
        );
      }
      waitMs = value;
      continue;
    }
    throw healthError(
      "usage: sandshim-health --root <absolute-linux-path> [--wait-ms <milliseconds>]",
      "SANDSHIM_HEALTH_ARGUMENT_INVALID",
    );
  }
  if (!posixAbsolute(root)) {
    throw healthError(
      "sandshim health root must be an absolute Linux path.",
      "SANDSHIM_HEALTH_ROOT_INVALID",
    );
  }
  return Object.freeze({ root, waitMs });
}

export function isHealthEntrypoint(
  argvEntry,
  {
    modulePath = fileURLToPath(import.meta.url),
    canonicalize = realpathSync,
  } = {},
) {
  if (typeof argvEntry !== "string" || argvEntry.length === 0) return false;
  try {
    return canonicalize(argvEntry) === canonicalize(modulePath);
  } catch {
    return false;
  }
}

export function evaluateDaemonHealth(health) {
  const reasons = [];
  if (health?.schema !== "sandbox.native.sandshim-daemon-health/v1") {
    reasons.push("contract-invalid");
  }
  if (health?.healthy !== true) reasons.push("daemon-not-healthy");
  if (health?.transportSecurity?.productionReady !== true) {
    reasons.push("transport-not-production-ready");
  }
  if (health?.monitor?.status !== "healthy") {
    reasons.push(`reconcile-${String(health?.monitor?.status ?? "unknown")}`);
  }
  return Object.freeze({
    schema: HEALTH_SCHEMA,
    healthy: reasons.length === 0,
    reasons: Object.freeze(reasons),
    daemon: health,
  });
}

function delay(delayMs) {
  return new Promise((resolve) => setTimeout(resolve, delayMs));
}

export async function waitForDaemonHealth({
  root,
  waitMs = 0,
  connect = (options) => SandshimRpcClient.fromRoot(options),
} = {}) {
  const deadline = Date.now() + waitMs;
  let lastAssessment = null;
  let lastCode = "SANDSHIM_HEALTH_UNAVAILABLE";
  do {
    try {
      const client = await connect({ root, timeoutMs: 2_000 });
      lastAssessment = evaluateDaemonHealth(await client.daemonHealth());
      if (lastAssessment.healthy) return lastAssessment;
      lastCode = "SANDSHIM_HEALTH_DEGRADED";
    } catch (error) {
      lastCode = String(error?.code ?? "SANDSHIM_HEALTH_UNAVAILABLE");
    }
    if (Date.now() >= deadline) break;
    await delay(Math.min(250, Math.max(1, deadline - Date.now())));
  } while (Date.now() <= deadline);

  const error = healthError("sandshim daemon health check failed.", lastCode);
  error.assessment = lastAssessment;
  throw error;
}

async function main() {
  const options = parseHealthArguments(process.argv.slice(2));
  const result = await waitForDaemonHealth(options);
  process.stdout.write(`${JSON.stringify(result)}\n`);
}

if (isHealthEntrypoint(process.argv[1])) {
  main().catch((error) => {
    process.stderr.write(`${JSON.stringify({
      schema: HEALTH_SCHEMA,
      healthy: false,
      code: String(error?.code ?? "SANDSHIM_HEALTH_FAILED"),
      reasons: error?.assessment?.reasons ?? [],
    })}\n`);
    process.exitCode = 1;
  });
}
