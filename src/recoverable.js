import { spawn } from "node:child_process";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import path from "node:path";
import YAML from "yaml";
import { SandboxError } from "./errors.js";
import { normalizeSpec } from "./spec.js";

function invalid(message) {
  throw new SandboxError(message, { code: "INVALID_RECOVERY_POLICY", exitCode: 2 });
}
function seconds(input, fallback) {
  if (input === undefined) return fallback;
  const m = /^([1-9]\d{0,4})(s|m|h)$/.exec(input);
  if (!m) invalid("Use an integer duration ending in s, m, or h.");
  return Number(m[1]) * ({ s: 1, m: 60, h: 3600 })[m[2]];
}

export async function recoveryPlan(file, { checkpoint, rehearsal, target } = {}) {
  const text = (await readFile(file, "utf8")).replace(/^\uFEFF/u, "");
  const raw = /\.json$/i.test(file) ? JSON.parse(text) : YAML.parse(text);
  const validated = normalizeSpec(raw);
  const saved = validated.recoveryPolicy;
  const interval = seconds(checkpoint, saved?.checkpointSeconds ?? 60);
  const recoveryPolicy = {
    schema: "sandbox.recoverable/v1",
    ...(saved?.driverRuntime ? { driverRuntime: saved.driverRuntime } : {}),
    checkpointSeconds: interval,
    rehearsalSeconds: seconds(rehearsal, saved?.rehearsalSeconds ?? Math.max(900, interval)),
    targetSeconds: seconds(target, saved?.targetSeconds ?? 30),
  };
  const manifest = { ...raw, recoveryPolicy };
  normalizeSpec(manifest);
  return manifest;
}

// Keep authentication, scope selection, scheduling and admission in Stackliner.
// An older CLI must reject the required-policy switch instead of silently running locally.
export async function submitRecoverable(manifest, asJson, home) {
  if (home !== undefined && !path.isAbsolute(home)) invalid("Use an absolute Stackliner home.");
  const executable = process.env.STACKLINER_CLI;
  if (executable && !path.isAbsolute(executable)) invalid("STACKLINER_CLI must be an absolute path.");
  const temp = await mkdtemp(path.join(tmpdir(), "sandbox-recovery-"));
  try {
    const file = path.join(temp, "spec.json");
    await writeFile(file, JSON.stringify(manifest), { mode: 0o600, flag: "wx" });
    const js = executable && /\.m?js$/i.test(executable);
    const args = [...(js ? [executable] : []), "apply", file, "--require-recovery",
      ...(home ? ["--home", home] : []), ...(asJson ? ["--json"] : [])];
    return await new Promise((resolve, reject) => {
      const child = spawn(js ? process.execPath : executable || "stackliner", args, {
        shell: false, windowsHide: true, stdio: ["ignore", "inherit", "inherit"],
      });
      child.once("error", reject);
      child.once("close", code => resolve(code ?? 1));
    });
  } finally {
    await rm(temp, { recursive: true, force: true });
  }
}
