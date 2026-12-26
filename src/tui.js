import { readFileSync } from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFile } from "node:child_process";
import { fileURLToPath } from "node:url";
import { runTerminalUi } from "./terminal-ui.js";

const projectRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const cliPath = path.join(projectRoot, "bin", "sandbox.js");

function displayCommand(args) {
  return ["sandbox", ...args].map((value) => /^[A-Za-z0-9_./:@=-]+$/.test(value) ? value : JSON.stringify(value)).join(" ");
}

function execute(args, { json = true, timeoutMs = 7000 } = {}) {
  const commandArgs = json && !args.includes("--json") ? [...args, "--json"] : [...args];
  return new Promise((resolve) => {
    execFile(process.execPath, [cliPath, ...commandArgs], {
      cwd: projectRoot,
      encoding: "utf8",
      timeout: timeoutMs,
      maxBuffer: 1024 * 1024,
      windowsHide: true,
    }, (error, stdout = "", stderr = "") => {
      let data;
      if (json && stdout.trim()) {
        try { data = JSON.parse(stdout); }
        catch { data = { output: stdout.trim() }; }
      } else if (stdout.trim()) data = { output: stdout.trim() };
      resolve({
        ok: !error,
        data: data ?? { status: error ? "unavailable" : "ok" },
        stdout,
        stderr: stderr || error?.message || "",
        timedOut: Boolean(error?.killed),
        command: displayCommand(commandArgs),
      });
    });
  });
}

function load(args, select = (value) => value) {
  return async () => {
    const result = await execute(args);
    return { ...result, data: select(result.data) };
  };
}

function identity(row) {
  if (!row || typeof row !== "object") return null;
  for (const key of ["Names", "Name", "name", "ID", "Id", "id"]) {
    if (row[key]) return String(row[key]).split(",")[0].trim();
  }
  return null;
}

function workloadActions(row) {
  const target = identity(row);
  if (!target) return [];
  return [
    { label: `Inspect ${target}`, run: () => execute(["native", "container", "inspect", target]) },
    { label: `Start ${target}`, dangerous: true, run: () => execute(["native", "container", "start", target]) },
    { label: `Stop ${target}`, dangerous: true, run: () => execute(["native", "container", "stop", target]) },
    { label: `Restart ${target}`, dangerous: true, run: () => execute(["native", "container", "restart", target]) },
    { label: `Remove ${target}`, dangerous: true, run: () => execute(["native", "container", "remove", target]) },
  ];
}

function inspectAction(noun) {
  return (row) => {
    const target = identity(row);
    return target ? [{ label: `Inspect ${target}`, run: () => execute([noun, "inspect", target]) }] : [];
  };
}

export async function runSandboxTui(argv = []) {
  return await runTerminalUi({
    product: "Sandbox",
    executable: "sandbox",
    version: JSON.parse(readFileSync(path.join(projectRoot, "package.json"), "utf8")).version,
    hostname: os.hostname(),
    accent: "38;5;99;1",
    views: [
      { id: "overview", label: "Overview", load: load(["doctor"]) },
      { id: "workloads", label: "Containers", load: load(["native", "container", "list"]), actions: workloadActions },
      { id: "wasm", label: "WASM", load: load(["doctor"], (value) => value.wasmWorker ?? value.wasm ?? value) },
      { id: "images", label: "Images", load: load(["native", "image", "list"]), actions: inspectAction("image") },
      { id: "storage", label: "Storage", load: load(["volume", "list"]), actions: inspectAction("volume") },
      { id: "networks", label: "Networks", load: load(["network", "list"]), actions: inspectAction("network") },
      { id: "secrets", label: "Secrets", load: load(["secret", "ls"]) },
    ],
  }, argv);
}
