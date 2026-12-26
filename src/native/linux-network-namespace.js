import { spawn as spawnChild } from "node:child_process";
import { fileURLToPath } from "node:url";
import { SandboxError } from "../errors.js";

const DEFAULT_RELAY_PATH = fileURLToPath(
  new URL("./namespace-tcp-relay-worker.js", import.meta.url),
);

export class LinuxNetworkNamespaceError extends SandboxError {
  constructor(message, { code = "NATIVE_NETNS_RELAY_FAILED", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "LinuxNetworkNamespaceError";
  }
}

function targetPid(value) {
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 1) {
    throw new LinuxNetworkNamespaceError(
      "A positive container PID is required for network namespace access.",
      { code: "NATIVE_NETNS_TARGET_PID_REQUIRED" },
    );
  }
  return parsed;
}

function targetPort(value) {
  const parsed = Number(value);
  if (!Number.isSafeInteger(parsed) || parsed < 1 || parsed > 65535) {
    throw new LinuxNetworkNamespaceError("Namespace target port is invalid.", {
      code: "NATIVE_NETNS_TARGET_PORT_INVALID",
    });
  }
  return parsed;
}

function loopback(value) {
  const host = String(value ?? "127.0.0.1").trim().toLowerCase();
  if (!["127.0.0.1", "::1"].includes(host)) {
    throw new LinuxNetworkNamespaceError(
      "Namespace relays may connect only to namespace-local loopback.",
      { code: "NATIVE_NETNS_NON_LOOPBACK_DENIED" },
    );
  }
  return host;
}

function commandArguments(pid, nodeExecutable, relayPath, relayArguments) {
  return [
    "--target",
    String(pid),
    "--net",
    "--",
    nodeExecutable,
    relayPath,
    ...relayArguments,
  ];
}

function boundedExit(child, timeoutMs) {
  return new Promise((resolve, reject) => {
    let settled = false;
    let stderr = "";
    const finish = (callback, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      callback(value);
    };
    child.stderr?.on("data", (chunk) => {
      if (stderr.length < 4096) stderr += chunk.toString("utf8");
    });
    child.once("error", (error) => finish(reject, error));
    child.once("exit", (code, signal) => finish(resolve, {
      code,
      signal,
      stderr: stderr.trim().slice(0, 4096),
    }));
    const timer = setTimeout(() => {
      try { child.kill("SIGKILL"); } catch {}
      finish(reject, new LinuxNetworkNamespaceError(
        "Network namespace probe timed out.",
        { code: "NATIVE_NETNS_PROBE_TIMEOUT" },
      ));
    }, timeoutMs);
    timer.unref?.();
  });
}

export class LinuxNetworkNamespaceRelay {
  constructor({
    platform = process.platform,
    spawn = spawnChild,
    nsenterExecutable = "nsenter",
    nodeExecutable = process.execPath,
    relayPath = DEFAULT_RELAY_PATH,
    probeTimeoutMs = 5_000,
  } = {}) {
    if (platform !== "linux") {
      throw new LinuxNetworkNamespaceError(
        "Linux network namespace relay is unavailable on this platform.",
        { code: "NATIVE_NETNS_PLATFORM_UNSUPPORTED" },
      );
    }
    if (typeof spawn !== "function") {
      throw new LinuxNetworkNamespaceError("Namespace process launcher is invalid.", {
        code: "NATIVE_NETNS_CONFIGURATION_INVALID",
      });
    }
    this.spawn = spawn;
    this.nsenterExecutable = String(nsenterExecutable);
    this.nodeExecutable = String(nodeExecutable);
    this.relayPath = String(relayPath);
    this.probeTimeoutMs = Math.max(100, Math.min(30_000, Number(probeTimeoutMs) || 5_000));
  }

  #spawn(pid, relayArguments, stdio) {
    return this.spawn(
      this.nsenterExecutable,
      commandArguments(pid, this.nodeExecutable, this.relayPath, relayArguments),
      {
        shell: false,
        windowsHide: true,
        stdio,
        env: {
          PATH: process.env.PATH ?? "",
          LANG: "C",
          LC_ALL: "C",
        },
      },
    );
  }

  async probe(pidValue) {
    const pid = targetPid(pidValue);
    let child;
    try {
      child = this.#spawn(pid, ["--probe"], ["ignore", "ignore", "pipe"]);
      const result = await boundedExit(child, this.probeTimeoutMs);
      if (result.code !== 0) {
        throw new LinuxNetworkNamespaceError(
          "Network namespace access was denied or unavailable.",
          {
            code: "NATIVE_NETNS_PROBE_FAILED",
            details: { exitCode: result.code, signal: result.signal ?? null },
          },
        );
      }
    } catch (error) {
      if (error instanceof LinuxNetworkNamespaceError) throw error;
      throw new LinuxNetworkNamespaceError(
        "Network namespace access was denied or unavailable.",
        {
          code: error?.code === "ENOENT"
            ? "NATIVE_NETNS_NSENTER_UNAVAILABLE"
            : "NATIVE_NETNS_PROBE_FAILED",
          details: { causeCode: error?.code ?? null },
        },
      );
    }
    return Object.freeze({
      schema: "sandbox.native.netns-probe/v1",
      available: true,
      targetPid: pid,
    });
  }

  connect({ targetPid: pidValue, host, port }) {
    const pid = targetPid(pidValue);
    const relayHost = loopback(host);
    const relayPort = targetPort(port);
    const child = this.#spawn(
      pid,
      ["--host", relayHost, "--port", String(relayPort)],
      ["pipe", "pipe", "pipe"],
    );
    let destroyed = false;
    let stderr = "";
    child.stderr.on("data", (chunk) => {
      if (stderr.length < 4096) stderr += chunk.toString("utf8");
    });
    return {
      readable: child.stdout,
      writable: child.stdin,
      end() {
        if (!child.stdin.destroyed) child.stdin.end();
      },
      destroy() {
        if (destroyed) return;
        destroyed = true;
        child.stdin.destroy();
        child.stdout.destroy();
        child.stderr.destroy();
        if (child.exitCode === null && child.signalCode === null) {
          try { child.kill("SIGKILL"); } catch {}
        }
      },
      onError(listener) {
        child.once("error", listener);
        child.stdin.once("error", listener);
        child.stdout.once("error", listener);
        child.once("exit", (code, signal) => {
          if (!destroyed && code !== 0) {
            listener(new LinuxNetworkNamespaceError(
              "Namespace TCP relay exited before the connection completed.",
              {
                code: "NATIVE_NETNS_CONNECTION_FAILED",
                details: {
                  exitCode: code,
                  signal: signal ?? null,
                  diagnostic: stderr.trim().slice(0, 256),
                },
              },
            ));
          }
        });
      },
      onClose(listener) {
        child.once("close", listener);
      },
    };
  }
}

export const linuxNetworkNamespaceRelayContract = Object.freeze({
  schema: "sandbox.native.netns-relay-contract/v1",
  platform: "linux",
  transport: "tcp",
  hostBinding: "loopback-only",
  namespaceEntry: "nsenter-net-only",
  shell: false,
  dependency: "util-linux-nsenter",
});
