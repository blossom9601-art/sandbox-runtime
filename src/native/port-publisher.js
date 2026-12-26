import net from "node:net";
import { SandboxError } from "../errors.js";
import { LinuxNetworkNamespaceRelay } from "./linux-network-namespace.js";

const LOOPBACK_V4 = "127.0.0.1";
const LOOPBACK_V6 = "::1";

export class NativePortPublisherError extends SandboxError {
  constructor(message, { code = "NATIVE_PORT_PUBLISH_FAILED", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "NativePortPublisherError";
  }
}

function port(value, field, { dynamic = false } = {}) {
  const parsed = Number(value);
  const minimum = dynamic ? 0 : 1;
  if (!Number.isSafeInteger(parsed) || parsed < minimum || parsed > 65535) {
    throw new NativePortPublisherError(`${field} is invalid.`, {
      code: "NATIVE_PORT_MAPPING_INVALID",
      details: { field },
    });
  }
  return parsed;
}

function loopback(value) {
  const hostIp = String(value ?? LOOPBACK_V4).trim().toLowerCase();
  if (![LOOPBACK_V4, LOOPBACK_V6, "localhost"].includes(hostIp)) {
    throw new NativePortPublisherError(
      "Native published ports must bind to an explicit loopback address.",
      {
        code: "NATIVE_PORT_NON_LOOPBACK_DENIED",
        details: { hostIp },
      },
    );
  }
  return hostIp === "localhost" ? LOOPBACK_V4 : hostIp;
}

function protocol(value) {
  const normalized = String(value ?? "tcp").trim().toLowerCase();
  if (normalized !== "tcp") {
    throw new NativePortPublisherError(
      "Sandbox Native currently publishes TCP ports only.",
      {
        code: "NATIVE_PORT_PROTOCOL_UNSUPPORTED",
        details: { protocol: normalized },
      },
    );
  }
  return normalized;
}

function parseString(input) {
  const text = String(input ?? "").trim();
  let match = /^(127\.0\.0\.1):(\d+):(\d+)(?:\/(tcp|udp))?$/iu.exec(text);
  if (match) {
    return {
      hostIp: match[1],
      hostPort: match[2],
      targetPort: match[3],
      protocol: match[4],
    };
  }
  match = /^\[(::1)\]:(\d+):(\d+)(?:\/(tcp|udp))?$/iu.exec(text);
  if (match) {
    return {
      hostIp: match[1],
      hostPort: match[2],
      targetPort: match[3],
      protocol: match[4],
    };
  }
  match = /^(\d+):(\d+)(?:\/(tcp|udp))?$/iu.exec(text);
  if (match) {
    return {
      hostIp: LOOPBACK_V4,
      hostPort: match[1],
      targetPort: match[2],
      protocol: match[3],
    };
  }
  throw new NativePortPublisherError("Native port mapping syntax is invalid.", {
    code: "NATIVE_PORT_MAPPING_INVALID",
    details: { mapping: text },
  });
}

export function normalizeNativePortMappings(input = []) {
  if (input === undefined || input === null) return Object.freeze([]);
  if (!Array.isArray(input)) {
    throw new NativePortPublisherError("Native ports must be an array.", {
      code: "NATIVE_PORT_MAPPING_INVALID",
      details: { field: "ports" },
    });
  }
  const normalized = input.map((entry) => {
    const source = typeof entry === "string" ? parseString(entry) : entry;
    if (!source || typeof source !== "object" || Array.isArray(source)) {
      throw new NativePortPublisherError("Native port mapping is invalid.", {
        code: "NATIVE_PORT_MAPPING_INVALID",
      });
    }
    const hostIp = loopback(source.hostIp ?? source.host ?? source.address);
    const hostPort = port(source.hostPort, "hostPort", { dynamic: true });
    const targetPort = port(
      source.targetPort ?? source.containerPort,
      "targetPort",
    );
    const transport = protocol(source.protocol);
    if (hostPort !== 0 && hostPort === targetPort) {
      throw new NativePortPublisherError(
        "A proxied host port must differ from its target port.",
        {
          code: "NATIVE_PORT_SELF_FORWARD_DENIED",
          details: { hostIp, hostPort, targetPort },
        },
      );
    }
    return Object.freeze({
      protocol: transport,
      hostIp,
      hostPort,
      targetPort,
      allocation: hostPort === 0 ? "dynamic" : "fixed",
    });
  });
  const keys = new Set();
  for (const mapping of normalized) {
    const key = `${mapping.protocol}:${mapping.hostIp}:${mapping.hostPort}:${mapping.targetPort}`;
    if (keys.has(key)) {
      throw new NativePortPublisherError("Native port mapping is duplicated.", {
        code: "NATIVE_PORT_MAPPING_DUPLICATE",
        details: { mapping },
      });
    }
    keys.add(key);
  }
  return Object.freeze(normalized);
}

function listen(server, mapping) {
  return new Promise((resolve, reject) => {
    const onError = (error) => {
      server.off("listening", onListening);
      reject(error);
    };
    const onListening = () => {
      server.off("error", onError);
      resolve();
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen({
      host: mapping.hostIp,
      port: mapping.hostPort,
      exclusive: true,
      ipv6Only: mapping.hostIp === LOOPBACK_V6,
    });
  });
}

function close(server) {
  return new Promise((resolve, reject) => {
    if (!server.listening) return resolve();
    server.close((error) => error ? reject(error) : resolve());
  });
}

export class NativePortPublisher {
  #publications = new Map();

  constructor({
    connect = net.createConnection,
    platform = process.platform,
    namespaceRelay = null,
  } = {}) {
    if (typeof connect !== "function") {
      throw new NativePortPublisherError("Native port connector is invalid.", {
        code: "NATIVE_PORT_PUBLISHER_CONFIGURATION_INVALID",
      });
    }
    this.connect = connect;
    this.platform = platform;
    this.namespaceRelay = namespaceRelay ?? (
      platform === "linux" ? new LinuxNetworkNamespaceRelay() : null
    );
  }

  #directChannel(mapping) {
    const socket = this.connect({
      host: mapping.hostIp,
      port: mapping.targetPort,
    });
    return {
      readable: socket,
      writable: socket,
      end: () => socket.end(),
      destroy: () => socket.destroy(),
      onError: (listener) => socket.once("error", listener),
      onClose: (listener) => socket.once("close", listener),
    };
  }

  #targetChannel(mapping, targetPid) {
    if (this.platform !== "linux") return this.#directChannel(mapping);
    return this.namespaceRelay.connect({
      targetPid,
      host: mapping.hostIp,
      port: mapping.targetPort,
    });
  }

  async publish(containerId, requestedPorts = [], { targetPid = null } = {}) {
    const id = String(containerId ?? "").trim();
    if (!id) {
      throw new NativePortPublisherError("Container ID is required.", {
        code: "NATIVE_PORT_CONTAINER_ID_REQUIRED",
      });
    }
    if (this.#publications.has(id)) {
      throw new NativePortPublisherError("Container ports are already published.", {
        code: "NATIVE_PORT_ALREADY_PUBLISHED",
        details: { containerId: id },
      });
    }
    const mappings = normalizeNativePortMappings(requestedPorts);
    if (mappings.length === 0) return Object.freeze([]);
    if (this.platform === "linux") {
      if (!this.namespaceRelay || typeof this.namespaceRelay.probe !== "function") {
        throw new NativePortPublisherError(
          "Linux namespace port publication is unavailable.",
          { code: "NATIVE_NETNS_RELAY_UNAVAILABLE" },
        );
      }
      try {
        await this.namespaceRelay.probe(targetPid);
      } catch (error) {
        throw new NativePortPublisherError(
          "Linux namespace port publication failed closed.",
          {
            code: error?.code ?? "NATIVE_NETNS_PROBE_FAILED",
            details: { causeCode: error?.code ?? null },
          },
        );
      }
    }
    const publications = [];
    try {
      for (const mapping of mappings) {
        const sockets = new Set();
        const server = net.createServer((client) => {
          let backend;
          try {
            backend = this.#targetChannel(mapping, targetPid);
          } catch (error) {
            client.destroy(error);
            return;
          }
          sockets.add(client);
          sockets.add(backend);
          client.once("close", () => sockets.delete(client));
          backend.onClose(() => sockets.delete(backend));
          client.once("end", () => backend.end());
          client.once("error", () => backend.destroy());
          backend.onError(() => client.destroy());
          client.pipe(backend.writable);
          backend.readable.pipe(client);
        });
        server.on("error", () => {});
        await listen(server, mapping);
        const address = server.address();
        const hostPort = typeof address === "object" && address
          ? address.port
          : null;
        if (!Number.isSafeInteger(hostPort) || hostPort < 1) {
          throw new NativePortPublisherError(
            "Kernel-assigned loopback port was not reported.",
            { code: "NATIVE_PORT_ALLOCATION_UNCONFIRMED" },
          );
        }
        if (hostPort === mapping.targetPort) {
          await close(server);
          throw new NativePortPublisherError(
            "Kernel assigned a self-forwarding dynamic port.",
            {
              code: "NATIVE_PORT_SELF_FORWARD_DENIED",
              details: { hostPort, targetPort: mapping.targetPort },
            },
          );
        }
        publications.push({ mapping, server, hostPort, sockets });
      }
    } catch (error) {
      await Promise.allSettled(publications.map(({ server }) => close(server)));
      if (error instanceof NativePortPublisherError) throw error;
      throw new NativePortPublisherError("Loopback port could not be published.", {
        code: error?.code === "EADDRINUSE"
          ? "NATIVE_PORT_IN_USE"
          : "NATIVE_PORT_PUBLISH_FAILED",
        details: { causeCode: error?.code ?? null },
      });
    }
    this.#publications.set(id, publications);
    return Object.freeze(publications.map(({ mapping, hostPort }) =>
      Object.freeze({
        protocol: mapping.protocol,
        hostIp: mapping.hostIp,
        hostPort,
        targetPort: mapping.targetPort,
        address: `tcp://${mapping.hostIp === LOOPBACK_V6 ? `[${mapping.hostIp}]` : mapping.hostIp}:${hostPort}`,
        allocation: mapping.allocation,
      })));
  }

  inspect(containerId) {
    const publications = this.#publications.get(String(containerId ?? "")) ?? [];
    return Object.freeze(publications.map(({ mapping, hostPort }) =>
      Object.freeze({
        protocol: mapping.protocol,
        hostIp: mapping.hostIp,
        hostPort,
        targetPort: mapping.targetPort,
        address: `tcp://${mapping.hostIp === LOOPBACK_V6 ? `[${mapping.hostIp}]` : mapping.hostIp}:${hostPort}`,
        allocation: mapping.allocation,
      })));
  }

  async release(containerId) {
    const id = String(containerId ?? "");
    const publications = this.#publications.get(id) ?? [];
    this.#publications.delete(id);
    for (const { sockets } of publications) {
      for (const socket of sockets) socket.destroy();
    }
    const results = await Promise.allSettled(
      publications.map(({ server }) => close(server)),
    );
    const failure = results.find((result) => result.status === "rejected");
    if (failure) {
      throw new NativePortPublisherError("Loopback port could not be released.", {
        code: "NATIVE_PORT_RELEASE_FAILED",
        details: { containerId: id },
      });
    }
    return Object.freeze({ containerId: id, released: publications.length });
  }

  async close() {
    await Promise.all([...this.#publications.keys()].map(id=>this.release(id)));
  }
}
