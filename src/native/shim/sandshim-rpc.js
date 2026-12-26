import {
  createHash,
  createHmac,
  randomBytes,
  randomUUID,
  timingSafeEqual,
} from "node:crypto";
import {
  chmod,
  lstat,
  mkdir,
  readFile,
  unlink,
} from "node:fs/promises";
import net from "node:net";
import path from "node:path";
import { SandboxError } from "../../errors.js";
import {
  assessSandshimIpcTransportSecurity,
  sandshimIpcSecurityPolicies,
  sandshimRpcTransports,
} from "./windows-ipc-security.js";

const CHALLENGE_REQUEST_SCHEMA = "sandbox.native.sandshim-rpc-challenge/v1";
const CHALLENGE_RESPONSE_SCHEMA = "sandbox.native.sandshim-rpc-challenge-response/v1";
const REQUEST_SCHEMA = "sandbox.native.sandshim-rpc-request/v1";
const RESPONSE_SCHEMA = "sandbox.native.sandshim-rpc-response/v1";
const DEFAULT_LIMIT = 1024 * 1024;

export class SandshimRpcError extends SandboxError {
  constructor(message, { code = "SANDSHIM_RPC_ERROR", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "SandshimRpcError";
  }
}

function absoluteRoot(value) {
  if (!value || !path.isAbsolute(value)) {
    throw new SandshimRpcError("sandshim root must be absolute.", {
      code: "SANDSHIM_RPC_ROOT_REQUIRED",
    });
  }
  return path.resolve(value);
}

export function sandshimIpcPaths(rootValue) {
  const root = absoluteRoot(rootValue);
  const lifecycleRoot = path.join(root, "lifecycle");
  const ipcRoot = path.join(lifecycleRoot, "ipc");
  const identity = createHash("sha256")
    .update(process.platform === "win32" ? root.toLowerCase() : root)
    .digest("hex")
    .slice(0, 24);
  const endpoint = process.platform === "win32"
    ? `\\\\.\\pipe\\sandbox-sandshim-${identity}`
    : path.join(ipcRoot, "sandshim.sock");
  if (process.platform !== "win32" && Buffer.byteLength(endpoint) > 100) {
    throw new SandshimRpcError("sandshim Unix socket path is too long.", {
      code: "SANDSHIM_RPC_ENDPOINT_TOO_LONG",
    });
  }
  return Object.freeze({
    root,
    lifecycleRoot,
    ipcRoot,
    endpoint,
    tokenPath: path.join(ipcRoot, "token"),
    configPath: path.join(ipcRoot, "daemon-config.json"),
    metadataPath: path.join(ipcRoot, "daemon.json"),
  });
}

function sha256(value) {
  return createHash("sha256").update(value).digest("hex");
}

function proof(token, label, ...parts) {
  return createHmac("sha256", token)
    .update([label, ...parts].join("\n"))
    .digest("hex");
}

function proofMatches(actual, expected) {
  if (!/^[a-f0-9]{64}$/.test(actual ?? "")) return false;
  return timingSafeEqual(Buffer.from(actual, "hex"), Buffer.from(expected, "hex"));
}

function nonce() {
  return randomBytes(32).toString("base64url");
}

function validNonce(value) {
  return typeof value === "string" && /^[A-Za-z0-9_-]{32,128}$/.test(value);
}

function requestDigest(operation, request) {
  return sha256(JSON.stringify({ operation, request }));
}

function responseDigest(response) {
  return sha256(JSON.stringify(response));
}

function normalizeEndpoint(endpoint, { server = false } = {}) {
  if (typeof endpoint === "string" && endpoint.length > 0) return endpoint;
  if (
    endpoint &&
    typeof endpoint === "object" &&
    !Array.isArray(endpoint) &&
    endpoint.host === "127.0.0.1" &&
    Number.isSafeInteger(endpoint.port) &&
    endpoint.port >= (server ? 0 : 1) &&
    endpoint.port <= 65_535
  ) {
    return Object.freeze({
      host: "127.0.0.1",
      port: endpoint.port,
      exclusive: true,
    });
  }
  throw new SandshimRpcError("sandshim endpoint is invalid.", {
    code: "SANDSHIM_RPC_ENDPOINT_INVALID",
  });
}

function parseChallenge(frame, maxBytes) {
  if (Buffer.byteLength(frame) > 4096) {
    throw new SandshimRpcError("sandshim challenge exceeds the size limit.", {
      code: "SANDSHIM_RPC_REQUEST_LIMIT",
    });
  }
  let challenge;
  try { challenge = JSON.parse(frame); } catch {
    throw new SandshimRpcError("sandshim challenge is not valid JSON.", {
      code: "SANDSHIM_RPC_REQUEST_INVALID",
    });
  }
  if (
    challenge?.schema !== CHALLENGE_REQUEST_SCHEMA ||
    !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(challenge.id ?? "") ||
    !validNonce(challenge.clientNonce) ||
    Buffer.byteLength(frame) > maxBytes
  ) {
    throw new SandshimRpcError("sandshim challenge contract is invalid.", {
      code: "SANDSHIM_RPC_REQUEST_INVALID",
    });
  }
  return challenge;
}

function safeError(error) {
  return Object.freeze({
    code: String(error?.code ?? "SANDSHIM_RPC_OPERATION_FAILED"),
    message: "sandshim request failed.",
  });
}

function parseFrame(frame, maxBytes) {
  if (Buffer.byteLength(frame) > maxBytes) {
    throw new SandshimRpcError("sandshim request exceeds the size limit.", {
      code: "SANDSHIM_RPC_REQUEST_LIMIT",
    });
  }
  let request;
  try {
    request = JSON.parse(frame);
  } catch {
    throw new SandshimRpcError("sandshim request is not valid JSON.", {
      code: "SANDSHIM_RPC_REQUEST_INVALID",
    });
  }
  if (
    request?.schema !== REQUEST_SCHEMA ||
    !/^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/.test(request.id ?? "") ||
    typeof request.operation !== "string" ||
    request.operation.length < 1 ||
    request.operation.length > 128 ||
    !request.request ||
    typeof request.request !== "object" ||
    Array.isArray(request.request) ||
    !request.auth ||
    !validNonce(request.auth.clientNonce) ||
    !validNonce(request.auth.serverNonce) ||
    !/^[a-f0-9]{64}$/.test(request.auth.proof ?? "") ||
    Object.hasOwn(request, "token")
  ) {
    throw new SandshimRpcError("sandshim request contract is invalid.", {
      code: "SANDSHIM_RPC_REQUEST_INVALID",
    });
  }
  return request;
}

async function endpointAcceptsConnections(endpoint) {
  return await new Promise((resolve, reject) => {
    const socket = net.createConnection(endpoint);
    const timeout = setTimeout(() => {
      socket.destroy();
      resolve(true);
    }, 250);
    socket.once("connect", () => {
      clearTimeout(timeout);
      socket.destroy();
      resolve(true);
    });
    socket.once("error", (error) => {
      clearTimeout(timeout);
      if (["ECONNREFUSED", "ENOENT"].includes(error.code)) resolve(false);
      else reject(error);
    });
  });
}

async function prepareUnixEndpoint(endpoint) {
  if (process.platform === "win32") return;
  let state;
  try {
    state = await lstat(endpoint);
  } catch (error) {
    if (error.code === "ENOENT") return;
    throw error;
  }
  if (!state.isSocket()) {
    throw new SandshimRpcError("sandshim endpoint is occupied by a non-socket.", {
      code: "SANDSHIM_RPC_ENDPOINT_UNSAFE",
    });
  }
  if (await endpointAcceptsConnections(endpoint)) {
    throw new SandshimRpcError("another sandshim daemon is already listening.", {
      code: "SANDSHIM_RPC_ENDPOINT_OCCUPIED",
    });
  }
  await unlink(endpoint);
}

export class SandshimRpcServer {
  #server = null;
  #connections = new Set();
  #closing = false;

  constructor({
    endpoint,
    token,
    api,
    maxRequestBytes = DEFAULT_LIMIT,
    requestTimeoutMs = 30_000,
    healthDetails = () => ({}),
    onShutdown = async () => {},
    ipcSecurityPolicy = sandshimIpcSecurityPolicies.strict,
    rpcTransport,
  } = {}) {
    if (!endpoint || !api?.invoke) {
      throw new SandshimRpcError("sandshim RPC server configuration is invalid.", {
        code: "SANDSHIM_RPC_CONFIGURATION_INVALID",
      });
    }
    if (typeof token !== "string" || token.length < 32 || token.length > 512) {
      throw new SandshimRpcError("sandshim RPC token is invalid.", {
        code: "SANDSHIM_RPC_TOKEN_INVALID",
      });
    }
    this.endpoint = normalizeEndpoint(endpoint, { server: true });
    this.rpcTransport = rpcTransport ?? (
      typeof endpoint === "object"
        ? sandshimRpcTransports.loopbackTcp
        : process.platform === "win32"
          ? sandshimRpcTransports.windowsNamedPipe
          : sandshimRpcTransports.unixSocket
    );
    this.token = token;
    this.api = api;
    this.maxRequestBytes = maxRequestBytes;
    this.requestTimeoutMs = requestTimeoutMs;
    this.healthDetails = healthDetails;
    this.onShutdown = onShutdown;
    this.transportSecurity = assessSandshimIpcTransportSecurity({
      policy: ipcSecurityPolicy,
      transport: this.rpcTransport,
    });
    this.startedAt = new Date().toISOString();
  }

  async #dispatch(request) {
    if (request.operation === "daemon.health") {
      return Object.freeze({
        schema: "sandbox.native.sandshim-daemon-health/v1",
        healthy: !this.#closing,
        pid: process.pid,
        startedAt: this.startedAt,
        uptimeSeconds: Math.floor(process.uptime()),
        monitor: Object.freeze({ ...await this.healthDetails() }),
        transportSecurity: this.transportSecurity,
      });
    }
    if (request.operation === "daemon.describe") {
      return this.api.describe();
    }
    if (request.operation === "daemon.shutdown") {
      setTimeout(() => void this.onShutdown(), 25);
      return Object.freeze({
        schema: "sandbox.native.sandshim-daemon-shutdown/v1",
        accepted: true,
        pid: process.pid,
      });
    }
    return await this.api.invoke(request.operation, request.request);
  }

  #accept(socket) {
    this.#connections.add(socket);
    socket.setEncoding("utf8");
    socket.setTimeout(this.requestTimeoutMs);
    let buffered = "";
    let handled = false;
    let challenge = null;
    const end = (response) => {
      if (!socket.destroyed) socket.end(`${JSON.stringify(response)}\n`);
    };
    const signedResponse = (id, unsigned, authContext) => Object.freeze({
      ...unsigned,
      auth: Object.freeze({
        proof: proof(
          this.token,
          "response",
          id,
          authContext.clientNonce,
          authContext.serverNonce,
          responseDigest(unsigned),
        ),
      }),
    });
    const consume = async (raw) => {
      if (!challenge) {
        try {
          const request = parseChallenge(raw, this.maxRequestBytes);
          const serverNonce = nonce();
          challenge = Object.freeze({
            id: request.id,
            clientNonce: request.clientNonce,
            serverNonce,
            expiresAt: Date.now() + Math.min(this.requestTimeoutMs, 10_000),
          });
          socket.write(`${JSON.stringify({
            schema: CHALLENGE_RESPONSE_SCHEMA,
            id: request.id,
            clientNonce: request.clientNonce,
            serverNonce,
            proof: proof(
              this.token,
              "server",
              request.id,
              request.clientNonce,
              serverNonce,
            ),
          })}\n`);
        } catch (error) {
          handled = true;
          end({
            schema: RESPONSE_SCHEMA,
            id: "unknown",
            ok: false,
            error: safeError(error),
          });
        }
        return;
      }
      handled = true;
      let id = challenge.id;
      try {
        const request = parseFrame(raw, this.maxRequestBytes);
        id = request.id;
        const expected = proof(
          this.token,
          "request",
          request.id,
          challenge.clientNonce,
          challenge.serverNonce,
          requestDigest(request.operation, request.request),
        );
        if (
          Date.now() > challenge.expiresAt ||
          request.id !== challenge.id ||
          request.auth.clientNonce !== challenge.clientNonce ||
          request.auth.serverNonce !== challenge.serverNonce ||
          !proofMatches(request.auth.proof, expected)
        ) {
          throw new SandshimRpcError("sandshim RPC authentication failed.", {
            code: "SANDSHIM_RPC_AUTH_FAILED",
          });
        }
        const result = await this.#dispatch(request);
        const unsigned = Object.freeze({
          schema: RESPONSE_SCHEMA,
          id,
          ok: true,
          result,
        });
        end(signedResponse(id, unsigned, challenge));
      } catch (error) {
        const unsigned = Object.freeze({
          schema: RESPONSE_SCHEMA,
          id,
          ok: false,
          error: safeError(error),
        });
        end(signedResponse(id, unsigned, challenge));
      }
    };
    socket.on("data", (chunk) => {
      if (handled) return;
      buffered += chunk;
      if (Buffer.byteLength(buffered) > this.maxRequestBytes + 4096) {
        handled = true;
        end({
          schema: RESPONSE_SCHEMA,
          id: challenge?.id ?? "unknown",
          ok: false,
          error: safeError(new SandshimRpcError("request too large", {
            code: "SANDSHIM_RPC_REQUEST_LIMIT",
          })),
        });
        return;
      }
      let newline;
      while (!handled && (newline = buffered.indexOf("\n")) !== -1) {
        const raw = buffered.slice(0, newline);
        buffered = buffered.slice(newline + 1);
        void consume(raw);
        if (!challenge) break;
      }
    });
    socket.once("timeout", () => socket.destroy());
    socket.once("error", () => {});
    socket.once("close", () => this.#connections.delete(socket));
  }

  async listen() {
    if (this.#server) return this;
    const unixSocket = this.rpcTransport === sandshimRpcTransports.unixSocket;
    if (unixSocket) {
      await mkdir(path.dirname(this.endpoint), { recursive: true, mode: 0o700 });
      await prepareUnixEndpoint(this.endpoint);
    }
    const server = net.createServer((socket) => this.#accept(socket));
    await new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(this.endpoint, () => {
        server.off("error", reject);
        resolve();
      });
    });
    this.#server = server;
    if (this.rpcTransport === sandshimRpcTransports.loopbackTcp) {
      const address = server.address();
      if (
        !address ||
        typeof address === "string" ||
        address.address !== "127.0.0.1" ||
        !Number.isSafeInteger(address.port) ||
        address.port < 1
      ) {
        await this.close();
        throw new SandshimRpcError("sandshim loopback binding is invalid.", {
          code: "SANDSHIM_RPC_LOOPBACK_BIND_INVALID",
        });
      }
      this.endpoint = Object.freeze({
        host: "127.0.0.1",
        port: address.port,
        exclusive: true,
      });
    }
    if (unixSocket) await chmod(this.endpoint, 0o600);
    return this;
  }

  async close() {
    if (!this.#server) return;
    this.#closing = true;
    const server = this.#server;
    this.#server = null;
    for (const socket of this.#connections) socket.destroy();
    await new Promise((resolve) => server.close(() => resolve()));
    if (this.rpcTransport === sandshimRpcTransports.unixSocket) {
      try { await unlink(this.endpoint); } catch (error) {
        if (error.code !== "ENOENT") throw error;
      }
    }
  }
}

export class SandshimRpcClient {
  #description = null;

  constructor({
    endpoint,
    token,
    timeoutMs = 30_000,
    maxResponseBytes = DEFAULT_LIMIT,
    rpcTransport,
  } = {}) {
    this.endpoint = normalizeEndpoint(endpoint);
    if (typeof token !== "string" || token.length < 1) {
      throw new SandshimRpcError("sandshim token is required.", {
        code: "SANDSHIM_RPC_TOKEN_REQUIRED",
      });
    }
    this.token = token;
    this.timeoutMs = timeoutMs;
    this.maxResponseBytes = maxResponseBytes;
    this.rpcTransport = rpcTransport;
  }

  static async fromRoot({ root, timeoutMs } = {}) {
    const paths = sandshimIpcPaths(root);
    const metadataBytes = await readFile(paths.metadataPath);
    if (metadataBytes.length > 64 * 1024) {
      throw new SandshimRpcError("sandshim metadata is too large.", {
        code: "SANDSHIM_RPC_METADATA_INVALID",
      });
    }
    let metadata;
    try { metadata = JSON.parse(metadataBytes.toString("utf8")); } catch {
      throw new SandshimRpcError("sandshim metadata is invalid.", {
        code: "SANDSHIM_RPC_METADATA_INVALID",
      });
    }
    if (
      metadata?.schema !== "sandbox.native.sandshim-daemon/v1" ||
      !Object.values(sandshimRpcTransports).includes(metadata.rpcTransport)
    ) {
      throw new SandshimRpcError("sandshim metadata contract is invalid.", {
        code: "SANDSHIM_RPC_METADATA_INVALID",
      });
    }
    let endpoint;
    if (metadata.rpcTransport === sandshimRpcTransports.loopbackTcp) {
      endpoint = normalizeEndpoint(metadata.endpoint);
    } else {
      endpoint = metadata.endpoint;
      if (endpoint !== paths.endpoint) {
        throw new SandshimRpcError("sandshim metadata endpoint is invalid.", {
          code: "SANDSHIM_RPC_METADATA_INVALID",
        });
      }
    }
    const token = (await readFile(paths.tokenPath, "utf8")).trim();
    const client = new SandshimRpcClient({
      endpoint,
      token,
      timeoutMs,
      rpcTransport: metadata.rpcTransport,
    });
    client.#description = await client.invoke("daemon.describe", {});
    return client;
  }

  describe() {
    return this.#description ?? Object.freeze({
      schema: "sandbox.native.sandshim-client/v1",
      version: "1.0.0",
      implemented: false,
      implementedOperations: Object.freeze([]),
    });
  }

  async invoke(operation, request = {}) {
    const id = randomUUID();
    const clientNonce = nonce();
    const challengePayload = `${JSON.stringify({
      schema: CHALLENGE_REQUEST_SCHEMA,
      id,
      clientNonce,
    })}\n`;
    return await new Promise((resolve, reject) => {
      const socket = net.createConnection(this.endpoint);
      socket.setEncoding("utf8");
      socket.setTimeout(this.timeoutMs);
      let frame = "";
      let settled = false;
      let authContext = null;
      const fail = (error) => {
        if (settled) return;
        settled = true;
        socket.destroy();
        reject(error instanceof SandshimRpcError ? error : new SandshimRpcError(
          "sandshim daemon is unavailable.",
          {
            code: error?.code === "ETIMEDOUT"
              ? "SANDSHIM_RPC_TIMEOUT"
              : "SANDSHIM_RPC_UNAVAILABLE",
          },
        ));
      };
      socket.once("connect", () => socket.write(challengePayload));
      socket.on("data", (chunk) => {
        if (settled) return;
        frame += chunk;
        if (Buffer.byteLength(frame) > this.maxResponseBytes) {
          fail(new SandshimRpcError("sandshim response exceeds the size limit.", {
            code: "SANDSHIM_RPC_RESPONSE_LIMIT",
          }));
          return;
        }
        const newline = frame.indexOf("\n");
        if (newline === -1) return;
        let response;
        try {
          response = JSON.parse(frame.slice(0, newline));
          frame = frame.slice(newline + 1);
        } catch {
          fail(new SandshimRpcError("sandshim response is invalid.", {
            code: "SANDSHIM_RPC_RESPONSE_INVALID",
          }));
          return;
        }
        if (!authContext) {
          if (
            response?.schema !== CHALLENGE_RESPONSE_SCHEMA ||
            response.id !== id ||
            response.clientNonce !== clientNonce ||
            !validNonce(response.serverNonce) ||
            !proofMatches(
              response.proof,
              proof(this.token, "server", id, clientNonce, response.serverNonce),
            )
          ) {
            fail(new SandshimRpcError("sandshim RPC authentication failed.", {
              code: "SANDSHIM_RPC_AUTH_FAILED",
            }));
            return;
          }
          authContext = Object.freeze({
            clientNonce,
            serverNonce: response.serverNonce,
          });
          socket.write(`${JSON.stringify({
            schema: REQUEST_SCHEMA,
            id,
            operation,
            request,
            auth: {
              clientNonce,
              serverNonce: response.serverNonce,
              proof: proof(
                this.token,
                "request",
                id,
                clientNonce,
                response.serverNonce,
                requestDigest(operation, request),
              ),
            },
          })}\n`);
          return;
        }
        if (response?.schema !== RESPONSE_SCHEMA || response.id !== id) {
          fail(new SandshimRpcError("sandshim response contract is invalid.", {
            code: "SANDSHIM_RPC_RESPONSE_INVALID",
          }));
          return;
        }
        const { auth, ...unsigned } = response;
        if (!proofMatches(
          auth?.proof,
          proof(
            this.token,
            "response",
            id,
            authContext.clientNonce,
            authContext.serverNonce,
            responseDigest(unsigned),
          ),
        )) {
          fail(new SandshimRpcError("sandshim RPC response authentication failed.", {
            code: "SANDSHIM_RPC_AUTH_FAILED",
          }));
          return;
        }
        settled = true;
        socket.end();
        if (response.ok) resolve(response.result);
        else reject(new SandshimRpcError(response.error?.message ?? "request failed", {
          code: response.error?.code ?? "SANDSHIM_RPC_OPERATION_FAILED",
        }));
      });
      socket.once("timeout", () => fail(new SandshimRpcError(
        "sandshim request timed out.",
        { code: "SANDSHIM_RPC_TIMEOUT" },
      )));
      socket.once("error", fail);
      socket.once("end", () => {
        if (!settled) fail(new SandshimRpcError(
          "sandshim closed the connection without a response.",
          { code: "SANDSHIM_RPC_RESPONSE_MISSING" },
        ));
      });
    });
  }

  async daemonHealth() { return await this.invoke("daemon.health", {}); }
  async shutdown() { return await this.invoke("daemon.shutdown", {}); }
  async probe(request) { return await this.invoke("probe", request); }
  async getVersion(request) { return await this.invoke("getVersion", request); }
  async pullImage(request) { return await this.invoke("pullImage", request); }
  async verifyImage(request) { return await this.invoke("verifyImage", request); }
  async inspectImage(request) { return await this.invoke("inspectImage", request); }
  async listImages(request) { return await this.invoke("listImages", request); }
  async removeImage(request) { return await this.invoke("removeImage", request); }
  async importImage(request) { return await this.invoke("importImage", request); }
  async exportImage(request) { return await this.invoke("exportImage", request); }
  async prepareRootfs(request) { return await this.invoke("prepareRootfs", request); }
  async createSnapshot(request) { return await this.invoke("createSnapshot", request); }
  async inspectSnapshot(request) { return await this.invoke("inspectSnapshot", request); }
  async deleteSnapshot(request) { return await this.invoke("deleteSnapshot", request); }
  async compileSpec(request) { return await this.invoke("compileSpec", request); }
  async removeBundle(request) { return await this.invoke("removeBundle", request); }
  async createContainer(request) { return await this.invoke("createContainer", request); }
  async startContainer(request) { return await this.invoke("startContainer", request); }
  async stopContainer(request) { return await this.invoke("stopContainer", request); }
  async restartContainer(request) { return await this.invoke("restartContainer", request); }
  async killContainer(request) { return await this.invoke("killContainer", request); }
  async deleteContainer(request) { return await this.invoke("deleteContainer", request); }
  async inspectContainer(request) { return await this.invoke("inspectContainer", request); }
  async listContainers(request) { return await this.invoke("listContainers", request); }
  async exec(request) { return await this.invoke("exec", request); }
  async openTerminal(request) { return await this.invoke("openTerminal", request); }
  async writeTerminal(request) { return await this.invoke("writeTerminal", request); }
  async readTerminal(request) { return await this.invoke("readTerminal", request); }
  async resizeTerminal(request) { return await this.invoke("resizeTerminal", request); }
  async closeTerminal(request) { return await this.invoke("closeTerminal", request); }
  async logs(request) { return await this.invoke("logs", request); }
  async stats(request) { return await this.invoke("stats", request); }
  async createNetwork(request) { return await this.invoke("createNetwork", request); }
  async deleteNetwork(request) { return await this.invoke("deleteNetwork", request); }
  async createVolume(request) { return await this.invoke("createVolume", request); }
  async deleteVolume(request) { return await this.invoke("deleteVolume", request); }
  async watchEvents(request) { return await this.invoke("watchEvents", request); }
  async reconcile(request) { return await this.invoke("reconcile", request); }
  async healthCheck(request) { return await this.invoke("healthCheck", request); }
}
