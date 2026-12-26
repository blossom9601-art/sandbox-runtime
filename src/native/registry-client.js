import { Buffer } from "node:buffer";
import { SandboxError } from "../errors.js";
import {
  assertDescriptor,
  isManifestIndex,
  normalizeDigest,
  normalizePlatform,
  ociAcceptHeader,
  ociMediaTypes,
  parseImageReference,
  parseJsonDocument,
  selectPlatformManifest,
  sha256Digest,
} from "./oci-utils.js";

const MANIFEST_LIMIT = 4 * 1024 * 1024;

export class RegistryClientError extends SandboxError {
  constructor(message, { code = "REGISTRY_ERROR", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "RegistryClientError";
  }
}

function isLoopback(hostname) {
  return ["localhost", "127.0.0.1", "[::1]", "::1"].includes(
    String(hostname).toLowerCase(),
  );
}

function parseAuthenticationChallenge(value) {
  const match = /^([A-Za-z]+)\s+(.+)$/.exec(String(value ?? "").trim());
  if (!match) return null;
  const parameters = {};
  for (const entry of match[2].matchAll(/([A-Za-z][A-Za-z0-9_-]*)="([^"]*)"/g)) {
    parameters[entry[1].toLowerCase()] = entry[2];
  }
  return { scheme: match[1].toLowerCase(), parameters };
}

async function boundedResponseBuffer(response, maxBytes = MANIFEST_LIMIT) {
  const declared = Number(response.headers.get("content-length"));
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new RegistryClientError("Registry document exceeds the size limit.", {
      code: "REGISTRY_DOCUMENT_TOO_LARGE",
      details: { status: response.status, maxBytes },
    });
  }
  const bytes = Buffer.from(await response.arrayBuffer());
  if (bytes.length > maxBytes) {
    throw new RegistryClientError("Registry document exceeds the size limit.", {
      code: "REGISTRY_DOCUMENT_TOO_LARGE",
      details: { status: response.status, maxBytes },
    });
  }
  return bytes;
}

function contentType(response, fallback) {
  return String(response.headers.get("content-type") ?? fallback)
    .split(";", 1)[0]
    .trim();
}

export class OciRegistryClient {
  #tokens = new Map();

  constructor({
    contentStore,
    fetchImpl = globalThis.fetch,
    credentialsProvider = null,
    allowInsecureLocalhost = false,
    userAgent = "sandbox-native/0.1",
    maxManifestBytes = MANIFEST_LIMIT,
    maxLayers = 256,
  } = {}) {
    if (!contentStore) {
      throw new RegistryClientError("A content store is required.", {
        code: "REGISTRY_CONTENT_STORE_REQUIRED",
      });
    }
    if (typeof fetchImpl !== "function") {
      throw new RegistryClientError("A Fetch-compatible implementation is required.", {
        code: "REGISTRY_FETCH_REQUIRED",
      });
    }
    this.contentStore = contentStore;
    this.fetch = fetchImpl;
    this.credentialsProvider = credentialsProvider;
    this.allowInsecureLocalhost = allowInsecureLocalhost;
    this.userAgent = userAgent;
    this.maxManifestBytes = maxManifestBytes;
    if (!Number.isSafeInteger(maxLayers) || maxLayers < 1 || maxLayers > 4096) {
      throw new RegistryClientError("Registry layer limit is invalid.", {
        code: "REGISTRY_LIMIT_INVALID",
      });
    }
    this.maxLayers = maxLayers;
  }

  #registryUrl(registry) {
    const hostname = registry.startsWith("[")
      ? registry.slice(0, registry.indexOf("]") + 1)
      : registry.split(":", 1)[0];
    const insecure = this.allowInsecureLocalhost && isLoopback(hostname);
    return new URL(`${insecure ? "http" : "https"}://${registry}`);
  }

  async #credentials(parsed) {
    if (!this.credentialsProvider) return null;
    try {
      const credentials = await this.credentialsProvider({
        registry: parsed.registry,
        repository: parsed.repository,
      });
      if (!credentials) return null;
      return {
        ...(credentials.token ? { token: String(credentials.token) } : {}),
        ...(credentials.username
          ? { username: String(credentials.username) }
          : {}),
        ...(credentials.password
          ? { password: String(credentials.password) }
          : {}),
      };
    } catch {
      throw new RegistryClientError("Registry credentials could not be resolved.", {
        code: "REGISTRY_CREDENTIALS_FAILED",
        details: { registry: parsed.registry, repository: parsed.repository },
      });
    }
  }

  async #bearerToken(parsed, challenge, scope) {
    const realmValue = challenge.parameters.realm;
    if (!realmValue) {
      throw new RegistryClientError("Registry Bearer challenge has no token realm.", {
        code: "REGISTRY_AUTH_CHALLENGE_INVALID",
        details: { registry: parsed.registry },
      });
    }
    const realm = new URL(realmValue);
    if (
      realm.protocol !== "https:" &&
      !(this.allowInsecureLocalhost && isLoopback(realm.hostname))
    ) {
      throw new RegistryClientError("Registry token realm is not trusted.", {
        code: "REGISTRY_AUTH_REALM_UNTRUSTED",
        details: { registry: parsed.registry },
      });
    }
    const tokenScope = challenge.parameters.scope || scope;
    const cacheKey = `${parsed.registry}|${parsed.repository}|${tokenScope}`;
    if (this.#tokens.has(cacheKey)) return this.#tokens.get(cacheKey);

    if (challenge.parameters.service) {
      realm.searchParams.set("service", challenge.parameters.service);
    }
    if (tokenScope) realm.searchParams.set("scope", tokenScope);
    const credentials = await this.#credentials(parsed);
    const headers = { accept: "application/json" };
    if (credentials?.token) {
      headers.authorization = `Bearer ${credentials.token}`;
    } else if (credentials?.username) {
      headers.authorization = `Basic ${Buffer.from(
        `${credentials.username}:${credentials.password ?? ""}`,
      ).toString("base64")}`;
    }

    let response;
    try {
      response = await this.fetch(realm, { headers, redirect: "error" });
    } catch {
      throw new RegistryClientError("Registry token service is unreachable.", {
        code: "REGISTRY_AUTH_UNREACHABLE",
        details: { registry: parsed.registry },
      });
    }
    if (!response.ok) {
      throw new RegistryClientError("Registry token request was rejected.", {
        code: "REGISTRY_AUTH_REJECTED",
        details: { registry: parsed.registry, status: response.status },
      });
    }
    const document = parseJsonDocument(
      await boundedResponseBuffer(response, 1024 * 1024),
      "token response",
    );
    const token = String(document.token ?? document.access_token ?? "");
    if (!token) {
      throw new RegistryClientError("Registry token response is invalid.", {
        code: "REGISTRY_AUTH_RESPONSE_INVALID",
        details: { registry: parsed.registry },
      });
    }
    this.#tokens.set(cacheKey, token);
    return token;
  }

  async #request(parsed, requestPath, { headers = {}, scope } = {}) {
    const endpoint = new URL(requestPath, this.#registryUrl(parsed.registry));
    const requestHeaders = {
      accept: "application/octet-stream",
      "user-agent": this.userAgent,
      ...headers,
    };
    const tokenKey = `${parsed.registry}|${parsed.repository}|${scope}`;
    if (this.#tokens.has(tokenKey)) {
      requestHeaders.authorization = `Bearer ${this.#tokens.get(tokenKey)}`;
    }

    const perform = async () => {
      try {
        return await this.fetch(endpoint, {
          method: "GET",
          headers: requestHeaders,
        });
      } catch {
        throw new RegistryClientError("Registry is unreachable.", {
          code: "REGISTRY_UNREACHABLE",
          details: { registry: parsed.registry, repository: parsed.repository },
        });
      }
    };

    let response = await perform();
    if (response.status !== 401) return response;
    const challenge = parseAuthenticationChallenge(
      response.headers.get("www-authenticate"),
    );
    if (!challenge) return response;
    if (challenge.scheme === "bearer") {
      requestHeaders.authorization = `Bearer ${await this.#bearerToken(
        parsed,
        challenge,
        scope,
      )}`;
    } else if (challenge.scheme === "basic") {
      const credentials = await this.#credentials(parsed);
      if (!credentials?.username) return response;
      requestHeaders.authorization = `Basic ${Buffer.from(
        `${credentials.username}:${credentials.password ?? ""}`,
      ).toString("base64")}`;
    } else {
      return response;
    }
    response = await perform();
    return response;
  }

  async #manifest(parsed, selector) {
    const scope = `repository:${parsed.repository}:pull`;
    const response = await this.#request(
      parsed,
      `/v2/${parsed.repository}/manifests/${encodeURIComponent(selector)}`,
      { headers: { accept: ociAcceptHeader }, scope },
    );
    if (!response.ok) {
      throw new RegistryClientError("Registry manifest request failed.", {
        code: response.status === 404
          ? "REGISTRY_MANIFEST_NOT_FOUND"
          : "REGISTRY_MANIFEST_FAILED",
        details: {
          registry: parsed.registry,
          repository: parsed.repository,
          status: response.status,
        },
      });
    }
    const bytes = await boundedResponseBuffer(response, this.maxManifestBytes);
    const digest = sha256Digest(bytes);
    const headerDigest = response.headers.get("docker-content-digest");
    if (headerDigest && normalizeDigest(headerDigest) !== digest) {
      throw new RegistryClientError("Registry manifest digest header is invalid.", {
        code: "REGISTRY_DIGEST_MISMATCH",
        details: { registry: parsed.registry, repository: parsed.repository },
      });
    }
    if (selector.startsWith("sha256:") && normalizeDigest(selector) !== digest) {
      throw new RegistryClientError("Registry manifest digest does not match the request.", {
        code: "REGISTRY_DIGEST_MISMATCH",
        details: { registry: parsed.registry, repository: parsed.repository },
      });
    }
    const document = parseJsonDocument(bytes, "image manifest");
    document.mediaType = document.mediaType || contentType(
      response,
      ociMediaTypes.manifest,
    );
    await this.contentStore.putBuffer(bytes, { digest, size: bytes.length });
    return Object.freeze({
      descriptor: Object.freeze({
        digest,
        size: bytes.length,
        mediaType: document.mediaType,
      }),
      document,
    });
  }

  async #downloadBlob(parsed, descriptor) {
    const normalized = assertDescriptor(descriptor);
    if (await this.contentStore.has(normalized.digest, { size: normalized.size })) {
      return Object.freeze({
        ...(await this.contentStore.verify(normalized.digest, {
          size: normalized.size,
        })),
        mediaType: normalized.mediaType,
        deduplicated: true,
        resumedFrom: 0,
      });
    }
    let offset = await this.contentStore.partialSize(normalized.digest);
    const scope = `repository:${parsed.repository}:pull`;
    let response = await this.#request(
      parsed,
      `/v2/${parsed.repository}/blobs/${encodeURIComponent(normalized.digest)}`,
      {
        headers: offset > 0 ? { range: `bytes=${offset}-` } : {},
        scope,
      },
    );
    if (response.status === 416 && offset > 0) {
      await this.contentStore.discardPartial(normalized.digest);
      offset = 0;
      response = await this.#request(
        parsed,
        `/v2/${parsed.repository}/blobs/${encodeURIComponent(normalized.digest)}`,
        { scope },
      );
    }
    if (![200, 206].includes(response.status) || !response.body) {
      throw new RegistryClientError("Registry blob request failed.", {
        code: response.status === 404
          ? "REGISTRY_BLOB_NOT_FOUND"
          : "REGISTRY_BLOB_FAILED",
        details: {
          registry: parsed.registry,
          repository: parsed.repository,
          digest: normalized.digest,
          status: response.status,
        },
      });
    }
    if (offset > 0 && response.status !== 206) {
      await this.contentStore.discardPartial(normalized.digest);
      offset = 0;
    }
    if (response.status === 206) {
      const contentRange = response.headers.get("content-range") ?? "";
      if (!contentRange.startsWith(`bytes ${offset}-`)) {
        throw new RegistryClientError("Registry returned an invalid blob range.", {
          code: "REGISTRY_RANGE_INVALID",
          details: { registry: parsed.registry, digest: normalized.digest },
        });
      }
    }
    return Object.freeze({
      ...(await this.contentStore.putStream(response.body, {
        digest: normalized.digest,
        size: normalized.size,
        offset,
      })),
      mediaType: normalized.mediaType,
    });
  }

  async pull(reference, { platform = {} } = {}) {
    const parsed = parseImageReference(reference);
    const requestedPlatform = normalizePlatform(platform);
    const initial = await this.#manifest(parsed, parsed.selector);
    let index = null;
    let manifest = initial;
    if (isManifestIndex(initial.document)) {
      index = initial;
      const selected = selectPlatformManifest(
        initial.document,
        requestedPlatform,
      );
      manifest = await this.#manifest(parsed, selected.digest);
      if (manifest.descriptor.mediaType !== selected.mediaType) {
        throw new RegistryClientError("Selected manifest media type changed in transit.", {
          code: "REGISTRY_DESCRIPTOR_MISMATCH",
          details: { registry: parsed.registry, repository: parsed.repository },
        });
      }
    }
    const document = manifest.document;
    if (
      document.schemaVersion !== 2 ||
      !document.config ||
      !Array.isArray(document.layers) ||
      document.layers.length > this.maxLayers
    ) {
      throw new RegistryClientError("Registry image manifest is incomplete.", {
        code: "REGISTRY_MANIFEST_INVALID",
        details: { registry: parsed.registry, repository: parsed.repository },
      });
    }
    const config = assertDescriptor(document.config, "manifest.config");
    const layers = document.layers.map((layer, indexPosition) =>
      assertDescriptor(layer, `manifest.layers[${indexPosition}]`));
    const stored = [];
    for (const descriptor of [config, ...layers]) {
      stored.push(await this.#downloadBlob(parsed, descriptor));
    }
    return Object.freeze({
      schema: "sandbox.native.image-pull/v1",
      reference: parsed.canonical,
      sourceReference: parsed.input,
      registry: parsed.registry,
      repository: parsed.repository,
      platform: requestedPlatform,
      manifest: manifest.descriptor,
      index: index?.descriptor ?? null,
      config,
      layers: Object.freeze(layers),
      blobs: Object.freeze(stored),
    });
  }
}
