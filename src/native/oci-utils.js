import { createHash } from "node:crypto";
import { SandboxError } from "../errors.js";

export const ociMediaTypes = Object.freeze({
  index: "application/vnd.oci.image.index.v1+json",
  manifest: "application/vnd.oci.image.manifest.v1+json",
  config: "application/vnd.oci.image.config.v1+json",
  dockerIndex: "application/vnd.docker.distribution.manifest.list.v2+json",
  dockerManifest: "application/vnd.docker.distribution.manifest.v2+json",
});

export const ociAcceptHeader = Object.freeze([
  ociMediaTypes.index,
  ociMediaTypes.manifest,
  ociMediaTypes.dockerIndex,
  ociMediaTypes.dockerManifest,
].join(", "));

export class OciContractError extends SandboxError {
  constructor(message, { code = "OCI_CONTRACT_INVALID", details } = {}) {
    super(message, { code, exitCode: 2, details });
    this.name = "OciContractError";
  }
}

export function normalizeDigest(value, field = "digest") {
  const digest = String(value ?? "").trim().toLowerCase();
  if (!/^sha256:[a-f0-9]{64}$/.test(digest)) {
    throw new OciContractError(`${field} must be a sha256 OCI digest.`, {
      details: { field },
    });
  }
  return digest;
}

export function sha256Digest(value) {
  return `sha256:${createHash("sha256").update(value).digest("hex")}`;
}

export function normalizePlatform(platform = {}) {
  const os = String(platform.os ?? process.platform).toLowerCase();
  const architecture = String(
    platform.architecture ?? process.arch,
  ).toLowerCase();
  const architectureMap = Object.freeze({
    x64: "amd64",
    arm64: "arm64",
    ia32: "386",
  });
  return Object.freeze({
    os,
    architecture: architectureMap[architecture] ?? architecture,
    ...(platform.variant ? { variant: String(platform.variant) } : {}),
  });
}

export function parseImageReference(
  value,
  { defaultRegistry = "registry-1.docker.io" } = {},
) {
  const input = String(value ?? "").trim();
  if (!input || input.includes("\\") || /\s/.test(input)) {
    throw new OciContractError("Image reference is invalid.", {
      details: { field: "reference" },
    });
  }

  const slash = input.indexOf("/");
  const first = slash === -1 ? input : input.slice(0, slash);
  const explicitRegistry =
    slash !== -1 &&
    (first === "localhost" || first.includes(".") || first.includes(":"));
  const registry = explicitRegistry ? first.toLowerCase() : defaultRegistry;
  let remainder = explicitRegistry ? input.slice(slash + 1) : input;
  if (registry === "registry-1.docker.io" && !remainder.includes("/")) {
    remainder = `library/${remainder}`;
  }

  let selector = "latest";
  let selectorType = "tag";
  const digestAt = remainder.lastIndexOf("@");
  if (digestAt !== -1) {
    selector = normalizeDigest(remainder.slice(digestAt + 1), "reference.digest");
    selectorType = "digest";
    remainder = remainder.slice(0, digestAt);
  } else {
    const colon = remainder.lastIndexOf(":");
    if (colon > remainder.lastIndexOf("/")) {
      selector = remainder.slice(colon + 1);
      remainder = remainder.slice(0, colon);
    }
    if (!/^[A-Za-z0-9_][A-Za-z0-9._-]{0,127}$/.test(selector)) {
      throw new OciContractError("Image tag is invalid.", {
        details: { field: "reference.tag" },
      });
    }
  }

  const repository = remainder.toLowerCase();
  if (!/^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$/.test(repository)) {
    throw new OciContractError("Image repository is invalid.", {
      details: { field: "reference.repository" },
    });
  }
  return Object.freeze({
    input,
    registry,
    repository,
    selector,
    selectorType,
    canonical: `${registry}/${repository}${
      selectorType === "digest" ? "@" : ":"
    }${selector}`,
  });
}

export function isManifestIndex(value) {
  return (
    value?.mediaType === ociMediaTypes.index ||
    value?.mediaType === ociMediaTypes.dockerIndex ||
    Array.isArray(value?.manifests)
  );
}

export function assertDescriptor(descriptor, field = "descriptor") {
  if (!descriptor || typeof descriptor !== "object" || Array.isArray(descriptor)) {
    throw new OciContractError(`${field} must be an OCI descriptor.`, {
      details: { field },
    });
  }
  const digest = normalizeDigest(descriptor.digest, `${field}.digest`);
  const size = Number(descriptor.size);
  if (!Number.isSafeInteger(size) || size < 0) {
    throw new OciContractError(`${field}.size must be a non-negative integer.`, {
      details: { field: `${field}.size` },
    });
  }
  const mediaType = String(descriptor.mediaType ?? "").trim();
  if (!mediaType || mediaType.length > 255) {
    throw new OciContractError(`${field}.mediaType is invalid.`, {
      details: { field: `${field}.mediaType` },
    });
  }
  return Object.freeze({
    digest,
    size,
    mediaType,
    ...(descriptor.platform
      ? { platform: normalizePlatform(descriptor.platform) }
      : {}),
  });
}

export function selectPlatformManifest(index, requestedPlatform = {}) {
  if (!isManifestIndex(index) || !Array.isArray(index.manifests)) {
    throw new OciContractError("Document is not an OCI image index.");
  }
  const platform = normalizePlatform(requestedPlatform);
  const candidates = index.manifests.map((descriptor, indexPosition) => ({
    descriptor: assertDescriptor(descriptor, `manifests[${indexPosition}]`),
    original: descriptor,
  }));
  const selected = candidates.find(({ original }) => {
    const candidate = normalizePlatform(original.platform ?? {});
    return (
      candidate.os === platform.os &&
      candidate.architecture === platform.architecture &&
      (!platform.variant || candidate.variant === platform.variant)
    );
  });
  if (!selected) {
    throw new OciContractError(
      `No manifest matches ${platform.os}/${platform.architecture}${
        platform.variant ? `/${platform.variant}` : ""
      }.`,
      {
        code: "OCI_PLATFORM_UNAVAILABLE",
        details: { platform },
      },
    );
  }
  return selected.descriptor;
}

export function parseJsonDocument(bytes, field = "document") {
  try {
    const value = JSON.parse(Buffer.from(bytes).toString("utf8"));
    if (!value || typeof value !== "object" || Array.isArray(value)) {
      throw new Error("not an object");
    }
    return value;
  } catch {
    throw new OciContractError(`${field} is not valid JSON.`, {
      details: { field },
    });
  }
}
