import { randomUUID } from "node:crypto";
import {
  copyFile,
  mkdir,
  readFile,
  readdir,
  rename,
  stat,
  writeFile,
} from "node:fs/promises";
import { constants as fsConstants } from "node:fs";
import path from "node:path";
import { SandboxError } from "../errors.js";
import {
  assertDescriptor,
  isManifestIndex,
  normalizeDigest,
  normalizePlatform,
  ociMediaTypes,
  parseImageReference,
  parseJsonDocument,
  selectPlatformManifest,
  sha256Digest,
} from "./oci-utils.js";

const IMAGE_STATE_SCHEMA = "sandbox.native.images/v1";

export class NativeImageStoreError extends SandboxError {
  constructor(message, { code = "NATIVE_IMAGE_STORE_ERROR", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "NativeImageStoreError";
  }
}

function emptyState() {
  return {
    schema: IMAGE_STATE_SCHEMA,
    revision: 0,
    images: {},
    references: {},
  };
}

async function exists(filename) {
  try {
    await stat(filename);
    return true;
  } catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
}

function recordDigests(record) {
  return [
    record.manifest.digest,
    ...(record.index ? [record.index.digest] : []),
    record.config.digest,
    ...record.layers.map((layer) => layer.digest),
  ];
}

function descriptorIdentity(descriptor) {
  const normalized = assertDescriptor(descriptor);
  return Object.freeze({
    digest: normalized.digest,
    size: normalized.size,
    mediaType: normalized.mediaType,
  });
}

function sameDescriptor(left, right) {
  const first = descriptorIdentity(left);
  const second = descriptorIdentity(right);
  return first.digest === second.digest &&
    first.size === second.size &&
    first.mediaType === second.mediaType;
}

function assertManifestDocument(document, image) {
  if (
    document?.schemaVersion !== 2 ||
    !document.config ||
    !Array.isArray(document.layers)
  ) {
    throw new NativeImageStoreError("Stored OCI image manifest is invalid.", {
      code: "OCI_IMAGE_MANIFEST_INVALID",
      details: { manifestDigest: image.manifest.digest },
    });
  }
  if (
    document.mediaType &&
    ![ociMediaTypes.manifest, ociMediaTypes.dockerManifest].includes(
      document.mediaType,
    )
  ) {
    throw new NativeImageStoreError("Stored OCI image manifest media type is unsupported.", {
      code: "OCI_IMAGE_MANIFEST_MEDIA_TYPE_UNSUPPORTED",
      details: {
        manifestDigest: image.manifest.digest,
        mediaType: document.mediaType,
      },
    });
  }
  if (!sameDescriptor(document.config, image.config)) {
    throw new NativeImageStoreError("Stored OCI image config descriptor does not match metadata.", {
      code: "OCI_IMAGE_DESCRIPTOR_MISMATCH",
      details: { field: "config", manifestDigest: image.manifest.digest },
    });
  }
  if (
    document.layers.length !== image.layers.length ||
    document.layers.some((layer, index) => !sameDescriptor(layer, image.layers[index]))
  ) {
    throw new NativeImageStoreError("Stored OCI image layer descriptors do not match metadata.", {
      code: "OCI_IMAGE_DESCRIPTOR_MISMATCH",
      details: { field: "layers", manifestDigest: image.manifest.digest },
    });
  }
}

function assertImageRecord(record, field = "image") {
  if (!record || typeof record !== "object" || Array.isArray(record)) {
    throw new NativeImageStoreError(`${field} record is invalid.`, {
      code: "NATIVE_IMAGE_STATE_INVALID",
    });
  }
  const manifest = assertDescriptor(record.manifest, `${field}.manifest`);
  const config = assertDescriptor(record.config, `${field}.config`);
  if (!Array.isArray(record.layers)) {
    throw new NativeImageStoreError(`${field}.layers must be an array.`, {
      code: "NATIVE_IMAGE_STATE_INVALID",
    });
  }
  return {
    ...record,
    manifest,
    index: record.index ? assertDescriptor(record.index, `${field}.index`) : null,
    config,
    layers: record.layers.map((layer, index) =>
      assertDescriptor(layer, `${field}.layers[${index}]`)),
    platform: normalizePlatform(record.platform),
  };
}

export class NativeImageMetadataStore {
  #operation = Promise.resolve();
  #initializing = null;

  constructor({ root } = {}) {
    if (!root) {
      throw new NativeImageStoreError("Image metadata root is required.", {
        code: "NATIVE_IMAGE_ROOT_REQUIRED",
      });
    }
    this.root = path.resolve(root);
    this.imageRoot = path.join(this.root, "images");
    this.statePath = path.join(this.imageRoot, "index.json");
  }

  async initialize() {
    if (this.#initializing) return await this.#initializing;
    this.#initializing = (async () => {
      await mkdir(this.imageRoot, { recursive: true, mode: 0o700 });
      if (!(await exists(this.statePath))) await this.#write(emptyState());
      await this.#read();
      return this;
    })();
    try {
      return await this.#initializing;
    } finally {
      this.#initializing = null;
    }
  }

  async #read() {
    let state;
    try {
      state = JSON.parse(await readFile(this.statePath, "utf8"));
    } catch (error) {
      throw new NativeImageStoreError("Image metadata cannot be read safely.", {
        code: "NATIVE_IMAGE_STATE_CORRUPT",
        details: { cause: error.code ?? "INVALID_JSON" },
      });
    }
    if (
      state?.schema !== IMAGE_STATE_SCHEMA ||
      !Number.isSafeInteger(state.revision) ||
      state.revision < 0 ||
      !state.images ||
      !state.references
    ) {
      throw new NativeImageStoreError("Image metadata schema is invalid.", {
        code: "NATIVE_IMAGE_STATE_INVALID",
      });
    }
    for (const [digest, record] of Object.entries(state.images)) {
      if (normalizeDigest(digest) !== digest) {
        throw new NativeImageStoreError("Image metadata key is invalid.", {
          code: "NATIVE_IMAGE_STATE_INVALID",
        });
      }
      assertImageRecord(record, `images.${digest}`);
    }
    for (const [reference, digest] of Object.entries(state.references)) {
      if (!reference || normalizeDigest(digest) !== digest || !state.images[digest]) {
        throw new NativeImageStoreError("Image reference metadata is invalid.", {
          code: "NATIVE_IMAGE_STATE_INVALID",
        });
      }
    }
    return state;
  }

  async #write(state) {
    const temporary = path.join(
      this.imageRoot,
      `.index-${randomUUID()}.tmp`,
    );
    await writeFile(temporary, `${JSON.stringify(state, null, 2)}\n`, {
      encoding: "utf8",
      mode: 0o600,
      flag: "wx",
    });
    await rename(temporary, this.statePath);
  }

  async #mutate(mutator) {
    const operation = this.#operation.catch(() => {}).then(async () => {
      await this.initialize();
      const state = await this.#read();
      const result = await mutator(state);
      state.revision += 1;
      await this.#write(state);
      return result;
    });
    this.#operation = operation;
    return await operation;
  }

  async recordImage(image, { now = () => new Date() } = {}) {
    const normalized = assertImageRecord(image);
    const reference = String(image.reference ?? "").trim();
    if (!reference || reference.length > 512) {
      throw new NativeImageStoreError("Image reference is invalid.", {
        code: "NATIVE_IMAGE_REFERENCE_INVALID",
      });
    }
    return await this.#mutate(async (state) => {
      const previousDigest = state.references[reference] ?? null;
      const existing = state.images[normalized.manifest.digest];
      const timestamp = now().toISOString();
      state.images[normalized.manifest.digest] = {
        schema: "sandbox.native.image/v1",
        manifest: normalized.manifest,
        index: normalized.index,
        config: normalized.config,
        layers: normalized.layers,
        platform: normalized.platform,
        source: {
          registry: image.registry ?? null,
          repository: image.repository ?? null,
        },
        createdAt: existing?.createdAt ?? timestamp,
        updatedAt: timestamp,
      };
      state.references[reference] = normalized.manifest.digest;

      const removedRecords = [];
      if (
        previousDigest &&
        previousDigest !== normalized.manifest.digest &&
        !Object.values(state.references).includes(previousDigest)
      ) {
        removedRecords.push(state.images[previousDigest]);
        delete state.images[previousDigest];
      }
      const retained = new Set(
        Object.values(state.images).flatMap(recordDigests),
      );
      const unreferencedDigests = [...new Set(
        removedRecords.filter(Boolean).flatMap(recordDigests),
      )].filter((digest) => !retained.has(digest));
      return Object.freeze({
        reference,
        manifestDigest: normalized.manifest.digest,
        unreferencedDigests: Object.freeze(unreferencedDigests),
      });
    });
  }

  async inspect(reference) {
    await this.initialize();
    const state = await this.#read();
    const value = String(reference ?? "").trim();
    let digest;
    if (value.startsWith("sha256:")) {
      digest = normalizeDigest(value);
    } else {
      digest = state.references[value];
      if (!digest) {
        try {
          digest = state.references[parseImageReference(value).canonical];
        } catch {
          digest = null;
        }
      }
    }
    if (!digest || !state.images[digest]) return null;
    const references = Object.entries(state.references)
      .filter(([, candidate]) => candidate === digest)
      .map(([candidate]) => candidate)
      .sort();
    return Object.freeze({
      ...assertImageRecord(state.images[digest]),
      references: Object.freeze(references),
    });
  }

  async list() {
    await this.initialize();
    const state = await this.#read();
    const result = [];
    for (const digest of Object.keys(state.images).sort()) {
      const record = await this.inspect(digest);
      result.push(record);
    }
    return Object.freeze(result);
  }

  async remove(reference) {
    let value = String(reference ?? "").trim();
    return await this.#mutate(async (state) => {
      let digest;
      let removedReferences;
      if (value.startsWith("sha256:")) {
        digest = normalizeDigest(value);
        removedReferences = Object.entries(state.references)
          .filter(([, candidate]) => candidate === digest)
          .map(([candidate]) => candidate);
      } else {
        digest = state.references[value];
        if (!digest) {
          try {
            value = parseImageReference(value).canonical;
            digest = state.references[value];
          } catch {
            digest = null;
          }
        }
        removedReferences = digest ? [value] : [];
      }
      if (!digest || !state.images[digest]) {
        return Object.freeze({ removed: false, unreferencedDigests: [] });
      }
      for (const candidate of removedReferences) delete state.references[candidate];
      if (Object.values(state.references).includes(digest)) {
        return Object.freeze({ removed: true, unreferencedDigests: [] });
      }
      const record = state.images[digest];
      delete state.images[digest];
      const retained = new Set(
        Object.values(state.images).flatMap(recordDigests),
      );
      return Object.freeze({
        removed: true,
        unreferencedDigests: Object.freeze(
          [...new Set(recordDigests(record))].filter(
            (candidate) => !retained.has(candidate),
          ),
        ),
      });
    });
  }
}

async function readLayoutBlob(layoutRoot, descriptor) {
  const normalized = assertDescriptor(descriptor);
  const filename = path.join(
    layoutRoot,
    "blobs",
    "sha256",
    normalized.digest.slice("sha256:".length),
  );
  const bytes = await readFile(filename);
  if (bytes.length !== normalized.size || sha256Digest(bytes) !== normalized.digest) {
    throw new NativeImageStoreError("OCI layout blob integrity check failed.", {
      code: "OCI_LAYOUT_DIGEST_MISMATCH",
      details: { digest: normalized.digest },
    });
  }
  return { descriptor: normalized, bytes };
}

export class NativeImageService {
  constructor({ contentStore, metadataStore, registryClient = null } = {}) {
    if (!contentStore || !metadataStore) {
      throw new NativeImageStoreError(
        "Native image service requires content and metadata stores.",
        { code: "NATIVE_IMAGE_STORE_REQUIRED" },
      );
    }
    this.contentStore = contentStore;
    this.metadataStore = metadataStore;
    this.registryClient = registryClient;
  }

  async initialize() {
    await Promise.all([
      this.contentStore.initialize(),
      this.metadataStore.initialize(),
    ]);
    return this;
  }

  async #collect(unreferencedDigests) {
    for (const digest of unreferencedDigests) {
      await this.contentStore.deleteBlob(digest);
    }
  }

  async pullImage(reference, options = {}) {
    if (!this.registryClient) {
      throw new NativeImageStoreError("Registry client is not configured.", {
        code: "NATIVE_REGISTRY_UNAVAILABLE",
      });
    }
    await this.initialize();
    const request = reference && typeof reference === "object"
      ? reference
      : { reference, ...options };
    const image = await this.registryClient.pull(request.reference, request);
    const recorded = await this.metadataStore.recordImage(image);
    await this.#collect(recorded.unreferencedDigests);
    return await this.metadataStore.inspect(recorded.reference);
  }

  async importImage(request) {
    return await this.importLayout(request.layoutDirectory, request);
  }

  async exportImage(request) {
    return await this.exportLayout(request.reference, request.destination);
  }

  async inspectImage(reference) {
    return await this.metadataStore.inspect(
      reference && typeof reference === "object" ? reference.reference : reference,
    );
  }

  async verifyImage(reference) {
    await this.initialize();
    const requestedReference = reference && typeof reference === "object"
      ? reference.reference
      : reference;
    const image = await this.metadataStore.inspect(requestedReference);
    if (!image) {
      throw new NativeImageStoreError("Image was not found.", {
        code: "NATIVE_IMAGE_NOT_FOUND",
      });
    }

    const verified = [];
    const verifyDescriptor = async (descriptor, kind) => {
      const normalized = assertDescriptor(descriptor, kind);
      const result = await this.contentStore.verify(normalized.digest, {
        size: normalized.size,
      });
      verified.push(Object.freeze({
        kind,
        digest: result.digest,
        size: result.size,
        mediaType: normalized.mediaType,
      }));
      return result;
    };

    if (image.index) {
      await verifyDescriptor(image.index, "index");
      const indexDocument = parseJsonDocument(
        await this.contentStore.readBuffer(image.index.digest, {
          maxBytes: 8 * 1024 * 1024,
        }),
        "stored OCI image index",
      );
      if (
        indexDocument.schemaVersion !== 2 ||
        !isManifestIndex(indexDocument) ||
        !Array.isArray(indexDocument.manifests) ||
        !indexDocument.manifests.some((candidate) =>
          sameDescriptor(candidate, image.manifest))
      ) {
        throw new NativeImageStoreError("Stored OCI image index does not select the recorded manifest.", {
          code: "OCI_IMAGE_INDEX_MISMATCH",
          details: {
            indexDigest: image.index.digest,
            manifestDigest: image.manifest.digest,
          },
        });
      }
    }

    await verifyDescriptor(image.manifest, "manifest");
    const manifestDocument = parseJsonDocument(
      await this.contentStore.readBuffer(image.manifest.digest, {
        maxBytes: 8 * 1024 * 1024,
      }),
      "stored OCI image manifest",
    );
    assertManifestDocument(manifestDocument, image);

    await verifyDescriptor(image.config, "config");
    const configDocument = parseJsonDocument(
      await this.contentStore.readBuffer(image.config.digest, {
        maxBytes: 4 * 1024 * 1024,
      }),
      "stored OCI image config",
    );
    for (const field of ["os", "architecture"]) {
      if (
        typeof configDocument[field] === "string" &&
        configDocument[field].toLowerCase() !== image.platform[field]
      ) {
        throw new NativeImageStoreError("Stored OCI image config platform does not match metadata.", {
          code: "OCI_IMAGE_PLATFORM_MISMATCH",
          details: {
            field,
            expected: image.platform[field],
            actual: configDocument[field],
          },
        });
      }
    }
    for (let index = 0; index < image.layers.length; index += 1) {
      await verifyDescriptor(image.layers[index], `layers[${index}]`);
    }

    return Object.freeze({
      schema: "sandbox.native.oci-image-verification/v1",
      verified: true,
      reference: image.references.includes(requestedReference)
        ? requestedReference
        : image.references[0],
      manifestDigest: image.manifest.digest,
      platform: image.platform,
      descriptorCount: verified.length,
      descriptors: Object.freeze(verified),
    });
  }

  async listImages() {
    return await this.metadataStore.list();
  }

  async removeImage(reference) {
    const result = await this.metadataStore.remove(
      reference && typeof reference === "object" ? reference.reference : reference,
    );
    await this.#collect(result.unreferencedDigests);
    return result;
  }

  async importLayout(
    layoutDirectory,
    { reference, platform = {}, expectedManifestDigest } = {},
  ) {
    await this.initialize();
    const layoutRoot = path.resolve(layoutDirectory);
    const layout = parseJsonDocument(
      await readFile(path.join(layoutRoot, "oci-layout")),
      "oci-layout",
    );
    if (layout.imageLayoutVersion !== "1.0.0") {
      throw new NativeImageStoreError("OCI layout version is unsupported.", {
        code: "OCI_LAYOUT_VERSION_UNSUPPORTED",
      });
    }
    const index = parseJsonDocument(
      await readFile(path.join(layoutRoot, "index.json")),
      "layout index",
    );
    if (!Array.isArray(index.manifests) || index.manifests.length === 0) {
      throw new NativeImageStoreError("OCI layout contains no image manifest.", {
        code: "OCI_LAYOUT_EMPTY",
      });
    }
    const requestedPlatform = normalizePlatform(platform);
    let selected = index.manifests.length === 1
      ? assertDescriptor(index.manifests[0], "index.manifests[0]")
      : selectPlatformManifest(index, requestedPlatform);
    let loaded = await readLayoutBlob(layoutRoot, selected);
    await this.contentStore.putBuffer(loaded.bytes, selected);
    let document = parseJsonDocument(loaded.bytes, "layout manifest");
    let indexDescriptor = null;
    if (isManifestIndex(document)) {
      indexDescriptor = selected;
      selected = selectPlatformManifest(document, requestedPlatform);
      loaded = await readLayoutBlob(layoutRoot, selected);
      await this.contentStore.putBuffer(loaded.bytes, selected);
      document = parseJsonDocument(loaded.bytes, "layout image manifest");
    }
    if (!document.config || !Array.isArray(document.layers)) {
      throw new NativeImageStoreError("OCI layout manifest is invalid.", {
        code: "OCI_LAYOUT_MANIFEST_INVALID",
      });
    }
    if (expectedManifestDigest !== undefined && selected.digest !== expectedManifestDigest)
      throw new NativeImageStoreError("Layout does not match the admitted image.", {
        code:"NATIVE_WORKLOAD_DIGEST_MISMATCH",
      });
    const config = assertDescriptor(document.config, "manifest.config");
    const layers = document.layers.map((layer, index) =>
      assertDescriptor(layer, `manifest.layers[${index}]`));
    for (const descriptor of [config, ...layers]) {
      const blob = await readLayoutBlob(layoutRoot, descriptor);
      await this.contentStore.putBuffer(blob.bytes, descriptor);
    }
    const annotatedReference = index.manifests[0]?.annotations?.[
      "org.opencontainers.image.ref.name"
    ];
    const imageReference = reference ?? annotatedReference;
    if (!imageReference) {
      throw new NativeImageStoreError("OCI layout import requires an image reference.", {
        code: "OCI_LAYOUT_REFERENCE_REQUIRED",
      });
    }
    const parsedReference = parseImageReference(imageReference);
    const recorded = await this.metadataStore.recordImage({
      reference: parsedReference.canonical,
      registry: null,
      repository: null,
      manifest: selected,
      index: indexDescriptor,
      config,
      layers,
      platform: requestedPlatform,
    });
    await this.#collect(recorded.unreferencedDigests);
    return await this.metadataStore.inspect(recorded.reference);
  }

  async exportLayout(reference, destination) {
    await this.initialize();
    const image = await this.metadataStore.inspect(reference);
    if (!image) {
      throw new NativeImageStoreError("Image was not found.", {
        code: "NATIVE_IMAGE_NOT_FOUND",
      });
    }
    const target = path.resolve(destination);
    if (target === path.parse(target).root || target === this.contentStore.root) {
      throw new NativeImageStoreError("OCI layout destination is unsafe.", {
        code: "OCI_LAYOUT_DESTINATION_UNSAFE",
      });
    }
    await mkdir(target, { recursive: true, mode: 0o700 });
    if ((await readdir(target)).length > 0) {
      throw new NativeImageStoreError("OCI layout destination must be empty.", {
        code: "OCI_LAYOUT_DESTINATION_NOT_EMPTY",
      });
    }
    const blobRoot = path.join(target, "blobs", "sha256");
    await mkdir(blobRoot, { recursive: true, mode: 0o700 });
    for (const digest of [...new Set(recordDigests(image))]) {
      const source = (await this.contentStore.verify(digest)).path;
      await copyFile(
        source,
        path.join(blobRoot, digest.slice("sha256:".length)),
        fsConstants.COPYFILE_EXCL,
      );
    }
    await writeFile(
      path.join(target, "oci-layout"),
      `${JSON.stringify({ imageLayoutVersion: "1.0.0" })}\n`,
      { encoding: "utf8", mode: 0o600, flag: "wx" },
    );
    const exportedReference = image.references.includes(reference)
      ? reference
      : image.references[0];
    await writeFile(
      path.join(target, "index.json"),
      `${JSON.stringify({
        schemaVersion: 2,
        mediaType: ociMediaTypes.index,
        manifests: [{
          ...image.manifest,
          platform: image.platform,
          annotations: {
            "org.opencontainers.image.ref.name": exportedReference,
          },
        }],
      }, null, 2)}\n`,
      { encoding: "utf8", mode: 0o600, flag: "wx" },
    );
    return Object.freeze({
      schema: "sandbox.native.oci-layout-export/v1",
      reference: exportedReference,
      destination: target,
      manifestDigest: image.manifest.digest,
    });
  }
}
