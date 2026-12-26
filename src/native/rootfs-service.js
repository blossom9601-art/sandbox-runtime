import { SandboxError } from "../errors.js";
import { parseJsonDocument } from "./oci-utils.js";

export class NativeRootfsServiceError extends SandboxError {
  constructor(message, { code = "NATIVE_ROOTFS_SERVICE_ERROR", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "NativeRootfsServiceError";
  }
}

export class NativeRootfsService {
  constructor({
    contentStore,
    imageService,
    snapshotManager,
    specCompiler,
  } = {}) {
    if (!contentStore || !imageService || !snapshotManager || !specCompiler) {
      throw new NativeRootfsServiceError(
        "Rootfs service requires image, content, snapshot, and compiler components.",
        { code: "NATIVE_ROOTFS_CONFIGURATION_INVALID" },
      );
    }
    this.contentStore = contentStore;
    this.imageService = imageService;
    this.snapshotManager = snapshotManager;
    this.specCompiler = specCompiler;
  }

  async #image(request) {
    if (request?.image) return request.image;
    const reference = request?.reference;
    const image = await this.imageService.inspectImage(reference);
    if (!image) {
      throw new NativeRootfsServiceError("Native image was not found.", {
        code: "NATIVE_IMAGE_NOT_FOUND",
        details: { reference: String(reference ?? "") },
      });
    }
    return image;
  }

  async probe() {
    await Promise.all([
      this.contentStore.initialize(),
      this.imageService.initialize(),
      this.snapshotManager.initialize(),
      this.specCompiler.initialize(),
    ]);
    return Object.freeze({
      schema: "sandbox.native.rootfs-probe/v1",
      available: true,
      imagePipeline: true,
      rootfsPipeline: true,
      lifecycleBackend: false,
    });
  }

  async getVersion() {
    return Object.freeze({
      schema: "sandbox.native.rootfs-version/v1",
      version: "0.2.0",
      ociSpecVersion: "1.1.0",
    });
  }

  async pullImage(request) { return await this.imageService.pullImage(request); }
  async verifyImage(request) { return await this.imageService.verifyImage(request); }
  async inspectImage(request) { return await this.imageService.inspectImage(request); }
  async listImages() { return await this.imageService.listImages(); }
  async removeImage(request) { return await this.imageService.removeImage(request); }
  async importImage(request) {
    const image = await this.imageService.importImage(request);
    if (request.prepareBatch === true) {
      await this.snapshotManager.prepareRootfs(image, null, true);
    }
    return image;
  }
  async exportImage(request) { return await this.imageService.exportImage(request); }

  async prepareRootfs(request) {
    return await this.snapshotManager.prepareRootfs(await this.#image(request));
  }

  async createSnapshot(request) {
    return await this.snapshotManager.createSnapshot({
      image: await this.#image(request),
      snapshotId: request.snapshotId,
      privateWritable: request.spec?.security?.isolationProfile === "container-v1" &&
        request.spec.security.readOnlyRootFilesystem === false,
      privateBatch: request.spec?.security?.isolationProfile === "batch-v1" &&
        request.spec.security.readOnlyRootFilesystem === true,
    });
  }

  async inspectSnapshot(request) {
    return await this.snapshotManager.inspectSnapshot(request.snapshotId);
  }

  async deleteSnapshot(request) {
    return await this.snapshotManager.deleteSnapshot(request.snapshotId);
  }

  async compileSpec(request) {
    const image = await this.#image(request);
    const snapshot = request.snapshot ?? await this.snapshotManager.inspectSnapshot(
      request.snapshotId,
    );
    if (!snapshot) {
      throw new NativeRootfsServiceError("Writable snapshot was not found.", {
        code: "NATIVE_SNAPSHOT_NOT_FOUND",
        details: { snapshotId: String(request.snapshotId ?? "") },
      });
    }
    await this.contentStore.verify(image.config.digest, {
      size: image.config.size,
    });
    const imageConfig = parseJsonDocument(
      await this.contentStore.readBuffer(image.config.digest, {
        maxBytes: 4 * 1024 * 1024,
      }),
      "image config",
    );
    return await this.specCompiler.compileSpec({
      ...request,
      image,
      imageConfig,
      snapshot,
      operation: request.operation ?? request.context,
    });
  }

  async removeBundle(request) {
    return await this.specCompiler.removeBundle(request.containerId);
  }
}
