import { createHash, randomUUID } from "node:crypto";
import { createReadStream, createWriteStream } from "node:fs";
import {
  mkdir,
  readFile,
  rename,
  rm,
  stat,
} from "node:fs/promises";
import path from "node:path";
import { Readable, Transform } from "node:stream";
import { pipeline } from "node:stream/promises";
import { SandboxError } from "../errors.js";
import { normalizeDigest } from "./oci-utils.js";

export class ContentStoreError extends SandboxError {
  constructor(message, { code = "CONTENT_STORE_ERROR", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "ContentStoreError";
  }
}

function nodeReadable(source) {
  if (source instanceof Readable) return source;
  if (typeof source?.getReader === "function") return Readable.fromWeb(source);
  if (source?.[Symbol.asyncIterator] || source?.[Symbol.iterator]) {
    return Readable.from(source);
  }
  throw new ContentStoreError("Blob source is not readable.", {
    code: "CONTENT_SOURCE_INVALID",
  });
}

async function fileSize(filename) {
  try {
    return (await stat(filename)).size;
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw error;
  }
}

export class ContentAddressableStore {
  #locks = new Map();

  constructor({ root, maxBlobBytes = 16 * 1024 * 1024 * 1024 } = {}) {
    if (!root) {
      throw new ContentStoreError("Content store root is required.", {
        code: "CONTENT_ROOT_REQUIRED",
      });
    }
    if (!Number.isSafeInteger(maxBlobBytes) || maxBlobBytes < 1) {
      throw new ContentStoreError("maxBlobBytes must be a positive integer.", {
        code: "CONTENT_LIMIT_INVALID",
      });
    }
    this.root = path.resolve(root);
    this.maxBlobBytes = maxBlobBytes;
    this.blobRoot = path.join(this.root, "blobs", "sha256");
    this.temporaryRoot = path.join(this.root, "tmp");
  }

  async initialize() {
    await Promise.all([
      mkdir(this.blobRoot, { recursive: true, mode: 0o700 }),
      mkdir(this.temporaryRoot, { recursive: true, mode: 0o700 }),
    ]);
    return this;
  }

  blobPath(digest) {
    const normalized = normalizeDigest(digest);
    return path.join(this.blobRoot, normalized.slice("sha256:".length));
  }

  partialPath(digest) {
    const normalized = normalizeDigest(digest);
    return path.join(
      this.temporaryRoot,
      `${normalized.slice("sha256:".length)}.part`,
    );
  }

  async #exclusive(digest, work) {
    const previous = this.#locks.get(digest) ?? Promise.resolve();
    const operation = previous.catch(() => {}).then(work);
    this.#locks.set(digest, operation);
    try {
      return await operation;
    } finally {
      if (this.#locks.get(digest) === operation) this.#locks.delete(digest);
    }
  }

  async has(digest, { size = null } = {}) {
    const bytes = await fileSize(this.blobPath(digest));
    return bytes !== null && (size === null || bytes === size);
  }

  async partialSize(digest) {
    await this.initialize();
    return (await fileSize(this.partialPath(digest))) ?? 0;
  }

  async verify(digest, { size = null } = {}) {
    const normalized = normalizeDigest(digest);
    const filename = this.blobPath(normalized);
    const hash = createHash("sha256");
    let bytes = 0;
    try {
      for await (const chunk of createReadStream(filename,{highWaterMark:512*1024})) {
        hash.update(chunk);
        bytes += chunk.length;
      }
    } catch (error) {
      if (error.code === "ENOENT") {
        throw new ContentStoreError("Content blob was not found.", {
          code: "CONTENT_NOT_FOUND",
          details: { digest: normalized },
        });
      }
      throw error;
    }
    const actual = `sha256:${hash.digest("hex")}`;
    if (actual !== normalized || (size !== null && bytes !== size)) {
      throw new ContentStoreError("Content blob integrity check failed.", {
        code: "CONTENT_INTEGRITY_FAILED",
        details: { digest: normalized, size, actualSize: bytes },
      });
    }
    return Object.freeze({ digest: normalized, size: bytes, path: filename });
  }

  async putBuffer(value, { digest, size = null } = {}) {
    const bytes = Buffer.from(value);
    return await this.putStream(Readable.from([bytes]), {
      digest,
      size: size ?? bytes.length,
      offset: 0,
    });
  }

  async putStream(source, { digest, size = null, offset = 0 } = {}) {
    const normalized = normalizeDigest(digest);
    if (
      !Number.isSafeInteger(offset) ||
      offset < 0 ||
      (size !== null && (!Number.isSafeInteger(size) || size < 0))
    ) {
      throw new ContentStoreError("Blob size or resume offset is invalid.", {
        code: "CONTENT_RANGE_INVALID",
        details: { digest: normalized },
      });
    }
    if (size !== null && size > this.maxBlobBytes) {
      throw new ContentStoreError("Blob exceeds the configured size limit.", {
        code: "CONTENT_SIZE_LIMIT",
        details: { digest: normalized, size, maxBlobBytes: this.maxBlobBytes },
      });
    }
    await this.initialize();
    return await this.#exclusive(normalized, async () => {
      const existingFinalSize = await fileSize(this.blobPath(normalized));
      if (existingFinalSize !== null) {
        return Object.freeze({
          ...(await this.verify(normalized, { size })),
          deduplicated: true,
          resumedFrom: 0,
        });
      }

      const partial = this.partialPath(normalized);
      const existing = (await fileSize(partial)) ?? 0;
      if (existing !== offset) {
        throw new ContentStoreError("Blob resume offset does not match partial content.", {
          code: "CONTENT_RESUME_MISMATCH",
          details: { digest: normalized, expectedOffset: existing, offset },
        });
      }
      if (offset === 0) await rm(partial, { force: true });

      const hash = createHash("sha256");
      let bytes = offset;
      if (offset > 0) {
        for await (const chunk of createReadStream(partial)) hash.update(chunk);
      }
      const verifier = new Transform({
        transform: (chunk, encoding, callback) => {
          bytes += chunk.length;
          if (bytes > this.maxBlobBytes || (size !== null && bytes > size)) {
            callback(new ContentStoreError("Blob exceeds its declared size.", {
              code: "CONTENT_SIZE_LIMIT",
              details: { digest: normalized, size },
            }));
            return;
          }
          hash.update(chunk);
          callback(null, chunk);
        },
      });

      try {
        await pipeline(
          nodeReadable(source),
          verifier,
          createWriteStream(partial, {
            flags: offset > 0 ? "a" : "w",
            mode: 0o600,
          }),
        );
      } catch (error) {
        if (error.code === "CONTENT_SIZE_LIMIT") {
          await rm(partial, { force: true });
          throw error;
        }
        throw new ContentStoreError("Blob transfer was interrupted and can be resumed.", {
          code: "CONTENT_TRANSFER_INTERRUPTED",
          details: {
            digest: normalized,
            resumeOffset: (await fileSize(partial)) ?? 0,
          },
        });
      }

      if (size !== null && bytes !== size) {
        throw new ContentStoreError("Blob transfer is incomplete and can be resumed.", {
          code: "CONTENT_INCOMPLETE",
          details: { digest: normalized, size, resumeOffset: bytes },
        });
      }
      const actual = `sha256:${hash.digest("hex")}`;
      if (actual !== normalized) {
        await rm(partial, { force: true });
        throw new ContentStoreError("Downloaded blob digest does not match its descriptor.", {
          code: "CONTENT_DIGEST_MISMATCH",
          details: { digest: normalized, actual },
        });
      }

      const target = this.blobPath(normalized);
      await mkdir(path.dirname(target), { recursive: true, mode: 0o700 });
      try {
        await rename(partial, target);
      } catch (error) {
        if (!["EEXIST", "EPERM"].includes(error.code)) throw error;
        await this.verify(normalized, { size });
        await rm(partial, { force: true });
      }
      return Object.freeze({
        digest: normalized,
        size: bytes,
        path: target,
        deduplicated: false,
        resumedFrom: offset,
      });
    });
  }

  async readBuffer(digest, { maxBytes = 16 * 1024 * 1024 } = {}) {
    const verified = await this.verify(digest);
    if (verified.size > maxBytes) {
      throw new ContentStoreError("Blob is too large to read into memory.", {
        code: "CONTENT_READ_LIMIT",
        details: { digest: verified.digest, size: verified.size, maxBytes },
      });
    }
    return await readFile(verified.path);
  }

  async openReadStream(digest, { size = null } = {}) {
    const verified = await this.verify(digest, { size });
    return createReadStream(verified.path);
  }

  async discardPartial(digest) {
    await rm(this.partialPath(digest), { force: true });
  }

  async deleteBlob(digest) {
    await rm(this.blobPath(digest), { force: true });
  }

  temporaryName(prefix = "content") {
    return path.join(this.temporaryRoot, `${prefix}-${randomUUID()}`);
  }
}
