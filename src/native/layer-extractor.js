import { createReadStream, lstatSync, symlinkSync, chmodSync, mkdirSync, utimesSync,
  openSync, closeSync, writeSync, fchmodSync } from "node:fs";
import { setImmediate as yieldLoop } from "node:timers/promises";
import {
  chmod,
  link,
  lstat,
  mkdir,
  open,
  readdir,
  realpath,
  rm,
  symlink,
  utimes,
} from "node:fs/promises";
import path from "node:path";
import { createGunzip } from "node:zlib";
import { SandboxError } from "../errors.js";

const TAR_BLOCK = 512;

export class LayerExtractionError extends SandboxError {
  constructor(message, { code = "OCI_LAYER_EXTRACTION_FAILED", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "LayerExtractionError";
  }
}

class BufferedReader {
  constructor(source) {
    this.iterator = source[Symbol.asyncIterator]();
    this.buffer = Buffer.alloc(0);
    this.ended = false;
  }

  async #fill() {
    if (this.ended) return false;
    const next = await this.iterator.next();
    if (next.done) {
      this.ended = true;
      return false;
    }
    const chunk = Buffer.from(next.value);
    this.buffer = this.buffer.length === 0
      ? chunk
      : Buffer.concat([this.buffer, chunk]);
    return true;
  }

  async consume(length, consumer = null) {
    let remaining = length;
    while (remaining > 0) {
      if (this.buffer.length === 0 && !(await this.#fill())) {
        throw new LayerExtractionError("OCI layer ended unexpectedly.", {
          code: "OCI_LAYER_TRUNCATED",
          details: { remaining },
        });
      }
      const count = Math.min(remaining, this.buffer.length);
      const chunk = this.buffer.subarray(0, count);
      this.buffer = this.buffer.subarray(count);
      if (consumer) await consumer(chunk);
      remaining -= count;
    }
  }

  async read(length) {
    if (this.buffer.length >= length) {
      const bytes = this.buffer.subarray(0,length);
      this.buffer = this.buffer.subarray(length);
      return bytes;
    }
    const chunks = [];
    await this.consume(length, async (chunk) => chunks.push(Buffer.from(chunk)));
    return Buffer.concat(chunks, length);
  }

  async close() {
    if (typeof this.iterator.return === "function") {
      await this.iterator.return();
    }
  }
}

function tarString(header, start, length) {
  const field = header.subarray(start, start + length);
  const zero = field.indexOf(0);
  return field.subarray(0, zero === -1 ? field.length : zero).toString("utf8");
}

function tarNumber(header, start, length, field) {
  const bytes = header.subarray(start, start + length);
  if ((bytes[0] & 0x80) !== 0) {
    throw new LayerExtractionError(`Base-256 ${field} is unsupported.`, {
      code: "OCI_LAYER_TAR_UNSUPPORTED",
      details: { field },
    });
  }
  const value = tarString(header, start, length).trim();
  if (!value) return 0;
  if (!/^[0-7]+$/.test(value)) {
    throw new LayerExtractionError(`Tar ${field} is invalid.`, {
      code: "OCI_LAYER_TAR_INVALID",
      details: { field },
    });
  }
  return Number.parseInt(value, 8);
}

function verifyTarHeader(header) {
  const expected = tarNumber(header, 148, 8, "checksum");
  let actual = 0;
  for (let index = 0; index < header.length; index += 1) {
    actual += index >= 148 && index < 156 ? 0x20 : header[index];
  }
  if (expected !== actual) {
    throw new LayerExtractionError("Tar header checksum is invalid.", {
      code: "OCI_LAYER_TAR_CHECKSUM",
    });
  }
}

function parsePax(bytes) {
  const values = {};
  let offset = 0;
  while (offset < bytes.length) {
    const space = bytes.indexOf(0x20, offset);
    if (space === -1) {
      throw new LayerExtractionError("PAX record length is invalid.", {
        code: "OCI_LAYER_PAX_INVALID",
      });
    }
    const length = Number(bytes.subarray(offset, space).toString("ascii"));
    if (!Number.isSafeInteger(length) || length < 3 || offset + length > bytes.length) {
      throw new LayerExtractionError("PAX record is truncated.", {
        code: "OCI_LAYER_PAX_INVALID",
      });
    }
    const record = bytes.subarray(space + 1, offset + length - 1).toString("utf8");
    const equals = record.indexOf("=");
    if (equals > 0) values[record.slice(0, equals)] = record.slice(equals + 1);
    offset += length;
  }
  return values;
}

function safeSegments(name, field = "path") {
  const value = String(name ?? "");
  if (
    !value ||
    value.includes("\0") ||
    value.includes("\\") ||
    value.startsWith("/") ||
    /^[A-Za-z]:/.test(value)
  ) {
    throw new LayerExtractionError(`Layer ${field} is unsafe.`, {
      code: "OCI_LAYER_PATH_UNSAFE",
      details: { field },
    });
  }
  const segments = value.split("/").filter((segment) => segment && segment !== ".");
  const windowsReserved = /^(?:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$/i;
  if (
    segments.length === 0 ||
    segments.some((segment) =>
      segment === ".." ||
      (process.platform === 'win32' && (
        /[:*?"<>|]/.test(segment) || /[. ]$/.test(segment) || windowsReserved.test(segment))))
  ) {
    throw new LayerExtractionError(`Layer ${field} escapes the rootfs.`, {
      code: "OCI_LAYER_PATH_UNSAFE",
      details: { field },
    });
  }
  return segments;
}

function safeSymlinkTarget(value) {
  const target = String(value ?? "");
  if (
    !target ||
    target.includes("\0") ||
    target.includes("\\") ||
    target.startsWith("/") ||
    /^[A-Za-z]:/.test(target)
  ) {
    throw new LayerExtractionError("Layer link target is unsafe.", {
      code: "OCI_LAYER_SYMLINK_TRAVERSAL",
    });
  }
  return target;
}

async function pathState(filename) {
  if (process.platform === 'linux') return lstatSync(filename, {throwIfNoEntry:false}) ?? null;
  try {
    return await lstat(filename);
  } catch (error) {
    if (error.code === "ENOENT") return null;
    throw error;
  }
}

async function ensureParents(root, segments) {
  let current = root;
  for (const segment of segments.slice(0, -1)) {
    current = path.join(current, segment);
    const state = await pathState(current);
    if (state?.isSymbolicLink()) {
      throw new LayerExtractionError("Layer parent traverses a symbolic link.", {
        code: "OCI_LAYER_SYMLINK_TRAVERSAL",
      });
    }
    if (state && !state.isDirectory()) {
      await rm(current, { recursive: true, force: true });
      await mkdir(current, { mode: 0o700 });
    } else if (!state) {
      await mkdir(current, { mode: 0o700 });
    }
  }
}

async function removeEntry(filename) {
  if (await pathState(filename)) {
    await rm(filename, { recursive: true, force: true });
  }
}

async function writeChunk(handle, chunk) {
  let offset = 0;
  while (offset < chunk.length) {
    const result = await handle.write(chunk, offset, chunk.length - offset, null);
    offset += result.bytesWritten;
  }
}

function layerStream(filename, mediaType) {
  const source = createReadStream(filename, {highWaterMark: 512 * 1024});
  const normalized = String(mediaType ?? "").toLowerCase();
  if (normalized.includes("zstd")) {
    throw new LayerExtractionError("Zstandard OCI layers are not supported yet.", {
      code: "OCI_LAYER_COMPRESSION_UNSUPPORTED",
      details: { mediaType },
    });
  }
  if (normalized.includes("gzip")) {
    const decode = createGunzip({chunkSize: 512 * 1024});
    source.on("error", err => decode.destroy(err));
    decode.on("close", () => source.destroy());
    return source.pipe(decode);
  }
  return source;
}

export class OciLayerExtractor {
  constructor({
    maxEntries = 1_000_000,
    maxUncompressedBytes = 64 * 1024 * 1024 * 1024,
    allowSymlinks = true,
    allowRootedSymlinks = false,
  } = {}) {
    this.maxEntries = maxEntries;
    this.maxUncompressedBytes = maxUncompressedBytes;
    this.allowSymlinks = allowSymlinks;
    this.allowRootedSymlinks = allowRootedSymlinks;
  }

  async extract({ layerPath, destination, mediaType }, flushStaging) {
    const targetRoot = path.resolve(destination);
    await mkdir(targetRoot, { recursive: true, mode: 0o700 });
    const rootState = await lstat(targetRoot);
    if (!rootState.isDirectory() || rootState.isSymbolicLink()) {
      throw new LayerExtractionError("Rootfs destination is unsafe.", {
        code: "OCI_ROOTFS_DESTINATION_UNSAFE",
      });
    }
    const root = await realpath(targetRoot);
    const reader = new BufferedReader(layerStream(layerPath, mediaType));
    let entries = 0;
    let totalBytes = 0;
    let pendingPax = {};
    let globalPax = {};
    let longName = null;
    let longLink = null;
    // Each regular file is still fsynced before the private layer is published.
    // Allow group commit in the filesystem without unbounded descriptors.
    const pending = [];
    const drain = async () => {
      const results = await Promise.allSettled(pending.splice(0).map(async handle => {
        try { await handle.sync(); } finally { await handle.close(); }
      }));
      const failure = results.find(result => result.status === 'rejected');
      if (failure) throw failure.reason;
    };

    try {
      while (true) {
      const header = await reader.read(TAR_BLOCK);
      if (header.every((byte) => byte === 0)) break;
      verifyTarHeader(header);
      entries += 1;
      if (entries % 64 === 0) await yieldLoop();
      if (entries > this.maxEntries) {
        throw new LayerExtractionError("OCI layer has too many entries.", {
          code: "OCI_LAYER_ENTRY_LIMIT",
        });
      }
      const prefix = tarString(header, 345, 155);
      const headerName = tarString(header, 0, 100);
      const rawName = prefix ? `${prefix}/${headerName}` : headerName;
      const type = String.fromCharCode(header[156] || 0x30);
      const headerSize = tarNumber(header, 124, 12, "size");
      const mode = tarNumber(header, 100, 8, "mode") & 0o7777;
      const mtime = tarNumber(header, 136, 12, "mtime");
      const headerLink = tarString(header, 157, 100);

      if (["x", "g", "L", "K"].includes(type)) {
        if (headerSize > 1024 * 1024) {
          throw new LayerExtractionError("Tar extension header is too large.", {
            code: "OCI_LAYER_TAR_EXTENSION_LIMIT",
          });
        }
        const extension = await reader.read(headerSize);
        await reader.consume((TAR_BLOCK - (headerSize % TAR_BLOCK)) % TAR_BLOCK);
        if (type === "x") pendingPax = parsePax(extension);
        if (type === "g") globalPax = { ...globalPax, ...parsePax(extension) };
        if (type === "L") longName = extension.toString("utf8").replace(/[\0\n]+$/g, "");
        if (type === "K") longLink = extension.toString("utf8").replace(/[\0\n]+$/g, "");
        continue;
      }

      const pax = { ...globalPax, ...pendingPax };
      pendingPax = {};
      if (Object.keys(pax).some((key) => key.startsWith("GNU.sparse"))) {
        throw new LayerExtractionError("Sparse tar entries are unsupported.", {
          code: "OCI_LAYER_TAR_UNSUPPORTED",
        });
      }
      const name = pax.path ?? longName ?? rawName;
      const linkName = pax.linkpath ?? longLink ?? headerLink;
      longName = null;
      longLink = null;
      const size = pax.size === undefined ? headerSize : Number(pax.size);
      if (!Number.isSafeInteger(size) || size < 0) {
        throw new LayerExtractionError("Tar entry size is invalid.", {
          code: "OCI_LAYER_TAR_INVALID",
        });
      }
      totalBytes += size;
      if (totalBytes > this.maxUncompressedBytes) {
        throw new LayerExtractionError("OCI layer exceeds its unpacked size limit.", {
          code: "OCI_LAYER_UNPACK_LIMIT",
        });
      }
      // OCI tar archives commonly contain a directory entry for the archive
      // root itself. It is not a child path and must never replace the root.
      if (type === "5" && /^(?:\.\/)*\.?\/?$/.test(name) && name.startsWith(".")) {
        await reader.consume(size);
        await reader.consume((TAR_BLOCK - (size % TAR_BLOCK)) % TAR_BLOCK);
        await chmod(root, mode || 0o755);
        continue;
      }
      const segments = safeSegments(name);
      await ensureParents(root, segments);
      const target = path.join(root, ...segments);
      const baseName = segments.at(-1);

      if (baseName === ".wh..wh..opq") {
        const parent = path.dirname(target);
        for (const child of await readdir(parent)) {
          await removeEntry(path.join(parent, child));
        }
        await reader.consume(size);
      } else if (baseName.startsWith(".wh.")) {
        const victimName = baseName.slice(4);
        if (!victimName || victimName === '.' || victimName === '..') {
          throw new LayerExtractionError("Whiteout target is invalid.", {
            code: "OCI_LAYER_WHITEOUT_INVALID",
          });
        }
        const victim = path.join(path.dirname(target), victimName);
        await removeEntry(victim);
        await reader.consume(size);
      } else if (["0", "\0", "7"].includes(type)) {
        await removeEntry(target);
        if (flushStaging) {
          const fd = openSync(target, "wx", mode || 0o600);
          try {
            await reader.consume(size, chunk => {
              for (let offset=0; offset<chunk.length;) {
                const written=writeSync(fd,chunk,offset,chunk.length-offset);
                if (!written) throw new LayerExtractionError('Short layer write.');
                offset+=written;
              }
            });
            fchmodSync(fd, mode || 0o600);
          } finally { closeSync(fd); }
        } else {
        const handle = await open(target, "wx", mode || 0o600);
        try {
          await reader.consume(size, async (chunk) => await writeChunk(handle, chunk));
          await handle.chmod(mode || 0o600);
        } catch (error) {
          await handle.close();
          throw error;
        }
        pending.push(handle);
        if (pending.length >= (process.platform === 'linux' ? 32 : 1)) await drain();
        }
      } else if (type === "5") {
        const state = await pathState(target);
        if (state && !state.isDirectory()) await removeEntry(target);
        if (process.platform === 'linux') mkdirSync(target,{recursive:true,mode:mode || 0o700});
        else await mkdir(target, { recursive: true, mode: mode || 0o700 });
        await reader.consume(size);
        if (process.platform === 'linux') chmodSync(target, mode || 0o700);
        else await chmod(target, mode || 0o700);
      } else if (type === "2") {
        if (!this.allowSymlinks) {
          throw new LayerExtractionError("Symbolic links are disabled.", {
            code: "OCI_LAYER_SYMLINK_DISABLED",
          });
        }
        // OCI absolute links refer to the image root, never to the host root.
        // Store a relative equivalent; parent symlink traversal remains denied.
        const rooted = this.allowRootedSymlinks && linkName.startsWith('/');
        const safeLink = rooted
          ? path.relative(path.dirname(target), path.join(root, ...safeSegments(linkName.slice(1), 'link target')))
          : safeSymlinkTarget(linkName);
        const resolved = path.resolve(
          path.dirname(target),
          ...safeLink.split("/"),
        );
        if (resolved !== root && !resolved.startsWith(`${root}${path.sep}`)) {
          throw new LayerExtractionError("Symbolic link escapes the rootfs.", {
            code: "OCI_LAYER_SYMLINK_TRAVERSAL",
          });
        }
        await removeEntry(target);
        if (process.platform === 'linux') symlinkSync(safeLink, target, "file");
        else await symlink(safeLink, target, "file");
        await reader.consume(size);
      } else if (type === "1") {
        const linkSegments = safeSegments(linkName, "hardlink target");
        const source = path.join(root, ...linkSegments);
        const sourceState = await pathState(source);
        if (!sourceState?.isFile() || sourceState.isSymbolicLink()) {
          throw new LayerExtractionError("Hardlink target is unsafe or missing.", {
            code: "OCI_LAYER_HARDLINK_UNSAFE",
          });
        }
        const resolvedSource = await realpath(source);
        if (
          resolvedSource !== root &&
          !resolvedSource.startsWith(`${root}${path.sep}`)
        ) {
          throw new LayerExtractionError("Hardlink target escapes the rootfs.", {
            code: "OCI_LAYER_HARDLINK_UNSAFE",
          });
        }
        await removeEntry(target);
        await link(source, target);
        await reader.consume(size);
      } else {
        throw new LayerExtractionError(`Tar entry type "${type}" is not allowed.`, {
          code: "OCI_LAYER_ENTRY_TYPE_DENIED",
          details: { type },
        });
      }

      await reader.consume((TAR_BLOCK - (size % TAR_BLOCK)) % TAR_BLOCK);
      if (!["2", "1"].includes(type) && mtime > 0) {
        const timestamp = new Date(mtime * 1000);
        if (process.platform === 'linux') {
          try { utimesSync(target,timestamp,timestamp); } catch { /* optional metadata */ }
        } else await utimes(target, timestamp, timestamp).catch(() => {});
      }
      }
    } finally {
      try { await drain(); } finally { await reader.close(); }
    }
    if (flushStaging) await flushStaging(root);
    return Object.freeze({
      schema: "sandbox.native.layer-extraction/v1",
      entries,
      uncompressedBytes: totalBytes,
      ownershipDeferred: true,
      destination: root,
    });
  }
}
