// Modified 2027-01-01 for the reviewed Community source build.
import { createHash, randomUUID } from "node:crypto";
import { constants as fsConstants, lstatSync, chmodSync, readdirSync, cpSync } from "node:fs";
import { setImmediate as yieldLoop } from 'node:timers/promises';
import { execFile } from 'node:child_process';
import { release } from 'node:os';
import { promisify } from 'node:util';
import {
  chmod,
  cp,
  lstat,
  mkdir,
  readFile,
  readdir,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import { SandboxError } from "../errors.js";
import { assertDescriptor } from "./oci-utils.js";
import { OciLayerExtractor } from "./layer-extractor.js";

const SNAPSHOT_STATE_SCHEMA = "sandbox.native.snapshots/v1";
const run = promisify(execFile);
// syncfs propagates filesystem writeback errors on Linux >= 5.8. Use a
// single barrier on the staging filesystem. Never publish on barrier failure.
async function stagingBarrier() {
  if (process.platform !== 'linux') return;
  const [major,minor]=release().split('.').map(Number);
  if (!(major>5 || (major===5 && minor>=8))) return;
  const binary='/usr/bin/sync';
  const st=await lstat(binary).catch(()=>null);
  if (!st?.isFile() || st.uid!==0 || (st.mode & 0o022)) return;
  const options={env:{LC_ALL:'C'},maxBuffer:8192,timeout:60000};
  const version=await run(binary,['--version'],options).catch(()=>null);
  if (!version?.stdout.startsWith('sync (GNU coreutils)')) return;
  return root=>run(binary,['--file-system','--',root],options);
}

export class SnapshotManagerError extends SandboxError {
  constructor(message, { code = "NATIVE_SNAPSHOT_ERROR", details } = {}) {
    super(message, { code, exitCode: 3, details });
    this.name = "SnapshotManagerError";
  }
}

function snapshotId(value, field = "snapshotId") {
  const normalized = String(value ?? "").trim();
  if (!/^[a-z0-9][a-z0-9._-]{0,127}$/.test(normalized)) {
    throw new SnapshotManagerError(`${field} is invalid.`, {
      code: "NATIVE_SNAPSHOT_ID_INVALID",
      details: { field },
    });
  }
  return normalized;
}

async function pathExists(filename) {
  try {
    await lstat(filename);
    return true;
  } catch (error) {
    if (error.code === "ENOENT") return false;
    throw error;
  }
}

function emptyState() {
  return {
    schema: SNAPSHOT_STATE_SCHEMA,
    revision: 0,
    bases: {},
    active: {},
  };
}

function chainId(layers) {
  const hash = createHash("sha256");
  for (const layer of layers) hash.update(`${layer.digest}\n`);
  return hash.digest("hex");
}

async function setTreeWritePolicy(root, writable, sourceRoot) {
  if (process.platform === 'linux') {
    const stack=[root];
    let n=0;
    while (stack.length) {
      const item=stack.pop();
      const info=lstatSync(item);
      if (info.isSymbolicLink()) continue;
      if (info.isDirectory()) for(const name of readdirSync(item)) stack.push(path.join(item,name));
      const current=info.mode & 0o7777;
      // cpSync may apply the service's private umask to new directories.
      // Restore only the mode recorded on the corresponding image directory.
      // No link traversal, no relaxation of the enclosing private snapshot.
      let baseMode=current;
      if (sourceRoot && info.isDirectory()) {
        const source = lstatSync(path.join(sourceRoot, path.relative(root,item)));
        if (!source.isDirectory()) throw new SnapshotManagerError("Snapshot directory type changed.");
        baseMode = source.mode & 0o1777;
      }
      const mode=writable ? baseMode | 0o200 : baseMode & ~0o222;
      if(mode!==current) chmodSync(item,mode);
      if(++n%128===0) await yieldLoop();
    }
    return;
  }
  const state = await lstat(root);
  if (state.isSymbolicLink()) return;
  if (state.isDirectory()) {
    for (const child of await readdir(root)) {
      await setTreeWritePolicy(path.join(root, child), writable);
    }
  }
  const current = state.mode & 0o7777;
  const next = writable ? current | 0o200 : current & ~0o222;
  await chmod(root, next).catch(() => {});
}

export class NativeSnapshotManager {
  #operation = Promise.resolve();
  #initializing = null;

  constructor({ root, contentStore, extractor = new OciLayerExtractor({allowRootedSymlinks:true}) } = {}) {
    if (!root || !contentStore) {
      throw new SnapshotManagerError(
        "Snapshot manager requires a root and content store.",
        { code: "NATIVE_SNAPSHOT_CONFIGURATION_INVALID" },
      );
    }
    this.root = path.resolve(root);
    this.contentStore = contentStore;
    this.extractor = extractor;
    this.snapshotRoot = path.join(this.root, "snapshots");
    this.baseRoot = path.join(this.snapshotRoot, "images");
    this.activeRoot = path.join(this.snapshotRoot, "active");
    this.temporaryRoot = path.join(this.snapshotRoot, "tmp");
    this.statePath = path.join(this.snapshotRoot, "state.json");
  }

  async initialize() {
    if (this.#initializing) return await this.#initializing;
    this.#initializing = (async () => {
      await Promise.all([
        this.contentStore.initialize(),
        mkdir(this.baseRoot, { recursive: true, mode: 0o700 }),
        mkdir(this.activeRoot, { recursive: true, mode: 0o700 }),
        mkdir(this.temporaryRoot, { recursive: true, mode: 0o700 }),
      ]);
      if (!(await pathExists(this.statePath))) await this.#write(emptyState());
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
      throw new SnapshotManagerError("Snapshot metadata is corrupt.", {
        code: "NATIVE_SNAPSHOT_STATE_CORRUPT",
        details: { cause: error.code ?? "INVALID_JSON" },
      });
    }
    if (
      state?.schema !== SNAPSHOT_STATE_SCHEMA ||
      !Number.isSafeInteger(state.revision) ||
      !state.bases ||
      !state.active
    ) {
      throw new SnapshotManagerError("Snapshot metadata schema is invalid.", {
        code: "NATIVE_SNAPSHOT_STATE_INVALID",
      });
    }
    return state;
  }

  async #write(state) {
    const temporary = path.join(
      this.snapshotRoot,
      `.state-${randomUUID()}.tmp`,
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

  async prepareRootfs(image, privateId = null, reserve = false, writable = false) {
    if (reserve && (process.platform !== "linux" || privateId !== null))
      throw new SnapshotManagerError("Batch preparation requires Linux.", {
        code: "NATIVE_SNAPSHOT_BATCH_UNSUPPORTED",
      });
    if (privateId !== null) privateId = snapshotId(privateId);
    const request = image?.image ?? image;
    if (!request || !Array.isArray(request.layers) || !request.manifest) {
      throw new SnapshotManagerError("Image metadata is incomplete.", {
        code: "NATIVE_SNAPSHOT_IMAGE_INVALID",
      });
    }
    const manifest = assertDescriptor(request.manifest, "image.manifest");
    const layers = request.layers.map((layer, index) =>
      assertDescriptor(layer, `image.layers[${index}]`));
    if (layers.length === 0) {
      throw new SnapshotManagerError("Image has no filesystem layers.", {
        code: "NATIVE_SNAPSHOT_IMAGE_EMPTY",
      });
    }
    const id = chainId(layers);
    // Keep a single unclaimed tree per manifest. Its first consumer takes
    // exclusive ownership by rename. It can never become a shared writable root.
    const mode = writable ? "private-container" : "private-batch";
    const readyKey = "batch-" + manifest.digest.slice(7);
    const baseKey = reserve ? readyKey : id;
    return await this.#mutate(async (state) => {
      if (privateId && state.active[privateId]) {
        const active = state.active[privateId];
        if (active.copyMode !== mode || active.chainId !== id || active.imageManifestDigest !== manifest.digest ||
            !(await pathExists(active.rootfsPath)))
          throw new SnapshotManagerError("Invalid active snapshot.", {code:"NATIVE_SNAPSHOT_CONFLICT"});
        return Object.freeze({...active,deduplicated:true});
      }
      // A crash after the transfer and before metadata publication can leave
      // a stale reservation. Never adopt the untracked active directory.
      if ((privateId || reserve) && state.bases[readyKey] &&
          !(await pathExists(path.join(this.baseRoot, readyKey))))
        delete state.bases[readyKey];
      if (privateId && state.bases[readyKey]) {
        const ready = state.bases[readyKey];
        const dir = path.join(this.baseRoot, readyKey);
        const dest = path.join(this.activeRoot, privateId);
        if (ready.chainId !== id || ready.manifestDigest !== manifest.digest ||
            ready.rootfsPath !== path.join(dir, "rootfs") || await pathExists(dest) ||
            !(await lstat(dir)).isDirectory() || !(await lstat(ready.rootfsPath)).isDirectory())
          throw new SnapshotManagerError("Invalid batch reserve.", {code:"NATIVE_SNAPSHOT_CONFLICT"});
        await rename(dir, dest);
        delete state.bases[readyKey];
        const record = {schema:"sandbox.native.snapshot/v1", id:privateId, chainId:id,
          imageManifestDigest:manifest.digest, rootfsPath:path.join(dest,"rootfs"),
          copyMode:mode, createdAt:new Date().toISOString()};
        state.active[privateId] = record;
        return Object.freeze({...record, deduplicated:false, prepared:true});
      }
      const existing = !privateId && state.bases[baseKey];
      if (existing) {
        if (!(await pathExists(existing.rootfsPath))) {
          throw new SnapshotManagerError("Base rootfs metadata is stale.", {
            code: "NATIVE_SNAPSHOT_STATE_STALE",
            details: { chainId: id },
          });
        }
        return Object.freeze({ ...existing, deduplicated: true });
      }

      const temporary = path.join(this.temporaryRoot, `base-${randomUUID()}`);
      const temporaryRootfs = path.join(temporary, "rootfs");
      // Each isolated workload gets an independent private root. On a cold start
      // publish the verified tree directly, never a writable shared base.
      const finalDirectory = privateId ? path.join(this.activeRoot, privateId) : path.join(this.baseRoot, baseKey);
      const finalRootfs = path.join(finalDirectory, "rootfs");
      await mkdir(temporaryRootfs, { recursive: true, mode: 0o700 });
      const reports = [];
      try {
        const flush = await stagingBarrier();
        for (const layer of layers) {
          const verified = await this.contentStore.verify(layer.digest, {
            size: layer.size,
          });
          reports.push(await this.extractor.extract({
            layerPath: verified.path,
            destination: temporaryRootfs,
            mediaType: layer.mediaType,
          },flush));
        }
        if (!privateId && !reserve) await setTreeWritePolicy(temporaryRootfs, false);
        if (await pathExists(finalDirectory)) {
          throw new SnapshotManagerError("Untracked base rootfs already exists.", {
            code: "NATIVE_SNAPSHOT_ORPHAN_CONFLICT",
            details: { chainId: id },
          });
        }
        await rename(temporary, finalDirectory);
      } catch (error) {
        await rm(temporary, { recursive: true, force: true });
        throw error;
      }
      if (privateId) {
        const record={schema:"sandbox.native.snapshot/v1", id:privateId, chainId:id,
          imageManifestDigest:manifest.digest,rootfsPath:finalRootfs,copyMode:mode,
          createdAt:new Date().toISOString()};
        state.active[privateId]=record;
        return Object.freeze({...record,deduplicated:false});
      }
      const record = {
        schema: "sandbox.native.base-rootfs/v1",
        chainId: id,
        manifestDigest: manifest.digest,
        layerDigests: layers.map((layer) => layer.digest),
        rootfsPath: finalRootfs,
        createdAt: new Date().toISOString(),
        extraction: reports.map((report) => ({
          entries: report.entries,
          uncompressedBytes: report.uncompressedBytes,
        })),
      };
      state.bases[baseKey] = record;
      return Object.freeze({ ...record, deduplicated: false });
    });
  }

  async createSnapshot({ image, snapshotId: requestedId, privateBatch = false, privateWritable = false } = {}) {
    const id = snapshotId(requestedId);
    const base = await this.prepareRootfs(image,
      (privateBatch || privateWritable) && process.platform === "linux" ? id : null, false, privateWritable);
    if (base.schema==="sandbox.native.snapshot/v1") return base;
    return await this.#mutate(async (state) => {
      const existing = state.active[id];
      if (existing) {
        if (existing.chainId !== base.chainId) {
          throw new SnapshotManagerError("Snapshot ID belongs to another image.", {
            code: "NATIVE_SNAPSHOT_CONFLICT",
            details: { snapshotId: id },
          });
        }
        return Object.freeze({ ...existing, deduplicated: true });
      }
      const temporary = path.join(this.temporaryRoot, `active-${randomUUID()}`);
      const temporaryRootfs = path.join(temporary, "rootfs");
      const finalDirectory = path.join(this.activeRoot, id);
      const finalRootfs = path.join(finalDirectory, "rootfs");
      try {
        await mkdir(temporary, { recursive: true, mode: 0o700 });
        const small=base.extraction?.reduce((n,l)=>n+l.entries+l.uncompressedBytes/8192,0)<=4096;
        const copy = process.platform === 'linux' && small ? cpSync : cp;
        await copy(base.rootfsPath, temporaryRootfs, {
          recursive: true,
          force: false,
          errorOnExist: true,
          verbatimSymlinks: true,
          mode: fsConstants.COPYFILE_FICLONE,
        });
        await setTreeWritePolicy(temporaryRootfs, true, base.rootfsPath);
        await rename(temporary, finalDirectory);
      } catch (error) {
        await rm(temporary, { recursive: true, force: true });
        throw error;
      }
      const record = {
        schema: "sandbox.native.snapshot/v1",
        id,
        chainId: base.chainId,
        imageManifestDigest: base.manifestDigest,
        rootfsPath: finalRootfs,
        copyMode: "reflink-preferred",
        createdAt: new Date().toISOString(),
      };
      state.active[id] = record;
      return Object.freeze({ ...record, deduplicated: false });
    });
  }

  async inspectSnapshot(requestedId) {
    const id = snapshotId(
      requestedId?.snapshotId ?? requestedId,
    );
    await this.initialize();
    const state = await this.#read();
    return state.active[id] ? Object.freeze({ ...state.active[id] }) : null;
  }

  async deleteSnapshot(requestedId) {
    const id = snapshotId(
      requestedId?.snapshotId ?? requestedId,
    );
    return await this.#mutate(async (state) => {
      const existing = state.active[id];
      if (!existing) return Object.freeze({ removed: false, snapshotId: id });
      const directory = path.join(this.activeRoot, id);
      await rm(directory, { recursive: true, force: true });
      delete state.active[id];
      return Object.freeze({ removed: true, snapshotId: id });
    });
  }

  async garbageCollectOrphans() {
    return await this.#mutate(async (state) => {
      const removed = [];
      for (const name of await readdir(this.temporaryRoot)) {
        await rm(path.join(this.temporaryRoot, name), {
          recursive: true,
          force: true,
        });
        removed.push(`tmp/${name}`);
      }
      for (const name of await readdir(this.activeRoot)) {
        if (!state.active[name]) {
          await rm(path.join(this.activeRoot, name), {
            recursive: true,
            force: true,
          });
          removed.push(`active/${name}`);
        }
      }
      for (const name of await readdir(this.baseRoot)) {
        if (!state.bases[name]) {
          await rm(path.join(this.baseRoot, name), {
            recursive: true,
            force: true,
          });
          removed.push(`images/${name}`);
        }
      }
      return Object.freeze({
        schema: "sandbox.native.snapshot-gc/v1",
        removed: Object.freeze(removed.sort()),
      });
    });
  }
}
