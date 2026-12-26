import { createHash, randomUUID } from "node:crypto";
import {
  lstat,
  mkdir,
  open,
  readFile,
  readdir,
  rename,
  rm,
} from "node:fs/promises";
import path from "node:path";
import { SandboxError } from "../errors.js";
import {
  canonicalJson,
  verifyReceiptChain,
  verifyReceiptEvidenceSet,
  wasmEvidenceConstants,
} from "./evidence.js";

const BUNDLE_SCHEMA = "sandbox.execution-evidence-handoff/v1";
const DIGEST = /^sha256:[a-f0-9]{64}$/;
const RECEIPT_NAME = /^receipts\/[0-9]{8}-[a-f0-9]{64}\.json$/;
const REQUIRED_DIRECTORIES = Object.freeze(["chain", "public", "receipts"]);
const PUBLIC_KEY_PATH = "public/receipt-ed25519-public.pem";
const CHAIN_HEAD_PATH = "chain/receipt-chain-head.json";
const MANIFEST_PATH = "manifest.json";
const RECEIPT_FIELDS = new Set([
  "schema", "receiptId", "invocationId", "startedAt", "finishedAt", "durationMs",
  "artifactDigest", "engine", "engineVersion", "wasi", "isolationClass", "outcome",
  "exitCode", "reason", "stdout", "stderr", "outputTruncated", "policyDigest", "limits",
  "capabilitiesGranted", "importInventory", "containment", "evidence",
]);

export const wasmEvidenceBundleConstants = Object.freeze({
  schema: BUNDLE_SCHEMA,
  defaultMaxFiles: 1_024,
  defaultMaxFileBytes: 2 * 1024 * 1024,
  defaultMaxTotalBytes: 64 * 1024 * 1024,
  publicKeyPath: PUBLIC_KEY_PATH,
  chainHeadPath: CHAIN_HEAD_PATH,
  manifestPath: MANIFEST_PATH,
});

function bundleError(message, code = "WASM_EVIDENCE_BUNDLE_INVALID", details) {
  return new SandboxError(message, { code, exitCode: 1, details });
}

function sha256(contents) {
  return `sha256:${createHash("sha256").update(contents).digest("hex")}`;
}

function jsonBytes(value) {
  return Buffer.from(`${JSON.stringify(value, null, 2)}\n`, "utf8");
}

function validateBounds(options = {}) {
  const fields = {
    maxFiles: options.maxFiles ?? wasmEvidenceBundleConstants.defaultMaxFiles,
    maxFileBytes: options.maxFileBytes ?? wasmEvidenceBundleConstants.defaultMaxFileBytes,
    maxTotalBytes: options.maxTotalBytes ?? wasmEvidenceBundleConstants.defaultMaxTotalBytes,
  };
  for (const [name, value] of Object.entries(fields)) {
    if (!Number.isSafeInteger(value) || value < 1) {
      throw bundleError(`Evidence bundle ${name} must be a positive safe integer.`, "WASM_EVIDENCE_BUNDLE_BOUNDS");
    }
  }
  return Object.freeze(fields);
}

function validateRelativePath(value) {
  if (
    typeof value !== "string" ||
    value.length === 0 ||
    value.includes("\\") ||
    value.startsWith("/") ||
    value.split("/").some((segment) => segment === "" || segment === "." || segment === "..") ||
    path.posix.normalize(value) !== value
  ) {
    throw bundleError("Evidence manifest contains an unsafe relative path.", "WASM_EVIDENCE_BUNDLE_PATH_UNSAFE");
  }
  return value;
}

function assertNoPrivateMaterial(value, trail = "receipt") {
  if (Array.isArray(value)) {
    value.forEach((item, index) => assertNoPrivateMaterial(item, `${trail}[${index}]`));
    return;
  }
  if (value === null || typeof value !== "object") {
    const pathSensitive = /\.(?:stdout|stderr|reason)$/.test(trail);
    if (
      typeof value === "string" &&
      (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(value) ||
        (pathSensitive && (
          /^[A-Za-z]:[\\/]/.test(value) ||
          /^\\\\/.test(value) ||
          /^\/(?!\/)/.test(value) ||
          /^file:\/\//i.test(value)
        )))
    ) {
      throw bundleError(`Evidence bundle field ${trail} contains private material or an absolute local path.`, "WASM_EVIDENCE_BUNDLE_PRIVATE_DATA");
    }
    return;
  }
  for (const [key, item] of Object.entries(value)) {
    if (/^(?:receiptPath|privateKey|privateKeyPath|secretValue|password|accessToken|refreshToken)$/i.test(key)) {
      throw bundleError(`Evidence bundle field ${trail}.${key} is forbidden.`, "WASM_EVIDENCE_BUNDLE_PRIVATE_DATA");
    }
    assertNoPrivateMaterial(item, `${trail}.${key}`);
  }
}

function validateExportableReceipt(receipt) {
  if (!receipt || typeof receipt !== "object" || Array.isArray(receipt)) {
    throw bundleError("Execution receipt is not an object.", "WASM_EVIDENCE_BUNDLE_PRIVATE_DATA");
  }
  for (const key of Object.keys(receipt)) {
    if (!RECEIPT_FIELDS.has(key)) {
      throw bundleError(`Execution receipt field ${key} is not exportable.`, "WASM_EVIDENCE_BUNDLE_PRIVATE_DATA");
    }
  }
  assertNoPrivateMaterial(receipt);
}

function validatePublicKey(contents) {
  const value = contents.toString("utf8");
  if (/-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/.test(value)) {
    throw bundleError("Evidence handoff does not contain a public-only PEM key.", "WASM_EVIDENCE_BUNDLE_PRIVATE_DATA");
  }
  if (!/^-----BEGIN PUBLIC KEY-----\r?\n[A-Za-z0-9+/=\r\n]+-----END PUBLIC KEY-----\r?\n?$/.test(value)) {
    throw bundleError("Evidence handoff public key is malformed.", "WASM_EVIDENCE_BUNDLE_TAMPERED");
  }
}

async function exclusiveWrite(filename, contents) {
  const handle = await open(filename, "wx", 0o600);
  try {
    await handle.writeFile(contents);
    await handle.sync();
  } finally {
    await handle.close();
  }
}

async function ensureRegularDirectory(directory, label) {
  const state = await lstat(directory);
  if (!state.isDirectory() || state.isSymbolicLink()) {
    throw bundleError(`${label} is not a regular directory.`, "WASM_EVIDENCE_BUNDLE_PATH_UNSAFE");
  }
}

function fileEntry(relativePath, mediaType, contents) {
  return Object.freeze({
    path: relativePath,
    mediaType,
    bytes: contents.byteLength,
    sha256: sha256(contents),
  });
}

function receiptBundleName(receipt) {
  const sequence = String(receipt.evidence.sequence).padStart(8, "0");
  return `receipts/${sequence}-${receipt.evidence.receiptDigest.slice("sha256:".length)}.json`;
}

export async function exportWasmEvidenceBundle(targetDirectory, { stateRoot, ...boundOptions } = {}) {
  if (!stateRoot) throw bundleError("A Wasm state root is required.", "WASM_EVIDENCE_STATE_ROOT_REQUIRED");
  if (typeof targetDirectory !== "string" || targetDirectory.trim() === "") {
    throw bundleError("An evidence bundle target directory is required.", "INVALID_USAGE");
  }

  const chain = await verifyReceiptChain({ stateRoot });
  if (chain.length === 0) {
    throw bundleError("No signed execution receipts are available for export.", "WASM_EVIDENCE_BUNDLE_EMPTY");
  }
  const bounds = validateBounds(boundOptions);
  if (chain.length + 3 > bounds.maxFiles) {
    throw bundleError("Evidence bundle exceeds the file-count bound.", "WASM_EVIDENCE_BUNDLE_BOUNDS");
  }

  const target = path.resolve(targetDirectory);
  const parent = path.dirname(target);
  const base = path.basename(target);
  if (base === "." || base === ".." || base === "") {
    throw bundleError("Evidence bundle target path is unsafe.", "WASM_EVIDENCE_BUNDLE_PATH_UNSAFE");
  }
  await mkdir(parent, { recursive: true, mode: 0o700 });
  await ensureRegularDirectory(parent, "Evidence bundle parent");
  try {
    await lstat(target);
    throw bundleError("Evidence bundle target already exists; refusing to overwrite it.", "WASM_EVIDENCE_BUNDLE_EXISTS");
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }

  const temporary = path.join(parent, `.${base}.${process.pid}.${randomUUID()}.tmp`);
  await mkdir(temporary, { mode: 0o700 });
  try {
    for (const directory of REQUIRED_DIRECTORIES) {
      await mkdir(path.join(temporary, directory), { mode: 0o700 });
    }

    const publicKeySource = path.join(
      path.resolve(stateRoot),
      "evidence",
      "keys",
      wasmEvidenceConstants.publicKeyFilename,
    );
    const publicKey = await readFile(publicKeySource);
    const head = {
      schema: wasmEvidenceConstants.chainHeadSchema,
      sequence: chain.head.sequence,
      receiptId: chain.head.receiptId,
      receiptDigest: chain.head.receiptDigest,
      keyId: chain.head.keyId,
    };
    const payloads = new Map([
      [PUBLIC_KEY_PATH, { mediaType: "application/x-pem-file", contents: publicKey }],
      [CHAIN_HEAD_PATH, { mediaType: "application/json", contents: jsonBytes(head) }],
    ]);

    for (const link of [...chain.receipts].reverse()) {
      const source = path.join(path.resolve(stateRoot), "receipts", link.filename);
      const receipt = JSON.parse(await readFile(source, "utf8"));
      validateExportableReceipt(receipt);
      const relativePath = receiptBundleName(receipt);
      payloads.set(relativePath, { mediaType: "application/json", contents: jsonBytes(receipt) });
    }

    let totalBytes = 0;
    for (const { contents } of payloads.values()) {
      if (contents.byteLength > bounds.maxFileBytes) {
        throw bundleError("Evidence bundle file exceeds the per-file size bound.", "WASM_EVIDENCE_BUNDLE_BOUNDS");
      }
      totalBytes += contents.byteLength;
      if (totalBytes > bounds.maxTotalBytes) {
        throw bundleError("Evidence bundle exceeds the total size bound.", "WASM_EVIDENCE_BUNDLE_BOUNDS");
      }
    }

    const files = [];
    validatePublicKey(publicKey);
    for (const [relativePath, payload] of [...payloads.entries()].sort(([left], [right]) => left < right ? -1 : left > right ? 1 : 0)) {
      validateRelativePath(relativePath);
      await exclusiveWrite(path.join(temporary, ...relativePath.split("/")), payload.contents);
      files.push(fileEntry(relativePath, payload.mediaType, payload.contents));
    }

    const manifest = {
      schema: BUNDLE_SCHEMA,
      purpose: "offline-verification-handoff",
      chain: {
        length: chain.length,
        headReceiptDigest: chain.head.receiptDigest,
        keyId: chain.keyId,
      },
      files,
    };
    assertNoPrivateMaterial(manifest, "manifest");
    const manifestContents = jsonBytes(manifest);
    if (manifestContents.byteLength > bounds.maxFileBytes || totalBytes + manifestContents.byteLength > bounds.maxTotalBytes) {
      throw bundleError("Evidence bundle manifest exceeds the configured size bound.", "WASM_EVIDENCE_BUNDLE_BOUNDS");
    }
    await exclusiveWrite(path.join(temporary, MANIFEST_PATH), manifestContents);
    const independentlyVerified = await verifyWasmEvidenceBundle(temporary, bounds);
    try {
      await lstat(target);
      throw bundleError("Evidence bundle target appeared during export; refusing to overwrite it.", "WASM_EVIDENCE_BUNDLE_EXISTS");
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
    await rename(temporary, target);
    return Object.freeze({
      ...independentlyVerified,
    });
  } catch (error) {
    await rm(temporary, { recursive: true, force: true }).catch(() => {});
    throw error;
  }
}

async function inventoryBundle(root, bounds) {
  await ensureRegularDirectory(root, "Evidence bundle");
  const rootEntries = await readdir(root, { withFileTypes: true });
  const expectedRoot = new Set([MANIFEST_PATH, ...REQUIRED_DIRECTORIES]);
  for (const entry of rootEntries) {
    if (entry.isSymbolicLink() || !expectedRoot.has(entry.name)) {
      throw bundleError("Evidence bundle contains an unexpected file, directory, or symbolic link.", "WASM_EVIDENCE_BUNDLE_EXTRA_FILE");
    }
    if (entry.name === MANIFEST_PATH ? !entry.isFile() : !entry.isDirectory()) {
      throw bundleError("Evidence bundle layout is invalid.", "WASM_EVIDENCE_BUNDLE_PATH_UNSAFE");
    }
    expectedRoot.delete(entry.name);
  }
  if (expectedRoot.size !== 0) {
    throw bundleError("Evidence bundle is missing a required file or directory.", "WASM_EVIDENCE_BUNDLE_MISSING_FILE");
  }

  const relativePaths = [MANIFEST_PATH];
  for (const directory of REQUIRED_DIRECTORIES) {
    const entries = await readdir(path.join(root, directory), { withFileTypes: true });
    for (const entry of entries) {
      if (!entry.isFile() || entry.isSymbolicLink()) {
        throw bundleError("Evidence bundle contains a nested directory or symbolic link.", "WASM_EVIDENCE_BUNDLE_PATH_UNSAFE");
      }
      relativePaths.push(`${directory}/${entry.name}`);
    }
  }
  relativePaths.sort();
  if (relativePaths.length > bounds.maxFiles) {
    throw bundleError("Evidence bundle exceeds the file-count bound.", "WASM_EVIDENCE_BUNDLE_BOUNDS");
  }

  const files = new Map();
  let totalBytes = 0;
  for (const relativePath of relativePaths) {
    validateRelativePath(relativePath);
    const filename = path.join(root, ...relativePath.split("/"));
    const state = await lstat(filename);
    if (!state.isFile() || state.isSymbolicLink()) {
      throw bundleError("Evidence bundle contains an unsafe file.", "WASM_EVIDENCE_BUNDLE_PATH_UNSAFE");
    }
    if (state.size > bounds.maxFileBytes) {
      throw bundleError("Evidence bundle file exceeds the per-file size bound.", "WASM_EVIDENCE_BUNDLE_BOUNDS");
    }
    totalBytes += state.size;
    if (totalBytes > bounds.maxTotalBytes) {
      throw bundleError("Evidence bundle exceeds the total size bound.", "WASM_EVIDENCE_BUNDLE_BOUNDS");
    }
    files.set(relativePath, await readFile(filename));
  }
  return files;
}

function parseJson(contents, label) {
  try {
    return JSON.parse(contents.toString("utf8"));
  } catch {
    throw bundleError(`${label} is not valid JSON.`, "WASM_EVIDENCE_BUNDLE_TAMPERED");
  }
}

function validateManifest(manifest, files, bounds) {
  if (
    manifest?.schema !== BUNDLE_SCHEMA ||
    manifest?.purpose !== "offline-verification-handoff" ||
    !Number.isSafeInteger(manifest?.chain?.length) ||
    manifest.chain.length < 1 ||
    !DIGEST.test(manifest.chain.headReceiptDigest ?? "") ||
    !DIGEST.test(manifest.chain.keyId ?? "") ||
    !Array.isArray(manifest.files)
  ) {
    throw bundleError("Evidence bundle manifest contract is invalid.", "WASM_EVIDENCE_BUNDLE_TAMPERED");
  }
  if (manifest.files.length + 1 > bounds.maxFiles) {
    throw bundleError("Evidence bundle manifest exceeds the file-count bound.", "WASM_EVIDENCE_BUNDLE_BOUNDS");
  }
  if (
    Object.keys(manifest).sort().join(",") !== "chain,files,purpose,schema" ||
    Object.keys(manifest.chain).sort().join(",") !== "headReceiptDigest,keyId,length"
  ) {
    throw bundleError("Evidence bundle manifest contains unsupported fields.", "WASM_EVIDENCE_BUNDLE_TAMPERED");
  }

  const declared = new Set();
  let previous = "";
  for (const entry of manifest.files) {
    if (
      !entry ||
      Object.keys(entry).sort().join(",") !== "bytes,mediaType,path,sha256" ||
      !Number.isSafeInteger(entry.bytes) ||
      entry.bytes < 0 ||
      typeof entry.mediaType !== "string" ||
      !DIGEST.test(entry.sha256 ?? "")
    ) {
      throw bundleError("Evidence bundle manifest file entry is invalid.", "WASM_EVIDENCE_BUNDLE_TAMPERED");
    }
    validateRelativePath(entry.path);
    if (entry.path <= previous || declared.has(entry.path)) {
      throw bundleError("Evidence bundle manifest paths are not uniquely sorted.", "WASM_EVIDENCE_BUNDLE_TAMPERED");
    }
    previous = entry.path;
    declared.add(entry.path);
    const contents = files.get(entry.path);
    if (!contents) throw bundleError("Evidence bundle manifest references a missing file.", "WASM_EVIDENCE_BUNDLE_MISSING_FILE");
    if (contents.byteLength !== entry.bytes || sha256(contents) !== entry.sha256) {
      throw bundleError("Evidence bundle file digest verification failed.", "WASM_EVIDENCE_BUNDLE_TAMPERED");
    }
    const expectedMediaType = entry.path === PUBLIC_KEY_PATH
      ? "application/x-pem-file"
      : "application/json";
    if (entry.mediaType !== expectedMediaType) {
      throw bundleError("Evidence bundle file media type is invalid.", "WASM_EVIDENCE_BUNDLE_TAMPERED");
    }
  }
  const actual = [...files.keys()].filter((name) => name !== MANIFEST_PATH).sort();
  if (actual.length !== declared.size || actual.some((name) => !declared.has(name))) {
    throw bundleError("Evidence bundle contains an undeclared extra file.", "WASM_EVIDENCE_BUNDLE_EXTRA_FILE");
  }
  if (!declared.has(PUBLIC_KEY_PATH) || !declared.has(CHAIN_HEAD_PATH)) {
    throw bundleError("Evidence bundle manifest omits required evidence.", "WASM_EVIDENCE_BUNDLE_MISSING_FILE");
  }
  const receipts = [...declared].filter((name) => name.startsWith("receipts/"));
  if (receipts.length !== manifest.chain.length || receipts.some((name) => !RECEIPT_NAME.test(name))) {
    throw bundleError("Evidence bundle receipt inventory does not match the chain.", "WASM_EVIDENCE_BUNDLE_TAMPERED");
  }
  return receipts.sort();
}

export async function verifyWasmEvidenceBundle(bundleDirectory, options = {}) {
  if (typeof bundleDirectory !== "string" || bundleDirectory.trim() === "") {
    throw bundleError("An evidence bundle directory is required.", "INVALID_USAGE");
  }
  const bounds = validateBounds(options);
  const root = path.resolve(bundleDirectory);
  const files = await inventoryBundle(root, bounds);
  const manifestBytes = files.get(MANIFEST_PATH);
  const manifest = parseJson(manifestBytes, "Evidence bundle manifest");
  if (!manifestBytes.equals(jsonBytes(manifest))) {
    throw bundleError("Evidence bundle manifest is not deterministically serialized.", "WASM_EVIDENCE_BUNDLE_TAMPERED");
  }
  const receiptPaths = validateManifest(manifest, files, bounds);
  const publicKey = files.get(PUBLIC_KEY_PATH);
  validatePublicKey(publicKey);
  const head = parseJson(files.get(CHAIN_HEAD_PATH), "Receipt chain head");
  const entries = receiptPaths.map((name) => {
    const receipt = parseJson(files.get(name), `Execution receipt ${name}`);
    validateExportableReceipt(receipt);
    if (receiptBundleName(receipt) !== name) {
      throw bundleError("Execution receipt filename does not match its signed sequence and digest.", "WASM_EVIDENCE_BUNDLE_TAMPERED");
    }
    return { name, receipt };
  });
  let chain;
  try {
    chain = verifyReceiptEvidenceSet({ head, entries, publicKey });
  } catch (error) {
    if (error instanceof SandboxError) {
      throw bundleError("Evidence bundle receipt signature or chain verification failed.", "WASM_EVIDENCE_BUNDLE_TAMPERED", {
        causeCode: error.code,
      });
    }
    throw error;
  }
  if (
    chain.length !== manifest.chain.length ||
    chain.head.receiptDigest !== manifest.chain.headReceiptDigest ||
    chain.keyId !== manifest.chain.keyId
  ) {
    throw bundleError("Evidence bundle manifest does not match its verified receipt chain.", "WASM_EVIDENCE_BUNDLE_TAMPERED");
  }
  return Object.freeze({
    ok: true,
    schema: BUNDLE_SCHEMA,
    purpose: "offline-verification-handoff",
    receiptCount: chain.length,
    headReceiptDigest: chain.head.receiptDigest,
    keyId: chain.keyId,
    manifestDigest: sha256(canonicalJson(manifest)),
  });
}
