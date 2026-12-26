import {
  createHash,
  createPrivateKey,
  createPublicKey,
  generateKeyPairSync,
  randomUUID,
  sign,
  verify,
} from "node:crypto";
import {
  chmod,
  lstat,
  mkdir,
  open,
  readFile,
  readdir,
  rename,
  rm,
} from "node:fs/promises";
import path from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { SandboxError } from "../errors.js";

const EVIDENCE_SCHEMA = "sandbox.execution-evidence/v1";
const SIGNATURE_PAYLOAD_SCHEMA = "sandbox.execution-receipt-signature/v1";
const CHAIN_HEAD_SCHEMA = "sandbox.execution-receipt-chain-head/v1";
const VERIFICATION_IDENTITY_SCHEMA = "sandbox.execution-verification-identity/v1";
const ALGORITHM = "Ed25519";
const DIGEST = /^sha256:[a-f0-9]{64}$/;

export const wasmEvidenceConstants = Object.freeze({
  evidenceSchema: EVIDENCE_SCHEMA,
  signaturePayloadSchema: SIGNATURE_PAYLOAD_SCHEMA,
  chainHeadSchema: CHAIN_HEAD_SCHEMA,
  verificationIdentitySchema: VERIFICATION_IDENTITY_SCHEMA,
  algorithm: ALGORITHM,
  privateKeyFilename: "receipt-ed25519-private.pem",
  publicKeyFilename: "receipt-ed25519-public.pem",
  chainHeadFilename: "receipt-chain-head.json",
});

function evidenceError(message, code = "WASM_EVIDENCE_INVALID", details) {
  return new SandboxError(message, { code, exitCode: 1, details });
}

function isPlainObject(value) {
  if (value === null || typeof value !== "object" || Array.isArray(value)) return false;
  const prototype = Object.getPrototypeOf(value);
  return prototype === Object.prototype || prototype === null;
}

/**
 * Deterministic JSON serialization for the signed evidence surface. Object keys
 * are lexicographically sorted and unsupported JSON values are rejected rather
 * than silently removed. This intentionally keeps the format smaller than a
 * general-purpose canonicalization package while covering the receipt schema.
 */
export function canonicalJson(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw evidenceError("Evidence contains a non-finite number.");
    return Object.is(value, -0) ? "0" : JSON.stringify(value);
  }
  if (Array.isArray(value)) return `[${value.map((item) => canonicalJson(item)).join(",")}]`;
  if (!isPlainObject(value)) throw evidenceError("Evidence contains an unsupported JSON value.");

  const fields = [];
  for (const key of Object.keys(value).sort()) {
    if (value[key] === undefined) {
      throw evidenceError(`Evidence field "${key}" is undefined.`);
    }
    fields.push(`${JSON.stringify(key)}:${canonicalJson(value[key])}`);
  }
  return `{${fields.join(",")}}`;
}

function sha256(value) {
  return `sha256:${createHash("sha256").update(value).digest("hex")}`;
}

function pathsFor(stateRoot) {
  const root = path.resolve(stateRoot);
  const evidenceRoot = path.join(root, "evidence");
  return Object.freeze({
    root,
    receipts: path.join(root, "receipts"),
    evidenceRoot,
    keys: path.join(evidenceRoot, "keys"),
    privateKey: path.join(evidenceRoot, "keys", wasmEvidenceConstants.privateKeyFilename),
    publicKey: path.join(evidenceRoot, "keys", wasmEvidenceConstants.publicKeyFilename),
    head: path.join(evidenceRoot, wasmEvidenceConstants.chainHeadFilename),
    lock: path.join(evidenceRoot, "receipt-chain.lock"),
  });
}

async function secureDirectory(directory) {
  await mkdir(directory, { recursive: true, mode: 0o700 });
  const state = await lstat(directory);
  if (!state.isDirectory() || state.isSymbolicLink()) {
    throw evidenceError(`Evidence directory is not a private directory: ${directory}`, "WASM_EVIDENCE_PATH_UNSAFE");
  }
  await chmod(directory, 0o700).catch(() => {});
}

async function atomicWrite(filename, contents, mode = 0o600) {
  await secureDirectory(path.dirname(filename));
  const temporary = path.join(path.dirname(filename), `.${path.basename(filename)}.${process.pid}.${randomUUID()}.tmp`);
  let handle;
  try {
    handle = await open(temporary, "wx", mode);
    await handle.writeFile(contents, { encoding: "utf8" });
    await handle.sync();
    await handle.close();
    handle = null;
    await rename(temporary, filename);
    await chmod(filename, mode).catch(() => {});
  } catch (error) {
    await handle?.close().catch(() => {});
    await rm(temporary, { force: true }).catch(() => {});
    throw error;
  }
}

async function readJson(filename, missing = null) {
  try {
    const state = await lstat(filename);
    if (!state.isFile() || state.isSymbolicLink()) {
      throw evidenceError(`Evidence file is not a regular file: ${filename}`, "WASM_EVIDENCE_PATH_UNSAFE");
    }
    return JSON.parse(await readFile(filename, "utf8"));
  } catch (error) {
    if (error.code === "ENOENT") return missing;
    if (error instanceof SyntaxError) {
      throw evidenceError(`Evidence file is not valid JSON: ${filename}`, "WASM_EVIDENCE_TAMPERED");
    }
    throw error;
  }
}

async function readKey(filename, kind) {
  const state = await lstat(filename);
  if (!state.isFile() || state.isSymbolicLink()) {
    throw evidenceError(`Receipt ${kind} key is not a regular file.`, "WASM_EVIDENCE_PATH_UNSAFE");
  }
  if (process.platform !== "win32" && (state.mode & 0o077) !== 0) {
    throw evidenceError(`Receipt ${kind} key permissions are not owner-only.`, "WASM_EVIDENCE_KEY_PERMISSIONS");
  }
  return await readFile(filename, "utf8");
}

async function loadOrCreateKeyPair(paths) {
  let privatePem;
  let publicPem;
  try {
    [privatePem, publicPem] = await Promise.all([
      readKey(paths.privateKey, "private"),
      readKey(paths.publicKey, "public"),
    ]);
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
    const privateExists = await lstat(paths.privateKey).then(() => true, (failure) => {
      if (failure.code === "ENOENT") return false;
      throw failure;
    });
    const publicExists = await lstat(paths.publicKey).then(() => true, (failure) => {
      if (failure.code === "ENOENT") return false;
      throw failure;
    });
    if (privateExists || publicExists) {
      throw evidenceError("Receipt signing key pair is incomplete; refusing automatic replacement.", "WASM_EVIDENCE_KEY_INCOMPLETE");
    }

    const pair = generateKeyPairSync("ed25519");
    privatePem = pair.privateKey.export({ type: "pkcs8", format: "pem" });
    publicPem = pair.publicKey.export({ type: "spki", format: "pem" });
    await atomicWrite(paths.privateKey, privatePem, 0o600);
    await atomicWrite(paths.publicKey, publicPem, 0o600);
  }

  const privateKey = createPrivateKey(privatePem);
  const publicKey = createPublicKey(publicPem);
  const derivedPublic = publicKey.export({ type: "spki", format: "der" });
  const privatePublic = createPublicKey(privateKey).export({ type: "spki", format: "der" });
  if (!derivedPublic.equals(privatePublic)) {
    throw evidenceError("Receipt signing public key does not match its private key.", "WASM_EVIDENCE_KEY_MISMATCH");
  }
  return Object.freeze({ privateKey, publicKey, keyId: sha256(derivedPublic) });
}

function unsignedReceipt(receipt) {
  if (!isPlainObject(receipt)) throw evidenceError("Execution receipt must be a JSON object.");
  const { evidence: _evidence, receiptPath: _receiptPath, ...unsigned } = receipt;
  return unsigned;
}

function signatureStatement(receipt, chain) {
  return {
    schema: SIGNATURE_PAYLOAD_SCHEMA,
    receipt: unsignedReceipt(receipt),
    chain: {
      sequence: chain.sequence,
      previousReceiptDigest: chain.previousReceiptDigest,
    },
  };
}

function decodeSignature(value) {
  if (typeof value !== "string" || value.length === 0) {
    throw evidenceError("Execution receipt signature is missing.", "WASM_EVIDENCE_TAMPERED");
  }
  const decoded = Buffer.from(value, "base64");
  if (decoded.length !== 64 || decoded.toString("base64") !== value) {
    throw evidenceError("Execution receipt signature is not canonical base64.", "WASM_EVIDENCE_TAMPERED");
  }
  return decoded;
}

function asPublicKey(input) {
  return input?.type === "public" ? input : createPublicKey(input);
}

export function verifyExecutionReceipt(receipt, publicKeyInput) {
  const evidence = receipt?.evidence;
  if (
    !isPlainObject(evidence) ||
    evidence.schema !== EVIDENCE_SCHEMA ||
    evidence.algorithm !== ALGORITHM ||
    !Number.isSafeInteger(evidence.sequence) ||
    evidence.sequence < 1 ||
    !(evidence.previousReceiptDigest === null || DIGEST.test(evidence.previousReceiptDigest)) ||
    !DIGEST.test(evidence.receiptDigest ?? "") ||
    !DIGEST.test(evidence.keyId ?? "")
  ) {
    throw evidenceError("Execution receipt evidence metadata is invalid.", "WASM_EVIDENCE_TAMPERED");
  }

  let publicKey;
  try {
    publicKey = asPublicKey(publicKeyInput);
  } catch {
    throw evidenceError("Execution receipt public key is invalid.", "WASM_EVIDENCE_KEY_INVALID");
  }
  const keyId = sha256(publicKey.export({ type: "spki", format: "der" }));
  if (keyId !== evidence.keyId) {
    throw evidenceError("Execution receipt key identity does not match.", "WASM_EVIDENCE_TAMPERED");
  }

  const serialized = canonicalJson(signatureStatement(receipt, evidence));
  if (sha256(serialized) !== evidence.receiptDigest) {
    throw evidenceError("Execution receipt digest verification failed.", "WASM_EVIDENCE_TAMPERED");
  }
  if (!verify(null, Buffer.from(serialized), publicKey, decodeSignature(evidence.signature))) {
    throw evidenceError("Execution receipt signature verification failed.", "WASM_EVIDENCE_TAMPERED");
  }
  return Object.freeze({
    ok: true,
    receiptId: receipt.receiptId,
    receiptDigest: evidence.receiptDigest,
    sequence: evidence.sequence,
    previousReceiptDigest: evidence.previousReceiptDigest,
    keyId,
  });
}

async function acquireLock(paths, { retries = 200, retryMs = 25 } = {}) {
  await secureDirectory(paths.evidenceRoot);
  for (let attempt = 0; attempt <= retries; attempt += 1) {
    try {
      const handle = await open(paths.lock, "wx", 0o600);
      await handle.writeFile(`${process.pid}\n`, "utf8");
      return async () => {
        await handle.close().catch(() => {});
        await rm(paths.lock, { force: true }).catch(() => {});
      };
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
      if (attempt === retries) {
        throw evidenceError("Timed out waiting for the receipt evidence lock.", "WASM_EVIDENCE_LOCK_TIMEOUT");
      }
      await delay(retryMs);
    }
  }
  throw evidenceError("Receipt evidence lock was not acquired.", "WASM_EVIDENCE_LOCK_TIMEOUT");
}

async function signedReceipts(paths) {
  let names;
  try {
    names = await readdir(paths.receipts);
  } catch (error) {
    if (error.code === "ENOENT") return [];
    throw error;
  }
  const receipts = [];
  for (const name of names.filter((item) => item.endsWith(".json")).sort()) {
    const receipt = await readJson(path.join(paths.receipts, name));
    if (receipt?.evidence?.schema === EVIDENCE_SCHEMA) receipts.push({ name, receipt });
  }
  return receipts;
}

export function verifyReceiptEvidenceSet({ head, entries, publicKey: publicKeyInput }) {
  if (!Array.isArray(entries)) {
    throw evidenceError("Execution receipt evidence entries must be an array.", "WASM_EVIDENCE_TAMPERED");
  }
  let publicKey;
  try {
    publicKey = asPublicKey(publicKeyInput);
  } catch {
    throw evidenceError("Execution receipt public key is invalid.", "WASM_EVIDENCE_KEY_INVALID");
  }
  const expectedKeyId = sha256(publicKey.export({ type: "spki", format: "der" }));
  if (!head) {
    if (entries.length !== 0) {
      throw evidenceError("Signed receipts exist without a chain head.", "WASM_EVIDENCE_TAMPERED");
    }
    return Object.freeze({ ok: true, length: 0, head: null, keyId: null, receipts: [] });
  }
  if (
    head.schema !== CHAIN_HEAD_SCHEMA ||
    !Number.isSafeInteger(head.sequence) ||
    head.sequence < 1 ||
    !DIGEST.test(head.receiptDigest ?? "") ||
    typeof head.receiptId !== "string" ||
    !DIGEST.test(head.keyId ?? "")
  ) {
    throw evidenceError("Receipt chain head is invalid.", "WASM_EVIDENCE_TAMPERED");
  }

  const byDigest = new Map();
  for (const entry of entries) {
    const validation = verifyExecutionReceipt(entry.receipt, publicKey);
    if (byDigest.has(validation.receiptDigest)) {
      throw evidenceError("Receipt chain contains a duplicate digest.", "WASM_EVIDENCE_TAMPERED");
    }
    byDigest.set(validation.receiptDigest, entry);
  }

  const chain = [];
  let digest = head.receiptDigest;
  let expectedSequence = head.sequence;
  while (digest !== null) {
    const entry = byDigest.get(digest);
    if (!entry) throw evidenceError("Receipt chain link is missing.", "WASM_EVIDENCE_TAMPERED");
    const { receipt } = entry;
    if (receipt.evidence.sequence !== expectedSequence) {
      throw evidenceError("Receipt chain sequence is not contiguous.", "WASM_EVIDENCE_TAMPERED");
    }
    chain.push(Object.freeze({
      receiptId: receipt.receiptId,
      receiptDigest: digest,
      sequence: expectedSequence,
      filename: entry.name,
      schema: receipt.schema,
      invocationId: receipt.invocationId,
      startedAt: receipt.startedAt,
      finishedAt: receipt.finishedAt,
      durationMs: receipt.durationMs,
      artifactDigest: receipt.artifactDigest,
      engine: receipt.engine,
      engineVersion: receipt.engineVersion,
      wasi: receipt.wasi,
      isolationClass: receipt.isolationClass,
      outcome: receipt.outcome,
      exitCode: receipt.exitCode,
      reason: receipt.reason,
      outputTruncated: receipt.outputTruncated,
      policyDigest: receipt.policyDigest,
      limits: receipt.limits,
      capabilitiesGranted: receipt.capabilitiesGranted,
      containment: receipt.containment,
      previousReceiptDigest: receipt.evidence.previousReceiptDigest,
      algorithm: receipt.evidence.algorithm,
      keyId: receipt.evidence.keyId,
    }));
    byDigest.delete(digest);
    digest = receipt.evidence.previousReceiptDigest;
    expectedSequence -= 1;
  }
  if (expectedSequence !== 0 || byDigest.size !== 0 || chain.length !== head.sequence) {
    throw evidenceError("Receipt chain contains an orphan or incomplete link.", "WASM_EVIDENCE_TAMPERED");
  }
  const latest = chain[0];
  if (
    latest.receiptId !== head.receiptId ||
    latest.receiptDigest !== head.receiptDigest ||
    head.keyId !== expectedKeyId
  ) {
    throw evidenceError("Receipt chain head does not match the latest receipt.", "WASM_EVIDENCE_TAMPERED");
  }
  return Object.freeze({
    ok: true,
    length: chain.length,
    head: Object.freeze({ ...head }),
    keyId: head.keyId,
    receipts: Object.freeze(chain),
  });
}

async function verifyReceiptChainUnlocked(paths, publicKeyInput) {
  const [head, entries] = await Promise.all([
    readJson(paths.head),
    signedReceipts(paths),
  ]);
  return verifyReceiptEvidenceSet({ head, entries, publicKey: publicKeyInput });
}

export async function verifyReceiptChain({ stateRoot } = {}) {
  if (!stateRoot) throw evidenceError("A Wasm state root is required.", "WASM_EVIDENCE_STATE_ROOT_REQUIRED");
  const paths = pathsFor(stateRoot);
  const publicPem = await readKey(paths.publicKey, "public").catch((error) => {
    if (error.code === "ENOENT") return null;
    throw error;
  });
  if (!publicPem) {
    const entries = await signedReceipts(paths);
    const head = await readJson(paths.head);
    if (entries.length === 0 && !head) {
      return Object.freeze({ ok: true, length: 0, head: null, keyId: null, receipts: [] });
    }
    throw evidenceError("Receipt verification key is missing.", "WASM_EVIDENCE_KEY_INCOMPLETE");
  }
  return await verifyReceiptChainUnlocked(paths, publicPem);
}

export async function removeLatestWasmReceipt({
  stateRoot,
  receiptId,
  receiptDigest,
} = {}) {
  if (!stateRoot) {
    throw evidenceError(
      "A Wasm state root is required.",
      "WASM_EVIDENCE_STATE_ROOT_REQUIRED",
    );
  }
  if (typeof receiptId !== "string" || !receiptId.startsWith("receipt:")) {
    throw evidenceError("A valid receipt ID is required.", "INVALID_USAGE");
  }
  if (!DIGEST.test(receiptDigest ?? "")) {
    throw evidenceError("A valid receipt digest is required.", "INVALID_USAGE");
  }

  const paths = pathsFor(stateRoot);
  const publicPem = await readKey(paths.publicKey, "public").catch((error) => {
    if (error.code === "ENOENT") return null;
    throw error;
  });
  if (!publicPem) {
    throw evidenceError(
      "Receipt verification identity is unavailable.",
      "WASM_EVIDENCE_KEY_INCOMPLETE",
    );
  }

  const release = await acquireLock(paths);
  try {
    const existing = await verifyReceiptChainUnlocked(paths, publicPem);
    if (!existing.head || existing.length === 0) {
      throw evidenceError(
        "No signed execution receipt is available for deletion.",
        "WASM_EVIDENCE_NOT_FOUND",
      );
    }
    if (
      existing.head.receiptId !== receiptId ||
      existing.head.receiptDigest !== receiptDigest
    ) {
      throw evidenceError(
        "Only the latest verified receipt can be deleted; remove newer receipts first.",
        "WASM_EVIDENCE_DELETE_CONFLICT",
        {
          requestedReceiptId: receiptId,
          latestReceiptId: existing.head.receiptId,
        },
      );
    }

    const latest = existing.receipts[0];
    const previous = existing.receipts[1] ?? null;
    const receiptPath = path.join(paths.receipts, latest.filename);
    const originalHead = await readFile(paths.head, "utf8");
    let nextHead = null;
    if (previous) {
      nextHead = {
        schema: CHAIN_HEAD_SCHEMA,
        sequence: previous.sequence,
        receiptId: previous.receiptId,
        receiptDigest: previous.receiptDigest,
        keyId: existing.keyId,
        updatedAt: previous.finishedAt,
      };
      await atomicWrite(paths.head, `${JSON.stringify(nextHead, null, 2)}\n`, 0o600);
    } else {
      await rm(paths.head, { force: true });
    }

    try {
      await rm(receiptPath);
    } catch (error) {
      await atomicWrite(paths.head, originalHead, 0o600).catch(() => {});
      throw error;
    }

    const verified = await verifyReceiptChainUnlocked(paths, publicPem);
    return Object.freeze({
      removed: true,
      receiptId,
      receiptDigest,
      sequence: latest.sequence,
      chainLength: verified.length,
      head: verified.head,
    });
  } finally {
    await release();
  }
}

export async function getWasmEvidenceIdentity({ stateRoot } = {}) {
  if (!stateRoot) throw evidenceError("A Wasm state root is required.", "WASM_EVIDENCE_STATE_ROOT_REQUIRED");
  const paths = pathsFor(stateRoot);
  let privatePem;
  let publicPem;
  try {
    [privatePem, publicPem] = await Promise.all([
      readKey(paths.privateKey, "private"),
      readKey(paths.publicKey, "public"),
    ]);
  } catch (error) {
    if (error.code === "ENOENT") {
      throw evidenceError("Receipt verification identity is unavailable or incomplete.", "WASM_EVIDENCE_IDENTITY_UNAVAILABLE");
    }
    throw error;
  }

  let privateKey;
  let publicKey;
  try {
    privateKey = createPrivateKey(privatePem);
    publicKey = createPublicKey(publicPem);
  } catch {
    throw evidenceError("Receipt verification identity contains a malformed key.", "WASM_EVIDENCE_KEY_INVALID");
  }
  if (privateKey.asymmetricKeyType !== "ed25519" || publicKey.asymmetricKeyType !== "ed25519") {
    throw evidenceError("Receipt verification identity is not Ed25519.", "WASM_EVIDENCE_KEY_INVALID");
  }
  const publicDer = publicKey.export({ type: "spki", format: "der" });
  const derivedFromPrivate = createPublicKey(privateKey).export({ type: "spki", format: "der" });
  if (!publicDer.equals(derivedFromPrivate)) {
    throw evidenceError("Receipt verification identity key pair does not match.", "WASM_EVIDENCE_KEY_MISMATCH");
  }
  const keyId = sha256(publicDer);
  const chain = await verifyReceiptChain({ stateRoot });
  if (chain.length < 1 || !chain.head || chain.keyId !== keyId) {
    throw evidenceError("Receipt verification identity is not bound to a valid local chain.", "WASM_EVIDENCE_IDENTITY_UNAVAILABLE");
  }
  return Object.freeze({
    schema: VERIFICATION_IDENTITY_SCHEMA,
    keyId,
    algorithm: ALGORITHM,
    publicKeyPem: publicKey.export({ type: "spki", format: "pem" }).toString(),
  });
}

export async function persistSignedExecutionReceipt(receipt, { stateRoot } = {}) {
  if (!stateRoot) throw evidenceError("A Wasm state root is required.", "WASM_EVIDENCE_STATE_ROOT_REQUIRED");
  const paths = pathsFor(stateRoot);
  await Promise.all([
    secureDirectory(paths.root),
    secureDirectory(paths.receipts),
    secureDirectory(paths.evidenceRoot),
    secureDirectory(paths.keys),
  ]);
  const release = await acquireLock(paths);
  try {
    const keys = await loadOrCreateKeyPair(paths);
    const existing = await verifyReceiptChainUnlocked(paths, keys.publicKey);
    const chain = {
      sequence: existing.length + 1,
      previousReceiptDigest: existing.head?.receiptDigest ?? null,
    };
    const serialized = canonicalJson(signatureStatement(receipt, chain));
    const receiptDigest = sha256(serialized);
    const signedReceipt = Object.freeze({
      ...unsignedReceipt(receipt),
      evidence: Object.freeze({
        schema: EVIDENCE_SCHEMA,
        sequence: chain.sequence,
        previousReceiptDigest: chain.previousReceiptDigest,
        receiptDigest,
        algorithm: ALGORITHM,
        keyId: keys.keyId,
        signature: sign(null, Buffer.from(serialized), keys.privateKey).toString("base64"),
      }),
    });
    verifyExecutionReceipt(signedReceipt, keys.publicKey);

    const receiptPath = path.join(paths.receipts, `${signedReceipt.invocationId}.json`);
    try {
      await lstat(receiptPath);
      throw evidenceError("An execution receipt already exists for this invocation.", "WASM_EVIDENCE_DUPLICATE_INVOCATION");
    } catch (error) {
      if (error.code !== "ENOENT") throw error;
    }
    await atomicWrite(receiptPath, `${JSON.stringify(signedReceipt, null, 2)}\n`, 0o600);
    const head = {
      schema: CHAIN_HEAD_SCHEMA,
      sequence: chain.sequence,
      receiptId: signedReceipt.receiptId,
      receiptDigest,
      keyId: keys.keyId,
      updatedAt: signedReceipt.finishedAt,
    };
    try {
      await atomicWrite(paths.head, `${JSON.stringify(head, null, 2)}\n`, 0o600);
    } catch (error) {
      await rm(receiptPath, { force: true }).catch(() => {});
      throw error;
    }
    return Object.freeze({ receipt: signedReceipt, receiptPath });
  } finally {
    await release();
  }
}
