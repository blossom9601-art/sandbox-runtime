import { createHash, createPublicKey, verify } from "node:crypto";
import { lstat, open, realpath } from "node:fs/promises";
import path from "node:path";
import { TextDecoder } from "node:util";
import { SandboxError } from "./errors.js";
import {
  OciArtifactTrustReplayStore,
  verifyOciArtifactTrustEnvelope,
} from "./oci-artifact-trust.js";

export const ociArtifactPayloadSchemas = Object.freeze({
  payloadSet: "sandbox.oci-referrer-payload-set/v1",
  decision: "sandbox.verified-oci-referrer-payloads/v1",
});

const DIGEST = /^sha256:[a-f0-9]{64}$/u;
const MEDIA_TYPE = /^[A-Za-z0-9][A-Za-z0-9!#$&^_.+/-]{2,254}$/u;
const BASE64URL = /^[A-Za-z0-9_-]+={0,2}$/u;
const BASE64 = /^[A-Za-z0-9+/]+={0,2}$/u;
const SECRET_FIELD = /(?:password|passwd|private.?key|secret|token|credential|cookie|authorization)/iu;
const MAX_DOCUMENT_BYTES = 6 * 1024 * 1024;
const MAX_MANIFEST_BYTES = 128 * 1024;
const MAX_PAYLOAD_BYTES = 4 * 1024 * 1024;
const MAX_JSON_NODES = 32768;
const MAX_JSON_DEPTH = 64;
const KINDS = Object.freeze(["provenance", "sbom", "signature"]);

function fail(message, code, details = undefined) {
  throw new SandboxError(message, { code, exitCode: 3, details });
}

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function exact(value, required, optional, label) {
  if (!isObject(value)) fail(`${label} must be an object.`, "OCI_ARTIFACT_PAYLOAD_INVALID");
  const allowed = new Set([...required, ...optional]);
  for (const key of Object.keys(value)) {
    if (!allowed.has(key)) fail(`${label}.${SECRET_FIELD.test(key) ? "<secret-shaped-field>" : key} is not supported.`, "OCI_ARTIFACT_PAYLOAD_INVALID");
  }
  for (const key of required) if (!(key in value)) fail(`${label}.${key} is required.`, "OCI_ARTIFACT_PAYLOAD_INVALID");
}

function boundedJson(value, label, depth = 0, counter = { value: 0 }) {
  counter.value += 1;
  if (depth > MAX_JSON_DEPTH || counter.value > MAX_JSON_NODES) fail(`${label} exceeds JSON bounds.`, "OCI_ARTIFACT_PAYLOAD_BOUNDS_EXCEEDED");
  if (Array.isArray(value)) {
    for (const item of value) boundedJson(item, label, depth + 1, counter);
  } else if (isObject(value)) {
    for (const [key, item] of Object.entries(value)) {
      if (SECRET_FIELD.test(key)) fail(`${label} contains a secret-shaped field.`, "OCI_ARTIFACT_PAYLOAD_SECRET_REJECTED");
      boundedJson(item, label, depth + 1, counter);
    }
  } else if (typeof value === "string" && value.length > MAX_PAYLOAD_BYTES) {
    fail(`${label} contains an oversized string.`, "OCI_ARTIFACT_PAYLOAD_BOUNDS_EXCEEDED");
  }
}

function sha256(bytes) {
  return `sha256:${createHash("sha256").update(bytes).digest("hex")}`;
}

function decodeBase64(value, label, maximum, encoding = "base64url") {
  if (typeof value !== "string" || value.length < 2 || value.length > Math.ceil(maximum * 4 / 3) + 4 ||
      !(encoding === "base64" ? BASE64 : BASE64URL).test(value)) {
    fail(`${label} is not bounded ${encoding}.`, "OCI_ARTIFACT_PAYLOAD_BOUNDS_EXCEEDED");
  }
  const bytes = Buffer.from(value, encoding);
  if (bytes.length < 2 || bytes.length > maximum) fail(`${label} has an invalid decoded size.`, "OCI_ARTIFACT_PAYLOAD_BOUNDS_EXCEEDED");
  return bytes;
}

function parseJsonBytes(bytes, label) {
  let text;
  try { text = new TextDecoder("utf-8", { fatal: true }).decode(bytes); } catch { fail(`${label} is not UTF-8.`, "OCI_ARTIFACT_PAYLOAD_INVALID"); }
  let value;
  try { value = JSON.parse(text); } catch { fail(`${label} is not JSON.`, "OCI_ARTIFACT_PAYLOAD_INVALID"); }
  boundedJson(value, label);
  return value;
}

function descriptor(value, label) {
  exact(value, ["mediaType", "digest", "size"], [], label);
  if (!MEDIA_TYPE.test(value.mediaType ?? "") || !DIGEST.test(value.digest ?? "") ||
      !Number.isSafeInteger(value.size) || value.size < 1 || value.size > MAX_PAYLOAD_BYTES) {
    fail(`${label} is invalid.`, "OCI_ARTIFACT_PAYLOAD_BINDING_INVALID");
  }
  return Object.freeze({ ...value });
}

function normalizeManifest(bytes, referrer, subjectDigest, payload) {
  if (bytes.length !== referrer.size || sha256(bytes) !== referrer.digest) fail("OCI referrer manifest bytes do not match the signed descriptor.", "OCI_ARTIFACT_PAYLOAD_TAMPERED");
  const manifest = parseJsonBytes(bytes, `OCI ${referrer.kind} manifest`);
  exact(manifest, ["schemaVersion", "mediaType", "artifactType", "subject", "blobs"], ["annotations"], `OCI ${referrer.kind} manifest`);
  if (manifest.schemaVersion !== 2 || manifest.mediaType !== referrer.mediaType || manifest.artifactType !== referrer.artifactType ||
      !Array.isArray(manifest.blobs) || manifest.blobs.length !== 1) fail("OCI referrer manifest structure is invalid.", "OCI_ARTIFACT_PAYLOAD_BINDING_INVALID");
  const subject = descriptor(manifest.subject, "OCI referrer manifest.subject");
  const blob = descriptor(manifest.blobs[0], "OCI referrer manifest.blobs[0]");
  if (subject.digest !== subjectDigest || blob.digest !== payload.digest || blob.size !== payload.size || blob.mediaType !== payload.mediaType) {
    fail("OCI referrer manifest is not bound to the subject and payload.", "OCI_ARTIFACT_PAYLOAD_BINDING_INVALID");
  }
  if (manifest.annotations !== undefined) {
    if (!isObject(manifest.annotations) || Object.keys(manifest.annotations).length > 32 || Object.entries(manifest.annotations).some(([key, value]) =>
      typeof key !== "string" || key.length < 1 || key.length > 256 || typeof value !== "string" || value.length > 8192)) {
      fail("OCI referrer manifest annotations are invalid.", "OCI_ARTIFACT_PAYLOAD_INVALID");
    }
  }
  return manifest;
}

function verifyCosign(payloadBytes, manifest, subjectDigest, reference, publicKey) {
  const signatureValue = manifest.annotations?.["dev.cosignproject.cosign/signature"];
  const signature = decodeBase64(signatureValue, "Cosign signature", 128, "base64");
  if (signature.length !== 64 || !verify(null, payloadBytes, publicKey, signature)) fail("Cosign payload signature is invalid.", "OCI_ARTIFACT_PAYLOAD_SIGNATURE_INVALID");
  const body = parseJsonBytes(payloadBytes, "Cosign simple-signing payload");
  exact(body, ["critical", "optional"], [], "Cosign simple-signing payload");
  exact(body.critical, ["identity", "image", "type"], [], "Cosign payload.critical");
  exact(body.critical.identity, ["docker-reference"], [], "Cosign payload.critical.identity");
  exact(body.critical.image, ["docker-manifest-digest"], [], "Cosign payload.critical.image");
  if (body.critical.type !== "cosign container image signature" || body.critical.image["docker-manifest-digest"] !== subjectDigest ||
      body.critical.identity["docker-reference"] !== reference || !isObject(body.optional)) {
    fail("Cosign payload is not bound to the expected OCI subject.", "OCI_ARTIFACT_PAYLOAD_BINDING_INVALID");
  }
  return "cosign-simple-signing-v1";
}

function verifyNotation(payloadBytes, subjectDigest, publicKey, keyId) {
  const envelope = parseJsonBytes(payloadBytes, "Notation JWS envelope");
  exact(envelope, ["payload", "signatures"], [], "Notation JWS envelope");
  if (!BASE64URL.test(envelope.payload ?? "") || !Array.isArray(envelope.signatures) || envelope.signatures.length !== 1) fail("Notation JWS envelope is invalid.", "OCI_ARTIFACT_PAYLOAD_INVALID");
  const signatureEntry = envelope.signatures[0];
  exact(signatureEntry, ["protected", "signature"], [], "Notation JWS signature");
  const protectedBytes = decodeBase64(signatureEntry.protected, "Notation protected header", 4096);
  const protectedHeader = parseJsonBytes(protectedBytes, "Notation protected header");
  exact(protectedHeader, ["alg", "kid"], ["typ"], "Notation protected header");
  const signature = decodeBase64(signatureEntry.signature, "Notation signature", 128);
  if (protectedHeader.alg !== "EdDSA" || protectedHeader.kid !== keyId || signature.length !== 64 ||
      !verify(null, Buffer.from(`${signatureEntry.protected}.${envelope.payload}`), publicKey, signature)) {
    fail("Notation JWS signature is invalid.", "OCI_ARTIFACT_PAYLOAD_SIGNATURE_INVALID");
  }
  const body = parseJsonBytes(decodeBase64(envelope.payload, "Notation payload", MAX_PAYLOAD_BYTES), "Notation signature payload");
  exact(body, ["targetArtifact"], ["expiry", "authenticSigningTime"], "Notation signature payload");
  const target = descriptor(body.targetArtifact, "Notation signature payload.targetArtifact");
  if (target.digest !== subjectDigest) fail("Notation payload is not bound to the OCI subject.", "OCI_ARTIFACT_PAYLOAD_BINDING_INVALID");
  return "notation-jws-v1";
}

function verifyCycloneDx(payloadBytes, subjectDigest) {
  const body = parseJsonBytes(payloadBytes, "CycloneDX SBOM");
  const allowed = ["bomFormat", "specVersion", "serialNumber", "version", "metadata", "components", "services", "dependencies", "compositions", "vulnerabilities", "annotations", "properties", "signature"];
  exact(body, ["bomFormat", "specVersion", "serialNumber", "version", "metadata"], allowed.filter((key) => !["bomFormat", "specVersion", "serialNumber", "version", "metadata"].includes(key)), "CycloneDX SBOM");
  if (body.bomFormat !== "CycloneDX" || !["1.4", "1.5", "1.6"].includes(body.specVersion) ||
      typeof body.serialNumber !== "string" || !body.serialNumber.startsWith("urn:uuid:") || !Number.isSafeInteger(body.version) || body.version < 1 || !isObject(body.metadata)) {
    fail("CycloneDX SBOM identity is invalid.", "OCI_ARTIFACT_PAYLOAD_FORMAT_INVALID");
  }
  const properties = body.metadata.properties;
  if (!Array.isArray(properties) || !properties.some((item) => isObject(item) && item.name === "sandbox:oci-subject-digest" && item.value === subjectDigest)) {
    fail("CycloneDX SBOM lacks the exact OCI subject binding property.", "OCI_ARTIFACT_PAYLOAD_BINDING_INVALID");
  }
  return `cyclonedx-${body.specVersion}`;
}

function verifyInToto(payloadBytes, subjectDigest) {
  const body = parseJsonBytes(payloadBytes, "in-toto provenance statement");
  exact(body, ["_type", "subject", "predicateType", "predicate"], [], "in-toto provenance statement");
  if (body._type !== "https://in-toto.io/Statement/v1" || !Array.isArray(body.subject) || body.subject.length < 1 || body.subject.length > 64 ||
      typeof body.predicateType !== "string" || !body.predicateType.startsWith("https://slsa.dev/provenance/") || !isObject(body.predicate)) {
    fail("in-toto provenance statement is invalid.", "OCI_ARTIFACT_PAYLOAD_FORMAT_INVALID");
  }
  if (!body.subject.some((item) => isObject(item) && isObject(item.digest) && item.digest.sha256 === subjectDigest.slice(7))) {
    fail("in-toto provenance is not bound to the OCI subject.", "OCI_ARTIFACT_PAYLOAD_BINDING_INVALID");
  }
  return `in-toto-${body.predicateType}`;
}

function normalizePayloadSet(value) {
  boundedJson(value, "OCI payload set");
  exact(value, ["schema", "receiptDigest", "subjectDigest", "entries"], [], "OCI payload set");
  if (value.schema !== ociArtifactPayloadSchemas.payloadSet || !DIGEST.test(value.receiptDigest ?? "") || !DIGEST.test(value.subjectDigest ?? "") ||
      !Array.isArray(value.entries) || value.entries.length !== 3) fail("OCI payload set identity is invalid.", "OCI_ARTIFACT_PAYLOAD_INVALID");
  const entries = value.entries.map((entry, index) => {
    exact(entry, ["kind", "descriptorDigest", "descriptorSize", "artifactType", "manifestBase64url", "payload"], [], `OCI payload set.entries[${index}]`);
    exact(entry.payload, ["mediaType", "digest", "size", "bodyBase64url"], [], `OCI payload set.entries[${index}].payload`);
    if (!KINDS.includes(entry.kind) || !DIGEST.test(entry.descriptorDigest ?? "") || !Number.isSafeInteger(entry.descriptorSize) || entry.descriptorSize < 1 || entry.descriptorSize > MAX_MANIFEST_BYTES ||
        !MEDIA_TYPE.test(entry.artifactType ?? "") || !MEDIA_TYPE.test(entry.payload.mediaType ?? "") || !DIGEST.test(entry.payload.digest ?? "") ||
        !Number.isSafeInteger(entry.payload.size) || entry.payload.size < 1 || entry.payload.size > MAX_PAYLOAD_BYTES) fail("OCI payload set entry is invalid.", "OCI_ARTIFACT_PAYLOAD_INVALID");
    return entry;
  });
  if (new Set(entries.map((entry) => entry.kind)).size !== 3) fail("OCI payload set must contain signature, SBOM and provenance exactly once.", "OCI_ARTIFACT_PAYLOAD_INVALID");
  return Object.freeze({ ...value, entries: Object.freeze(entries) });
}

export class OciArtifactPayloadReplayStore extends OciArtifactTrustReplayStore {}

export function verifyOciArtifactPayloadSet(payloadSetInput, {
  receipt,
  trustPolicy,
  expectedSubjectDigest,
  expectedReference,
  replayStore = null,
  now = () => new Date(),
} = {}) {
  const payloadSet = normalizePayloadSet(payloadSetInput);
  const trust = verifyOciArtifactTrustEnvelope(receipt, { trustPolicy, expectedSubjectDigest, expectedReference, replayStore, now });
  if (payloadSet.receiptDigest !== trust.receiptDigest || payloadSet.subjectDigest !== trust.subject.digest) fail("OCI payload set is not bound to the verified trust receipt.", "OCI_ARTIFACT_PAYLOAD_BINDING_INVALID");
  const keyRecord = trustPolicy?.keys?.find((item) => item.issuer === trust.verifiedSigner.issuer && item.keyId === trust.verifiedSigner.keyId);
  let publicKey;
  try { publicKey = createPublicKey(keyRecord.publicKeyPem); } catch { fail("OCI payload signer public key is unavailable.", "OCI_ARTIFACT_PAYLOAD_SIGNATURE_INVALID"); }
  const verifiedPayloads = payloadSet.entries.map((entry) => {
    const referrer = trust.verifiedReferrers.find((item) => item.kind === entry.kind);
    if (!referrer || referrer.digest !== entry.descriptorDigest || referrer.size !== entry.descriptorSize || referrer.artifactType !== entry.artifactType) fail(`OCI ${entry.kind} payload descriptor is not in the signed complete referrer set.`, "OCI_ARTIFACT_PAYLOAD_BINDING_INVALID");
    const manifestBytes = decodeBase64(entry.manifestBase64url, `OCI ${entry.kind} manifest`, MAX_MANIFEST_BYTES);
    const payloadBytes = decodeBase64(entry.payload.bodyBase64url, `OCI ${entry.kind} payload`, MAX_PAYLOAD_BYTES);
    if (payloadBytes.length !== entry.payload.size || sha256(payloadBytes) !== entry.payload.digest) fail(`OCI ${entry.kind} payload bytes were tampered.`, "OCI_ARTIFACT_PAYLOAD_TAMPERED");
    const manifest = normalizeManifest(manifestBytes, referrer, trust.subject.digest, entry.payload);
    let format;
    if (entry.kind === "signature" && entry.artifactType === "application/vnd.dev.cosign.simplesigning.v1+json") format = verifyCosign(payloadBytes, manifest, trust.subject.digest, trust.subject.reference, publicKey);
    else if (entry.kind === "signature" && entry.artifactType === "application/vnd.cncf.notary.signature") format = verifyNotation(payloadBytes, trust.subject.digest, publicKey, trust.verifiedSigner.keyId);
    else if (entry.kind === "sbom" && entry.artifactType === "application/vnd.cyclonedx+json") format = verifyCycloneDx(payloadBytes, trust.subject.digest);
    else if (entry.kind === "provenance" && entry.artifactType === "application/vnd.in-toto+json") format = verifyInToto(payloadBytes, trust.subject.digest);
    else fail(`OCI ${entry.kind} payload format is unsupported.`, "OCI_ARTIFACT_PAYLOAD_FORMAT_INVALID");
    return Object.freeze({ kind: entry.kind, format, descriptorDigest: referrer.digest, payloadDigest: entry.payload.digest, payloadSize: entry.payload.size });
  }).sort((left, right) => left.kind.localeCompare(right.kind));
  return Object.freeze({
    schema: ociArtifactPayloadSchemas.decision,
    status: "PAYLOAD_BINDINGS_VERIFIED",
    promotion: "NO_GO",
    admission: false,
    securityDowngrade: false,
    subject: trust.subject,
    receiptDigest: trust.receiptDigest,
    verifiedSigner: trust.verifiedSigner,
    verifiedPayloads: Object.freeze(verifiedPayloads),
    blockers: Object.freeze(["OCI_GRAPH_VERIFICATION_REQUIRED", "WORKLOAD_ADMISSION_REQUIRED", "SUPPORTED_HOST_ACCEPTANCE_REQUIRED"]),
  });
}

export async function readSecureOciArtifactPayloadJson(filename) {
  if (typeof filename !== "string" || !path.isAbsolute(filename) || filename.includes("\0") || filename.replaceAll("/", "\\").split("\\").includes("..")) fail("OCI payload set path must be absolute and traversal-free.", "OCI_ARTIFACT_PAYLOAD_PATH_UNSAFE");
  let before;
  try { before = await lstat(filename); } catch { fail("OCI payload set is unavailable.", "OCI_ARTIFACT_PAYLOAD_PATH_UNSAFE"); }
  if (!before.isFile() || before.isSymbolicLink() || before.size < 2 || before.size > MAX_DOCUMENT_BYTES) fail("OCI payload set must be a bounded regular non-link JSON file.", "OCI_ARTIFACT_PAYLOAD_PATH_UNSAFE");
  if (path.resolve(await realpath(filename)).toLowerCase() !== path.resolve(filename).toLowerCase()) fail("OCI payload set resolves through a link.", "OCI_ARTIFACT_PAYLOAD_PATH_UNSAFE");
  let handle;
  try {
    handle = await open(filename, "r");
    const current = await handle.stat();
    if (!current.isFile() || current.size !== before.size) fail("OCI payload set changed while opening.", "OCI_ARTIFACT_PAYLOAD_PATH_UNSAFE");
    const bytes = Buffer.alloc(current.size);
    const { bytesRead } = await handle.read(bytes, 0, bytes.length, 0);
    if (bytesRead !== bytes.length) fail("OCI payload set was truncated while reading.", "OCI_ARTIFACT_PAYLOAD_PATH_UNSAFE");
    const after = await handle.stat();
    if (after.size !== current.size || after.mtimeMs !== current.mtimeMs) fail("OCI payload set changed while reading.", "OCI_ARTIFACT_PAYLOAD_PATH_UNSAFE");
    return parseJsonBytes(bytes, "OCI payload set");
  } finally { await handle?.close(); }
}
