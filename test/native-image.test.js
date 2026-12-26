import assert from "node:assert/strict";
import { createServer } from "node:http";
import { mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { Readable } from "node:stream";
import test from "node:test";
import {
  ContentAddressableStore,
  createOperationContext,
  NativeImageMetadataStore,
  NativeImageService,
  NativeRuntimeApi,
  OciRegistryClient,
  ociMediaTypes,
  sha256Digest,
} from "../src/index.js";

function jsonBytes(value) {
  return Buffer.from(JSON.stringify(value));
}

function descriptor(bytes, mediaType, platform = null) {
  return {
    digest: sha256Digest(bytes),
    size: bytes.length,
    mediaType,
    ...(platform ? { platform } : {}),
  };
}

function imageFixture(architecture, layerText) {
  const configBytes = jsonBytes({
    architecture,
    os: "linux",
    rootfs: { type: "layers", diff_ids: [] },
  });
  const layerBytes = Buffer.from(layerText);
  const config = descriptor(configBytes, ociMediaTypes.config);
  const layer = descriptor(
    layerBytes,
    "application/vnd.oci.image.layer.v1.tar+gzip",
  );
  const manifestBytes = jsonBytes({
    schemaVersion: 2,
    mediaType: ociMediaTypes.manifest,
    config,
    layers: [layer],
  });
  return {
    config,
    configBytes,
    layer,
    layerBytes,
    manifest: descriptor(
      manifestBytes,
      ociMediaTypes.manifest,
      { os: "linux", architecture },
    ),
    manifestBytes,
  };
}

async function temporaryDirectory(t, prefix) {
  const directory = await mkdtemp(path.join(os.tmpdir(), prefix));
  t.after(async () => await rm(directory, { recursive: true, force: true }));
  return directory;
}

async function registryFixture(t, { tamperLayer = false, rejectToken = false } = {}) {
  const amd64 = imageFixture("amd64", "amd64-layer-payload");
  const arm64 = imageFixture("arm64", "arm64-layer-payload");
  const indexBytes = jsonBytes({
    schemaVersion: 2,
    mediaType: ociMediaTypes.index,
    manifests: [amd64.manifest, arm64.manifest],
  });
  const index = descriptor(indexBytes, ociMediaTypes.index);
  const manifests = new Map([
    ["latest", { bytes: indexBytes, descriptor: index }],
    [index.digest, { bytes: indexBytes, descriptor: index }],
    [amd64.manifest.digest, {
      bytes: amd64.manifestBytes,
      descriptor: amd64.manifest,
    }],
    [arm64.manifest.digest, {
      bytes: arm64.manifestBytes,
      descriptor: arm64.manifest,
    }],
  ]);
  const blobs = new Map([
    [amd64.config.digest, amd64.configBytes],
    [amd64.layer.digest, amd64.layerBytes],
    [arm64.config.digest, arm64.configBytes],
    [arm64.layer.digest, arm64.layerBytes],
  ]);
  const observations = {
    blobRequests: 0,
    ranges: [],
    tokenAuthorization: null,
  };
  let origin;
  const server = createServer((request, response) => {
    const url = new URL(request.url, origin);
    if (url.pathname === "/token") {
      observations.tokenAuthorization = request.headers.authorization ?? null;
      response.writeHead(rejectToken ? 403 : 200, {
        "content-type": "application/json",
      });
      response.end(rejectToken
        ? JSON.stringify({ error: "denied" })
        : JSON.stringify({ token: "registry-token" }));
      return;
    }
    if (request.headers.authorization !== "Bearer registry-token") {
      response.writeHead(401, {
        "www-authenticate":
          `Bearer realm="${origin}/token",service="test-registry",` +
          'scope="repository:team/demo:pull"',
      });
      response.end();
      return;
    }
    const manifestMatch = /^\/v2\/team\/demo\/manifests\/(.+)$/.exec(
      url.pathname,
    );
    if (manifestMatch) {
      const selected = manifests.get(decodeURIComponent(manifestMatch[1]));
      if (!selected) {
        response.writeHead(404).end();
        return;
      }
      response.writeHead(200, {
        "content-type": selected.descriptor.mediaType,
        "content-length": selected.bytes.length,
        "docker-content-digest": selected.descriptor.digest,
      });
      response.end(selected.bytes);
      return;
    }
    const blobMatch = /^\/v2\/team\/demo\/blobs\/(.+)$/.exec(url.pathname);
    if (blobMatch) {
      const digest = decodeURIComponent(blobMatch[1]);
      let bytes = blobs.get(digest);
      if (!bytes) {
        response.writeHead(404).end();
        return;
      }
      observations.blobRequests += 1;
      const range = request.headers.range ?? null;
      observations.ranges.push(range);
      if (tamperLayer && digest === amd64.layer.digest) {
        bytes = Buffer.from(bytes);
        bytes[0] ^= 0xff;
      }
      if (range) {
        const offset = Number(/^bytes=(\d+)-$/.exec(range)?.[1]);
        response.writeHead(206, {
          "content-range": `bytes ${offset}-${bytes.length - 1}/${bytes.length}`,
          "content-length": bytes.length - offset,
        });
        response.end(bytes.subarray(offset));
        return;
      }
      response.writeHead(200, { "content-length": bytes.length });
      response.end(bytes);
      return;
    }
    response.writeHead(404).end();
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  t.after(async () => await new Promise((resolve) => server.close(resolve)));
  const address = server.address();
  origin = `http://127.0.0.1:${address.port}`;
  return {
    amd64,
    observations,
    reference: `127.0.0.1:${address.port}/team/demo:latest`,
  };
}

function imageServices(root, options = {}) {
  const contentStore = new ContentAddressableStore({
    root,
    maxBlobBytes: 1024 * 1024,
  });
  const metadataStore = new NativeImageMetadataStore({ root });
  const registryClient = options.registry === false
    ? null
    : new OciRegistryClient({
        contentStore,
        allowInsecureLocalhost: true,
        credentialsProvider: options.credentialsProvider,
      });
  return {
    contentStore,
    metadataStore,
    registryClient,
    service: new NativeImageService({
      contentStore,
      metadataStore,
      registryClient,
    }),
  };
}

test("CAS verifies digests, resumes partial blobs, and deduplicates", async (t) => {
  const root = await temporaryDirectory(t, "sandbox-cas-");
  const store = new ContentAddressableStore({ root, maxBlobBytes: 1024 });
  const bytes = Buffer.from("resumable-content");
  const digest = sha256Digest(bytes);
  await assert.rejects(
    store.putStream(Readable.from([bytes.subarray(0, 5)]), {
      digest,
      size: bytes.length,
      offset: 0,
    }),
    (error) =>
      error.code === "CONTENT_INCOMPLETE" && error.details.resumeOffset === 5,
  );
  assert.equal(await store.partialSize(digest), 5);
  const resumed = await store.putStream(Readable.from([bytes.subarray(5)]), {
    digest,
    size: bytes.length,
    offset: 5,
  });
  assert.equal(resumed.resumedFrom, 5);
  assert.equal((await store.verify(digest)).size, bytes.length);
  const duplicate = await store.putBuffer(bytes, { digest });
  assert.equal(duplicate.deduplicated, true);

  await writeFile(store.blobPath(digest), Buffer.alloc(bytes.length, 0x7f));
  await assert.rejects(
    store.putBuffer(bytes, { digest }),
    (error) => error.code === "CONTENT_INTEGRITY_FAILED",
  );

  const expected = Buffer.from("digest-check-data");
  const wrong = Buffer.from(expected);
  wrong[0] ^= 0xff;
  await assert.rejects(
    store.putBuffer(wrong, {
      digest: sha256Digest(expected),
      size: wrong.length,
    }),
    (error) => error.code === "CONTENT_DIGEST_MISMATCH",
  );
});

test("pulls the selected OCI platform with auth, resume, and blob dedup", async (t) => {
  const fixture = await registryFixture(t);
  const root = await temporaryDirectory(t, "sandbox-registry-");
  const { contentStore, service } = imageServices(root, {
    credentialsProvider: async () => ({
      username: "registry-user",
      password: "registry-secret",
    }),
  });
  const partial = fixture.amd64.layerBytes.subarray(0, 6);
  await assert.rejects(
    contentStore.putStream(Readable.from([partial]), {
      digest: fixture.amd64.layer.digest,
      size: fixture.amd64.layer.size,
      offset: 0,
    }),
    (error) => error.code === "CONTENT_INCOMPLETE",
  );

  const image = await service.pullImage(fixture.reference, {
    platform: { os: "linux", architecture: "amd64" },
  });
  assert.equal(image.manifest.digest, fixture.amd64.manifest.digest);
  assert.equal(image.platform.architecture, "amd64");
  assert.equal(
    fixture.observations.ranges.includes(`bytes=${partial.length}-`),
    true,
  );
  assert.match(fixture.observations.tokenAuthorization, /^Basic /);
  const blobRequests = fixture.observations.blobRequests;

  const duplicate = await service.pullImage(fixture.reference, {
    platform: { os: "linux", architecture: "amd64" },
  });
  assert.equal(duplicate.manifest.digest, image.manifest.digest);
  assert.equal(fixture.observations.blobRequests, blobRequests);
  assert.equal((await service.listImages()).length, 1);

  const api = new NativeRuntimeApi({ implementation: service });
  const inspected = await api.inspectImage({
    context: createOperationContext({
      operationId: "op-image-inspect",
      requestId: "req-image-inspect",
      actor: { id: "test-controller", type: "service" },
    }),
    reference: fixture.reference,
  });
  assert.equal(inspected.manifest.digest, image.manifest.digest);

  const verification = await api.verifyImage({
    context: createOperationContext({
      operationId: "op-image-verify",
      requestId: "req-image-verify",
      actor: { id: "test-controller", type: "service" },
    }),
    reference: fixture.reference,
  });
  assert.equal(verification.verified, true);
  assert.equal(verification.manifestDigest, image.manifest.digest);
  assert.equal(verification.descriptorCount, 4);
  assert.deepEqual(
    verification.descriptors.map((item) => item.kind),
    ["index", "manifest", "config", "layers[0]"],
  );
});

test("stored OCI image verification fails closed after content corruption", async (t) => {
  const fixture = await registryFixture(t);
  const root = await temporaryDirectory(t, "sandbox-verify-corrupt-");
  const { contentStore, service } = imageServices(root, {
    credentialsProvider: async () => ({ username: "user", password: "secret" }),
  });
  const image = await service.pullImage(fixture.reference, {
    platform: { os: "linux", architecture: "amd64" },
  });
  await writeFile(
    contentStore.blobPath(image.layers[0].digest),
    Buffer.alloc(image.layers[0].size, 0x5a),
  );

  await assert.rejects(
    service.verifyImage(fixture.reference),
    (error) => error.code === "CONTENT_INTEGRITY_FAILED",
  );
});

test("fails closed on registry blob tampering", async (t) => {
  const fixture = await registryFixture(t, { tamperLayer: true });
  const root = await temporaryDirectory(t, "sandbox-tamper-");
  const { service } = imageServices(root, {
    credentialsProvider: async () => ({ username: "user", password: "secret" }),
  });
  await assert.rejects(
    service.pullImage(fixture.reference, {
      platform: { os: "linux", architecture: "amd64" },
    }),
    (error) => error.code === "CONTENT_DIGEST_MISMATCH",
  );
  assert.equal((await service.listImages()).length, 0);
});

test("registry authentication errors never expose supplied credentials", async (t) => {
  const fixture = await registryFixture(t, { rejectToken: true });
  const root = await temporaryDirectory(t, "sandbox-auth-");
  const secret = "do-not-disclose-this-password";
  const { service } = imageServices(root, {
    credentialsProvider: async () => ({ username: "private-user", password: secret }),
  });
  let failure;
  try {
    await service.pullImage(fixture.reference, {
      platform: { os: "linux", architecture: "amd64" },
    });
  } catch (error) {
    failure = error;
  }
  assert.equal(failure.code, "REGISTRY_AUTH_REJECTED");
  assert.equal(`${failure.message}${JSON.stringify(failure)}`.includes(secret), false);
});

test("exports, imports, refcounts, and verifies an OCI image layout", async (t) => {
  const fixture = await registryFixture(t);
  const sourceRoot = await temporaryDirectory(t, "sandbox-layout-source-");
  const source = imageServices(sourceRoot, {
    credentialsProvider: async () => ({ username: "user", password: "secret" }),
  });
  const pulled = await source.service.pullImage(fixture.reference, {
    platform: { os: "linux", architecture: "amd64" },
  });
  const layout = path.join(sourceRoot, "exported-layout");
  await source.service.exportLayout(pulled.references[0], layout);

  const targetRoot = await temporaryDirectory(t, "sandbox-layout-target-");
  const target = imageServices(targetRoot, { registry: false });
  const firstReference = "example.test/team/copied:first";
  const secondReference = "example.test/team/copied:second";
  const imported = await target.service.importLayout(layout, {
    reference: firstReference,
    platform: { os: "linux", architecture: "amd64" },
  });
  await target.service.importLayout(layout, {
    reference: secondReference,
    platform: { os: "linux", architecture: "amd64" },
  });
  assert.equal(imported.manifest.digest, pulled.manifest.digest);
  assert.equal((await target.service.listImages()).length, 1);

  await target.service.removeImage(firstReference);
  assert.equal(
    await target.contentStore.has(imported.layers[0].digest),
    true,
  );
  await target.service.removeImage(secondReference);
  assert.equal(
    await target.contentStore.has(imported.layers[0].digest),
    false,
  );

  const corruptRoot = await temporaryDirectory(t, "sandbox-layout-corrupt-");
  const corrupt = imageServices(corruptRoot, { registry: false });
  const layerPath = path.join(
    layout,
    "blobs",
    "sha256",
    pulled.layers[0].digest.slice("sha256:".length),
  );
  const layer = Buffer.from(await readFile(layerPath));
  layer[0] ^= 0xff;
  await writeFile(layerPath, layer);
  await assert.rejects(
    corrupt.service.importLayout(layout, {
      reference: "example.test/team/corrupt:latest",
      platform: { os: "linux", architecture: "amd64" },
    }),
    (error) => error.code === "OCI_LAYOUT_DIGEST_MISMATCH",
  );
});
