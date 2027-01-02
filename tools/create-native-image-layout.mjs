#!/usr/bin/env node

import { createHash } from "node:crypto";
import { execFile } from "node:child_process";
import {
  access,
  lstat,
  mkdir,
  readFile,
  readdir,
  stat,
  writeFile,
} from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";

const execute = promisify(execFile);

function option(args, name) {
  const index = args.indexOf(name);
  if (index === -1 || index === args.length - 1) return null;
  const value = args[index + 1];
  args.splice(index, 2);
  return value;
}

function digest(bytes) {
  return createHash("sha256").update(bytes).digest("hex");
}

function descriptor(bytes, mediaType) {
  return {
    mediaType,
    digest: `sha256:${digest(bytes)}`,
    size: bytes.length,
  };
}

async function writeBlob(layout, bytes) {
  const hex = digest(bytes);
  await writeFile(path.join(layout, "blobs", "sha256", hex), bytes, {
    flag: "wx",
    mode: 0o600,
  });
}

async function layerEntries(root, relative = "", entries = []) {
  const directory = path.join(root, relative);
  const names = await readdir(directory);
  for (const name of names.sort()) {
    const entry = relative ? path.posix.join(relative, name) : name;
    const metadata = await lstat(path.join(root, ...entry.split("/")));
    if (!metadata.isDirectory() && !metadata.isFile()) {
      throw new Error(`rootfs contains an unsupported entry: ${entry}`);
    }
    // Keep explicit directory modes, including private and empty directories.
    // An implicit parent is extracted owner-only and can prevent non-root exec.
    entries.push({ path: entry, directory: metadata.isDirectory() });
    if (metadata.isDirectory()) await layerEntries(root, entry, entries);
  }
  return entries;
}

async function main(argv) {
  const args = [...argv];
  const rootfs = option(args, "--rootfs");
  const output = option(args, "--output");
  const reference = option(args, "--reference");
  const input = option(args, "--image-argv");
  // OCI metadata only. Never evaluate or pass this array to a host process.
  const imageArgs = input == null ? ["/usr/bin/sleep", "86400"] : JSON.parse(input);
  if (!Array.isArray(imageArgs) || !imageArgs.length || imageArgs.length > 128 ||
      !imageArgs.every(s=>typeof s==="string" && !s.includes("\0") && s.isWellFormed() && Buffer.byteLength(s)<=4096) ||
      !path.posix.isAbsolute(imageArgs[0]) || path.posix.normalize(imageArgs[0])!==imageArgs[0]) {
    throw new Error("expected bounded image argv with an absolute guest program");
  }
  if (
    !rootfs || !output || !reference || args.length > 0 ||
    !path.isAbsolute(rootfs) || !path.isAbsolute(output)
  ) {
    throw new Error(
      "usage: create-native-image-layout --rootfs <absolute-directory> --output <new-absolute-directory> --reference <reference> [--image-argv <JSON-array>]",
    );
  }
  const source = await stat(rootfs);
  if (!source.isDirectory()) throw new Error("rootfs must be a directory");
  try {
    await access(output);
    throw new Error("output directory already exists");
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
  await mkdir(path.join(output, "blobs", "sha256"), {
    recursive: true,
    mode: 0o700,
  });
  const layerPath = path.join(output, ".layer.tar");
  const entries = await layerEntries(rootfs);
  if (entries.every(entry => entry.directory)) throw new Error("rootfs contains no regular files");
  // List each validated entry exactly once. End option parsing before file names,
  // and keep host account names and ambient tar options out of the image.
  await execute("/usr/bin/tar", [
    "-C", rootfs, "-cf", layerPath, "--no-recursion", "--numeric-owner",
    "--owner=0", "--group=0", "--", ...entries.map(entry => entry.path),
  ], {
    env: { PATH: "/usr/bin:/bin", LC_ALL: "C" },
    timeout: 30_000,
    maxBuffer: 1024 * 1024,
  });
  const layerBytes = await readFile(layerPath);
  const layer = descriptor(
    layerBytes,
    "application/vnd.oci.image.layer.v1.tar",
  );
  const configBytes = Buffer.from(`${JSON.stringify({
    architecture: "amd64",
    os: "linux",
    config: {
      Entrypoint: [imageArgs[0]],
      Cmd: imageArgs.slice(1),
      Env: ["PATH=/usr/bin"],
      WorkingDir: "/",
      // The native snapshot root is owner-only. The process remains confined by
      // empty capabilities, no-new-privileges, a read-only rootfs, and no network.
      User: "0:0",
    },
    rootfs: { type: "layers", diff_ids: [layer.digest] },
    history: [{ created_by: "Sandbox native image layout builder" }],
  })}\n`);
  const config = descriptor(
    configBytes,
    "application/vnd.oci.image.config.v1+json",
  );
  const manifestBytes = Buffer.from(`${JSON.stringify({
    schemaVersion: 2,
    mediaType: "application/vnd.oci.image.manifest.v1+json",
    config,
    layers: [layer],
  })}\n`);
  const manifest = descriptor(
    manifestBytes,
    "application/vnd.oci.image.manifest.v1+json",
  );
  await Promise.all([
    writeBlob(output, layerBytes),
    writeBlob(output, configBytes),
    writeBlob(output, manifestBytes),
    writeFile(
      path.join(output, "oci-layout"),
      `${JSON.stringify({ imageLayoutVersion: "1.0.0" })}\n`,
      { flag: "wx", mode: 0o600 },
    ),
    writeFile(
      path.join(output, "index.json"),
      `${JSON.stringify({
        schemaVersion: 2,
        mediaType: "application/vnd.oci.image.index.v1+json",
        manifests: [{
          ...manifest,
          platform: { os: "linux", architecture: "amd64" },
          annotations: { "org.opencontainers.image.ref.name": reference },
        }],
      })}\n`,
      { flag: "wx", mode: 0o600 },
    ),
  ]);
  process.stdout.write(`${JSON.stringify({
    schema: "sandbox.native.image-layout-build/v1",
    reference,
    output,
    manifestDigest: manifest.digest,
    layerDigest: layer.digest,
    layerBytes: layer.size,
    externalContainerEngineUsed: false,
  }, null, 2)}\n`);
}

await main(process.argv.slice(2));
