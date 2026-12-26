import { spawn } from "node:child_process";
import {
  createCipheriv,
  createDecipheriv,
  createHash,
  randomBytes,
  randomUUID,
} from "node:crypto";
import {
  access,
  chmod,
  mkdir,
  mkdtemp,
  open,
  readFile,
  rename,
  rm,
  writeFile,
} from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { SandboxError } from "./errors.js";

const VAULT_SCHEMA = "sandbox.secret-vault/v1";
const SECRET_NAME = /^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$/;
const MAX_SECRET_BYTES = 64 * 1024;
const LINUX_PROVIDER = "linux-file-aes-256-gcm";
const LINUX_ALGORITHM = "AES-256-GCM";
const moduleRoot = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
);

function defaultVaultPath() {
  if (process.env.SANDBOX_VAULT_PATH) {
    return path.resolve(process.env.SANDBOX_VAULT_PATH);
  }
  if (process.platform === "win32") {
    const local =
      process.env.LOCALAPPDATA ??
      path.join(os.homedir(), "AppData", "Local");
    return path.join(local, "Stackliner", "Sandbox", "vault.json");
  }
  const config =
    process.env.XDG_CONFIG_HOME ?? path.join(os.homedir(), ".config");
  return path.join(config, "stackliner", "sandbox", "vault.json");
}

function defaultKeyPath(vaultPath) {
  return process.env.SANDBOX_VAULT_KEY_PATH
    ? path.resolve(process.env.SANDBOX_VAULT_KEY_PATH)
    : `${vaultPath}.key`;
}

async function firstExisting(paths) {
  for (const candidate of paths) {
    try {
      await access(candidate);
      return candidate;
    } catch {
      // Keep looking for the bridge in source and installed layouts.
    }
  }
  return null;
}

async function findSecretBridge() {
  const configured = process.env.SANDBOX_SECRET_BRIDGE;
  return await firstExisting([
    ...(configured ? [path.resolve(configured)] : []),
    path.join(moduleRoot, "Sandbox.SecretBridge.exe"),
    path.join(
      moduleRoot,
      "windows",
      "app",
      "bin",
      "Sandbox.SecretBridge.exe",
    ),
  ]);
}

async function runSecretBridge(operation, input) {
  if (process.platform !== "win32") {
    throw new SandboxError(
      "The current Secrets Vault provider requires Windows DPAPI.",
      { code: "SECRET_PROVIDER_UNAVAILABLE", exitCode: 3 },
    );
  }
  const bridge = await findSecretBridge();
  if (!bridge) {
    throw new SandboxError(
      "Sandbox Secret Bridge is not installed. Rebuild or repair Sandbox Runtime.",
      { code: "SECRET_PROVIDER_UNAVAILABLE", exitCode: 3 },
    );
  }
  return await new Promise((resolve, reject) => {
    const child = spawn(bridge, [operation], {
      stdio: ["pipe", "pipe", "pipe"],
      windowsHide: true,
      shell: false,
    });
    const output = [];
    const errors = [];
    let outputBytes = 0;
    let settled = false;
    const finish = (error, value) => {
      if (settled) return;
      settled = true;
      if (error) reject(error);
      else resolve(value);
    };
    child.stdout.on("data", (chunk) => {
      outputBytes += chunk.length;
      if (outputBytes <= MAX_SECRET_BYTES * 4) output.push(chunk);
    });
    child.stderr.on("data", (chunk) => errors.push(chunk));
    child.once("error", () => {
      finish(
        new SandboxError("Sandbox Secret Bridge could not be started.", {
          code: "SECRET_PROVIDER_UNAVAILABLE",
          exitCode: 3,
        }),
      );
    });
    child.once("exit", (code) => {
      if (code !== 0 || outputBytes > MAX_SECRET_BYTES * 4) {
        finish(
          new SandboxError(
            Buffer.concat(errors).toString("utf8").trim() ||
              "Sandbox Secret Bridge rejected the protected value.",
            { code: "SECRET_PROVIDER_FAILED", exitCode: 1 },
          ),
        );
        return;
      }
      finish(null, Buffer.concat(output).toString("utf8"));
    });
    child.stdin.on("error", () => {});
    child.stdin.end(input, "utf8");
  });
}

function emptyVault(provider = "windows-dpapi-current-user") {
  return {
    schema: VAULT_SCHEMA,
    provider,
    secrets: {},
  };
}

async function readVaultFile(
  vaultPath,
  provider = "windows-dpapi-current-user",
) {
  let text;
  try {
    text = await readFile(vaultPath, "utf8");
  } catch (error) {
    if (error.code === "ENOENT") return emptyVault(provider);
    throw new SandboxError("The Secrets Vault could not be read.", {
      code: "SECRET_VAULT_IO_FAILED",
      exitCode: 1,
    });
  }
  try {
    const vault = JSON.parse(text);
    if (
      vault?.schema !== VAULT_SCHEMA ||
      !vault.secrets ||
      typeof vault.secrets !== "object" ||
      Array.isArray(vault.secrets)
    ) {
      throw new Error("invalid schema");
    }
    return vault;
  } catch {
    throw new SandboxError("The Secrets Vault file is invalid.", {
      code: "SECRET_VAULT_INVALID",
      exitCode: 1,
    });
  }
}

async function loadLinuxMasterKey(keyPath) {
  await mkdir(path.dirname(keyPath), { recursive: true, mode: 0o700 });
  let encoded;
  try {
    encoded = (await readFile(keyPath, "utf8")).trim();
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
    encoded = randomBytes(32).toString("base64url");
    try {
      await writeFile(keyPath, `${encoded}\n`, {
        encoding: "utf8",
        mode: 0o600,
        flag: "wx",
      });
    } catch (writeError) {
      if (writeError.code !== "EEXIST") throw writeError;
      encoded = (await readFile(keyPath, "utf8")).trim();
    }
  }
  await chmod(keyPath, 0o600).catch(() => {});
  const key = Buffer.from(encoded, "base64url");
  if (key.length !== 32 || key.toString("base64url") !== encoded) {
    throw new SandboxError("The Linux secret master key is malformed.", {
      code: "SECRET_PROVIDER_KEY_CORRUPT",
      exitCode: 4,
    });
  }
  return key;
}

function linuxKeyId(key) {
  return `pvk_${createHash("sha256").update(key).digest("hex").slice(0, 24)}`;
}

function linuxAad(name, keyId) {
  return Buffer.from(`${VAULT_SCHEMA}\0${name}\0${keyId}`, "utf8");
}

function linuxProtector(keyPath) {
  return {
    async protect(value, name) {
      const key = await loadLinuxMasterKey(keyPath);
      const keyId = linuxKeyId(key);
      const nonce = randomBytes(12);
      const cipher = createCipheriv("aes-256-gcm", key, nonce);
      cipher.setAAD(linuxAad(name, keyId));
      const ciphertext = Buffer.concat([
        cipher.update(value, "utf8"),
        cipher.final(),
      ]);
      return Buffer.from(
        JSON.stringify({
          version: 1,
          keyId,
          nonce: nonce.toString("base64url"),
          ciphertext: ciphertext.toString("base64url"),
          tag: cipher.getAuthTag().toString("base64url"),
        }),
        "utf8",
      ).toString("base64url");
    },
    async unprotect(protectedValue, name) {
      const key = await loadLinuxMasterKey(keyPath);
      const payload = JSON.parse(
        Buffer.from(protectedValue, "base64url").toString("utf8"),
      );
      const expectedKeyId = linuxKeyId(key);
      if (
        payload.version !== 1 ||
        payload.keyId !== expectedKeyId
      ) {
        throw new Error("key identifier mismatch");
      }
      const nonce = Buffer.from(payload.nonce, "base64url");
      const tag = Buffer.from(payload.tag, "base64url");
      const ciphertext = Buffer.from(payload.ciphertext, "base64url");
      if (nonce.length !== 12 || tag.length !== 16) {
        throw new Error("invalid nonce or authentication tag");
      }
      const decipher = createDecipheriv("aes-256-gcm", key, nonce);
      decipher.setAAD(linuxAad(name, expectedKeyId));
      decipher.setAuthTag(tag);
      return Buffer.concat([
        decipher.update(ciphertext),
        decipher.final(),
      ]).toString("utf8");
    },
    async status() {
      const key = await loadLinuxMasterKey(keyPath);
      return {
        provider: LINUX_PROVIDER,
        algorithm: LINUX_ALGORITHM,
        keyId: linuxKeyId(key),
        hardwareBound: false,
        ready: true,
      };
    },
  };
}

async function writeVaultFile(vaultPath, vault) {
  const parent = path.dirname(vaultPath);
  await mkdir(parent, { recursive: true, mode: 0o700 });
  const temporary = `${vaultPath}.${randomUUID()}.tmp`;
  try {
    await writeFile(temporary, `${JSON.stringify(vault, null, 2)}\n`, {
      encoding: "utf8",
      mode: 0o600,
      flag: "wx",
    });
    await rename(temporary, vaultPath);
    await chmod(vaultPath, 0o600).catch(() => {});
  } catch (error) {
    await rm(temporary, { force: true }).catch(() => {});
    throw new SandboxError("The Secrets Vault could not be updated.", {
      code: "SECRET_VAULT_IO_FAILED",
      exitCode: 1,
    });
  }
}

async function withVaultLock(vaultPath, callback) {
  const lockPath = `${vaultPath}.lock`;
  await mkdir(path.dirname(vaultPath), { recursive: true, mode: 0o700 });
  let handle;
  for (let attempt = 0; attempt < 100; attempt += 1) {
    try {
      handle = await open(lockPath, "wx", 0o600);
      break;
    } catch (error) {
      if (error.code !== "EEXIST") throw error;
      await new Promise((resolve) => setTimeout(resolve, 50));
    }
  }
  if (!handle) {
    throw new SandboxError("The Secrets Vault is busy.", {
      code: "SECRET_VAULT_BUSY",
      exitCode: 1,
    });
  }
  try {
    return await callback();
  } finally {
    await handle.close().catch(() => {});
    await rm(lockPath, { force: true }).catch(() => {});
  }
}

function validateSecretName(name) {
  if (!SECRET_NAME.test(name)) {
    throw new SandboxError(
      "Secret name must start with a letter or number and contain only letters, numbers, dots, underscores, or dashes.",
      { code: "INVALID_SECRET_NAME", exitCode: 2 },
    );
  }
}

export class SecretVault {
  constructor({
    vaultPath = defaultVaultPath(),
    keyPath = defaultKeyPath(vaultPath),
    platform = process.platform,
    provider = null,
    protect = null,
    unprotect = null,
  } = {}) {
    this.vaultPath = path.resolve(vaultPath);
    this.keyPath = path.resolve(keyPath);
    this.platform = platform;
    this.provider =
      provider ??
      (platform === "win32"
        ? "windows-dpapi-current-user"
        : LINUX_PROVIDER);
    if (protect && unprotect) {
      this.protect = protect;
      this.unprotect = unprotect;
      this.providerStatus = async () => ({
        provider: this.provider,
        algorithm:
          this.provider === LINUX_PROVIDER ? LINUX_ALGORITHM : "DPAPI",
        keyId: null,
        hardwareBound: this.provider === "windows-dpapi-current-user",
        ready: true,
      });
    } else if (platform === "win32") {
      this.protect = (value) => runSecretBridge("protect", value);
      this.unprotect = (value) => runSecretBridge("unprotect", value);
      this.providerStatus = async () => ({
        provider: "windows-dpapi-current-user",
        algorithm: "DPAPI",
        keyId: null,
        hardwareBound: true,
        ready: true,
      });
    } else {
      const protector = linuxProtector(this.keyPath);
      this.protect = protector.protect;
      this.unprotect = protector.unprotect;
      this.providerStatus = protector.status;
    }
  }

  async status() {
    return {
      schema: VAULT_SCHEMA,
      ...(await this.providerStatus()),
    };
  }

  async list() {
    const vault = await readVaultFile(this.vaultPath, this.provider);
    return Object.entries(vault.secrets)
      .map(([name, entry]) => ({
        name,
        createdAt: entry.createdAt ?? null,
        updatedAt: entry.updatedAt ?? null,
        provider: vault.provider,
      }))
      .sort((left, right) => left.name.localeCompare(right.name));
  }

  async set(name, value) {
    validateSecretName(name);
    if (typeof value !== "string" || Buffer.byteLength(value) > MAX_SECRET_BYTES) {
      throw new SandboxError(
        `Secret values must be text no larger than ${MAX_SECRET_BYTES} bytes.`,
        { code: "INVALID_SECRET_VALUE", exitCode: 2 },
      );
    }
    const ciphertext = (await this.protect(value, name)).trim();
    if (!ciphertext) {
      throw new SandboxError("The secret provider returned no protected value.", {
        code: "SECRET_PROVIDER_FAILED",
        exitCode: 1,
      });
    }
    return await withVaultLock(this.vaultPath, async () => {
      const vault = await readVaultFile(this.vaultPath, this.provider);
      const now = new Date().toISOString();
      const existing = vault.secrets[name];
      vault.provider = this.provider;
      vault.secrets[name] = {
        ciphertext,
        createdAt: existing?.createdAt ?? now,
        updatedAt: now,
      };
      await writeVaultFile(this.vaultPath, vault);
      return {
        name,
        createdAt: vault.secrets[name].createdAt,
        updatedAt: now,
        provider: vault.provider,
      };
    });
  }

  async get(name) {
    validateSecretName(name);
    const vault = await readVaultFile(this.vaultPath, this.provider);
    const entry = vault.secrets[name];
    if (!entry?.ciphertext) {
      throw new SandboxError(`Secret "${name}" was not found.`, {
        code: "SECRET_NOT_FOUND",
        exitCode: 4,
      });
    }
    try {
      return await this.unprotect(entry.ciphertext, name);
    } catch (error) {
      throw new SandboxError(
        `Secret "${name}" failed provider authentication.`,
        {
          code: "SECRET_VAULT_AUTH_FAILED",
          exitCode: 4,
          details: { provider: this.provider },
        },
      );
    }
  }

  async remove(name) {
    validateSecretName(name);
    return await withVaultLock(this.vaultPath, async () => {
      const vault = await readVaultFile(this.vaultPath, this.provider);
      if (!vault.secrets[name]) {
        throw new SandboxError(`Secret "${name}" was not found.`, {
          code: "SECRET_NOT_FOUND",
          exitCode: 4,
        });
      }
      delete vault.secrets[name];
      await writeVaultFile(this.vaultPath, vault);
      return { removed: name };
    });
  }
}

export async function resolveSecretEnvironment(
  references,
  { vault = new SecretVault() } = {},
) {
  const result = {};
  for (const [environmentName, secretName] of Object.entries(references ?? {})) {
    const value = await vault.get(secretName);
    if (/[\0\r\n]/.test(value)) {
      throw new SandboxError(
        `Secret "${secretName}" cannot be injected as an environment variable because it contains a null byte or line break.`,
        { code: "SECRET_ENV_VALUE_INVALID", exitCode: 2 },
      );
    }
    result[environmentName] = value;
  }
  return result;
}

export async function withSecretEnvironmentFile(values, callback) {
  const directory = await mkdtemp(path.join(os.tmpdir(), "sandbox-secrets-"));
  const filename = path.join(directory, "runtime.env");
  const lines = Object.entries(values)
    .map(([name, value]) => `${name}=${value}`)
    .join("\n");
  try {
    await writeFile(filename, `${lines}\n`, {
      encoding: "utf8",
      mode: 0o600,
      flag: "wx",
    });
    await chmod(filename, 0o600).catch(() => {});
    return await callback(filename);
  } finally {
    await writeFile(filename, "", { encoding: "utf8" }).catch(() => {});
    await rm(directory, { recursive: true, force: true }).catch(() => {});
  }
}

export async function probeSecretProvider() {
  const vault = new SecretVault();
  try {
    const probeValue = `sandbox-secret-provider-${randomUUID()}`;
    const protectedValue = await vault.protect(probeValue, "__probe__");
    const restoredValue = await vault.unprotect(
      protectedValue,
      "__probe__",
    );
    const status = await vault.status();
    return {
      ok: restoredValue === probeValue,
      provider: status.provider,
      algorithm: status.algorithm,
      hardwareBound: status.hardwareBound,
      vaultPath: vault.vaultPath,
      detail:
        restoredValue === probeValue
          ? null
          : "The provider round-trip did not match.",
    };
  } catch (error) {
    return {
      ok: false,
      provider: vault.provider,
      vaultPath: vault.vaultPath,
      detail: error.message,
    };
  }
}

export const secretVaultConstants = Object.freeze({
  schema: VAULT_SCHEMA,
  maximumBytes: MAX_SECRET_BYTES,
  linuxProvider: LINUX_PROVIDER,
  linuxAlgorithm: LINUX_ALGORITHM,
});
