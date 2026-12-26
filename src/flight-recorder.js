import { createHash } from "node:crypto";
import { lstat, mkdir, open, readFile } from "node:fs/promises";
import path from "node:path";
import { SandboxError } from "./errors.js";

const EVENT_TYPES = /^[a-z][a-z0-9._-]{0,63}$/;
const WORKLOAD_ID = /^[a-z0-9](?:[a-z0-9._/-]{0,126}[a-z0-9])?$/;
const MAX_EVENT_BYTES = 64 * 1024;
const SECRET_FIELD = /(?:password|passwd|secret|token|private.?key|authorization|cookie)/i;

function isObject(value) {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function canonical(value) {
  if (Array.isArray(value)) return value.map(canonical);
  if (isObject(value)) {
    return Object.fromEntries(
      Object.keys(value).sort().map((key) => [key, canonical(value[key])]),
    );
  }
  return value;
}

function digest(value) {
  return createHash("sha256")
    .update(JSON.stringify(canonical(value)))
    .digest("hex");
}

function assertSecretSafe(value, prefix = "payload") {
  if (Array.isArray(value)) {
    value.forEach((item, index) => assertSecretSafe(item, `${prefix}[${index}]`));
    return;
  }
  if (!isObject(value)) return;
  for (const [key, item] of Object.entries(value)) {
    if (SECRET_FIELD.test(key)) {
      throw new SandboxError(`Flight Recorder rejected secret-shaped field ${prefix}.${key}.`, {
        code: "FLIGHT_RECORDER_SECRET_REJECTED",
        exitCode: 2,
      });
    }
    assertSecretSafe(item, `${prefix}.${key}`);
  }
}

async function assertNotSymlink(target) {
  try {
    if ((await lstat(target)).isSymbolicLink()) {
      throw new SandboxError("Flight Recorder path cannot be a symbolic link.", {
        code: "FLIGHT_RECORDER_PATH_UNSAFE",
        exitCode: 2,
      });
    }
  } catch (error) {
    if (error.code !== "ENOENT") throw error;
  }
}

export class FlightRecorder {
  constructor({ root, now = () => new Date() }) {
    this.root = path.resolve(root);
    this.file = path.join(this.root, "flight-recorder.jsonl");
    this.now = now;
    this.queue = Promise.resolve();
  }

  async readAndVerify() {
    await assertNotSymlink(this.root);
    await assertNotSymlink(this.file);
    let text;
    try {
      text = await readFile(this.file, "utf8");
    } catch (error) {
      if (error.code === "ENOENT") return Object.freeze({ valid: true, entries: [] });
      throw error;
    }
    const lines = text.split(/\r?\n/).filter(Boolean);
    const entries = [];
    let previousHash = null;
    for (let index = 0; index < lines.length; index += 1) {
      let entry;
      try {
        entry = JSON.parse(lines[index]);
      } catch {
        throw new SandboxError(`Flight Recorder line ${index + 1} is invalid JSON.`, {
          code: "FLIGHT_RECORDER_TAMPERED",
        });
      }
      const unsigned = { ...entry };
      delete unsigned.hash;
      if (entry.sequence !== index + 1 || entry.previousHash !== previousHash ||
          entry.hash !== digest(unsigned)) {
        throw new SandboxError(`Flight Recorder chain failed at sequence ${index + 1}.`, {
          code: "FLIGHT_RECORDER_TAMPERED",
        });
      }
      entries.push(Object.freeze(entry));
      previousHash = entry.hash;
    }
    return Object.freeze({ valid: true, entries: Object.freeze(entries) });
  }

  async append({ type, workloadId, decisionDigest, replayKey = null, payload = {} }) {
    if (!EVENT_TYPES.test(type ?? "") || !WORKLOAD_ID.test(workloadId ?? "") ||
        !/^sha256:[a-f0-9]{64}$/.test(decisionDigest ?? "") ||
        (replayKey !== null && !/^[A-Za-z0-9][A-Za-z0-9._:-]{15,127}$/.test(replayKey)) ||
        !isObject(payload)) {
      throw new SandboxError("Flight Recorder event is malformed.", {
        code: "FLIGHT_RECORDER_EVENT_INVALID",
        exitCode: 2,
      });
    }
    assertSecretSafe(payload);
    if (Buffer.byteLength(JSON.stringify(payload), "utf8") > MAX_EVENT_BYTES) {
      throw new SandboxError("Flight Recorder payload exceeds 64 KiB.", {
        code: "FLIGHT_RECORDER_EVENT_INVALID",
        exitCode: 2,
      });
    }
    const operation = this.queue.then(async () => {
      const verified = await this.readAndVerify();
      if (replayKey !== null && verified.entries.some((entry) => entry.replayKey === replayKey)) {
        throw new SandboxError("Flight Recorder rejected a replayed admission binding.", {
          code: "FLIGHT_RECORDER_REPLAYED",
          exitCode: 3,
        });
      }
      await mkdir(this.root, { recursive: true, mode: 0o700 });
      await assertNotSymlink(this.root);
      await assertNotSymlink(this.file);
      const previous = verified.entries.at(-1) ?? null;
      const unsigned = {
        schema: "sandbox.flight-recorder-entry/v1",
        sequence: verified.entries.length + 1,
        previousHash: previous?.hash ?? null,
        recordedAt: this.now().toISOString(),
        type,
        workloadId,
        decisionDigest,
        replayKey,
        payload: structuredClone(payload),
      };
      const entry = Object.freeze({ ...unsigned, hash: digest(unsigned) });
      const handle = await open(this.file, "a", 0o600);
      try {
        await handle.writeFile(`${JSON.stringify(entry)}\n`, "utf8");
        await handle.sync();
      } finally {
        await handle.close();
      }
      return entry;
    });
    this.queue = operation.catch(() => {});
    return operation;
  }
}
