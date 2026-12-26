import { open, realpath } from "node:fs/promises";
import path from "node:path";
import { SandboxError } from "../errors.js";

const STATS_SCHEMA = "sandbox.native.cgroup-v2-stats/v1";
const PROBE_SCHEMA = "sandbox.native.cgroup-v2-stats-probe/v1";
const CGROUP_ROOT = "/sys/fs/cgroup";
const MAX_CGROUP_FILE_BYTES = 64 * 1024;
const MAX_U64 = (1n << 64n) - 1n;
const DECIMAL = /^(?:0|[1-9][0-9]*)$/;

export class CgroupV2StatsError extends SandboxError {
  constructor(message, { code = "CGROUP_V2_STATS_ERROR" } = {}) {
    super(message, { code, exitCode: 3 });
    this.name = "CgroupV2StatsError";
  }
}

class InvalidMetricError extends Error {}
class ReadLimitError extends Error {}

async function readBoundedFile(filename, maxBytes = MAX_CGROUP_FILE_BYTES) {
  const handle = await open(filename, "r");
  const chunks = [];
  let total = 0;
  try {
    while (total <= maxBytes) {
      const buffer = Buffer.allocUnsafe(Math.min(4096, maxBytes + 1 - total));
      const { bytesRead } = await handle.read(buffer, 0, buffer.length, null);
      if (bytesRead === 0) break;
      chunks.push(buffer.subarray(0, bytesRead));
      total += bytesRead;
    }
  } finally {
    await handle.close();
  }
  if (total > maxBytes) throw new ReadLimitError();
  return Buffer.concat(chunks, total).toString("utf8");
}

function unavailable(reason, containerPid, capturedAt) {
  return Object.freeze({
    schema: STATS_SCHEMA,
    status: "unavailable",
    reason,
    containerPid,
    capturedAt,
  });
}

function parseU64(value) {
  if (!DECIMAL.test(value)) throw new InvalidMetricError();
  const parsed = BigInt(value);
  if (parsed > MAX_U64) throw new InvalidMetricError();
  return parsed;
}

function decimal(value) {
  return value.toString(10);
}

function parseSingleValue(input, { allowMax = false } = {}) {
  const value = input.trim();
  if (allowMax && value === "max") return null;
  return decimal(parseU64(value));
}

function parseKeyValueFile(input, requiredKeys) {
  const values = new Map();
  for (const line of input.trim().split("\n")) {
    if (line === "") continue;
    const fields = line.trim().split(/\s+/u);
    if (
      fields.length !== 2 ||
      !/^[a-z][a-z0-9_]*(?:[.-][a-z0-9_]+)*$/u.test(fields[0])
    ) {
      throw new InvalidMetricError();
    }
    if (values.has(fields[0])) throw new InvalidMetricError();
    values.set(fields[0], decimal(parseU64(fields[1])));
  }
  for (const key of requiredKeys) {
    if (!values.has(key)) throw new InvalidMetricError();
  }
  return values;
}

function parseIoStat(input) {
  const totals = {
    readBytes: 0n,
    writeBytes: 0n,
    readOperations: 0n,
    writeOperations: 0n,
    discardBytes: 0n,
    discardOperations: 0n,
  };
  const mapping = new Map([
    ["rbytes", "readBytes"],
    ["wbytes", "writeBytes"],
    ["rios", "readOperations"],
    ["wios", "writeOperations"],
    ["dbytes", "discardBytes"],
    ["dios", "discardOperations"],
  ]);
  const devices = new Set();
  for (const line of input.trim().split("\n")) {
    if (line === "") continue;
    const fields = line.trim().split(/\s+/u);
    if (!/^(?:0|[1-9][0-9]*):(?:0|[1-9][0-9]*)$/u.test(fields[0])) {
      throw new InvalidMetricError();
    }
    const [major, minor] = fields[0].split(":");
    parseU64(major);
    parseU64(minor);
    if (devices.has(fields[0])) throw new InvalidMetricError();
    devices.add(fields[0]);
    const values = new Map();
    for (const field of fields.slice(1)) {
      const match = /^([a-z][a-z0-9_]*)=(.+)$/u.exec(field);
      if (!match || values.has(match[1])) throw new InvalidMetricError();
      values.set(match[1], parseU64(match[2]));
    }
    for (const [kernelName, outputName] of mapping) {
      if (!values.has(kernelName)) throw new InvalidMetricError();
      const next = totals[outputName] + values.get(kernelName);
      if (next > MAX_U64) throw new InvalidMetricError();
      totals[outputName] = next;
    }
  }
  return Object.fromEntries(
    Object.entries(totals).map(([name, value]) => [name, decimal(value)]),
  );
}

function unifiedCgroupPath(input) {
  const matches = [];
  for (const line of input.split("\n")) {
    if (line === "") continue;
    const fields = line.split(":");
    if (fields.length !== 3) return null;
    if (fields[0] === "0" && fields[1] === "") matches.push(fields[2]);
  }
  if (matches.length !== 1) return null;
  const raw = matches[0];
  if (
    !raw.startsWith("/") ||
    raw.includes("\0") ||
    raw.split("/").some((segment) => segment === "." || segment === "..")
  ) {
    return null;
  }
  return path.posix.normalize(raw);
}

function processStartTime(input, expectedPid) {
  const prefix = `${expectedPid} (`;
  if (!input.startsWith(prefix)) return null;
  const closingParenthesis = input.lastIndexOf(")");
  if (
    closingParenthesis < prefix.length ||
    input[closingParenthesis + 1] !== " "
  ) {
    return null;
  }
  // After comm, the first token is field 3 (state). starttime is field 22,
  // therefore token index 19 in this suffix. Using the final ')' permits
  // spaces and parentheses inside the kernel comm field.
  const fields = input.slice(closingParenthesis + 2).trim().split(/\s+/u);
  if (fields.length < 20 || !/^[A-Za-z]$/u.test(fields[0])) return null;
  try {
    return decimal(parseU64(fields[19]));
  } catch {
    return null;
  }
}

function normalizedAbsoluteCgroupPath(value) {
  if (
    typeof value !== "string" ||
    !value.startsWith("/") ||
    value.includes("\0") ||
    value.split("/").some((segment) => segment === "." || segment === "..")
  ) {
    return null;
  }
  return path.posix.normalize(value);
}

export function normalizedCgroupPathContains(parent, candidate) {
  const normalizedParent = normalizedAbsoluteCgroupPath(parent);
  const normalizedCandidate = normalizedAbsoluteCgroupPath(candidate);
  if (normalizedParent === null || normalizedCandidate === null) return false;
  return normalizedParent === "/" ||
    normalizedCandidate === normalizedParent ||
    normalizedCandidate.startsWith(`${normalizedParent}/`);
}

/**
 * Reads one fail-closed cgroup v2 snapshot. Host paths are fixed in this
 * module; callers can supply only the PID already observed from the OCI
 * runtime. This is deliberately not a NativeRuntimeApi operation yet.
 */
export class CgroupV2StatsReader {
  #platform;
  #readBounded;
  #realpath;
  #now;

  constructor({
    platform = process.platform,
    readBounded = readBoundedFile,
    resolveRealpath = realpath,
    now = () => new Date(),
  } = {}) {
    this.#platform = platform;
    this.#readBounded = readBounded;
    this.#realpath = resolveRealpath;
    this.#now = now;
  }

  async probe() {
    if (this.#platform !== "linux") {
      return Object.freeze({
        schema: PROBE_SCHEMA,
        available: false,
        reason: "platform-unsupported",
      });
    }
    try {
      const [root, controllers, membership] = await Promise.all([
        this.#realpath(CGROUP_ROOT),
        this.#readBounded(
          `${CGROUP_ROOT}/cgroup.controllers`,
          MAX_CGROUP_FILE_BYTES,
        ),
        this.#readBounded("/proc/self/cgroup", MAX_CGROUP_FILE_BYTES),
      ]);
      const controllerNames = controllers.trim() === ""
        ? []
        : controllers.trim().split(/\s+/u);
      const controllerSet = new Set(controllerNames);
      if (
        path.posix.normalize(root) !== CGROUP_ROOT ||
        unifiedCgroupPath(membership) === null ||
        !controllerNames.every((name) => /^[a-z][a-z0-9_]*$/u.test(name)) ||
        !["cpu", "io", "memory", "pids"].every((name) => controllerSet.has(name))
      ) {
        return Object.freeze({
          schema: PROBE_SCHEMA,
          available: false,
          reason: "cgroup-v2-invalid",
        });
      }
      return Object.freeze({
        schema: PROBE_SCHEMA,
        available: true,
        reason: null,
        controllers: Object.freeze(controllerNames),
      });
    } catch (error) {
      return Object.freeze({
        schema: PROBE_SCHEMA,
        available: false,
        reason: error instanceof ReadLimitError
          ? "cgroup-v2-probe-too-large"
          : "cgroup-v2-unavailable",
      });
    }
  }

  async snapshot(containerPid) {
    if (!Number.isSafeInteger(containerPid) || containerPid < 1 || containerPid > 0x7fffffff) {
      throw new CgroupV2StatsError("Container PID is invalid.", {
        code: "CGROUP_V2_STATS_PID_INVALID",
      });
    }
    const capturedAt = this.#now().toISOString();
    if (this.#platform !== "linux") {
      return unavailable("platform-unsupported", containerPid, capturedAt);
    }

    const membershipPath = `/proc/${containerPid}/cgroup`;
    const processStatPath = `/proc/${containerPid}/stat`;
    let initialStartTime;
    try {
      initialStartTime = processStartTime(
        await this.#readBounded(processStatPath, MAX_CGROUP_FILE_BYTES),
        containerPid,
      );
    } catch (error) {
      return unavailable(
        error instanceof ReadLimitError
          ? "process-identity-too-large"
          : "process-identity-unavailable",
        containerPid,
        capturedAt,
      );
    }
    if (initialStartTime === null) {
      return unavailable("process-identity-invalid", containerPid, capturedAt);
    }
    let membership;
    let workerMembership;
    try {
      [membership, workerMembership] = await Promise.all([
        this.#readBounded(membershipPath, MAX_CGROUP_FILE_BYTES),
        this.#readBounded("/proc/self/cgroup", MAX_CGROUP_FILE_BYTES),
      ]);
    } catch (error) {
      return unavailable(
        error instanceof ReadLimitError ? "membership-too-large" : "membership-unavailable",
        containerPid,
        capturedAt,
      );
    }
    const relative = unifiedCgroupPath(membership);
    const workerRelative = unifiedCgroupPath(workerMembership);
    if (relative === null || workerRelative === null) {
      return unavailable("membership-invalid", containerPid, capturedAt);
    }
    if (normalizedCgroupPathContains(relative, workerRelative)) {
      return unavailable("worker-shared-cgroup", containerPid, capturedAt);
    }

    let root;
    let directory;
    try {
      root = path.posix.normalize(await this.#realpath(CGROUP_ROOT));
      directory = path.posix.normalize(
        await this.#realpath(path.posix.join(root, relative.slice(1))),
      );
    } catch {
      return unavailable("cgroup-unavailable", containerPid, capturedAt);
    }
    if (!normalizedCgroupPathContains(root, directory) || directory === root) {
      return unavailable("cgroup-path-invalid", containerPid, capturedAt);
    }

    const filenames = [
      "cpu.stat",
      "memory.current",
      "memory.max",
      "memory.events",
      "pids.current",
      "pids.max",
      "io.stat",
    ];
    let files;
    try {
      files = await Promise.all(
        filenames.map((name) =>
          this.#readBounded(path.posix.join(directory, name), MAX_CGROUP_FILE_BYTES)),
      );
    } catch (error) {
      return unavailable(
        error instanceof ReadLimitError ? "metric-too-large" : "metric-unavailable",
        containerPid,
        capturedAt,
      );
    }

    let finalMembership;
    let finalWorkerMembership;
    try {
      [finalMembership, finalWorkerMembership] = await Promise.all([
        this.#readBounded(membershipPath, MAX_CGROUP_FILE_BYTES),
        this.#readBounded("/proc/self/cgroup", MAX_CGROUP_FILE_BYTES),
      ]);
    } catch {
      return unavailable("membership-changed", containerPid, capturedAt);
    }
    const finalRelative = unifiedCgroupPath(finalMembership);
    const finalWorkerRelative = unifiedCgroupPath(finalWorkerMembership);
    if (
      finalRelative !== relative ||
      finalWorkerRelative === null ||
      normalizedCgroupPathContains(finalRelative, finalWorkerRelative)
    ) {
      return unavailable("membership-changed", containerPid, capturedAt);
    }
    let finalStartTime;
    try {
      finalStartTime = processStartTime(
        await this.#readBounded(processStatPath, MAX_CGROUP_FILE_BYTES),
        containerPid,
      );
    } catch {
      return unavailable("process-identity-changed", containerPid, capturedAt);
    }
    if (finalStartTime === null || finalStartTime !== initialStartTime) {
      return unavailable("process-identity-changed", containerPid, capturedAt);
    }

    try {
      const cpu = parseKeyValueFile(files[0], [
        "usage_usec",
        "user_usec",
        "system_usec",
        "nr_periods",
        "nr_throttled",
        "throttled_usec",
      ]);
      const memoryEvents = parseKeyValueFile(files[3], [
        "low",
        "high",
        "max",
        "oom",
        "oom_kill",
        "oom_group_kill",
      ]);
      return Object.freeze({
        schema: STATS_SCHEMA,
        status: "available",
        reason: null,
        containerPid,
        processStartTimeTicks: initialStartTime,
        capturedAt,
        cpu: Object.freeze({
          usageUsec: cpu.get("usage_usec"),
          userUsec: cpu.get("user_usec"),
          systemUsec: cpu.get("system_usec"),
          periods: cpu.get("nr_periods"),
          throttledPeriods: cpu.get("nr_throttled"),
          throttledUsec: cpu.get("throttled_usec"),
        }),
        memory: Object.freeze({
          currentBytes: parseSingleValue(files[1]),
          maxBytes: parseSingleValue(files[2], { allowMax: true }),
          events: Object.freeze({
            low: memoryEvents.get("low"),
            high: memoryEvents.get("high"),
            max: memoryEvents.get("max"),
            oom: memoryEvents.get("oom"),
            oomKill: memoryEvents.get("oom_kill"),
            oomGroupKill: memoryEvents.get("oom_group_kill"),
          }),
        }),
        pids: Object.freeze({
          current: parseSingleValue(files[4]),
          max: parseSingleValue(files[5], { allowMax: true }),
        }),
        io: Object.freeze(parseIoStat(files[6])),
      });
    } catch (error) {
      if (error instanceof InvalidMetricError) {
        return unavailable("metric-invalid", containerPid, capturedAt);
      }
      throw error;
    }
  }
}

export const cgroupV2StatsContract = Object.freeze({
  schema: STATS_SCHEMA,
  maxFileBytes: MAX_CGROUP_FILE_BYTES,
  integerEncoding: "decimal-string",
  nativeRuntimeApiOperation: "conditional",
});
