import assert from "node:assert/strict";
import { mkdtemp, readFile, rm } from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  CgroupV2StatsReader,
  cgroupV2StatsContract,
  createNativeRuntime,
  createOperationContext,
  NativeRuntimeApi,
} from "../src/index.js";
import { normalizedCgroupPathContains } from "../src/native/cgroup-stats.js";

const repositoryRoot = path.resolve(
  path.dirname(fileURLToPath(import.meta.url)),
  "..",
);

function linuxFixture({ membership = "0::/sandbox/workload-4242\n", files = {} } = {}) {
  const directory = "/sys/fs/cgroup/sandbox/workload-4242";
  const processStat = (startTime = "9999") =>
    `4242 (worker (api) main) R ${[
      ...Array.from({ length: 18 }, (_, index) => String(index + 4)),
      startTime,
    ].join(" ")}\n`;
  const content = new Map([
    ["/proc/4242/cgroup", membership],
    ["/proc/4242/stat", processStat()],
    ["/proc/self/cgroup", "0::/sandbox/sandshim-worker\n"],
    [`${directory}/cpu.stat`, [
      "usage_usec 1000",
      "user_usec 600",
      "system_usec 400",
      "core_sched.force_idle_usec 0",
      "nr_periods 20",
      "nr_throttled 3",
      "throttled_usec 70",
    ].join("\n") + "\n"],
    [`${directory}/memory.current`, "4096\n"],
    [`${directory}/memory.max`, "max\n"],
    [`${directory}/memory.events`, [
      "low 1",
      "high 2",
      "max 3",
      "oom 4",
      "oom_kill 5",
      "oom_group_kill 6",
    ].join("\n") + "\n"],
    [`${directory}/pids.current`, "7\n"],
    [`${directory}/pids.max`, "128\n"],
    [`${directory}/io.stat`, [
      "8:0 rbytes=10 wbytes=20 rios=1 wios=2 dbytes=3 dios=4",
      "8:16 rbytes=30 wbytes=40 rios=5 wios=6 dbytes=7 dios=8",
    ].join("\n") + "\n"],
    ...Object.entries(files),
  ]);
  const calls = [];
  const reader = new CgroupV2StatsReader({
    platform: "linux",
    now: () => new Date("2026-08-08T07:00:00.000Z"),
    readBounded: async (filename, maxBytes) => {
      calls.push({ filename, maxBytes });
      if (!content.has(filename)) throw Object.assign(new Error("missing"), { code: "ENOENT" });
      return content.get(filename);
    },
    resolveRealpath: async (filename) => {
      if (filename === "/sys/fs/cgroup" || filename === directory) return filename;
      throw Object.assign(new Error("missing"), { code: "ENOENT" });
    },
  });
  return { calls, content, directory, processStat, reader };
}

test("cgroup v2 stats snapshot reads only fixed kernel files from a real PID", async () => {
  const { calls, reader } = linuxFixture();
  const snapshot = await reader.snapshot(4242);
  assert.deepEqual(snapshot, {
    schema: "sandbox.native.cgroup-v2-stats/v1",
    status: "available",
    reason: null,
    containerPid: 4242,
    processStartTimeTicks: "9999",
    capturedAt: "2026-08-08T07:00:00.000Z",
    cpu: {
      usageUsec: "1000",
      userUsec: "600",
      systemUsec: "400",
      periods: "20",
      throttledPeriods: "3",
      throttledUsec: "70",
    },
    memory: {
      currentBytes: "4096",
      maxBytes: null,
      events: {
        low: "1",
        high: "2",
        max: "3",
        oom: "4",
        oomKill: "5",
        oomGroupKill: "6",
      },
    },
    pids: { current: "7", max: "128" },
    io: {
      readBytes: "40",
      writeBytes: "60",
      readOperations: "6",
      writeOperations: "8",
      discardBytes: "10",
      discardOperations: "12",
    },
  });
  assert.equal(calls[0].filename, "/proc/4242/stat");
  assert.equal(calls.some(({ filename }) => filename === "/proc/4242/cgroup"), true);
  assert.equal(calls.every(({ maxBytes }) => maxBytes === 64 * 1024), true);
  assert.equal(calls.some(({ filename }) => filename.includes("..")), false);
  assert.equal(cgroupV2StatsContract.integerEncoding, "decimal-string");
  assert.equal(cgroupV2StatsContract.nativeRuntimeApiOperation, "conditional");
  assert.equal(
    new NativeRuntimeApi().describe().implementedOperations.includes("stats"),
    false,
  );
});

test("cgroup v2 stats probe requires Linux, unified membership, and all metric controllers", async () => {
  const content = new Map([
    ["/sys/fs/cgroup/cgroup.controllers", "cpu io memory pids\n"],
    ["/proc/self/cgroup", "0::/sandbox/sandshim\n"],
  ]);
  const reader = new CgroupV2StatsReader({
    platform: "linux",
    readBounded: async (filename) => {
      if (!content.has(filename)) throw new Error("missing");
      return content.get(filename);
    },
    resolveRealpath: async (filename) => filename,
  });
  assert.deepEqual(await reader.probe(), {
    schema: "sandbox.native.cgroup-v2-stats-probe/v1",
    available: true,
    reason: null,
    controllers: ["cpu", "io", "memory", "pids"],
  });

  content.set("/sys/fs/cgroup/cgroup.controllers", "cpu memory pids\n");
  assert.deepEqual(await reader.probe(), {
    schema: "sandbox.native.cgroup-v2-stats-probe/v1",
    available: false,
    reason: "cgroup-v2-invalid",
  });
  content.delete("/sys/fs/cgroup/cgroup.controllers");
  assert.deepEqual(await reader.probe(), {
    schema: "sandbox.native.cgroup-v2-stats-probe/v1",
    available: false,
    reason: "cgroup-v2-unavailable",
  });
  const nonLinux = new CgroupV2StatsReader({ platform: "win32" });
  assert.equal((await nonLinux.probe()).reason, "platform-unsupported");
});

test("cgroup v2 stats is explicitly unavailable off Linux and rejects invalid PIDs", async () => {
  let reads = 0;
  const reader = new CgroupV2StatsReader({
    platform: "win32",
    readBounded: async () => {
      reads += 1;
      throw new Error("must not read");
    },
    now: () => new Date("2026-08-08T07:00:00.000Z"),
  });
  assert.deepEqual(await reader.snapshot(42), {
    schema: "sandbox.native.cgroup-v2-stats/v1",
    status: "unavailable",
    reason: "platform-unsupported",
    containerPid: 42,
    capturedAt: "2026-08-08T07:00:00.000Z",
  });
  assert.equal(reads, 0);
  await assert.rejects(
    reader.snapshot(0),
    (error) => error.code === "CGROUP_V2_STATS_PID_INVALID",
  );
});

test("cgroup v2 stats rejects worker-shared and escaping cgroups without metrics", async () => {
  const shared = linuxFixture({ membership: "0::/sandbox/sandshim-worker\n" });
  const sharedResult = await shared.reader.snapshot(4242);
  assert.equal(sharedResult.status, "unavailable");
  assert.equal(sharedResult.reason, "worker-shared-cgroup");
  assert.equal(shared.calls.length, 3);

  const workerDescendant = linuxFixture({ membership: "0::/sandbox\n" });
  const workerDescendantResult = await workerDescendant.reader.snapshot(4242);
  assert.equal(workerDescendantResult.status, "unavailable");
  assert.equal(workerDescendantResult.reason, "worker-shared-cgroup");
  assert.equal(workerDescendant.calls.length, 3);

  const escaped = linuxFixture({ membership: "0::/sandbox/../host\n" });
  const escapedResult = await escaped.reader.snapshot(4242);
  assert.equal(escapedResult.status, "unavailable");
  assert.equal(escapedResult.reason, "membership-invalid");
  assert.equal(escaped.calls.length, 3);
});

test("normalized cgroup containment is segment-boundary safe", () => {
  assert.equal(normalizedCgroupPathContains("/sandbox", "/sandbox"), true);
  assert.equal(
    normalizedCgroupPathContains("/sandbox", "/sandbox/sandshim-worker"),
    true,
  );
  assert.equal(
    normalizedCgroupPathContains("/sandbox/work", "/sandbox/worker"),
    false,
  );
  assert.equal(
    normalizedCgroupPathContains("/sandbox/worker", "/sandbox/work"),
    false,
  );
  assert.equal(normalizedCgroupPathContains("/", "/sandbox/worker"), true);
  assert.equal(normalizedCgroupPathContains("/sandbox/../host", "/host/a"), false);
  assert.equal(normalizedCgroupPathContains("sandbox", "/sandbox/worker"), false);
});

test("cgroup v2 stats fails the whole snapshot closed on malformed or changing data", async () => {
  const malformed = linuxFixture();
  malformed.content.set(`${malformed.directory}/memory.current`, "-1\n");
  const malformedResult = await malformed.reader.snapshot(4242);
  assert.equal(malformedResult.status, "unavailable");
  assert.equal(malformedResult.reason, "metric-invalid");
  assert.equal("memory" in malformedResult, false);

  const changing = linuxFixture();
  let membershipReads = 0;
  changing.content.set("/proc/4242/cgroup", "0::/sandbox/workload-4242\n");
  const reader = new CgroupV2StatsReader({
    platform: "linux",
    readBounded: async (filename) => {
      if (filename === "/proc/4242/cgroup" && ++membershipReads === 2) {
        return "0::/sandbox/reused-pid\n";
      }
      if (!changing.content.has(filename)) throw new Error("missing");
      return changing.content.get(filename);
    },
    resolveRealpath: async (filename) => filename,
  });
  const changingResult = await reader.snapshot(4242);
  assert.equal(changingResult.status, "unavailable");
  assert.equal(changingResult.reason, "membership-changed");

  const relationChanging = linuxFixture();
  let workerMembershipReads = 0;
  const relationReader = new CgroupV2StatsReader({
    platform: "linux",
    readBounded: async (filename) => {
      if (filename === "/proc/self/cgroup" && ++workerMembershipReads === 2) {
        return "0::/sandbox/workload-4242/reader\n";
      }
      if (!relationChanging.content.has(filename)) throw new Error("missing");
      return relationChanging.content.get(filename);
    },
    resolveRealpath: async (filename) => filename,
  });
  const relationResult = await relationReader.snapshot(4242);
  assert.equal(relationResult.status, "unavailable");
  assert.equal(relationResult.reason, "membership-changed");
  assert.equal(workerMembershipReads, 2);
});

test("cgroup v2 stats rejects fast PID reuse even when cgroup membership is unchanged", async () => {
  const fixture = linuxFixture();
  let statReads = 0;
  const reader = new CgroupV2StatsReader({
    platform: "linux",
    readBounded: async (filename) => {
      if (filename === "/proc/4242/stat") {
        statReads += 1;
        return fixture.processStat(statReads === 1 ? "9999" : "10000");
      }
      if (!fixture.content.has(filename)) throw new Error("missing");
      return fixture.content.get(filename);
    },
    resolveRealpath: async (filename) => filename,
  });
  const result = await reader.snapshot(4242);
  assert.equal(result.status, "unavailable");
  assert.equal(result.reason, "process-identity-changed");
  assert.equal("cpu" in result, false);
  assert.equal(statReads, 2);
});

test("cgroup stats source contains no caller-selected host root", async () => {
  const source = await readFile(
    path.join(repositoryRoot, "src", "native", "cgroup-stats.js"),
    "utf8",
  );
  assert.equal(source.includes('const CGROUP_ROOT = "/sys/fs/cgroup"'), true);
  assert.equal(source.includes("cgroupRoot ="), false);
  assert.equal(source.includes("procRoot ="), false);
});

test("native runtime factory leaves Stats unavailable when the cgroup reader probe fails", async (t) => {
  const root = await mkdtemp(path.join(os.tmpdir(), "sandbox-stats-factory-"));
  t.after(async () => await rm(root, { recursive: true, force: true }));
  const unavailableReader = {
    probe: async () => ({
      schema: "sandbox.native.cgroup-v2-stats-probe/v1",
      available: false,
      reason: "cgroup-v2-unavailable",
    }),
    snapshot: async () => {
      throw new Error("must not collect");
    },
  };
  const runtime = await createNativeRuntime({
    root,
    crunExecutable: path.join(root, "crun.exe"),
    cgroupStatsReader: unavailableReader,
  });
  assert.equal(runtime.statsReader, null);
  assert.equal(runtime.statsProbe.available, false);
  assert.equal(runtime.recoveryJournal, runtime.supervisor.recoveryJournal);
  assert.equal(runtime.supervisor.recoverySummary().scans, 1);
  assert.equal(runtime.api.describe().implementedOperations.includes("stats"), false);
  await assert.rejects(
    runtime.api.stats({
      context: createOperationContext({
        operationId: "op-stats-factory",
        requestId: "req-stats-factory",
        actor: { id: "stats-test", type: "service" },
      }),
      containerId: "factory-app-001",
    }),
    (error) => error.code === "NATIVE_RUNTIME_TEMPORARILY_UNAVAILABLE",
  );
});
