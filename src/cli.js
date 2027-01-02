import { createHash, randomUUID } from "node:crypto";
import { readFile } from "node:fs/promises";
import {
  readSecureHostCapabilityJson,
  verifyHostCapabilityPublication,
} from "./host-capability.js";
import { SandboxError, ValidationError } from "./errors.js";
import { createOperationContext } from "./native/contracts.js";
import { SandshimRpcClient } from "./native/shim/sandshim-rpc.js";
import {
  createCommandCatalog,
  normalizeCliArguments,
  renderCommandCatalog,
  renderCompletion,
  renderTopicHelp,
} from "./command-contract.js";
import { formatBytes, renderTable } from "./cli-output.js";

import {runtimeVersion as VERSION} from "./runtime-version.js";
const COMMAND_CATALOG = createCommandCatalog(VERSION);

const HELP = `Sandbox ${VERSION}

Policy-aware local runtime for native Sandbox containers and WebAssembly workloads.

Usage:
  sandbox <noun> <action> [target] [options]
  sandbox tui [--view <name>] [--refresh-ms 5000]
  sandbox help <noun>
  sandbox commands [--json]
  sandbox completion powershell|bash|zsh

Command groups:
  ai            Run a bounded agent request from JSON on standard input
  policy        List execution profiles or validate a request
  receipt       Inspect local agent evidence and audit history
  cleanup       Reconcile interrupted agent requests without replaying them
  workload      Validate, run, inspect, and operate workloads
  compatibility Report or preview bounded source compatibility without running foreign tools
  image         Pull, list, inspect, export, import, and remove OCI images
  secret        Set, list, and remove protected secrets
  runtime       List runtime descriptors and operations
  plugin        Manage isolated local Wasm hooks (plugin --help)
  wasm          Inspect and run Wasmtime-backed WebAssembly workloads
  conformance   Check native Sandbox and Wasmtime readiness

Examples:
  sandbox workload validate sandbox.yaml
  sandbox compatibility report Dockerfile --format dockerfile --json
  sandbox compatibility preview compose.yaml --format compose --json
  sandbox compatibility preview deployment.yaml --format kubernetes --json
  sandbox compatibility preview Dockerfile --format dockerfile --json
  sandbox compatibility build-plan Dockerfile --build-context build-context --build-arguments build-arguments.json --builder-request builder-request.json --json
  sandbox compatibility import-ir compose.yaml --format compose --capabilities signed-host-capabilities.json --trust-policy host-capability-trust-policy.json --candidate-digest sha256:<digest> --json
  sandbox compatibility import-ir Dockerfile --format dockerfile --build-plan build-plan.json --build-context build-context --build-arguments build-arguments.json --oci-layout built-oci --build-receipt build-receipt.json --build-trust-policy build-trust-policy.json --capabilities signed-host-capabilities.json --trust-policy host-capability-trust-policy.json --candidate-digest sha256:<digest> --json
  sandbox compatibility equivalence Dockerfile compose.yaml --left-format dockerfile --right-format compose --json
  sandbox workload explain workload-intent.yaml --capabilities signed-host-capabilities.json --trust-policy host-capability-trust-policy.json --candidate-digest sha256:<digest>
  sandbox image pull ghcr.io/example/alpine:3.20
  sandbox run --workload-ir admitted-ir.json --name demo ghcr.io/example/alpine:3.20 -- /bin/sleep 86400
  sandbox ps --json
  sandbox wasm run ./tool.wasm --profile ai-untrusted
  sandbox wasm run ./command.wasm --wasi 0.3 -- input
  sandbox wasm version
  sandbox wasm config list
  sandbox wasm inspect ./tool.wasm
  sandbox run ./job.wasi.yaml [--plan] [--home <directory>]
  sandbox deploy ./job.wasi.yaml [--plan] [--home <stackliner-directory>]
  sandbox wasm evidence export ./evidence-handoff --json
  sandbox wasm evidence verify-bundle ./evidence-handoff --json
  sandbox wasm evidence identity --json
  sandbox wasm evidence remove-latest <receipt-id> --receipt-digest <sha256> --json
  sandbox wasm function provider probe --json
  sandbox wasm function provider apply --request C:\\secure\\apply.json --json
  sandbox wasm function ingress check --config C:\\secure\\ingress.json --json
  sandbox wasm function ingress pki preflight --request C:\\secure\\pki-transition.json --json
  sandbox wasm function ingress serve --config C:\\secure\\ingress.json --json
  sandbox workload list --output json
  sandbox doctor [--json]
  sandbox validate [sandbox.yaml] [--workload-ir <admitted-ir.json>] [--json]
  sandbox plan [sandbox.yaml] [--policy <plugin>] [--json]
  sandbox runtime list
  sandbox runtime inspect <oci|wasm>
  sandbox runtime capabilities [oci|wasm] [--native-root <directory>]
  sandbox run --workload-ir <admitted-ir.json> --name <name> <oci-image> -- <command...>
  sandbox run [sandbox.yaml] --workload-ir <admitted-ir.json> [--policy <plugin>] [--native-root <directory>] [--json]
  sandbox run --recoverable <spec> [--checkpoint 60s] [--rehearsal-interval 15m] [--recovery-target 30s] [--stackliner-home <directory>] [--plan]
  sandbox run [--oci-layout <directory>] --isolation-profile <batch-v1|container-v1> --workload-ir <admitted-ir.json> --name <name> <oci-image> -- <command...>
  sandbox explain <intent.yaml> --capabilities <signed-host-capabilities.json> --trust-policy <policy.json> --candidate-digest <sha256> [--json]
  sandbox capability verify <signed-host-capabilities.json> --trust-policy <policy.json> --intent <intent.yaml> --candidate-digest <sha256> [--json]
  sandbox executor verify <signed-executor-qualification.json> --trust-policy <policy.json> --workload-ir <admitted-ir.json> --candidate-digest <sha256> [--json]
  sandbox host-acceptance prepare --workload-ir <executor-qualified-ir.json> --candidate-version <semver> --candidate-digest <sha256> --backend linux-crun|windows-hcs --host-id <id> --host-os <os> --host-kernel <kernel> --host-arch <arch> [--json]
  sandbox host-acceptance finalize <signed-receipt.json> --trust-policy <policy.json> --plan <plan.json> [--json]
  sandbox release-acceptance prepare --candidate-version <semver> --candidate-digest <sha256> --host-id <id> --host-os <os> --host-kernel <kernel> --host-arch <arch> --mac-policy <policy> --package-name <name> --package-digest <sha256> --package-media-type <type> --sbom-name <name> --sbom-digest <sha256> --sbom-media-type <type> --provenance-name <name> --provenance-digest <sha256> --provenance-media-type <type> --baseline-digest <sha256> --backup-scope-digest <sha256> --previous-version <semver> [--json]
  sandbox release-acceptance finalize <signed-receipt.json> --trust-policy <policy.json> --plan <plan.json> [--json]
  sandbox compatibility report <Dockerfile|Containerfile> [--format dockerfile] [--json]
  sandbox compatibility preview <source> --format dockerfile|compose|kubernetes [--json]
  sandbox compatibility build-plan <Dockerfile> --build-context <absolute-directory> --build-arguments <absolute-json> --builder-request <absolute-json> [--json]
  sandbox compatibility import-ir <source> --format compose|kubernetes --capabilities <signed-host-capabilities.json> --trust-policy <policy.json> --candidate-digest <sha256> [--json]
  sandbox compatibility import-ir <Dockerfile> --format dockerfile --build-plan <execution-plan.json> --build-context <absolute-directory> --build-arguments <absolute-json> --oci-layout <absolute-oci-layout> --build-receipt <signed-build-receipt.json> --build-trust-policy <policy.json> --capabilities <signed-host-capabilities.json> --trust-policy <policy.json> --candidate-digest <sha256> [--json]
  sandbox compatibility equivalence <left-source> <right-source> --left-format dockerfile|compose|kubernetes --right-format dockerfile|compose|kubernetes [--json]
  sandbox run ./tool.wasm --profile ai-untrusted [--json]
  sandbox ps [--all] [--filter status|name|image|id|exited=value] [-q] [--json]
  sandbox events <name> [--after <sequence>] [--limit <count>] [--json]
  sandbox create --workload-ir <admitted-ir.json> --name <name> <oci-image> -- <command...>
  sandbox start|restart <name> --workload-ir <admitted-ir.json>
  sandbox wait <name> [--timeout-ms 120000]
  sandbox rm <name> [--force]
  sandbox image ls [--json]
  sandbox image rm <name> [--force] [--json]
  sandbox image trust bind-workload <signed-referrer-receipt.json> --trust-policy <policy.json> --workload-ir <admitted-ir.json> [--json]
  sandbox image trust verify-payloads <signed-referrer-receipt.json> --trust-policy <policy.json> --payload-set <payload-set.json> --subject-digest <sha256> --reference <digest-pinned-reference> [--json]
  sandbox image trust verify-transparency <signed-referrer-receipt.json> --trust-policy <policy.json> --payload-set <payload-set.json> --registry-evidence <evidence.json> --transparency-policy <policy.json> --candidate-version <semver> --subject-digest <sha256> --reference <digest-pinned-reference> [--json]

Global options:
  --output table|json      Select human or machine-readable output
  --json                   Alias for --output json

Exit codes:
  0 success
  1 operation or runtime command failed
  2 invalid command, option, or specification
  3 runtime or required dependency unavailable
  4 resource not found or state conflict
`;

function optionIndex(args, flag) {
  const index = args.indexOf(flag);
  const boundary = args.indexOf("--");
  return boundary !== -1 && index >= boundary ? -1 : index;
}

function takeFlag(args, flag) {
  const index = optionIndex(args, flag);
  if (index === -1) return false;
  args.splice(index, 1);
  return true;
}

function takeOption(args, flag) {
  const index = optionIndex(args, flag);
  if (index === -1) return undefined;
  if (index === args.length - 1 || args[index + 1] === "--") {
    throw new SandboxError(`${flag} requires a value.`, {
      code: "INVALID_USAGE",
      exitCode: 2,
    });
  }
  const value = args[index + 1];
  args.splice(index, 2);
  return value;
}

function takeOptionValue(args, flag) {
  const exact = takeOption(args, flag);
  if (exact !== undefined) return exact;
  const prefix = `${flag}=`;
  const index = args.findIndex((value, i) => value.startsWith(prefix) && (args.indexOf("--") < 0 || i < args.indexOf("--")));
  if (index === -1) return undefined;
  const value = args[index].slice(prefix.length);
  args.splice(index, 1);
  if (!value) {
    throw new SandboxError(`${flag} requires a value.`, {
      code: "INVALID_USAGE",
      exitCode: 2,
    });
  }
  return value;
}

function print(value, asJson = false) {
  if (asJson) {
    process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
    return;
  }
  if (typeof value === "string") {
    process.stdout.write(`${value}\n`);
    return;
  }
  process.stdout.write(`${JSON.stringify(value, null, 2)}\n`);
}

function printTable(headers, rows) {
  print(renderTable(headers, rows));
}

function printWasmAssessment(assessment, profile) {
  printTable(
    ["ARTIFACT", "DIGEST", "TYPE", "ENGINE", "WASI", "PROFILE", "POLICY"],
    [[
      assessment.artifact.path,
      assessment.artifact.digest,
      assessment.workloadKind,
      assessment.recommendedEngine,
      assessment.wasi.selected,
      profile,
      assessment.policy.decision,
    ]],
  );
}

function printWasmProfiles(wasmProfiles, selected = null) {
  const entries = Object.entries(wasmProfiles)
    .filter(([name]) => selected === null || name === selected);
  printTable(
    ["PROFILE", "ISOLATION", "WASI", "TIMEOUT", "MEMORY", "FUEL", "OUTPUT"],
    entries.map(([name, profile]) => [
      name,
      profile.isolationClass,
      profile.wasi,
      `${profile.timeoutMs}ms`,
      formatBytes(profile.memoryBytes),
      profile.fuel,
      formatBytes(profile.maxOutputBytes),
    ]),
  );
}

function printWasmExecution(receipt, { asJson, showReceipt = false } = {}) {
  if (asJson) {
    print(receipt, true);
    return;
  }
  if (receipt.stdout) process.stdout.write(String(receipt.stdout));
  if (receipt.stderr) process.stderr.write(String(receipt.stderr));
  if (showReceipt) {
    process.stderr.write(
      `Receipt: ${receipt.evidence?.receiptDigest ?? "unavailable"} (${receipt.receiptPath ?? "not persisted"})\n`,
    );
  }
}

function quoteForDisplay(value) {
  if (/^[a-zA-Z0-9_./:@=-]+$/.test(value)) return value;
  return JSON.stringify(value);
}

function displayStep(step) {
  return [step.command, ...step.args].map(quoteForDisplay).join(" ");
}

function ensureNoExtraArgs(args) {
  if (args.length > 0) {
    throw new SandboxError(`Unexpected arguments: ${args.join(" ")}`, {
      code: "INVALID_USAGE",
      exitCode: 2,
    });
  }
}

function nativeOperationContext(action) {
  return createOperationContext({
    actor: {
      id: "sandbox-cli",
      type: "operator",
      roles: ["native-runtime-operator"],
    },
    source: `sandbox-native-${action}`,
  });
}

async function pluginClient(args) {
  if(process.platform==='win32' && !args.length && process.env.SANDBOX_NATIVE_ROOT===undefined){
    const observer=await (await import('./local-wsl-runtime.js')).localWslObserver();
    if(observer)return observer;
  }
  return nativeClient(args);
}

async function nativeClient(args) {
  const root = takeOptionValue(args, "--native-root") ??
    process.env.SANDBOX_NATIVE_ROOT ??
    (process.platform === "win32" ? "C:\\ProgramData\\Sandbox" : "/var/lib/sandbox");
  try {
    return await SandshimRpcClient.fromRoot({ root });
  } catch (error) {
    if (error instanceof SandboxError) throw error;
    throw new SandboxError(
      "Sandbox native runtime is not running. Start sandshim-daemon and retry.",
      {
        code: "SANDBOX_NATIVE_RUNTIME_UNAVAILABLE",
        exitCode: 3,
        details: {
          root,
          causeCode: error?.code ?? "UNKNOWN",
        },
      },
    );
  }
}

function printNativeContainers(result, asJson, quiet = false) {
  if (asJson) {
    print(result, true);
    return;
  }
  const containers = result?.containers ?? [];
  if (quiet) {
    for (const container of containers) print(container.id);
    return;
  }
  if (containers.length === 0) {
    print("No Sandbox containers.");
    return;
  }
  printTable(
    ["CONTAINER ID", "IMAGE", "STATUS", "NAMES"],
    containers.map((container) => [
      container.id,
      container.image?.reference ?? "-",
      container.state,
      container.name,
    ]),
  );
}

// A short process can finish between start and the first state read.
export function nativeRunSucceeded(container, requirePid = false) {
  if (container.state === "running") return !requirePid || container.pid > 0;
  return container.state === "exited" && container.exitCode === 0 && container.failure == null;
}

async function runNativeContainer({
  client = null,
  nativeRoot,
  deploymentPolicy,
  createOnly = false,
  name,
  image,
  command,
  cpus = 1,
  memory = "128MiB",
  ports = [],
  env = {},
  volumes = [],
  workspaces = [],
  secrets = {},
  networkPolicy = null,
  security = null,
  isolationProfile,
  layoutDirectory,
  workloadIr,
  asJson,
}) {
  if (!workloadIr) {
    throw new SandboxError("Native run requires --workload-ir <admitted-ir.json>.", {
      code: "NATIVE_WORKLOAD_ADMISSION_ABSENT",
      exitCode: 2,
    });
  }
  if (isolationProfile !== undefined && !["batch-v1", "container-v1"].includes(isolationProfile)) {
    throw new SandboxError("Unsupported Linux isolation profile.", { code: "INVALID_USAGE", exitCode: 2 });
  }
  const { createNativeWorkloadAdmission, verifyAdmittedWorkloadIr } = await import("./native/workload-admission.js");
  verifyAdmittedWorkloadIr(workloadIr, { expectedSourceReference: image });
  if (workloadIr.workload.name !== name) {
    throw new SandboxError("Deployment approval belongs to a different Sandbox name.",
      { code: "NATIVE_WORKLOAD_NAME_MISMATCH", exitCode: 2 });
  }
  if (networkPolicy?.egress === "restricted" ||
      (networkPolicy?.egress === "deny" && security?.network !== "none")) {
    throw new SandboxError("The native container cannot enforce this egress policy.",
      { code: "NATIVE_EGRESS_UNSUPPORTED", exitCode: 2 });
  }
  if (deploymentPolicy !== undefined) {
    (await import("./extensions/registry.js")).evaluatePlan(deploymentPolicy,{resources:{memory}});
  }
  const runtimeClient = client ?? await nativeClient(nativeRoot===undefined?[]:["--native-root",nativeRoot]);
  if (layoutDirectory !== undefined) {
    const imported=await runtimeClient.importImage({
      context:nativeOperationContext("image-import"), layoutDirectory,
      expectedManifestDigest:workloadIr.source.digest, reference:image,
      platform:{os:"linux", architecture:"amd64"},
    });
    if (imported?.manifest?.digest !== workloadIr.source.digest)
      throw new SandboxError("The imported image is not approved for this run.",
        {code:"NATIVE_WORKLOAD_DIGEST_MISMATCH",exitCode:3});
  }
  const createRequest = {
    context: nativeOperationContext("container-create"),
    containerId: name,
    workloadAdmission: createNativeWorkloadAdmission(workloadIr, {
      nonce: `create:${randomUUID()}`,
    }),
    reference: image,
    spec: {
      name,
      image,
      command,
      ports,
      env, volumes, workspaces, secrets,
      ...(networkPolicy ? { networkPolicy } : {}),
      security: isolationProfile ? {
        ...security, isolationProfile, capDrop: ["ALL"], capAdd: [], network: "none",
        noNewPrivileges: true, readOnlyRootFilesystem: isolationProfile === "batch-v1",
      } : security ?? {
        capDrop: ["ALL"],
        network: "none",
        noNewPrivileges: true,
        readOnlyRootFilesystem: true,
        user: "0:0",
      },
      resources: { cpus, memory, ...(isolationProfile ? { pids: 64 } : {}) },
    },
  };
  if (!createOnly && isolationProfile && !ports?.length && !volumes?.length &&
      !workspaces?.length && runtimeClient.describe?.()?.implementedOperations?.includes("launchBatch")) {
    await (await import("./extensions/providers.js")).beforeNativeStart(name,nativeRoot);
    const {container} = await runtimeClient.invoke("launchBatch", {
      ...createRequest, startNonce:`start:${randomUUID()}`,
    });
    const started = nativeRunSucceeded(container, true);
    print(asJson ? {schema:"sandbox.container-run/v1",runtime:"sandbox",container,
      created:started,started} : `${name}: ${container.state} (${container.image.reference})`,asJson);
    return started ? 0 : 1;
  }
  const created = await runtimeClient.createContainer(createRequest);
  if (createOnly) {
    const container = created.container;
    const result = {schema:"sandbox.container-create/v1", runtime:"sandbox", container,
      created:container.state === "created", started:false};
    print(asJson ? result : name + ": " + container.state, asJson);
    return result.created ? 0 : 1;
  }
  await (await import("./extensions/providers.js")).beforeNativeStart(name,nativeRoot);
  const started = await runtimeClient.startContainer({
    context: nativeOperationContext("container-start"),
    containerId: name,
    workloadAdmission: createNativeWorkloadAdmission(workloadIr, {
      nonce: `start:${randomUUID()}`,
    }),
  });
  const result = Object.freeze({
    schema: "sandbox.container-run/v1",
    runtime: "sandbox",
    container: started.container,
    created: created.container.state === "created",
    started: nativeRunSucceeded(started.container),
  });
  print(asJson ? result : `${name}: ${result.container.state} (${result.container.image.reference})`, asJson);
  return result.started ? 0 : 1;
}

async function loadNativeWorkloadIr(filename) {
  if (!filename) {
    throw new SandboxError("Native execution requires --workload-ir <admitted-ir.json>.", {
      code: "NATIVE_WORKLOAD_ADMISSION_ABSENT",
      exitCode: 2,
    });
  }
  try {
    const text = (await readFile(filename, "utf8")).replace(/^\uFEFF/u, "");
    const parsed = JSON.parse(text);
    return parsed?.ir ?? parsed;
  } catch (error) {
    throw new SandboxError(`Cannot read admitted Workload IR: ${error.message}`, {
      code: "NATIVE_WORKLOAD_IR_INVALID",
      exitCode: 2,
    });
  }
}

async function verifiedHostCapabilityForIntent({
  capabilityFile,
  trustPolicyFile,
  candidateDigest,
  intent,
}) {
  const { workloadIntentDigest } = await import("./workload-intent.js");
  if (!capabilityFile || !trustPolicyFile || !/^sha256:[a-f0-9]{64}$/u.test(candidateDigest ?? "")) {
    throw new SandboxError(
      "Signed host capability verification requires --capabilities, --trust-policy, and --candidate-digest.",
      { code: "INVALID_USAGE", exitCode: 2 },
    );
  }
  const [envelope, trustPolicy] = await Promise.all([
    readSecureHostCapabilityJson(capabilityFile, "host capability publication"),
    readSecureHostCapabilityJson(trustPolicyFile, "host capability trust policy"),
  ]);
  return verifyHostCapabilityPublication(envelope, {
    trustPolicy,
    expectedIntentDigest: workloadIntentDigest(intent),
    expectedSourceDigest: intent.source.digest,
    expectedSourceReference: intent.source.reference,
    expectedCandidateDigest: candidateDigest,
  });
}

async function runNativeContainerCommand(action, args, asJson) {
  const nativePath=takeOptionValue(args,"--native-root");
  if (takeOptionValue(args,"--native-root")!==undefined) {
    throw new SandboxError("Duplicate --native-root.",{code:"INVALID_USAGE",exitCode:2});
  }
  const { containerFilter, eventQuery, readEvents, followEvents } = await import("./container-query.js");
  const { createNativeWorkloadAdmission } = await import("./native/workload-admission.js");
  const client = await nativeClient(nativePath===undefined?[]:["--native-root",nativePath]);
  const context = nativeOperationContext(`container-${action ?? "unknown"}`);
  if (action === "list") {
    const includeDeleted = takeFlag(args, "--all");
    const quiet = takeFlag(args, "--quiet") || takeFlag(args, "-q");
    const filters = [];
    for (let filter; (filter = takeOptionValue(args, "--filter") ?? takeOption(args, "-f")) !== undefined;) filters.push(filter);
    ensureNoExtraArgs(args);
    const matches = containerFilter(filters);
    const result = await client.listContainers({ context, includeDeleted });
    printNativeContainers({...result, containers:result.containers.filter(matches)}, asJson, quiet);
    return 0;
  }
  const name = args.shift();
  if (!name) {
    throw new SandboxError(`container ${action ?? ""} requires a name.`, {
      code: "INVALID_USAGE",
      exitCode: 2,
    });
  }
  if (action === "events") {
    const follow = takeFlag(args, "--follow");
    const query = eventQuery(name, takeOptionValue(args, "--after"), takeOptionValue(args, "--limit"));
    ensureNoExtraArgs(args);
    if (follow) {
      for await (const event of followEvents(client, () => nativeOperationContext("container-events"), query)) {
        const line = asJson ? JSON.stringify({containerId:name, ...event}) :
          [event.sequence,event.occurredAt,event.type,event.from ?? "",event.to].join("\t");
        if (!process.stdout.write(line + "\n")) {
          await new Promise(resolve => process.stdout.once("drain",resolve));
        }
      }
      return 0;
    }
    const page = await readEvents(client, context, query);
    if (asJson) print(page, true);
    else printTable(["SEQ","TIME","EVENT","FROM","TO"], page.events.map(event =>
      [String(event.sequence),event.occurredAt,event.type,event.from ?? "",event.to]));
    return 0;
  }
  if (action === "run" || action === "create") {
    const workloadIrFile = takeOptionValue(args, "--workload-ir");
    const deploymentPolicy = takeOptionValue(args, "--policy");
    const image = takeOptionValue(args, "--image");
    const cpus = Number(takeOptionValue(args, "--cpus") ?? "1");
    const memory = takeOptionValue(args, "--memory") ?? "128MiB";
    const delimiter = args.indexOf("--");
    const command = delimiter === -1 ? [] : args.splice(delimiter + 1);
    if (delimiter !== -1) args.splice(delimiter, 1);
    ensureNoExtraArgs(args);
    if (!image || !Number.isFinite(cpus) || cpus <= 0 || command.length === 0) {
      throw new SandboxError(
        "container run requires --image <reference> and a command after --.",
        { code: "INVALID_USAGE", exitCode: 2 },
      );
    }
    return await runNativeContainer({ client, nativeRoot:nativePath, deploymentPolicy, name, image, command, cpus, memory, asJson,
      createOnly:action === "create", workloadIr:await loadNativeWorkloadIr(workloadIrFile) });
  }
  if (action === "logs") {
    const tail = Number(takeOptionValue(args, "--tail") ?? "100");
    ensureNoExtraArgs(args);
    const result = await client.logs({ context, containerId: name, tail });
    if (asJson) print(result, true);
    else for (const entry of result.entries ?? []) print(entry.data ?? entry.message ?? "");
    return 0;
  }
  if (action === "stats") {
    ensureNoExtraArgs(args);
    print(await client.stats({ context, containerId: name }), asJson);
    return 0;
  }
  if (action === "exec") {
    if (args[0] === "--") args.shift();
    if (args.length === 0) {
      throw new SandboxError("exec requires a command after --.", {
        code: "INVALID_USAGE",
        exitCode: 2,
      });
    }
    const result = await client.exec({ context, containerId: name, command: args });
    if (asJson) print(result, true);
    else {
      if (result.stdout) process.stdout.write(result.stdout);
      if (result.stderr) process.stderr.write(result.stderr);
    }
    return Number(result.exitCode ?? 0);
  }
  if (action === "wait") {
    const timeoutMs = Number(takeOptionValue(args, "--timeout-ms") ?? "120000");
    ensureNoExtraArgs(args);
    if (!Number.isInteger(timeoutMs) || timeoutMs < 1 || timeoutMs > 86_400_000) {
      throw new SandboxError("--timeout-ms must be an integer from 1 through 86400000.", {
        code: "INVALID_USAGE",
        exitCode: 2,
      });
    }
    const deadline = Date.now() + timeoutMs;
    let record;
    do {
      record = (await client.inspectContainer({ context, containerId: name })).container;
      if (["exited", "stopped", "failed", "deleted"].includes(record.state)) break;
      await new Promise((resolve) => setTimeout(resolve, 250));
    } while (Date.now() < deadline);
    if (!["exited", "stopped", "failed", "deleted"].includes(record.state)) {
      throw new SandboxError(`Timed out waiting for ${name}.`, {
        code: "WAIT_TIMEOUT",
        exitCode: 1,
      });
    }
    if (!Number.isInteger(record.exitCode)) {
      throw new SandboxError("No exit code was recorded for this container.",
        { code: "EXIT_CODE_UNKNOWN", exitCode: 1 });
    }
    const exitCode = record.exitCode;
    print(asJson ? { runtime: "sandbox", name, state: record.state, exitCode } : String(exitCode), asJson);
    return 0;
  }
  const force = action === "remove" ? takeFlag(args, "--force") : false;
  const workloadIrFile = ["start", "restart"].includes(action)
    ? takeOptionValue(args, "--workload-ir")
    : null;
  const workloadIr = ["start", "restart"].includes(action)
    ? await loadNativeWorkloadIr(workloadIrFile) : null;
  if (workloadIr && workloadIr.workload?.name !== name) {
    throw new SandboxError("Deployment approval belongs to a different Sandbox name.",
      { code: "NATIVE_WORKLOAD_NAME_MISMATCH", exitCode: 2 });
  }
  ensureNoExtraArgs(args);
  if (["start","restart"].includes(action)) {
    await (await import("./extensions/providers.js")).beforeNativeStart(name,nativePath);
  }
  let result;
  if (action === "inspect") result = await client.inspectContainer({ context, containerId: name });
  else if (action === "start") result = await client.startContainer({
    context,
    containerId: name,
    workloadAdmission: workloadIr
      ? createNativeWorkloadAdmission(workloadIr, { nonce: `start:${randomUUID()}` })
      : null,
  });
  else if (action === "stop") result = await client.stopContainer({ context, containerId: name });
  else if (action === "restart") result = await client.restartContainer({
    context,
    containerId: name,
    workloadAdmission: workloadIr
      ? createNativeWorkloadAdmission(workloadIr, { nonce: `restart:${randomUUID()}` })
      : null,
  });
  else if (action === "remove") result = await client.deleteContainer({ context, containerId: name, force });
  else {
    throw new SandboxError(`Unknown container action "${action ?? ""}".`, {
      code: "INVALID_USAGE",
      exitCode: 2,
    });
  }
  print(asJson ? result : `${name}: ${result.container.state}`, asJson);
  return 0;
}

async function runNativeImageCommand(action, args, asJson) {
  if (action === "trust") {
    const { readSecureOciArtifactTrustJson, verifyOciArtifactTrustEnvelope } = await import("./oci-artifact-trust.js");
    const { readSecureOciArtifactPayloadJson, verifyOciArtifactPayloadSet } = await import("./oci-artifact-payload-verification.js");
    const { readSecureOciRegistryTransparencyJson, verifyOciRegistryTransparencyEvidence } = await import("./oci-registry-transparency-verification.js");
    const { OciWorkloadTrustAdmissionDurableReplayStore, readSecureOciWorkloadIrJson, verifyAndBindOciTrustToWorkloadIr } = await import("./oci-workload-trust-admission.js");
    const trustAction = args.shift();
    const receiptFile = args.shift();
    const trustPolicyFile = takeOptionValue(args, "--trust-policy");
    const workloadIrFile = takeOptionValue(args, "--workload-ir");
    const replayLedgerFile = takeOptionValue(args, "--replay-ledger");
    const payloadSetFile = takeOptionValue(args, "--payload-set");
    const registryEvidenceFile = takeOptionValue(args, "--registry-evidence");
    const transparencyPolicyFile = takeOptionValue(args, "--transparency-policy");
    const candidateVersion = takeOptionValue(args, "--candidate-version");
    const expectedSubjectDigest = takeOptionValue(args, "--subject-digest");
    const expectedReference = takeOptionValue(args, "--reference");
    ensureNoExtraArgs(args);
    if (trustAction === "bind-workload") {
      if (!receiptFile || !trustPolicyFile || !workloadIrFile || expectedSubjectDigest || expectedReference || payloadSetFile || registryEvidenceFile || transparencyPolicyFile || candidateVersion) {
        throw new SandboxError(
          "image trust bind-workload requires <signed-referrer-receipt.json> --trust-policy <policy.json> --workload-ir <admitted-ir.json> [--replay-ledger <absolute-path>].",
          { code: "INVALID_USAGE", exitCode: 2 },
        );
      }
      const [envelope, trustPolicy, workloadIr] = await Promise.all([
        readSecureOciArtifactTrustJson(receiptFile, "OCI referrer trust receipt"),
        readSecureOciArtifactTrustJson(trustPolicyFile, "OCI artifact trust policy"),
        readSecureOciWorkloadIrJson(workloadIrFile),
      ]);
      const admissionReplayStore = replayLedgerFile
        ? new OciWorkloadTrustAdmissionDurableReplayStore({ filename: replayLedgerFile })
        : null;
      const result = verifyAndBindOciTrustToWorkloadIr(envelope, {
        trustPolicy,
        workloadIr,
        admissionReplayStore,
      });
      if (asJson) print(result, true);
      else {
        print(`${result.workload.id}: OCI trust bound to Workload IR`);
        print(`Binding digest: ${result.bindingDigest}`);
        print(`Admission: false (${result.blockers.join(", ")})`);
      }
      return 0;
    }
    if (trustAction === "verify-payloads") {
      if (!receiptFile || !trustPolicyFile || !payloadSetFile || !expectedSubjectDigest || !expectedReference || workloadIrFile || replayLedgerFile || registryEvidenceFile || transparencyPolicyFile || candidateVersion) {
        throw new SandboxError(
          "image trust verify-payloads requires <signed-referrer-receipt.json> --trust-policy <policy.json> --payload-set <payload-set.json> --subject-digest <sha256> --reference <digest-pinned-reference>.",
          { code: "INVALID_USAGE", exitCode: 2 },
        );
      }
      const [receipt, trustPolicy, payloadSet] = await Promise.all([
        readSecureOciArtifactTrustJson(receiptFile, "OCI referrer trust receipt"),
        readSecureOciArtifactTrustJson(trustPolicyFile, "OCI artifact trust policy"),
        readSecureOciArtifactPayloadJson(payloadSetFile),
      ]);
      const result = verifyOciArtifactPayloadSet(payloadSet, { receipt, trustPolicy, expectedSubjectDigest, expectedReference });
      if (asJson) print(result, true);
      else {
        print(`${result.subject.reference}: signature, SBOM and provenance payload bindings verified`);
        print(`Receipt digest: ${result.receiptDigest}`);
        print("Promotion: NO_GO (graph, admission, and supported-host gates remain separate)");
      }
      return 0;
    }
    if (trustAction === "verify-transparency") {
      if (!receiptFile || !trustPolicyFile || !payloadSetFile || !registryEvidenceFile || !transparencyPolicyFile || !candidateVersion ||
          !expectedSubjectDigest || !expectedReference || workloadIrFile || replayLedgerFile) {
        throw new SandboxError(
          "image trust verify-transparency requires <signed-referrer-receipt.json> --trust-policy <policy.json> --payload-set <payload-set.json> --registry-evidence <evidence.json> --transparency-policy <policy.json> --candidate-version <semver> --subject-digest <sha256> --reference <digest-pinned-reference>.",
          { code: "INVALID_USAGE", exitCode: 2 },
        );
      }
      const [receipt, trustPolicy, payloadSet, registryEvidence, transparencyPolicy] = await Promise.all([
        readSecureOciArtifactTrustJson(receiptFile, "OCI referrer trust receipt"),
        readSecureOciArtifactTrustJson(trustPolicyFile, "OCI artifact trust policy"),
        readSecureOciArtifactPayloadJson(payloadSetFile),
        readSecureOciRegistryTransparencyJson(registryEvidenceFile, "OCI registry transparency evidence"),
        readSecureOciRegistryTransparencyJson(transparencyPolicyFile, "OCI registry transparency policy"),
      ]);
      const result = verifyOciRegistryTransparencyEvidence(registryEvidence, {
        transparencyPolicy,
        receipt,
        trustPolicy,
        payloadSet,
        expectedCandidateVersion: candidateVersion,
        expectedSubjectDigest,
        expectedReference,
      });
      if (asJson) print(result, true);
      else {
        print(`${result.subject.reference}: offline registry graph and transparency evidence verified`);
        print(`Evidence digest: ${result.evidenceDigest}`);
        print("Promotion: NO_GO (real registry, production custody, owner-operated receipt, admission and supported-host gates remain external)");
      }
      return 0;
    }
    if (trustAction !== "verify" || !receiptFile || !trustPolicyFile ||
        !expectedSubjectDigest || !expectedReference || workloadIrFile || replayLedgerFile || payloadSetFile || registryEvidenceFile || transparencyPolicyFile || candidateVersion) {
      throw new SandboxError(
        "image trust verify requires <signed-referrer-receipt.json> --trust-policy <policy.json> --subject-digest <sha256> --reference <digest-pinned-reference>.",
        { code: "INVALID_USAGE", exitCode: 2 },
      );
    }
    const [envelope, trustPolicy] = await Promise.all([
      readSecureOciArtifactTrustJson(receiptFile, "OCI referrer trust receipt"),
      readSecureOciArtifactTrustJson(trustPolicyFile, "OCI artifact trust policy"),
    ]);
    const result = verifyOciArtifactTrustEnvelope(envelope, {
      trustPolicy,
      expectedSubjectDigest,
      expectedReference,
    });
    if (asJson) print(result, true);
    else {
      print(`${result.subject.reference}: referrer trust verified`);
      print(`Signer: ${result.verifiedSigner.issuer}/${result.verifiedSigner.keyId}`);
      print(`Receipt digest: ${result.receiptDigest}`);
      print("Promotion: NO_GO (graph, admission, and supported-host gates remain separate)");
    }
    return 0;
  }
  const client = await nativeClient(args);
  const context = nativeOperationContext(`image-${action ?? "unknown"}`);
  if (action === "list") {
    ensureNoExtraArgs(args);
    const images = await client.listImages({ context });
    if (asJson) print({ schema: "sandbox.image-list/v1", runtime: "sandbox", images }, true);
    else if (images.length === 0) print("No Sandbox images.");
    else printTable(
      ["REFERENCE", "DIGEST", "OS", "ARCH"],
      images.map((image) => [
        image.references?.[0] ?? "-",
        image.manifest?.digest ?? "-",
        image.platform?.os ?? "-",
        image.platform?.architecture ?? "-",
      ]),
    );
    return 0;
  }
  const reference = args.shift();
  if (action === "import") {
    const importedReference = takeOptionValue(args, "--reference") ?? takeOptionValue(args, "--name");
    const prepareBatch = takeFlag(args, "--prepare-batch") || takeFlag(args, "--prepare-container");
    ensureNoExtraArgs(args);
    if (!reference || !importedReference) {
      throw new SandboxError(
        "image import requires <oci-layout-directory> --name <reference>.",
        { code: "INVALID_USAGE", exitCode: 2 },
      );
    }
    const result = await client.importImage({
      context,
      layoutDirectory: reference,
      reference: importedReference,
      ...(prepareBatch ? { prepareBatch: true } : {}),
      platform: { os: "linux", architecture: "amd64" },
    });
    print(asJson ? result : `${importedReference}: import complete`, asJson);
    return 0;
  }
  if (!reference) {
    throw new SandboxError(`image ${action ?? ""} requires a reference.`, {
      code: "INVALID_USAGE",
      exitCode: 2,
    });
  }
  if (action === "export") {
    const directory = args.shift();
    ensureNoExtraArgs(args);
    if (!directory) {
      throw new SandboxError("image export requires a reference and OCI layout directory.", {
        code: "INVALID_USAGE",
        exitCode: 2,
      });
    }
    const result = await client.exportImage({
      context,
      reference,
      destination: directory,
    });
    print(asJson ? result : `${reference}: exported to ${directory}`, asJson);
    return 0;
  }
  const force = action === "remove" ? takeFlag(args, "--force") : false;
  ensureNoExtraArgs(args);
  let result;
  if (action === "pull") result = await client.pullImage({
    context,
    reference,
    platform: { os: "linux", architecture: "amd64" },
  });
  else if (action === "verify") result = await client.verifyImage({ context, reference });
  else if (action === "inspect") result = await client.inspectImage({ context, reference });
  else if (action === "remove") result = await client.removeImage({ context, reference, force });
  else {
    throw new SandboxError(`Unknown image action "${action ?? ""}".`, {
      code: "INVALID_USAGE",
      exitCode: 2,
    });
  }
  print(
    asJson
      ? result
      : action === "verify"
        ? `${reference}: verified ${result.descriptorCount} OCI descriptors`
        : `${reference}: ${action} complete`,
    asJson,
  );
  return 0;
}

async function probeNativeRuntime() {
  try {
    const { probeLocalWsl } = await import('./local-wsl-runtime.js');
    const local = await probeLocalWsl();
    if (local) return local;
    const client = await nativeClient([]);
    const context = nativeOperationContext("doctor");
    const [health, version, capability] = await Promise.all([
      client.daemonHealth(),
      client.getVersion({ context }),
      client.probe({ context }),
    ]);
    const available = health.healthy === true && health.monitor?.status === "healthy";
    return Object.freeze({
      name: "sandbox",
      installed: true,
      available,
      version: version.version ?? null,
      backend: version.backend ?? null,
      capabilities: capability.capabilities ?? capability,
      health,
      reason: available ? null : health.monitor?.errorCode ?? "Sandbox native runtime is not ready.",
    });
  } catch (error) {
    return Object.freeze({
      name: "sandbox",
      installed: true,
      available: false,
      version: null,
      backend: null,
      capabilities: null,
      health: null,
      reason: error.code ?? "SANDBOX_NATIVE_RUNTIME_UNAVAILABLE",
    });
  }
}

async function doctor(asJson) {
  const { probeDefaultWindowsHcsBackendCapability } = await import("./native/index.js");
  const { probeSecretProvider } = await import("./secrets.js");
  const { probeWasmWorker } = await import("./wasm/index.js");
  const [nativeRuntime, windowsNative, wasmWorker, secretsVault] = await Promise.all([
    probeNativeRuntime(),
    probeDefaultWindowsHcsBackendCapability(),
    probeWasmWorker(),
    probeSecretProvider(),
  ]);
  const nativeBackends = [
    ...(process.platform === "win32" ? [{
        id: windowsNative.backend.id,
        displayName: "Windows HCS",
        available: windowsNative.available,
        hostEligible: windowsNative.hostEligible,
        lifecycleReady: windowsNative.lifecycleReady,
        reason: windowsNative.reason,
        blockers: windowsNative.blockers,
      }] : []),
  ];
  const report = {
    ok: wasmWorker.available || nativeRuntime.available || windowsNative.available,
    node: process.version,
    platform: `${process.platform}/${process.arch}`,
    runtimes: [nativeRuntime],
    nativeRuntime,
    windowsNative,
    nativeBackends: {
      schema: "sandbox.native.backend-readiness/v1",
      backends: nativeBackends,
    },
    wasmWorker,
    secretsVault,
    conformance: {
      nativeRuntime: nativeRuntime.available,
      windowsHcs: windowsNative.available,
      wasm: wasmWorker.available,
    },
  };

  if (asJson) {
    print(report, true);
    return report.ok ? 0 : 3;
  }

  print(`Node.js: ${report.node} (${report.platform})`);
  print(
    `sandbox containers: ${nativeRuntime.available ? "ready" : "unavailable"}` +
      (nativeRuntime.version ? ` - ${nativeRuntime.version}` : "") +
      (nativeRuntime.reason ? ` - ${nativeRuntime.reason}` : ""),
  );
  if (process.platform === "win32") {
    print(
      `windows native (HCS): ${windowsNative.available ? "ready" : "unavailable"}` +
        (windowsNative.reason ? ` - ${windowsNative.reason}` : ""),
    );
  }
  print(
    `wasm: ${wasmWorker.available ? "ready" : "unavailable"}` +
      (wasmWorker.engineVersion ? ` - Wasmtime ${wasmWorker.engineVersion}` : "") +
      (wasmWorker.reason ? ` - ${wasmWorker.reason}` : ""),
  );
  print(
    `secrets vault: ${secretsVault.ok ? "ready" : "unavailable"}` +
      (secretsVault.detail ? ` - ${secretsVault.detail}` : ""),
  );
  if (!report.ok) {
    print("Start the Sandbox native runtime or build the Wasmtime worker.");
  }
  return report.ok ? 0 : 3;
}

async function readStandardInput({ binary = false, maximumBytes = 64 * 1024, label = "Secret input", code = "INVALID_SECRET_VALUE" } = {}) {
  const chunks = [];
  let bytes = 0;
  for await (const chunk of process.stdin) {
    const buffer = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    bytes += buffer.length;
    if (bytes > maximumBytes) {
      throw new SandboxError(
        `${label} cannot exceed ${maximumBytes} bytes.`,
        { code, exitCode: 2 },
      );
    }
    chunks.push(buffer);
  }
  const result = Buffer.concat(chunks);
  return binary ? result : result.toString("utf8");
}

async function runCommand(command, argv) {
  const args = [...argv];
  const asJson = takeFlag(args, "--json");

  if (command === "commands") {
    ensureNoExtraArgs(args);
    print(asJson ? COMMAND_CATALOG : renderCommandCatalog(COMMAND_CATALOG), asJson);
    return 0;
  }

  if (command === "completion") {
    const shell = args.shift();
    ensureNoExtraArgs(args);
    const completion = renderCompletion(COMMAND_CATALOG, shell);
    if (!completion) {
      throw new SandboxError(
        "completion requires one of: powershell, bash, zsh.",
        { code: "INVALID_USAGE", exitCode: 2 },
      );
    }
    process.stdout.write(completion);
    return 0;
  }

  if (command === "compatibility") {
    const { loadCompatibilitySourceReport } = await import("./compatibility-source-report.js");
    const { loadComposeWorkloadIrPreview } = await import("./compose-workload-ir-preview.js");
    const { loadDockerfileWorkloadIrPreview } = await import("./dockerfile-workload-ir-preview.js");
    const { loadKubernetesWorkloadIrPreview } = await import("./kubernetes-workload-ir-preview.js");
    const { verifyMultiSourceWorkloadEquivalence } = await import("./multi-source-workload-equivalence.js");
    const { compileImportedSourceWorkloadIr, importSourceWorkloadIntent } = await import("./source-workload-ir-import.js");
    const { readSecureDockerfileOciBuildJson } = await import("./dockerfile-oci-build-equivalence.js");
    const { createDockerfileOciBuildExecutionPlan } = await import("./dockerfile-oci-build-plan.js");
    const action = args.shift();
    const filename = args.shift();
    if (action === "build-plan") {
      const buildContext = takeOptionValue(args, "--build-context");
      const buildArgumentsSource = takeOptionValue(args, "--build-arguments");
      const builderRequestFile = takeOptionValue(args, "--builder-request");
      ensureNoExtraArgs(args);
      if (!filename || !buildContext || !buildArgumentsSource || !builderRequestFile) {
        throw new SandboxError(
          "compatibility build-plan requires a Dockerfile, --build-context, --build-arguments, and --builder-request.",
          { code: "INVALID_USAGE", exitCode: 2 },
        );
      }
      const builderRequest = await readSecureDockerfileOciBuildJson(builderRequestFile, "Dockerfile OCI builder request");
      const plan = await createDockerfileOciBuildExecutionPlan({
        dockerfileSource: filename,
        buildContext,
        buildArgumentsSource,
        builderRequest,
      });
      if (asJson) print(plan, true);
      else {
        print(`Status: ${plan.status}`);
        print(`Decision: ${plan.decision}`);
        print(`Plan digest: ${plan.planDigest}`);
        print(`Builder: ${plan.builder.id} ${plan.builder.version}`);
        print(`OCI destination: ${plan.output.ociLayoutPath}`);
        print("Build, signing, publication, admission, and runtime: not performed");
      }
      return 0;
    }
    if (action === "import-ir") {
      const format = takeOptionValue(args, "--format");
      const capabilityFile = takeOptionValue(args, "--capabilities");
      const trustPolicyFile = takeOptionValue(args, "--trust-policy");
      const candidateDigest = takeOptionValue(args, "--candidate-digest");
      const ociLayout = takeOptionValue(args, "--oci-layout");
      const buildPlanFile = takeOptionValue(args, "--build-plan");
      const buildContext = takeOptionValue(args, "--build-context");
      const buildArgumentsSource = takeOptionValue(args, "--build-arguments");
      const buildReceiptFile = takeOptionValue(args, "--build-receipt");
      const buildTrustPolicyFile = takeOptionValue(args, "--build-trust-policy");
      ensureNoExtraArgs(args);
      if (!filename || !format) {
        throw new SandboxError(
          "compatibility import-ir requires a source and --format compose|dockerfile|kubernetes.",
          { code: "INVALID_USAGE", exitCode: 2 },
        );
      }
      let dockerfileBuild = null;
      if (format === "dockerfile") {
        if (!buildPlanFile || !buildContext || !buildArgumentsSource || !ociLayout || !buildReceiptFile || !buildTrustPolicyFile) {
          throw new SandboxError(
            "Dockerfile import-ir requires --build-plan, --build-context, --build-arguments, --oci-layout, --build-receipt, and --build-trust-policy.",
            { code: "INVALID_USAGE", exitCode: 2 },
          );
        }
        const [buildPlan, buildReceipt, buildTrustPolicy] = await Promise.all([
          readSecureDockerfileOciBuildJson(buildPlanFile, "Dockerfile OCI build execution plan"),
          readSecureDockerfileOciBuildJson(buildReceiptFile, "Dockerfile OCI build receipt"),
          readSecureDockerfileOciBuildJson(buildTrustPolicyFile, "Dockerfile OCI build trust policy"),
        ]);
        dockerfileBuild = { buildPlan, buildContext, buildArgumentsSource, ociLayout, buildReceipt, trustPolicy: buildTrustPolicy };
      } else if (buildPlanFile || buildContext || buildArgumentsSource || ociLayout || buildReceiptFile || buildTrustPolicyFile) {
        throw new SandboxError(
          "OCI build equivalence options are valid only with --format dockerfile.",
          { code: "INVALID_USAGE", exitCode: 2 },
        );
      }
      const imported = await importSourceWorkloadIntent(filename, { format, dockerfileBuild });
      const capabilityVerification = await verifiedHostCapabilityForIntent({
        capabilityFile,
        trustPolicyFile,
        candidateDigest,
        intent: imported.intent,
      });
      const result = compileImportedSourceWorkloadIr(imported, { capabilityVerification });
      if (asJson) print(result, true);
      else {
        print(`Source: ${result.format} ${filename}`);
        print(`Import digest: ${result.importDigest}`);
        print(`Decision: ${result.ir.decision.status}`);
        print(`Selected backend: ${result.ir.decision.selectedBackend ?? "none"}`);
        print(`IR digest: ${result.ir.irDigest}`);
        if (result.buildEquivalenceDigest) print(`Built OCI equivalence: ${result.buildEquivalenceDigest}`);
        print("Build/pull/runtime/network execution: not performed; supplied OCI blobs were verified offline");
      }
      return result.admitted ? 0 : 3;
    }
    if (action === "equivalence") {
      const rightSource = args.shift();
      const leftFormat = takeOptionValue(args, "--left-format");
      const rightFormat = takeOptionValue(args, "--right-format");
      ensureNoExtraArgs(args);
      if (!filename || !rightSource || !leftFormat || !rightFormat) {
        throw new SandboxError(
          "compatibility equivalence requires two sources plus --left-format and --right-format.",
          { code: "INVALID_USAGE", exitCode: 2 },
        );
      }
      const receipt = await verifyMultiSourceWorkloadEquivalence({
        leftSource: filename,
        leftFormat,
        rightSource,
        rightFormat,
      });
      if (asJson) print(receipt, true);
      else {
        print(`Status: ${receipt.status}`);
        print(`Equivalent preview semantics: ${receipt.equivalent ? "yes" : "no"}`);
        print(`Receipt digest: ${receipt.receiptDigest}`);
        print(`Differences: ${receipt.comparison.differences.length}`);
        print("Build/pull/runtime/network/admission: not performed");
      }
      return receipt.equivalent ? 0 : 1;
    }
    const format = takeOptionValue(args, "--format") ?? (action === "preview" ? "compose" : "dockerfile");
    ensureNoExtraArgs(args);
    if (action === "preview" && filename && ["dockerfile", "compose", "kubernetes"].includes(format)) {
      const preview = format === "dockerfile"
        ? await loadDockerfileWorkloadIrPreview(filename)
        : format === "compose"
          ? await loadComposeWorkloadIrPreview(filename)
          : await loadKubernetesWorkloadIrPreview(filename);
      if (asJson) {
        print(preview, true);
      } else {
        const displayFormat = format === "dockerfile" ? "Dockerfile/Containerfile" : format === "compose" ? "Compose" : "Kubernetes";
        print(`${displayFormat} source: ${preview.input.name}`);
        print("Status: PREVIEW_ONLY");
        print(`Input digest: ${preview.input.digest}`);
        print(`Preview digest: ${preview.previewDigest}`);
        if (format === "compose") print(`Services: ${preview.input.serviceCount}`);
        else if (format === "kubernetes") print(`Workloads: ${preview.input.workloadCount}`);
        else print("Workloads: 1");
        print("Runtime/build/network execution: not performed");
        print("Admission: not performed");
      }
      return 0;
    }
    if (action !== "report" || !filename) {
      throw new SandboxError(
        "compatibility requires report, preview, or equivalence with explicit source formats.",
        { code: "INVALID_USAGE", exitCode: 2 },
      );
    }
    const report = await loadCompatibilitySourceReport(filename, { format });
    if (asJson) {
      print(report, true);
    } else {
      print(`Compatibility source: ${report.input.name}`);
      print(`Status: ${report.status}`);
      print(`Input digest: ${report.input.digest}`);
      print(`Report digest: ${report.reportDigest}`);
      print(`Instructions: ${report.input.logicalInstructionCount}`);
      print("Runtime/build execution: not performed");
      for (const blocker of report.blockers) print(`BLOCKER: ${blocker}`);
      for (const warning of report.warnings) print(`WARNING: ${warning}`);
    }
    return report.compatible ? 0 : 1;
  }

  if (command === "wasm") {
    const { assessWasmArtifact, assessWasmHttpFunction, attemptWasmHttpFunction, checkWasmHttpIngressService, createLocalWasmHttpFunctionProvider, executeWasmHttpProviderRequest, exportWasmEvidenceBundle, getWasmEvidenceIdentity, probeWasmWorker, preflightWasmHttpIngressPki, readWasmHttpJsonFile, readWasmHttpProviderRequestFile, removeLatestWasmReceipt, resolveWasmStateRoot, runWasmArtifact, serveWasmHttpIngressService, verifyReceiptChain, verifyWasmEvidenceBundle, wasmHttpFunctionConstants, wasmHttpGatewayProbeRequestSchema, wasmProfiles } = await import("./wasm/index.js");
    const action = args.shift();
    if (action === "checkpoint-example" && process.platform === "win32") {
      ensureNoExtraArgs(args);
      const { runWindowsExample } = await import("./wasm/windows-example.js");
      print(await runWindowsExample(), asJson);
      return 0;
    }
    if (action === "version") {
      ensureNoExtraArgs(args);
      const {probeWasmP3Worker,P3_COMMAND_PROFILE} = await import("./wasm/runtime-profiles.js");
      const [p2,p3] = await Promise.all([probeWasmWorker(),probeWasmP3Worker()]);
      const report = p3.available && p3.profiles?.includes(P3_COMMAND_PROFILE)
        ? {...p2,wasi:{...p2.wasi,"0.3":"command-and-bounded-http-job"},commandWorker:{engineVersion:p3.engineVersion,profile:P3_COMMAND_PROFILE}}
        : p2;
      if (asJson) {
        print(report, true);
      } else if (report.available) {
        printTable(
          ["ENGINE", "VERSION", "EMBEDDING", "WASI", "WORKER"],
          [[
            report.engine,
            report.engineVersion,
            "embedded Rust library",
            Object.entries(report.wasi ?? {})
              .map(([version, status]) => `${version}:${status}`)
              .join(","),
            report.version,
          ]],
        );
      } else {
        print(`Wasmtime worker unavailable: ${report.reason ?? report.executable}`);
      }
      return report.available ? 0 : 3;
    }
    if (action === "config") {
      const configAction = args.shift();
      if (configAction === "list") {
        ensureNoExtraArgs(args);
        if (asJson) print(wasmProfiles, true);
        else printWasmProfiles(wasmProfiles);
        return 0;
      }
      if (configAction === "inspect") {
        const profile = args.shift();
        ensureNoExtraArgs(args);
        if (!profile || !wasmProfiles[profile]) {
          throw new SandboxError(
            `wasm config inspect requires one of: ${Object.keys(wasmProfiles).join(", ")}.`,
            { code: "WASM_PROFILE_UNKNOWN", exitCode: 2 },
          );
        }
        if (asJson) print({ name: profile, ...wasmProfiles[profile] }, true);
        else printWasmProfiles(wasmProfiles, profile);
        return 0;
      }
      throw new SandboxError("wasm config requires list or inspect <profile>.", {
        code: "INVALID_USAGE",
        exitCode: 2,
      });
    }
    if (action === "function") {
      const functionAction = args.shift();
      if (functionAction === "ingress") {
        const ingressAction = args.shift();
        if (ingressAction === "pki") {
          const pkiAction = args.shift();
          const requestPath = takeOptionValue(args, "--request");
          ensureNoExtraArgs(args);
          if (pkiAction !== "preflight" || !requestPath) {
            throw new SandboxError("wasm function ingress pki requires preflight --request <owner-only.json>.", {
              code: "INVALID_USAGE",
              exitCode: 2,
            });
          }
          const report = await preflightWasmHttpIngressPki(requestPath);
          print(report, asJson);
          return report.ready ? 0 : 1;
        }
        const configPath = takeOptionValue(args, "--config");
        ensureNoExtraArgs(args);
        if (!configPath || !["check", "serve"].includes(ingressAction)) {
          throw new SandboxError("wasm function ingress requires check|serve --config <owner-only.json>.", {
            code: "INVALID_USAGE",
            exitCode: 2,
          });
        }
        if (ingressAction === "check") {
          const report = await checkWasmHttpIngressService(configPath);
          print(report, asJson);
          return report.ready ? 0 : 3;
        }
        const shutdown = await serveWasmHttpIngressService(configPath, {
          onReady: async (report) => {
            if (asJson) process.stdout.write(`${JSON.stringify(report)}\n`);
            else print(`WASI HTTP ingress ready on HTTPS port ${report.bind.port}.`);
          },
          onShutdown: async (report) => {
            if (asJson) process.stdout.write(`${JSON.stringify(report)}\n`);
            else print(`WASI HTTP ingress ${report.drained ? "drained" : "stopped with remaining work"}.`);
          },
        });
        return shutdown.drained ? 0 : 1;
      }
      if (functionAction === "provider") {
        const providerAction = args.shift();
        const requestPath = takeOptionValue(args, "--request");
        ensureNoExtraArgs(args);
        if (!["probe", "apply", "inspect", "delete"].includes(providerAction)) {
          throw new SandboxError("wasm function provider requires: probe, apply, inspect, or delete.", {
            code: "INVALID_USAGE",
            exitCode: 2,
          });
        }
        if (providerAction === "probe" && requestPath) {
          throw new SandboxError("wasm function provider probe does not accept --request.", {
            code: "INVALID_USAGE",
            exitCode: 2,
          });
        }
        if (providerAction !== "probe" && !requestPath) {
          throw new SandboxError(`wasm function provider ${providerAction} requires --request <owner-only.json|->.`, {
            code: "INVALID_USAGE",
            exitCode: 2,
          });
        }
        const runtime = await createLocalWasmHttpFunctionProvider();
        let envelope = { schema: wasmHttpGatewayProbeRequestSchema };
        if (requestPath === "-") {
          const text = await readStandardInput({
            maximumBytes: 64 * 1024,
            label: "Provider request input",
            code: "WASM_HTTP_PROVIDER_REQUEST_INVALID",
          });
          try {
            envelope = JSON.parse(text);
          } catch (error) {
            throw new SandboxError(`Provider request is not valid JSON: ${error.message}`, {
              code: "WASM_HTTP_PROVIDER_REQUEST_INVALID",
              exitCode: 2,
            });
          }
        } else if (requestPath) {
          envelope = await readWasmHttpProviderRequestFile(requestPath);
        }
        const result = await executeWasmHttpProviderRequest(
          runtime.provider,
          providerAction,
          envelope,
          { stateRoot: runtime.stateRoot },
        );
        print(result, true);
        return 0;
      }
      const manifestPath = takeOptionValue(args, "--manifest");
      const requestPath = takeOptionValue(args, "--request");
      const filename = args.shift();
      ensureNoExtraArgs(args);
      if (!filename || !manifestPath || !["assess", "invoke"].includes(functionAction)) {
        throw new SandboxError(
          "wasm function requires: assess <artifact.wasm> --manifest <manifest.json>, or invoke <artifact.wasm> --manifest <manifest.json> --request <request.json>.",
          { code: "INVALID_USAGE", exitCode: 2 },
        );
      }
      const manifest = await readWasmHttpJsonFile(
        manifestPath,
        "HTTP function manifest",
        { maximumBytes: wasmHttpFunctionConstants.documentLimits.manifestBytes },
      );
      if (functionAction === "assess") {
        if (requestPath) {
          throw new SandboxError("wasm function assess does not accept --request.", {
            code: "INVALID_USAGE",
            exitCode: 2,
          });
        }
        print(await assessWasmHttpFunction(filename, manifest), asJson);
        return 0;
      }
      if (!requestPath) {
        throw new SandboxError("wasm function invoke requires --request <request.json>.", {
          code: "INVALID_USAGE",
          exitCode: 2,
        });
      }
      const request = await readWasmHttpJsonFile(
        requestPath,
        "HTTP function request",
        { maximumBytes: wasmHttpFunctionConstants.documentLimits.requestBytes },
      );
      const result = await attemptWasmHttpFunction(filename, manifest, request);
      print(result, asJson);
      return result.receipt.exitCode;
    }
    if (action === "evidence") {
      const evidenceAction = args.shift();
      if (evidenceAction === "identity") {
        ensureNoExtraArgs(args);
        print(await getWasmEvidenceIdentity({ stateRoot: resolveWasmStateRoot() }), asJson);
        return 0;
      }
      if (evidenceAction === "remove-latest") {
        const receiptId = args.shift();
        const receiptDigest = takeOptionValue(args, "--receipt-digest");
        ensureNoExtraArgs(args);
        if (!receiptId || !receiptDigest) {
          throw new SandboxError(
            "wasm evidence remove-latest requires <receipt-id> and --receipt-digest <sha256>.",
            { code: "INVALID_USAGE", exitCode: 2 },
          );
        }
        const result = await removeLatestWasmReceipt({
          stateRoot: resolveWasmStateRoot(),
          receiptId,
          receiptDigest,
        });
        print(result, asJson);
        return 0;
      }
      const directory = args.shift();
      ensureNoExtraArgs(args);
      if (!directory || !["export", "verify-bundle"].includes(evidenceAction)) {
        throw new SandboxError("wasm evidence requires: identity, remove-latest, or export|verify-bundle <directory>.", {
          code: "INVALID_USAGE",
          exitCode: 2,
        });
      }
      const result = evidenceAction === "export"
        ? await exportWasmEvidenceBundle(directory, { stateRoot: resolveWasmStateRoot() })
        : await verifyWasmEvidenceBundle(directory);
      print(result, asJson);
      return 0;
    }
    if (action === "verify") {
      ensureNoExtraArgs(args);
      const verification = await verifyReceiptChain({
        stateRoot: resolveWasmStateRoot(),
      });
      print(verification, asJson);
      return 0;
    }
    const profile = takeOptionValue(args, "--profile") ?? "ai-untrusted";
    const wasi = takeOptionValue(args, "--wasi");
    const timeoutMs = takeOptionValue(args, "--timeout-ms");
    const memoryBytes = takeOptionValue(args, "--memory-bytes");
    const fuel = takeOptionValue(args, "--fuel");
    const maxOutputBytes = takeOptionValue(args, "--max-output-bytes");
    const showReceipt = takeFlag(args, "--show-receipt");
    const expectedDigest = takeOptionValue(args, "--expected-digest");
    const filename = args.shift();
    if (["run","inspect","assess"].includes(action) && ["0.3","0.3.0"].includes(wasi)) {
      const { P3_COMMAND_PROFILE, inspectWasmComponent, runWasiCommand } = await import("./wasm/runtime-profiles.js");
      const fromPipe = action === "run" && takeFlag(args,"--stdin");
      const commandArgs = args[0] === "--" && action === "run" ? args.splice(0).slice(1) : [];
      ensureNoExtraArgs(args);
      if (!filename || profile !== "ai-untrusted") throw new SandboxError("WASI 0.3 requires a component and the isolated command profile.", {code:"INVALID_USAGE",exitCode:2});
      if (action !== "run") {
        const report = await inspectWasmComponent(filename,{runtimeProfile:P3_COMMAND_PROFILE});
        if (expectedDigest !== undefined && expectedDigest !== report.digest) throw new SandboxError("Component digest does not match.",{code:"WASM_ARTIFACT_DIGEST_MISMATCH",exitCode:2});
        print(report,asJson);
        return 0;
      }
      const limits = Object.fromEntries(Object.entries({timeoutMs,memoryBytes,fuel,maxOutputBytes})
        .filter(([,v]) => v !== undefined).map(([k,v]) => [k,Number(v)]));
      const stdin = fromPipe ? await readStandardInput({binary:true, maximumBytes:1048576, label:"WASI stdin",code:"INVALID_WASM_LIMIT"}) : undefined;
      const result = await runWasiCommand(filename,{...limits,args:commandArgs,expectedDigest,stdin});
      if (asJson || showReceipt) print(result,true);
      else {
        process.stdout.write(Buffer.from(result.stdoutBase64,"base64"));
        process.stderr.write(Buffer.from(result.stderrBase64,"base64"));
      }
      return result.exitCode;
    }
    ensureNoExtraArgs(args);
    if (!filename || !["assess", "inspect", "run"].includes(action)) {
      throw new SandboxError("wasm requires: version, config list|inspect, assess|inspect|run <artifact.wasm>, function assess|invoke, verify, or evidence identity|remove-latest|export|verify-bundle.", {
        code: "INVALID_USAGE",
        exitCode: 2,
      });
    }
    if (["assess", "inspect"].includes(action)) {
      const assessment = await assessWasmArtifact(filename, { profile });
      if (asJson) print(assessment, true);
      else printWasmAssessment(assessment, profile);
      return 0;
    }
    const receipt = await runWasmArtifact(filename, {
      profile, expectedDigest,
      wasi,
      timeoutMs,
      memoryBytes,
      fuel,
      maxOutputBytes,
    });
    printWasmExecution(receipt, { asJson, showReceipt });
    return receipt.exitCode;
  }

  if (command === "management") {
    const { stacklinerMembership } = await import("./stackliner-membership.js");
    if(args.shift()!=='status')throw new Error('Use sandbox management status --json');
    ensureNoExtraArgs(args);print(await stacklinerMembership(),true);return 0;
  }
  if (command === "doctor") {
    ensureNoExtraArgs(args);
    return await doctor(asJson);
  }

  if (command === "validate") {
    const { verifyAdmittedWorkloadIr } = await import("./native/workload-admission.js");
    const workloadIrFile = takeOptionValue(args, "--workload-ir");
    const filename = args.shift() ?? "sandbox.yaml";
    ensureNoExtraArgs(args);
    const { loadSpec } = await import("./spec.js");
    const spec = await loadSpec(filename);
    if (workloadIrFile) {
      const ir = await loadNativeWorkloadIr(workloadIrFile);
      verifyAdmittedWorkloadIr(ir, { expectedSourceReference: spec.image.name });
      if (ir.workload.name !== spec.name) {
        throw new SandboxError("Deployment approval belongs to a different Sandbox name.", { code: "NATIVE_WORKLOAD_NAME_MISMATCH", exitCode: 2 });
      }
    }
    print(asJson ? spec : `Valid Sandbox "${spec.name}" (${spec.image.name})`, asJson);
    return 0;
  }

  if (command === "plan") {
    const policy = takeOptionValue(args,"--policy");
    const explainRisks=takeFlag(args,"--risks");
    const filename = takeOption(args,"-f") ?? args.shift() ?? "sandbox.yaml";
    ensureNoExtraArgs(args);
    const { loadSpec } = await import("./spec.js");
    if (/\.wasi\.(?:json|ya?ml)$/i.test(filename)) {
      if (policy!==undefined || explainRisks)throw new SandboxError("OCI policy or risk options require a container plan.",{code:"INVALID_USAGE",exitCode:2});
      return (await import("./wasm/jobs.js")).jobCommand("run",[filename,"--plan"],asJson);
    }
    const spec = await loadSpec(filename);
    if(spec.runtime==="wasm")throw new SandboxError("Use a .wasi.yaml job to plan Wasm execution.",{code:"INVALID_USAGE",exitCode:2});
    const plan = Object.freeze({
      schema: "sandbox.container-plan/v1",
      ...(explainRisks?{analysis:(await import("./extensions/diagnostics.js")).preflight(spec)}:{}),
      ...(policy!==undefined ? {policy:(await import("./extensions/registry.js")).evaluatePlan(policy,spec)} : {}),
      runtime: "sandbox",
      name: spec.name,
      image: spec.image.name,
      command: spec.command,
      operations: ["image.inspect", "container.create", "container.start"],
      security: spec.security,
      resources: spec.resources,
    });
    print(plan, asJson);
    return 0;
  }

  if (command === "explain") {
    const { compileWorkloadIntent, explainWorkloadDecision, loadWorkloadIntent } = await import("./workload-intent.js");
    const filename = args.shift() ?? "workload-intent.yaml";
    const capabilityFile = takeOptionValue(args, "--capabilities");
    const trustPolicyFile = takeOptionValue(args, "--trust-policy");
    const candidateDigest = takeOptionValue(args, "--candidate-digest");
    ensureNoExtraArgs(args);
    const intent = await loadWorkloadIntent(filename);
    const capabilityVerification = await verifiedHostCapabilityForIntent({
      capabilityFile,
      trustPolicyFile,
      candidateDigest,
      intent,
    });
    const ir = compileWorkloadIntent(intent, {
      capabilityVerification,
    });
    const explanation = explainWorkloadDecision(ir);
    if (asJson) {
      print({ explanation, ir }, true);
    } else {
      print(`Workload: ${explanation.workload}`);
      print(`Decision: ${explanation.status}`);
      print(`Requested backend: ${explanation.requestedBackend}`);
      print(`Selected backend: ${explanation.selectedBackend ?? "none"}`);
      print("Security downgrade: prohibited");
      for (const step of explanation.trace) {
        print(`- ${step.backend ?? "policy"}: ${step.result} - ${step.reason}`);
      }
      for (const blocker of explanation.blockers) print(`BLOCKER: ${blocker}`);
      print(`Intent digest: ${explanation.intentDigest}`);
      print(`IR digest: ${explanation.irDigest}`);
      print(`Host capability publication: ${explanation.hostCapability.publicationId}`);
      print(`Host capability issuer/key: ${explanation.hostCapability.issuer}/${explanation.hostCapability.keyId}`);
      print(`Host capability expires: ${explanation.hostCapability.expiresAt}`);
      print(`Host capability trust policy: ${explanation.hostCapability.trustPolicyDigest}`);
    }
    return explanation.status === "ADMITTED" ? 0 : 3;
  }

  if (command === "capability") {
    const { loadWorkloadIntent } = await import("./workload-intent.js");
    const action = args.shift();
    if (action !== "verify") {
      throw new SandboxError("capability supports only verify.", {
        code: "INVALID_USAGE",
        exitCode: 2,
      });
    }
    const capabilityFile = args.shift();
    const trustPolicyFile = takeOptionValue(args, "--trust-policy");
    const intentFile = takeOptionValue(args, "--intent");
    const candidateDigest = takeOptionValue(args, "--candidate-digest");
    ensureNoExtraArgs(args);
    if (!intentFile) {
      throw new SandboxError("capability verify requires --intent <absolute-path>.", {
        code: "INVALID_USAGE",
        exitCode: 2,
      });
    }
    const intent = await loadWorkloadIntent(intentFile);
    const result = await verifiedHostCapabilityForIntent({
      capabilityFile,
      trustPolicyFile,
      candidateDigest,
      intent,
    });
    print(asJson ? result : `VERIFIED ${result.publicationId} ${result.publicationDigest}`, asJson);
    return 0;
  }

  if (command === "executor") {
    const { nativeExecutorQualificationSchemas, readSecureNativeExecutorJson, verifyNativeExecutorQualification } = await import("./native-executor-qualification.js");
    const { verifyAdmittedWorkloadIr } = await import("./native/workload-admission.js");
    const action = args.shift();
    if (action !== "verify") {
      throw new SandboxError("executor supports only verify.", { code: "INVALID_USAGE", exitCode: 2 });
    }
    const qualificationFile = args.shift();
    const trustPolicyFile = takeOptionValue(args, "--trust-policy");
    const workloadIrFile = takeOptionValue(args, "--workload-ir");
    const candidateDigest = takeOptionValue(args, "--candidate-digest");
    ensureNoExtraArgs(args);
    if (!qualificationFile || !trustPolicyFile || !workloadIrFile ||
        !/^sha256:[a-f0-9]{64}$/u.test(candidateDigest ?? "")) {
      throw new SandboxError("executor verify requires a qualification, --trust-policy, --workload-ir, and --candidate-digest.", {
        code: "INVALID_USAGE", exitCode: 2,
      });
    }
    const [envelope, trustPolicy, ir] = await Promise.all([
      readSecureNativeExecutorJson(qualificationFile, "native executor qualification"),
      readSecureNativeExecutorJson(trustPolicyFile, "native executor trust policy"),
      loadNativeWorkloadIr(workloadIrFile),
    ]);
    verifyAdmittedWorkloadIr(ir, { expectedCandidateDigest: candidateDigest });
    const receipt = await verifyNativeExecutorQualification(envelope, {
      trustPolicy,
      expectedIrDigest: ir.irDigest,
      expectedIntentDigest: ir.intentDigest,
      expectedSourceDigest: ir.source?.digest,
      expectedCandidateDigest: candidateDigest,
    });
    const result = Object.freeze({
      schema: nativeExecutorQualificationSchemas.admittedIr,
      ir: Object.freeze({ ...ir, nativeExecutorQualification: receipt }),
    });
    print(asJson ? result : `QUALIFIED ${receipt.qualificationId} ${receipt.qualificationDigest}`, asJson);
    return 0;
  }

  if (command === "host-acceptance") {
    const { createSupportedHostAcceptancePlan, finalizeSupportedHostAcceptance, readSecureSupportedHostAcceptanceJson } = await import("./supported-host-acceptance.js");
    const { verifyAdmittedWorkloadIr } = await import("./native/workload-admission.js");
    const action = args.shift();
    if (action === "prepare") {
      const workloadIrFile = takeOptionValue(args, "--workload-ir");
      const candidateVersion = takeOptionValue(args, "--candidate-version");
      const candidateDigest = takeOptionValue(args, "--candidate-digest");
      const backend = takeOptionValue(args, "--backend");
      const host = {
        id: takeOptionValue(args, "--host-id"),
        os: takeOptionValue(args, "--host-os"),
        kernel: takeOptionValue(args, "--host-kernel"),
        arch: takeOptionValue(args, "--host-arch"),
      };
      const campaignId = takeOptionValue(args, "--campaign-id") ?? `sandbox-host-acceptance-${candidateVersion ?? "unknown"}`;
      ensureNoExtraArgs(args);
      if (!workloadIrFile || !candidateVersion || !candidateDigest || !backend || Object.values(host).some((value) => !value)) {
        throw new SandboxError("host-acceptance prepare requires --workload-ir, exact candidate version/digest, backend and complete host identity.", { code: "INVALID_USAGE", exitCode: 2 });
      }
      const ir = await loadNativeWorkloadIr(workloadIrFile);
      verifyAdmittedWorkloadIr(ir, { expectedCandidateDigest: candidateDigest });
      const plan = createSupportedHostAcceptancePlan({
        campaignId,
        backend,
        candidate: { product: "Sandbox", version: candidateVersion, digest: candidateDigest },
        ir,
        host,
      });
      print(plan, true);
      return 0;
    }
    if (action === "finalize") {
      const receiptFile = args.shift();
      const trustPolicyFile = takeOptionValue(args, "--trust-policy");
      const planFile = takeOptionValue(args, "--plan");
      ensureNoExtraArgs(args);
      if (!receiptFile || !trustPolicyFile || !planFile) {
        throw new SandboxError("host-acceptance finalize requires a signed receipt, --trust-policy and --plan.", { code: "INVALID_USAGE", exitCode: 2 });
      }
      const [envelope, trustPolicy, plan] = await Promise.all([
        readSecureSupportedHostAcceptanceJson(receiptFile, "supported-host acceptance receipt"),
        readSecureSupportedHostAcceptanceJson(trustPolicyFile, "supported-host acceptance trust policy"),
        readSecureSupportedHostAcceptanceJson(planFile, "supported-host acceptance plan"),
      ]);
      const decision = finalizeSupportedHostAcceptance(envelope, { trustPolicy, plan });
      print(decision, true);
      return decision.promotion === "GO" ? 0 : 3;
    }
    throw new SandboxError("host-acceptance supports prepare and finalize.", { code: "INVALID_USAGE", exitCode: 2 });
  }

  if (command === "release-acceptance") {
    const { createCleanHostReleaseAcceptancePlan, finalizeCleanHostReleaseAcceptance, readSecureCleanHostReleaseAcceptanceJson } = await import("./clean-host-release-acceptance.js");
    const action = args.shift();
    if (action === "prepare") {
      const candidateVersion = takeOptionValue(args, "--candidate-version");
      const candidateDigest = takeOptionValue(args, "--candidate-digest");
      const host = {
        id: takeOptionValue(args, "--host-id"),
        os: takeOptionValue(args, "--host-os"),
        kernel: takeOptionValue(args, "--host-kernel"),
        arch: takeOptionValue(args, "--host-arch"),
      };
      const macPolicy = takeOptionValue(args, "--mac-policy");
      const artifacts = {
        package: { kind: "package", name: takeOptionValue(args, "--package-name"), sha256: takeOptionValue(args, "--package-digest"), mediaType: takeOptionValue(args, "--package-media-type") },
        sbom: { kind: "sbom", name: takeOptionValue(args, "--sbom-name"), sha256: takeOptionValue(args, "--sbom-digest"), mediaType: takeOptionValue(args, "--sbom-media-type") },
        provenance: { kind: "provenance", name: takeOptionValue(args, "--provenance-name"), sha256: takeOptionValue(args, "--provenance-digest"), mediaType: takeOptionValue(args, "--provenance-media-type") },
      };
      const baselineDigest = takeOptionValue(args, "--baseline-digest");
      const backupScopeDigest = takeOptionValue(args, "--backup-scope-digest");
      const previousVersion = takeOptionValue(args, "--previous-version");
      const campaignId = takeOptionValue(args, "--campaign-id") ?? `sandbox-clean-host-${candidateVersion ?? "unknown"}`;
      ensureNoExtraArgs(args);
      const required = [candidateVersion, candidateDigest, ...Object.values(host), macPolicy, baselineDigest, backupScopeDigest, previousVersion, ...Object.values(artifacts).flatMap((item) => [item.name, item.sha256, item.mediaType])];
      if (required.some((value) => !value)) throw new SandboxError("release-acceptance prepare requires the exact candidate, host, MAC policy, package/SBOM/provenance identities, baseline, backup scope and previous version.", { code: "INVALID_USAGE", exitCode: 2 });
      const plan = createCleanHostReleaseAcceptancePlan({ campaignId, candidate: { product: "Sandbox", version: candidateVersion, digest: candidateDigest }, host, macPolicy, artifacts, baselineDigest, backupScopeDigest, previousVersion });
      print(plan, true);
      return 0;
    }
    if (action === "finalize") {
      const receiptFile = args.shift();
      const trustPolicyFile = takeOptionValue(args, "--trust-policy");
      const planFile = takeOptionValue(args, "--plan");
      ensureNoExtraArgs(args);
      if (!receiptFile || !trustPolicyFile || !planFile) throw new SandboxError("release-acceptance finalize requires a signed receipt, --trust-policy and --plan.", { code: "INVALID_USAGE", exitCode: 2 });
      const [envelope, trustPolicy, plan] = await Promise.all([
        readSecureCleanHostReleaseAcceptanceJson(receiptFile, "clean-host acceptance receipt"),
        readSecureCleanHostReleaseAcceptanceJson(trustPolicyFile, "clean-host acceptance trust policy"),
        readSecureCleanHostReleaseAcceptanceJson(planFile, "clean-host acceptance plan"),
      ]);
      const decision = finalizeCleanHostReleaseAcceptance(envelope, { trustPolicy, plan });
      print(decision, true);
      return decision.promotion === "GO" ? 0 : 3;
    }
    throw new SandboxError("release-acceptance supports prepare and finalize.", { code: "INVALID_USAGE", exitCode: 2 });
  }

  if (command === "native") {
    const subcommand = args.shift();
    if (subcommand === "container") {
      return await runNativeContainerCommand(args.shift(), args, asJson);
    }
    if (subcommand === "image") {
      return await runNativeImageCommand(args.shift(), args, asJson);
    }
    if (subcommand === "health") {
      const client = await nativeClient(args);
      ensureNoExtraArgs(args);
      print(await client.daemonHealth(), asJson);
      return 0;
    }
    throw new SandboxError(
      `Unknown native subcommand "${subcommand ?? ""}".`,
      { code: "INVALID_USAGE", exitCode: 2 },
    );
  }

  if (command === "deploy" || (command === "run" && /\.wasi\.(?:json|ya?ml)$/i.test(args[0] ?? ""))) {
    const { jobCommand } = await import("./wasm/jobs.js");
    return jobCommand(command, args, asJson);
  }
  if (command === "run" || command === "create") {
    if (takeFlag(args, "--recoverable")) {
      const plan = takeFlag(args, "--plan");
      const checkpoint = takeOptionValue(args, "--checkpoint");
      const rehearsal = takeOptionValue(args, "--rehearsal-interval");
      const target = takeOptionValue(args, "--recovery-target");
      const home = takeOptionValue(args, "--stackliner-home");
      if (command !== "run" || args.length !== 1 || !/\.(?:ya?ml|json)$/i.test(args[0])) {
        throw new SandboxError("run --recoverable requires a Sandbox YAML or JSON specification.",
          { code: "INVALID_USAGE", exitCode: 2 });
      }
      const { recoveryPlan, submitRecoverable } = await import("./recoverable.js");
      const manifest = await recoveryPlan(args[0], { checkpoint, rehearsal, target });
      if (plan) { print(manifest, true); return 0; }
      return await submitRecoverable(manifest, asJson, home);
    }
    const createOnly = command === "create";
    const nativeRoot = takeOptionValue(args, "--native-root");
    const deploymentPolicy = takeOptionValue(args, "--policy");
    const showReceipt = takeFlag(args, "--show-receipt");
    const profile = takeOptionValue(args, "--profile");
    const wasi = takeOptionValue(args, "--wasi");
    const timeoutMs = takeOptionValue(args, "--timeout-ms");
    const memoryBytes = takeOptionValue(args, "--memory-bytes");
    const fuel = takeOptionValue(args, "--fuel");
    const maxOutputBytes = takeOptionValue(args, "--max-output-bytes");
    const name = takeOptionValue(args, "--name");
    const isolationProfile = takeOptionValue(args, "--isolation-profile");
    const layoutDirectory = takeOptionValue(args, "--oci-layout");
    const workloadIrFile = takeOptionValue(args, "--workload-ir");
    const cpus = Number(takeOptionValue(args, "--cpus") ?? "1");
    const memory = takeOptionValue(args, "--memory") ?? "128MiB";
    const filename = args.shift() ?? "sandbox.yaml";
    if (filename.toLowerCase().endsWith(".wasm") || profile) {
      if (nativeRoot!==undefined)throw new SandboxError("--native-root requires a native container.",{code:"INVALID_USAGE",exitCode:2});
      if (deploymentPolicy !== undefined)throw new SandboxError("--policy requires a native container.",{code:"INVALID_USAGE",exitCode:2});
      if (layoutDirectory !== undefined)
        throw new SandboxError("--oci-layout requires a native container.", {code:"INVALID_USAGE",exitCode:2});
      if (createOnly) throw new SandboxError("create requires an admitted native container.", {code:"INVALID_USAGE",exitCode:2});
      ensureNoExtraArgs(args);
      const { runtimes } = await import("./extensions/providers.js");
      const receipt = await runtimes(VERSION,nativeClient).invoke("wasm","start",filename, {
        profile: profile ?? "ai-untrusted",
        wasi,
        timeoutMs,
        memoryBytes,
        fuel,
        maxOutputBytes,
      });
      printWasmExecution(receipt, { asJson, showReceipt });
      return receipt.exitCode;
    }
    if (/\.(?:ya?ml|json)$/i.test(filename) && !name) {
      const expectedSha256 = takeOptionValue(args, "--spec-sha256");
      ensureNoExtraArgs(args);
      const { loadSpec } = await import("./spec.js");
      const spec = await loadSpec(filename, { expectedSha256 });
      if (spec.runtime==="wasm")throw new SandboxError("Use a .wasi.yaml job or .wasm artifact for Wasm execution.",{code:"INVALID_USAGE",exitCode:2});
      if (spec.recoveryPolicy) throw new SandboxError("Use run --recoverable for a managed recovery policy.", {
        code: "RECOVERY_POLICY_REQUIRED", exitCode: 2,
      });
      const workloadIr = await loadNativeWorkloadIr(workloadIrFile);
      return await runNativeContainer({
        createOnly, nativeRoot, deploymentPolicy,
        name: spec.name,
        image: spec.image.name,
        command: spec.command,
        cpus: Number(spec.resources.cpus ?? 1),
        memory: spec.resources.memory ?? "128MiB",
        ports: spec.ports,
        env: spec.env,
        volumes: spec.volumes,
        workspaces: spec.workspaces,
        secrets: spec.secrets,
        networkPolicy: spec.networkPolicy,
        security: spec.security,
        layoutDirectory,
        isolationProfile,
        workloadIr,
        asJson,
      });
    }
    if (args[0] === "--") args.shift();
    if (!name || !Number.isFinite(cpus) || cpus <= 0 || args.length === 0) {
      throw new SandboxError(
        "run requires --name <name>, an OCI image, and a command after --.",
        { code: "INVALID_USAGE", exitCode: 2 },
      );
    }
    return await runNativeContainer({
      createOnly, nativeRoot, deploymentPolicy,
      name,
      image: filename,
      command: args,
      cpus,
      memory,
      layoutDirectory,
      isolationProfile, workloadIr: await loadNativeWorkloadIr(workloadIrFile),
      asJson,
    });
  }

  if (command === "probe") {
    const kind = takeOption(args, "--kind") ?? "readiness";
    if (!["readiness", "liveness"].includes(kind)) {
      throw new SandboxError(
        "--kind must be readiness or liveness.",
        { code: "INVALID_USAGE", exitCode: 2 },
      );
    }
    const filename = args.shift() ?? "sandbox.yaml";
    ensureNoExtraArgs(args);
    const { loadSpec } = await import("./spec.js");
    const spec = await loadSpec(filename);
    const probe = spec[kind];
    if (!probe?.command?.length) {
      throw new SandboxError(`${kind} probe is not configured in ${filename}.`, {
        code: "PROBE_NOT_CONFIGURED",
        exitCode: 2,
      });
    }
    const client = await nativeClient(args);
    const result = await client.exec({
      context: nativeOperationContext(`probe-${kind}`),
      containerId: spec.name,
      command: probe.command,
      timeoutMs: probe.timeoutSeconds * 1000,
    });
    const report = Object.freeze({
      schema: `sandbox.${kind}/v1`,
      runtime: "sandbox",
      name: spec.name,
      kind,
      ok: result.exitCode === 0,
      exitCode: result.exitCode,
    });
    print(
      asJson
        ? report
        : `${spec.name}: ${kind} ${report.ok ? "passing" : "failing"}`,
      asJson,
    );
    return report.ok ? 0 : 1;
  }

  if (command === "image") {
    const subcommand = args.shift();
    const action = ({ ls: "list", rm: "remove" })[subcommand] ?? subcommand;
    return await runNativeImageCommand(action, args, asJson);
  }

  if (command === "secret") {
    const { SecretVault } = await import("./secrets.js");
    const subcommand = args.shift();
    const vault = new SecretVault();
    if (subcommand === "ls") {
      ensureNoExtraArgs(args);
      const secrets = await vault.list();
      if (asJson) {
        print(secrets, true);
      } else if (secrets.length === 0) {
        print("No stored secrets.");
      } else {
        printTable(
          ["NAME", "UPDATED", "PROVIDER"],
          secrets.map((secret) => [
            secret.name,
            secret.updatedAt ?? "-",
            secret.provider,
          ]),
        );
      }
      return 0;
    }
    if (subcommand === "set") {
      const name = args.shift();
      const fromStdin = takeFlag(args, "--stdin");
      const filename = takeOption(args, "--file");
      if (!name) {
        throw new SandboxError("secret set requires a secret name.", {
          code: "INVALID_USAGE",
          exitCode: 2,
        });
      }
      if (fromStdin === Boolean(filename)) {
        throw new SandboxError(
          "secret set requires exactly one of --stdin or --file.",
          { code: "INVALID_USAGE", exitCode: 2 },
        );
      }
      ensureNoExtraArgs(args);
      let value;
      if (fromStdin) {
        value = await readStandardInput();
      } else {
        try {
          value = await readFile(filename, "utf8");
        } catch {
          throw new SandboxError("The secret input file could not be read.", {
            code: "SECRET_INPUT_UNREADABLE",
            exitCode: 2,
          });
        }
      }
      const result = await vault.set(name, value);
      print(
        asJson ? result : `Stored secret ${name} with ${result.provider}.`,
        asJson,
      );
      return 0;
    }
    if (subcommand === "rm") {
      const name = args.shift();
      if (!name) {
        throw new SandboxError("secret rm requires a secret name.", {
          code: "INVALID_USAGE",
          exitCode: 2,
        });
      }
      ensureNoExtraArgs(args);
      const result = await vault.remove(name);
      print(asJson ? result : `Removed secret ${name}.`, asJson);
      return 0;
    }
    throw new SandboxError(
      `Unknown secret subcommand "${subcommand ?? ""}".`,
      { code: "INVALID_USAGE", exitCode: 2 },
    );
  }

  if (command === "conformance") {
    const { probeWasmWorker } = await import("./wasm/index.js");
    const suite = args.shift() ?? "runtime";
    if (suite !== "runtime") {
      throw new SandboxError(
        `Unknown conformance suite "${suite ?? ""}".`,
        { code: "INVALID_USAGE", exitCode: 2 },
      );
    }
    ensureNoExtraArgs(args);
    const [nativeRuntime, wasmWorker] = await Promise.all([
      probeNativeRuntime(),
      probeWasmWorker(),
    ]);
    const report = Object.freeze({
      schema: "sandbox.conformance.runtime/v1",
      ok: nativeRuntime.available || wasmWorker.available,
      checks: Object.freeze({
        sandboxContainerRuntime: nativeRuntime.available,
        wasmtimeWorker: wasmWorker.available,
      }),
      nativeRuntime,
      wasmWorker,
    });
    if (asJson) print(report, true);
    else for (const [check, passed] of Object.entries(report.checks)) {
      print(`${passed ? "PASS" : "FAIL"} ${check}`);
    }
    return report.ok ? 0 : 1;
  }

  if (command === "volume" || command === "network") {
    const action=args.shift(), target=action==="inspect"?args.shift():undefined;
    if(!["list","inspect"].includes(action) || (action==="inspect" && !target))
      throw new SandboxError("Expected list or inspect <id>.",{code:"INVALID_USAGE",exitCode:2});
    const client=await nativeClient(args);
    ensureNoExtraArgs(args);
    const listing=await client.listContainers({context:nativeOperationContext("container-list"),includeDeleted:false});
    const rows=[];
    for(const {id} of listing.containers) {
      const {container:c}=await client.inspectContainer({context:nativeOperationContext("container-inspect"),containerId:id});
      const spec=c.spec??c;
      if(command==="network"){
        const mode=spec.security?.network??spec.networkPolicy?.egress??c.network?.mode??(c.network?.publishedPorts?.length?"published":c.network?"no-published-ports":null);
        if(mode)rows.push({id,name:id,mode,containerId:id,state:c.state});
      } else {
        for(const [i,v] of (spec.volumes??c.volumes??c.volumeIds?.map(id=>({id}))??[]).entries()){
          const key=v.id??(id+"."+i);
          rows.push({id:key,name:key,containerId:id,destination:v.target??v.destination??v.containerPath,readOnly:v.readOnly});
        }
      }
    }
    const out=target?rows.find(x=>x.id===target):rows;
    if(!out)throw new SandboxError("Attachment not found.",{code:"ATTACHMENT_NOT_FOUND",exitCode:3});
    print(out,true);
    return 0;
  }
  if (command === "ps") {
    return await runNativeContainerCommand("list", args, asJson);
  }

  if (command === "events") return await runNativeContainerCommand("events", args, asJson);

  if (command === "stats") {
    return await runNativeContainerCommand("stats", args, asJson);
  }

  if (
    ["inspect", "logs", "start", "stop", "restart", "wait", "rm", "exec", "shell"].includes(
      command,
    )
  ) {
    if (command === "shell") {
      const name = args.shift();
      const shell = takeOption(args, "--shell") ?? "/bin/sh";
      if (!name) {
        throw new SandboxError("shell requires a sandbox name.", {
          code: "INVALID_USAGE",
          exitCode: 2,
        });
      }
      if (!/^[a-zA-Z0-9_./-]+$/.test(shell)) {
        throw new SandboxError(
          "shell executable must be a container path without whitespace.",
          { code: "INVALID_USAGE", exitCode: 2 },
        );
      }
      ensureNoExtraArgs(args);
      return await runNativeContainerCommand("exec", [name, "--", shell], asJson);
    }
    const action = command === "rm" ? "remove" : command;
    return await runNativeContainerCommand(action, args, asJson);
  }

  throw new SandboxError(`Unknown command "${command}".`, {
    code: "INVALID_USAGE",
    exitCode: 2,
  });
}

function writeError(error, asJson) {
  if (asJson) {
    process.stderr.write(
      `${JSON.stringify(
        {
          error: {
            code: error.code ?? "UNEXPECTED_ERROR",
            message: error.message,
            details: error.details,
          },
        },
        null,
        2,
      )}\n`,
    );
    return;
  }

  process.stderr.write(`Error: ${error.message}\n`);
  if (error instanceof ValidationError && Array.isArray(error.details)) {
    for (const detail of error.details) {
      process.stderr.write(`  - ${detail}\n`);
    }
  }
}

// Windows owns its signed plugin registry. Keep the approved spec pinned
// through the WSL path conversion and leave all guest arguments opaque.
export async function guardWslExecution(argv){
  const boundary=argv.indexOf('--');
  const args=argv.slice(0,boundary<0?argv.length:boundary);
  const guest=boundary<0?[]:argv.slice(boundary);
  const native=args[0]==='native'&&args[1]==='container';
  const op=native?args[2]:args[0]==='workload'?args[1]:args[0];
  if(!['run','create','start','restart'].includes(op)||args[0]==='run'&&/\.wasi\.(?:ya?ml|json)$/i.test(args[1]))return argv;
  const {Registry,evaluatePlan}=await import('./extensions/registry.js');
  const policy=takeOptionValue(args,'--policy');
  if(takeOptionValue([...args],'--policy')!==undefined)throw Error('Duplicate --policy.');
  if(policy===undefined&&!new Registry().names().length)return argv;
  if(policy!==undefined&&(!policy||!['run','create'].includes(op)))throw Error('Expected a container plan for --policy.');
  const command=args.slice(native?3:args[0]==='workload'?2:1);
  const nativeRoot=takeOptionValue(command,'--native-root');
  if(takeOptionValue([...command],'--native-root')!==undefined)throw Error('Duplicate --native-root.');
  takeFlag(command,'--json');
  const explicit=takeOptionValue(command,'--name');
  const memory=takeOptionValue(command,'--memory')??'128MiB';
  let name=explicit??command[0],resources={memory};
  if(!native&&['run','create'].includes(op)&&!explicit){
    const file=args[1];
    if(!/\.(?:ya?ml|json)$/i.test(file))throw Error('Place the specification first or specify --name.');
    const pin=takeOptionValue(command,'--spec-sha256');
    const digest=createHash('sha256').update(await readFile(file)).digest('hex');
    if(pin!==undefined&&pin!==digest)throw Error('Execution specification has changed since approval.');
    const spec=await (await import('./spec.js')).loadSpec(file,{expectedSha256:digest});
    if(spec.runtime==='wasm'||spec.recoveryPolicy)throw Error('Use the matching managed execution command.');
    name=spec.name;resources=spec.resources;
    if(pin===undefined)args.push('--spec-sha256',digest);
  }
  if(policy!==undefined)evaluatePlan(policy,{resources});
  if(op!=='create')await (await import('./extensions/providers.js')).beforeNativeStart(name,nativeRoot);
  return [...args,...guest];
}

export async function main(argv) {
  const boundary = argv.indexOf("--");
  // Guest arguments are opaque. Neither routing, output nor help parsing may consume them.
  const guest = boundary < 0 ? [] : argv.slice(boundary);
  let args = boundary < 0 ? [...argv] : argv.slice(0, boundary);
  let asJson =
    args.includes("--json") ||
    args.includes("--output=json") ||
    args.some(
      (value, index) =>
        (value === "--output" || value === "-o") && args[index + 1] === "json",
    );
  try {
    if (["ai", "policy", "receipt", "cleanup"].includes(args[0])) {
      const { agentCLI } = await import("./agent/cli.js");
      return await agentCLI([...args, ...guest]);
    }
    if (args.length === 0) {
      process.stdout.write(HELP);
      return 0;
    }
    if (["ps","plan","history","diagnose","diff"].includes(args[0]) &&
        (args.includes("--engine") || ["history","diagnose","diff"].includes(args[0]))) {
      const {engineView,journal}=await import("./extensions/diagnostics.js");
      const op=args.shift();
      takeFlag(args,"--json");
      if (args.includes("--output") && takeOptionValue(args,"--output")!=="json")
        throw new SandboxError("Expected --output json",{code:"INVALID_USAGE",exitCode:2});
      const engine=takeOptionValue(args,"--engine");
      ensureNoExtraArgs(guest);
      if(engine){
        ensureNoExtraArgs(args);
        print(engineView(op,engine),true);
      }else{
        const since=takeOptionValue(args,"--since"), rpc=await nativeClient(args), target=args.shift();
        ensureNoExtraArgs(args);
        print(await journal(op,target,since,rpc,()=>nativeOperationContext("container-events")),true);
      }
      return 0;
    }
    if (["plugin","runtime"].includes(args[0])) {
      if (guest.length) throw new ValidationError("Guest arguments are not supported here.");
      const { extensionCommand } = await import("./extensions/cli.js");
      try {
        print(await extensionCommand(args, { version:VERSION, connect:args[0]==="plugin"?pluginClient:nativeClient,
          context:()=>nativeOperationContext("plugin-events"), emit:value=>print(value,true) }), true);
        return 0;
      } catch (err) {
        if (err instanceof SandboxError) throw err;
        throw new SandboxError(err.message,{code:"EXTENSION_COMMAND_FAILED",exitCode:2});
      }
    }
    if (args[0] === "help") {
      if (args.length === 1) {
        process.stdout.write(HELP);
        return 0;
      }
      if (args.length !== 2) {
        throw new SandboxError("help accepts one command group.", {
          code: "INVALID_USAGE",
          exitCode: 2,
        });
      }
      const topicHelp = renderTopicHelp(COMMAND_CATALOG, args[1]);
      if (!topicHelp) {
        throw new SandboxError(`Unknown help topic "${args[1]}".`, {
          code: "INVALID_USAGE",
          exitCode: 2,
        });
      }
      process.stdout.write(topicHelp);
      return 0;
    }
    if (args[0] === "tui") {
      const { runSandboxTui } = await import("./tui.js");
      return await runSandboxTui(args.slice(1));
    }
    if (
      (args.includes("--help") || args.includes("-h")) &&
      COMMAND_CATALOG.groups[args[0]]
    ) {
      process.stdout.write(renderTopicHelp(COMMAND_CATALOG, args[0]));
      return 0;
    }
    if (args.includes("--help") || args.includes("-h")) {
      process.stdout.write(HELP);
      return 0;
    }
    if (args[0] === "version" || args.includes("--version")) {
      print(VERSION);
      return 0;
    }

    args = normalizeCliArguments(
      args,
      (message) =>
        new SandboxError(message, {
          code: "INVALID_USAGE",
          exitCode: 2,
        }),
    );
    asJson = args.includes("--json");
    const command = args.shift();
    return await runCommand(command, [...args, ...guest]);
  } catch (error) {
    const normalized =
      error instanceof SandboxError
        ? error
        : new SandboxError(error.message || String(error), {
            code: /^VM_[A-Z_]+$/.test(error.code ?? "") ? error.code : "UNEXPECTED_ERROR",
          });
    writeError(normalized, asJson);
    return normalized.exitCode;
  }
}
