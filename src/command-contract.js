const EXIT_CODES = {
  0: "success",
  1: "operation or runtime command failed",
  2: "invalid command, option, or specification",
  3: "runtime or required dependency unavailable",
  4: "resource not found or state conflict",
};

const GROUPS = {
  ai: { summary: "Execute an isolated agent job, inspect a receipt or start the owner service.", actions: {run:"ai run", inspect:"ai inspect <request-id>", serve:"ai serve"} },
  policy: { summary: "Inspect agent controls without launching code.", actions: {list:"policy list",validate:"policy validate"} },
  receipt: { summary: "Read local agent evidence.", actions: {show:"receipt show <request-id>",list:"receipt list",audit:"receipt audit",export:"receipt export [after]"} },
  runtime: {
    summary:"Inspect implemented runtime operations without starting a workload.",
    actions:{list:"runtime list", inspect:"runtime inspect <provider>", capabilities:"runtime capabilities"},
  },
  plugin: {
    summary:"Validate, grant and attach local core Wasm event handlers.",
    actions:{
      init:"plugin init <name> --language rust",build:"plugin build [file]",test:"plugin test [file] --grant <names>",
      validate:"plugin validate <file> [--trust public.pem]",install:"plugin install <file> [--trust public.pem]",
      enable:"plugin enable <name> --grant <names>",disable:"plugin disable <name>",
      attach:"plugin attach <container> <name>",detach:"plugin detach <container> <name>",
      list:"plugin list [--container <name>]",plan:"plugin plan <name> --file <file>",watch:"plugin watch [container] [--once] [--pipeline file]",inventory:"plugin inventory",
      update:"plugin update <name> --file <file>",rollback:"plugin rollback <name> [--version <semver>]",
      logs:"plugin logs <name>",stats:"plugin stats <name>",history:"plugin history <name>",remove:"plugin remove <name>",
    },
  },
  workload: {
    summary: "Build and operate local Sandbox workloads.",
    actions: {
      validate: "workload validate [sandbox.yaml]",
      plan: "workload plan [sandbox.yaml]",
      explain: "workload explain <intent.yaml> --capabilities <signed-host-capabilities.json> --trust-policy <policy.json> --candidate-digest <sha256>",
      run: "workload run [sandbox.yaml|spec.json] --workload-ir <admitted-ir.json> [--spec-sha256 <hex>]",
      probe: "workload probe [sandbox.yaml] [--kind readiness|liveness]",
      list: "workload list [--all] [--filter status|name|image|id|exited=value]",
      create: "workload create --name <name> --workload-ir <file> <image> -- <command...>",
      events: "workload events <name> [--after <sequence>] [--limit <count>] [--follow]",
      stats: "workload stats <name>",
      inspect: "workload inspect <name>",
      logs: "workload logs <name> [--tail <count>]",
      exec: "workload exec <name> -- <command...>",
      shell: "workload shell <name> [--shell /bin/sh]",
      start: "workload start <name> --workload-ir <admitted-ir.json>",
      stop: "workload stop <name>",
      restart: "workload restart <name> --workload-ir <admitted-ir.json>",
      wait: "workload wait <name> [--timeout-ms 120000]",
      remove: "workload remove <name> [--force]",
    },
  },
  compatibility: {
    summary: "Report or preview bounded source compatibility without executing a build, pulling an image, or starting a runtime.",
    actions: {
      report: "compatibility report <Dockerfile|Containerfile> [--format dockerfile]",
      preview: "compatibility preview <source> --format dockerfile|compose|kubernetes",
      "build-plan": "compatibility build-plan <Dockerfile> --build-context <dir> --build-arguments <arguments.json> --builder-request <builder-request.json>",
      "import-ir": "compatibility import-ir <source> --format compose|dockerfile|kubernetes [--build-plan <plan.json> --build-context <dir> --build-arguments <arguments.json> --oci-layout <dir> --build-receipt <receipt.json> --build-trust-policy <policy.json>] --capabilities <signed-host-capabilities.json> --trust-policy <policy.json> --candidate-digest <sha256>",
      equivalence: "compatibility equivalence <left-source> <right-source> --left-format dockerfile|compose|kubernetes --right-format dockerfile|compose|kubernetes",
    },
  },
  capability: {
    summary: "Verify owner-signed, bounded host capability publications.",
    actions: {
      verify: "capability verify <signed-host-capabilities.json> --trust-policy <policy.json> --intent <intent.yaml> --candidate-digest <sha256>",
    },
  },
  executor: {
    summary: "Verify an owner-signed, exact native executor release qualification.",
    actions: {
      verify: "executor verify <signed-qualification.json> --trust-policy <policy.json> --workload-ir <admitted-ir.json> --candidate-digest <sha256>",
    },
  },
  "host-acceptance": {
    summary: "Prepare and finalize exact-candidate supported-host isolation acceptance.",
    actions: {
      prepare: "host-acceptance prepare --workload-ir <executor-qualified-ir.json> --candidate-version <semver> --candidate-digest <sha256> --backend linux-crun|windows-hcs --host-id <id> --host-os <os> --host-kernel <kernel> --host-arch <arch>",
      finalize: "host-acceptance finalize <signed-receipt.json> --trust-policy <policy.json> --plan <plan.json>",
    },
  },
  "release-acceptance": {
    summary: "Prepare and finalize exact-candidate clean-host release acceptance",
    actions: {
      prepare: "release-acceptance prepare --candidate-version <semver> --candidate-digest <sha256> --host-id <id> --host-os <os> --host-kernel <kernel> --host-arch <arch> --mac-policy selinux-enforcing|apparmor-enforce|windows-acl --package-name <name> --package-digest <sha256> --package-media-type <type> --sbom-name <name> --sbom-digest <sha256> --sbom-media-type <type> --provenance-name <name> --provenance-digest <sha256> --provenance-media-type <type> --baseline-digest <sha256> --backup-scope-digest <sha256> --previous-version <semver>",
      finalize: "release-acceptance finalize <signed-receipt.json> --trust-policy <policy.json> --plan <plan.json>",
    },
  },
  image: {
    summary: "Manage verified OCI images in the Sandbox content store.",
    actions: {
      list: "image list",
      inspect: "image inspect <name>",
      verify: "image verify <name>",
      "trust verify": "image trust verify <signed-referrer-receipt.json> --trust-policy <policy.json> --subject-digest <sha256> --reference <digest-pinned-reference>",
      "trust verify-payloads": "image trust verify-payloads <signed-referrer-receipt.json> --trust-policy <policy.json> --payload-set <payload-set.json> --subject-digest <sha256> --reference <digest-pinned-reference>",
      "trust verify-transparency": "image trust verify-transparency <signed-referrer-receipt.json> --trust-policy <policy.json> --payload-set <payload-set.json> --registry-evidence <evidence.json> --transparency-policy <policy.json> --candidate-version <semver> --subject-digest <sha256> --reference <digest-pinned-reference>",
      "trust bind-workload": "image trust bind-workload <signed-referrer-receipt.json> --trust-policy <policy.json> --workload-ir <admitted-ir.json> [--replay-ledger <absolute-path>]",
      pull: "image pull <name>",
      remove: "image remove <name> [--force]",
      export: "image export <reference> <oci-layout-directory>",
      import: "image import <oci-layout-directory> --name <reference>",
    },
  },
  secret: {
    summary: "Manage protected local secrets.",
    actions: {
      list: "secret list",
      set: "secret set <name> (--stdin|--file <path>)",
      remove: "secret remove <name>",
    },
  },
  wasm: {
    summary: "Assess, run, and verify bounded WebAssembly evidence through a capability-gated native HTTP Function provider.",
    actions: {
      version: "wasm version",
      "config list": "wasm config list",
      "config inspect": "wasm config inspect <profile>",
      assess: "wasm assess <artifact.wasm> [--profile ai-untrusted]",
      inspect: "wasm inspect <artifact.wasm> [--profile ai-untrusted]",
      run: "wasm run <artifact.wasm> [--profile ai-untrusted] [--timeout-ms 5000] [--show-receipt]",
      function: "wasm function ingress check|serve --config <owner-only.json> | ingress pki preflight --request <owner-only.json> | provider probe|apply|inspect|delete [--request <owner-only.json>] | assess|invoke <artifact.wasm> --manifest <manifest.json> [--request <request.json>] (durable Gateway, TLS1.3 mTLS ingress, standard wasi:http)",
      verify: "wasm verify",
      evidence: "wasm evidence identity | remove-latest <receipt-id> --receipt-digest <sha256> | export|verify-bundle <directory>",
    },
  },
  conformance: {
    summary: "Check Sandbox container and Wasmtime runtime readiness.",
    actions: {
      runtime: "conformance runtime",
    },
  },
};

const ROOT_COMMANDS = {
  cleanup: "Reconcile interrupted agent jobs without automatic retries.",
  history:"View verified container lifecycle events.",
  diff:"Compare the last two journal transitions.",
  diagnose:"Summarize container journal failures.",
  doctor: "Inspect Sandbox container, Wasmtime, and secret-provider readiness.",
  validate: "Validate a Sandbox manifest.",
  plan: "Preview a native Sandbox execution plan.",
  explain: "Compile a Workload Intent and explain the fail-closed isolation decision.",
  run: "Run a Sandbox container or bounded Wasmtime workload.",
  probe: "Run a readiness or liveness probe in a Sandbox container.",
  ps: "List Sandbox containers.",
  create: "Create an admitted container without starting it.",
  events: "Read a container lifecycle history.",
  inspect: "Inspect a Sandbox container.",
  logs: "Read Sandbox container logs.",
  stats: "Read Sandbox container resource statistics.",
  exec: "Execute a command in a running Sandbox container.",
  shell: "Open a shell in a running Sandbox container.",
  start: "Start a Sandbox container.",
  stop: "Stop a Sandbox container.",
  restart: "Restart a Sandbox container.",
  wait: "Wait for a Sandbox container to stop.",
  rm: "Remove a Sandbox container.",
  tui: "Open the keyboard-driven Linux terminal console.",
  commands: "Print the machine-readable CLI contract.",
  completion: "Generate shell completion for powershell, bash, or zsh.",
  help: "Show global or command-group help.",
  version: "Print the Sandbox CLI version.",
};

const WORKLOAD_ACTIONS = {
  validate: "validate",
  plan: "plan",
  explain: "explain",
  run: "run",
  probe: "probe",
  list: "ps",
  create: "create",
  events: "events",
  ps: "ps",
  stats: "stats",
  inspect: "inspect",
  logs: "logs",
  exec: "exec",
  shell: "shell",
  start: "start",
  stop: "stop",
  restart: "restart",
  wait: "wait",
  remove: "rm",
  rm: "rm",
};

const RESOURCE_ACTIONS = {
  list: "ls",
  remove: "rm",
};

export function createCommandCatalog(version) {
  return {
    schemaVersion: "2.0",
    product: "Sandbox Runtime",
    executable: "sandbox",
    version,
    grammar: "noun action [target] [options]",
    runtimeOwnership: "sandbox-native",
    rootCommands: ROOT_COMMANDS,
    groups: GROUPS,
    globalOptions: {
      "--output table|json": "Select human or machine-readable output.",
      "--json": "Alias for --output json.",
      "--help, -h": "Show help.",
      "--version": "Show version.",
    },
    exitCodes: EXIT_CODES,
  };
}

function usageError(createUsageError, message) {
  throw createUsageError(message);
}

function normalizeOutput(args, createUsageError) {
  for (let index = 0; index < args.length; index += 1) {
    let value;
    let consumed = 0;
    if (args[index] === "--output" || args[index] === "-o") {
      if (index === args.length - 1) {
        usageError(createUsageError, `${args[index]} requires a value.`);
      }
      value = args[index + 1];
      consumed = 2;
    } else if (args[index].startsWith("--output=")) {
      value = args[index].slice("--output=".length);
      consumed = 1;
    } else {
      continue;
    }

    if (!["json", "table"].includes(value)) {
      usageError(
        createUsageError,
        `Unsupported output "${value}". Use table or json.`,
      );
    }
    args.splice(index, consumed);
    if (value === "json" && !args.includes("--json")) args.push("--json");
    index -= 1;
  }
}

export function normalizeCliArguments(argv, createUsageError) {
  const boundary = argv.indexOf("--");
  const args = boundary < 0 ? [...argv] : argv.slice(0, boundary);
  normalizeOutput(args, createUsageError);
  if (boundary >= 0) args.push(...argv.slice(boundary));
  if (args[0] === "workload") {
    const action = args[1];
    if (!action) {
      usageError(createUsageError, "workload requires an action.");
    }
    const command = WORKLOAD_ACTIONS[action];
    if (!command) {
      usageError(createUsageError, `Unknown workload action "${action}".`);
    }
    return [command, ...args.slice(2)];
  }
  if (["image", "secret"].includes(args[0])) {
    const mapped = RESOURCE_ACTIONS[args[1]];
    if (mapped) args[1] = mapped;
  }
  return args;
}

export function renderCommandCatalog(catalog) {
  const lines = [
    `${catalog.product} ${catalog.version}`,
    "",
    "Command grammar: noun action [target] [options]",
    "",
  ];
  for (const [group, definition] of Object.entries(catalog.groups)) {
    lines.push(`${group}  ${definition.summary}`);
    for (const usage of Object.values(definition.actions)) {
      lines.push(`  sandbox ${usage}`);
    }
    lines.push("");
  }
  lines.push("Use `sandbox commands --json` for the complete CLI contract.");
  return `${lines.join("\n")}\n`;
}

export function renderTopicHelp(catalog, topic) {
  const definition = catalog.groups[topic];
  if (!definition) return undefined;
  const lines = [
    `Sandbox ${topic}`,
    "",
    definition.summary,
    "",
    "Usage:",
    ...Object.values(definition.actions).map((usage) => `  sandbox ${usage}`),
    "",
    "Common options: --output table|json",
  ];
  return `${lines.join("\n")}\n`;
}

function completionWords(catalog) {
  return [
    ...Object.keys(catalog.rootCommands),
    ...Object.keys(catalog.groups),
    "--help",
    "--version",
    "--output",
    "--json",
  ];
}

export function renderCompletion(catalog, shell) {
  const roots = completionWords(catalog).join(" ");
  const actions = Object.fromEntries(
    Object.entries(catalog.groups).map(([group, definition]) => [
      group,
      Object.keys(definition.actions).join(" "),
    ]),
  );
  if (shell === "powershell") {
    const cases = Object.entries(actions)
      .map(
        ([group, words]) =>
          `      '${group}' { $candidates = '${words}'.Split(' ') }`,
      )
      .join("\n");
    return `Register-ArgumentCompleter -Native -CommandName sandbox -ScriptBlock {
  param($wordToComplete, $commandAst, $cursorPosition)
  $parts = @($commandAst.CommandElements | ForEach-Object { $_.Value })
  $candidates = '${roots}'.Split(' ')
  if ($parts.Count -ge 2) {
    switch ($parts[1]) {
${cases}
    }
  }
  $candidates | Where-Object { $_ -like "$wordToComplete*" } |
    ForEach-Object {
      [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
`;
  }
  if (shell === "bash") {
    return `_sandbox_complete() {
  local current="\${COMP_WORDS[COMP_CWORD]}"
  local words="${roots}"
  case "\${COMP_WORDS[1]}" in
${Object.entries(actions)
  .map(([group, words]) => `    ${group}) words="${words}" ;;`)
  .join("\n")}
  esac
  COMPREPLY=( $(compgen -W "$words" -- "$current") )
}
complete -F _sandbox_complete sandbox
`;
  }
  if (shell === "zsh") {
    return `#compdef sandbox
_arguments '1:command:(${roots})' '*::arg:->args'
`;
  }
  return undefined;
}
