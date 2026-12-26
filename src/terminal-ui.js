const CSI = "\u001b[";

const keys = {
  up: `${CSI}A`,
  down: `${CSI}B`,
  right: `${CSI}C`,
  left: `${CSI}D`,
  enter: "\r",
  escape: "\u001b",
};

function stripAnsi(value) {
  return String(value ?? "").replace(/\u001b\[[0-9;]*m/g, "");
}

function cellWidth(value) {
  let width = 0;
  for (const character of stripAnsi(value)) {
    const point = character.codePointAt(0);
    width += point > 0xff ? 2 : 1;
  }
  return width;
}

function clip(value, width) {
  const input = stripAnsi(value).replace(/[\r\n\t]+/g, " ");
  if (cellWidth(input) <= width) return input;
  if (width <= 1) return input.slice(0, width);
  let result = "";
  let used = 0;
  for (const character of input) {
    const size = character.codePointAt(0) > 0xff ? 2 : 1;
    if (used + size > width - 1) break;
    result += character;
    used += size;
  }
  return `${result}…`;
}

function pad(value, width) {
  const clipped = clip(value, width);
  return `${clipped}${" ".repeat(Math.max(0, width - cellWidth(clipped)))}`;
}

function compact(value) {
  if (value === null || value === undefined) return "-";
  if (typeof value === "boolean") return value ? "yes" : "no";
  if (typeof value === "string" || typeof value === "number") return String(value);
  if (Array.isArray(value)) return value.length === 0 ? "[]" : `${value.length} items`;
  return Object.entries(value)
    .slice(0, 3)
    .map(([key, entry]) => `${key}=${compact(entry)}`)
    .join(" ");
}

function candidateRows(value) {
  if (Array.isArray(value)) return value;
  if (!value || typeof value !== "object") return [{ value }];
  for (const key of [
    "items", "rows", "workloads", "containers", "nodes", "drivers",
    "functions", "images", "volumes", "networks", "secrets", "grants",
    "records", "entries", "runtimes",
  ]) {
    if (Array.isArray(value[key])) return value[key];
  }
  return Object.entries(value).map(([name, entry]) =>
    entry && typeof entry === "object" && !Array.isArray(entry)
      ? { name, ...entry }
      : { name, value: entry });
}

function rowLabel(row, index) {
  if (!row || typeof row !== "object") return String(row ?? `row-${index + 1}`);
  for (const key of ["name", "Name", "id", "ID", "driverId", "nodeId", "runtime", "type", "key"]) {
    if (row[key] !== undefined && row[key] !== null) return String(row[key]);
  }
  return `item-${index + 1}`;
}

function detailLines(row) {
  if (row === undefined) return ["No data returned by the product command."];
  if (row === null || typeof row !== "object") return [compact(row)];
  return Object.entries(row).flatMap(([key, value]) => {
    if (value && typeof value === "object") {
      const serialized = JSON.stringify(value, null, 2);
      return [`${key}:`, ...serialized.split("\n").map((line) => `  ${line}`)];
    }
    return [`${key}: ${compact(value)}`];
  });
}

function helpLines(state) {
  if (state.mode === "actions") {
    return ["ACTION MENU", "", "Up/Down  choose", "Enter    execute", "Esc      cancel"];
  }
  if (state.mode === "confirm") {
    return ["CONFIRM", "", "Y        continue", "N/Esc    cancel", "", "No action runs", "without confirmation."];
  }
  if (state.mode === "modal") {
    return ["DETAIL / RESULT", "", "Up/Down  scroll", "Esc      close"];
  }
  return [
    "KEYBOARD", "",
    "Left/Right  view", "Up/Down     item", "Enter       details",
    "A           actions", "R           refresh", "?           help",
    "Q/Esc       quit", "", "Auto refresh is on.", "No sample rows are used.",
  ];
}

function style(enabled, code, value) {
  return enabled ? `${CSI}${code}m${value}${CSI}0m` : value;
}

function resultText(result) {
  if (!result) return "No command result.";
  const lines = [];
  if (result.command) lines.push(`$ ${result.command}`, "");
  if (result.stdout) lines.push(...String(result.stdout).trimEnd().split("\n"));
  if (result.stderr) lines.push(...String(result.stderr).trimEnd().split("\n"));
  if (!result.stdout && !result.stderr && result.data !== undefined) {
    lines.push(JSON.stringify(result.data, null, 2));
  }
  lines.push("", `Exit: ${result.ok ? "success" : "failed"}${result.timedOut ? " (timeout)" : ""}`);
  return lines.join("\n");
}

export function renderTerminalFrame(config, state, dimensions = {}) {
  const width = Math.max(80, Math.min(180, dimensions.width ?? process.stdout.columns ?? 120));
  const height = Math.max(24, Math.min(60, dimensions.height ?? process.stdout.rows ?? 32));
  const inner = width - 2;
  const leftWidth = Math.max(20, Math.min(28, Math.floor(inner * 0.22)));
  const rightWidth = Math.max(22, Math.min(30, Math.floor(inner * 0.24)));
  const centerWidth = inner - leftWidth - rightWidth - 2;
  const bodyHeight = height - 7;
  const accent = config.accent ?? "36;1";
  const color = state.color !== false;
  const border = style(color, accent, "+" + "-".repeat(inner) + "+");
  const divider = style(color, accent,
    "+" + "-".repeat(leftWidth) + "+" + "-".repeat(centerWidth) + "+" + "-".repeat(rightWidth) + "+");
  const title = `${config.product.toUpperCase()} TERMINAL CONSOLE`;
  const live = state.loading ? "REFRESHING" : state.lastResult?.ok ? "LIVE" : "DEGRADED";
  const headerText = `${title}  v${config.version}`;
  const hostText = `${state.hostname ?? "host"} | ${live}`;
  const header = `|${pad(headerText, inner - cellWidth(hostText) - 1)} ${pad(hostText, cellWidth(hostText))}|`;
  const tabs = config.views.map((view, index) =>
    index === state.viewIndex ? `[${view.label}]` : ` ${view.label} `).join(" ");
  const tabLine = `|${pad(tabs, inner)}|`;

  const rows = state.rows ?? [];
  const selected = rows[state.rowIndex];
  const left = ["ITEMS", ""];
  if (rows.length === 0) left.push("  (no rows)");
  const maxItems = Math.max(1, bodyHeight - 2);
  const offset = Math.max(0, Math.min(state.rowOffset ?? 0, Math.max(0, rows.length - maxItems)));
  for (let index = offset; index < Math.min(rows.length, offset + maxItems); index += 1) {
    left.push(`${index === state.rowIndex ? ">" : " "} ${rowLabel(rows[index], index)}`);
  }

  let center;
  if (state.mode === "modal") {
    center = [state.modalTitle ?? "DETAIL", "", ...(state.modalText ?? "").split("\n")];
  } else if (state.mode === "actions") {
    center = ["AVAILABLE ACTIONS", ""];
    if ((state.actions ?? []).length === 0) center.push("No actions for this item.");
    for (let index = 0; index < (state.actions ?? []).length; index += 1) {
      const action = state.actions[index];
      center.push(`${index === state.actionIndex ? ">" : " "} ${action.label}${action.dangerous ? "  [confirm]" : ""}`);
    }
  } else if (state.mode === "confirm") {
    center = ["CONFIRM STATE CHANGE", "", state.pendingAction?.label ?? "", "", "Press Y to continue or N to cancel."];
  } else {
    center = [config.views[state.viewIndex].label.toUpperCase(), "", ...detailLines(selected ?? state.data)];
  }
  if (state.help) center = ["HELP", "", ...helpLines({ mode: "normal" }), "", `View command: ${state.lastResult?.command ?? "-"}`];

  const right = helpLines(state);
  const scroll = state.modalScroll ?? 0;
  if (state.mode === "modal" && scroll > 0) center = center.slice(scroll);
  const body = [];
  for (let index = 0; index < bodyHeight; index += 1) {
    const leftValue = left[index] ?? "";
    const centerValue = center[index] ?? "";
    const rightValue = right[index] ?? "";
    const marker = index > 1 && leftValue.startsWith(">") ? "7" : null;
    const leftCell = marker ? style(color, marker, pad(leftValue, leftWidth)) : pad(leftValue, leftWidth);
    body.push(`|${leftCell}|${pad(centerValue, centerWidth)}|${pad(rightValue, rightWidth)}|`);
  }
  const status = state.message || state.lastResult?.message ||
    (state.lastResult?.ok ? `Updated ${state.updatedAt ?? "now"}` : state.lastResult?.stderr || "Command unavailable");
  const statusLine = `|${pad(` ${status}`, inner)}|`;
  return [border, header, tabLine, divider, ...body, divider, statusLine, border].join("\n");
}

function parseArguments(argv, views) {
  const options = { snapshot: false, color: true, viewIndex: 0, refreshMs: 5000 };
  const args = [...argv];
  while (args.length > 0) {
    const value = args.shift();
    if (value === "--snapshot") options.snapshot = true;
    else if (value === "--no-color") options.color = false;
    else if (value === "--help" || value === "-h") options.help = true;
    else if (value === "--view") {
      const name = args.shift();
      const index = views.findIndex((view) => view.id === name);
      if (index === -1) throw new Error(`Unknown TUI view: ${name ?? ""}`);
      options.viewIndex = index;
    } else if (value === "--refresh-ms") {
      const refreshMs = Number(args.shift());
      if (!Number.isInteger(refreshMs) || refreshMs < 1000 || refreshMs > 60000) {
        throw new Error("--refresh-ms must be an integer from 1000 through 60000");
      }
      options.refreshMs = refreshMs;
    } else throw new Error(`Unknown TUI option: ${value}`);
  }
  return options;
}

export async function runTerminalUi(config, argv = []) {
  const options = parseArguments(argv, config.views);
  if (options.help) {
    process.stdout.write(`${config.product} terminal console\n\nUsage:\n  ${config.executable} tui [--view <name>] [--refresh-ms 5000]\n  ${config.executable} tui --snapshot [--view <name>] [--no-color]\n\nKeys: Left/Right view, Up/Down item, Enter details, A actions, R refresh, Q quit.\n`);
    return 0;
  }
  if (!options.snapshot && (!process.stdin.isTTY || !process.stdout.isTTY)) {
    process.stderr.write(`Error: ${config.executable} tui requires an interactive TTY. Use --snapshot for a one-shot status frame.\n`);
    return 2;
  }

  const state = {
    viewIndex: options.viewIndex,
    rowIndex: 0,
    rowOffset: 0,
    data: null,
    rows: [],
    mode: "normal",
    color: options.color && !process.env.NO_COLOR,
    loading: false,
    help: false,
    hostname: config.hostname,
    message: "Loading live product state...",
  };
  let closed = false;
  let timer;

  const draw = () => {
    const frame = renderTerminalFrame(config, state);
    if (options.snapshot) process.stdout.write(`${frame}\n`);
    else process.stdout.write(`${CSI}H${frame}`);
  };
  const refresh = async () => {
    if (state.loading || closed) return;
    state.loading = true;
    state.message = "Refreshing live product state...";
    if (!options.snapshot) draw();
    try {
      const result = await config.views[state.viewIndex].load();
      state.lastResult = result;
      state.data = result.ok ? result.data : {status:"unavailable", reason: result.stderr?.trim().split("\n")[0]?.slice(0,150) || "Command failed"};
      state.rows = candidateRows(state.data);
      state.rowIndex = Math.min(state.rowIndex, Math.max(0, state.rows.length - 1));
      state.rowOffset = Math.min(state.rowOffset, state.rowIndex);
      state.message = result.ok
        ? `${result.command} | ${state.rows.length} item(s)`
        : `${result.command} | ${result.timedOut ? "timed out" : "failed"}`;
      state.updatedAt = new Date().toLocaleTimeString();
    } catch (error) {
      state.lastResult = { ok: false, stderr: error.message, command: "internal adapter" };
      state.data = { error: error.message };
      state.rows = candidateRows(state.data);
      state.message = `Refresh failed: ${error.message}`;
    } finally {
      state.loading = false;
      draw();
    }
  };

  await refresh();
  if (options.snapshot) return state.lastResult?.ok ? 0 : 1;

  process.stdout.write(`${CSI}?1049h${CSI}?25l${CSI}2J`);
  draw();
  const cleanup = () => {
    if (closed) return;
    closed = true;
    clearInterval(timer);
    process.stdin.setRawMode(false);
    process.stdin.pause();
    process.stdout.write(`${CSI}?25h${CSI}?1049l`);
  };

  return await new Promise((resolve) => {
    const exit = () => { cleanup(); resolve(0); };
    const executeAction = async (action) => {
      state.loading = true;
      state.mode = "normal";
      state.message = `Running: ${action.label}`;
      draw();
      const result = await action.run();
      state.loading = false;
      state.mode = "modal";
      state.modalTitle = action.label;
      state.modalText = resultText(result);
      state.modalScroll = 0;
      state.message = result.ok ? "Action completed." : "Action failed.";
      draw();
    };
    const onData = async (buffer) => {
      const input = buffer.toString("utf8");
      if (state.loading) return;
      if (state.mode === "confirm") {
        if (input.toLowerCase() === "y") await executeAction(state.pendingAction);
        else if (input.toLowerCase() === "n" || input === keys.escape) {
          state.mode = "actions";
          state.pendingAction = null;
          draw();
        }
        return;
      }
      if (state.mode === "modal") {
        if (input === keys.escape || input.toLowerCase() === "q" || input === keys.enter) {
          state.mode = "normal";
          await refresh();
        } else if (input === keys.up) state.modalScroll = Math.max(0, state.modalScroll - 1);
        else if (input === keys.down) state.modalScroll += 1;
        draw();
        return;
      }
      if (state.mode === "actions") {
        if (input === keys.escape || input.toLowerCase() === "q") state.mode = "normal";
        else if (input === keys.up) state.actionIndex = Math.max(0, state.actionIndex - 1);
        else if (input === keys.down) state.actionIndex = Math.min(state.actions.length - 1, state.actionIndex + 1);
        else if (input === keys.enter && state.actions[state.actionIndex]) {
          const action = state.actions[state.actionIndex];
          if (action.dangerous) {
            state.mode = "confirm";
            state.pendingAction = action;
          } else await executeAction(action);
        }
        draw();
        return;
      }
      if (input.toLowerCase() === "q" || input === keys.escape) return exit();
      if (input === "?") state.help = !state.help;
      else if (input.toLowerCase() === "r") await refresh();
      else if (input === keys.left || input === keys.right) {
        const delta = input === keys.left ? -1 : 1;
        state.viewIndex = (state.viewIndex + delta + config.views.length) % config.views.length;
        state.rowIndex = 0;
        state.rowOffset = 0;
        state.help = false;
        await refresh();
      } else if (input === keys.up) {
        state.rowIndex = Math.max(0, state.rowIndex - 1);
        if (state.rowIndex < state.rowOffset) state.rowOffset = state.rowIndex;
      } else if (input === keys.down) {
        state.rowIndex = Math.min(state.rows.length - 1, state.rowIndex + 1);
        const visible = Math.max(1, (process.stdout.rows ?? 32) - 9);
        if (state.rowIndex >= state.rowOffset + visible) state.rowOffset = state.rowIndex - visible + 1;
      } else if (input === keys.enter) {
        state.mode = "modal";
        state.modalTitle = rowLabel(state.rows[state.rowIndex], state.rowIndex);
        state.modalText = JSON.stringify(state.rows[state.rowIndex] ?? state.data, null, 2);
        state.modalScroll = 0;
      } else if (input.toLowerCase() === "a") {
        state.actions = config.views[state.viewIndex].actions?.(state.rows[state.rowIndex], state.lastResult) ?? [];
        state.actionIndex = 0;
        state.mode = "actions";
      }
      draw();
    };
    process.stdin.setRawMode(true);
    process.stdin.resume();
    process.stdin.on("data", onData);
    process.once("SIGINT", exit);
    process.once("SIGTERM", exit);
    process.stdout.on("resize", draw);
    timer = setInterval(() => { if (state.mode === "normal") void refresh(); }, options.refreshMs);
    timer.unref?.();
  });
}
