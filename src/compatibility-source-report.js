import { createHash } from "node:crypto";
import { constants as fsConstants } from "node:fs";
import { lstat, open } from "node:fs/promises";
import path from "node:path";
import { TextDecoder } from "node:util";
import { SandboxError, ValidationError } from "./errors.js";

export const compatibilitySourceReportSchemas = Object.freeze({
  report: "sandbox.compatibility-source-report/v1",
  dockerfileSubset: "sandbox.dockerfile-subset/v1",
});

const MAXIMUM_SOURCE_BYTES = 512 * 1024;
const MAXIMUM_PHYSICAL_LINES = 8192;
const MAXIMUM_LOGICAL_INSTRUCTIONS = 2048;
const MAXIMUM_LINE_BYTES = 8192;
const MAXIMUM_CONTINUATION_LINES = 64;
const OCI_REFERENCE = /^(?!.*:\/\/)(?!.*\$\{)(?!.*\s)[a-zA-Z0-9][a-zA-Z0-9._/:@+-]{0,2047}$/u;
const STAGE_ALIAS = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/u;
const ENVIRONMENT_NAME = /^[A-Za-z_][A-Za-z0-9_]*$/u;
const SAFE_SIGNAL = /^(?:SIG(?:TERM|INT|QUIT|HUP)|(?:1|2|3|15))$/u;
const SUPPORTED_FORMATS = new Set(["dockerfile"]);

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

function sha256(value) {
  return `sha256:${createHash("sha256").update(value).digest("hex")}`;
}

function documentDigest(value) {
  return sha256(JSON.stringify(canonical(value)));
}

function validationError(message) {
  return new ValidationError([message]);
}

export function decodeCompatibilitySourceUtf8(buffer) {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(buffer).replace(/^\uFEFF/u, "");
  } catch {
    throw validationError("Compatibility source must be valid UTF-8 text.");
  }
}

export async function readBoundedCompatibilitySourceFile(filename) {
  const resolved = path.resolve(filename);
  let before;
  try {
    before = await lstat(resolved);
  } catch (error) {
    throw validationError(`Cannot inspect compatibility source: ${error.message}`);
  }
  if (before.isSymbolicLink() || !before.isFile()) {
    throw new SandboxError("Compatibility source must be a regular file, not a link or special file.", {
      code: "COMPATIBILITY_SOURCE_UNSAFE",
      exitCode: 2,
    });
  }
  if (before.size < 1 || before.size > MAXIMUM_SOURCE_BYTES) {
    throw validationError(`Compatibility source must contain 1-${MAXIMUM_SOURCE_BYTES} bytes.`);
  }

  const noFollow = fsConstants.O_NOFOLLOW ?? 0;
  let handle;
  try {
    handle = await open(resolved, fsConstants.O_RDONLY | noFollow);
    const during = await handle.stat();
    if (!during.isFile() || during.size < 1 || during.size > MAXIMUM_SOURCE_BYTES) {
      throw validationError(`Compatibility source must contain 1-${MAXIMUM_SOURCE_BYTES} bytes.`);
    }
    const allocation = Buffer.alloc(Math.min(during.size + 1, MAXIMUM_SOURCE_BYTES + 1));
    let offset = 0;
    while (offset < allocation.length) {
      const { bytesRead } = await handle.read(
        allocation,
        offset,
        allocation.length - offset,
        offset,
      );
      if (bytesRead === 0) break;
      offset += bytesRead;
    }
    if (offset > MAXIMUM_SOURCE_BYTES) {
      throw validationError(`Compatibility source cannot exceed ${MAXIMUM_SOURCE_BYTES} bytes.`);
    }
    const after = await handle.stat();
    if (after.size !== during.size || after.mtimeMs !== during.mtimeMs) {
      throw new SandboxError("Compatibility source changed while it was being read.", {
        code: "COMPATIBILITY_SOURCE_CHANGED",
        exitCode: 2,
      });
    }
    return {
      resolved,
      buffer: allocation.subarray(0, offset),
    };
  } finally {
    await handle?.close();
  }
}

function hasLineContinuation(line) {
  const trimmed = line.replace(/[ \t]+$/u, "");
  const match = /(\\+)$/u.exec(trimmed);
  return Boolean(match && match[1].length % 2 === 1);
}

export function parseDockerfileLogicalInstructions(text) {
  if (/[\u0000\u0008\u000B\u000C\u000E-\u001F\u007F]/u.test(text)) {
    throw validationError("Compatibility source contains prohibited control characters.");
  }
  const physical = text.replace(/\r\n?/gu, "\n").split("\n");
  if (physical.length > MAXIMUM_PHYSICAL_LINES) {
    throw validationError(`Compatibility source cannot exceed ${MAXIMUM_PHYSICAL_LINES} physical lines.`);
  }
  for (const [index, line] of physical.entries()) {
    if (Buffer.byteLength(line, "utf8") > MAXIMUM_LINE_BYTES) {
      throw validationError(`Physical line ${index + 1} exceeds ${MAXIMUM_LINE_BYTES} bytes.`);
    }
  }

  const instructions = [];
  const parserDirectives = [];
  let buffer = "";
  let startLine = 0;
  let continuationCount = 0;
  let seenInstruction = false;

  for (let index = 0; index < physical.length; index += 1) {
    const physicalLine = physical[index];
    const trimmed = physicalLine.trim();
    if (!buffer && (!trimmed || trimmed.startsWith("#"))) {
      if (!seenInstruction && /^#\s*(?:syntax|escape)\s*=/iu.test(trimmed)) {
        parserDirectives.push({ line: index + 1, value: trimmed });
      }
      continue;
    }
    if (!buffer) startLine = index + 1;
    const continuation = hasLineContinuation(physicalLine);
    const fragment = continuation
      ? physicalLine.replace(/[ \t]+$/u, "").slice(0, -1)
      : physicalLine;
    buffer += `${buffer ? " " : ""}${fragment.trim()}`;
    continuationCount += 1;
    if (continuationCount > MAXIMUM_CONTINUATION_LINES) {
      throw validationError(`Instruction beginning at line ${startLine} exceeds ${MAXIMUM_CONTINUATION_LINES} continuation lines.`);
    }
    if (continuation) continue;

    const match = /^([A-Za-z]+)\s+([\s\S]+)$/u.exec(buffer);
    if (!match) {
      throw validationError(`Line ${startLine} is not a valid Dockerfile instruction.`);
    }
    instructions.push({
      instruction: match[1].toUpperCase(),
      operand: match[2].trim(),
      startLine,
      endLine: index + 1,
    });
    if (instructions.length > MAXIMUM_LOGICAL_INSTRUCTIONS) {
      throw validationError(`Compatibility source cannot exceed ${MAXIMUM_LOGICAL_INSTRUCTIONS} logical instructions.`);
    }
    seenInstruction = true;
    buffer = "";
    continuationCount = 0;
  }
  if (buffer) throw validationError(`Instruction beginning at line ${startLine} has a dangling continuation.`);
  if (instructions.length === 0) throw validationError("Compatibility source has no instructions.");
  return { instructions, parserDirectives, physicalLineCount: physical.length };
}

function jsonExecForm(operand, field, blockers) {
  if (!operand.startsWith("[")) {
    blockers.push(`${field}_SHELL_FORM_UNSUPPORTED`);
    return { form: "shell", argumentCount: null, argumentsDigest: null };
  }
  let values;
  try {
    values = JSON.parse(operand);
  } catch {
    blockers.push(`${field}_JSON_INVALID`);
    return { form: "invalid-json", argumentCount: null, argumentsDigest: null };
  }
  if (!Array.isArray(values) || values.length < 1 || values.length > 128 ||
      values.some((value) => typeof value !== "string" || value.length > 4096 || /[\u0000-\u001F\u007F]/u.test(value))) {
    blockers.push(`${field}_JSON_ARRAY_INVALID`);
    return { form: "invalid-json", argumentCount: null, argumentsDigest: null };
  }
  return {
    form: "exec",
    argumentCount: values.length,
    argumentsDigest: documentDigest(values),
  };
}

function parseFrom(operand, blockers) {
  if (/^--/u.test(operand)) {
    blockers.push("FROM_FLAGS_UNSUPPORTED");
    return { reference: null, alias: null };
  }
  const match = /^(\S+)(?:\s+[Aa][Ss]\s+(\S+))?$/u.exec(operand);
  const reference = match?.[1] ?? "";
  const atIndex = reference.indexOf("@");
  const digestSuffixValid = atIndex === -1 || /@sha256:[a-f0-9]{64}$/u.test(reference);
  if (!match || !OCI_REFERENCE.test(reference) || !digestSuffixValid) {
    blockers.push("FROM_REFERENCE_NOT_IMMUTABLE_OR_LITERAL");
    return { reference: null, alias: null };
  }
  const alias = match[2] ?? null;
  if (alias && !STAGE_ALIAS.test(alias)) blockers.push("FROM_STAGE_ALIAS_INVALID");
  return { reference, alias };
}

function parseExpose(operand, blockers) {
  const ports = [];
  for (const value of operand.split(/\s+/u)) {
    const match = /^(\d{1,5})(?:\/(tcp|udp))?$/iu.exec(value);
    const port = match ? Number(match[1]) : 0;
    if (!match || port < 1 || port > 65535) {
      blockers.push("EXPOSE_PORT_INVALID");
      continue;
    }
    ports.push(`${port}/${(match[2] ?? "tcp").toLowerCase()}`);
  }
  return [...new Set(ports)].sort((a, b) => a.localeCompare(b));
}

function parseEnvironmentKeys(operand, blockers) {
  const first = /^([A-Za-z_][A-Za-z0-9_]*)(?:=|\s+)/u.exec(operand);
  if (!first) {
    blockers.push("ENV_SYNTAX_INVALID");
    return [];
  }
  const keys = [];
  const assignment = /(?:^|\s)([A-Za-z_][A-Za-z0-9_]*)=/gu;
  for (const match of operand.matchAll(assignment)) keys.push(match[1]);
  if (keys.length === 0) keys.push(first[1]);
  blockers.push("ENV_VALUES_REQUIRE_EXPLICIT_WORKLOAD_INTENT");
  return [...new Set(keys)].sort();
}

function finding(item, category, support, code, summary, metadata = {}) {
  return {
    line: { start: item.startLine, end: item.endLine },
    instruction: item.instruction,
    category,
    support,
    code,
    summary,
    metadata,
  };
}

export function reportDockerfileCompatibility(text, {
  sourceName = "Dockerfile",
  sourceBytes = Buffer.byteLength(text, "utf8"),
  sourceDigest = sha256(Buffer.from(text, "utf8")),
} = {}) {
  if (typeof text !== "string") throw validationError("Dockerfile source must be text.");
  const parsed = parseDockerfileLogicalInstructions(text);
  const findings = [];
  const blockers = [];
  const warnings = [];
  const stages = [];
  let currentStage = null;
  let runtime = null;

  for (const directive of parsed.parserDirectives) {
    if (/^#\s*escape\s*=/iu.test(directive.value) && !/^#\s*escape\s*=\s*\\\s*$/iu.test(directive.value)) {
      blockers.push("NONSTANDARD_ESCAPE_DIRECTIVE_UNSUPPORTED");
    } else if (/^#\s*syntax\s*=/iu.test(directive.value)) {
      warnings.push("SYNTAX_FRONTEND_NOT_EXECUTED");
    }
  }

  for (const item of parsed.instructions) {
    if (item.operand.includes("<<")) blockers.push("HEREDOC_UNSUPPORTED");
    if (item.instruction === "FROM") {
      const stageBlockers = [];
      const from = parseFrom(item.operand, stageBlockers);
      blockers.push(...stageBlockers);
      currentStage = {
        index: stages.length,
        alias: from.alias,
        baseReference: from.reference,
        baseReferenceDigest: from.reference ? sha256(from.reference) : null,
        instructionCount: 1,
      };
      stages.push(currentStage);
      runtime = {
        user: null,
        workdir: null,
        entrypoint: null,
        command: null,
        exposedPorts: [],
        stopSignal: null,
        environmentKeys: [],
      };
      findings.push(finding(item, "stage", stageBlockers.length ? "blocked" : "supported", "FROM_REPORTED", "Base stage reference reported without resolving or pulling it.", {
        stageIndex: currentStage.index,
        alias: from.alias,
        referenceDigest: currentStage.baseReferenceDigest,
      }));
      continue;
    }

    if (!currentStage) {
      blockers.push("INSTRUCTION_BEFORE_FROM");
      findings.push(finding(item, "syntax", "blocked", "INSTRUCTION_BEFORE_FROM", "Instructions before FROM are not in the supported subset."));
      continue;
    }
    currentStage.instructionCount += 1;

    if (["RUN", "COPY", "ADD"].includes(item.instruction)) {
      warnings.push(`${item.instruction}_BUILD_STEP_NOT_EXECUTED`);
      findings.push(finding(item, "build-only", "reported-only", `${item.instruction}_NOT_EXECUTED`, "Build instruction reported by digest; Sandbox does not execute source builds.", {
        operandDigest: sha256(item.operand),
      }));
      continue;
    }
    if (item.instruction === "ARG") {
      const name = /^([A-Za-z_][A-Za-z0-9_]*)(?:=|$)/u.exec(item.operand)?.[1] ?? null;
      if (!name) blockers.push("ARG_SYNTAX_INVALID");
      findings.push(finding(item, "build-only", name ? "reported-only" : "blocked", "ARG_DEFAULT_NOT_EMITTED", "Build argument name is reported; its value is never emitted or resolved.", { name }));
      continue;
    }
    if (["LABEL", "MAINTAINER"].includes(item.instruction)) {
      findings.push(finding(item, "metadata", "reported-only", `${item.instruction}_VALUE_NOT_EMITTED`, "Metadata values are intentionally omitted from the report.", {
        operandDigest: sha256(item.operand),
      }));
      continue;
    }
    if (item.instruction === "WORKDIR") {
      const valid = item.operand.startsWith("/") && !item.operand.includes("\\") &&
        !item.operand.includes("$") && !item.operand.split("/").some((segment) => segment === "..") &&
        !/[\u0000-\u001F\u007F]/u.test(item.operand);
      if (!valid) blockers.push("WORKDIR_MUST_BE_LITERAL_ABSOLUTE_PATH");
      else runtime.workdir = item.operand.replace(/\/{2,}/gu, "/");
      findings.push(finding(item, "runtime", valid ? "supported" : "blocked", "WORKDIR_REPORTED", "Final-stage working directory reported.", {
        absolute: valid,
        path: valid ? runtime.workdir : null,
      }));
      continue;
    }
    if (item.instruction === "USER") {
      const valid = /^\S+$/u.test(item.operand) && !item.operand.includes("$");
      const root = /^(?:0|root)(?::(?:0|root))?$/iu.test(item.operand);
      if (!valid) blockers.push("USER_MUST_BE_LITERAL");
      if (root) blockers.push("ROOT_USER_PROHIBITED");
      if (valid && !root) runtime.user = item.operand;
      findings.push(finding(item, "runtime", valid && !root ? "supported" : "blocked", root ? "ROOT_USER_PROHIBITED" : "USER_REPORTED", "Final-stage execution identity reported.", {
        user: valid && !root ? item.operand : null,
      }));
      continue;
    }
    if (["ENTRYPOINT", "CMD"].includes(item.instruction)) {
      const itemBlockers = [];
      const parsedExec = jsonExecForm(item.operand, item.instruction, itemBlockers);
      blockers.push(...itemBlockers);
      if (item.instruction === "ENTRYPOINT") runtime.entrypoint = parsedExec;
      else runtime.command = parsedExec;
      findings.push(finding(item, "runtime", itemBlockers.length ? "blocked" : "supported", `${item.instruction}_REPORTED`, "Only JSON exec-form process arguments are supported; values are represented by digest.", parsedExec));
      continue;
    }
    if (item.instruction === "EXPOSE") {
      const itemBlockers = [];
      const ports = parseExpose(item.operand, itemBlockers);
      blockers.push(...itemBlockers);
      runtime.exposedPorts = [...new Set([...runtime.exposedPorts, ...ports])].sort();
      findings.push(finding(item, "runtime", itemBlockers.length ? "blocked" : "supported", "EXPOSE_REPORTED", "Declared container ports reported without opening host firewall or publishing ports.", { ports }));
      continue;
    }
    if (item.instruction === "STOPSIGNAL") {
      const valid = SAFE_SIGNAL.test(item.operand);
      if (!valid) blockers.push("STOPSIGNAL_UNSUPPORTED");
      else runtime.stopSignal = item.operand.toUpperCase();
      findings.push(finding(item, "runtime", valid ? "supported" : "blocked", "STOPSIGNAL_REPORTED", "Graceful stop signal reported.", { signal: valid ? runtime.stopSignal : null }));
      continue;
    }
    if (item.instruction === "ENV") {
      const itemBlockers = [];
      const keys = parseEnvironmentKeys(item.operand, itemBlockers);
      blockers.push(...itemBlockers);
      runtime.environmentKeys = [...new Set([...runtime.environmentKeys, ...keys])].sort();
      findings.push(finding(item, "runtime", "operator-action", "ENV_VALUE_NOT_EMITTED", "Environment values are never copied; declare them explicitly in Workload Intent or Vault references.", { keys }));
      continue;
    }
    if (item.instruction === "HEALTHCHECK" && /^NONE$/iu.test(item.operand)) {
      findings.push(finding(item, "runtime", "supported", "HEALTHCHECK_DISABLED", "No image healthcheck is requested."));
      continue;
    }
    if (["VOLUME", "ONBUILD", "SHELL", "HEALTHCHECK"].includes(item.instruction)) {
      const code = `${item.instruction}_UNSUPPORTED`;
      blockers.push(code);
      findings.push(finding(item, "runtime", "blocked", code, "Instruction requires semantics outside the Dockerfile reporting subset."));
      continue;
    }

    const code = `UNKNOWN_INSTRUCTION_${item.instruction}`;
    blockers.push(code);
    findings.push(finding(item, "syntax", "blocked", code, "Unknown instructions fail closed."));
  }

  if (stages.length === 0) blockers.push("FROM_REQUIRED");
  if (stages.length > 32) blockers.push("STAGE_LIMIT_EXCEEDED");
  const uniqueBlockers = [...new Set(blockers)].sort();
  const uniqueWarnings = [...new Set(warnings)].sort();
  const report = {
    schema: compatibilitySourceReportSchemas.report,
    subset: compatibilitySourceReportSchemas.dockerfileSubset,
    format: "dockerfile",
    mode: "report-only",
    runtimeDependency: false,
    input: {
      name: path.basename(sourceName),
      digest: sourceDigest,
      sizeBytes: sourceBytes,
      physicalLineCount: parsed.physicalLineCount,
      logicalInstructionCount: parsed.instructions.length,
    },
    status: uniqueBlockers.length === 0 ? "SUPPORTED_SUBSET" : "UNSUPPORTED",
    compatible: uniqueBlockers.length === 0,
    stages,
    finalStageRuntime: runtime,
    findings,
    blockers: uniqueBlockers,
    warnings: uniqueWarnings,
    guarantees: {
      executesBuild: false,
      pullsImages: false,
      startsRuntime: false,
      emitsEnvironmentValues: false,
      admitsWorkloadIr: false,
    },
  };
  return Object.freeze({ ...report, reportDigest: documentDigest(report) });
}

export async function loadCompatibilitySourceReport(filename, { format = "dockerfile" } = {}) {
  const normalizedFormat = String(format).toLowerCase();
  if (!SUPPORTED_FORMATS.has(normalizedFormat)) {
    throw new SandboxError(`Unsupported compatibility format "${format}".`, {
      code: "COMPATIBILITY_FORMAT_UNSUPPORTED",
      exitCode: 2,
      details: { supported: [...SUPPORTED_FORMATS] },
    });
  }
  const { resolved, buffer } = await readBoundedCompatibilitySourceFile(filename);
  const text = decodeCompatibilitySourceUtf8(buffer);
  return reportDockerfileCompatibility(text, {
    sourceName: path.basename(resolved),
    sourceBytes: buffer.length,
    sourceDigest: sha256(buffer),
  });
}
