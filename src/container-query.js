import { SandboxError } from "./errors.js";
import { containerStates, verifyLifecycleEvent } from "./native/contracts.js";

function usage(message) {
  throw new SandboxError(message, { code: "INVALID_USAGE", exitCode: 2 });
}

// Alternatives of one filter are ORed. Different filters are ANDed.
// Never build a regexp from operator input or search secrets/environment values.
export function containerFilter(filters) {
  const criteria = new Map();
  if (filters.length > 32) usage("At most 32 filters are supported.");
  for (const raw of filters) {
    const at = raw.indexOf("=");
    const key = raw.slice(0, at);
    const value = raw.slice(at + 1);
    if (at < 1 || !["status","name","id","image","exited"].includes(key) ||
        !value || value.length > 512 || /[\x00-\x1f\x7f]/.test(value)) {
      usage("Use --filter status|name|id|image|exited=value.");
    }
    if (key === "status" && !containerStates.includes(value)) usage("Unknown container status.");
    if (key === "exited" && (!/^(0|[1-9]\d{0,2})$/.test(value) || Number(value) > 255)) {
      usage("Exit status must be an integer from 0 to 255.");
    }
    if (!criteria.has(key)) criteria.set(key, new Set());
    criteria.get(key).add(value);
  }
  return record => {
    for (const [key, alternatives] of criteria) {
      const hit = [...alternatives].some(value => {
        switch (key) {
          case "id": return record.id.startsWith(value);
          case "name": return (record.name ?? record.id).includes(value);
          case "status": return record.state === value;
          case "image": return record.image?.reference === value || record.image?.digest === value;
          case "exited": return ["exited","failed","stopped"].includes(record.state) &&
            record.exitCode === Number(value);
        }
      });
      if (!hit) return false;
    }
    return true;
  };
}

export function eventQuery(name, after = "0", limit = "100") {
  if (!/^[A-Za-z0-9][a-zA-Z0-9_.:-]{0,127}$/.test(name ?? "") ||
      !/^(0|[1-9]\d*)$/.test(after) || !Number.isSafeInteger(Number(after)) ||
      !/^[1-9]\d{0,2}$/.test(limit) || Number(limit) > 500) {
    usage("events needs a container, --after <nonnegative sequence>, and --limit 1..500.");
  }
  return {containerId:name, afterSequence:Number(after), limit:Number(limit)};
}

// Sequences in the lifecycle journal are per container. Read one overlapping
// event for non-initial pages so a discontinuity is never silently skipped.
export async function readEvents(client, context, query) {
  const { containerId, afterSequence, limit } = query;
  const overlap = afterSequence ? 1 : 0;
  const result = await client.watchEvents({
    context, containerId, afterSequence: afterSequence - overlap, limit: limit + overlap + 1,
  });
  const invalid = () => { throw new SandboxError("Container event history is incomplete or invalid.",
    { code: "EVENT_HISTORY_INVALID", exitCode: 1 }); };
  if (result?.schema !== "sandbox.native.event-list/v1" ||
      !Array.isArray(result.events) || result.events.length < overlap ||
      result.events.length > limit + overlap + 1) invalid();
  let previous = null;
  const items = [];
  let nextHash = query.afterHash ?? null;
  for (const [index, event] of result.events.entries()) {
    if (event?.aggregateId !== containerId || event.sequence !== afterSequence - overlap + index + 1) invalid();
    if (index === 0 && overlap && query.afterHash && event.hash !== query.afterHash) invalid();
    try { verifyLifecycleEvent(event, previous); } catch { invalid(); }
    previous = event;
    if (index >= overlap && items.length < limit) {
      const {sequence, occurredAt, type, transition} = event;
      nextHash = event.hash;
      // No payload, operation context, command line or credentials in the CLI report.
      items.push({sequence, occurredAt, type, from:transition.from, to:transition.to,
        ...(query.includeEventHash===true ? {cursorHash:event.hash} : {}),
        ...(query.classifyRestart && event.operation?.source==="sandbox-native-container-restart" && transition.to==="running" ? {restart:true} : {})});
    }
  }
  return {schema:"sandbox.container-events/v1",containerId,events:items,
    ...(query.includeEventHash===true && result.events.length>limit+overlap ?
      {nextPendingAt:result.events[limit+overlap].occurredAt,nextPendingHash:result.events[limit+overlap].hash} : {}),
    nextAfter:items.at(-1)?.sequence ?? afterSequence, nextHash, hasMore:result.events.length > limit + overlap};
}

export async function* followEvents(client, contextFactory, query, { signal, pause } = {}) {
  let cursor = query;
  let interval = 500;
  while (!signal?.aborted) {
    const page = await readEvents(client, contextFactory(), cursor);
    for (const item of page.events) {
      if (signal?.aborted) return;
      yield item;
      if (item.to === "deleted") return;
    }
    cursor = { ...cursor, afterSequence:page.nextAfter, afterHash:page.nextHash };
    if (page.hasMore || signal?.aborted) continue;
    interval = page.events.length ? 500 : Math.min(interval * 2, 5000);
    await (pause ? pause(interval) : new Promise(resolve=>setTimeout(resolve,interval)));
  }
}
