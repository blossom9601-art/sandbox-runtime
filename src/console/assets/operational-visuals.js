const STATUS_TONES = new Set(["success", "info", "warning", "critical", "neutral", "healthy"]);

function node(document, tag, className, text) {
  const element = document.createElement(tag);
  if (className) element.className = className;
  if (text !== undefined && text !== null) element.textContent = String(text);
  return element;
}

function number(value, fallback = 0) {
  const parsed = Number(value);
  return Number.isFinite(parsed) ? parsed : fallback;
}

function tone(value) {
  const normalized = String(value || "neutral").toLowerCase();
  return STATUS_TONES.has(normalized) ? normalized : "neutral";
}

function addBadge(document, parent, label, valueTone = "neutral") {
  const badge = node(document, "span", "sw-ops-badge", label);
  badge.dataset.tone = tone(valueTone);
  parent.append(badge);
}

function renderAurora(document, canvas, data) {
  const metrics = node(document, "dl", "sw-ops-metrics");
  [
    ["Protocol", data.protocol || "—"],
    ["Latency", `${number(data.latencyMs)} ms`],
    ["Frame rate", `${number(data.framesPerSecond)} fps`],
    ["Bandwidth", `${number(data.bandwidthMbps)} Mbps`]
  ].forEach(([label, value]) => {
    const item = node(document, "div", "sw-ops-metric");
    item.append(node(document, "dt", "", label), node(document, "dd", "sw-ops-mono", value));
    metrics.append(item);
  });
  const series = Array.isArray(data.latencySeries) ? data.latencySeries.map(value => Math.max(0, number(value))) : [];
  const peak = Math.max(1, ...series);
  const bars = node(document, "div", "sw-ops-spark", null);
  bars.setAttribute("role", "img");
  bars.setAttribute("aria-label", `Session latency trend, peak ${peak} milliseconds`);
  series.forEach(value => {
    const bar = node(document, "span", "sw-ops-spark-bar");
    bar.style.setProperty("--sw-series-ratio", String(Math.max(0.06, value / peak)));
    bars.append(bar);
  });
  canvas.append(metrics, bars);
}

function renderCalyx(document, canvas, data) {
  const rack = node(document, "ol", "sw-rack");
  rack.setAttribute("aria-label", `${data.rack || "Rack"} equipment layout`);
  const total = Math.max(1, Math.min(60, Math.trunc(number(data.totalUnits, 42))));
  const occupancy = new Map();
  (Array.isArray(data.units) ? data.units : []).forEach(item => {
    const start = Math.max(1, Math.trunc(number(item.unit, 1)));
    const height = Math.max(1, Math.trunc(number(item.height, 1)));
    for (let offset = 0; offset < height; offset += 1) occupancy.set(start + offset, item);
  });
  for (let unit = total; unit >= 1; unit -= 1) {
    const item = occupancy.get(unit);
    const row = node(document, "li", "sw-rack-unit");
    row.append(node(document, "span", "sw-rack-index", `U${unit}`));
    const device = node(document, "span", "sw-rack-device", item ? item.label : "Available");
    device.dataset.tone = item ? tone(item.status) : "neutral";
    row.append(device);
    rack.append(row);
  }
  canvas.append(rack);
}

function renderDehlia(document, canvas, data) {
  const nodes = Array.isArray(data.nodes) ? data.nodes : [];
  const byId = new Map(nodes.map(item => [String(item.id), item]));
  const graph = node(document, "div", "sw-relationship-graph");
  graph.setAttribute("role", "list");
  (Array.isArray(data.relationships) ? data.relationships : []).forEach(relation => {
    const row = node(document, "div", "sw-relationship-row");
    row.setAttribute("role", "listitem");
    const from = byId.get(String(relation.from));
    const to = byId.get(String(relation.to));
    [from, to].forEach((item, index) => {
      if (index === 1) row.append(node(document, "span", "sw-relationship-link", relation.label || "related to"));
      const card = node(document, "span", "sw-relationship-node");
      card.append(node(document, "small", "", item?.type || "Unknown"), node(document, "strong", "", item?.label || "Unknown"));
      row.append(card);
    });
    graph.append(row);
  });
  canvas.append(graph);
}

function renderVirelia(document, canvas, data) {
  const timeline = node(document, "ol", "sw-attack-timeline");
  (Array.isArray(data.events) ? data.events : []).forEach(event => {
    const item = node(document, "li", "sw-attack-event");
    item.dataset.tone = tone(event.severity);
    const time = node(document, "time", "sw-ops-mono", event.time || "—");
    const content = node(document, "span", "sw-attack-content");
    content.append(node(document, "strong", "", event.label || "Security event"), node(document, "small", "sw-ops-mono", event.technique || "Unclassified"));
    item.append(time, content);
    timeline.append(item);
  });
  canvas.append(timeline);
}

function renderLumetria(document, canvas, data) {
  const total = Math.max(1, number(data.durationMs, 1));
  const trace = node(document, "div", "sw-trace");
  trace.setAttribute("aria-label", `Trace ${data.traceId || "unknown"}, ${total} milliseconds`);
  (Array.isArray(data.spans) ? data.spans : []).forEach(span => {
    const row = node(document, "div", "sw-trace-row");
    const label = node(document, "span", "sw-trace-label");
    label.append(node(document, "strong", "", span.service || "Service"), node(document, "small", "", span.operation || "operation"));
    const track = node(document, "span", "sw-trace-track");
    const bar = node(document, "span", "sw-trace-bar", `${number(span.durationMs)} ms`);
    bar.dataset.tone = tone(span.status);
    bar.style.setProperty("--sw-trace-start", `${Math.min(100, Math.max(0, number(span.startMs) / total * 100))}%`);
    bar.style.setProperty("--sw-trace-width", `${Math.max(3, Math.min(100, number(span.durationMs) / total * 100))}%`);
    track.append(bar);
    row.append(label, track);
    trace.append(row);
  });
  canvas.append(trace);
}

function renderLumetriaServiceMap(document, canvas, data) {
  const services = Array.isArray(data.services) ? data.services : [];
  const byId = new Map(services.map(service => [String(service.id), service]));
  const map = node(document, "div", "sw-service-map");
  map.setAttribute("role", "list");
  (Array.isArray(data.dependencies) ? data.dependencies : []).forEach(dependency => {
    const source = byId.get(String(dependency.from));
    const destination = byId.get(String(dependency.to));
    const row = node(document, "div", "sw-service-dependency");
    row.setAttribute("role", "listitem");
    const sourceNode = node(document, "span", "sw-service-node");
    sourceNode.dataset.tone = tone(source?.status);
    sourceNode.append(
      node(document, "strong", "", source?.label || "Unknown service"),
      node(document, "small", "sw-ops-mono", `${number(source?.requestsPerSecond)} req/s`)
    );
    const edge = node(document, "span", "sw-service-edge");
    edge.dataset.tone = number(dependency.errorRate) > 1 ? "critical" : number(dependency.errorRate) > 0 ? "warning" : "success";
    edge.append(
      node(document, "strong", "sw-ops-mono", `${number(dependency.latencyMs)} ms`),
      node(document, "small", "sw-ops-mono", `${number(dependency.errorRate)}% errors`)
    );
    const destinationNode = node(document, "span", "sw-service-node");
    destinationNode.dataset.tone = tone(destination?.status);
    destinationNode.append(
      node(document, "strong", "", destination?.label || "Unknown service"),
      node(document, "small", "sw-ops-mono", `${number(destination?.requestsPerSecond)} req/s`)
    );
    row.append(sourceNode, edge, destinationNode);
    map.append(row);
  });
  canvas.append(map);
}

function renderElowen(document, canvas, data) {
  const stages = node(document, "ol", "sw-deployment-flow");
  (Array.isArray(data.stages) ? data.stages : []).forEach(stage => {
    const item = node(document, "li", "sw-deployment-stage");
    item.dataset.tone = tone(stage.status);
    item.append(node(document, "strong", "sw-ops-mono", number(stage.devices)), node(document, "span", "", stage.label || "Stage"));
    stages.append(item);
  });
  const total = node(document, "p", "sw-deployment-total");
  total.append(node(document, "span", "", data.policy || "Policy"), node(document, "strong", "sw-ops-mono", `${number(data.totalDevices)} devices`));
  canvas.append(total, stages);
}

function renderElowenTreemap(document, canvas, data) {
  const groups = Array.isArray(data.groups) ? data.groups : [];
  const total = Math.max(1, groups.reduce((sum, group) => sum + Math.max(0, number(group.devices)), 0));
  const summary = node(document, "dl", "sw-endpoint-summary");
  [
    ["Endpoints", total],
    ["Compliant", groups.filter(group => ["success", "healthy"].includes(tone(group.status))).reduce((sum, group) => sum + number(group.devices), 0)],
    ["Attention", groups.filter(group => ["warning", "critical"].includes(tone(group.status))).reduce((sum, group) => sum + number(group.devices), 0)]
  ].forEach(([label, value]) => {
    const item = node(document, "div", "");
    item.append(node(document, "dt", "", label), node(document, "dd", "sw-ops-mono", value));
    summary.append(item);
  });
  const treemap = node(document, "div", "sw-endpoint-treemap");
  treemap.setAttribute("role", "list");
  groups.forEach(group => {
    const item = node(document, "div", "sw-endpoint-group");
    item.setAttribute("role", "listitem");
    item.dataset.tone = tone(group.status);
    item.style.setProperty("--sw-endpoint-weight", String(Math.max(1, number(group.devices))));
    item.setAttribute("aria-label", `${group.label || "Endpoint group"}, ${number(group.devices)} endpoints, risk ${number(group.riskScore)}`);
    item.append(
      node(document, "strong", "", group.label || "Endpoint group"),
      node(document, "span", "sw-ops-mono", `${number(group.devices)} endpoints`),
      node(document, "small", "sw-ops-mono", `Risk ${number(group.riskScore)}`)
    );
    treemap.append(item);
  });
  canvas.append(summary, treemap);
}

const RENDERERS = Object.freeze({
  "aurora-session": renderAurora,
  "calyx-rack": renderCalyx,
  "dehlia-relationships": renderDehlia,
  "virelia-attack-timeline": renderVirelia,
  "lumetria-trace": renderLumetria,
  "lumetria-service-map": renderLumetriaServiceMap,
  "elowen-deployment": renderElowen,
  "elowen-treemap": renderElowenTreemap
});

function renderState(document, target, state, message) {
  const status = node(document, "div", `sw-ops-state sw-ops-state-${state}`, message);
  status.setAttribute("role", state === "error" ? "alert" : "status");
  status.setAttribute("aria-live", state === "error" ? "assertive" : "polite");
  target.append(status);
}

export function renderOperationalVisualization(target, model) {
  if (!target || target.nodeType !== 1 || !target.ownerDocument) throw new TypeError("target must be an HTMLElement");
  const document = target.ownerDocument;
  const view = model && typeof model === "object" ? model : {};
  target.replaceChildren();
  target.classList.add("sw-ops-visual");
  target.dataset.visualKind = String(view.kind || "unknown");
  target.setAttribute("aria-label", String(view.title || "Operational visualization"));

  const header = node(document, "header", "sw-ops-header");
  const heading = node(document, "div", "");
  heading.append(node(document, "h3", "", view.title || "Operational visualization"));
  if (view.summary) heading.append(node(document, "p", "", view.summary));
  header.append(heading);
  addBadge(document, header, String(view.state || "ready"), view.state === "error" ? "critical" : "neutral");
  target.append(header);

  const state = view.state || "ready";
  if (state !== "ready") {
    const messages = { loading: "Loading current operational data", empty: "No operational data", error: view.error || "Operational data unavailable" };
    renderState(document, target, state, messages[state] || messages.empty);
    return;
  }
  const renderer = RENDERERS[view.kind];
  if (!renderer) {
    renderState(document, target, "error", "Unsupported visualization type");
    return;
  }
  const canvas = node(document, "div", "sw-ops-canvas");
  renderer(document, canvas, view.data || {});
  target.append(canvas);
}
