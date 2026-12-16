const chainsEl = document.querySelector("#chains");
const timelineEl = document.querySelector("#timeline");
const titleEl = document.querySelector("#chain-title");
const summaryEl = document.querySelector("#chain-summary");
const statsEl = document.querySelector("#stats");
const alertsEl = document.querySelector("#alerts");
const canvas = document.querySelector("#graph");
const entityList = document.querySelector("#entity-list");
const huntError = document.querySelector("#hunt-error");
const huntTable = document.querySelector("#hunt-table");

async function getJson(url) {
  const response = await fetch(url);
  if (response.status === 401) {
    window.location.assign("/login");
    throw new Error("signed out");
  }
  if (!response.ok) {
    throw new Error("request failed");
  }
  return response.json();
}

// Every value below comes from logs or rules, so it is escaped before it goes into markup.
function esc(value) {
  return String(value ?? "").replace(/[&<>"']/g, (ch) => `&#${ch.charCodeAt(0)};`);
}

const SEVERITIES = new Set(["critical", "high", "medium", "low", "info"]);

function severity(value) {
  const level = SEVERITIES.has(value) ? value : "low";
  return `<span class="sev ${level}">${esc(value)}</span>`;
}

function renderStats(summary) {
  document.querySelector("#case-name").textContent = summary.case || "Case";
  document.querySelector("#span").textContent = `${summary.first_event || ""} to ${summary.last_event || ""}`;
  const cards = [
    ["Events", summary.events],
    ["Deduped", summary.deduped_events],
    ["Alerts", summary.alerts],
    ["Chains", summary.chains],
  ];
  statsEl.innerHTML = cards
    .map(([label, value]) => `<div class="stat"><span>${esc(label)}</span><strong>${esc(value ?? 0)}</strong></div>`)
    .join("");
}

function renderAlerts(alerts) {
  alertsEl.innerHTML = (alerts || [])
    .map(
      (alert) =>
        `<tr class="alert-row" data-id="${esc(alert.alert_id)}" tabindex="0" title="Show the events behind this alert">` +
        `<td>${esc(alert.start)}</td><td>${severity(alert.severity)}</td><td>${esc(alert.analytic_id)}</td><td>${esc(alert.title)}</td></tr>`,
    )
    .join("");
  alertsEl.querySelectorAll("tr.alert-row").forEach((row) => {
    row.addEventListener("click", () => toggleEvidence(row));
    row.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        toggleEvidence(row);
      }
    });
  });
}

const EVIDENCE_HEADINGS = {
  matched: "Matched events",
  window: "Events in the alert window with the same entities",
};

function evidenceText(line) {
  const parts = [line.time || ""];
  for (const key of ["action", "outcome", "user", "target_user", "source_ip", "host", "target", "url_path", "http_status"]) {
    if (line[key] !== undefined && line[key] !== "") parts.push(`${key}=${line[key]}`);
  }
  if (line.command_line) parts.push(`command=${line.command_line}`);
  else if (line.process) parts.push(`process=${line.process}`);
  if (line.file) parts.push(`from ${line.file}${line.line ? `:${line.line}` : ""}`);
  return parts.join(" ");
}

function renderEvidence(cell, evidence) {
  cell.replaceChildren();
  const found = evidence || { kind: "none", total: 0, events: [] };
  const heading = document.createElement("div");
  heading.className = "muted";
  if (!found.events || !found.events.length) {
    heading.textContent = "No stored events match this alert.";
    cell.append(heading);
    return;
  }
  const shown = found.events.length;
  const label = EVIDENCE_HEADINGS[found.kind] || "Events";
  heading.textContent = shown < found.total ? `${label}, ${shown} of ${found.total}:` : `${label}:`;
  const list = document.createElement("ul");
  list.className = "evidence";
  for (const line of found.events) {
    const item = document.createElement("li");
    const code = document.createElement("code");
    code.textContent = evidenceText(line);
    item.append(code);
    list.append(item);
  }
  cell.append(heading, list);
}

async function toggleEvidence(row) {
  const next = row.nextElementSibling;
  if (next && next.classList.contains("evidence-row")) {
    next.remove();
    row.classList.remove("open");
    return;
  }
  const detail = document.createElement("tr");
  detail.className = "evidence-row";
  const cell = document.createElement("td");
  cell.colSpan = 4;
  cell.textContent = "Loading events...";
  detail.append(cell);
  row.after(detail);
  row.classList.add("open");
  try {
    const alert = await getJson(`/api/alerts/${encodeURIComponent(row.dataset.id)}`);
    renderEvidence(cell, alert.evidence);
  } catch {
    cell.textContent = "Could not load the events for this alert.";
  }
}

function renderTimeline(chain) {
  titleEl.textContent = chain.title || "Chain";
  summaryEl.textContent = chain.summary || "";
  timelineEl.innerHTML = (chain.timeline || [])
    .map(
      (item) =>
        `<li><div>${esc(item.time)} ${severity(item.severity)}</div><strong>${esc(item.title)}</strong><div class="muted">${esc(item.detail)}</div></li>`,
    )
    .join("");
}

function renderGraph(graph) {
  const ctx = canvas.getContext("2d");
  const source = graph.nodes || [];
  const row = 28;
  const placed = source
    .filter((node) => Number.isFinite(node.y))
    .map((node) => ({
      ...node,
      x: Number.isFinite(node.x) ? node.x : 28,
      y: node.y,
    }));
  const height = Math.max(280, 36 + placed.length * row);
  canvas.width = 880;
  canvas.height = height;
  const width = canvas.width;
  ctx.clearRect(0, 0, width, height);
  const nodes = placed;
  const byId = Object.fromEntries(nodes.map((node) => [node.id, node]));
  ctx.strokeStyle = "#3d516b";
  ctx.lineWidth = 2;
  for (const edge of graph.edges || []) {
    const left = byId[edge.source];
    const right = byId[edge.target];
    if (!left || !right) continue;
    ctx.beginPath();
    ctx.moveTo(left.x, left.y);
    ctx.lineTo(right.x, right.y);
    ctx.stroke();
  }
  for (const node of nodes) {
    ctx.fillStyle = "#e0a45a";
    ctx.beginPath();
    ctx.arc(node.x, node.y, 8, 0, Math.PI * 2);
    ctx.fill();
    ctx.fillStyle = "#e8eef6";
    ctx.font = "13px sans-serif";
    const marker = node.privileged ? " (privileged)" : "";
    ctx.fillText(`${node.type}: ${node.label}${marker}`, node.x + 12, node.y + 4);
  }
  entityList.innerHTML = source
    .map((node) => {
      const marker = node.privileged ? " (privileged in snapshot)" : "";
      return `<li>${esc(node.type)}: ${esc(node.label)}${marker}</li>`;
    })
    .join("");
}

async function selectChain(chainId, button) {
  document.querySelectorAll("#chains button").forEach((item) => item.classList.remove("active"));
  if (button) button.classList.add("active");
  const chain = await getJson(`/api/chains/${encodeURIComponent(chainId)}`);
  renderTimeline(chain);
  renderGraph(await getJson(`/api/graph?chain=${encodeURIComponent(chainId)}`));
}

function fillChains(chains) {
  if (!chains.length) {
    chainsEl.innerHTML = "<li>No chains yet. Run detect first.</li>";
    return;
  }
  chainsEl.innerHTML = chains
    .map(
      (chain) =>
        `<li><button type="button" data-id="${esc(chain.chain_id)}">${esc(chain.title)}<div class="muted">${esc(chain.start)}</div></button></li>`,
    )
    .join("");
  chainsEl.querySelectorAll("button").forEach((button) => {
    button.addEventListener("click", () => selectChain(button.dataset.id, button));
  });
}

const chainState = { offset: 0, limit: 50, total: 0 };
const alertState = { offset: 0, limit: 50, total: 0 };

function pageText(state) {
  if (!state.total) return "0";
  const start = state.offset + 1;
  const end = Math.min(state.offset + state.limit, state.total);
  return `${start}-${end} of ${state.total}`;
}

async function loadChains() {
  const payload = await getJson(`/api/chains?limit=${chainState.limit}&offset=${chainState.offset}`);
  chainState.total = payload.total || 0;
  fillChains(payload.chains || []);
  document.querySelector("#chains-page").textContent = pageText(chainState);
  document.querySelector("#chains-prev").disabled = chainState.offset <= 0;
  document.querySelector("#chains-next").disabled = chainState.offset + chainState.limit >= chainState.total;
}

async function loadAlerts() {
  const payload = await getJson(`/api/alerts?limit=${alertState.limit}&offset=${alertState.offset}`);
  alertState.total = payload.total || 0;
  renderAlerts(payload.alerts || []);
  document.querySelector("#alerts-page").textContent = pageText(alertState);
  document.querySelector("#alerts-prev").disabled = alertState.offset <= 0;
  document.querySelector("#alerts-next").disabled = alertState.offset + alertState.limit >= alertState.total;
}

async function init() {
  const summary = await getJson("/api/summary");
  renderStats(summary);
  document.querySelector("#sign-out").hidden = !summary.sign_in;
  if (summary.selected) {
    renderTimeline(summary.selected);
    renderGraph(summary.graph || { nodes: [], edges: [] });
  }
  await loadChains();
  await loadAlerts();
  if (summary.selected) {
    const open = chainsEl.querySelector(`button[data-id="${CSS.escape(summary.selected.chain_id)}"]`);
    if (open) open.classList.add("active");
  }
}

document.querySelector("#chains-prev").addEventListener("click", () => {
  chainState.offset = Math.max(0, chainState.offset - chainState.limit);
  loadChains();
});
document.querySelector("#chains-next").addEventListener("click", () => {
  if (chainState.offset + chainState.limit < chainState.total) {
    chainState.offset += chainState.limit;
    loadChains();
  }
});
document.querySelector("#alerts-prev").addEventListener("click", () => {
  alertState.offset = Math.max(0, alertState.offset - alertState.limit);
  loadAlerts();
});
document.querySelector("#alerts-next").addEventListener("click", () => {
  if (alertState.offset + alertState.limit < alertState.total) {
    alertState.offset += alertState.limit;
    loadAlerts();
  }
});

document.querySelector("#sign-out").addEventListener("click", async () => {
  await fetch("/logout", { method: "POST", headers: { "X-Tracewright-Client": "local" } });
  window.location.assign("/login");
});

document.querySelector("#hunt-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  huntError.textContent = "";
  const response = await fetch("/api/hunt", {
    method: "POST",
    headers: { "Content-Type": "application/json", "X-Tracewright-Client": "local" },
    body: JSON.stringify({ sql: document.querySelector("#hunt-sql").value, limit: 50 }),
  });
  const payload = await response.json();
  if (!response.ok) {
    huntError.textContent = payload.error || "query failed";
    huntTable.innerHTML = "";
    return;
  }
  const head = `<tr>${payload.columns.map((column) => `<th>${esc(column)}</th>`).join("")}</tr>`;
  const body = payload.rows
    .map((row) => `<tr>${row.map((cell) => `<td>${esc(cell)}</td>`).join("")}</tr>`)
    .join("");
  huntTable.innerHTML = `<table>${head}${body}</table>`;
});

init();
