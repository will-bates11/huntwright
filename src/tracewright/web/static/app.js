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
  if (!response.ok) {
    throw new Error("request failed");
  }
  return response.json();
}

function severity(value) {
  return `<span class="sev ${value || "low"}">${value || ""}</span>`;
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
    .map(([label, value]) => `<div class="stat"><span>${label}</span><strong>${value ?? 0}</strong></div>`)
    .join("");
}

function renderAlerts(alerts) {
  alertsEl.innerHTML = (alerts || [])
    .map(
      (alert) =>
        `<tr><td>${alert.start || ""}</td><td>${severity(alert.severity)}</td><td>${alert.analytic_id}</td><td>${alert.title}</td></tr>`,
    )
    .join("");
}

function renderTimeline(chain) {
  titleEl.textContent = chain.title || "Chain";
  summaryEl.textContent = chain.summary || "";
  timelineEl.innerHTML = (chain.timeline || [])
    .map(
      (item) =>
        `<li><div>${item.time || ""} ${severity(item.severity)}</div><strong>${item.title || ""}</strong><div class="muted">${item.detail || ""}</div></li>`,
    )
    .join("");
}

function renderGraph(graph) {
  const ctx = canvas.getContext("2d");
  const width = canvas.width;
  const height = canvas.height;
  ctx.clearRect(0, 0, width, height);
  const nodes = (graph.nodes || []).map((node, index) => ({
    ...node,
    x: 80 + ((index * 140) % (width - 120)),
    y: 50 + (index % 3) * 80,
  }));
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
    ctx.fillText(`${node.type}: ${node.label}`, node.x + 12, node.y + 4);
  }
  entityList.innerHTML = nodes.map((node) => `<li>${node.type}: ${node.label}</li>`).join("");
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
        `<li><button type="button" data-id="${chain.chain_id}">${chain.title}<div class="muted">${chain.start || ""}</div></button></li>`,
    )
    .join("");
  chainsEl.querySelectorAll("button").forEach((button) => {
    button.addEventListener("click", () => selectChain(button.dataset.id, button));
  });
}

async function init() {
  const summary = await getJson("/api/summary");
  renderStats(summary);
  const chains = summary.attack_chains || [];
  fillChains(chains);
  if (chains.length) {
    renderTimeline(chains[0]);
    const first = chainsEl.querySelector("button");
    if (first) first.classList.add("active");
    renderGraph(summary.graph || { nodes: [], edges: [] });
  }
  renderAlerts(summary.alert_list || []);
}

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
  const head = `<tr>${payload.columns.map((column) => `<th>${column}</th>`).join("")}</tr>`;
  const body = payload.rows
    .map((row) => `<tr>${row.map((cell) => `<td>${cell ?? ""}</td>`).join("")}</tr>`)
    .join("");
  huntTable.innerHTML = `<table>${head}${body}</table>`;
});

init();
