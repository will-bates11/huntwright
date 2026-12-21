const chainsEl = document.querySelector("#chains");
const timelineEl = document.querySelector("#timeline");
const titleEl = document.querySelector("#chain-title");
const summaryEl = document.querySelector("#chain-summary");
const statsEl = document.querySelector("#stats");
const alertsEl = document.querySelector("#alerts");
const entityList = document.querySelector("#entity-list");
const huntError = document.querySelector("#hunt-error");
const huntTable = document.querySelector("#hunt-table");

// The case this tab shows. The server keeps no current case: every request names its own,
// so opening another case here does not move anyone else, and a status or note goes to
// the case on screen. Kept for the tab only, so a new tab starts on the server's own case.
const CASE_KEY = "huntwright.case";

function chosenCase() {
  try {
    return window.sessionStorage.getItem(CASE_KEY) || "";
  } catch {
    return "";
  }
}

function rememberCase(name) {
  try {
    if (name) window.sessionStorage.setItem(CASE_KEY, name);
    else window.sessionStorage.removeItem(CASE_KEY);
  } catch {
    // Without tab storage the tab stays on the server's own case.
  }
}

function caseHeaders(extra) {
  const headers = { ...(extra || {}) };
  const name = chosenCase();
  if (name) headers["X-Huntwright-Case"] = name;
  return headers;
}

async function getJson(url) {
  const response = await fetch(url, { headers: caseHeaders() });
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

const STATUS_LABELS = {
  new: "New",
  investigating: "Investigating",
  escalated: "Escalated",
  false_positive: "False positive",
  benign: "Benign",
  resolved: "Resolved",
};

async function postJson(url, body) {
  const response = await fetch(url, {
    method: "POST",
    headers: caseHeaders({ "Content-Type": "application/json", "X-Huntwright-Client": "local" }),
    body: JSON.stringify(body),
  });
  if (response.status === 401) {
    window.location.assign("/login");
    throw new Error("signed out");
  }
  let payload = {};
  try {
    payload = await response.json();
  } catch {
    payload = {};
  }
  if (!response.ok) {
    throw new Error(payload.error || "request failed");
  }
  return payload;
}

function statusSelect(current) {
  const chosen = Object.hasOwn(STATUS_LABELS, current) ? current : "new";
  const options = Object.entries(STATUS_LABELS)
    .map(([value, label]) => `<option value="${esc(value)}"${value === chosen ? " selected" : ""}>${esc(label)}</option>`)
    .join("");
  return `<select class="status" aria-label="Triage status" data-saved="${esc(chosen)}">${options}</select>`;
}

// A viewer cannot change a status, so they are shown it as text, not as a control that is off.
function statusText(current) {
  const chosen = Object.hasOwn(STATUS_LABELS, current) ? current : "new";
  return `<span class="status-text">${esc(STATUS_LABELS[chosen])}</span>`;
}

function severity(value) {
  const level = SEVERITIES.has(value) ? value : "low";
  return `<span class="sev ${level}">${esc(value)}</span>`;
}

function renderStats(summary) {
  document.querySelector("#case-name").textContent = summary.case || "Case";
  document.querySelector("#span").textContent = `${summary.first_event || ""} to ${summary.last_event || ""}`;
  const triage = summary.triage || {};
  const open = (triage.new || 0) + (triage.investigating || 0) + (triage.escalated || 0);
  const cards = [
    ["Events", summary.events],
    ["Deduped", summary.deduped_events],
    ["Alerts", summary.alerts],
    ["Open alerts", open],
    ["Chains", summary.chains],
  ];
  if (summary.stale_triage) cards.push(["Triage on removed alerts", summary.stale_triage]);
  statsEl.innerHTML = cards
    .map(([label, value]) => `<div class="stat"><span>${esc(label)}</span><strong>${esc(value ?? 0)}</strong></div>`)
    .join("");
}

// False for an operator whose role is viewer. The server refuses their changes whatever
// the page shows; this only keeps controls that cannot work off the screen.
let canWrite = true;

function renderAlerts(alerts) {
  alertsEl.innerHTML = (alerts || [])
    .map(
      (alert) =>
        `<tr class="alert-row" data-id="${esc(alert.alert_id)}" tabindex="0" role="button" aria-expanded="false" title="Show the events behind this alert">` +
        `<td class="nowrap">${esc(alert.start)}</td><td>${severity(alert.severity)}</td><td>${esc(alert.analytic_id)}</td><td>${esc(alert.title)}</td>` +
        `<td>${canWrite ? statusSelect(alert.status) : statusText(alert.status)}</td></tr>`,
    )
    .join("");
  document.querySelector("#alerts-empty").hidden = Boolean(alerts && alerts.length);
  alertsEl.querySelectorAll("tr.alert-row").forEach((row) => {
    const select = row.querySelector("select.status");
    if (select) {
      select.addEventListener("click", (event) => event.stopPropagation());
      select.addEventListener("keydown", (event) => event.stopPropagation());
      select.addEventListener("change", () => changeStatus(row, select));
    }
    row.addEventListener("click", () => toggleEvidence(row));
    row.addEventListener("keydown", (event) => {
      if (event.key === "Enter" || event.key === " ") {
        event.preventDefault();
        toggleEvidence(row);
      }
    });
  });
}

async function changeStatus(row, select) {
  const previous = select.dataset.saved || "new";
  select.disabled = true;
  try {
    const saved = await postJson("/api/triage", { alert_id: row.dataset.id, status: select.value });
    select.dataset.saved = saved.status;
    const summary = await refreshSummary();
    // The case list shows open counts, which this change has just moved.
    if (summary.can_switch) await loadCases(summary.case);
    if (alertState.status) await loadAlerts();
  } catch (error) {
    select.value = previous;
    window.alert(`Could not change the status: ${error.message}`);
  } finally {
    select.disabled = false;
  }
}

const EVIDENCE_HEADINGS = {
  matched: "Matched events",
  window: "Events in the alert window with the same entities",
};

const EVIDENCE_FIELDS = [
  ["action", "Action"],
  ["outcome", "Outcome"],
  ["user", "User"],
  ["target_user", "Target user"],
  ["source_ip", "Source address"],
  ["host", "Host"],
  ["target", "Target"],
  ["url_path", "Path"],
  ["http_status", "HTTP status"],
];

// One event as its time, then a label and a value for each field it has.
function evidenceItem(line) {
  const item = document.createElement("li");
  const when = document.createElement("div");
  when.className = "event-time";
  when.textContent = line.time || "";
  const fields = document.createElement("dl");
  fields.className = "fields";
  const add = (label, value) => {
    const name = document.createElement("dt");
    name.textContent = label;
    const shown = document.createElement("dd");
    shown.textContent = String(value);
    fields.append(name, shown);
  };
  for (const [key, label] of EVIDENCE_FIELDS) {
    if (line[key] !== undefined && line[key] !== null && line[key] !== "") add(label, line[key]);
  }
  if (line.command_line) add("Command", line.command_line);
  else if (line.process) add("Process", line.process);
  if (line.file) add("Source file", `${line.file}${line.line ? `, line ${line.line}` : ""}`);
  item.append(when, fields);
  return item;
}

function noteItem(note) {
  const item = document.createElement("li");
  const when = document.createElement("span");
  when.className = "muted";
  when.textContent = `${note.created_at || ""}${note.author ? ` ${note.author}` : ""} `;
  const text = document.createElement("span");
  text.className = "note-text";
  text.textContent = note.text || "";
  item.append(when, text);
  return item;
}

function renderHistory(cell, history) {
  if (!history || !history.length) return;
  const box = document.createElement("div");
  box.className = "notes";
  const heading = document.createElement("div");
  heading.className = "muted";
  heading.textContent = "Status changes:";
  const list = document.createElement("ul");
  for (const change of history) {
    const item = document.createElement("li");
    const who = change.author ? ` by ${change.author}` : "";
    item.textContent = `${change.changed_at || ""} ${change.status || ""}${who}`;
    list.append(item);
  }
  box.append(heading, list);
  cell.append(box);
}

function renderNotes(cell, alertId, notes) {
  const box = document.createElement("div");
  box.className = "notes";
  const heading = document.createElement("div");
  heading.className = "muted";
  heading.textContent = "Notes (secrets in a note are redacted before it is saved):";
  const list = document.createElement("ul");
  for (const note of notes || []) list.append(noteItem(note));
  const form = document.createElement("form");
  form.className = "note-form";
  const input = document.createElement("textarea");
  input.rows = 2;
  input.maxLength = 2000;
  input.setAttribute("aria-label", "New note");
  const button = document.createElement("button");
  button.type = "submit";
  button.textContent = "Add note";
  const error = document.createElement("p");
  error.className = "error";
  form.append(input, button, error);
  form.addEventListener("submit", async (event) => {
    event.preventDefault();
    error.textContent = "";
    button.disabled = true;
    try {
      const saved = await postJson("/api/notes", { alert_id: alertId, text: input.value });
      list.append(noteItem(saved));
      input.value = "";
    } catch (failure) {
      error.textContent = failure.message;
    } finally {
      button.disabled = false;
    }
  });
  // Keys typed in the note box must not reach the row's open and close handler.
  form.addEventListener("keydown", (event) => event.stopPropagation());
  box.append(heading, list);
  if (canWrite) box.append(form);
  cell.append(box);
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
  for (const line of found.events) list.append(evidenceItem(line));
  cell.append(heading, list);
}

async function toggleEvidence(row) {
  const next = row.nextElementSibling;
  if (next && next.classList.contains("evidence-row")) {
    next.remove();
    row.classList.remove("open");
    row.setAttribute("aria-expanded", "false");
    return;
  }
  const detail = document.createElement("tr");
  detail.className = "evidence-row";
  const cell = document.createElement("td");
  cell.colSpan = 5;
  const box = document.createElement("div");
  box.className = "detail";
  box.textContent = "Loading events...";
  cell.append(box);
  detail.append(cell);
  row.after(detail);
  row.classList.add("open");
  row.setAttribute("aria-expanded", "true");
  try {
    const alert = await getJson(`/api/alerts/${encodeURIComponent(row.dataset.id)}`);
    renderEvidence(box, alert.evidence);
    renderHistory(box, alert.history);
    renderNotes(box, row.dataset.id, alert.notes);
  } catch {
    box.textContent = "Could not load the events for this alert.";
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

const ENTITY_LABELS = { user: "Accounts", ip: "Addresses", host: "Hosts", resource: "Resources", process: "Processes" };

// The entities a chain's alerts share, grouped by kind. The server sends no real links
// between them, so they are listed, not drawn as a graph.
function renderGraph(graph) {
  const groups = new Map();
  for (const node of graph.nodes || []) {
    const kind = String(node.type || "other");
    if (!groups.has(kind)) groups.set(kind, []);
    groups.get(kind).push(node);
  }
  entityList.replaceChildren();
  if (!groups.size) {
    const none = document.createElement("dd");
    none.className = "muted";
    none.textContent = "None.";
    entityList.append(none);
    return;
  }
  for (const [kind, nodes] of groups) {
    const name = document.createElement("dt");
    name.textContent = ENTITY_LABELS[kind] || kind;
    const values = document.createElement("dd");
    for (const node of nodes) {
      const chip = document.createElement("span");
      chip.className = node.privileged ? "chip privileged" : "chip";
      chip.textContent = node.privileged ? `${node.label} (privileged in snapshot)` : String(node.label ?? "");
      values.append(chip);
    }
    entityList.append(name, values);
  }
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
const alertState = { offset: 0, limit: 50, total: 0, status: "", severity: "", search: "", sort: "time" };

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
  const query = new URLSearchParams({ limit: alertState.limit, offset: alertState.offset, sort: alertState.sort });
  if (alertState.status) query.set("status", alertState.status);
  if (alertState.severity) query.set("severity", alertState.severity);
  if (alertState.search) query.set("q", alertState.search);
  const payload = await getJson(`/api/alerts?${query}`);
  alertState.total = payload.total || 0;
  renderAlerts(payload.alerts || []);
  document.querySelector("#alerts-page").textContent = pageText(alertState);
  document.querySelector("#alerts-prev").disabled = alertState.offset <= 0;
  document.querySelector("#alerts-next").disabled = alertState.offset + alertState.limit >= alertState.total;
}

async function refreshSummary() {
  const summary = await getJson("/api/summary");
  renderStats(summary);
  return summary;
}

async function loadCases(current) {
  const picker = document.querySelector("#case-pick");
  const payload = await getJson("/api/cases");
  picker.innerHTML = (payload.cases || [])
    .map((item) => {
      const counts = item.unavailable ? "could not be opened" : `${item.open_alerts ?? 0} open of ${item.alerts ?? 0}`;
      const chosen = item.case === current ? " selected" : "";
      return `<option value="${esc(item.case)}"${chosen}>${esc(item.case)} (${esc(counts)})</option>`;
    })
    .join("");
  document.querySelector("#case-pick-label").hidden = false;
}

async function init() {
  let summary;
  try {
    summary = await refreshSummary();
  } catch (error) {
    // The case this tab had open is gone or cannot be opened: fall back to the server's own.
    if (!chosenCase() || error.message === "signed out") throw error;
    rememberCase("");
    window.location.reload();
    return;
  }
  document.querySelector("#sign-out").hidden = !summary.sign_in;
  canWrite = summary.can_write !== false;
  const role = canWrite ? "" : " (view only)";
  document.querySelector("#operator").textContent = summary.operator ? `${summary.operator}${role}` : role.trim();
  document.querySelector("#hunt-panel").hidden = !canWrite;
  if (summary.can_switch) await loadCases(summary.case);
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

for (const [id, key] of [["#alert-status", "status"], ["#alert-severity", "severity"], ["#alert-sort", "sort"]]) {
  document.querySelector(id).addEventListener("change", (event) => {
    alertState[key] = event.target.value;
    alertState.offset = 0;
    loadAlerts();
  });
}

// Search as the analyst types, once they pause, so each key press is not a request.
let searchTimer = 0;
document.querySelector("#alert-search").addEventListener("input", (event) => {
  window.clearTimeout(searchTimer);
  searchTimer = window.setTimeout(() => {
    alertState.search = event.target.value.trim();
    alertState.offset = 0;
    loadAlerts();
  }, 250);
});

document.querySelector("#case-pick").addEventListener("change", async (event) => {
  const caseError = document.querySelector("#case-error");
  caseError.textContent = "";
  try {
    const opened = await postJson("/api/case", { case: event.target.value });
    rememberCase(opened.case);
    window.location.reload();
  } catch (error) {
    caseError.textContent = error.message;
    await loadCases(document.querySelector("#case-name").textContent);
  }
});

document.querySelector("#sign-out").addEventListener("click", async () => {
  await fetch("/logout", { method: "POST", headers: { "X-Huntwright-Client": "local" } });
  window.location.assign("/login");
});

document.querySelector("#hunt-form").addEventListener("submit", async (event) => {
  event.preventDefault();
  huntError.textContent = "";
  const response = await fetch("/api/hunt", {
    method: "POST",
    headers: caseHeaders({ "Content-Type": "application/json", "X-Huntwright-Client": "local" }),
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
