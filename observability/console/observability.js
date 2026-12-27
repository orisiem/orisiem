/* Console ORI SIEM — tela 17: Observabilidade. Consome /api/observability/summary. */
const ENDPOINT = "/api/observability/summary";

const $ = (id) => document.getElementById(id);

function el(tag, text, className) {
  const node = document.createElement(tag);
  if (text !== undefined && text !== null) node.textContent = String(text);
  if (className) node.className = className;
  return node;
}

function row(cells) {
  const tr = document.createElement("tr");
  cells.forEach((cell) => {
    if (cell instanceof Node) { const td = document.createElement("td"); td.appendChild(cell); tr.appendChild(td); }
    else if (cell && typeof cell === "object" && cell.num !== undefined) tr.appendChild(el("td", cell.num, "num"));
    else tr.appendChild(el("td", cell === null || cell === undefined ? "—" : cell));
  });
  return tr;
}

function pill(status) {
  return el("span", status || "unknown", "ori-pill ori-pill--" + (status || "unknown"));
}

function fmtTime(epochSeconds) {
  if (!epochSeconds) return "—";
  return new Date(epochSeconds * 1000).toLocaleTimeString("pt-BR");
}

function fmtPct(value) {
  if (value === null || value === undefined) return "—";
  return (value * 100).toFixed(2) + "%";
}

function fillTable(tbodyId, rows, emptyText) {
  const tbody = $(tbodyId);
  tbody.replaceChildren();
  if (!rows.length) {
    const tr = document.createElement("tr");
    const td = el("td", emptyText, "ori-empty");
    td.colSpan = 6;
    tr.appendChild(td);
    tbody.appendChild(tr);
    return;
  }
  rows.forEach((cells) => tbody.appendChild(row(cells)));
}

function bar(ratio, status) {
  const wrap = el("div", null, "ori-bar");
  const fill = el("div", null, "ori-bar__fill" + (status === "breach" ? " ori-bar__fill--crit" : status === "warning" ? " ori-bar__fill--warn" : ""));
  fill.style.width = Math.min(100, Math.max(0, (ratio || 0) * 100)) + "%";
  wrap.appendChild(fill);
  return wrap;
}

export function render(summary) {
  const health = summary.health || {};
  $("obs-status").textContent = summary.status || "unknown";
  $("obs-status").className = "ori-pill ori-pill--" + (summary.status || "unknown");
  $("obs-updated").textContent = "atualizado " + fmtTime(summary.generated_at);

  $("kpi-status").textContent = (summary.status || "—").toUpperCase();
  $("kpi-uptime").textContent = "uptime " + Math.round(summary.uptime_seconds || 0) + " s";
  const pipeline = summary.pipeline || {};
  $("kpi-eps").textContent = (pipeline.eps_total || 0).toFixed(2);
  $("kpi-sources").textContent = (pipeline.sources || []).length + " fontes declaradas";
  const sloSummary = summary.slo_summary || {};
  $("kpi-slo").textContent = String((sloSummary.breach || 0) + (sloSummary.warning || 0));
  $("kpi-slo-hint").textContent = `${sloSummary.ok || 0} ok · ${sloSummary.breach || 0} breach`;
  $("kpi-alerts").textContent = String(((summary.alerts || {}).active || []).length);
  $("kpi-traces").textContent = ((summary.traces || {}).count || 0) + " traces em buffer";

  fillTable("tbl-health", (health.components || []).map((c) => [c.name, c.kind, pill(c.status), c.detail || "—"]), "Nenhum componente monitorado.");

  fillTable("tbl-sources", (pipeline.sources || []).map((s) => [
    s.source, { num: (s.eps || 0).toFixed(2) }, { num: s.total }, fmtTime(s.last_event_at), pill(s.status === "ok" ? "up" : s.status === "stalled" ? "down" : "unknown"),
  ]), "Nenhuma fonte com eventos.");

  fillTable("tbl-queues", (pipeline.queues || []).map((q) => [
    q.queue, { num: q.depth }, q.capacity === null ? "—" : { num: q.capacity }, { num: (q.growth_per_min || 0).toFixed(2) },
  ]), "Nenhuma fila reportada.");

  fillTable("tbl-drops", (pipeline.drops || []).map((d) => [
    d.source, { num: fmtPct(d.ratio) }, { num: d.dropped }, Object.entries(d.by_reason || {}).map(([k, v]) => `${k}: ${v}`).join(", ") || "—",
  ]), "Nenhum descarte registrado.");

  const latencies = pipeline.stage_latency_ms || {};
  const errorRates = pipeline.stage_error_rate || {};
  fillTable("tbl-stages", Object.keys(latencies).sort().map((stage) => {
    const item = latencies[stage];
    return [stage, { num: item.count }, { num: item.p50 ?? "—" }, { num: item.p95 ?? "—" }, { num: item.p99 ?? "—" }, { num: fmtPct(errorRates[stage] || 0) }];
  }), "Nenhuma etapa instrumentada ainda.");

  fillTable("tbl-traces", ((summary.traces || {}).recent || []).map((t) => [
    el("span", t.trace_id.slice(0, 16), "ori-mono"), t.source || "—",
    pill(t.status === "ok" ? "ok" : "breach"), { num: (t.total_duration_ms || 0).toFixed(1) },
    (t.stages || []).map((s) => s.stage).join(" → "),
  ]), "Nenhum trace recente.");

  fillTable("tbl-slos", (summary.slos || []).map((s) => [
    s.name + " — " + s.description, { num: fmtPct(s.target) },
    { num: s.achieved === null ? "sem dados" : fmtPct(s.achieved) },
    pill(s.status), bar(s.budget_consumed_ratio, s.status),
  ]), "Nenhum SLO definido.");

  fillTable("tbl-alerts", ((summary.alerts || {}).recent || []).map((a) => [
    a.rule_name, pill(a.severity === "critical" ? "down" : "warning"),
    pill(a.status === "firing" ? "firing" : "ok"), { num: a.value }, fmtTime(a.fired_at), a.summary,
  ]), "Nenhum alerta de observabilidade.");
}

async function refresh() {
  try {
    const response = await fetch(ENDPOINT, { headers: { Accept: "application/json" } });
    if (!response.ok) throw new Error("HTTP " + response.status);
    render(await response.json());
  } catch (error) {
    $("obs-status").textContent = "erro";
    $("obs-status").className = "ori-pill ori-pill--down";
    $("obs-updated").textContent = String(error.message || error);
  }
}

function setupTabs() {
  const tabs = Array.from(document.querySelectorAll(".ori-tab"));
  tabs.forEach((tab) => {
    tab.addEventListener("click", () => {
      tabs.forEach((other) => {
        const active = other === tab;
        other.setAttribute("aria-selected", String(active));
        const panel = document.getElementById("panel-" + other.dataset.tab);
        if (panel) panel.hidden = !active;
      });
    });
  });
}

let timer = null;
function schedule() {
  if (timer) clearInterval(timer);
  const interval = Number($("obs-interval").value) || 15000;
  timer = setInterval(refresh, interval);
}

setupTabs();
$("obs-interval").addEventListener("change", schedule);
refresh();
schedule();