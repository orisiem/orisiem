// console/static/js/cloud/scaling.js
// ORI CLOUD SCALING — painel da aba Cloud da console. Sem dependências externas.

const API = {
  profiles: "/api/cloud/scaling/profiles",
  state: "/api/cloud/scaling/state",
  manual: "/api/cloud/scaling/profile",      // PUT {slug}
  mode: "/api/cloud/scaling/mode",           // POST {mode, dry_run}
  policy: "/api/cloud/scaling/policy",       // PUT {cost_cap_month, limits ...}
  simulate: "/api/cloud/scaling/simulate",   // POST {scenario, slug, steps, dry_run}
  approve: "/api/cloud/scaling/approve",     // POST {decision_id, note}
  deny: "/api/cloud/scaling/deny",           // POST {decision_id, note}
  audit: "/api/cloud/scaling/audit?limit=50",
};

async function call(url, method = "GET", body = null) {
  const res = await fetch(url, {
    method,
    headers: body ? { "Content-Type": "application/json" } : undefined,
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!res.ok) throw new Error(`${method} ${url} → HTTP ${res.status}`);
  return res.status === 204 ? null : res.json();
}

const money = (v, cur = "USD") =>
  `${cur} ${Number(v).toLocaleString("pt-BR", { maximumFractionDigits: 2 })}`;
const labelOf = (k) => ({ ingest: "Ingestão", index: "Indexação", search: "Busca", hot: "Armazenamento hot" }[k] || k);
const unitOf = (k) => (k === "hot" ? " GB" : " nó(s)");

export function createCloudScalingPanel(root, { onError = console.error } = {}) {
  const st = { snapshot: null, profiles: [], audit: [], timeline: [], busy: false };

  async function refresh() {
    try {
      const [snapshot, profiles, audit, sim] = await Promise.all([
        call(API.state), call(API.profiles), call(API.audit),
        call(API.simulate, "POST", { scenario: "dia-normal", slug: null, steps: 48, dry_run: true }),
      ]);
      st.snapshot = snapshot; st.profiles = profiles; st.audit = audit;
      st.timeline = sim.timeline; paint();
    } catch (err) { onError(err); }
  }

  function paint() {
    const s = st.snapshot;
    root.innerHTML = !s ? '<p class="muted">Carregando dimensionamento…</p>' : `
<section class="scaling-card">
  <header class="scaling-head">
    <h3>Dimensionamento da infraestrutura</h3>
    <span class="badge ${s.mode === "auto" ? (s.dry_run ? "badge-warn" : "badge-ok") : ""}">
      ${s.mode === "auto" ? (s.dry_run ? "AUTO · DRY-RUN" : "AUTO · APLICANDO") : "MANUAL"}</span>
    <span class="muted">Custo ${money(s.monthly_cost, s.currency)} · teto ${money(s.cost_cap_month, s.currency)} (${s.cost_usage_pct ?? 0}%) ·
      ${s.capacity_eps} EPS · ${s.capacity_gb_per_day} GB/dia · gargalo: ${s.eps_bottleneck}</span>
  </header>

  <div class="scaling-row">
    <label>Perfil manual
      <select id="sc-profile">${st.profiles.map(p =>
        `<option value="${p.slug}" ${p.slug === s.profile ? "selected" : ""}>
           ${p.name} — ${p.capacity.eps} EPS · ${money(p.monthly_cost, p.currency)}/mês</option>`).join("")}
      </select></label>
    <label><input type="checkbox" id="sc-auto" ${s.mode === "auto" ? "checked" : ""}/> Auto scaling</label>
    <label><input type="checkbox" id="sc-dry" ${s.dry_run ? "checked" : ""}/> Modo seguro (DRY-RUN)</label>
  </div>

  <div class="scaling-grid">
    ${Object.entries(s.layers).map(([name, l]) => `
      <div class="ruler" data-layer="${name}">
        <label>${labelOf(name)}: <b>${l.value}${unitOf(name)}</b></label>
        <input type="range" data-layer="${name}" min="${l.min}" max="${l.max}" step="${l.step}" value="${l.value}"/>
        <small>mín ${l.min} · máx ${l.max} · passo ${l.step}</small>
      </div>`).join("")}
    <div class="ruler" data-layer="cost">
      <label>Teto de custo mensal: <b>${money(s.cost_cap_month, s.currency)}</b></label>
      <input type="range" id="sc-cap" min="${Math.round(s.monthly_cost * 0.5)}"
             max="${Math.round(s.monthly_cost * 6)}" step="10" value="${s.cost_cap_month}"/>
      <small>guardrail de FinOps: acima do teto só com aprovação humana</small>
    </div>
  </div>

  <canvas id="sc-chart" width="760" height="230" aria-label="Previsão de custo e capacidade"></canvas>
  <div id="sc-pending">${pendingHtml(s)}</div>
  <details><summary>Auditoria (${st.audit.length})</summary>${auditHtml(st.audit)}</details>
</section>`;
    bind(); drawChart();
  }

  const pendingHtml = (s) => (s.pending || []).length
    ? `<h4>Aguardando aprovação humana</h4><ul>${s.pending.map((id) => `
        <li data-id="${id}"><code>${id}</code>
          <button data-act="approve">Aprovar</button>
          <button data-act="deny">Recusar</button></li>`).join("")}</ul>` : "";

  const auditHtml = (events) => `<table class="table"><thead><tr>
      <th>quando</th><th>tipo</th><th>ação</th><th>resumo</th></tr></thead><tbody>
      ${events.map((e) => `<tr><td>${e.timestamp}</td><td>${e.kind}</td>
        <td>${e.action}</td><td>${e.summary}</td></tr>`).join("")}</tbody></table>`;

  function bind() {
    const s = st.snapshot;
    root.querySelector("#sc-profile")?.addEventListener("change", async (ev) => {
      await call(API.manual, "PUT", { slug: ev.target.value }); await refresh();
    });
    root.querySelector("#sc-auto")?.addEventListener("change", async (ev) => {
      await call(API.mode, "POST", { mode: ev.target.checked ? "auto" : "manual", dry_run: s.dry_run });
      await refresh();
    });
    root.querySelector("#sc-dry")?.addEventListener("change", async (ev) => {
      if (!ev.target.checked && !confirm("Desligar o DRY-RUN permite aplicar ações permitidas e propostas. Confirmar?"))
        { ev.target.checked = true; return; }
      await call(API.mode, "POST", { mode: s.mode, dry_run: ev.target.checked }); await refresh();
    });
    root.querySelectorAll('input[type=range][data-layer]').forEach((el) =>
      el.addEventListener("change", async () => {
        const lim = { min: Number(el.min), max: Number(el.max), step: Number(el.step) };
        await call(API.policy, "PUT", { limits: { [el.dataset.layer]: lim } }); await refresh();
      }));
    root.querySelector("#sc-cap")?.addEventListener("change", async (ev) => {
      await call(API.policy, "PUT", { cost_cap_month: Number(ev.target.value) }); await refresh();
    });
    root.querySelectorAll("[data-act]").forEach((btn) =>
      btn.addEventListener("click", async () => {
        const id = btn.closest("li").dataset.id;
        const note = prompt("Justificativa da decisão humana:") || "";
        if (!confirm(`Confirmar ${btn.dataset.act === "approve" ? "aprovação" : "recusa"} de ${id}?`)) return;
        await call(btn.dataset.act === "approve" ? API.approve : API.deny, "POST", { decision_id: id, note });
        await refresh();
      }));
  }

  function drawChart() {
    const canvas = root.querySelector("#sc-chart");
    if (!canvas || !st.timeline?.length) return;
    const ctx = canvas.getContext("2d");
    const w = canvas.width, h = canvas.height, pad = 34;
    const pts = st.timeline, n = pts.length;
    const costMax = Math.max(...pts.map((p) => p.cost_after), st.snapshot.cost_cap_month) * 1.1;
    const epsMax = Math.max(...pts.map((p) => p.eps)) * 1.1 || 1;
    const x = (i) => pad + (i * (w - pad * 2)) / Math.max(1, n - 1);
    ctx.clearRect(0, 0, w, h);
    ctx.strokeStyle = "#cbd5e1"; ctx.strokeRect(pad, 10, w - pad * 2, h - pad - 10);
    const line = (key, max, color) => {
      ctx.beginPath(); ctx.strokeStyle = color; ctx.lineWidth = 2;
      pts.forEach((p, i) => {
        const y = 10 + (1 - p[key] / max) * (h - pad - 10);
        if (i === 0) ctx.moveTo(x(i), y); else ctx.lineTo(x(i), y);
      });
      ctx.stroke();
    };
    line("cost_after", costMax, "#0ea5e9");
    line("eps", epsMax, "#f59e0b");
    const yCap = 10 + (1 - st.snapshot.cost_cap_month / costMax) * (h - pad - 10);
    ctx.setLineDash([6, 4]); ctx.strokeStyle = "#ef4444";
    ctx.beginPath(); ctx.moveTo(pad, yCap); ctx.lineTo(w - pad, yCap); ctx.stroke(); ctx.setLineDash([]);
    ctx.fillStyle = "#334155"; ctx.font = "12px sans-serif";
    ctx.fillText("custo (azul) · EPS (laranja) · teto (vermelho tracejado)", pad, h - 8);
  }

  refresh();
  return { refresh, state: st };
}