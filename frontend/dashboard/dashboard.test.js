"use strict";
/* Render tests do dashboard ORI SIEM — Node puro (node:test + vm), sem CDN,
   sem rede e sem dependências. Carrega o app.js real num stub mínimo de DOM
   e exercita as 16 telas, contadores/badges, dry-run de escalação, seleção
   em massa, busca, drawer, modal, filtros e troca de tenant.
   Executar: node --test frontend/dashboard/dashboard.test.js */
const test = require("node:test");
const assert = require("node:assert/strict");
const fs = require("node:fs");
const path = require("node:path");
const vm = require("node:vm");

const DIR = __dirname;
const APP = fs.readFileSync(path.join(DIR, "app.js"), "utf8");
const HTML = fs.readFileSync(path.join(DIR, "index.html"), "utf8");
const CSS = fs.readFileSync(path.join(DIR, "styles.css"), "utf8");

/* ---------- Stub mínimo de DOM ---------- */
class El {
  constructor(tag) {
    this.tagName = (tag || "div").toUpperCase();
    this.children = [];
    this.dataset = {};
    this.style = {};
    this.attrs = {};
    this._innerHTML = "";
    this.textContent = "";
    this.value = "";
    this.hidden = false;
    this.checked = false;
    this.disabled = false;
    this.tabIndex = 0;
    this.offsetParent = {}; // visível p/ trapTab
    this.className = "";
    this.id = "";
    this.placeholder = "";
    this.title = "";
    this.listeners = {};
    this.focused = false;
    this.isConnected = true;
    this.inert = false;
    const classes = new Set();
    this._classes = classes;
    this.classList = {
      add: (...c) => c.forEach((x) => classes.add(x)),
      remove: (...c) => c.forEach((x) => classes.delete(x)),
      contains: (c) => classes.has(c),
      toggle: (c, force) => {
        const on = force === undefined ? !classes.has(c) : !!force;
        if (on) classes.add(c); else classes.delete(c);
        return on;
      }
    };
    this._rows = null; // linhas falsas p/ applyFilters (teste de filtros)
  }
  get innerHTML() { return this._innerHTML; }
  set innerHTML(v) { this._innerHTML = String(v); this.children = []; }
  setAttribute(k, v) { this.attrs[k] = String(v); if (k === "id") this.id = String(v); }
  removeAttribute(k) { delete this.attrs[k]; }
  contains() { return false; }
  getClientRects() { return [{}]; }
  getAttribute(k) { return this.attrs[k]; }
  addEventListener(type, fn) { (this.listeners[type] = this.listeners[type] || []).push(fn); }
  appendChild(child) { this.children.push(child); return child; }
  remove() { this.removed = true; }
  focus() { this.focused = true; if (this._doc) this._doc.activeElement = this; }
  select() { this.selectedText = true; }
  scrollIntoView() { this.scrolled = true; }
  querySelector(sel) {
    if (sel === ".empty-row") return this._emptyRow || null;
    if (sel === ".modal") return this._modal || null;
    return null;
  }
  querySelectorAll(sel) {
    if (sel.indexOf("tbody tr") !== -1) return this._rows || [];
    if (sel.indexOf("button") !== -1 && this._focusables) return this._focusables;
    if (sel === "[data-search-hit]" || sel === '[role="option"]') return this._hits || [];
    return [];
  }
  closest() { return null; }
  matches() { return false; }
}

function loadDashboard() {
  const registry = new Map();
  const docListeners = {};
  let navButtons = [];
  let panels = [];
  const document = {
    title: "",
    body: new El("body"),
    activeElement: null,
    createElement: (tag) => { const el = new El(tag); el._doc = document; return el; },
    addEventListener: (type, fn) => { (docListeners[type] = docListeners[type] || []).push(fn); },
    querySelector(sel) {
      if (sel.startsWith("#")) {
        const id = sel.slice(1);
        if (!registry.has(id)) {
          const el = new El("div");
          el.id = id; el._doc = document;
          registry.set(id, el);
        }
        return registry.get(id);
      }
      if (sel === ".modal") return registry.get("modalScrim")._modal;
      if (!registry.has(sel)) { const el = new El("div"); el._doc = document; registry.set(sel, el); }
      return registry.get(sel);
    },
    querySelectorAll(sel) {
      if (sel === "[data-nav]") return navButtons;
      if (sel === ".panel") return panels;
      if (sel === '[data-action="queue-status"]' || sel === '[data-action="abac-scenario"]') return [];
      return [];
    }
  };
  document.activeElement = new El("body");
  document.activeElement._doc = document;
  document.body._doc = document;

  // Estado inicial igual ao index.html
  const set = (id, props) => Object.assign(document.querySelector("#" + id), props);
  set("filterPeriod", { value: "7d" });
  set("filterSeverity", { value: "all" });
  set("filterEnv", { value: "all" });
  set("tenantSelect", { value: "cliente-a" });
  set("contextEnvSelect", { value: "producao" });
  set("roleSelect", { value: "soc-n2" });
  set("globalSearch", { value: "", tagName: "INPUT" });
  set("approver", { value: "Coordenador SOC (lab)" });
  set("approvalWindow", { value: "Imediata" });
  ["modalScrim", "shortcutsScrim", "detailDrawer", "drawerScrim", "searchResults", "scrim", "approvalError"]
    .forEach((id) => set(id, { hidden: true }));
  document.querySelector("#modalScrim")._modal = new El("section");

  // Ao renderizar nav/painéis, materializa stubs clicáveis a partir do HTML gerado
  const navEl = document.querySelector("#navGroups");
  Object.defineProperty(navEl, "innerHTML", {
    get() { return this._innerHTML; },
    set(v) {
      this._innerHTML = String(v);
      navButtons = Array.from(this._innerHTML.matchAll(/data-nav="([^"]+)"/g)).map((m) => {
        const b = new El("button"); b._doc = document; b.dataset.nav = m[1]; return b;
      });
    }
  });
  const panelsEl = document.querySelector("#panels");
  Object.defineProperty(panelsEl, "innerHTML", {
    get() { return this._innerHTML; },
    set(v) {
      this._innerHTML = String(v);
      panels = Array.from(this._innerHTML.matchAll(/id="panel-([^"]+)"/g)).map((m) => {
        const p = new El("section"); p._doc = document; p.id = "panel-" + m[1]; return p;
      });
    }
  });

  const sandbox = {
    document, console, Date, Math, JSON,
    window: { matchMedia: () => ({ matches: false }), addEventListener() {}, innerWidth: 1280 },
    // Timers imediatos: simula o debounce de anúncios já vencido; toast se remove.
    setTimeout: (fn) => { fn(); return 0; }, clearTimeout: () => {}, setInterval: () => 0
  };
  sandbox.globalThis = sandbox;
  vm.createContext(sandbox);
  const hook = "\n;globalThis.__ori = { SECTIONS, NAV_GROUPS, TENANTS, ROLES, state, buildNav," +
    " updateContextUI, render, activate, sectionHtml, filteredAlerts, queueHtml, renderQueue," +
    " switchContext, handleAction, handleDrawerAction, openDrawer, closeDrawer, alertDetail," +
    " rowDetail, openApproval, closeApproval, submitApproval, searchIndex, updateSearchResults," +
    " hideSearchResults, applyFilters, activeAlerts, activeAudit, plainCell, cellHtml," +
    " escalateApproval, assignAlert, can, currentTenant, currentEnv, currentRole, trapTab," +
    " sectionById, topologySvg, activeQuickActions, activeHealth };";
  vm.runInContext(APP + hook, sandbox, { filename: "app.js" });

  // Boot real (DOMContentLoaded) com timers neutralizados
  (docListeners.DOMContentLoaded || []).forEach((fn) => fn());

  const $ = (id) => document.querySelector("#" + id);
  const fire = (type, ev) => (docListeners[type] || []).forEach((fn) => fn(ev));
  const elFire = (id, type, ev) => ($(id).listeners[type] || []).forEach((fn) => fn(ev || { target: $(id), preventDefault() {} }));
  // Alvo falso de clique com closest() por seletor
  const target = (map) => ({
    closest: (sel) => map[sel] || null,
    dataset: {}
  });
  const clickAction = (dataset) => {
    const btn = { dataset };
    fire("click", { target: target({ "[data-action]": btn }), preventDefault() {} });
    return btn;
  };
  return { ori: sandbox.__ori, document, $, fire, elFire, target, clickAction,
           navButtons: () => navButtons, panels: () => panels };
}

const badges = (d) => {
  const html = d.$("navGroups").innerHTML;
  const out = {};
  for (const m of html.matchAll(/data-nav="([^"]+)"[\s\S]*?(?:nav-badge[^>]*>(\d+)<\/span>)?<\/button>/g)) {
    out[m[1]] = m[2] === undefined ? null : Number(m[2]);
  }
  return out;
};
const approveModal = (d, { dry = true, reason = "Evidência confirmada, contenção aprovada pelo N3." } = {}) => {
  d.$("dryRun").checked = dry;
  d.$("approvalReason").value = reason;
  d.$("approvalConfirm").checked = true;
  d.elFire("approvalForm", "submit", { preventDefault() {} });
};

/* ---------- 16 telas ---------- */
test("16 telas: nav, painéis e ativação de cada uma", () => {
  const d = loadDashboard();
  const { ori } = d;
  assert.equal(ori.SECTIONS.length, 16);
  const navIds = [...ori.NAV_GROUPS.flatMap((g) => [...g.items])];
  assert.equal(navIds.length, 16);
  assert.equal(new Set(navIds).size, 16);
  assert.deepEqual([...navIds].sort(), [...ori.SECTIONS.map((s) => s.id)].sort());
  assert.equal(d.panels().length, 16);
  assert.equal(d.navButtons().length, 16);
  for (const sec of ori.SECTIONS) {
    ori.activate(sec.id, false);
    assert.equal(d.$("pageTitle").textContent, sec.title, sec.id);
    assert.equal(d.$("breadcrumbSection").textContent, sec.title, sec.id);
    const visible = d.panels().filter((p) => !p.hidden);
    assert.equal(visible.length, 1, sec.id);
    assert.equal(visible[0].id, "panel-" + sec.id);
    const html = ori.sectionHtml(sec, 1, "últimos 7 dias");
    assert.ok(html.includes(sec.title.replace(/&/g, "&amp;")), sec.id + " título");
    assert.ok(html.includes("context-banner"), sec.id + " banner de contexto");
    assert.ok(html.includes("kpi-grid"), sec.id + " KPIs");
    assert.ok(html.length > 1500, sec.id + " conteúdo substancial");
  }
  // Clique na nav troca de tela (fiação real)
  const btn = d.navButtons().find((b) => b.dataset.nav === "cloud");
  d.fire("click", { target: d.target({ "[data-nav]": btn }), preventDefault() {} });
  assert.equal(ori.state.activeId, "cloud");
});

/* ---------- Contadores e badges ---------- */
test("contadores/badges do Cliente A e escala por tenant/ambiente", () => {
  const d = loadDashboard();
  assert.deepEqual(badges(d), {
    comando: 3, executivo: null, operacoes: 41, cti: 17, mitre: null, identidade: 26,
    rede: null, endpoint: null, vulnerabilidades: 63, ativos: null, cloud: 19, ot: null,
    soar: 9, sla: null, compliance: null, iam: 3
  });
  assert.equal(String(d.$("bellCount").textContent), "3"); // 3 críticos ativos na fila
  assert.ok(d.$("queueCount").textContent.startsWith("8 de 8 alertas"));
  assert.ok(d.$("panels").innerHTML.includes("3 alertas críticos exigem decisão"));
  assert.equal(d.$("epsValue").textContent, "18.420 EPS");
  assert.equal(d.$("collectorsValue").textContent, "312/316");
  assert.equal(d.$("feedsValue").textContent, "8/9");
  // Pílulas do topo acompanham o tenant (feed atrasado / aprovações SOAR)
  assert.equal(d.$("feedPillText").textContent, "1 atrasado");
  assert.equal(d.$("soarPillText").textContent, "9 aprovações");

  d.ori.switchContext({ tenantId: "cliente-b" }, "teste");
  const b = badges(d);
  assert.equal(b.operacoes, 25); assert.equal(b.cti, 11); assert.equal(b.vulnerabilidades, 39);
  assert.equal(b.identidade, 16); assert.equal(b.cloud, 12); assert.equal(b.soar, 6);
  assert.equal(b.comando, 3); assert.equal(b.iam, 3);
  assert.equal(d.$("epsValue").textContent, "9.200 EPS");
  assert.equal(d.$("collectorsValue").textContent, "188/194");
  assert.equal(d.$("feedPillText").textContent, "2 atrasados");
  assert.equal(d.$("soarPillText").textContent, "6 aprovações");

  d.ori.switchContext({ tenantId: "cliente-c" }, "teste");
  assert.equal(d.$("feedPillText").textContent, "OK"); // 9/9 feeds
  assert.equal(d.$("soarPillText").textContent, "12 aprovações");

  d.ori.switchContext({ tenantId: "cliente-a", contextEnv: "laboratorio" }, "teste");
  assert.equal(badges(d).operacoes, 6); // 41 × 0,15
  assert.equal(d.$("epsValue").textContent, "2.763 EPS");
});

test("drawer de KPI mostra o mesmo valor exibido no cartão (tenant/período)", () => {
  const d = loadDashboard();
  d.ori.switchContext({ tenantId: "cliente-b" }, "teste");
  d.clickAction({ action: "kpi", section: "executivo", index: "0" }); // postura B = 78, não 86
  assert.ok(d.$("drawerBody").innerHTML.includes("78/100"), d.$("drawerBody").innerHTML);
  assert.ok(!d.$("drawerBody").innerHTML.includes("86/100"));
  d.clickAction({ action: "kpi", section: "comando", index: "0" }); // críticos ativos = 3
  assert.ok(d.$("drawerTitle").textContent.includes("críticos"));
  assert.ok(d.$("drawerBody").innerHTML.includes("<strong>3</strong>"));
  d.clickAction({ action: "kpi", section: "comando", index: "1" }); // sem responsável = 3
  assert.ok(d.$("drawerBody").innerHTML.includes("<strong>3</strong>"));
  d.clickAction({ action: "kpi", section: "vulnerabilidades", index: "1" }); // 63 × 0,62 = 39
  assert.ok(d.$("drawerBody").innerHTML.includes("<strong>39</strong>"));
  // Período 30d escala KPI de período no cartão e no drawer
  d.$("filterPeriod").value = "30d";
  d.elFire("filterPeriod", "change");
  d.clickAction({ action: "kpi", section: "executivo", index: "1" }); // 23 × 3,9 × 0,62 ≈ 56
  assert.ok(d.$("drawerBody").innerHTML.includes("<strong>56</strong>"), d.$("drawerBody").innerHTML);
});

test("barras de estoque (vuln/SLA/compliance) não inflam com o período", () => {
  const d = loadDashboard();
  d.$("filterPeriod").value = "30d";
  d.elFire("filterPeriod", "change");
  const html = d.$("panels").innerHTML;
  const vuln = html.split('id="panel-vulnerabilidades"')[1].split('id="panel-')[0];
  assert.ok(vuln.includes(">63</text>"), "barra crítica continua 63 em 30d");
  assert.ok(!vuln.includes(">246</text>"), "63 × 3,9 não pode aparecer");
});

/* ---------- Escalação dry-run ---------- */
test("escalação em dry-run não muda status; fora de dry-run escala e atualiza contadores", () => {
  const d = loadDashboard();
  const alert = () => d.ori.activeAlerts().find((a) => a.id === "ALT-9001");
  d.clickAction({ action: "alert-escalate", id: "ALT-9001" });
  assert.equal(d.$("modalScrim").hidden, false);
  assert.equal(d.$("dryRun").checked, true, "dry-run nasce marcado");
  assert.ok(d.$("approvalSummary").innerHTML.includes("ALT-9001"));
  assert.ok(d.$("approvalSummary").innerHTML.includes("Cliente A"));
  approveModal(d, { dry: true });
  assert.equal(d.$("modalScrim").hidden, true);
  assert.equal(alert().status, "Novo", "dry-run não altera o alerta");
  assert.ok(d.ori.activeAudit()[0].title.includes("Dry-run aprovado"));

  // Validação: justificativa curta / sem confirmação mantém modal aberto
  d.clickAction({ action: "alert-escalate", id: "ALT-9001" });
  d.$("approvalReason").value = "curta";
  d.$("approvalConfirm").checked = false;
  d.elFire("approvalForm", "submit", { preventDefault() {} });
  assert.equal(d.$("modalScrim").hidden, false);
  assert.equal(d.$("approvalError").hidden, false);
  assert.equal(alert().status, "Novo");

  // N2 não aprova ação destrutiva: fora de dry-run é bloqueado e volta p/ dry-run
  approveModal(d, { dry: false });
  assert.equal(d.$("modalScrim").hidden, false);
  assert.equal(d.$("approvalError").hidden, false);
  assert.equal(d.$("dryRun").checked, true);
  assert.equal(alert().status, "Novo");
  // N3 (approve) executa de verdade
  d.elFire("modalCancel", "click");
  d.ori.switchContext({ roleId: "soc-n3" }, "teste");
  d.clickAction({ action: "alert-escalate", id: "ALT-9001" });
  assert.equal(d.$("dryRun").disabled, false);
  approveModal(d, { dry: false });
  assert.equal(alert().status, "Escalonado");
  assert.ok(alert().owner.includes("N3"));
  assert.ok(d.$("panels").innerHTML.includes("Escalonado"), "fila re-renderizada");
});

test("playbook fora de dry-run contém o alerta e derruba badge/sino/hero", () => {
  const d = loadDashboard();
  d.ori.switchContext({ roleId: "soc-n3" }, "teste"); // aprovar fora de dry-run exige approve
  d.ori.alertDetail(d.ori.activeAlerts()[0]); // ALT-9001 crítico
  const btn = { dataset: { drawerAction: "playbook", target: "ALT-9001" } };
  d.fire("click", { target: d.target({ "[data-drawer-action]": btn }), preventDefault() {} });
  assert.equal(d.$("modalScrim").hidden, false);
  approveModal(d, { dry: false });
  assert.equal(d.ori.activeAlerts()[0].status, "Contido");
  assert.equal(String(d.$("bellCount").textContent), "2");
  assert.equal(badges(d).comando, 2);
  assert.ok(d.$("panels").innerHTML.includes("2 alertas críticos exigem decisão"));
  assert.equal(d.$("detailDrawer").hidden, true);
});

/* ---------- Seleção em massa ---------- */
test("bulk: selecionar visíveis, atribuir em massa, limpar e escalação em lote", () => {
  const d = loadDashboard();
  // Checkbox individual via handler change real
  const check = { checked: true, dataset: { selectAlert: "ALT-9001" }, matches: (s) => s === "[data-select-alert]" };
  d.fire("change", { target: check });
  assert.equal(d.$("bulkLabel").textContent, "1 alerta selecionado");
  assert.ok(d.$("bulkBar").classList.contains("visible"));
  check.checked = false;
  d.fire("change", { target: check });
  assert.ok(!d.$("bulkBar").classList.contains("visible"));

  // Selecionar visíveis respeita o filtro de severidade
  d.$("filterSeverity").value = "critica";
  d.elFire("filterSeverity", "change");
  assert.equal(d.ori.filteredAlerts().length, 3);
  d.clickAction({ action: "bulk-select-visible" });
  assert.equal(d.ori.state.selected.size, 3);
  assert.equal(d.$("bulkLabel").textContent, "3 alertas selecionados");
  d.$("filterSeverity").value = "all";
  d.elFire("filterSeverity", "change");

  // Atribuir em massa
  d.clickAction({ action: "bulk-assign" });
  assert.equal(d.ori.state.selected.size, 0);
  for (const id of ["ALT-9001", "ALT-9007", "ALT-9012"]) {
    const a = d.ori.activeAlerts().find((x) => x.id === id);
    assert.ok(a.owner.startsWith("Você"), id);
  }
  assert.ok(d.$("panels").innerHTML.includes("0 alertas críticos") === false);
  assert.ok(d.$("panels").innerHTML.includes("Sem responsável")); // KPI re-renderizado

  // Escalar em lote: dry-run mantém seleção e status; real escala e limpa (como N3)
  d.ori.switchContext({ roleId: "soc-n3" }, "teste");
  d.clickAction({ action: "bulk-select-visible" });
  assert.equal(d.ori.state.selected.size, 8);
  d.clickAction({ action: "bulk-escalate" });
  assert.ok(d.$("approvalSummary").innerHTML.includes("ALT-9001"));
  approveModal(d, { dry: true });
  assert.equal(d.ori.state.selected.size, 8, "dry-run preserva a seleção p/ executar depois");
  assert.ok(d.ori.activeAlerts().every((a) => a.status !== "Escalonado" || a.id === "ALT-9002"));
  d.clickAction({ action: "bulk-escalate" });
  approveModal(d, { dry: false });
  assert.equal(d.ori.state.selected.size, 0);
  assert.ok(d.ori.activeAlerts().every((a) => a.status === "Escalonado"));

  // Lote de 1 item também limpa a seleção ao escalar de verdade
  const d2 = loadDashboard();
  d2.ori.switchContext({ roleId: "soc-n3" }, "teste");
  d2.ori.state.selected.add("ALT-9003");
  d2.clickAction({ action: "bulk-escalate" });
  approveModal(d2, { dry: false });
  assert.equal(d2.ori.state.selected.size, 0);
  assert.equal(d2.ori.activeAlerts().find((a) => a.id === "ALT-9003").status, "Escalonado");
  // Limpar seleção
  d2.ori.state.selected.add("ALT-9004");
  d2.clickAction({ action: "bulk-clear" });
  assert.equal(d2.ori.state.selected.size, 0);
});

/* ---------- Busca ---------- */
test("busca global: alerta, tela, IAM, sem acento, vazio e isolamento", () => {
  const d = loadDashboard();
  const search = (q) => {
    d.$("globalSearch").value = q;
    d.elFire("globalSearch", "input", { target: d.$("globalSearch") });
    return d.$("searchResults");
  };
  let box = search("ALT-9001");
  assert.equal(box.hidden, false);
  assert.ok(box.innerHTML.includes("ALT-9001"));
  const hits = d.ori.state.searchHits;
  assert.equal(hits[0].alertId, "ALT-9001");
  // Clique no resultado abre o drawer do alerta
  const hitBtn = { dataset: { searchHit: "0" } };
  d.fire("click", { target: d.target({ "[data-search-hit]": hitBtn }), preventDefault() {} });
  assert.equal(d.$("detailDrawer").hidden, false);
  assert.ok(d.$("drawerKicker").textContent.includes("ALT-9001"));
  d.fire("keydown", { key: "Escape", target: d.document.body, preventDefault() {} });
  assert.equal(d.$("detailDrawer").hidden, true);

  box = search("critica"); // sem acento encontra "Crítica"
  assert.ok(d.ori.state.searchHits.length > 0);
  box = search("break-glass");
  assert.ok(d.ori.state.searchHits.some((h) => h.section === "iam"));
  box = search("zzzz-inexistente");
  assert.ok(box.innerHTML.includes("Nenhum resultado em Cliente A"));
  box = search("a"); // mínimo 2 caracteres
  assert.equal(box.hidden, true);

  // Isolamento: no Cliente B nenhum alerta do A aparece
  d.ori.switchContext({ tenantId: "cliente-b" }, "teste");
  box = search("ALT-9001");
  const bHits = d.ori.state.searchHits;
  assert.ok(bHits.filter((h) => h.alertId).every((h) => h.alertId.endsWith("-B")));
  assert.ok(bHits.some((h) => h.alertId === "ALT-9001-B"));
});

test("busca: setas navegam dos resultados e / foca o campo", () => {
  const d = loadDashboard();
  d.fire("keydown", { key: "/", target: d.document.body, preventDefault() {} });
  assert.equal(d.document.activeElement, d.$("globalSearch"));
  d.$("globalSearch").value = "ALT-90";
  d.elFire("globalSearch", "input", { target: d.$("globalSearch") });
  const hitEls = [new El("div"), new El("div")];
  hitEls.forEach((el, i) => { el._doc = d.document; el.dataset.searchHit = String(i); });
  d.$("searchResults")._hits = hitEls;
  d.fire("keydown", { key: "ArrowDown", target: d.$("globalSearch"), preventDefault() {} });
  assert.equal(d.ori.state.searchActive, 0);
  assert.equal(d.$("globalSearch").getAttribute("aria-activedescendant"), "search-opt-0");
  assert.ok(hitEls[0].classList.contains("active"));
  d.fire("keydown", { key: "ArrowDown", target: d.$("globalSearch"), preventDefault() {} });
  assert.equal(d.ori.state.searchActive, 1);
  d.fire("keydown", { key: "Enter", target: d.$("globalSearch"), preventDefault() {} });
  assert.equal(d.$("searchResults").hidden, true);
});

/* ---------- Drawer ---------- */
test("drawer: alerta, linha de tabela sem duplicar severidade, RBAC mantém aberto", () => {
  const d = loadDashboard();
  assert.equal(d.ori.plainCell("SEV:critica"), "Crítica");
  assert.equal(d.ori.plainCell("PILL:Em análise"), "Em análise");
  assert.equal(d.ori.plainCell("METER:91"), "91");
  const sla = d.ori.sectionById("sla");
  d.ori.rowDetail(sla, sla.table.rows[0]);
  assert.equal(d.$("drawerTitle").textContent, "Crítica");
  assert.ok(!d.$("drawerBody").innerHTML.includes("Críticacritica"));
  assert.ok(d.$("drawerBody").innerHTML.includes("91"));
  // Esc fecha e devolve foco
  d.fire("keydown", { key: "Escape", target: d.document.body, preventDefault() {} });
  assert.equal(d.$("detailDrawer").hidden, true);

  // Auditor: atribuir pelo drawer é negado e o drawer NÃO fecha
  d.ori.switchContext({ roleId: "auditor" }, "teste");
  d.ori.alertDetail(d.ori.activeAlerts()[0]);
  const btn = { dataset: { drawerAction: "assign", target: "ALT-9001" } };
  d.fire("click", { target: d.target({ "[data-drawer-action]": btn }), preventDefault() {} });
  assert.equal(d.$("detailDrawer").hidden, false, "negação mantém o detalhe aberto");
  assert.ok(d.ori.activeAudit()[0].title.includes("Acesso negado"));
  // Escalar como auditor nem abre o modal
  d.clickAction({ action: "alert-escalate", id: "ALT-9001" });
  assert.equal(d.$("modalScrim").hidden, true);
});

/* ---------- Modal ---------- */
test("modal: resumo, rótulo dry-run, Esc cancela, trap de Tab", () => {
  const d = loadDashboard();
  d.clickAction({ action: "quick", id: "isolate" });
  assert.equal(d.$("modalScrim").hidden, false);
  const summary = d.$("approvalSummary").innerHTML;
  for (const frag of ["Isolar endpoint", "ws-lab-118", "Impacto esperado", "Reversão", "Cliente A", "Analista SOC N2"]) {
    assert.ok(summary.includes(frag), frag);
  }
  assert.equal(d.$("modalSubmit").textContent, "Executar simulação (dry-run)");
  const dry = d.$("dryRun");
  dry.checked = false;
  d.fire("change", { target: Object.assign(dry, { matches: () => false }) });
  assert.equal(d.$("modalSubmit").textContent, "Executar ação aprovada");
  d.fire("keydown", { key: "Escape", target: d.document.body, preventDefault() {} });
  assert.equal(d.$("modalScrim").hidden, true);
  assert.equal(d.ori.state.pendingApproval, null);

  // trapTab: do último volta p/ o primeiro e vice-versa
  const a = new El("button"); a._doc = d.document;
  const b = new El("button"); b._doc = d.document;
  const container = new El("div"); container._focusables = [a, b];
  d.document.activeElement = b;
  let prevented = false;
  d.ori.trapTab(container, { shiftKey: false, preventDefault: () => { prevented = true; } });
  assert.ok(prevented); assert.equal(d.document.activeElement, a);
  prevented = false;
  d.ori.trapTab(container, { shiftKey: true, preventDefault: () => { prevented = true; } });
  assert.ok(prevented); assert.equal(d.document.activeElement, b);
});

/* ---------- Filtros ---------- */
test("filtros: severidade, domínio, status, ordenação, período e limpar", () => {
  const d = loadDashboard();
  const ids = () => [...d.ori.filteredAlerts().map((a) => a.id)];
  assert.equal(ids().length, 8);
  d.$("filterSeverity").value = "critica";
  d.elFire("filterSeverity", "change");
  assert.deepEqual(ids(), ["ALT-9001", "ALT-9007", "ALT-9012"]);
  assert.ok(d.$("queueCount").textContent.startsWith("3 de 8"));
  assert.ok(d.$("filterStatus").textContent.includes("severidade Crítica"));
  d.$("filterSeverity").value = "all";
  d.$("filterEnv").value = "cloud";
  d.elFire("filterEnv", "change");
  assert.deepEqual(ids(), ["ALT-9018"]);
  d.$("filterEnv").value = "all";
  d.elFire("filterEnv", "change");
  d.clickAction({ action: "queue-status", status: "Novo" });
  assert.deepEqual(ids().sort(), ["ALT-9001", "ALT-9012", "ALT-9018"]);
  d.clickAction({ action: "queue-status", status: "Todos" });
  // Ordenações
  d.ori.state.queueSort = "sla"; assert.equal(ids()[0], "ALT-9007"); // 28 min
  d.ori.state.queueSort = "age"; assert.equal(ids()[0], "ALT-9012"); // 9 min
  d.ori.state.queueSort = "severity"; assert.equal(ids()[0], "ALT-9001");
  d.ori.state.queueSort = "score"; assert.equal(ids()[0], "ALT-9001");
  // Busca filtra a fila sem acento
  d.$("globalSearch").value = "beaconing";
  assert.deepEqual(ids(), ["ALT-9007"]);
  d.$("globalSearch").value = "";
  // Limpar filtros restaura tudo e mantém o tenant
  d.$("filterSeverity").value = "alta";
  d.elFire("filterReset", "click");
  assert.equal(d.$("filterSeverity").value, "all");
  assert.equal(d.$("filterPeriod").value, "7d");
  assert.equal(ids().length, 8);
  assert.equal(d.ori.state.tenantId, "cliente-a");
});

test("filtros em tabela de seção: severidade/domínio/busca e linha vazia", () => {
  const d = loadDashboard();
  d.ori.activate("vulnerabilidades", false);
  const mkRow = (sev, env, text) => {
    const r = new El("tr"); r.dataset = { sev, env, text }; return r;
  };
  const rows = [mkRow("critica", "producao", "cve-0000-1001 gateway crítica"),
                mkRow("alta", "cloud", "cve-0000-1003 aplicação alta")];
  const panel = d.$("panel-vulnerabilidades");
  panel._rows = rows;
  panel._emptyRow = new El("tr");
  d.$("filterSeverity").value = "critica";
  d.ori.applyFilters(false);
  assert.equal(rows[0].hidden, false); assert.equal(rows[1].hidden, true);
  assert.equal(panel._emptyRow.hidden, true);
  assert.ok(d.$("filterStatus").textContent.includes("1 de 2"));
  d.$("filterSeverity").value = "baixa";
  d.ori.applyFilters(false);
  assert.equal(panel._emptyRow.hidden, false, "estado vazio aparece");
  d.$("filterSeverity").value = "all";
  d.$("globalSearch").value = "aplicacao"; // sem acento
  d.ori.applyFilters(false);
  assert.equal(rows[1].hidden, false); assert.equal(rows[0].hidden, true);
});

/* ---------- Troca de tenant / contexto ---------- */
test("tenant switch: isolamento de fila, busca, seleção, auditoria e rótulos", () => {
  const d = loadDashboard();
  d.ori.state.selected.add("ALT-9001");
  d.$("globalSearch").value = "ALT-9001";
  d.ori.activeAudit().unshift({ time: "agora", title: "MARCA-TENANT-A", detail: "só A" });
  // Troca pelo seletor real
  d.$("tenantSelect").value = "cliente-b";
  d.elFire("tenantSelect", "change", { target: d.$("tenantSelect") });
  assert.equal(d.ori.state.tenantId, "cliente-b");
  assert.equal(d.ori.state.selected.size, 0);
  assert.equal(d.$("globalSearch").value, "");
  assert.ok(d.$("contextSummary").textContent.includes("Cliente B"));
  assert.ok(d.$("sidebarTenant").textContent.includes("Cliente B"));
  assert.ok(d.$("breadcrumbTenant").textContent.includes("Cliente B"));
  assert.ok(d.ori.activeAlerts().every((a) => a.id.endsWith("-B") && a.tenantId === "cliente-b"));
  assert.ok(d.$("panels").innerHTML.includes("ALT-9001-B"));
  assert.ok(!d.$("panels").innerHTML.includes("MARCA-TENANT-A"));
  assert.ok(!JSON.stringify(d.ori.activeAudit()).includes("MARCA-TENANT-A"));
  // Mapa operacional e ações rápidas usam ativos do tenant ativo
  assert.ok(d.ori.topologySvg().includes("srv-lab-04-b"));
  assert.ok(d.ori.activeQuickActions().find((a) => a.id === "isolate").target.includes("ws-lab-118-b"));
  assert.ok(d.ori.activeHealth().find((h) => h.label === "SOAR").detail.includes("6 aprovações"));
  // Volta p/ A: auditoria e atribuições de A intactas
  d.ori.switchContext({ tenantId: "cliente-a" }, "teste");
  assert.ok(JSON.stringify(d.ori.activeAudit()).includes("MARCA-TENANT-A"));
  assert.ok(d.ori.activeAlerts().every((a) => !a.id.includes("-B")));
  // Ambiente homologação: IDs e EPS próprios
  d.ori.switchContext({ contextEnv: "homologacao" }, "teste");
  assert.ok(d.ori.activeAlerts()[0].id.endsWith("-A-HML"));
  assert.equal(d.$("epsValue").textContent, "7.368 EPS");
});

test("RBAC/ABAC: especialista central não abre Cliente B; auditor só lê", () => {
  const d = loadDashboard();
  d.ori.switchContext({ roleId: "especialista-central" }, "teste");
  assert.equal(d.ori.state.roleId, "especialista-central");
  const ok = d.ori.switchContext({ tenantId: "cliente-b" }, "teste");
  assert.equal(ok, false);
  assert.equal(d.ori.state.tenantId, "cliente-a", "contexto não muda na negação");
  assert.equal(d.$("tenantSelect").value, "cliente-a", "seletor volta ao tenant ativo");
  assert.ok(d.ori.activeAudit()[0].title.includes("Acesso negado"));
  assert.equal(d.ori.switchContext({ tenantId: "cliente-c" }, "teste"), true);
  // Auditor: sem atribuir/escalar/ação rápida, com exportação
  d.ori.switchContext({ tenantId: "cliente-a", roleId: "auditor" }, "teste");
  assert.equal(d.ori.can("assign"), false);
  assert.equal(d.ori.can("request"), false);
  assert.equal(d.ori.can("audit"), true);
  d.clickAction({ action: "quick", id: "isolate" });
  assert.equal(d.$("modalScrim").hidden, true);
  d.clickAction({ action: "export-audit" });
  assert.ok(d.ori.activeAudit()[0].title.includes("Auditoria exportada"));
});

/* ---------- Sem CDN / rede ---------- */
test("sem CDN nem rede: só arquivos locais", () => {
  for (const [name, src] of [["index.html", HTML], ["app.js", APP], ["styles.css", CSS]]) {
    assert.ok(!/https?:\/\//.test(src), name + " sem URL externa");
    assert.ok(!/@import|url\(\s*['"]?\/\//.test(src), name + " sem import externo");
  }
  assert.ok(!/fetch\(|XMLHttpRequest|WebSocket|EventSource/.test(APP), "app.js sem rede");
  assert.ok(HTML.includes('<link rel="stylesheet" href="styles.css">'));
  assert.ok(HTML.includes('<script src="app.js"></script>'));
  assert.ok(!/<script[^>]+src="http/.test(HTML));
});
