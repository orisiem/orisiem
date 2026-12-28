"""(a) Interface do assistente gráfico: HTML, CSS e JS (sem dependências)."""

HTML = r"""<!DOCTYPE html>
<html lang="pt-BR">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="ori-token" content="__TOKEN__">
<title>ORI SIEM — Instalador</title>
<link rel="stylesheet" href="/assets/app.css">
</head>
<body>
<header class="top">
  <div class="brand">ORI SIEM <span class="sub">Instalador __VERSION__</span></div>
  <button id="btn-shutdown" type="button">Encerrar assistente</button>
</header>
<main>
  <div id="banner" class="banner error" hidden></div>
  <ol id="stepbar">
    <li data-step="1">1. Boas-vindas</li>
    <li data-step="2">2. Modo</li>
    <li data-step="3">3. Módulos</li>
    <li data-step="4">4. Pasta e porta</li>
    <li data-step="5">5. Resumo</li>
    <li data-step="6">6. Progresso</li>
    <li data-step="7">7. Conclusão</li>
    <li data-step="8">8. Log</li>
  </ol>

  <section class="screen" id="s1" hidden>
    <h1>Bem-vindo ao instalador do ORI SIEM</h1>
    <p>Este assistente instala o ORI SIEM neste servidor. Escolha entre instalar todos os módulos
    (Completo) ou montar um pacote personalizado por cliente. Tudo roda localmente, sem
    dependências externas.</p>
    <div id="sysinfo" class="kv"></div>
    <h2>Verificação de requisitos</h2>
    <div id="preflight" class="checks"></div>
    <div class="actions">
      <button class="btn ghost" id="btn-recheck" type="button">Revalidar</button>
      <button class="btn primary" id="btn-s1-next" type="button">Continuar</button>
    </div>
  </section>

  <section class="screen" id="s2" hidden>
    <h1>Modo de instalação</h1>
    <div class="cards">
      <button class="card" id="mode-full" type="button">
        <h3>Completo</h3>
        <p>Instala todos os módulos do catálogo do ORI SIEM, na ordem correta de dependências.</p>
        <span class="hint" id="full-hint"></span>
      </button>
      <button class="card" id="mode-custom" type="button">
        <h3>Personalizado</h3>
        <p>Escolhe módulos por cliente. Dependências são resolvidas automaticamente e conflitos
        são bloqueados com explicação.</p>
      </button>
    </div>
    <div class="actions">
      <button class="btn ghost" data-back="1" type="button">Voltar</button>
      <button class="btn primary" id="btn-s2-next" type="button">Continuar</button>
    </div>
  </section>

  <section class="screen" id="s3" hidden>
    <h1>Seleção de módulos</h1>
    <div class="profiles" id="profiles"></div>
    <div class="split">
      <div class="modules" id="modules"></div>
      <aside class="side">
        <h3>Resumo da seleção</h3>
        <div id="resolve-error" class="banner error" hidden></div>
        <div id="sel-summary"></div>
        <h3>Ordem de instalação</h3>
        <ol id="sel-order" class="order"></ol>
      </aside>
    </div>
    <div class="actions">
      <button class="btn ghost" data-back="2" type="button">Voltar</button>
      <button class="btn primary" id="btn-s3-next" type="button">Continuar</button>
    </div>
  </section>

  <section class="screen" id="s4" hidden>
    <h1>Pasta de instalação e porta</h1>
    <label>Pasta de instalação<input id="in-root" type="text"></label>
    <label>Porta do ORI SIEM<input id="in-port" type="number" min="1" max="65535"></label>
    <label>Pasta de payloads (opcional)<input id="in-payload" type="text"></label>
    <label class="check"><input id="in-service" type="checkbox"> Registrar como serviço do sistema</label>
    <label class="check"><input id="in-dry" type="checkbox"> Simulação (não grava nada)</label>
    <div id="path-check" class="checks"></div>
    <div class="actions">
      <button class="btn ghost" id="btn-check" type="button">Verificar</button>
      <button class="btn ghost" data-back="3" type="button">Voltar</button>
      <button class="btn primary" id="btn-s4-next" type="button">Continuar</button>
    </div>
  </section>

  <section class="screen" id="s5" hidden>
    <h1>Resumo</h1>
    <div id="summary"></div>
    <label>Nome do cliente (opcional, para o descritor do pacote)<input id="in-client" type="text"></label>
    <div class="actions">
      <button class="btn ghost" data-back="4" type="button">Voltar</button>
      <button class="btn ghost" id="btn-descriptor" type="button">Baixar descritor do pacote</button>
      <button class="btn primary" id="btn-install" type="button">Instalar</button>
    </div>
  </section>

  <section class="screen" id="s6" hidden>
    <h1>Instalando</h1>
    <div id="job-steps" class="checks"></div>
    <pre id="job-log" class="log"></pre>
    <div class="actions">
      <button class="btn danger" id="btn-cancel" type="button">Cancelar</button>
    </div>
  </section>

  <section class="screen" id="s7" hidden>
    <h1 id="done-title">Concluído</h1>
    <div id="done-body"></div>
    <div class="actions">
      <button class="btn ghost" id="btn-see-log" type="button">Ver log completo</button>
      <button class="btn primary" id="btn-restart" type="button">Nova instalação</button>
    </div>
  </section>

  <section class="screen" id="s8" hidden>
    <h1>Log</h1>
    <pre id="full-log" class="log"></pre>
    <div class="actions">
      <button class="btn ghost" data-back="7" type="button">Voltar</button>
    </div>
  </section>
</main>
<script src="/assets/app.js"></script>
</body>
</html>
"""

CSS = r"""
:root { --bg:#f5f7fa; --card:#fff; --line:#dde3ea; --text:#1c2733; --muted:#64748b; --accent:#1f6feb; --ok:#1a7f37; --warn:#9a6700; --fail:#cf222e; }
* { box-sizing:border-box; }
body { margin:0; font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif; background:var(--bg); color:var(--text); font-size:15px; }
header.top { display:flex; justify-content:space-between; align-items:center; padding:14px 22px; background:#0f172a; color:#fff; }
header.top .brand { font-weight:700; letter-spacing:.4px; }
header.top .sub { font-weight:400; opacity:.7; font-size:13px; margin-left:8px; }
header.top button { background:transparent; color:#cbd5e1; border:1px solid #334155; border-radius:6px; padding:6px 10px; cursor:pointer; }
main { max-width:1080px; margin:0 auto; padding:18px 22px 60px; }
#stepbar { display:flex; flex-wrap:wrap; gap:6px; list-style:none; padding:0; margin:14px 0 18px; font-size:12px; }
#stepbar li { padding:6px 10px; border:1px solid var(--line); border-radius:999px; color:var(--muted); background:#fff; }
#stepbar li.active { border-color:var(--accent); color:var(--accent); font-weight:600; }
#stepbar li.done { background:#eef6ff; color:var(--accent); border-color:#bcd6fb; }
.screen { background:var(--card); border:1px solid var(--line); border-radius:12px; padding:22px; }
h1 { font-size:20px; margin:0 0 10px; }
h2 { font-size:16px; margin:20px 0 8px; }
h3 { font-size:14px; margin:16px 0 8px; }
p { line-height:1.5; }
.muted { color:var(--muted); }
.kv { display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:8px; margin:12px 0; }
.kv div { border:1px solid var(--line); border-radius:8px; padding:8px 10px; }
.kv span { display:block; font-size:11px; text-transform:uppercase; letter-spacing:.5px; color:var(--muted); }
.checks { display:flex; flex-direction:column; gap:6px; margin:10px 0; }
.check { display:flex; gap:10px; align-items:flex-start; border:1px solid var(--line); border-radius:8px; padding:8px 10px; }
.check .dot { width:10px; height:10px; border-radius:50%; margin-top:4px; background:var(--muted); flex:none; }
.check.ok .dot { background:var(--ok); } .check.warn .dot { background:var(--warn); }
.check.fail .dot { background:var(--fail); } .check.skip .dot { background:#94a3b8; }
.check strong { display:block; font-size:13px; } .check span { font-size:12px; color:var(--muted); }
.actions { display:flex; gap:8px; justify-content:flex-end; margin-top:18px; flex-wrap:wrap; }
.btn { border:1px solid var(--line); background:#fff; border-radius:8px; padding:9px 14px; font-size:14px; cursor:pointer; }
.btn.primary { background:var(--accent); border-color:var(--accent); color:#fff; font-weight:600; }
.btn.danger { background:#fff; border-color:var(--fail); color:var(--fail); }
.btn:disabled { opacity:.5; cursor:not-allowed; }
.cards { display:grid; grid-template-columns:repeat(auto-fit,minmax(260px,1fr)); gap:12px; }
.card { text-align:left; border:1px solid var(--line); background:#fff; border-radius:12px; padding:16px; cursor:pointer; }
.card h3 { margin:0 0 6px; } .card p { margin:0 0 8px; color:var(--muted); font-size:13px; }
.card .hint { font-size:12px; color:var(--muted); }
.card.selected { border-color:var(--accent); box-shadow:0 0 0 2px #bcd6fb; }
.profiles { display:flex; flex-wrap:wrap; gap:6px; align-items:center; margin-bottom:10px; }
.chip { border:1px solid var(--line); background:#fff; border-radius:999px; padding:5px 12px; cursor:pointer; font-size:13px; }
.chip.selected { border-color:var(--accent); color:var(--accent); font-weight:600; }
.split { display:grid; grid-template-columns:1.4fr 1fr; gap:16px; }
@media (max-width:860px) { .split { grid-template-columns:1fr; } }
.modules .cat h4 { margin:12px 0 6px; font-size:12px; text-transform:uppercase; letter-spacing:.5px; color:var(--muted); }
.mod { display:flex; gap:10px; align-items:flex-start; border:1px solid var(--line); border-radius:8px; padding:8px 10px; margin-bottom:6px; }
.mod.auto { background:#f8fafc; }
.mod input { margin-top:3px; }
.mod-main { display:flex; flex-direction:column; gap:2px; }
.mod-name { font-size:13px; font-weight:600; }
.mod-name code { font-weight:400; color:var(--muted); font-size:12px; }
.mod-desc { font-size:12px; color:var(--muted); }
.mod-meta { font-size:11px; color:var(--muted); }
.badge { display:inline-block; font-size:10px; padding:1px 6px; border-radius:999px; background:#eef2f7; color:var(--muted); vertical-align:middle; }
.badge.core { background:#e8f5ec; color:var(--ok); } .badge.auto { background:#fff4e0; color:var(--warn); }
.tag { display:inline-block; font-size:10px; padding:1px 5px; border-radius:4px; background:#eef2f7; margin-right:2px; }
.side { border:1px solid var(--line); border-radius:10px; padding:12px; background:#fbfdff; align-self:start; }
.stat { display:flex; justify-content:space-between; border-bottom:1px dashed var(--line); padding:5px 0; font-size:13px; }
.note { font-size:12px; background:#f8fafc; border:1px solid var(--line); border-radius:8px; padding:8px; margin-top:8px; }
.note.warn { background:#fff8e6; border-color:#f0d58c; }
.banner { border-radius:8px; padding:10px 12px; margin:10px 0; font-size:13px; }
.banner.error { background:#ffebe9; border:1px solid #f5b5b0; color:#8b1a12; }
.order { list-style:none; padding:0; margin:6px 0; font-size:12px; }
.order li { display:flex; gap:8px; padding:3px 0; border-bottom:1px dotted var(--line); }
.order .num { min-width:22px; text-align:right; color:var(--muted); }
.tbl { width:100%; border-collapse:collapse; font-size:13px; margin:8px 0; }
.tbl th { text-align:left; width:180px; color:var(--muted); font-weight:500; padding:6px 8px; border-bottom:1px solid var(--line); vertical-align:top; }
.tbl td { padding:6px 8px; border-bottom:1px solid var(--line); }
label { display:block; margin:10px 0; font-size:13px; }
label input[type=text], label input[type=number] { display:block; width:100%; margin-top:4px; padding:8px 10px; border:1px solid var(--line); border-radius:8px; font-size:14px; }
label.check { display:flex; align-items:center; gap:8px; }
.log { background:#0f172a; color:#dbe4f0; border-radius:8px; padding:12px; font-size:12px; max-height:300px; overflow:auto; white-space:pre-wrap; }
.bye { padding:60px 20px; text-align:center; font-size:18px; }
[hidden] { display:none !important; }
"""

JS = r"""(function () {
  'use strict';

  var TOKEN = (document.querySelector('meta[name="ori-token"]') || {}).content || '';
  function $(sel, root) { return (root || document).querySelector(sel); }
  function $$(sel, root) { return Array.prototype.slice.call((root || document).querySelectorAll(sel)); }
  function esc(t) { return String(t == null ? '' : t).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;'); }
  function mb(v) { return (Math.round(Number(v || 0) * 10) / 10).toLocaleString('pt-BR') + ' MB'; }

  var S = {
    info: null, modules: [], byId: {}, categories: [], profiles: [],
    mode: 'full', profileId: null,
    explicit: new Set(), autoSet: new Set(), selection: new Set(),
    resolution: null, resolveError: null,
    root: '', port: 8443, service: true, dryRun: false, payloadDir: '', client: '',
    jobId: null, timer: null
  };

  function api(path, options) {
    options = options || {};
    var headers = { 'Accept': 'application/json' };
    if (options.body) { headers['Content-Type'] = 'application/json'; }
    if (options.method && options.method !== 'GET') { headers['X-ORI-Token'] = TOKEN; }
    return fetch(path, {
      method: options.method || 'GET',
      headers: headers,
      body: options.body ? JSON.stringify(options.body) : undefined
    }).then(function (resp) {
      return resp.json().catch(function () { return {}; }).then(function (data) {
        if (!resp.ok) {
          var err = new Error(data.message || ('HTTP ' + resp.status));
          err.data = data; err.status = resp.status; throw err;
        }
        return data;
      });
    });
  }

  function banner(kind, text) {
    var el = $('#banner');
    if (!text) { el.hidden = true; return; }
    el.className = 'banner ' + kind;
    el.textContent = text;
    el.hidden = false;
  }

  function nameOf(id) { return S.byId[id] ? S.byId[id].name : id; }

  function go(n) {
    $$('.screen').forEach(function (sec) { sec.hidden = sec.id !== ('s' + n); });
    $$('#stepbar li').forEach(function (li) {
      var passo = Number(li.dataset.step);
      li.classList.toggle('active', passo === n);
      li.classList.toggle('done', passo < n);
    });
    window.scrollTo(0, 0);
  }

  function renderChecks(container, report) {
    var html = '';
    (report.checks || []).forEach(function (c) {
      html += '<div class="check ' + esc(c.status) + '"><span class="dot"></span><div><strong>' +
        esc(c.title) + '</strong><span>' + esc(c.detail) + '</span></div></div>';
    });
    container.innerHTML = html;
    return !!report.ok;
  }

  function readPaths() {
    S.root = $('#in-root').value.trim();
    S.port = parseInt($('#in-port').value, 10) || 0;
    S.payloadDir = $('#in-payload').value.trim();
    S.service = $('#in-service').checked;
    S.dryRun = $('#in-dry').checked;
  }

  function runPreflight(target) {
    return api('/api/preflight', {
      method: 'POST',
      body: { root: S.root, port: S.port, service: S.service, modules: Array.from(S.selection) }
    }).then(function (report) { return renderChecks(target, report); });
  }

  // ------------------------- seleção de módulos ------------------------- //
  function closure(id) {
    var out = new Set(), stack = [id];
    while (stack.length) {
      var cur = stack.pop();
      ((S.byId[cur] || {}).requires || []).forEach(function (d) {
        if (S.byId[d] && !out.has(d)) { out.add(d); stack.push(d); }
      });
    }
    return out;
  }

  function recompute() {
    var auto = new Set();
    S.explicit.forEach(function (id) {
      closure(id).forEach(function (d) { if (!S.explicit.has(d)) { auto.add(d); } });
    });
    S.autoSet = auto;
    S.selection = new Set(Array.from(S.explicit).concat(Array.from(auto)));
  }

  function onToggle(id, checked) {
    S.profileId = null;
    if (checked) {
      var conflitos = ((S.byId[id] || {}).conflicts || []).filter(function (c) { return S.selection.has(c); });
      if (conflitos.length) {
        banner('error', 'O módulo "' + nameOf(id) + '" é incompatível com ' + conflitos.map(nameOf).join(', ') +
          '. Desmarque o módulo em conflito antes de selecionar este.');
        renderModules();
        return;
      }
      S.explicit.add(id);
    } else {
      S.explicit.delete(id);
    }
    recompute();
    renderModules();
    refreshResolution();
  }

  function refreshResolution() {
    if (!S.selection.size) { S.resolution = null; S.resolveError = null; renderResolution(); return Promise.resolve(); }
    return api('/api/resolve', { method: 'POST', body: { modules: Array.from(S.selection), auto_include: true } })
      .then(function (data) {
        if (data.ok) { S.resolution = data.result; S.resolveError = null; }
        else { S.resolution = null; S.resolveError = data; }
        renderResolution();
      })
      .catch(function (err) { S.resolution = null; S.resolveError = { message: err.message }; renderResolution(); });
  }

  function ensureResolution() {
    if (S.mode === 'full') {
      var all = S.modules.map(function (m) { return m.id; });
      return api('/api/resolve', { method: 'POST', body: { modules: all, auto_include: true } })
        .then(function (data) {
          if (data.ok) { S.resolution = data.result; S.resolveError = null; }
          else { S.resolution = null; S.resolveError = data; }
        });
    }
    return refreshResolution();
  }

  function renderProfiles() {
    var html = '<span class="label muted">Perfis prontos:</span>';
    S.profiles.forEach(function (p) {
      html += '<button class="chip" type="button" data-profile="' + esc(p.id) + '" title="' + esc(p.description) + '">' + esc(p.name) + '</button>';
    });
    $('#profiles').innerHTML = html;
    $$('#profiles .chip').forEach(function (btn) {
      btn.addEventListener('click', function () {
        var p = S.profiles.filter(function (x) { return x.id === btn.dataset.profile; })[0];
        S.profileId = p.id;
        S.explicit = new Set(p.modules);
        recompute(); renderProfilesActive(); renderModules(); refreshResolution();
      });
    });
    renderProfilesActive();
  }

  function renderProfilesActive() {
    $$('#profiles .chip').forEach(function (btn) {
      btn.classList.toggle('selected', btn.dataset.profile === S.profileId);
    });
  }

  function renderModules() {
    var html = '';
    S.categories.forEach(function (cat) {
      var mods = S.modules.filter(function (m) { return m.category === cat; });
      if (!mods.length) { return; }
      html += '<div class="cat"><h4>' + esc(cat) + '</h4>';
      mods.forEach(function (m) {
        var auto = S.autoSet.has(m.id) && !S.explicit.has(m.id);
        var checked = S.selection.has(m.id);
        var req = (m.requires || []).map(function (d) { return '<span class="tag">' + esc(d) + '</span>'; }).join(' ');
        html += '<label class="mod' + (auto ? ' auto' : '') + '">' +
          '<input type="checkbox" data-id="' + esc(m.id) + '"' + (checked ? ' checked' : '') + (auto ? ' disabled' : '') + '>' +
          '<span class="mod-main">' +
            '<span class="mod-name">' + esc(m.name) + ' <code>' + esc(m.id) + '</code>' +
              (m.tier === 'core' ? ' <span class="badge core">núcleo</span>' : ' <span class="badge">opcional</span>') +
              (auto ? ' <span class="badge auto">dependência</span>' : '') +
            '</span>' +
            '<span class="mod-desc">' + esc(m.description) + '</span>' +
            '<span class="mod-meta">v' + esc(m.version) + ' · ' + esc(m.size_mb) + ' MB' + (req ? ' · requer: ' + req : '') + '</span>' +
          '</span></label>';
      });
      html += '</div>';
    });
    $('#modules').innerHTML = html;
    $$('#modules input[type=checkbox]').forEach(function (cb) {
      cb.addEventListener('change', function () { onToggle(cb.dataset.id, cb.checked); });
    });
  }

  function renderResolution() {
    var box = $('#sel-summary'), ord = $('#sel-order'), errBox = $('#resolve-error');
    if (S.resolveError) {
      errBox.hidden = false;
      errBox.textContent = S.resolveError.message || 'Seleção inválida.';
    } else { errBox.hidden = true; }

    if (!S.resolution) {
      box.innerHTML = '<p class="muted">Nenhum módulo selecionado.</p>';
      ord.innerHTML = '';
      $('#btn-s3-next').disabled = true;
      return;
    }
    var r = S.resolution;
    var html = '<div class="stat"><span>Módulos</span><strong>' + r.totals.modules + '</strong></div>' +
      '<div class="stat"><span>Tamanho estimado</span><strong>' + mb(r.totals.size_mb) + '</strong></div>';
    if (r.auto_included && r.auto_included.length) {
      html += '<div class="note"><strong>Incluídos automaticamente:</strong><br>' +
        r.auto_included.map(function (id) { return esc(nameOf(id)); }).join(', ') + '</div>';
    }
    if (r.recommended && r.recommended.length) {
      html += '<div class="note"><strong>Recomendados (opcionais):</strong><br>' +
        r.recommended.map(function (x) {
          return esc(nameOf(x.module)) + ' <small>(sugerido por ' + esc(nameOf(x.wanted_by)) + ')</small>';
        }).join('<br>') + '</div>';
    }
    if (r.warnings && r.warnings.length) {
      html += '<div class="note warn">' + r.warnings.map(esc).join('<br>') + '</div>';
    }
    box.innerHTML = html;
    ord.innerHTML = r.install_order.map(function (id, i) {
      return '<li><span class="num">' + (i + 1) + '</span>' + esc(nameOf(id)) + ' <code>' + esc(id) + '</code></li>';
    }).join('');
    $('#btn-s3-next').disabled = false;
  }

  function renderSummary() {
    var r = S.resolution;
    if (!r) { return; }
    var html = '<table class="tbl"><tbody>';
    html += '<tr><th>Modo</th><td>' + (S.mode === 'full' ? 'Completo (todos os módulos)' :
      'Personalizado' + (S.profileId ? ' — perfil ' + esc(S.profileId) : '')) + '</td></tr>';
    html += '<tr><th>Módulos</th><td>' + r.totals.modules + '</td></tr>';
    html += '<tr><th>Tamanho estimado</th><td>' + mb(r.totals.size_mb) + '</td></tr>';
    html += '<tr><th>Pasta</th><td><code>' + esc(S.root) + '</code></td></tr>';
    html += '<tr><th>Porta</th><td>' + esc(S.port) + '</td></tr>';
    html += '<tr><th>Serviço</th><td>' + (S.service ? 'Sim — registrar como serviço' : 'Não') + '</td></tr>';
    html += '<tr><th>Simulação</th><td>' + (S.dryRun ? 'Sim — nada será gravado' : 'Não') + '</td></tr>';
    html += '</tbody></table><h3>Ordem de instalação</h3><ol class="order">';
    html += r.install_order.map(function (id, i) {
      return '<li><span class="num">' + (i + 1) + '</span>' + esc(nameOf(id)) + ' <code>' + esc(id) + '</code></li>';
    }).join('');
    html += '</ol>';
    $('#summary').innerHTML = html;
  }

  function renderJob(job) {
    var html = '';
    (job.steps || []).forEach(function (s) {
      html += '<div class="check ' + esc(s.status) + '"><span class="dot"></span><div><strong>' +
        esc(s.title) + '</strong><span>' + esc(s.detail || '') + '</span></div></div>';
    });
    $('#job-steps').innerHTML = html || '<p class="muted">Aguardando início…</p>';
    var el = $('#job-log');
    el.textContent = (job.log || []).slice(-200).join('\n');
    el.scrollTop = el.scrollHeight;
  }

  function renderDone(job) {
    var ok = job.status === 'ok';
    $('#done-title').textContent = ok ? 'Instalação concluída' :
      (job.status === 'cancelled' ? 'Instalação cancelada' : 'Instalação com falha');
    var body = '';
    if (job.error) { body += '<div class="banner error">' + esc(job.error) + '</div>'; }
    var r = job.result || null;
    if (r) {
      var mr = r.module_report || {};
      var svc = r.service || {};
      body += '<table class="tbl"><tbody>';
      body += '<tr><th>Pasta</th><td><code>' + esc(r.root) + '</code></td></tr>';
      body += '<tr><th>Porta</th><td>' + esc(r.port) + '</td></tr>';
      body += '<tr><th>Modo</th><td>' + (r.mode === 'full' ? 'Completo' : 'Personalizado') + '</td></tr>';
      body += '<tr><th>Simulação</th><td>' + (r.dry_run ? 'Sim' : 'Não') + '</td></tr>';
      body += '<tr><th>Módulos</th><td>' + (mr.installed || []).length + ' instalado(s), ' +
        (mr.skipped || []).length + ' já presente(s)</td></tr>';
      body += '<tr><th>Serviço</th><td>' + esc(svc.status || 'skipped') + (svc.detail ? ' — ' + esc(svc.detail) : '') + '</td></tr>';
      body += '<tr><th>Estado</th><td><code>' + esc(r.state_path) + '</code></td></tr>';
      body += '</tbody></table>';
      (r.messages || []).forEach(function (m) { body += '<div class="note warn">' + esc(m) + '</div>'; });
    }
    $('#done-body').innerHTML = body;
  }

  function pollJob() {
    clearTimeout(S.timer);
    api('/api/jobs/' + S.jobId).then(function (job) {
      renderJob(job);
      if (job.status === 'running') { S.timer = setTimeout(pollJob, 600); }
      else { renderDone(job); go(7); }
    }).catch(function (err) {
      banner('error', 'Falha ao consultar o progresso: ' + err.message);
      S.timer = setTimeout(pollJob, 1500);
    });
  }

  function startInstall() {
    S.client = $('#in-client').value.trim();
    var body = {
      mode: S.mode, root: S.root, port: S.port, service: S.service,
      dry_run: S.dryRun, payload_dir: S.payloadDir || null, client: S.client || null
    };
    if (S.mode === 'full') { body.profile = 'completo'; }
    else if (S.profileId) { body.profile = S.profileId; }
    else { body.modules = Array.from(S.explicit); }
    banner('', '');
    api('/api/install', { method: 'POST', body: body }).then(function (data) {
      if (!data.ok) { banner('error', data.message || 'Não foi possível iniciar a instalação.'); return; }
      S.jobId = data.job_id;
      go(6);
      pollJob();
    }).catch(function (err) { banner('error', err.message); });
  }

  function downloadDescriptor() {
    S.client = $('#in-client').value.trim();
    var body = { client: S.client || 'cliente' };
    if (S.mode === 'full') { body.profile = 'completo'; }
    else if (S.profileId) { body.profile = S.profileId; }
    else { body.modules = Array.from(S.explicit); }
    api('/api/package', { method: 'POST', body: body }).then(function (data) {
      if (!data.ok) { banner('error', data.message || 'Seleção inválida.'); return; }
      var blob = new Blob([JSON.stringify(data.package, null, 2)], { type: 'application/json' });
      var a = document.createElement('a');
      a.href = URL.createObjectURL(blob);
      a.download = 'ori-pacote-' + data.package.client.slug + '.json';
      document.body.appendChild(a); a.click(); a.remove();
      setTimeout(function () { URL.revokeObjectURL(a.href); }, 2000);
    }).catch(function (err) { banner('error', err.message); });
  }

  function setMode(mode) {
    S.mode = mode;
    $('#mode-full').classList.toggle('selected', mode === 'full');
    $('#mode-custom').classList.toggle('selected', mode === 'custom');
  }

  // ------------------------------- eventos ------------------------------- //
  $('#btn-recheck').addEventListener('click', function () {
    readPaths();
    runPreflight($('#preflight')).then(function (ok) { $('#btn-s1-next').disabled = !ok; });
  });
  $('#btn-s1-next').addEventListener('click', function () { go(2); });
  $('#mode-full').addEventListener('click', function () { setMode('full'); });
  $('#mode-custom').addEventListener('click', function () { setMode('custom'); });
  $('#btn-s2-next').addEventListener('click', function () { go(S.mode === 'full' ? 4 : 3); });
  $('#btn-s3-next').addEventListener('click', function () { go(4); });
  $('#btn-check').addEventListener('click', function () {
    readPaths();
    runPreflight($('#path-check')).then(function (ok) { $('#btn-s4-next').disabled = !ok; });
  });
  $('#btn-s4-next').addEventListener('click', function () {
    readPaths();
    if (!S.root) { banner('error', 'Informe a pasta de instalação.'); return; }
    if (!(S.port >= 1 && S.port <= 65535)) { banner('error', 'Porta inválida (1 a 65535).'); return; }
    banner('', '');
    runPreflight($('#path-check')).then(function (ok) {
      if (!ok) { return; }
      ensureResolution().then(function () {
        if (!S.resolution) {
          banner('error', (S.resolveError && S.resolveError.message) || 'Seleção inválida.');
          return;
        }
        renderSummary();
        go(5);
      });
    });
  });
  $('#btn-install').addEventListener('click', startInstall);
  $('#btn-descriptor').addEventListener('click', downloadDescriptor);
  $('#btn-cancel').addEventListener('click', function () {
    if (!S.jobId) { return; }
    api('/api/jobs/' + S.jobId + '/cancel', { method: 'POST', body: {} }).catch(function () {});
  });
  $('#btn-see-log').addEventListener('click', function () {
    if (!S.jobId) { return; }
    api('/api/jobs/' + S.jobId).then(function (job) {
      $('#full-log').textContent = (job.log || []).join('\n');
      go(8);
    });
  });
  $('#btn-restart').addEventListener('click', function () { window.location.reload(); });
  $('#btn-shutdown').addEventListener('click', function () {
    if (!window.confirm('Encerrar o assistente? A instalação em andamento, se houver, será interrompida.')) { return; }
    api('/api/shutdown', { method: 'POST', body: {} }).then(function () {
      document.body.innerHTML = '<div class="bye">Assistente encerrado. Você pode fechar esta aba.</div>';
    }).catch(function () {});
  });
  $$('[data-back]').forEach(function (btn) {
    btn.addEventListener('click', function () { go(Number(btn.dataset.back)); });
  });

  // -------------------------------- início -------------------------------- //
  function init() {
    api('/api/info').then(function (info) {
      S.info = info;
      S.root = info.default_root; S.port = info.default_port; S.service = !!info.can_service;
      $('#sysinfo').innerHTML =
        '<div><span>Servidor</span><strong>' + esc(info.hostname) + '</strong></div>' +
        '<div><span>Sistema</span><strong>' + esc(info.os_name) + ' — ' + esc(info.os_version) + '</strong></div>' +
        '<div><span>Python</span><strong>' + esc(info.python_version) + '</strong></div>' +
        '<div><span>Instalador</span><strong>' + esc(info.version) + '</strong></div>';
      $('#in-root').value = S.root;
      $('#in-port').value = S.port;
      $('#in-service').checked = S.service;
      return api('/api/modules');
    }).then(function (data) {
      S.modules = data.modules; S.categories = data.categories;
      S.modules.forEach(function (m) { S.byId[m.id] = m; });
      return api('/api/profiles');
    }).then(function (data) {
      S.profiles = data.profiles;
      renderProfiles(); renderModules(); setMode('full');
      $('#full-hint').textContent = S.modules.length + ' módulos · ' +
        mb(S.modules.reduce(function (a, m) { return a + m.size_mb; }, 0));
      go(1);
      return runPreflight($('#preflight'));
    }).then(function (ok) {
      $('#btn-s1-next').disabled = !ok;
    }).catch(function (err) {
      banner('error', 'Falha ao carregar o assistente: ' + err.message);
    });
  }

  init();
})();
"""