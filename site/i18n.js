'use strict';
/* ============================================================
   ORI SIEM · Internacionalização PT/EN (sem dependências)
   ------------------------------------------------------------
   - Idioma padrão: PT. A escolha persiste em localStorage
     (chave "ori.lang") e vale para página de apresentação (site/).
   - Em EN, um tradutor de DOM percorre os nós de texto e os
     atributos (placeholder, title, aria-label) e substitui pelo
     dicionário abaixo. A fonte da verdade é o texto PT real das
     telas: o que não tiver tradução permanece em PT (fallback).
   - Um MutationObserver traduz o conteúdo renderizado depois
     (SPA desenha as telas via innerHTML) e textos dinâmicos
     (toasts, drawer, modal, erros de formulário).
   - Trocar de idioma recarrega a página: o DOM nasce em PT e é
     traduzido na carga, sem estado intermediário inconsistente.
   - API de teste/depuração: window.ORI_I18N = { lang, t, dict }
   ============================================================ */
(function () {
  var STORAGE_KEY = 'ori.lang';
  var lang = 'pt';
  try { lang = localStorage.getItem(STORAGE_KEY) || 'pt'; } catch (e) { /* sem storage: PT */ }
  if (lang !== 'en') lang = 'pt';

  /*__DICT_START__*/
  var DICT = {
    /* ---------- navegação ---------- */
    'Símbolo ORI SIEM': 'ORI SIEM symbol',
    'Funções': 'Features',
    'Módulos': 'Modules',
    'Edições': 'Editions',
    'Documentação': 'Documentation',
    'Console ao vivo': 'Live console',
    'ORI SIEM — O cérebro que vê, decide e responde': 'ORI SIEM — The brain that sees, decides and responds',

    /* ---------- hero ---------- */
    'O cérebro que': 'The brain that',
    'vê': 'sees',
    'decide': 'decides',
    'responde': 'responds',
    'e': 'and',
    'O ORI SIEM é uma plataforma open source de SIEM + SOAR criada no Brasil: coleta e normaliza logs de qualquer fonte, correlaciona eventos, cruza inteligência de ameaças, prioriza vulnerabilidades e orquestra a resposta — sempre com aprovação humana nas ações críticas.': 'ORI SIEM is an open-source SIEM + SOAR platform created in Brazil: it collects and normalizes logs from any source, correlates events, cross-references threat intelligence, prioritizes vulnerabilities and orchestrates the response — always with human approval for critical actions.',
    'Baixar instaladores': 'Download installers',
    'Ver o console ao vivo': 'See the live console',
    'módulos selecionáveis na instalação': 'selectable modules at install time',
    'regras de detecção originais (40 técnicas MITRE ATT&CK)': 'original detection rules (40 MITRE ATT&CK techniques)',
    'fontes de inteligência de ameaças curadas': 'curated threat intelligence sources',
    'código aberto e auditável, sem dependências pagas': 'open, auditable code, with no paid dependencies',

    /* ---------- funções principais ---------- */
    'Funções principais': 'Key features',
    'Da coleta à resposta, um fluxo só: o evento entra bruto, vira inteligência e termina em ação controlada — com trilha de auditoria em cada passo.': 'From collection to response, a single flow: the event comes in raw, becomes intelligence and ends in a controlled action — with an audit trail at every step.',
    'Ingestão universal': 'Universal ingestion',
    'JSON, syslog, CEF/LEEF, CSV, XML, eventos Windows, nuvem e texto livre normalizados para um modelo canônico único, com quarentena do que não presta e qualidade medida por registro.': 'JSON, syslog, CEF/LEEF, CSV, XML, Windows events, cloud and free text normalized into a single canonical model, with quarantine for what does not parse and quality measured per record.',
    'Detecção e correlação': 'Detection & correlation',
    'Regras originais em YAML, correlação temporal e por entidade (força bruta, varredura, pulverização de senhas) e linguagem de busca própria, a ORIQL, para investigar em segundos.': 'Original YAML rules, temporal and per-entity correlation (brute force, scanning, password spraying) and its own search language, ORIQL, to investigate in seconds.',
    'SOAR com aprovação humana': 'SOAR with human approval',
    'Playbooks automatizam a resposta, mas ação destrutiva só executa com aprovação registrada. Dry-run é o padrão: primeiro simula, depois age.': 'Playbooks automate the response, but a destructive action only runs with recorded approval. Dry-run is the default: simulate first, then act.',
    'Inteligência de ameaças': 'Threat intelligence',
    'Feeds curados do Brasil e do mundo (CVE, KEV, EPSS, phishing, C2, malware) com proveniência, confiança e expiração — e governança de disco para nunca inchar.': 'Curated feeds from Brazil and the world (CVE, KEV, EPSS, phishing, C2, malware) with provenance, confidence and expiration — and disk governance so storage never balloons.',
    'Vulnerabilidades e correção': 'Vulnerabilities & remediation',
    'Scanner próprio com priorização KEV > EPSS + CVSS + exposição, e remediação assistida: plano, aprovação, canário, rollback e re-teste que só fecha o achado quando a correção é confirmada.': 'Built-in scanner with KEV > EPSS + CVSS + exposure prioritization, and assisted remediation: plan, approval, canary, rollback and re-testing that only closes the finding once the fix is confirmed.',
    'Causa raiz automática (RCA)': 'Automatic root cause analysis (RCA)',
    'Linha do tempo por pivôs, grafo de entidades, raio de impacto e hipóteses ranqueadas com evidências — a investigação começa do resumo, não do zero.': 'Timeline by pivots, entity graph, blast radius and ranked hypotheses with evidence — the investigation starts from the summary, not from scratch.',
    'Risco por entidade': 'Entity risk',
    'Pontuação de risco contínua de usuários e ativos, timeline unificada e hunting assistido para achar o que a regra não pegou.': 'Continuous risk scoring for users and assets, a unified timeline and assisted hunting to find what the rules missed.',
    'DFIR completo': 'Full DFIR',
    'Casos forenses com cadeia de custódia inviolável, evidências com hash, super-timeline e relatório técnico com achados citados, pronto para uso jurídico.': 'Forensic cases with a tamper-proof chain of custody, hashed evidence, a super-timeline and a technical report with cited findings, ready for legal use.',
    'DRP e takedown': 'DRP & takedown',
    'Monitoramento de marca em redes sociais, web, deep e dark web, com dossiê de evidências e derrubada pelos canais oficiais de cada plataforma.': 'Brand monitoring across social networks, web, deep and dark web, with an evidence dossier and takedown through each platform\'s official channels.',

    /* ---------- módulos e disciplinas ---------- */
    'Modular de verdade': 'Truly modular',
    'Os 27 módulos são administrados em': 'The 27 modules are managed in',
    '8 disciplinas': '8 disciplines',
    'por associação de serviços — você instala e opera a disciplina inteira. O instalador resolve as dependências automaticamente, bloqueia combinações inválidas e gera um pacote sob medida para cada cliente.': 'by service association — you install and operate the whole discipline. The installer resolves dependencies automatically, blocks invalid combinations and generates a tailored package for each customer.',
    'Plataforma': 'Platform',
    'Núcleo, integração, observabilidade, nuvem e atualizações.': 'Core, integration, observability, cloud and updates.',
    'Coleta e Dados': 'Collection & Data',
    'Agente ORI, camadas de dados e descoberta/deploy.': 'ORI Agent, data layers and discovery/deploy.',
    'Detecção e Hunting': 'Detection & Hunting',
    'Regras, Discover/ORIQL, RCA e risco de entidade.': 'Rules, Discover/ORIQL, RCA and entity risk.',
    'Inteligência (CTI)': 'Intelligence (CTI)',
    'CTI, CTI Pro e feeds de inteligência.': 'CTI, CTI Pro and intelligence feeds.',
    'Vulnerabilidades': 'Vulnerabilities',
    'Scanner e remediação assistida.': 'Scanner and assisted remediation.',
    'Resposta e Automação': 'Response & Automation',
    'DFIR, DRP/takedown, playbooks automáticos, n8n e exportação.': 'DFIR, DRP/takedown, automatic playbooks, n8n and export.',
    'Governança, Risco e Conformidade': 'Governance, Risk & Compliance',
    'GRC e IAM multi-tenant — governanca, riscos, conformidade e identidades.': 'Multi-tenant GRC and IAM — governance, risks, compliance and identities.',
    'Experiência e Relatórios': 'Experience & Reporting',
    'Console e relatórios — somente leitura.': 'Console and reports — read-only.',
    'Cada disciplina tem perfil de segurança próprio, com salvaguardas operacionais: ação destrutiva com confirmação e auditoria, dry-run por padrão e menor privilégio técnico por serviço — sem travar o analista: a mesma pessoa executa todas as tarefas.': 'Each discipline has its own security profile, with operational safeguards: destructive actions with confirmation and auditing, dry-run by default and least technical privilege per service — without blocking the analyst: the same person performs every task.',
    'Escolha os módulos': 'Choose the modules',
    'Instalador completo ou seletivo, com assistente gráfico para Linux e Windows Server.': 'Full or selective installer, with a graphical assistant for Linux and Windows Server.',
    'Dependências resolvidas': 'Dependencies resolved',
    'O resolvedor inclui o que falta, aponta conflitos e define a ordem certa de instalação.': 'The resolver includes what is missing, flags conflicts and defines the right installation order.',
    'Pacote por cliente': 'Per-customer package',
    'Descritor assinado por hash com módulos, ordem e tamanho estimado — reproduzível em qualquer servidor.': 'Hash-signed descriptor with modules, order and estimated size — reproducible on any server.',

    /* ---------- edições ---------- */
    'Edições por perfil': 'Editions by profile',
    'Perfis prontos para começar rápido — e liberdade total para montar o seu.': 'Ready-made profiles to start fast — and total freedom to build your own.',
    'Perfil': 'Profile',
    'Para quem': 'Who it is for',
    'Destaques': 'Highlights',
    'Essencial': 'Essential',
    'Laboratório e pequenas operações': 'Labs and small operations',
    'Núcleo, console, regras e relatórios': 'Core, console, rules and reports',
    'SOC Completo': 'Full SOC',
    'Operação de segurança do dia a dia': 'Day-to-day security operations',
    'Essencial + CTI, feeds, RCA, risco de entidade e observabilidade': 'Essential + CTI, feeds, RCA, entity risk and observability',
    'Gestão contínua de vulnerabilidades': 'Continuous vulnerability management',
    'Scanner, remediação assistida e priorização KEV/EPSS': 'Scanner, assisted remediation and KEV/EPSS prioritization',
    'Forense': 'Forensic',
    'Investigação e resposta a incidentes': 'Incident investigation and response',
    'DFIR, DRP & takedown, exportação probatória': 'DFIR, DRP & takedown, evidentiary export',
    'Operações completas e multi-tenant': 'Full, multi-tenant operations',
    'Todos os módulos, escala em nuvem e automação total': 'All modules, cloud scale and full automation',

    /* ---------- downloads ---------- */
    'Instaladores e código-fonte abertos. No Linux, a instalação vira serviço (systemd); no Windows Server, serviço nativo registrado pelo assistente. A desinstalação preserva seus dados, salvo se você pedir a remoção total.': 'Open installers and source code. On Linux, the installation becomes a service (systemd); on Windows Server, a native service registered by the assistant. Uninstalling preserves your data, unless you ask for full removal.',
    'Gráfico': 'Graphical',
    'Código-fonte': 'Source code',
    'Instalador — Ubuntu Server': 'Installer — Ubuntu Server',
    'Instalação completa ou seletiva via': 'Full or selective installation via',
    ', com verificações de requisitos, serviço systemd e healthcheck automático.': ', with requirement checks, a systemd service and automatic healthcheck.',
    'Baixar instalador Linux': 'Download Linux installer',
    'Instalador — Windows Server': 'Installer — Windows Server',
    'Assistente gráfico + PowerShell nativo: registra o serviço “ORISiem”, cria atalhos e desinstalador, sem binários de terceiros.': 'Graphical assistant + native PowerShell: registers the "ORISiem" service, creates shortcuts and an uninstaller, with no third-party binaries.',
    'Baixar instalador Windows': 'Download Windows installer',
    'Assistente de instalação (wizard)': 'Installation assistant (wizard)',
    'Interface web local que roda nos dois sistemas: escolha o modo, marque os módulos e veja as dependências resolvidas na tela.': 'Local web interface that runs on both systems: pick the mode, check the modules and watch dependencies being resolved on screen.',
    'Abrir o assistente': 'Open the assistant',
    'Repositório completo': 'Full repository',
    'Todo o código, testes e documentação — para auditar, contribuir ou montar sua própria distribuição.': 'All the code, tests and documentation — to audit, contribute or build your own distribution.',
    'Ver no GitHub': 'View on GitHub',

    /* ---------- documentação ---------- */
    'Cada módulo nasce documentado: arquitetura, decisões, configuração, uso, testes e limitações — versionado junto com o código.': 'Every module is born documented: architecture, decisions, configuration, usage, tests and limitations — versioned together with the code.',
    'Guia de instalação': 'Installation guide',
    'Requisitos, modos lab e produção, HTTPS, backup e atualização.': 'Requirements, lab and production modes, HTTPS, backup and updates.',
    'Ler o guia →': 'Read the guide →',
    'Guia completo da ORIQL': 'Complete ORIQL guide',
    'A linguagem de consulta própria do ORI, passo a passo: busca, estágios, funções, timechart, erros e 10 receitas de SOC com exemplos de código.': 'ORI\'s own query language, step by step: search, stages, functions, timechart, errors and 10 SOC recipes with code examples.',
    'Aprender a ORIQL →': 'Learn ORIQL →',
    'Módulos e instaladores': 'Modules & installers',
    'Manifesto dos 27 módulos, dependências, perfis e pacotes por cliente.': 'Manifest of the 27 modules, dependencies, profiles and per-customer packages.',
    'Ver a documentação →': 'Browse the documentation →',
    'Índice completo': 'Full index',
    'Referência de código, API/CLI, fluxos, regras e playbooks.': 'Code reference, API/CLI, flows, rules and playbooks.',
    'Abrir o índice →': 'Open the index →',

    /* ---------- rodapé ---------- */
    '— Orí: cabeça, consciência, intuição. Open source, feito no Brasil.': '— Orí: head, consciousness, intuition. Open source, made in Brazil.',
    'Console': 'Console'
  };

  /*__DICT_END__*/

  function norm(s) { return String(s).replace(/\s+/g, ' ').trim(); }

  /* Tradução de uma string isolada: dicionário exato, depois padrões.
     Sem tradução -> devolve o original (fallback PT). */
  function trRaw(s) {
    var k = norm(s);
    if (Object.prototype.hasOwnProperty.call(DICT, k)) return DICT[k];
    for (var i = 0; i < PATTERNS.length; i++) {
      var m = PATTERNS[i][0].exec(k);
      if (m) return PATTERNS[i][1](m);
    }
    return s;
  }

  /* Padrões para textos compostos em tempo de execução (contadores,
     tempos relativos, toasts com valores). A função recebe o match. */
  var PATTERNS = [
    [/^Período aplicado: (.+)$/, function (m) { return 'Time range applied: ' + trRaw(m[1]); }],
    [/^Período atual: (.+)\. Abrir seletor de período$/, function (m) { return 'Current range: ' + trRaw(m[1]) + '. Open time range picker'; }],
    [/^Cliente: (.+)$/, function (m) { return 'Tenant: ' + trRaw(m[1]); }],
    [/^Ambiente: (.+)$/, function (m) { return 'Environment: ' + trRaw(m[1]); }],
    [/^Papel: (.+)$/, function (m) { return 'Role: ' + trRaw(m[1]); }],
    [/^Alerta (\S+) reconhecido$/, function (m) { return 'Alert ' + m[1] + ' acknowledged'; }],
    [/^Regra (\S+) (habilitada|desabilitada)$/, function (m) { return 'Rule ' + m[1] + ' ' + (m[2] === 'habilitada' ? 'enabled' : 'disabled'); }],
    [/^Playbook (\S+) (ativado|pausado)$/, function (m) { return 'Playbook ' + m[1] + ' ' + (m[2] === 'ativado' ? 'enabled' : 'paused'); }],
    [/^Break-glass ativo em (.+)$/, function (m) { return 'Break-glass enabled for ' + m[1]; }],
    [/^Break-glass encerrado em (.+)$/, function (m) { return 'Break-glass ended for ' + m[1]; }],
    [/^Acesso negado: papel (.+) não tem acesso ao tenant de destino$/, function (m) { return 'Access denied: role ' + trRaw(m[1]) + ' has no access to the target tenant'; }],
    [/^Nenhum resultado para "(.*)"\.$/, function (m) { return 'No results for "' + m[1] + '".'; }],
    [/^Linha do tempo e evidências do caso (.+)$/, function (m) { return 'Timeline and evidence for case ' + m[1]; }],
    [/^Pipeline "(.+)" falhou há (\d+) minutos$/, function (m) { return 'Pipeline "' + trRaw(m[1]) + '" failed ' + m[2] + ' minutes ago'; }],
    [/^C-\d+ · (.+)$/, function (m) { return m[0].split(' · ')[0] + ' · ' + trRaw(m[1]); }],
    [/^PB-\d+ · (\d+) execuções$/, function (m) { return m[0].split(' · ')[0] + ' · ' + m[1] + ' runs'; }],
    [/^Agente ORI · (\d+) hosts$/, function (m) { return 'ORI Agent · ' + m[1] + ' hosts'; }],
    [/^(\d+) de (\d+) alertas no ambiente (.+) · exibindo (\d+)$/, function (m) { return m[1] + ' of ' + m[2] + ' alerts in the ' + trRaw(m[3]) + ' environment · showing ' + m[4]; }],
    [/^(\d+) de (\d+) registros no período$/, function (m) { return m[1] + ' of ' + m[2] + ' records in the period'; }],
    [/^(\d+) de (\d+) casos abertos no período$/, function (m) { return m[1] + ' of ' + m[2] + ' open cases in the period'; }],
    [/^(\d+) de (\d+) operacionais$/, function (m) { return m[1] + ' of ' + m[2] + ' operational'; }],
    [/^(\d+) alertas encontrados no período selecionado\.$/, function (m) { return m[1] + ' alerts found in the selected period.'; }],
    [/^(\d+) eventos · (.+)$/, function (m) { return m[1] + ' events · ' + trRaw(m[2]); }],
    [/^(\d+) eventos$/, function (m) { return m[1] + ' events'; }],
    [/^(\d+) evento · (.+)$/, function (m) { return m[1] + ' event · ' + trRaw(m[2]); }],
    [/^(\d+) regras ativas de (\d+)$/, function (m) { return m[1] + ' of ' + m[2] + ' active rules'; }],
    [/^(\d+) ativas · (\d+) desabilitadas$/, function (m) { return m[1] + ' active · ' + m[2] + ' disabled'; }],
    [/^(\d+) regras carregadas$/, function (m) { return m[1] + ' rules loaded'; }],
    [/^(\d+) regras ativas$/, function (m) { return m[1] + ' active rules'; }],
    [/^(\d+) regras$/, function (m) { return m[1] + ' rules'; }],
    [/^(\d+) índices quentes$/, function (m) { return m[1] + ' hot indexes'; }],
    [/^(\d+) partições$/, function (m) { return m[1] + ' partitions'; }],
    [/^(\d+) hosts · (.+)$/, function (m) { return m[1] + ' hosts · ' + trRaw(m[2]); }],
    [/^(\d+) conexões · (.+)$/, function (m) { return m[1] + ' connections · ' + trRaw(m[2]); }],
    [/^(\d+)% de uso$/, function (m) { return m[1] + '% used'; }],
    [/^(\d+)% do cluster$/, function (m) { return m[1] + '% of the cluster'; }],
    [/^\+(\d+)% vs\. ontem$/, function (m) { return '+' + m[1] + '% vs. yesterday'; }],
    [/^([\d.,]+) TB de ([\d.,]+) TB utilizados$/, function (m) { return m[1].replace(',', '.') + ' TB of ' + m[2].replace(',', '.') + ' TB used'; }],
    [/^([\d.,]+) TB de ([\d.,]+) TB$/, function (m) { return m[1].replace(',', '.') + ' TB of ' + m[2].replace(',', '.') + ' TB'; }],
    [/^(\d+) dias$/, function (m) { return m[1] + ' days'; }],
    [/^1 dia$/, function () { return '1 day'; }],
    [/^há (\d+) min$/, function (m) { return m[1] + ' min ago'; }],
    [/^há (\d+) h$/, function (m) { return m[1] + ' h ago'; }],
    [/^há (\d+) dias$/, function (m) { return m[1] + ' days ago'; }],
    [/^há (\d+) d$/, function (m) { return m[1] + ' d ago'; }],
    [/^há (\d+) meses$/, function (m) { return m[1] + ' months ago'; }],
    [/^falha há (\d+) min$/, function (m) { return 'failed ' + m[1] + ' min ago'; }],
    [/^último há (\d+) h$/, function (m) { return 'last ' + m[1] + ' h ago'; }],
    [/^hoje, (.+)$/, function (m) { return 'today, ' + m[1]; }],
    [/^ontem, (.+)$/, function (m) { return 'yesterday, ' + m[1]; }],
    [/^mesma origem$/, function () { return 'same source'; }],
    [/^mesmo host$/, function () { return 'same host'; }],
    [/^mesmo usuário$/, function () { return 'same user'; }],
    [/^mesmo destino$/, function () { return 'same destination'; }],
    [/^pós-revogação$/, function () { return 'post-revocation'; }]
  ];

  /* ---------- aplicação no DOM ---------- */
  var SKIP_TAGS = { SCRIPT: 1, STYLE: 1, NOSCRIPT: 1 };
  var ATTRS = ['placeholder', 'title', 'aria-label'];
  var applying = false;

  function translateTextNode(node) {
    var v = node.nodeValue;
    if (!v || !/\S/.test(v)) return;
    var out = trRaw(v);
    if (out !== v) {
      var lead = /^\s*/.exec(v)[0];
      var trail = /\s*$/.exec(v)[0];
      node.nodeValue = lead + out + trail;
    }
  }

  function translateAttrs(el) {
    for (var i = 0; i < ATTRS.length; i++) {
      var a = ATTRS[i];
      if (el.hasAttribute && el.hasAttribute(a)) {
        var v = el.getAttribute(a);
        var out = trRaw(v);
        if (out !== v) el.setAttribute(a, out);
      }
    }
  }

  function translateTitle() {
    var t = document.title;
    if (!t) return;
    var parts = t.split(' · ');
    if (parts.length > 1) {
      var head = trRaw(parts[0]);
      var nt = head + ' · ' + parts.slice(1).join(' · ');
      if (nt !== t) document.title = nt;
    } else {
      var out = trRaw(t);
      if (out !== t) document.title = out;
    }
  }

  function applyTo(root) {
    if (lang !== 'en' || !root) return;
    applying = true;
    try {
      var walker = document.createTreeWalker(root, NodeFilter.SHOW_TEXT, {
        acceptNode: function (n) {
          var p = n.parentNode;
          if (!p || SKIP_TAGS[p.tagName]) return NodeFilter.FILTER_REJECT;
          return NodeFilter.FILTER_ACCEPT;
        }
      });
      var nodes = [];
      while (walker.nextNode()) nodes.push(walker.currentNode);
      nodes.forEach(translateTextNode);
      if (root.querySelectorAll) {
        var els = root.querySelectorAll('[placeholder], [title], [aria-label]');
        els.forEach(translateAttrs);
        if (root.nodeType === 1) translateAttrs(root);
      }
      translateTitle();
    } finally {
      applying = false;
    }
  }

  /* ---------- seletor PT/EN ---------- */
  function setLang(next) {
    if (next !== 'en') next = 'pt';
    try { localStorage.setItem(STORAGE_KEY, next); } catch (e) { /* ignora */ }
    if (next !== lang) location.reload();
  }

  function buildSwitches() {
    var hosts = document.querySelectorAll('.lang-switch');
    hosts.forEach(function (host) {
      host.innerHTML = '';
      ['pt', 'en'].forEach(function (l) {
        var b = document.createElement('button');
        b.type = 'button';
        b.className = 'lang-btn' + (l === lang ? ' active' : '');
        b.textContent = l.toUpperCase();
        b.setAttribute('aria-pressed', String(l === lang));
        b.setAttribute('aria-label', l === 'pt' ? 'Português' : 'English');
        b.addEventListener('click', function () { setLang(l); });
        host.appendChild(b);
      });
    });
  }

  /* ---------- inicialização + observador ---------- */
  function init() {
    document.documentElement.lang = lang === 'en' ? 'en' : 'pt-BR';
    buildSwitches();
    if (lang !== 'en') return;
    applyTo(document.body);
    var titleEl = document.querySelector('title');
    if (titleEl) {
      new MutationObserver(function () { if (!applying) translateTitle(); })
        .observe(titleEl, { childList: true, characterData: true, subtree: true });
    }
    var pending = [];
    var scheduled = false;
    function flush() {
      scheduled = false;
      var batch = pending;
      pending = [];
      batch.forEach(function (n) { if (n.isConnected) applyTo(n); });
    }
    new MutationObserver(function (muts) {
      if (applying) return;
      muts.forEach(function (mu) {
        mu.addedNodes.forEach(function (n) { if (n.nodeType === 1 || n.nodeType === 3) pending.push(n.nodeType === 3 ? n.parentNode : n); });
        if (mu.type === 'characterData' && mu.target.parentNode) pending.push(mu.target.parentNode);
        if (mu.type === 'attributes') pending.push(mu.target);
      });
      if (pending.length && !scheduled) { scheduled = true; setTimeout(flush, 30); }
    }).observe(document.body, {
      childList: true, subtree: true, characterData: true,
      attributes: true, attributeFilter: ATTRS
    });
  }

  window.ORI_LANG = lang;
  window.ORI_I18N = { lang: lang, t: trRaw, dict: DICT, patterns: PATTERNS, setLang: setLang };
  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
  else init();
})();
