/* ============================================================
   ORI SIEM · Console responsivo
   SPA estática, sem dependências externas, dados sintéticos
   ============================================================ */
(function () {
  'use strict';

  /* ---------------- utilidades ---------------- */
  const $ = (s, r) => (r || document).querySelector(s);
  const $$ = (s, r) => Array.prototype.slice.call((r || document).querySelectorAll(s));
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));

  let _seed = 20261228;
  function rnd() {
    _seed |= 0; _seed = _seed + 0x6D2B79F5 | 0;
    let t = Math.imul(_seed ^ _seed >>> 15, 1 | _seed);
    t = t + Math.imul(t ^ t >>> 7, 61 | t) ^ t;
    return ((t ^ t >>> 14) >>> 0) / 4294967296;
  }
  const ri = (a, b) => Math.floor(rnd() * (b - a + 1)) + a;
  const pick = (a) => a[Math.floor(rnd() * a.length)];
  const pad = (n) => String(n).padStart(2, '0');
  const num = (n) => Number(n).toLocaleString('pt-BR');

  const NOW = new Date(2026, 11, 28, 9, 30, 0);
  const ago = (m) => new Date(NOW.getTime() - m * 60000);
  const fDT = (d) => pad(d.getDate()) + '/' + pad(d.getMonth() + 1) + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
  const fFull = (d) => pad(d.getDate()) + '/' + pad(d.getMonth() + 1) + '/' + d.getFullYear() + ' ' + pad(d.getHours()) + ':' + pad(d.getMinutes());
  const fInput = (d) => d.getFullYear() + '-' + pad(d.getMonth() + 1) + '-' + pad(d.getDate()) + 'T' + pad(d.getHours()) + ':' + pad(d.getMinutes());

  /* ---------------- ícones ---------------- */
  const PATHS = {
    grid: 'M4 4h7v7H4zM13 4h7v7h-7zM4 13h7v7H4zM13 13h7v7h-7z',
    shield: 'M12 3l7 3v6c0 4-3 7-7 9-4-2-7-5-7-9V6zM9 12l2 2 4-4',
    bell: 'M18 16v-5a6 6 0 10-12 0v5l-2 2h16zM10 21h4',
    alert: 'M12 3l9 16H3zM12 9v5M12 17v.5',
    book: 'M4 5a2 2 0 012-2h12v18H6a2 2 0 01-2-2zM8 7h8M8 11h8',
    target: 'M12 3v4M12 17v4M3 12h4M17 12h4M12 8a4 4 0 100 8 4 4 0 000-8z',
    clock: 'M12 7v5l3 2M21 12a9 9 0 11-18 0 9 9 0 0118 0z',
    users: 'M16 19v-1a4 4 0 00-8 0v1M12 11a3 3 0 100-6 3 3 0 000 6zM20 19v-1a3 3 0 00-2-2.8',
    radar: 'M12 12l6-6M21 12a9 9 0 11-9-9',
    globe: 'M12 3a9 9 0 100 18 9 9 0 000-18zM3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18',
    layers: 'M12 3l9 5-9 5-9-5zM3 13l9 5 9-5',
    db: 'M4 6c0-1.7 3.6-3 8-3s8 1.3 8 3-3.6 3-8 3-8-1.3-8-3zM4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6',
    server: 'M4 5h16v6H4zM4 13h16v6H4zM7 8h.01M7 16h.01',
    bug: 'M9 4l1.5 2M15 4l-1.5 2M8 9h8v5a4 4 0 01-8 0zM4 11h4M16 11h4M5 16h3M16 16h3',
    key: 'M14 10a4 4 0 11-3.5 5.9L4 22H3v-3l6.1-6.5A4 4 0 0114 10z',
    gear: 'M12 9a3 3 0 100 6 3 3 0 000-6zM19 12l2-1-2-3-2 1-2-1V5h-4v3l-2 1-2-1-2 3 2 1v2l-2 1 2 3 2-1 2 1v3h4v-3l2-1 2 1 2-3-2-1z'
  };
  function ico(name, size) {
    const s = size || 18;
    return '<svg class="ico" width="' + s + '" height="' + s + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="' + PATHS[name] + '"/></svg>';
  }

  /* ---------------- dados sintéticos ---------------- */
  const TACTICS = ['Acesso inicial', 'Execução', 'Persistência', 'Escalonamento de privilégio', 'Evasão de defesa', 'Acesso a credenciais', 'Descoberta', 'Movimento lateral', 'Coleta', 'Comando e controle', 'Exfiltração', 'Impacto'];
  const HOSTS = ['srv-borda-01', 'srv-arquivo-02', 'estacao-fin-14', 'estacao-rh-07', 'srv-banco-01', 'gw-vpn-01', 'estacao-eng-22', 'srv-app-03', 'estacao-dir-05', 'srv-mail-01', 'estacao-log-09', 'srv-backup-01'];
  const PEOPLE = ['Ana Nogueira', 'Bruno Ferraz', 'Carla Duarte', 'Diego Lacerda', 'Elisa Prado', 'Felipe Sampaio', 'Gabriela Villela', 'Henrique Bastos', 'Iara Rezende', 'João Camargo'];
  const SRC = ['Borda', 'Servidor', 'Estação', 'VPN', 'Nuvem', 'Diretório'];
  const TITLES = [
    'Tentativa de força bruta em VPN', 'Execução de script em memória', 'Login fora do horário',
    'Consulta em massa ao diretório', 'Conexão a domínio recém-registrado', 'Elevação de privilégio suspeita',
    'Transferência de arquivo atípica', 'Uso de credencial após bloqueio', 'Serviço de acesso remoto iniciado',
    'Alteração de política de auditoria', 'Varredura de portas interna', 'Envio de e-mail em massa',
    'Conta de serviço com acesso interativo', 'Persistência em tarefa agendada', 'Download de ferramenta de descoberta'
  ];
  const STATUS_A = ['Novo', 'Em triagem', 'Escalonado', 'Encerrado'];

  const ALERTS = Array.from({ length: 72 }, function (_, i) {
    const sev = pick(['Crítica', 'Alta', 'Alta', 'Média', 'Média', 'Média', 'Baixa']);
    return {
      id: 'ALT-' + (4820 + i * 7),
      title: pick(TITLES),
      sev: sev,
      tactic: pick(TACTICS),
      host: pick(HOSTS),
      source: pick(SRC),
      status: pick(STATUS_A),
      owner: pick(PEOPLE),
      ts: ago(ri(4, 120000))
    };
  }).sort(function (a, b) { return b.ts - a.ts; });

  const INC = Array.from({ length: 14 }, function (_, i) {
    return {
      id: 'INC-' + (1040 + i * 3),
      title: pick(['Comprometimento de estação', 'Acesso indevido a VPN', 'Movimento lateral em servidor', 'Exfiltração de dados financeiros', 'Persistência em tarefa agendada', 'Uso indevido de conta privilegiada', 'Criptografia de arquivos em compartilhamento']),
      sev: pick(['Crítica', 'Alta', 'Média']),
      status: pick(['Aberto', 'Em contenção', 'Em erradicação', 'Monitorando', 'Encerrado']),
      owner: pick(PEOPLE),
      opened: ago(ri(30, 20000)),
      alerts: ri(2, 18)
    };
  }).sort(function (a, b) { return b.opened - a.opened; });

  const PB = [
    { n: 'Isolamento de estação', t: 'Alerta crítico de execução suspeita', steps: 5, avg: '4 min', last: ago(ri(20, 400)), st: 'Ativo' },
    { n: 'Bloqueio de conta', t: 'Autenticação anômala confirmada', steps: 4, avg: '2 min', last: ago(ri(20, 900)), st: 'Ativo' },
    { n: 'Contenção de VPN', t: 'Força bruta com sucesso', steps: 6, avg: '7 min', last: ago(ri(60, 1500)), st: 'Ativo' },
    { n: 'Triagem de domínio suspeito', t: 'Conexão a domínio novo', steps: 3, avg: '3 min', last: ago(ri(60, 2600)), st: 'Ativo' },
    { n: 'Coleta de evidências', t: 'Incidente de severidade alta', steps: 5, avg: '12 min', last: ago(ri(200, 4000)), st: 'Ativo' },
    { n: 'Erradicação de persistência', t: 'Tarefa agendada criada', steps: 7, avg: '18 min', last: ago(ri(400, 8000)), st: 'Revisão' },
    { n: 'Notificação de incidente', t: 'Incidente crítico aberto', steps: 4, avg: '9 min', last: ago(ri(600, 12000)), st: 'Ativo' },
    { n: 'Restauração de serviço', t: 'Serviço crítico indisponível', steps: 6, avg: '25 min', last: ago(ri(800, 18000)), st: 'Rascunho' }
  ];

  const HUNT = [
    { n: 'Credencial usada após bloqueio', h: 'Autenticação bem-sucedida logo após falhas repetidas', hits: 12, last: ago(ri(40, 500)), st: 'Concluída' },
    { n: 'Execução a partir de pasta temporária', h: 'Processos iniciados em diretórios temporários', hits: 7, last: ago(ri(60, 900)), st: 'Concluída' },
    { n: 'Conexões de saída em horário atípico', h: 'Tráfego externo entre 00h e 05h', hits: 23, last: ago(ri(120, 1500)), st: 'Em análise' },
    { n: 'Contas de serviço interativas', h: 'Sessões interativas com contas de serviço', hits: 3, last: ago(ri(200, 2000)), st: 'Concluída' },
    { n: 'Transferência de volume incomum', h: 'Envios acima do perfil do ativo', hits: 9, last: ago(ri(300, 3000)), st: 'Em análise' },
    { n: 'Registros de auditoria apagados', h: 'Limpeza de trilha em estações', hits: 2, last: ago(ri(400, 5000)), st: 'Concluída' },
    { n: 'Descoberta de rede interna', h: 'Varredura sequencial de portas', hits: 15, last: ago(ri(500, 7000)), st: 'Rascunho' },
    { n: 'Acesso a compartilhamento restrito', h: 'Leitura em pasta sem permissão', hits: 6, last: ago(ri(700, 9000)), st: 'Concluída' }
  ];

  const ENT = HOSTS.slice(0, 6).map(function (h, i) {
    return { n: h, t: 'Ativo', score: 92 - i * 7, alerts: 18 - i * 2, trend: i % 3 === 0 ? 'Alta' : 'Estável' };
  }).concat(PEOPLE.slice(0, 6).map(function (p, i) {
    return { n: p, t: 'Usuário', score: 78 - i * 6, alerts: 11 - i, trend: i % 2 === 0 ? 'Alta' : 'Estável' };
  }));

  const RULES = Array.from({ length: 32 }, function (_, i) {
    return {
      n: 'Regra ' + pad(i + 1) + ' · ' + pick(['Execução em memória', 'Força bruta', 'Movimento lateral', 'Persistência agendada', 'Conexão externa atípica', 'Elevação de privilégio', 'Limpeza de trilha', 'Acesso a credencial']),
      sev: pick(['Crítica', 'Alta', 'Média', 'Baixa']),
      tech: 'T' + ri(1000, 1650),
      src: pick(['Pacote base', 'Equivalente original', 'Referência aberta']),
      st: pick(['Habilitada', 'Habilitada', 'Habilitada', 'Desabilitada']),
      hits: ri(0, 240)
    };
  });

  const IOCs = Array.from({ length: 36 }, function (_, i) {
    const t = pick(['Domínio', 'IP', 'Hash', 'URL']);
    let v;
    if (t === 'Domínio') v = 'host' + ri(10, 99) + '-sintetico.exemplo';
    else if (t === 'IP') v = '198.51.100.' + ri(2, 250);
    else if (t === 'Hash') v = Array.from({ length: 32 }, function () { return '0123456789abcdef'[ri(0, 15)]; }).join('');
    else v = 'https://host' + ri(10, 99) + '-sintetico.exemplo/caminho';
    return { v: v, t: t, conf: ri(35, 98), src: pick(['Coleta interna', 'Troca aberta', 'Análise própria']), first: ago(ri(60, 60000)), st: pick(['Ativo', 'Ativo', 'Expirado']) };
  });

  const COV = TACTICS.map(function (t, i) {
    return { t: t, rules: ri(4, 34), cov: Math.max(12, 96 - i * 6 + ri(-8, 8)) };
  });

  const SOURCES = [
    { n: 'Borda de rede', tipo: 'Firewall', eps: 4200, saude: 'OK', ultimo: ago(2), ret: '90 dias' },
    { n: 'Servidores Linux', tipo: 'Sistema', eps: 1800, saude: 'OK', ultimo: ago(1), ret: '60 dias' },
    { n: 'Estações Windows', tipo: 'Endpoint', eps: 2400, saude: 'OK', ultimo: ago(3), ret: '30 dias' },
    { n: 'VPN corporativa', tipo: 'Acesso remoto', eps: 320, saude: 'Atenção', ultimo: ago(14), ret: '90 dias' },
    { n: 'Diretório de identidades', tipo: 'Identidade', eps: 610, saude: 'OK', ultimo: ago(4), ret: '180 dias' },
    { n: 'Serviço de e-mail', tipo: 'Mensageria', eps: 980, saude: 'OK', ultimo: ago(2), ret: '30 dias' },
    { n: 'Proxy de saída', tipo: 'Web', eps: 3100, saude: 'OK', ultimo: ago(1), ret: '60 dias' },
    { n: 'Nuvem — cargas', tipo: 'Nuvem', eps: 1450, saude: 'OK', ultimo: ago(5), ret: '90 dias' },
    { n: 'Banco de dados', tipo: 'Aplicação', eps: 210, saude: 'Atenção', ultimo: ago(22), ret: '30 dias' },
    { n: 'Backup', tipo: 'Armazenamento', eps: 90, saude: 'OK', ultimo: ago(9), ret: '180 dias' },
    { n: 'Rede sem fio', tipo: 'Rede', eps: 760, saude: 'OK', ultimo: ago(3), ret: '30 dias' },
    { n: 'Controle de acesso físico', tipo: 'Instalação', eps: 45, saude: 'Falha', ultimo: ago(180), ret: '30 dias' }
  ];

  const ASSETS = Array.from({ length: 24 }, function (_, i) {
    const kind = pick(['Servidor', 'Estação', 'Roteador', 'Banco de dados', 'Aplicação', 'Dispositivo móvel']);
    return {
      n: HOSTS[i % HOSTS.length] + (i > 11 ? '-' + (i - 11) : ''),
      tipo: kind,
      ip: '10.20.' + ri(1, 30) + '.' + ri(2, 250),
      so: pick(['Linux 6', 'Servidor 2022', 'Estação 11', 'Sistema embarcado']),
      dono: pick(PEOPLE),
      risco: pick(['Crítico', 'Alto', 'Médio', 'Baixo']),
      st: pick(['Ativo', 'Ativo', 'Ativo', 'Manutenção'])
    };
  });

  const VULNS = Array.from({ length: 18 }, function (_, i) {
    return {
      cve: 'CVE-2026-' + ri(1000, 9999),
      t: pick(['Falha de autenticação', 'Execução remota', 'Exposição de informação', 'Validação insuficiente', 'Condição de corrida', 'Escalonamento local']),
      sev: pick(['Crítica', 'Alta', 'Média', 'Baixa']),
      cvss: (ri(40, 98) / 10).toFixed(1).replace('.', ','),
      ativo: pick(HOSTS),
      st: pick(['Aberta', 'Em correção', 'Mitigada', 'Aceita'])
    };
  });

  const USERS = [
    { n: 'Ana Nogueira', e: 'ana.nogueira@ori.exemplo', p: 'Analista', mfa: 'Sim', last: ago(12), st: 'Ativo' },
    { n: 'Bruno Ferraz', e: 'bruno.ferraz@ori.exemplo', p: 'Analista', mfa: 'Sim', last: ago(140), st: 'Ativo' },
    { n: 'Carla Duarte', e: 'carla.duarte@ori.exemplo', p: 'Supervisor', mfa: 'Sim', last: ago(35), st: 'Ativo' },
    { n: 'Diego Lacerda', e: 'diego.lacerda@ori.exemplo', p: 'Analista', mfa: 'Não', last: ago(2200), st: 'Ativo' },
    { n: 'Elisa Prado', e: 'elisa.prado@ori.exemplo', p: 'Resposta', mfa: 'Sim', last: ago(80), st: 'Ativo' },
    { n: 'Felipe Sampaio', e: 'felipe.sampaio@ori.exemplo', p: 'Administrador', mfa: 'Sim', last: ago(6), st: 'Ativo' },
    { n: 'Gabriela Villela', e: 'gabriela.villela@ori.exemplo', p: 'Analista', mfa: 'Sim', last: ago(300), st: 'Suspenso' },
    { n: 'Henrique Bastos', e: 'henrique.bastos@ori.exemplo', p: 'Leitura', mfa: 'Não', last: ago(5000), st: 'Ativo' },
    { n: 'Iara Rezende', e: 'iara.rezende@ori.exemplo', p: 'Resposta', mfa: 'Sim', last: ago(45), st: 'Ativo' },
    { n: 'João Camargo', e: 'joao.camargo@ori.exemplo', p: 'Supervisor', mfa: 'Sim', last: ago(200), st: 'Ativo' }
  ];

  const AUDIT = Array.from({ length: 20 }, function (_, i) {
    return {
      ts: ago(ri(5, 20000)),
      user: pick(PEOPLE),
      acao: pick(['Login', 'Alteração de regra', 'Exportação', 'Troca de período', 'Edição de playbook', 'Revisão de incidente']),
      alvo: pick(['Regra ' + ri(1, 32), 'INC-' + (1040 + ri(0, 12) * 3), 'ALT-' + (4820 + ri(0, 60) * 7), 'Sessão']),
      ip: '10.20.' + ri(1, 30) + '.' + ri(2, 250)
    };
  }).sort(function (a, b) { return b.ts - a.ts; });

  /* ---------------- navegação ---------------- */
  const NAV = [
    { g: 'Visão geral', items: [
      { id: 'visao', label: 'Visão geral', icon: 'grid' },
      { id: 'postura', label: 'Postura de segurança', icon: 'shield' }
    ] },
    { g: 'Operação e Resposta', items: [
      { id: 'alertas', label: 'Alertas', icon: 'bell' },
      { id: 'incidentes', label: 'Incidentes', icon: 'alert' },
      { id: 'playbooks', label: 'Playbooks', icon: 'book' }
    ] },
    { g: 'Investigação e Hunting', items: [
      { id: 'hunting', label: 'Caça a ameaças', icon: 'target' },
      { id: 'timeline', label: 'Linha do tempo', icon: 'clock' },
      { id: 'entidades', label: 'Perfis de risco', icon: 'users' }
    ] },
    { g: 'Detecção e Inteligência', items: [
      { id: 'regras', label: 'Regras de detecção', icon: 'layers' },
      { id: 'intel', label: 'Inteligência de ameaças', icon: 'globe' },
      { id: 'cobertura', label: 'Cobertura de técnicas', icon: 'radar' }
    ] },
    { g: 'Dados e Ativos', items: [
      { id: 'fontes', label: 'Fontes de log', icon: 'db' },
      { id: 'ativos', label: 'Ativos', icon: 'server' },
      { id: 'vulns', label: 'Vulnerabilidades', icon: 'bug' }
    ] },
    { g: 'Administração', items: [
      { id: 'usuarios', label: 'Usuários e papéis', icon: 'key' },
      { id: 'config', label: 'Configurações e auditoria', icon: 'gear' }
    ] }
  ];
  const FLAT = [];
  NAV.forEach(function (g) { g.items.forEach(function (it) { FLAT.push(it); }); });

  /* ---------------- estado ---------------- */
  const state = {
    range: { kind: 'quick', k: '24h' },
    tpTab: 'quick',
    rel: { n: 6, unit: 'h' },
    abs: { from: fInput(ago(1440)), to: fInput(NOW) }
  };

  const QUICK = [
    { k: '15m', l: 'Últimos 15 min', m: 15 },
    { k: '1h', l: 'Última 1 h', m: 60 },
    { k: '4h', l: 'Últimas 4 h', m: 240 },
    { k: '12h', l: 'Últimas 12 h', m: 720 },
    { k: '24h', l: 'Últimas 24 h', m: 1440 },
    { k: '3d', l: 'Últimos 3 dias', m: 4320 },
    { k: '7d', l: 'Últimos 7 dias', m: 10080 },
    { k: '14d', l: 'Últimos 14 dias', m: 20160 },
    { k: '30d', l: 'Últimos 30 dias', m: 43200 },
    { k: '90d', l: 'Últimos 90 dias', m: 129600 },
    { k: '6m', l: 'Últimos 6 meses', m: 259200 },
    { k: '1a', l: 'Último ano', m: 525600 },
    { k: 'all', l: 'Todo o período', m: 0 }
  ];
  const UNITS = { m: 60000, h: 3600000, d: 86400000, w: 604800000, mo: 2592000000 };

  function bounds() {
    const r = state.range;
    if (r.kind === 'quick') {
      const q = QUICK.filter(function (x) { return x.k === r.k; })[0] || QUICK[4];
      return { from: q.m ? new Date(NOW.getTime() - q.m * 60000) : new Date(0), to: NOW, label: q.l };
    }
    if (r.kind === 'abs') {
      const f = new Date(r.from);
      const t = new Date(r.to);
      return { from: f, to: t, label: 'Absoluto' };
    }
    const u = UNITS[r.unit] || 3600000;
    return { from: new Date(NOW.getTime() - r.n * u), to: NOW, label: 'Últimas ' + r.n + ' ' + r.unit };
  }

  function inRange(list, key) {
    const b = bounds();
    return list.filter(function (x) {
      const d = x[key || 'ts'];
      return d >= b.from && d <= b.to;
    });
  }

  /* ---------------- componentes ---------------- */
  function badge(txt, tone) {
    return '<span class="badge b-' + tone + '">' + esc(txt) + '</span>';
  }
  const SEV_TONE = { 'Crítica': 'red', 'Alta': 'amber', 'Média': 'cyan', 'Baixa': 'slate', 'OK': 'green', 'Atenção': 'amber', 'Falha': 'red', 'Ativo': 'green', 'Inativo': 'slate', 'Encerrado': 'slate', 'Aberto': 'red', 'Em contenção': 'amber', 'Em erradicação': 'amber', 'Monitorando': 'cyan', 'Novo': 'red', 'Em triagem': 'cyan', 'Escalonado': 'amber', 'Habilitada': 'green', 'Desabilitada': 'slate', 'Concluída': 'green', 'Em análise': 'cyan', 'Rascunho': 'slate', 'Revisão': 'amber', 'Expirado': 'slate', 'Suspenso': 'red', 'Aberta': 'red', 'Em correção': 'amber', 'Mitigada': 'green', 'Aceita': 'slate', 'Manutenção': 'amber', 'Crítico': 'red', 'Alto': 'amber', 'Médio': 'cyan', 'Baixo': 'slate' };
  function tone(t) { return SEV_TONE[t] || 'slate'; }

  function kpiGrid(items) {
    return '<div class="kpi-grid">' + items.map(function (k) {
      return '<div class="kpi"><span class="kpi-t">' + esc(k.t) + '</span><strong class="kpi-v' + (k.tone ? ' t-' + k.tone : '') + '">' + k.v + '</strong><span class="kpi-s">' + esc(k.s) + '</span></div>';
    }).join('') + '</div>';
  }

  function card(title, body, sub) {
    return '<section class="card"><div class="card-h"><div><h3 class="card-t">' + esc(title) + '</h3>' + (sub ? '<div class="card-s">' + esc(sub) + '</div>' : '') + '</div></div>' + body + '</section>';
  }

  function table(cols, rows) {
    const head = '<tr>' + cols.map(function (c) { return '<th>' + esc(c.t) + '</th>'; }).join('') + '</tr>';
    const body = rows.map(function (r) {
      return '<tr>' + r.map(function (c) { return '<td>' + c + '</td>'; }).join('') + '</tr>';
    }).join('');
    return '<div class="table-wrap"><table class="tbl"><thead>' + head + '</thead><tbody>' + body + '</tbody></table></div>';
  }

  let _cid = 0;
  function areaChart(vals, color, labels) {
    const W = 720, H = 220, PL = 44, PR = 14, PT = 14, PB = 28;
    const max = Math.max.apply(null, vals.concat([1]));
    const step = (W - PL - PR) / Math.max(vals.length - 1, 1);
    const pts = vals.map(function (v, i) { return [PL + i * step, PT + (1 - v / max) * (H - PT - PB)]; });
    const line = pts.map(function (p, i) { return (i ? 'L' : 'M') + p[0].toFixed(1) + ' ' + p[1].toFixed(1); }).join(' ');
    const area = line + ' L' + (W - PR) + ' ' + (H - PB) + ' L' + PL + ' ' + (H - PB) + ' Z';
    const id = 'ga' + (++_cid);
    let grid = '';
    for (let g = 0; g <= 3; g++) {
      const y = PT + (H - PT - PB) * g / 3;
      const v = Math.round(max * (1 - g / 3));
      grid += '<line x1="' + PL + '" y1="' + y.toFixed(1) + '" x2="' + (W - PR) + '" y2="' + y.toFixed(1) + '" stroke="rgba(126,156,206,.14)" stroke-width="1"/>';
      grid += '<text x="' + (PL - 8) + '" y="' + (y + 4).toFixed(1) + '" text-anchor="end" fill="#8496b8" font-size="11">' + v + '</text>';
    }
    let xl = '';
    if (labels && labels.length) {
      const every = Math.ceil(labels.length / 6);
      labels.forEach(function (t, i) {
        if (i % every === 0 || i === labels.length - 1) {
          xl += '<text x="' + pts[i][0].toFixed(1) + '" y="' + (H - 8) + '" text-anchor="middle" fill="#8496b8" font-size="11">' + esc(t) + '</text>';
        }
      });
    }
    let dots = '';
    if (vals.length <= 24) {
      dots = pts.map(function (p) { return '<circle cx="' + p[0].toFixed(1) + '" cy="' + p[1].toFixed(1) + '" r="2.6" fill="' + color + '"/>'; }).join('');
    }
    return '<svg class="chart" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Série temporal">' +
      '<defs><linearGradient id="' + id + '" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stop-color="' + color + '" stop-opacity=".38"/><stop offset="1" stop-color="' + color + '" stop-opacity="0"/></linearGradient></defs>' +
      grid + xl +
      '<path d="' + area + '" fill="url(#' + id + ')"/>' +
      '<path d="' + line + '" fill="none" stroke="' + color + '" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round"/>' +
      dots + '</svg>';
  }

  function barChart(items) {
    const W = 720, H = 220, PL = 44, PR = 14, PT = 14, PB = 44;
    const max = Math.max.apply(null, items.map(function (i) { return i.v; }).concat([1]));
    const bw = (W - PL - PR) / items.length;
    let bars = '';
    items.forEach(function (it, i) {
      const h = (it.v / max) * (H - PT - PB);
      const x = PL + i * bw + bw * 0.18;
      const y = PT + (H - PT - PB) - h;
      bars += '<rect x="' + x.toFixed(1) + '" y="' + y.toFixed(1) + '" width="' + (bw * 0.64).toFixed(1) + '" height="' + Math.max(h, 1).toFixed(1) + '" rx="4" fill="' + (it.c || '#22d3ee') + '"/>';
      bars += '<text x="' + (x + bw * 0.32).toFixed(1) + '" y="' + (H - PB + 16) + '" text-anchor="middle" fill="#8496b8" font-size="11">' + esc(it.l) + '</text>';
    });
    return '<svg class="chart" viewBox="0 0 ' + W + ' ' + H + '" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Gráfico de barras">' + bars + '</svg>';
  }

  function donut(parts) {
    const total = parts.reduce(function (a, b) { return a + b.v; }, 0) || 1;
    const R = 54, C = 2 * Math.PI * R;
    let off = 0, arcs = '';
    parts.forEach(function (p) {
      const len = C * p.v / total;
      arcs += '<circle cx="70" cy="70" r="' + R + '" fill="none" stroke="' + p.c + '" stroke-width="14" stroke-dasharray="' + len.toFixed(2) + ' ' + (C - len).toFixed(2) + '" stroke-dashoffset="' + (-off).toFixed(2) + '" transform="rotate(-90 70 70)"/>';
      off += len;
    });
    return '<div class="donut-wrap"><svg class="donut" viewBox="0 0 140 140" preserveAspectRatio="xMidYMid meet" role="img" aria-label="Distribuição">' +
      arcs + '<text x="70" y="66" text-anchor="middle" fill="#e9effb" font-size="20" font-weight="700">' + total + '</text>' +
      '<text x="70" y="84" text-anchor="middle" fill="#8496b8" font-size="10">total</text></svg>' +
      '<ul class="legend">' + parts.map(function (p) {
        return '<li><span class="dot" style="background:' + p.c + '"></span>' + esc(p.l) + ' <b>' + p.v + '</b></li>';
      }).join('') + '</ul></div>';
  }

  function hbars(items) {
    return '<div class="hbars">' + items.map(function (it) {
      return '<div class="hbar"><span class="hbar-l">' + esc(it.l) + '</span><div class="hbar-t"><i style="width:' + Math.min(100, it.v / it.max * 100).toFixed(1) + '%;background:' + (it.c || '#22d3ee') + '"></i></div><span class="hbar-v">' + it.v + '</span></div>';
    }).join('') + '</div>';
  }

  function seriesFrom(items, from, to, n) {
    const a = from.getTime(), b = to.getTime(), span = Math.max(b - a, 1);
    const counts = new Array(n).fill(0), labels = [];
    items.forEach(function (it) {
      const t = it.ts.getTime();
      if (t < a || t > b) return;
      let i = Math.floor((t - a) / span * n);
      if (i >= n) i = n - 1;
      counts[i]++;
    });
    for (let i = 0; i < n; i++) {
      const d = new Date(a + span * (i + 0.5) / n);
      labels.push(span < 2 * 864e5 ? pad(d.getHours()) + ':' + pad(d.getMinutes()) : pad(d.getDate()) + '/' + pad(d.getMonth() + 1));
    }
    return { counts: counts, labels: labels };
  }

  /* ---------------- telas ---------------- */
  const SCREENS = {};

  SCREENS.visao = function () {
    const b = bounds();
    const A = inRange(ALERTS);
    const open = A.filter(function (a) { return a.status !== 'Encerrado'; });
    const crit = A.filter(function (a) { return a.sev === 'Crítica'; }).length;
    const inc = INC.filter(function (i) { return i.status !== 'Encerrado' && i.opened >= b.from && i.opened <= b.to; }).length;
    const s = seriesFrom(ALERTS, b.from, b.to, 12);
    const sev = ['Crítica', 'Alta', 'Média', 'Baixa'];
    const colors = ['#ef5350', '#f0a92c', '#22d3ee', '#5b8def'];
    const parts = sev.map(function (sv, i) {
      return { l: sv, v: A.filter(function (a) { return a.sev === sv; }).length, c: colors[i] };
    });
    const byHost = HOSTS.slice(0, 6).map(function (h) {
      return { l: h, v: A.filter(function (a) { return a.host === h; }).length, c: '#22d3ee' };
    });
    const maxHost = Math.max.apply(null, byHost.map(function (x) { return x.v; }).concat([1]));
    byHost.forEach(function (x) { x.max = maxHost; });

    return '<div class="page-h"><div><h1 class="page-t">Visão geral</h1><p class="page-s">Panorama operacional · ' + esc(b.label) + '</p></div>' +
      '<div class="chips"><span class="chip on">' + ico('clock', 14) + esc(b.label) + '</span></div></div>' +
      kpiGrid([
        { t: 'Alertas abertos', v: num(open.length), s: crit + ' críticos no período', tone: 'red' },
        { t: 'Incidentes ativos', v: num(inc), s: 'em acompanhamento', tone: 'amber' },
        { t: 'Tempo médio de triagem', v: '6m 40s', s: 'meta: 10 min', tone: 'green' },
        { t: 'Fontes saudáveis', v: '9 / 12', s: '2 em atenção · 1 em falha', tone: 'cyan' }
      ]) +
      '<div class="grid-2-1">' +
        card('Volume de alertas no período', areaChart(s.counts, '#22d3ee', s.labels)) +
        card('Distribuição por severidade', donut(parts)) +
      '</div>' +
      '<div class="grid-2-1">' +
        card('Alertas recentes', table(
          ['ID', 'Alerta', 'Severidade', 'Ativo', 'Status'],
          A.slice(0, 8).map(function (a) {
            return ['<span class="mono">' + esc(a.id) + '</span>', esc(a.title), badge(a.sev, tone(a.sev)), '<span class="mono">' + esc(a.host) + '</span>', badge(a.status, tone(a.status))];
          })
        )) +
        card('Ativos com mais alertas', hbars(byHost)) +
      '</div>';
  };

  SCREENS.postura = function () {
    const b = bounds();
    const A = inRange(ALERTS);
    const s = seriesFrom(ALERTS, b.from, b.to, 12);
    const domains = [
      { l: 'Identidade', v: 86, max: 100, c: '#25c163' },
      { l: 'Endpoint', v: 78, max: 100, c: '#22d3ee' },
      { l: 'Rede', v: 71, max: 100, c: '#22d3ee' },
      { l: 'Nuvem', v: 64, max: 100, c: '#f0a92c' },
      { l: 'Dados', v: 58, max: 100, c: '#f0a92c' },
      { l: 'Acesso remoto', v: 49, max: 100, c: '#ef5350' }
    ];
    const score = 74;
    return '<div class="page-h"><div><h1 class="page-t">Postura de segurança</h1><p class="page-s">Índice consolidado dos domínios monitorados</p></div></div>' +
      kpiGrid([
        { t: 'Índice de postura', v: score + '/100', s: '+4 pontos no período', tone: 'green' },
        { t: 'Cobertura de detecção', v: '81%', s: '12 táticas monitoradas', tone: 'cyan' },
        { t: 'Ativos com risco alto', v: '7', s: 'de 24 inventariados', tone: 'amber' },
        { t: 'Vulnerabilidades abertas', v: '11', s: '3 críticas', tone: 'red' }
      ]) +
      '<div class="grid-2-1">' +
        card('Tendência de alertas', areaChart(s.counts, '#25c163', s.labels)) +
        card('Índice por domínio', '<div class="score"><div><div class="score-num t-green">' + score + '<small>/100</small></div><p class="card-s" style="margin-top:6px">Aderência geral às políticas</p></div></div>' + hbars(domains)) +
      '</div>' +
      card('Alertas por tática', barChart(TACTICS.slice(0, 8).map(function (t, i) {
        return { l: t.split(' ')[0], v: A.filter(function (a) { return a.tactic === t; }).length, c: ['#22d3ee', '#25c163', '#f0a92c', '#5b8def', '#9b7bf0', '#ef5350', '#22d3ee', '#25c163'][i] };
      })));
  };

  SCREENS.alertas = function () {
    const A = inRange(ALERTS);
    const crit = A.filter(function (a) { return a.sev === 'Crítica'; }).length;
    const open = A.filter(function (a) { return a.status !== 'Encerrado'; }).length;
    const s = seriesFrom(ALERTS, bounds().from, bounds().to, 12);
    return '<div class="page-h"><div><h1 class="page-t">Alertas</h1><p class="page-s">' + num(A.length) + ' alertas no período selecionado</p></div>' +
      '<div class="chips"><span class="chip on">Todos</span><span class="chip">Críticos</span><span class="chip">Abertos</span></div></div>' +
      kpiGrid([
        { t: 'Total no período', v: num(A.length), s: 'base sintética', tone: 'cyan' },
        { t: 'Críticos', v: num(crit), s: 'exigem triagem imediata', tone: 'red' },
        { t: 'Em aberto', v: num(open), s: 'não encerrados', tone: 'amber' },
        { t: 'Encerrados', v: num(A.length - open), s: 'no período', tone: 'green' }
      ]) +
      card('Evolução dos alertas', areaChart(s.counts, '#22d3ee', s.labels)) +
      card('Lista de alertas', table(
        ['ID', 'Alerta', 'Severidade', 'Tática', 'Ativo', 'Origem', 'Responsável', 'Status', 'Quando'],
        A.map(function (a) {
          return ['<span class="mono">' + esc(a.id) + '</span>', esc(a.title), badge(a.sev, tone(a.sev)), esc(a.tactic), '<span class="mono">' + esc(a.host) + '</span>', esc(a.source), esc(a.owner), badge(a.status, tone(a.status)), '<span class="nowrap">' + fDT(a.ts) + '</span>'];
        })
      ));
  };

  SCREENS.incidentes = function () {
    const I = inRange(INC, 'opened');
    const ativos = I.filter(function (i) { return i.status !== 'Encerrado'; }).length;
    const criticos = I.filter(function (i) { return i.sev === 'Crítica'; }).length;
    return '<div class="page-h"><div><h1 class="page-t">Incidentes</h1><p class="page-s">Ciclo de vida e responsáveis</p></div></div>' +
      kpiGrid([
        { t: 'Incidentes no período', v: num(I.length), s: 'abertos ou encerrados', tone: 'cyan' },
        { t: 'Ativos', v: num(ativos), s: 'em tratamento', tone: 'amber' },
        { t: 'Críticos', v: num(criticos), s: 'prioridade máxima', tone: 'red' },
        { t: 'Tempo médio de contenção', v: '22 min', s: 'meta: 30 min', tone: 'green' }
      ]) +
      card('Incidentes', table(
        ['ID', 'Incidente', 'Severidade', 'Status', 'Responsável', 'Alertas', 'Abertura'],
        I.map(function (i) {
          return ['<span class="mono">' + esc(i.id) + '</span>', esc(i.title), badge(i.sev, tone(i.sev)), badge(i.status, tone(i.status)), esc(i.owner), String(i.alerts), '<span class="nowrap">' + fDT(i.opened) + '</span>'];
        })
      ));
  };

  SCREENS.playbooks = function () {
    return '<div class="page-h"><div><h1 class="page-t">Playbooks</h1><p class="page-s">Automações de resposta padronizadas</p></div></div>' +
      kpiGrid([
        { t: 'Playbooks', v: String(PB.length), s: 'cadastrados', tone: 'cyan' },
        { t: 'Ativos', v: String(PB.filter(function (p) { return p.st === 'Ativo'; }).length), s: 'prontos para execução', tone: 'green' },
        { t: 'Em revisão', v: String(PB.filter(function (p) { return p.st === 'Revisão'; }).length), s: 'aguardando aprovação', tone: 'amber' },
        { t: 'Tempo médio', v: '10 min', s: 'por execução', tone: 'cyan' }
      ]) +
      '<div class="grid-2">' + PB.map(function (p) {
        return card(p.n, '<p class="card-s" style="margin-bottom:10px">' + esc(p.t) + '</p>' +
          '<div class="list">' +
            '<div class="list-item"><div class="li-main"><b>' + p.steps + ' etapas</b><span>fluxo de resposta</span></div>' + badge(p.st, tone(p.st)) + '</div>' +
            '<div class="list-item"><div class="li-main"><b>' + esc(p.avg) + '</b><span>duração média</span></div></div>' +
            '<div class="list-item"><div class="li-main"><b>' + fDT(p.last) + '</b><span>última execução</span></div></div>' +
          '</div>');
      }).join('') + '</div>';
  };

  SCREENS.hunting = function () {
    return '<div class="page-h"><div><h1 class="page-t">Caça a ameaças</h1><p class="page-s">Hipóteses em investigação e resultados</p></div></div>' +
      kpiGrid([
        { t: 'Hipóteses', v: String(HUNT.length), s: 'cadastradas', tone: 'cyan' },
        { t: 'Concluídas', v: String(HUNT.filter(function (h) { return h.st === 'Concluída'; }).length), s: 'com resultado', tone: 'green' },
        { t: 'Em análise', v: String(HUNT.filter(function (h) { return h.st === 'Em análise'; }).length), s: 'em andamento', tone: 'amber' },
        { t: 'Achados', v: String(HUNT.reduce(function (a, h) { return a + h.hits; }, 0)), s: 'eventos correlacionados', tone: 'cyan' }
      ]) +
      card('Hipóteses de caça', table(
        ['Hipótese', 'Descrição', 'Achados', 'Última execução', 'Status'],
        HUNT.map(function (h) {
          return [esc(h.n), esc(h.h), String(h.hits), '<span class="nowrap">' + fDT(h.last) + '</span>', badge(h.st, tone(h.st))];
        })
      ));
  };

  SCREENS.timeline = function () {
    const A = inRange(ALERTS).slice(0, 40);
    const items = A.map(function (a) {
      const c = a.sev === 'Crítica' ? '#ef5350' : a.sev === 'Alta' ? '#f0a92c' : a.sev === 'Média' ? '#22d3ee' : '#5b8def';
      return '<div class="tl-item"><span class="tl-dot" style="background:' + c + '"></span><div><div class="tl-time">' + fDT(a.ts) + '</div><div class="tl-body"><b>' + esc(a.title) + '</b> · ' + esc(a.host) + ' · ' + esc(a.tactic) + '</div></div></div>';
    }).join('');
    return '<div class="page-h"><div><h1 class="page-t">Linha do tempo</h1><p class="page-s">Eventos correlacionados no período</p></div></div>' +
      kpiGrid([
        { t: 'Eventos', v: String(A.length), s: 'no período', tone: 'cyan' },
        { t: 'Críticos', v: String(A.filter(function (a) { return a.sev === 'Crítica'; }).length), s: 'prioridade máxima', tone: 'red' },
        { t: 'Ativos envolvidos', v: String(new Set(A.map(function (a) { return a.host; })).size), s: 'únicos', tone: 'amber' },
        { t: 'Táticas acionadas', v: String(new Set(A.map(function (a) { return a.tactic; })).size), s: 'distintas', tone: 'cyan' }
      ]) +
      card('Eventos em ordem cronológica', '<div class="timeline">' + (items || '<p class="card-s">Nenhum evento no período.</p>') + '</div>');
  };

  SCREENS.entidades = function () {
    const b = bounds();
    const A = inRange(ALERTS);
    return '<div class="page-h"><div><h1 class="page-t">Perfis de risco</h1><p class="page-s">Ativos e usuários ordenados por pontuação</p></div></div>' +
      kpiGrid([
        { t: 'Entidades', v: String(ENT.length), s: 'avaliadas', tone: 'cyan' },
        { t: 'Risco crítico', v: String(ENT.filter(function (e) { return e.score >= 85; }).length), s: 'pontuação ≥ 85', tone: 'red' },
        { t: 'Risco alto', v: String(ENT.filter(function (e) { return e.score >= 70 && e.score < 85; }).length), s: 'entre 70 e 84', tone: 'amber' },
        { t: 'Alertas no período', v: num(A.length), s: esc(b.label), tone: 'cyan' }
      ]) +
      '<div class="grid-2">' + ENT.map(function (e) {
        return card(e.n, '<p class="card-s" style="margin-bottom:10px">' + e.t + ' · ' + e.alerts + ' alertas · tendência ' + e.trend + '</p>' +
          hbars([{ l: 'Pontuação de risco', v: e.score, max: 100, c: e.score >= 85 ? '#ef5350' : e.score >= 70 ? '#f0a92c' : '#22d3ee' }]));
      }).join('') + '</div>';
  };

  SCREENS.regras = function () {
    const hab = RULES.filter(function (r) { return r.st === 'Habilitada'; }).length;
    const dis = RULES.length - hab;
    return '<div class="page-h"><div><h1 class="page-t">Regras de detecção</h1><p class="page-s">Pacote importado inicia desabilitado e é liberado pelo analista</p></div></div>' +
      kpiGrid([
        { t: 'Regras', v: String(RULES.length), s: 'no pacote', tone: 'cyan' },
        { t: 'Habilitadas', v: String(hab), s: 'em produção', tone: 'green' },
        { t: 'Desabilitadas', v: String(dis), s: 'prontas para ativação', tone: 'amber' },
        { t: 'Execuções no período', v: num(RULES.reduce(function (a, r) { return a + r.hits; }, 0)), s: 'disparos avaliados', tone: 'cyan' }
      ]) +
      card('Pacote de regras', table(
        ['Regra', 'Severidade', 'Técnica', 'Origem', 'Disparos', 'Status'],
        RULES.map(function (r) {
          return [esc(r.n), badge(r.sev, tone(r.sev)), '<span class="mono">' + esc(r.tech) + '</span>', esc(r.src), String(r.hits), badge(r.st, tone(r.st))];
        })
      ));
  };

  SCREENS.intel = function () {
    const ativos = IOCs.filter(function (i) { return i.st === 'Ativo'; });
    const tipos = ['Domínio', 'IP', 'Hash', 'URL'];
    const colors = ['#22d3ee', '#5b8def', '#9b7bf0', '#25c163'];
    const parts = tipos.map(function (t, i) { return { l: t, v: IOCs.filter(function (x) { return x.t === t; }).length, c: colors[i] }; });
    return '<div class="page-h"><div><h1 class="page-t">Inteligência de ameaças</h1><p class="page-s">Indicadores observados e nível de confiança</p></div></div>' +
      kpiGrid([
        { t: 'Indicadores', v: String(IOCs.length), s: 'na base', tone: 'cyan' },
        { t: 'Ativos', v: String(ativos.length), s: 'válidos para correlação', tone: 'green' },
        { t: 'Confiança média', v: Math.round(IOCs.reduce(function (a, i) { return a + i.conf; }, 0) / IOCs.length) + '%', s: 'ponderada', tone: 'amber' },
        { t: 'Expiráveis', v: String(IOCs.length - ativos.length), s: 'revisar prazo', tone: 'slate' }
      ]) +
      '<div class="grid-2-1">' +
        card('Indicadores por tipo', donut(parts)) +
        card('Confiança por origem', hbars(['Coleta interna', 'Troca aberta', 'Análise própria'].map(function (s) {
          const arr = IOCs.filter(function (i) { return i.src === s; });
          const m = arr.length ? Math.round(arr.reduce(function (a, i) { return a + i.conf; }, 0) / arr.length) : 0;
          return { l: s, v: m, max: 100, c: m >= 80 ? '#25c163' : m >= 60 ? '#f0a92c' : '#ef5350' };
        }))) +
      '</div>' +
      card('Indicadores', table(
        ['Indicador', 'Tipo', 'Confiança', 'Origem', 'Primeira observação', 'Status'],
        IOCs.map(function (i) {
          return ['<span class="mono">' + esc(i.v) + '</span>', esc(i.t), i.conf + '%', esc(i.src), '<span class="nowrap">' + fDT(i.first) + '</span>', badge(i.st, tone(i.st))];
        })
      ));
  };

  SCREENS.cobertura = function () {
    const media = Math.round(COV.reduce(function (a, c) { return a + c.cov; }, 0) / COV.length);
    return '<div class="page-h"><div><h1 class="page-t">Cobertura de técnicas</h1><p class="page-s">Táticas monitoradas e regras associadas</p></div></div>' +
      kpiGrid([
        { t: 'Táticas', v: String(COV.length), s: 'mapeadas', tone: 'cyan' },
        { t: 'Cobertura média', v: media + '%', s: 'das técnicas', tone: 'green' },
        { t: 'Regras vinculadas', v: num(COV.reduce(function (a, c) { return a + c.rules; }, 0)), s: 'no total', tone: 'cyan' },
        { t: 'Táticas com lacuna', v: String(COV.filter(function (c) { return c.cov < 50; }).length), s: 'cobertura abaixo de 50%', tone: 'amber' }
      ]) +
      card('Cobertura por tática', hbars(COV.map(function (c) {
        return { l: c.t, v: c.cov, max: 100, c: c.cov >= 75 ? '#25c163' : c.cov >= 50 ? '#f0a92c' : '#ef5350' };
      }))) +
      card('Detalhamento', table(
        ['Tática', 'Regras', 'Cobertura', 'Situação'],
        COV.map(function (c) {
          return [esc(c.t), String(c.rules), c.cov + '%', badge(c.cov >= 75 ? 'Adequada' : c.cov >= 50 ? 'Parcial' : 'Lacuna', c.cov >= 75 ? 'green' : c.cov >= 50 ? 'amber' : 'red')];
        })
      ));
  };

  SCREENS.fontes = function () {
    const ok = SOURCES.filter(function (s) { return s.saude === 'OK'; }).length;
    return '<div class="page-h"><div><h1 class="page-t">Fontes de log</h1><p class="page-s">Ingestão, saúde e retenção</p></div></div>' +
      kpiGrid([
        { t: 'Fontes', v: String(SOURCES.length), s: 'configuradas', tone: 'cyan' },
        { t: 'Saudáveis', v: String(ok), s: 'ingestão normal', tone: 'green' },
        { t: 'Com atenção', v: String(SOURCES.filter(function (s) { return s.saude === 'Atenção'; }).length), s: 'latência elevada', tone: 'amber' },
        { t: 'Volume total', v: num(SOURCES.reduce(function (a, s) { return a + s.eps; }, 0)) + ' ev/s', s: 'taxa média', tone: 'cyan' }
      ]) +
      card('Volume por fonte', barChart(SOURCES.slice(0, 8).map(function (s) {
        return { l: s.n.split(' ')[0], v: s.eps, c: s.saude === 'OK' ? '#22d3ee' : s.saude === 'Atenção' ? '#f0a92c' : '#ef5350' };
      }))) +
      card('Fontes configuradas', table(
        ['Fonte', 'Tipo', 'Eventos/s', 'Saúde', 'Último evento', 'Retenção'],
        SOURCES.map(function (s) {
          return [esc(s.n), esc(s.tipo), num(s.eps), badge(s.saude, tone(s.saude)), '<span class="nowrap">' + fDT(s.ultimo) + '</span>', esc(s.ret)];
        })
      ));
  };

  SCREENS.ativos = function () {
    const altos = ASSETS.filter(function (a) { return a.risco === 'Crítico' || a.risco === 'Alto'; }).length;
    return '<div class="page-h"><div><h1 class="page-t">Ativos</h1><p class="page-s">Inventário e classificação de risco</p></div></div>' +
      kpiGrid([
        { t: 'Ativos', v: String(ASSETS.length), s: 'inventariados', tone: 'cyan' },
        { t: 'Risco alto ou crítico', v: String(altos), s: 'prioridade de revisão', tone: 'red' },
        { t: 'Em manutenção', v: String(ASSETS.filter(function (a) { return a.st === 'Manutenção'; }).length), s: 'fora da operação', tone: 'amber' },
        { t: 'Sistemas operacionais', v: String(new Set(ASSETS.map(function (a) { return a.so; })).size), s: 'distintos', tone: 'cyan' }
      ]) +
      card('Inventário', table(
        ['Ativo', 'Tipo', 'Endereço', 'Sistema', 'Responsável', 'Risco', 'Status'],
        ASSETS.map(function (a) {
          return ['<span class="mono">' + esc(a.n) + '</span>', esc(a.tipo), '<span class="mono">' + esc(a.ip) + '</span>', esc(a.so), esc(a.dono), badge(a.risco, tone(a.risco)), badge(a.st, tone(a.st))];
        })
      ));
  };

  SCREENS.vulns = function () {
    const crit = VULNS.filter(function (v) { return v.sev === 'Crítica'; }).length;
    const abertas = VULNS.filter(function (v) { return v.st === 'Aberta'; }).length;
    return '<div class="page-h"><div><h1 class="page-t">Vulnerabilidades</h1><p class="page-s">Exposições identificadas e tratativas</p></div></div>' +
      kpiGrid([
        { t: 'Vulnerabilidades', v: String(VULNS.length), s: 'registradas', tone: 'cyan' },
        { t: 'Críticas', v: String(crit), s: 'correção imediata', tone: 'red' },
        { t: 'Abertas', v: String(abertas), s: 'sem tratamento', tone: 'amber' },
        { t: 'Mitigadas ou aceitas', v: String(VULNS.filter(function (v) { return v.st === 'Mitigada' || v.st === 'Aceita'; }).length), s: 'fora do risco ativo', tone: 'green' }
      ]) +
      card('Distribuição por severidade', donut(['Crítica', 'Alta', 'Média', 'Baixa'].map(function (s, i) {
        return { l: s, v: VULNS.filter(function (v) { return v.sev === s; }).length, c: ['#ef5350', '#f0a92c', '#22d3ee', '#5b8def'][i] };
      }))) +
      card('Lista', table(
        ['Código', 'Descrição', 'Severidade', 'Pontuação', 'Ativo', 'Status'],
        VULNS.map(function (v) {
          return ['<span class="mono">' + esc(v.cve) + '</span>', esc(v.t), badge(v.sev, tone(v.sev)), esc(v.cvss), '<span class="mono">' + esc(v.ativo) + '</span>', badge(v.st, tone(v.st))];
        })
      ));
  };

  SCREENS.usuarios = function () {
    const mfa = USERS.filter(function (u) { return u.mfa === 'Sim'; }).length;
    return '<div class="page-h"><div><h1 class="page-t">Usuários e papéis</h1><p class="page-s">Acessos, perfis e autenticação em dois fatores</p></div></div>' +
      kpiGrid([
        { t: 'Usuários', v: String(USERS.length), s: 'cadastrados', tone: 'cyan' },
        { t: 'Com MFA', v: String(mfa), s: 'de ' + USERS.length + ' contas', tone: 'green' },
        { t: 'Supervisores', v: String(USERS.filter(function (u) { return u.p === 'Supervisor'; }).length), s: 'aprovação de fluxos', tone: 'amber' },
        { t: 'Suspensos', v: String(USERS.filter(function (u) { return u.st === 'Suspenso'; }).length), s: 'sem acesso', tone: 'red' }
      ]) +
      card('Contas', table(
        ['Nome', 'Endereço', 'Papel', 'MFA', 'Último acesso', 'Status'],
        USERS.map(function (u) {
          return [esc(u.n), '<span class="mono">' + esc(u.e) + '</span>', esc(u.p), badge(u.mfa, u.mfa === 'Sim' ? 'green' : 'red'), '<span class="nowrap">' + fDT(u.last) + '</span>', badge(u.st, tone(u.st))];
        })
      ));
  };

  SCREENS.config = function () {
    const cfg = [
      { n: 'Retenção padrão de eventos', v: '90 dias' },
      { n: 'Janela de correlação', v: '15 minutos' },
      { n: 'Notificação de incidentes críticos', v: 'Ativada' },
      { n: 'Aprovação em dois níveis', v: 'Ativada' },
      { n: 'Exportação de relatórios', v: 'Somente supervisores' },
      { n: 'Sessão inativa', v: '30 minutos' }
    ];
    return '<div class="page-h"><div><h1 class="page-t">Configurações e auditoria</h1><p class="page-s">Parâmetros gerais e trilha de ações</p></div></div>' +
      kpiGrid([
        { t: 'Parâmetros', v: String(cfg.length), s: 'definidos', tone: 'cyan' },
        { t: 'Eventos de auditoria', v: String(AUDIT.length), s: 'no período', tone: 'cyan' },
        { t: 'Ações administrativas', v: String(AUDIT.filter(function (a) { return a.acao === 'Alteração de regra' || a.acao === 'Edição de playbook'; }).length), s: 'registradas', tone: 'amber' },
        { t: 'Exportações', v: String(AUDIT.filter(function (a) { return a.acao === 'Exportação'; }).length), s: 'registradas', tone: 'green' }
      ]) +
      '<div class="grid-2">' +
        card('Parâmetros gerais', '<div class="list">' + cfg.map(function (c) {
          return '<div class="list-item"><div class="li-main"><b>' + esc(c.n) + '</b></div><span class="badge b-cyan">' + esc(c.v) + '</span></div>';
        }).join('') + '</div>') +
        card('Últimas ações', '<div class="list">' + AUDIT.slice(0, 8).map(function (a) {
          return '<div class="list-item"><div class="li-main"><b>' + esc(a.acao) + ' · ' + esc(a.alvo) + '</b><span>' + esc(a.user) + ' · ' + esc(a.ip) + ' · ' + fDT(a.ts) + '</span></div></div>';
        }).join('') + '</div>') +
      '</div>' +
      card('Trilha de auditoria', table(
        ['Quando', 'Usuário', 'Ação', 'Alvo', 'Endereço'],
        AUDIT.map(function (a) {
          return ['<span class="nowrap">' + fDT(a.ts) + '</span>', esc(a.user), esc(a.acao), '<span class="mono">' + esc(a.alvo) + '</span>', '<span class="mono">' + esc(a.ip) + '</span>'];
        })
      ));
  };

  /* ---------------- roteamento ---------------- */
  function currentId() {
    const h = (location.hash || '').replace(/^#\/?/, '');
    return FLAT.some(function (r) { return r.id === h; }) ? h : 'visao';
  }

  function buildNav() {
    $('#nav').innerHTML = NAV.map(function (g) {
      return '<div class="nav-group"><span class="nav-g nav-label">' + esc(g.g) + '</span>' +
        g.items.map(function (it) {
          return '<a class="nav-item" href="#/' + it.id + '" data-id="' + it.id + '" title="' + esc(it.label) + '">' + ico(it.icon, 19) + '<span class="nav-label">' + esc(it.label) + '</span></a>';
        }).join('') + '</div>';
    }).join('');
  }

  function render() {
    const id = currentId();
    const route = FLAT.filter(function (r) { return r.id === id; })[0] || FLAT[0];
    $('#view').innerHTML = SCREENS[route.id]();
    $$('.nav-item').forEach(function (a) {
      const on = a.getAttribute('data-id') === route.id;
      a.classList.toggle('active', on);
      if (on) a.setAttribute('aria-current', 'page'); else a.removeAttribute('aria-current');
    });
    $('#crumb').textContent = route.label;
    document.title = 'ORI SIEM · ' + route.label;
    $('#timeLabel').textContent = bounds().label;
    $('#rangeHint').textContent = 'Dados sintéticos · ' + bounds().label;
    closeSidebar();
  }

  /* ---------------- sidebar ---------------- */
  function openSidebar() {
    $('#sidebar').classList.add('is-open');
    $('#scrim').classList.add('show');
    $('#menuBtn').setAttribute('aria-expanded', 'true');
  }
  function closeSidebar() {
    $('#sidebar').classList.remove('is-open');
    $('#scrim').classList.remove('show');
    $('#menuBtn').setAttribute('aria-expanded', 'false');
  }
  function toggleSidebar() {
    if ($('#sidebar').classList.contains('is-open')) closeSidebar(); else openSidebar();
  }

  /* ---------------- seletor de tempo ---------------- */
  function renderTimePanel() {
    const p = $('#timePanel');
    const tab = state.tpTab;
    let body = '';

    if (tab === 'quick') {
      body = '<div class="tp-sec-t">Intervalos rápidos</div><div class="tp-quick">' +
        QUICK.map(function (q) {
          const on = state.range.kind === 'quick' && state.range.k === q.k;
          return '<button type="button" class="tp-q' + (on ? ' on' : '') + '" data-range="' + q.k + '">' + esc(q.l) + '</button>';
        }).join('') + '</div>';
    } else if (tab === 'abs') {
      body = '<div class="tp-fields">' +
        '<div class="tp-row"><label for="tpFrom">Data e hora inicial</label><input id="tpFrom" type="datetime-local" value="' + state.abs.from + '"></div>' +
        '<div class="tp-row"><label for="tpTo">Data e hora final</label><input id="tpTo" type="datetime-local" value="' + state.abs.to + '"></div>' +
        '</div>';
    } else {
      body = '<div class="tp-fields"><div class="tp-inline">' +
        '<div class="tp-row"><label for="tpN">Quantidade</label><input id="tpN" type="number" min="1" max="999" value="' + state.rel.n + '"></div>' +
        '<div class="tp-row"><label for="tpU">Unidade</label><select id="tpU">' +
        ['h|horas', 'm|minutos', 'd|dias', 'w|semanas', 'mo|meses'].map(function (u) {
          const k = u.split('|')[0], l = u.split('|')[1];
          return '<option value="' + k + '"' + (state.rel.unit === k ? ' selected' : '') + '>' + l + '</option>';
        }).join('') + '</select></div>' +
        '</div></div>';
    }

    const actions = tab === 'quick' ? '' :
      '<div class="tp-actions"><button type="button" class="btn btn-primary" data-tpapply="1">Aplicar</button><button type="button" class="btn btn-ghost" data-tpclose="1">Cancelar</button></div>';

    p.innerHTML = '<div class="tp-tabs" role="tablist">' +
      [['quick', 'Rápido'], ['abs', 'Absoluto'], ['rel', 'Relativo']].map(function (t) {
        return '<button type="button" class="tp-tab' + (tab === t[0] ? ' on' : '') + '" data-tptab="' + t[0] + '">' + t[1] + '</button>';
      }).join('') + '</div>' + body + actions;
  }

  function openTime() {
    renderTimePanel();
    const p = $('#timePanel');
    p.hidden = false;
    $('#timeBtn').setAttribute('aria-expanded', 'true');
  }
  function closeTime() {
    $('#timePanel').hidden = true;
    $('#timeBtn').setAttribute('aria-expanded', 'false');
  }

  /* ---------------- toast ---------------- */
  let toastTimer = null;
  function toast(msg) {
    const t = $('#toast');
    t.textContent = msg;
    t.hidden = false;
    clearTimeout(toastTimer);
    toastTimer = setTimeout(function () { t.hidden = true; }, 2200);
  }

  /* ---------------- eventos ---------------- */
  document.addEventListener('click', function (e) {
    const t = e.target;

    const menu = t.closest('#menuBtn');
    if (menu) { toggleSidebar(); return; }

    if (t.closest('#sbClose') || t.closest('#scrim')) { closeSidebar(); return; }

    const navItem = t.closest('.nav-item');
    if (navItem) { closeSidebar(); return; }

    if (t.closest('#timeBtn')) {
      if ($('#timePanel').hidden) openTime(); else closeTime();
      return;
    }
    if (t.closest('#refreshBtn')) { render(); toast('Dados atualizados'); return; }

    const tabBtn = t.closest('[data-tptab]');
    if (tabBtn) { state.tpTab = tabBtn.getAttribute('data-tptab'); renderTimePanel(); return; }

    const qBtn = t.closest('[data-range]');
    if (qBtn) {
      state.range = { kind: 'quick', k: qBtn.getAttribute('data-range') };
      closeTime();
      render();
      return;
    }

    if (t.closest('[data-tpclose]')) { closeTime(); return; }

    if (t.closest('[data-tpapply]')) {
      if (state.tpTab === 'abs') {
        const f = $('#tpFrom').value, to = $('#tpTo').value;
        if (!f || !to) { toast('Informe as duas datas'); return; }
        if (new Date(f) > new Date(to)) { toast('A data inicial deve ser anterior à final'); return; }
        state.abs.from = f; state.abs.to = to;
        state.range = { kind: 'abs', from: f, to: to };
      } else if (state.tpTab === 'rel') {
        const n = Math.max(1, Math.min(999, parseInt($('#tpN').value, 10) || 1));
        const u = $('#tpU').value;
        state.rel.n = n; state.rel.unit = u;
        state.range = { kind: 'rel', n: n, unit: u };
      }
      closeTime();
      render();
      return;
    }

    // fecha o painel de tempo ao clicar fora
    if (!$('#timePanel').hidden && !t.closest('#timePanel') && !t.closest('#timeBtn')) closeTime();
  });

  document.addEventListener('keydown', function (e) {
    if (e.key === 'Escape') { closeTime(); closeSidebar(); }
  });

  window.addEventListener('hashchange', render);
  window.addEventListener('resize', function () {
    if (window.innerWidth > 1024) closeSidebar();
  });

  /* ---------------- inicialização ---------------- */
  buildNav();
  if (!location.hash) location.hash = '#/visao';
  render();
})();