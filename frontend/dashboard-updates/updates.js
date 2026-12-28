/* ==========================================================================
   ORI SIEM — Console · Tela "Atualizações e versões" (updates.js)
   Tela 100% client-side: dados sintéticos embutidos, nenhuma rede externa.
   Consome o contrato update-status.json (mesma forma do objeto DADOS).
   Inclui: instalação de nova versão, downgrade, análise de impacto,
   snapshot obrigatório, relatório final dos 22 módulos + núcleo e rollback.
   ========================================================================== */
(function (global) {
  'use strict';

  /* ------------------------------ 1. CONTRATO ------------------------------ */
  var DADOS = {
    versao_atual: '0.6.0',
    versao_disponivel: '0.6.1',
    ultima_verificacao: '2026-12-27T09:42:00-03:00',
    itens: [
      {
        tipo: 'vulnerabilidade',
        severidade: 'critica',
        componente: 'api-consultas',
        descricao: 'Autorização insuficiente em consultas salvas permite leitura cruzada entre tenants.',
        correcao_disponivel: true,
        acao_recomendada: 'Aplicar a correção 0.6.1 em janela imediata e revisar consultas salvas compartilhadas.'
      },
      {
        tipo: 'vulnerabilidade',
        severidade: 'critica',
        componente: 'coletor-api',
        descricao: 'Validação de certificado do conector de API aceita cadeia incompleta.',
        correcao_disponivel: true,
        acao_recomendada: 'Ativar verificação estrita de certificado e aplicar a correção 0.6.1.'
      },
      {
        tipo: 'vulnerabilidade',
        severidade: 'alta',
        componente: 'gestor-identidades',
        descricao: 'Sessão administrativa não é encerrada após troca de senha do usuário.',
        correcao_disponivel: true,
        acao_recomendada: 'Aplicar a correção e forçar reautenticação dos administradores.'
      },
      {
        tipo: 'vulnerabilidade',
        severidade: 'media',
        componente: 'auditoria',
        descricao: 'Registro de auditoria trunca campos acima de 4 KB sem sinalizar.',
        correcao_disponivel: true,
        acao_recomendada: 'Aplicar a correção e revisar a retenção da trilha de auditoria.'
      },
      {
        tipo: 'falha',
        severidade: 'critica',
        componente: 'fila-ingestao',
        descricao: 'Fila de ingestão não reprocessa lotes pendentes após reinício do serviço.',
        correcao_disponivel: true,
        acao_recomendada: 'Aplicar a correção 0.6.1 e validar o reprocessamento dos últimos lotes.'
      },
      {
        tipo: 'falha',
        severidade: 'alta',
        componente: 'motor-correlacao',
        descricao: 'Regras de correlação temporal descartam janela quando eventos chegam fora de ordem.',
        correcao_disponivel: true,
        acao_recomendada: 'Aplicar a correção e reprocessar a última hora de correlação.'
      },
      {
        tipo: 'bug',
        severidade: 'media',
        componente: 'console-web',
        descricao: 'Tabela de alertas perde a ordenação selecionada ao paginar.',
        correcao_disponivel: true,
        acao_recomendada: 'Aplicar a correção 0.6.1.'
      },
      {
        tipo: 'bug',
        severidade: 'media',
        componente: 'indexador-busca',
        descricao: 'Consulta com acentuação retorna resultados incompletos no índice quente.',
        correcao_disponivel: true,
        acao_recomendada: 'Aplicar a correção e reindexar o período afetado.'
      },
      {
        tipo: 'bug',
        severidade: 'baixa',
        componente: 'notificacoes',
        descricao: 'Rótulo de severidade em notificação por e-mail sai sem tradução.',
        correcao_disponivel: true,
        acao_recomendada: 'Aplicar a correção 0.6.1 ou ajustar o modelo de notificação.'
      },
      {
        tipo: 'sobrecarga',
        severidade: 'alta',
        componente: 'enriquecedor',
        descricao: 'Enriquecimento em lote consome 88% de CPU em picos de 12 mil EPS.',
        correcao_disponivel: true,
        acao_recomendada: 'Reduzir o lote para 500 eventos e aplicar a correção.'
      },
      {
        tipo: 'sobrecarga',
        severidade: 'media',
        componente: 'armazenamento-quente',
        descricao: 'Ocupação do armazenamento quente está 9 pontos acima do previsto.',
        correcao_disponivel: false,
        acao_recomendada: 'Reduzir a retenção quente para 14 dias ou ampliar o volume.'
      },
      {
        tipo: 'sobrecarga',
        severidade: 'baixa',
        componente: 'quarentena',
        descricao: 'Fila de quarentena cresce 4% ao dia por eventos sem parser.',
        correcao_disponivel: false,
        acao_recomendada: 'Criar parser para os formatos pendentes e drenar a quarentena.'
      },
      {
        tipo: 'desatualizado',
        severidade: 'alta',
        componente: 'nucleo',
        descricao: 'Núcleo 0.6.0 sem as correções de integridade da release 0.6.1.',
        correcao_disponivel: true,
        acao_recomendada: 'Atualizar o núcleo para 0.6.1 com backup prévio.'
      },
      {
        tipo: 'desatualizado',
        severidade: 'media',
        componente: 'parser-canonico',
        descricao: 'Parser canônico sem suporte ao formato de log mais recente.',
        correcao_disponivel: true,
        acao_recomendada: 'Atualizar o parser canônico para 0.6.1.'
      },
      {
        tipo: 'desatualizado',
        severidade: 'baixa',
        componente: 'gestor-alertas',
        descricao: 'Modelo de deduplicação anterior ao publicado na release 0.6.1.',
        correcao_disponivel: true,
        acao_recomendada: 'Atualizar o gestor de alertas para 0.6.1.'
      }
    ],
    saude: {
      cpu_pct: 71,
      memoria_pct: 82,
      disco_pct: 88,
      filas_ingestao: 340,
      latencia_ms: 420,
      eps: 9400,
      quarentena: 1260,
      servicos_ativos: 23
    },
    linux: {
      pacotes_seguranca: 7,
      pacotes_comuns: 23,
      kernel_pendente: '6.8.0-49',
      reboot_necessario: true
    }
  };

  global.ORI_UPDATE_STATUS = DADOS;

  var ITENS_INICIAIS = JSON.parse(JSON.stringify(DADOS.itens));
  var LINUX_INICIAL = JSON.parse(JSON.stringify(DADOS.linux));
  var SAUDE_INICIAL = JSON.parse(JSON.stringify(DADOS.saude));

  /* --------------------------- 2. CATÁLOGO LOCAL --------------------------- */
  var MODULOS = [
    { id: 'coletor-syslog', nome: 'Coletor Syslog' },
    { id: 'coletor-agente', nome: 'Coletor de Agentes' },
    { id: 'coletor-api', nome: 'Coletor de API' },
    { id: 'fila-ingestao', nome: 'Fila de Ingestão' },
    { id: 'parser-canonico', nome: 'Parser Canônico' },
    { id: 'normalizador', nome: 'Normalizador de Eventos' },
    { id: 'enriquecedor', nome: 'Enriquecedor de Contexto' },
    { id: 'motor-regras', nome: 'Motor de Regras de Detecção' },
    { id: 'motor-correlacao', nome: 'Motor de Correlação' },
    { id: 'motor-ameacas', nome: 'Motor de Inteligência de Ameaças' },
    { id: 'deteccao-anomalia', nome: 'Detecção de Anomalias' },
    { id: 'gestor-alertas', nome: 'Gestor de Alertas' },
    { id: 'notificacoes', nome: 'Central de Notificações' },
    { id: 'armazenamento-quente', nome: 'Armazenamento Quente' },
    { id: 'armazenamento-frio', nome: 'Armazenamento Frio' },
    { id: 'indexador-busca', nome: 'Indexador de Busca' },
    { id: 'api-consultas', nome: 'API de Consultas' },
    { id: 'console-web', nome: 'Console Web' },
    { id: 'gestor-identidades', nome: 'Gestor de Identidades' },
    { id: 'auditoria', nome: 'Trilha de Auditoria' },
    { id: 'quarentena', nome: 'Quarentena de Eventos' },
    { id: 'orquestrador-versoes', nome: 'Orquestrador de Versões' }
  ];

  var CONFIG = {
    servicos_total: 24,
    capacidade_eps: 16000,
    retencao_snapshots: 'Últimos 3 snapshots + o snapshot da produção em uso.',
    historico_inicial: [
      { data: '2026-12-12T22:10:00-03:00', versao: '0.6.0', itens: 11, status: 'aplicada', nota: 'Release de correções e endurecimento da coleta.' },
      { data: '2026-11-28T21:35:00-03:00', versao: '0.5.9', itens: 6, status: 'rollback', nota: 'Falha na verificação de integridade; restaurado para 0.5.8.' },
      { data: '2026-11-14T20:50:00-03:00', versao: '0.5.8', itens: 9, status: 'aplicada', nota: 'Ajuste de retenção e correção do indexador.' },
      { data: '2026-10-30T21:05:00-03:00', versao: '0.5.7', itens: 7, status: 'aplicada', nota: 'Correção de coleta e novo parser de eventos.' }
    ],
    snapshots_inicial: [
      { id: 'snap-0.6.0-producao', data: '2026-12-12T22:10:00-03:00', versao: '0.6.0', tamanho: '4,8 GB', integridade: 'íntegro', origem: 'produção' },
      { id: 'snap-0.5.9-rotacao', data: '2026-11-28T21:35:00-03:00', versao: '0.5.9', tamanho: '4,7 GB', integridade: 'íntegro', origem: 'rotação' },
      { id: 'snap-0.5.8-rotacao', data: '2026-11-14T20:50:00-03:00', versao: '0.5.8', tamanho: '4,6 GB', integridade: 'íntegro', origem: 'rotação' },
      { id: 'snap-0.5.7-rotacao', data: '2026-10-30T21:05:00-03:00', versao: '0.5.7', tamanho: '4,5 GB', integridade: 'íntegro', origem: 'rotação' }
    ]
  };

  var TODOS_COMPONENTES = [{ id: 'nucleo', nome: 'Núcleo do ORI SIEM' }].concat(MODULOS);

  var PESO = { critica: 4, alta: 3, media: 2, baixa: 1 };

  var TIPOS = {
    falha: 'Falha',
    bug: 'Bug',
    vulnerabilidade: 'Vulnerabilidade',
    sobrecarga: 'Sobrecarga',
    desatualizado: 'Desatualizado'
  };

  var SEVS = { critica: 'Crítica', alta: 'Alta', media: 'Média', baixa: 'Baixa' };

  var SEV_CLASSE = {
    critica: 'selo--vermelho',
    alta: 'selo--ambar',
    media: 'selo--ciano',
    baixa: 'selo--neutro'
  };

  var STATUS_ROTULO = { atualizado: 'Atualizado', desatualizado: 'Desatualizado', critico: 'Crítico' };

  var STATUS_CLASSE = {
    atualizado: 'selo--ok',
    desatualizado: 'selo--ambar',
    critico: 'selo--vermelho'
  };

  var CHECK_ROTULO = { ok: 'OK', falha: 'Falha', aviso: 'Aviso' };
  var CHECK_CLASSE = { ok: 'selo--ok', falha: 'selo--vermelho', aviso: 'selo--ambar' };

  var PASSOS_SNAPSHOT = [
    'Arquivos do estado atual',
    'Configurações do console',
    'Dados e índices',
    'Versões instaladas',
    'Verificação de integridade do snapshot'
  ];

  /* ------------------------------- 3. APOIO ------------------------------- */
  function $(id) { return document.getElementById(id); }

  function criar(tag, classe, texto) {
    var n = document.createElement(tag);
    if (classe) { n.className = classe; }
    if (texto !== undefined && texto !== null) { n.textContent = String(texto); }
    return n;
  }

  function limpar(no) { if (no) { while (no.firstChild) { no.removeChild(no.firstChild); } } }

  function esperar(ms) { return new Promise(function (r) { setTimeout(r, ms); }); }

  function numero(n) { return Number(n).toLocaleString('pt-BR'); }

  function dataHora(iso) {
    var d = new Date(iso);
    if (isNaN(d.getTime())) { return String(iso); }
    var p = function (n) { return (n < 10 ? '0' : '') + n; };
    return p(d.getDate()) + '/' + p(d.getMonth() + 1) + '/' + d.getFullYear() +
      ' às ' + p(d.getHours()) + ':' + p(d.getMinutes());
  }

  function agoraISO() { return new Date().toISOString(); }

  function versoes(v) {
    return String(v || '0.0.0').split('.').map(function (n) { return parseInt(n, 10) || 0; });
  }

  function comparar(a, b) {
    var x = versoes(a);
    var y = versoes(b);
    for (var i = 0; i < 3; i++) {
      if ((x[i] || 0) !== (y[i] || 0)) { return (x[i] || 0) > (y[i] || 0) ? 1 : -1; }
    }
    return 0;
  }

  function bump(v, tipo) {
    var p = versoes(v);
    if (tipo === 'major') { p[0] += 1; p[1] = 0; p[2] = 0; }
    else if (tipo === 'minor') { p[1] += 1; p[2] = 0; }
    else { p[2] += 1; }
    return p.join('.');
  }

  function rotuloNivel(nivel) {
    if (nivel === 'critico') { return 'Crítico'; }
    if (nivel === 'aviso') { return 'Atenção'; }
    return 'Dentro do limiar';
  }

  function rotuloOperacao(tipo) {
    return tipo === 'downgrade' ? 'Downgrade' : 'Upgrade';
  }

  function unicos(lista) {
    var vistos = {};
    var saida = [];
    lista.forEach(function (v) {
      if (!vistos[v]) { vistos[v] = true; saida.push(v); }
    });
    return saida;
  }

  /* ------------------------------- 4. ESTADO ------------------------------- */
  var estado = {
    filtroTipo: 'todos',
    filtroSev: 'todas',
    planoGerado: false,
    versaoAlvo: null,
    impacto: null,
    impactoExibido: false,
    operacao: null,
    aplicando: false,
    verificando: false,
    relatorio: null,
    historico: CONFIG.historico_inicial.slice(),
    snapshots: CONFIG.snapshots_inicial.slice(),
    snapshotRemovido: null
  };

  /* ------------------------- 5. CABEÇALHO DE VERSÃO ------------------------- */
  function haNovaVersao() {
    return comparar(DADOS.versao_disponivel, DADOS.versao_atual) > 0;
  }

  function renderCabecalho() {
    var bloco = $('hero-versao');
    limpar(bloco);
    bloco.appendChild(criar('small', null, 'Versão instalada'));
    bloco.appendChild(criar('span', null, DADOS.versao_atual));

    var selos = $('hero-selo');
    limpar(selos);
    var nova = haNovaVersao();
    selos.appendChild(criar(
      'span',
      'selo ' + (nova ? 'selo--nova' : 'selo--ok'),
      nova ? 'Nova versão ' + DADOS.versao_disponivel + ' disponível' : 'Atualizado'
    ));
    selos.appendChild(criar('span', 'tag', nova
      ? 'Release alvo: ' + DADOS.versao_disponivel
      : 'Nenhuma release pendente para o ambiente'));

    var meta = $('hero-verificacao');
    limpar(meta);
    meta.appendChild(criar('span', null, 'Última verificação: ' + dataHora(DADOS.ultima_verificacao)));
    meta.appendChild(criar('span', null, '· Itens pendentes: ' + DADOS.itens.length));

    renderBotaoInstalar();
  }

  function renderBotaoInstalar() {
    var btn = $('btn-instalar-topo');
    if (!btn) { return; }
    var nova = haNovaVersao();
    btn.hidden = !nova;
    btn.disabled = estado.aplicando;
    btn.textContent = nova ? 'Instalar nova versão ' + DADOS.versao_disponivel : 'Instalar nova versão';
  }

  /* --------------------------- 5.1 BLOCO DE DOWNGRADE ---------------------- */
  function renderDowngrade() {
    var sel = $('select-downgrade');
    var btn = $('btn-reverter');
    if (!sel || !btn) { return; }

    var anterior = sel.value;
    var vistas = {};
    var ops = estado.historico.filter(function (h) {
      if (h.status !== 'aplicada') { return false; }
      if (comparar(h.versao, DADOS.versao_atual) >= 0) { return false; }
      if (vistas[h.versao]) { return false; }
      vistas[h.versao] = true;
      return true;
    }).sort(function (a, b) { return comparar(b.versao, a.versao); });

    limpar(sel);

    if (!ops.length) {
      var optVazia = criar('option', null, 'Nenhuma versão anterior aplicada no histórico');
      optVazia.value = '';
      sel.appendChild(optVazia);
      sel.disabled = true;
      btn.disabled = true;
      return;
    }

    ops.forEach(function (h) {
      var o = criar('option', null, 'versão ' + h.versao + ' · ' + dataHora(h.data));
      o.value = h.versao;
      sel.appendChild(o);
    });

    sel.disabled = false;
    btn.disabled = estado.aplicando;
    if (anterior && ops.some(function (h) { return h.versao === anterior; })) {
      sel.value = anterior;
    }
  }

  /* --------------------------------- 6. KPIs -------------------------------- */
  function contar(tipo, sev) {
    return DADOS.itens.filter(function (i) {
      if (tipo && i.tipo !== tipo) { return false; }
      if (sev && i.severidade !== sev) { return false; }
      return true;
    }).length;
  }

  function renderKpis() {
    var host = $('kpis');
    limpar(host);

    var vulns = contar('vulnerabilidade');
    var criticas = contar('vulnerabilidade', 'critica');
    var bugs = contar('bug') + contar('falha');
    var sobrecarga = contar('sobrecarga');
    var pacotes = DADOS.linux.pacotes_seguranca + DADOS.linux.pacotes_comuns;

    var cartoes = [
      {
        rotulo: 'Atualizações de segurança pendentes',
        valor: DADOS.linux.pacotes_seguranca,
        nota: DADOS.linux.reboot_necessario ? 'Reboot necessário após aplicar' : 'Sem reboot pendente',
        tom: DADOS.linux.pacotes_seguranca ? 'ambar' : 'ok'
      },
      {
        rotulo: 'Vulnerabilidades abertas',
        valor: vulns,
        nota: criticas + ' crítica(s) · ' + Math.max(0, vulns - criticas) + ' alta(s)/média(s)',
        tom: criticas ? 'vermelho' : (vulns ? 'ambar' : 'ok')
      },
      {
        rotulo: 'Bugs e falhas',
        valor: bugs,
        nota: contar('falha') + ' falha(s) · ' + contar('bug') + ' bug(s)',
        tom: bugs ? 'ambar' : 'ok'
      },
      {
        rotulo: 'Itens de sobrecarga',
        valor: sobrecarga,
        nota: 'CPU ' + DADOS.saude.cpu_pct + '% · disco ' + DADOS.saude.disco_pct + '%',
        tom: sobrecarga ? 'ambar' : 'ok'
      },
      {
        rotulo: 'Pacotes Linux pendentes',
        valor: pacotes,
        nota: DADOS.linux.pacotes_seguranca + ' de segurança · ' + DADOS.linux.pacotes_comuns + ' comuns',
        tom: pacotes ? 'ambar' : 'ok'
      }
    ];

    cartoes.forEach(function (c) {
      var art = criar('article', 'kpi kpi--' + c.tom);
      art.setAttribute('aria-label', c.rotulo + ': ' + numero(c.valor));
      art.appendChild(criar('p', 'kpi__rotulo', c.rotulo));
      art.appendChild(criar('p', 'kpi__valor', numero(c.valor)));
      art.appendChild(criar('p', 'kpi__nota', c.nota));
      host.appendChild(art);
    });
  }

  /* ---------------------------- 7. SAÚDE E CARGA --------------------------- */
  var MEDIDORES = [
    {
      rotulo: 'CPU',
      max: 100,
      aviso: 70,
      critico: 85,
      leitura: function (s) { return s.cpu_pct; },
      formato: function (v) { return v + '%'; },
      acao: 'Reduzir carga de enriquecimento em lote e revisar o paralelismo dos coletores.'
    },
    {
      rotulo: 'Memória',
      max: 100,
      aviso: 75,
      critico: 90,
      leitura: function (s) { return s.memoria_pct; },
      formato: function (v) { return v + '%'; },
      acao: 'Ampliar o limite de memória do nó ou reduzir o cache de correlação.'
    },
    {
      rotulo: 'Disco',
      max: 100,
      aviso: 80,
      critico: 90,
      leitura: function (s) { return s.disco_pct; },
      formato: function (v) { return v + '%'; },
      acao: 'Ampliar o volume ou mover a retenção excedente para o armazenamento frio.'
    },
    {
      rotulo: 'Filas de ingestão',
      max: 2000,
      aviso: 500,
      critico: 1000,
      leitura: function (s) { return s.filas_ingestao; },
      formato: function (v) { return numero(v) + ' lotes'; },
      acao: 'Escalar coletores e drenar a fila antes da próxima janela.'
    },
    {
      rotulo: 'Latência de consulta',
      max: 1200,
      aviso: 300,
      critico: 600,
      leitura: function (s) { return s.latencia_ms; },
      formato: function (v) { return numero(v) + ' ms'; },
      acao: 'Revisar índices do armazenamento quente e consultas salvas mais pesadas.'
    },
    {
      rotulo: 'Eventos por segundo',
      max: CONFIG.capacidade_eps,
      aviso: Math.round(CONFIG.capacidade_eps * 0.8),
      critico: Math.round(CONFIG.capacidade_eps * 0.5),
      invertido: true,
      leitura: function (s) { return s.eps; },
      formato: function (v) { return numero(v) + ' EPS'; },
      acao: 'Reativar os agentes silenciosos e rebalancear os coletores sem envio.'
    },
    {
      rotulo: 'Quarentena',
      max: 4000,
      aviso: 1000,
      critico: 2500,
      leitura: function (s) { return s.quarentena; },
      formato: function (v) { return numero(v) + ' eventos'; },
      acao: 'Criar parser para os formatos pendentes e drenar a fila de quarentena.'
    },
    {
      rotulo: 'Serviços ativos',
      max: CONFIG.servicos_total,
      aviso: CONFIG.servicos_total - 1,
      critico: CONFIG.servicos_total - 3,
      invertido: true,
      leitura: function (s) { return s.servicos_ativos; },
      formato: function (v) { return numero(v) + '/' + CONFIG.servicos_total; },
      acao: 'Reiniciar o serviço de orquestração de versões e confirmar os demais módulos.'
    }
  ];

  function nivelMedidor(m, valor) {
    if (m.invertido) {
      if (valor <= m.critico) { return 'critico'; }
      if (valor <= m.aviso) { return 'aviso'; }
      return 'ok';
    }
    if (valor >= m.critico) { return 'critico'; }
    if (valor >= m.aviso) { return 'aviso'; }
    return 'ok';
  }

  function renderMedidores() {
    var host = $('medidores');
    limpar(host);
    var s = DADOS.saude;
    var acima = 0;

    MEDIDORES.forEach(function (m) {
      var valor = m.leitura(s);
      var nivel = nivelMedidor(m, valor);
      var pct = Math.max(2, Math.min(100, (valor / m.max) * 100));

      var art = criar('article', 'medidor medidor--' + nivel);
      art.setAttribute('aria-label', m.rotulo + ': ' + m.formato(valor) + ' — ' + rotuloNivel(nivel));

      var topo = criar('div', 'medidor__topo');
      topo.appendChild(criar('span', 'medidor__rotulo', m.rotulo));
      topo.appendChild(criar('span', 'medidor__valor', m.formato(valor)));
      art.appendChild(topo);

      var barra = criar('div', 'barra');
      barra.dataset.nivel = nivel;
      barra.setAttribute('role', 'progressbar');
      barra.setAttribute('aria-valuemin', '0');
      barra.setAttribute('aria-valuemax', String(m.max));
      barra.setAttribute('aria-valuenow', String(Math.round(valor)));
      barra.setAttribute('aria-label', m.rotulo + ' frente ao limite de ' + m.formato(m.max));

      var preench = criar('div', 'barra__preench');
      preench.style.width = pct.toFixed(1) + '%';
      barra.appendChild(preench);

      if (!m.invertido && m.aviso < m.max) {
        var lim = criar('span', 'limiar');
        lim.style.left = ((m.aviso / m.max) * 100).toFixed(1) + '%';
        lim.title = 'Limiar de atenção';
        barra.appendChild(lim);
      }
      art.appendChild(barra);

      art.appendChild(criar('p', 'medidor__nota medidor__nivel', rotuloNivel(nivel) + ' · limiar ' + m.formato(m.aviso)));

      if (nivel !== 'ok') {
        acima += 1;
        art.appendChild(criar('p', 'medidor__acao', 'Ação recomendada: ' + m.acao));
      }
      host.appendChild(art);
    });

    var resumo = $('saude-resumo');
    if (resumo) {
      limpar(resumo);
      resumo.textContent = acima === 0
        ? 'Todos os medidores dentro do limiar operacional.'
        : acima + ' medidor(es) acima do limiar — ações recomendadas em âmbar ou vermelho.';
      resumo.className = 'card__nota' + (acima ? ' nota--alerta' : '');
    }
  }

  /* --------------------------- 8. COMPONENTES SIEM -------------------------- */
  function itensDoComponente(id) {
    return DADOS.itens.filter(function (it) { return it.componente === id; });
  }

  function piorSeveridade(itens) {
    return itens.reduce(function (acc, it) {
      return (PESO[it.severidade] || 0) > (PESO[acc] || 0) ? it.severidade : acc;
    }, null);
  }

  function listaComponentes() {
    return TODOS_COMPONENTES.map(function (c) {
      var itens = itensDoComponente(c.id);
      var sev = piorSeveridade(itens);
      var status = itens.length ? (sev === 'critica' ? 'critico' : 'desatualizado') : 'atualizado';
      return {
        id: c.id,
        nome: c.nome,
        versao_atual: DADOS.versao_atual,
        versao_alvo: itens.length ? DADOS.versao_disponivel : '—',
        status: status,
        severidade: sev,
        itens: itens.length
      };
    });
  }

  function renderComponentes() {
    var host = $('componentes-tabela');
    limpar(host);

    var linhas = listaComponentes();
    var tabela = criar('table');
    tabela.appendChild(criar('caption', null,
      'Componentes do ORI SIEM: versão instalada, versão da release alvo (' + DADOS.versao_disponivel +
      '), status e severidade do item mais grave.'));

    var thead = criar('thead');
    var trh = criar('tr');
    ['Componente', 'Versão atual', 'Versão alvo', 'Status', 'Severidade mais grave', 'Itens'].forEach(function (t) {
      var th = criar('th', null, t);
      th.scope = 'col';
      trh.appendChild(th);
    });
    thead.appendChild(trh);
    tabela.appendChild(thead);

    var tbody = criar('tbody');
    linhas.forEach(function (c) {
      var tr = criar('tr');

      var tdNome = criar('td');
      tdNome.appendChild(criar('strong', null, c.nome));
      tdNome.appendChild(criar('span', 'mono', ' ' + c.id));
      tr.appendChild(tdNome);

      tr.appendChild(criar('td', 'mono', c.versao_atual));
      tr.appendChild(criar('td', 'mono', c.versao_alvo));

      var tdStatus = criar('td');
      tdStatus.appendChild(criar('span', 'selo ' + STATUS_CLASSE[c.status], STATUS_ROTULO[c.status]));
      tr.appendChild(tdStatus);

      var tdSev = criar('td');
      tdSev.appendChild(criar('span', 'selo ' + (c.severidade ? SEV_CLASSE[c.severidade] : 'selo--neutro'),
        c.severidade ? SEVS[c.severidade] : '—'));
      tr.appendChild(tdSev);

      tr.appendChild(criar('td', 'mono', c.itens));
      tbody.appendChild(tr);
    });
    tabela.appendChild(tbody);

    var wrap = criar('div', 'tabela-wrap');
    wrap.appendChild(tabela);
    host.appendChild(wrap);

    var resumo = $('componentes-resumo');
    if (resumo) {
      var desatualizados = linhas.filter(function (c) { return c.status === 'desatualizado'; }).length;
      var criticos = linhas.filter(function (c) { return c.status === 'critico'; }).length;
      resumo.textContent = linhas.length + ' componentes monitorados · ' + desatualizados +
        ' desatualizado(s) · ' + criticos + ' em estado crítico.';
    }
  }

  /* -------------------------------- 9. LINUX ------------------------------- */
  function renderLinux() {
    var host = $('linux-conteudo');
    limpar(host);
    var l = DADOS.linux;

    var cab = criar('div', 'card__head');
    cab.appendChild(criar('span', 'tag', 'Host do console · pacotes e kernel'));
    cab.appendChild(criar('span', 'selo ' + (l.reboot_necessario ? 'selo--ambar' : 'selo--ok'),
      l.reboot_necessario ? 'Reboot necessário' : 'Sem reboot pendente'));
    host.appendChild(cab);

    var blocos = [
      {
        rotulo: 'Pacotes de segurança pendentes',
        valor: numero(l.pacotes_seguranca),
        nota: 'Aplicar antes das correções de aplicação.',
        tom: l.pacotes_seguranca ? 'ambar' : 'ok'
      },
      {
        rotulo: 'Pacotes comuns pendentes',
        valor: numero(l.pacotes_comuns),
        nota: 'Podem entrar na mesma janela.',
        tom: l.pacotes_comuns ? 'ciano' : 'ok'
      },
      {
        rotulo: 'Kernel pendente',
        valor: l.kernel_pendente ? l.kernel_pendente : '—',
        nota: l.kernel_pendente ? 'Ativado na próxima inicialização do host.' : 'Nenhum kernel pendente.',
        tom: l.kernel_pendente ? 'ambar' : 'ok'
      },
      {
        rotulo: 'Reinicialização',
        valor: l.reboot_necessario ? 'Sim' : 'Não',
        nota: l.reboot_necessario ? 'Reiniciar o host ao fim da janela de aplicação.' : 'Nenhuma reinicialização pendente.',
        tom: l.reboot_necessario ? 'vermelho' : 'ok'
      }
    ];

    var grade = criar('div', 'linux-grade');
    blocos.forEach(function (b) {
      var art = criar('article', 'kpi kpi--' + b.tom);
      art.appendChild(criar('p', 'kpi__rotulo', b.rotulo));
      art.appendChild(criar('p', 'kpi__valor', b.valor));
      art.appendChild(criar('p', 'kpi__nota', b.nota));
      grade.appendChild(art);
    });
    host.appendChild(grade);
  }

  /* --------------------------- 10. ITENS PENDENTES -------------------------- */
  function itensFiltrados() {
    return DADOS.itens.filter(function (i) {
      if (estado.filtroTipo !== 'todos' && i.tipo !== estado.filtroTipo) { return false; }
      if (estado.filtroSev !== 'todas' && i.severidade !== estado.filtroSev) { return false; }
      return true;
    });
  }

  function renderItens() {
    var host = $('itens-tabela');
    limpar(host);

    var lista = itensFiltrados();
    var contagem = $('itens-contagem');
    if (contagem) {
      contagem.textContent = lista.length + ' de ' + DADOS.itens.length + ' itens exibidos';
    }

    if (!lista.length) {
      host.appendChild(criar('p', 'vazio', 'Nenhum item corresponde aos filtros selecionados.'));
      return;
    }

    var tabela = criar('table');
    tabela.appendChild(criar('caption', null, 'Itens pendentes do verificador de atualizações, filtráveis por tipo e severidade.'));

    var thead = criar('thead');
    var trh = criar('tr');
    ['Tipo', 'Severidade', 'Componente', 'Descrição', 'Correção disponível', 'Ação recomendada'].forEach(function (t) {
      var th = criar('th', null, t);
      th.scope = 'col';
      trh.appendChild(th);
    });
    thead.appendChild(trh);
    tabela.appendChild(thead);

    var tbody = criar('tbody');
    lista.forEach(function (it) {
      var tr = criar('tr');

      var tdTipo = criar('td');
      tdTipo.appendChild(criar('span', 'selo selo--neutro', TIPOS[it.tipo] || it.tipo));
      tr.appendChild(tdTipo);

      var tdSev = criar('td');
      tdSev.appendChild(criar('span', 'selo ' + SEV_CLASSE[it.severidade], SEVS[it.severidade]));
      tr.appendChild(tdSev);

      tr.appendChild(criar('td', 'mono', it.componente));
      tr.appendChild(criar('td', null, it.descricao));

      var tdCorr = criar('td');
      tdCorr.appendChild(criar('span', 'selo ' + (it.correcao_disponivel ? 'selo--ok' : 'selo--ambar'),
        it.correcao_disponivel ? 'Sim' : 'Não'));
      tr.appendChild(tdCorr);

      tr.appendChild(criar('td', null, it.acao_recomendada));
      tbody.appendChild(tr);
    });
    tabela.appendChild(tbody);

    var wrap = criar('div', 'tabela-wrap');
    wrap.appendChild(tabela);
    host.appendChild(wrap);
  }

  /* -------------------------- 11. PLANO DE ATUALIZAÇÃO ---------------------- */
  function ordenarPorSeveridade(a, b) {
    return (PESO[b.severidade] || 0) - (PESO[a.severidade] || 0);
  }

  function riscoDoGrupo(itens, base) {
    if (base === 'alto') { return 'alto'; }
    if (itens.some(function (i) { return i.severidade === 'critica'; })) { return 'alto'; }
    if (itens.some(function (i) { return i.severidade === 'alta'; })) { return 'medio'; }
    return 'baixo';
  }

  function classeRisco(r) {
    if (r === 'alto') { return 'selo--vermelho'; }
    if (r === 'medio') { return 'selo--ambar'; }
    return 'selo--ok';
  }

  function gruposDoPlano() {
    var itens = DADOS.itens;
    var vulns = itens.filter(function (i) { return i.tipo === 'vulnerabilidade'; }).sort(ordenarPorSeveridade);
    var bugs = itens.filter(function (i) { return i.tipo === 'bug' || i.tipo === 'falha'; }).sort(ordenarPorSeveridade);
    var melhorias = itens.filter(function (i) { return i.tipo === 'sobrecarga' || i.tipo === 'desatualizado'; }).sort(ordenarPorSeveridade);
    var l = DADOS.linux;

    return [
      {
        ordem: 1,
        titulo: 'Segurança do sistema operacional',
        resumo: numero(l.pacotes_seguranca) + ' pacote(s) de segurança e ' + numero(l.pacotes_comuns) +
          ' comum(ns)' + (l.kernel_pendente ? ' · kernel ' + l.kernel_pendente + ' pendente' : '') +
          (l.reboot_necessario ? ' · reinicialização obrigatória ao final' : ''),
        itens: [],
        risco: l.pacotes_seguranca ? 'alto' : 'baixo',
        minutos: (l.pacotes_seguranca ? 6 : 0) + (l.reboot_necessario ? 6 : 0)
      },
      {
        ordem: 2,
        titulo: 'Vulnerabilidades abertas',
        resumo: vulns.length + ' vulnerabilidade(s), críticas primeiro.',
        itens: vulns,
        risco: riscoDoGrupo(vulns, null),
        minutos: 4 + vulns.length * 2
      },
      {
        ordem: 3,
        titulo: 'Bugs e falhas',
        resumo: bugs.length + ' item(ns) de correção funcional.',
        itens: bugs,
        risco: riscoDoGrupo(bugs, null),
        minutos: 3 + bugs.length * 2
      },
      {
        ordem: 4,
        titulo: 'Melhorias e módulos desatualizados',
        resumo: melhorias.length + ' item(ns) de sobrecarga e atualização de módulo.',
        itens: melhorias,
        risco: riscoDoGrupo(melhorias, null),
        minutos: 3 + melhorias.length
      }
    ];
  }

  function versaoDoPlano() {
    if (comparar(DADOS.versao_disponivel, DADOS.versao_atual) > 0) { return DADOS.versao_disponivel; }
    return bump(DADOS.versao_atual, 'patch');
  }

  function renderPlano() {
    var host = $('plano-conteudo');
    limpar(host);
    $('btn-aplicar').disabled = !estado.planoGerado || estado.aplicando;

    if (!estado.planoGerado) {
      host.appendChild(criar('p', 'vazio',
        'Plano não gerado. Clique em "Gerar nova versão (plano)" para montar a ordem de aplicação.'));
      return;
    }

    var grupos = gruposDoPlano();
    var totalMin = grupos.reduce(function (a, g) { return a + g.minutos; }, 0);
    var riscoGeral = grupos.some(function (g) { return g.risco === 'alto'; }) ? 'alto' : 'moderado';

    var lista = criar('ol', 'plano');
    grupos.forEach(function (g) {
      var li = criar('li', 'plano__grupo');
      var cab = criar('div', 'plano__cab');
      cab.appendChild(criar('span', 'plano__ordem', g.ordem));
      cab.appendChild(criar('strong', null, g.titulo));
      cab.appendChild(criar('span', 'selo ' + classeRisco(g.risco), 'risco ' + g.risco));
      cab.appendChild(criar('span', 'tag', '≈ ' + g.minutos + ' min'));
      li.appendChild(cab);
      li.appendChild(criar('p', 'card__nota', g.resumo));

      if (g.itens.length) {
        var sub = criar('ul', 'plano__itens');
        g.itens.forEach(function (it) {
          var item = criar('li');
          item.appendChild(criar('span', 'selo ' + SEV_CLASSE[it.severidade], SEVS[it.severidade]));
          item.appendChild(criar('span', 'mono', it.componente + ' — ' + it.descricao));
          sub.appendChild(item);
        });
        li.appendChild(sub);
      }
      lista.appendChild(li);
    });
    host.appendChild(lista);

    host.appendChild(criar('p', 'plano__meta',
      'Janela estimada: ≈ ' + totalMin + ' min · Risco geral: ' + riscoGeral +
      ' · Snapshot obrigatório antes de aplicar · Rollback automático habilitado.'));
  }

  function gerarPlano() {
    if (estado.aplicando) { return; }
    estado.planoGerado = true;
    estado.versaoAlvo = versaoDoPlano();
    $('btn-gerar-plano').disabled = true;
    $('btn-gerar-plano').textContent = 'Plano gerado';
    renderPlano();
    renderNovaVersao();
    $('btn-aplicar').disabled = false;
  }

  /* ----------------------- 12. NOVA VERSÃO E HISTÓRICO ---------------------- */
  function renderNovaVersao() {
    var host = $('nova-versao-conteudo');
    limpar(host);

    if (!estado.planoGerado) {
      host.appendChild(criar('p', 'vazio',
        'Nenhuma versão gerada ainda. Gere o plano de atualização para montar a próxima versão.'));
      renderHistorico();
      return;
    }

    var alvo = estado.versaoAlvo;
    var cartao = criar('div', 'nova-versao');

    var topo = criar('div', 'nova-versao__topo');
    topo.appendChild(criar('span', 'nova-versao__rotulo', 'Nova versão gerada'));
    topo.appendChild(criar('strong', 'nova-versao__numero', alvo));
    topo.appendChild(criar('span', 'selo selo--ciano', 'incremento patch'));
    cartao.appendChild(topo);

    cartao.appendChild(criar('p', 'card__nota',
      'Incremento patch (' + DADOS.versao_atual + ' → ' + alvo + '): o pacote contém apenas correções e endurecimento de segurança. ' +
      'O incremento minor (' + bump(DADOS.versao_atual, 'minor') + ') fica reservado a novos recursos e o major a mudanças incompatíveis.'));

    var corrigiveis = DADOS.itens.filter(function (i) { return i.correcao_disponivel; });
    cartao.appendChild(criar('p', 'card__nota',
      'Changelog resumido: ' + corrigiveis.length + ' item(ns) corrigido(s) · ' +
      DADOS.linux.pacotes_seguranca + ' pacote(s) de segurança Linux' +
      (DADOS.linux.reboot_necessario ? ' · reinicialização necessária' : '') + '.'));

    var changelog = criar('ul', 'changelog');
    corrigiveis.forEach(function (it) {
      var li = criar('li');
      li.appendChild(criar('span', 'selo ' + SEV_CLASSE[it.severidade], TIPOS[it.tipo] || it.tipo));
      li.appendChild(criar('span', 'mono', it.componente));
      li.appendChild(criar('span', null, '— ' + it.descricao));
      changelog.appendChild(li);
    });
    cartao.appendChild(changelog);
    host.appendChild(cartao);

    renderHistorico();
  }

  function renderHistorico() {
    var host = $('historico');
    if (!host) { return; }
    limpar(host);

    host.appendChild(criar('p', 'card__nota', 'Histórico de versões aplicadas neste ambiente:'));
    var lista = criar('ol', 'timeline');
    estado.historico.forEach(function (h) {
      var li = criar('li', 'timeline__item');
      li.dataset.status = h.status;

      var cab = criar('div', 'timeline__cab');
      cab.appendChild(criar('strong', null, 'v' + h.versao));
      cab.appendChild(criar('span', 'selo ' + (h.status === 'aplicada' ? 'selo--ok' : 'selo--ambar'),
        h.status === 'aplicada' ? 'Aplicada' : 'Rollback'));
      cab.appendChild(criar('span', 'tag', dataHora(h.data)));
      li.appendChild(cab);

      li.appendChild(criar('p', 'timeline__nota', h.itens + ' item(ns) · ' + h.nota));
      lista.appendChild(li);
    });
    host.appendChild(lista);
  }

  /* --------------------------- 13. SNAPSHOTS ------------------------------- */
  function renderSnapshots() {
    var host = $('snapshots-lista');
    if (!host) { return; }
    limpar(host);

    var tabela = criar('table');
    tabela.appendChild(criar('caption', null,
      'Snapshots existentes do ambiente. Retenção: ' + CONFIG.retencao_snapshots));

    var thead = criar('thead');
    var trh = criar('tr');
    ['Data', 'Versão', 'Tamanho', 'Integridade', 'Origem'].forEach(function (t) {
      var th = criar('th', null, t);
      th.scope = 'col';
      trh.appendChild(th);
    });
    thead.appendChild(trh);
    tabela.appendChild(thead);

    var tbody = criar('tbody');
    estado.snapshots.forEach(function (s) {
      var tr = criar('tr');
      tr.appendChild(criar('td', null, dataHora(s.data)));
      tr.appendChild(criar('td', 'mono', s.versao));
      tr.appendChild(criar('td', 'mono', s.tamanho));
      var tdInt = criar('td');
      tdInt.appendChild(criar('span', 'selo ' + (s.integridade === 'íntegro' ? 'selo--ok' : 'selo--vermelho'),
        s.integridade));
      tr.appendChild(tdInt);
      var tdOrig = criar('td');
      tdOrig.appendChild(criar('span', 'selo ' + (s.origem === 'produção' ? 'selo--ciano' : 'selo--neutro'),
        s.origem));
      tr.appendChild(tdOrig);
      tbody.appendChild(tr);
    });
    tabela.appendChild(tbody);

    var wrap = criar('div', 'tabela-wrap');
    wrap.appendChild(tabela);
    host.appendChild(wrap);

    if (estado.snapshotRemovido) {
      host.appendChild(criar('p', 'card__nota nota--alerta',
        'Retenção aplicada: o snapshot da versão ' + estado.snapshotRemovido + ' saiu da lista (últimos 3 + produção).'));
    }

    var resumo = $('snapshots-resumo');
    if (resumo) {
      resumo.textContent = estado.snapshots.length + ' snapshot(s) retido(s) · produção ' + DADOS.versao_atual;
    }
  }

  function registrarSnapshot(op) {
    var id = 'snap-' + op.alvo + '-' + Date.now().toString().slice(-6);
    var snap = {
      id: id,
      data: agoraISO(),
      versao: op.origem,
      tamanho: '4,9 GB',
      integridade: 'íntegro',
      origem: 'instalação'
    };
    estado.snapshots.unshift(snap);

    if (estado.snapshots.length > 4) {
      var removido = estado.snapshots.pop();
      estado.snapshotRemovido = removido.versao;
    }
    renderSnapshots();
    return snap;
  }

  /* ------------------------- 14. ANÁLISE DE IMPACTO ------------------------ */
  function montarImpacto(op) {
    var componentes = unicos(DADOS.itens.map(function (i) { return i.componente; }));
    if (componentes.indexOf('nucleo') < 0) { componentes.unshift('nucleo'); }

    var todos = TODOS_COMPONENTES.map(function (c) { return c.id; });

    var imp;
    if (op.tipo === 'downgrade') {
      imp = {
        operacao: op,
        componentes: todos,
        servicos: todos,
        indisponibilidade: '≈ 9 min (restauração de snapshot e reinício geral dos módulos)',
        migracoes: [
          { nome: 'Reversão do índice de busca', reversivel: false, detalhe: 'Exige restauração do snapshot da versão ' + op.origem + '.' },
          { nome: 'Reversão do esquema de alertas', reversivel: true, detalhe: 'Script de reversão incluído no pacote.' },
          { nome: 'Reversão da configuração de correlação', reversivel: true, detalhe: 'Aplicada por configuração versionada.' }
        ],
        risco: 'alto',
        justificativa: 'Descarta as correções de segurança da versão ' + op.origem +
          ' e inclui migração irreversível do índice de busca.'
      };
    } else {
      imp = {
        operacao: op,
        componentes: componentes,
        servicos: componentes.slice(),
        indisponibilidade: '≈ 3 min (reinício apenas dos serviços afetados)',
        migracoes: [
          { nome: 'Reindexação incremental do índice de busca', reversivel: true, detalhe: 'Reversível pelo snapshot criado antes da aplicação.' },
          { nome: 'Esquema de alertas (deduplicação)', reversivel: true, detalhe: 'Reversão aplicada por configuração versionada.' }
        ],
        risco: 'moderado',
        justificativa: 'Aplicação com correções de segurança críticas, snapshot obrigatório verificado e rollback automático habilitado.'
      };
    }
    return imp;
  }

  function renderImpacto() {
    var host = $('impacto-conteudo');
    if (!host) { return; }
    limpar(host);

    var resumo = $('impacto-resumo');
    var btn = $('btn-confirmar-impacto');

    if (!estado.impactoExibido || !estado.impacto) {
      host.appendChild(criar('p', 'vazio',
        'Nenhuma análise de impacto exibida. Use "Instalar nova versão" ou o seletor de downgrade — ' +
        'o botão de confirmação só é liberado depois que a análise é exibida.'));
      if (resumo) { resumo.textContent = 'aguardando operação'; }
      if (btn) { btn.disabled = true; }
      return;
    }

    var imp = estado.impacto;
    var op = imp.operacao;
    if (resumo) {
      resumo.textContent = rotuloOperacao(op.tipo) + ' ' + op.origem + ' → ' + op.alvo;
    }
    if (btn) { btn.disabled = estado.aplicando; }

    var grade = criar('div', 'impacto-grade');

    var b1 = criar('div', 'impacto__bloco');
    b1.appendChild(criar('h3', 'impacto__titulo', 'Componentes afetados (' + imp.componentes.length + ')'));
    b1.appendChild(criar('p', 'impacto__valor', imp.componentes.length + ' de ' + TODOS_COMPONENTES.length));
    var ul1 = criar('ul', 'impacto__lista');
    imp.componentes.forEach(function (id) { ul1.appendChild(criar('li', 'mono', id)); });
    b1.appendChild(ul1);
    grade.appendChild(b1);

    var b2 = criar('div', 'impacto__bloco');
    b2.appendChild(criar('h3', 'impacto__titulo', 'Serviços que reiniciam (' + imp.servicos.length + ')'));
    var ul2 = criar('ul', 'impacto__lista');
    imp.servicos.forEach(function (id) { ul2.appendChild(criar('li', 'mono', id)); });
    b2.appendChild(ul2);
    grade.appendChild(b2);

    var b3 = criar('div', 'impacto__bloco');
    b3.appendChild(criar('h3', 'impacto__titulo', 'Indisponibilidade estimada'));
    b3.appendChild(criar('p', 'impacto__valor', imp.indisponibilidade));
    b3.appendChild(criar('p', 'card__nota', 'Modalidade: ' + rotuloOperacao(op.tipo) + ' com aprovação humana obrigatória.'));
    grade.appendChild(b3);

    var b4 = criar('div', 'impacto__bloco');
    b4.appendChild(criar('h3', 'impacto__titulo', 'Migrações de dados (' + imp.migracoes.length + ')'));
    var ul4 = criar('ul', 'impacto__lista');
    imp.migracoes.forEach(function (m) {
      var li = criar('li');
      li.appendChild(criar('span', 'selo ' + (m.reversivel ? 'selo--ok' : 'selo--vermelho'),
        m.reversivel ? 'reversível' : 'irreversível'));
      li.appendChild(criar('span', null, m.nome));
      li.appendChild(criar('span', 'tag', m.detalhe));
      ul4.appendChild(li);
    });
    b4.appendChild(ul4);
    grade.appendChild(b4);

    var b5 = criar('div', 'impacto__bloco impacto__bloco--largo');
    b5.appendChild(criar('h3', 'impacto__titulo', 'Risco geral: ' + imp.risco));
    b5.appendChild(criar('p', 'card__nota', 'Justificativa: ' + imp.justificativa));
    b5.appendChild(criar('p', 'card__nota',
      'Antes de aplicar: snapshot do estado atual obrigatório com verificação de integridade, ' +
      'backup prévio confirmado e justificativa registrada na trilha de auditoria.'));
    grade.appendChild(b5);

    host.appendChild(grade);
  }

  function mostrarImpacto(tipo) {
    if (estado.aplicando) { return; }

    var alvo;
    if (tipo === 'downgrade') {
      alvo = $('select-downgrade').value;
    } else {
      alvo = versaoDoPlano();
    }
    if (!alvo) { return; }

    estado.operacao = { tipo: tipo, origem: DADOS.versao_atual, alvo: alvo };
    estado.impacto = montarImpacto(estado.operacao);
    estado.impactoExibido = true;

    renderImpacto();

    var secao = $('secao-impacto');
    if (secao) {
      secao.setAttribute('tabindex', '-1');
      secao.scrollIntoView({ behavior: 'smooth', block: 'start' });
      secao.focus({ preventScroll: true });
    }
  }

  function iniciarInstalacao() {
    if (estado.aplicando) { return; }
    if (!estado.planoGerado) { gerarPlano(); }
    mostrarImpacto('upgrade');
  }

  function iniciarDowngrade() {
    if (estado.aplicando) { return; }
    var sel = $('select-downgrade');
    if (!sel || !sel.value) { return; }
    mostrarImpacto('downgrade');
  }

  /* ---------------------- 15. MODAL DE APROVAÇÃO HUMANA -------------------- */
  var ultimoFoco = null;

  function preencherResumoModal() {
    var host = $('modal-resumo');
    limpar(host);

    var op = estado.operacao;
    var imp = estado.impacto;
    var reversiveis = imp.migracoes.filter(function (m) { return m.reversivel; }).length;

    var dl = criar('dl', 'resumo-lista');
    var linhas = [
      ['Operação', rotuloOperacao(op.tipo) + ' ' + op.origem + ' → ' + op.alvo],
      ['Componentes afetados', imp.componentes.length + ' componente(s)'],
      ['Serviços que reiniciam', imp.servicos.length + ' serviço(s)'],
      ['Indisponibilidade estimada', imp.indisponibilidade],
      ['Migrações de dados', imp.migracoes.length + ' · ' + reversiveis + ' reversível(is)'],
      ['Risco geral', imp.risco + ' — ' + imp.justificativa],
      ['Snapshot', 'Snapshot do estado atual obrigatório + verificação de integridade antes da aplicação'],
      ['Rollback', 'Automático para a última versão em produção se qualquer check crítico falhar']
    ];

    linhas.forEach(function (par) {
      dl.appendChild(criar('dt', null, par[0]));
      dl.appendChild(criar('dd', null, par[1]));
    });
    host.appendChild(dl);
  }

  function validarModal() {
    var texto = $('justificativa').value.trim();
    var ok = $('confirmar-backup').checked && texto.length >= 10;
    $('btn-aprovar').disabled = !ok || estado.aplicando;

    var ajuda = $('justificativa-ajuda');
    var falta = 10 - texto.length;
    if (falta > 0) {
      ajuda.textContent = 'Faltam ' + falta + ' caractere(s) na justificativa.';
      ajuda.classList.add('campo__ajuda--erro');
    } else {
      ajuda.textContent = 'Justificativa que será registrada na trilha de auditoria.';
      ajuda.classList.remove('campo__ajuda--erro');
    }
  }

  function abrirModal() {
    if (!estado.planoGerado && estado.operacao && estado.operacao.tipo !== 'downgrade') { return; }
    if (!estado.impactoExibido || !estado.operacao || estado.aplicando) { return; }

    ultimoFoco = document.activeElement;

    preencherResumoModal();
    $('modal-form').hidden = false;
    $('modal-progresso').hidden = true;
    limpar($('modal-progresso'));
    $('confirmar-backup').checked = false;
    $('justificativa').value = '';
    $('cenario-simulacao').value = 'normal';
    $('btn-aprovar').disabled = true;
    validarModal();

    $('modal-titulo').textContent = 'Aprovação humana · ' + rotuloOperacao(estado.operacao.tipo) +
      ' para ' + estado.operacao.alvo;

    $('modal-aprovacao').hidden = false;
    document.addEventListener('keydown', tratarTecladoModal);
    $('confirmar-backup').focus();
  }

  function fecharModal() {
    if (estado.aplicando) { return; }
    $('modal-aprovacao').hidden = true;
    document.removeEventListener('keydown', tratarTecladoModal);
    if (ultimoFoco && typeof ultimoFoco.focus === 'function') { ultimoFoco.focus(); }
  }

  function tratarTecladoModal(ev) {
    var modal = $('modal-aprovacao');
    if (modal.hidden) { return; }

    if (ev.key === 'Escape') {
      ev.preventDefault();
      fecharModal();
      return;
    }
    if (ev.key !== 'Tab') { return; }

    var focaveis = modal.querySelectorAll('button:not([disabled]), input:not([disabled]), textarea:not([disabled]), select:not([disabled])');
    if (!focaveis.length) { return; }
    var primeiro = focaveis[0];
    var ultimo = focaveis[focaveis.length - 1];

    if (ev.shiftKey && document.activeElement === primeiro) {
      ev.preventDefault();
      ultimo.focus();
    } else if (!ev.shiftKey && document.activeElement === ultimo) {
      ev.preventDefault();
      primeiro.focus();
    }
  }

  /* --------------------- 16. PASSOS, BARRAS E RELATÓRIO -------------------- */
  function montarListaPassos(host, nomes) {
    var lista = criar('ol', 'passos');
    var refs = nomes.map(function (nome) {
      var li = criar('li', 'passo');
      li.dataset.estado = 'pendente';
      var marca = criar('span', 'passo__marca');
      var rot = criar('span', 'passo__rotulo', nome);
      var sit = criar('span', 'passo__sit', 'pendente');
      li.appendChild(marca);
      li.appendChild(rot);
      li.appendChild(sit);
      lista.appendChild(li);
      return { li: li, sit: sit };
    });
    host.appendChild(lista);
    return refs;
  }

  function marcarPasso(ref, estadoTxt, rotulo) {
    ref.li.dataset.estado = estadoTxt;
    ref.sit.textContent = rotulo;
  }

  function montarBarra(host, rotulo) {
    var barra = criar('div', 'barra');
    barra.dataset.nivel = 'ok';
    barra.setAttribute('role', 'progressbar');
    barra.setAttribute('aria-valuemin', '0');
    barra.setAttribute('aria-valuemax', '100');
    barra.setAttribute('aria-valuenow', '0');
    barra.setAttribute('aria-label', rotulo);
    var preench = criar('div', 'barra__preench');
    preench.style.width = '0%';
    barra.appendChild(preench);
    host.appendChild(barra);
    return { barra: barra, preench: preench };
  }

  function atualizarBarra(ref, pct) {
    var v = Math.round(Math.max(0, Math.min(100, pct)));
    ref.barra.setAttribute('aria-valuenow', String(v));
    ref.preench.style.width = v + '%';
  }

  function passosAplicacao(op) {
    if (op.tipo === 'downgrade') {
      return [
        'Restauração do snapshot da versão ' + op.alvo,
        'Reversão das migrações de dados',
        'Aplicação da versão ' + op.alvo,
        'Reinício dos módulos',
        'Verificação de integridade pós-aplicação'
      ];
    }
    return [
      'Pacotes de segurança do sistema operacional',
      'Vulnerabilidades abertas',
      'Bugs e falhas',
      'Melhorias e módulos desatualizados',
      'Migrações de dados',
      'Reinício dos serviços'
    ];
  }

  function montarRelatorio(op, cenario) {
    var linhas = [];
    var avisos = ['motor-ameacas', 'gestor-alertas'];

    TODOS_COMPONENTES.forEach(function (c) {
      var status = 'ok';
      var fumaca = 'aprovado';
      if (cenario === 'aviso' && avisos.indexOf(c.id) >= 0) {
        status = 'aviso';
        fumaca = 'aprovado com ressalva';
      }
      if (cenario === 'critico_falha' && c.id === 'motor-correlacao') {
        status = 'falha';
        fumaca = 'falhou';
      }
      if (cenario === 'critico_falha' && c.id === 'nucleo') {
        status = 'aviso';
        fumaca = 'aprovado com ressalva';
      }
      linhas.push({
        id: c.id,
        nome: c.nome,
        versao_antes: op.origem,
        versao_depois: op.alvo,
        status: status,
        fumaca: fumaca
      });
    });

    var falhas = linhas.filter(function (l) { return l.status === 'falha'; });
    var avisosQtd = linhas.filter(function (l) { return l.status === 'aviso'; }).length;

    var veredito = falhas.length ? 'reprovado' : (avisosQtd ? 'aprovado com ressalvas' : 'aprovado');
    var detalhe, motivo = '';

    if (falhas.length) {
      motivo = falhas.map(function (l) {
        return l.nome + ' (' + l.id + '): teste de fumaça falhou após o ' + rotuloOperacao(op.tipo).toLowerCase();
      }).join('; ');
      detalhe = 'Check crítico reprovado. Motivo: ' + motivo + '.';
    } else if (avisosQtd) {
      detalhe = avisosQtd + ' check(s) em aviso, sem falha crítica. ' + op.alvo + ' permanece em produção com ressalvas registradas.';
    } else {
      detalhe = 'Todos os ' + linhas.length + ' checks (22 módulos + núcleo) aprovados no teste de fumaça. ' + op.alvo + ' está em produção.';
    }

    return {
      operacao: op,
      cabecalho: rotuloOperacao(op.tipo) + ' ' + op.origem + ' → ' + op.alvo + ' · relatório final com os ' +
        linhas.length + ' checks (22 módulos + núcleo).',
      linhas: linhas,
      veredito: veredito,
      detalhe_veredito: detalhe,
      motivo: motivo
    };
  }

  function construirRelatorio(rel) {
    var bloco = criar('div', 'relatorio');
    bloco.appendChild(criar('p', 'card__nota', rel.cabecalho));

    var wrap = criar('div', 'tabela-wrap');
    var tabela = criar('table');
    tabela.appendChild(criar('caption', null,
      'Relatório final: 22 módulos + núcleo com versão antes/depois, status do check e teste de fumaça.'));

    var thead = criar('thead');
    var trh = criar('tr');
    ['Componente', 'Versão antes', 'Versão depois', 'Check', 'Teste de fumaça'].forEach(function (t) {
      var th = criar('th', null, t);
      th.scope = 'col';
      trh.appendChild(th);
    });
    thead.appendChild(trh);
    tabela.appendChild(thead);

    var tbody = criar('tbody');
    rel.linhas.forEach(function (l) {
      var tr = criar('tr');

      var td = criar('td');
      td.appendChild(criar('strong', null, l.nome));
      td.appendChild(criar('span', 'mono', ' ' + l.id));
      tr.appendChild(td);

      tr.appendChild(criar('td', 'mono', l.versao_antes));
      tr.appendChild(criar('td', 'mono', l.versao_depois));

      var tdCheck = criar('td');
      tdCheck.appendChild(criar('span', 'selo ' + CHECK_CLASSE[l.status], CHECK_ROTULO[l.status]));
      tr.appendChild(tdCheck);

      var tdFumaca = criar('td');
      var classeFumaca = l.fumaca === 'falhou' ? 'selo--vermelho' : (l.fumaca === 'aprovado' ? 'selo--ok' : 'selo--ambar');
      tdFumaca.appendChild(criar('span', 'selo ' + classeFumaca, l.fumaca));
      tr.appendChild(tdFumaca);

      tbody.appendChild(tr);
    });
    tabela.appendChild(tbody);
    wrap.appendChild(tabela);
    bloco.appendChild(wrap);

    var ver = criar('div', 'resultado ' + (rel.veredito === 'reprovado' ? 'resultado--rollback' : 'resultado--ok'));
    ver.setAttribute('role', 'status');
    ver.appendChild(criar('strong', null, 'Veredito: ' + rel.veredito));
    ver.appendChild(criar('p', null, rel.detalhe_veredito));
    bloco.appendChild(ver);

    return bloco;
  }

  /* --------------------------- 17. INSTALAÇÃO ------------------------------ */
  function voltarAoFormulario() {
    estado.aplicando = false;
    $('modal-progresso').hidden = true;
    limpar($('modal-progresso'));
    $('modal-form').hidden = false;
    validarModal();
    $('btn-aprovar').focus();
  }

  function botoesResultado(caixa, aoTentarNovamente) {
    var acoes = criar('div', 'resultado__acoes');
    if (aoTentarNovamente) {
      var btnTentar = criar('button', 'btn btn--secundario', 'Revisar e tentar novamente');
      btnTentar.type = 'button';
      btnTentar.addEventListener('click', aoTentarNovamente);
      acoes.appendChild(btnTentar);
    }
    var btnFechar = criar('button', 'btn btn--primario', 'Fechar');
    btnFechar.type = 'button';
    btnFechar.addEventListener('click', fecharModal);
    acoes.appendChild(btnFechar);
    caixa.appendChild(acoes);
  }

  function abortarPorSnapshot(painel, op) {
    estado.aplicando = false;

    var caixa = criar('div', 'resultado resultado--rollback');
    caixa.setAttribute('role', 'alert');
    caixa.appendChild(criar('strong', null, 'Instalação abortada: falha no snapshot do estado atual'));
    caixa.appendChild(criar('p', null,
      'Motivo: a verificação de integridade do snapshot não foi concluída — o bloco de dados divergiu do ' +
      'checksum esperado. Nada foi aplicado e a versão ' + DADOS.versao_atual + ' permanece em produção.'));
    caixa.appendChild(criar('p', null,
      'Ação recomendada: liberar espaço no volume de snapshots ou revisar a permissão de escrita do host e repetir a operação.'));
    botoesResultado(caixa, voltarAoFormulario);

    painel.appendChild(caixa);
  }

  async function rollbackAutomatico(painel, op, rel) {
    painel.appendChild(criar('h3', 'modal__subtitulo', 'Etapa 4 · Rollback automático'));
    painel.appendChild(criar('p', 'modal__etapa-atual modal__etapa-atual--alerta',
      'Check crítico reprovado — revertendo para a última versão em produção (' + op.origem + '). Motivo: ' + rel.motivo));

    var barra = montarBarra(painel, 'Progresso do rollback automático');
    atualizarBarra(barra, 0);

    var reversao = [
      'Revertendo os pacotes aplicados',
      'Restaurando o snapshot de produção',
      'Revalidando os serviços do console',
      'Rollback concluído'
    ];
    var refs = montarListaPassos(painel, reversao);

    for (var i = 0; i < reversao.length; i++) {
      marcarPasso(refs[i], 'ativo', 'em execução');
      await esperar(460);
      marcarPasso(refs[i], 'rollback', 'revertido');
      atualizarBarra(barra, ((i + 1) / reversao.length) * 100);
    }

    estado.historico.unshift({
      data: agoraISO(),
      versao: op.alvo,
      itens: DADOS.itens.length,
      status: 'rollback',
      nota: 'Rollback automático: ' + rel.motivo + ' Ambiente restaurado para ' + op.origem + '.'
    });

    estado.aplicando = false;
    renderHistorico();
    renderSnapshots();

    var caixa = criar('div', 'resultado resultado--rollback');
    caixa.setAttribute('role', 'alert');
    caixa.appendChild(criar('strong', null, 'Rollback automático concluído — ambiente em ' + op.origem));
    caixa.appendChild(criar('p', null,
      'A versão ' + op.alvo + ' não foi instalada. Motivo: ' + rel.motivo + '. ' +
      'O evento foi registrado no histórico de versões com status de rollback.'));
    botoesResultado(caixa, voltarAoFormulario);

    painel.appendChild(caixa);
  }

  function concluirInstalacao(op, rel, painel) {
    var totalItens = DADOS.itens.length;

    if (op.tipo === 'downgrade') {
      DADOS.versao_atual = op.alvo;
      DADOS.versao_disponivel = op.origem;
      DADOS.itens = JSON.parse(JSON.stringify(ITENS_INICIAIS));
      DADOS.linux = JSON.parse(JSON.stringify(LINUX_INICIAL));
      DADOS.saude = JSON.parse(JSON.stringify(SAUDE_INICIAL));
      DADOS.ultima_verificacao = agoraISO();

      estado.historico.unshift({
        data: agoraISO(),
        versao: op.alvo,
        itens: DADOS.itens.length,
        status: 'aplicada',
        nota: 'Downgrade aplicado a partir do snapshot ' + op.alvo + '. Versão ' + op.origem + ' disponível novamente.'
      });
    } else {
      DADOS.versao_atual = op.alvo;
      DADOS.versao_disponivel = op.alvo;
      DADOS.ultima_verificacao = agoraISO();
      DADOS.itens = [];
      DADOS.linux.pacotes_seguranca = 0;
      DADOS.linux.pacotes_comuns = 0;
      DADOS.linux.kernel_pendente = '';
      DADOS.linux.reboot_necessario = false;

      DADOS.saude.cpu_pct = 54;
      DADOS.saude.memoria_pct = 63;
      DADOS.saude.disco_pct = 79;
      DADOS.saude.filas_ingestao = 120;
      DADOS.saude.latencia_ms = 180;
      DADOS.saude.eps = 11800;
      DADOS.saude.quarentena = Math.round(DADOS.saude.quarentena * 0.6);
      DADOS.saude.servicos_ativos = CONFIG.servicos_total;

      estado.historico.unshift({
        data: agoraISO(),
        versao: op.alvo,
        itens: totalItens,
        status: 'aplicada',
        nota: 'Aplicação concluída com snapshot verificado, backup prévio confirmado e rollback habilitado.'
      });
    }

    estado.planoGerado = false;
    estado.versaoAlvo = null;
    estado.impacto = null;
    estado.impactoExibido = false;
    estado.operacao = null;
    estado.aplicando = false;

    $('btn-gerar-plano').disabled = false;
    $('btn-gerar-plano').textContent = 'Gerar nova versão (plano)';

    renderTudo();

    var caixa = criar('div', 'resultado resultado--ok');
    caixa.setAttribute('role', 'status');
    caixa.appendChild(criar('strong', null,
      rotuloOperacao(op.tipo) + ' concluído — versão ' + op.alvo + ' instalada (veredito: ' + rel.veredito + ')'));
    caixa.appendChild(criar('p', null,
      rel.detalhe_veredito + ' Snapshot de produção retido e relatório arquivado na seção "Relatório final da instalação".'));
    botoesResultado(caixa, null);

    painel.appendChild(caixa);
  }

  async function executarInstalacao() {
    if (estado.aplicando || !estado.operacao) { return; }

    estado.aplicando = true;

    var op = estado.operacao;
    var cenario = $('cenario-simulacao').value;

    $('modal-form').hidden = true;
    var painel = $('modal-progresso');
    painel.hidden = false;
    limpar(painel);

    painel.appendChild(criar('p', 'modal__etapa-atual',
      rotuloOperacao(op.tipo) + ' ' + op.origem + ' → ' + op.alvo + ': executando as etapas do fluxo de instalação…'));

    /* ---- Etapa 1: snapshot obrigatório ---- */
    painel.appendChild(criar('h3', 'modal__subtitulo', 'Etapa 1 · Snapshot do estado atual'));
    var barraSnap = montarBarra(painel, 'Progresso do snapshot do estado atual');
    atualizarBarra(barraSnap, 0);
    var refsSnap = montarListaPassos(painel, PASSOS_SNAPSHOT);

    for (var i = 0; i < PASSOS_SNAPSHOT.length; i++) {
      marcarPasso(refsSnap[i], 'ativo', 'executando');
      await esperar(430);

      if (cenario === 'snapshot_falha' && i === PASSOS_SNAPSHOT.length - 1) {
        marcarPasso(refsSnap[i], 'falha', 'falhou');
        abortarPorSnapshot(painel, op);
        return;
      }

      marcarPasso(refsSnap[i], 'ok', 'concluído');
      atualizarBarra(barraSnap, ((i + 1) / PASSOS_SNAPSHOT.length) * 100);
    }

    var snap = registrarSnapshot(op);
    painel.appendChild(criar('p', 'card__nota',
      'Snapshot ' + snap.id + ' criado (' + snap.tamanho + ', integridade ' + snap.integridade + ') e mantido na retenção.'));

    /* ---- Etapa 2: aplicação ---- */
    painel.appendChild(criar('h3', 'modal__subtitulo', 'Etapa 2 · Aplicação da versão ' + op.alvo));
    var etapas = passosAplicacao(op);
    var barraApp = montarBarra(painel, 'Progresso da aplicação da versão ' + op.alvo);
    atualizarBarra(barraApp, 0);
    var refsApp = montarListaPassos(painel, etapas);

    for (var j = 0; j < etapas.length; j++) {
      marcarPasso(refsApp[j], 'ativo', 'em execução');
      await esperar(520);
      marcarPasso(refsApp[j], 'ok', 'concluído');
      atualizarBarra(barraApp, ((j + 1) / etapas.length) * 100);
    }

    await esperar(320);

    /* ---- Etapa 3: relatório final ---- */
    var rel = montarRelatorio(op, cenario);
    estado.relatorio = rel;

    painel.appendChild(criar('h3', 'modal__subtitulo', 'Etapa 3 · Relatório final e checks'));
    painel.appendChild(construirRelatorio(rel));

    var hostRel = $('relatorio-final');
    if (hostRel) {
      limpar(hostRel);
      hostRel.appendChild(construirRelatorio(rel));
    }

    await esperar(300);

    /* ---- Etapa 4: rollback automático ou conclusão ---- */
    if (rel.veredito === 'reprovado') {
      await rollbackAutomatico(painel, op, rel);
      return;
    }
    concluirInstalacao(op, rel, painel);
  }

  /* --------------------------- 18. VERIFICAÇÃO ----------------------------- */
  async function verificarAgora() {
    if (estado.verificando) { return; }
    estado.verificando = true;

    var btn = $('btn-verificar');
    btn.disabled = true;

    var host = $('verificacao-progresso');
    host.hidden = false;
    limpar(host);

    var etapas = ['Linux', 'Componentes', 'Saúde', 'Vulnerabilidades'];
    var refs = montarListaPassos(host, etapas);
    var barra = montarBarra(host, 'Progresso da verificação de atualizações');
    atualizarBarra(barra, 0);

    for (var i = 0; i < etapas.length; i++) {
      marcarPasso(refs[i], 'ativo', 'verificando');
      await esperar(520);
      marcarPasso(refs[i], 'ok', 'ok');
      atualizarBarra(barra, ((i + 1) / etapas.length) * 100);
    }

    DADOS.ultima_verificacao = agoraISO();
    DADOS.saude.cpu_pct = Math.min(96, DADOS.saude.cpu_pct + 1);
    DADOS.saude.latencia_ms = Math.max(120, DADOS.saude.latencia_ms - 40);

    await esperar(320);

    renderCabecalho();
    renderKpis();
    renderMedidores();
    renderLinux();
    renderComponentes();
    renderItens();
    renderDowngrade();
    atualizarBanner();

    var aviso = criar('p', 'card__nota nota--alerta',
      'Verificação concluída: ' + DADOS.itens.length + ' item(ns) pendente(s), release alvo ' +
      DADOS.versao_disponivel + '.');
    host.appendChild(aviso);

    estado.verificando = false;
    btn.disabled = false;
  }

  /* ------------------------------- 19. BANNER ------------------------------ */
  function atualizarBanner() {
    if (!global.ORIUpdateBanner) { return; }
    global.ORIUpdateBanner.montar(DADOS, {
      hostId: 'update-banner-host',
      aoVerDetalhes: function () {
        var alvo = $('nova-versao');
        if (!alvo) { return; }
        alvo.setAttribute('tabindex', '-1');
        alvo.scrollIntoView({ behavior: 'smooth', block: 'start' });
        alvo.focus({ preventScroll: true });
      }
    });
  }

  /* ------------------------- 20. INICIALIZAÇÃO E LAÇOS --------------------- */
  function renderTudo() {
    renderCabecalho();
    renderKpis();
    renderMedidores();
    renderComponentes();
    renderLinux();
    renderItens();
    renderPlano();
    renderNovaVersao();
    renderImpacto();
    renderSnapshots();
    renderDowngrade();
    atualizarBanner();
  }

  function bindEventos() {
    $('btn-verificar').addEventListener('click', verificarAgora);
    $('btn-instalar-topo').addEventListener('click', iniciarInstalacao);
    $('btn-reverter').addEventListener('click', iniciarDowngrade);

    $('filtro-tipo').addEventListener('change', function (ev) {
      estado.filtroTipo = ev.target.value;
      renderItens();
    });

    $('filtro-sev').addEventListener('change', function (ev) {
      estado.filtroSev = ev.target.value;
      renderItens();
    });

    $('btn-limpar-filtros').addEventListener('click', function () {
      estado.filtroTipo = 'todos';
      estado.filtroSev = 'todas';
      $('filtro-tipo').value = 'todos';
      $('filtro-sev').value = 'todas';
      renderItens();
    });

    $('btn-gerar-plano').addEventListener('click', gerarPlano);
    $('btn-aplicar').addEventListener('click', iniciarInstalacao);
    $('btn-confirmar-impacto').addEventListener('click', abrirModal);

    $('btn-aprovar').addEventListener('click', executarInstalacao);
    $('btn-cancelar').addEventListener('click', fecharModal);
    $('btn-fechar-modal').addEventListener('click', fecharModal);
    $('confirmar-backup').addEventListener('change', validarModal);
    $('justificativa').addEventListener('input', validarModal);

    $('modal-aprovacao').addEventListener('click', function (ev) {
      if (ev.target === $('modal-aprovacao')) { fecharModal(); }
    });
  }

  function iniciar() {
    bindEventos();
    renderTudo();
  }

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', iniciar);
  } else {
    iniciar();
  }
})(window);