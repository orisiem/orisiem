'use strict';
/* ============================================================
   ORI SIEM · Console v4.3
   16 telas · multi-tenant fail-closed · ambientes · papéis
   + Seletor de período global (conceito Elastic/Kibana)
   + Break-glass por contexto · acesso por papel na troca de tenant
   + Metadados ocultos para tenant sem designação · seleção limpa
   HTML/CSS/JS puro — sem dependências, sem rede externa
   ============================================================ */

/* ---------------- utilidades ---------------- */
const $  = (s, r = document) => r.querySelector(s);
const $$ = (s, r = document) => Array.from(r.querySelectorAll(s));
const esc = s => String(s ?? '').replace(/[&<>"']/g, c => ({ '&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;' }[c]));
let _seed = 20261227;
const rnd = () => { _seed = (_seed * 1103515245 + 12345) & 0x7fffffff; return _seed / 0x7fffffff; };
const pick = a => a[Math.floor(rnd() * a.length)];
const nf = n => new Intl.NumberFormat('pt-BR').format(n);
const pad2 = n => String(n).padStart(2, '0');

/* ---------------- ícones (SVG inline) ---------------- */
const I = {
  grid:'<rect x="3" y="3" width="7" height="7" rx="1.6"/><rect x="14" y="3" width="7" height="7" rx="1.6"/><rect x="3" y="14" width="7" height="7" rx="1.6"/><rect x="14" y="14" width="7" height="7" rx="1.6"/>',
  bell:'<path d="M18 8a6 6 0 1 0-12 0c0 7-3 7-3 9h18c0-2-3-2-3-9"/><path d="M10 21a2 2 0 0 0 4 0"/>',
  shield:'<path d="M12 3l8 3v6c0 5-3.4 8-8 9-4.6-1-8-4-8-9V6z"/>',
  layers:'<path d="M12 3l9 5-9 5-9-5z"/><path d="M3 13l9 5 9-5"/>',
  db:'<ellipse cx="12" cy="6" rx="8" ry="3"/><path d="M4 6v12c0 1.7 3.6 3 8 3s8-1.3 8-3V6"/><path d="M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
  server:'<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.01M7 16.5h.01"/>',
  branch:'<circle cx="6" cy="6" r="2.5"/><circle cx="6" cy="18" r="2.5"/><circle cx="18" cy="12" r="2.5"/><path d="M6 8.5v7M8.5 6H14a2 2 0 0 1 2 2v1.5"/>',
  book:'<path d="M4 5a2 2 0 0 1 2-2h12v18H6a2 2 0 0 1-2-2z"/><path d="M8 3v18"/>',
  radar:'<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="4"/><path d="M12 12l6-6"/>',
  bolt:'<path d="M13 3L5 14h6l-1 7 8-11h-6z"/>',
  flow:'<rect x="3" y="4" width="6" height="5" rx="1.5"/><rect x="15" y="15" width="6" height="5" rx="1.5"/><path d="M9 6.5h4a2 2 0 0 1 2 2V15"/>',
  users:'<circle cx="9" cy="8" r="3"/><path d="M3 20c0-3.3 2.7-5 6-5s6 1.7 6 5"/><path d="M16 5.5a3 3 0 0 1 0 5.5"/><path d="M18 20c0-2.4-.9-4-2.5-4.7"/>',
  list:'<path d="M8 6h13M8 12h13M8 18h13"/><circle cx="4" cy="6" r="1"/><circle cx="4" cy="12" r="1"/><circle cx="4" cy="18" r="1"/>',
  clock:'<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3 2"/>',
  gear:'<circle cx="12" cy="12" r="3"/><path d="M19.4 15a1.7 1.7 0 0 0 .3 1.9l.1.1a2 2 0 1 1-2.8 2.8l-.1-.1a1.7 1.7 0 0 0-2.9 1.2V21a2 2 0 1 1-4 0v-.1A1.7 1.7 0 0 0 7 19.4l-.1.1a2 2 0 1 1-2.8-2.8l.1-.1A1.7 1.7 0 0 0 3 13.7H3a2 2 0 1 1 0-4h.1A1.7 1.7 0 0 0 4.6 7l-.1-.1a2 2 0 1 1 2.8-2.8l.1.1A1.7 1.7 0 0 0 10.3 3V3a2 2 0 1 1 4 0v.1A1.7 1.7 0 0 0 17 4.6l.1-.1a2 2 0 1 1 2.8 2.8l-.1.1a1.7 1.7 0 0 0 1.2 2.9H21a2 2 0 1 1 0 4h-.1a1.7 1.7 0 0 0-1.5 1z"/>',
  cloud:'<path d="M7 18a4.5 4.5 0 0 1-.4-9A6 6 0 0 1 18 9.5a4.5 4.5 0 0 1 .5 8.5z"/>',
  search:'<circle cx="11" cy="11" r="7"/><path d="M20 20l-3.5-3.5"/>',
  close:'<path d="M6 6l12 12M18 6L6 18"/>',
  plus:'<path d="M12 5v14M5 12h14"/>',
  check:'<path d="M4 12l5 5L20 6"/>',
  alert:'<path d="M12 3l9 16H3z"/><path d="M12 9v5M12 17h.01"/>',
  arrow:'<path d="M5 12h14M13 6l6 6-6 6"/>',
  inbox:'<path d="M3 12h5l2 3h4l2-3h5"/><path d="M5 5h14l2 7v7H3v-7z"/>',
  calendar:'<rect x="3" y="5" width="18" height="16" rx="2"/><path d="M8 3v4M16 3v4M3 11h18"/>',
  lock:'<rect x="4" y="10" width="16" height="11" rx="2"/><path d="M8 10V7a4 4 0 0 1 8 0v3"/>'
};
const icon = (n, s = 18) => `<svg class="ico" width="${s}" height="${s}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${I[n] || ''}</svg>`;

/* ---------------- contexto ---------------- */
const TENANTS = [
  { id:'norte',    name:'Norte Energia',          designated:true  },
  { id:'porto',    name:'Porto Azul Logística',   designated:true  },
  { id:'meridian', name:'Meridian Saúde',         designated:false }
];
const TENANT_IDS = TENANTS.map(t => t.id);
const ENVS = ['produção', 'homologação'];
const ROLES = [{ id:'admin', name:'Administrador' }, { id:'analista', name:'Analista SOC' }, { id:'leitor', name:'Leitor' }];

/* Papéis x tenants permitidos (fail-closed: papel ausente do mapa = sem acesso). */
const ROLE_TENANTS = {
  admin:    ['norte', 'porto', 'meridian'],
  analista: ['norte', 'porto'],
  leitor:   ['norte']
};

const state = {
  tenant: 0,
  env: 0,
  role: 0,
  route: 'overview',
  flt: {},
  selected: new Set(),        /* seleção de linhas — limpa na troca de tenant */
  breakGlassByContext: {}     /* chave: contextKey() = tenant + ambiente */
};

const curTenant = () => TENANTS[state.tenant].id;
const curEnv = () => ENVS[state.env];
const currentRole = () => ROLES[state.role].id;
const isAdmin = () => currentRole() === 'admin';
const canAct = () => currentRole() !== 'leitor';

/* (1) Contexto tenant + ambiente para break-glass */
function contextKey() {
  return curTenant() + ':' + curEnv();
}

/* Acesso ao break-glass SOMENTE por contexto (tenant + ambiente). */
function currentBreakGlass() {
  const entry = state.breakGlassByContext[contextKey()];
  return entry && entry.enabled ? entry : null;
}
function setBreakGlass(key, entry) {
  if (!key) return false;
  if (!entry || !entry.enabled) { delete state.breakGlassByContext[key]; return true; }
  state.breakGlassByContext[key] = entry;
  return true;
}

/* (2) Controle de acesso por papel na troca de tenant */
function roleCanAccessTenant(role, tenantId) {
  const allowed = ROLE_TENANTS[String(role || '').toLowerCase()];
  if (!Array.isArray(allowed)) return false;
  return allowed.includes(String(tenantId || '').toLowerCase());
}

/* (3) Tenant sem designação não expõe metadados */
function tenantIsDesignated(t) {
  return !!(t && t.designated !== false);
}
function tenantName(t) {
  return tenantIsDesignated(t) ? t.name : 'Metadados ocultos';
}
const tenantLabel = () => tenantName(TENANTS[state.tenant]);

/* Multi-tenant fail-closed: id desconhecido nunca cai no tenant padrão. */
function resolveTenantId(raw){
  const id = String(raw ?? '').trim().toLowerCase();
  if (!TENANT_IDS.includes(id)) {
    return { ok:false, id:null, reason:'Fail-closed: id desconhecido' };
  }
  return { ok:true, id };
}

/* ============================================================
   SELETOR DE PERÍODO (padrão Elastic)
   ============================================================ */
const QUICK = [
  { id:'15m', label:'Últimos 15 minutos', ms: 15 * 60e3 },
  { id:'30m', label:'Últimos 30 minutos', ms: 30 * 60e3 },
  { id:'1h',  label:'Última 1 hora',       ms: 3600e3 },
  { id:'4h',  label:'Últimas 4 horas',     ms: 4 * 3600e3 },
  { id:'12h', label:'Últimas 12 horas',    ms: 12 * 3600e3 },
  { id:'24h', label:'Últimas 24 horas',    ms: 24 * 3600e3 },
  { id:'today',     label:'Hoje',   special:'today' },
  { id:'yesterday', label:'Ontem',  special:'yesterday' },
  { id:'7d',  label:'Últimos 7 dias',   ms: 7 * 86400e3 },
  { id:'30d', label:'Últimos 30 dias',  ms: 30 * 86400e3 },
  { id:'90d', label:'Últimos 90 dias',  ms: 90 * 86400e3 },
  { id:'6M',  label:'Últimos 6 meses',  ms: 182 * 86400e3 },
  { id:'1y',  label:'Último 1 ano',     ms: 365 * 86400e3 }
];
let timeSel = { type:'quick', id:'24h' };
let tpTab = 'absolute';
let RANGE = { from: 0, to: 0, label: 'Últimas 24 horas' };

function fmtDT(ms) {
  const d = new Date(ms);
  return `${pad2(d.getDate())}/${pad2(d.getMonth() + 1)}/${d.getFullYear()} ${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}
function toLocalInput(ms) {
  const d = new Date(ms);
  return `${d.getFullYear()}-${pad2(d.getMonth() + 1)}-${pad2(d.getDate())}T${pad2(d.getHours())}:${pad2(d.getMinutes())}`;
}
function resolveRange() {
  const now = Date.now();
  const s = timeSel;
  if (s.type === 'quick') {
    const q = QUICK.find(x => x.id === s.id) || QUICK.find(x => x.id === '24h');
    if (q.special === 'today') {
      const d = new Date(); d.setHours(0, 0, 0, 0);
      return { from: d.getTime(), to: now, label: 'Hoje' };
    }
    if (q.special === 'yesterday') {
      const e = new Date(); e.setHours(0, 0, 0, 0);
      return { from: e.getTime() - 86400e3, to: e.getTime() - 1, label: 'Ontem' };
    }
    return { from: now - q.ms, to: now, label: q.label };
  }
  if (s.type === 'relative') {
    const ms = s.unit === 'm' ? 60e3 : s.unit === 'h' ? 3600e3 : 86400e3;
    const u = s.unit === 'm' ? (s.n === 1 ? 'minuto' : 'minutos')
            : s.unit === 'h' ? (s.n === 1 ? 'hora' : 'horas')
            : (s.n === 1 ? 'dia' : 'dias');
    return { from: now - s.n * ms, to: now, label: `Últimos ${s.n} ${u}` };
  }
  return { from: s.from, to: s.to, label: `${fmtDT(s.from)} → ${fmtDT(s.to)}` };
}
function refreshRange() {
  RANGE = resolveRange();
  const el = $('#timeLabel');
  if (el) el.textContent = RANGE.label;
  const btn = $('#timeBtn');
  if (btn) btn.setAttribute('aria-label', `Período atual: ${RANGE.label}. Abrir seletor de período`);
}

/* ---------------- dados sintéticos ---------------- */
const SEVS = ['crítica', 'alta', 'média', 'baixa'];
const SEVK = { 'crítica':'crit', 'alta':'high', 'média':'med', 'baixa':'low' };
const SEVCOLOR = { 'crítica':'var(--red)', 'alta':'#f97316', 'média':'var(--amber)', 'baixa':'var(--tx-3)' };
const SRC_NAMES = ['Firewall perimetral','VPN corporativa','Windows AD','Linux Syslog','Proxy web','AWS CloudTrail','Kubernetes','Endpoint EDR','Banco de dados','Zabbix'];
const ASSET_NAMES = ['srv-ad-01','srv-dc-02','vpn-gw-01','fw-edge-01','app-fin-04','db-clientes','k8s-node-07','est-ws-112','srv-backup-03','pc-rh-22'];

const RULE_LIB = [
  ['Força bruta em VPN','T1110.001','ORI Labs','DRL 1.1','alta'],
  ['Login fora do horário corporativo','T1078','SigmaHQ','DRL 1.1','média'],
  ['Escalonamento de privilégio local','T1068','SigmaHQ','DRL 1.1','alta'],
  ['Exfiltração via consultas DNS','T1048.003','ORI Labs','DRL 1.1','crítica'],
  ['Beacon C2 periódico','T1071.001','SigmaHQ','DRL 1.1','crítica'],
  ['Execução via PowerShell codificado','T1059.001','SigmaHQ','DRL 1.1','alta'],
  ['Criação de conta privilegiada','T1136.001','Elastic','Elastic 2.0','alta'],
  ['Desativação de trilha de auditoria','T1562.002','ORI Labs','DRL 1.1','crítica'],
  ['Acesso a segredo em cofre','T1555','SigmaHQ','DRL 1.1','média'],
  ['Transferência em massa para nuvem','T1537','ORI Labs','DRL 1.1','alta'],
  ['Persistência em tarefa agendada','T1053.005','SigmaHQ','DRL 1.1','média'],
  ['Scan de portas interno','T1046','ORI Labs','DRL 1.1','baixa'],
  ['Implantação de serviço suspeito','T1543.003','SigmaHQ','DRL 1.1','média'],
  ['Uso de credencial após revogação','T1078.004','ORI Labs','DRL 1.1','alta'],
  ['Envio externo de anexo sensível','T1048','SigmaHQ','DRL 1.1','média'],
  ['Alteração de regra de firewall','T1562.004','Elastic','Elastic 2.0','alta'],
  ['Kerberoasting','T1558.003','SigmaHQ','DRL 1.1','alta'],
  ['Dump de credenciais em memória','T1003.001','ORI Labs','DRL 1.1','crítica'],
  ['Acesso anômalo a banco de dados','T1213','ORI Labs','DRL 1.1','média'],
  ['Reconhecimento de domínio','T1087.002','SigmaHQ','DRL 1.1','baixa'],
  ['Execução de binário não confiável','T1553','SigmaHQ','DRL 1.1','média'],
  ['Túnel DNS','T1071.004','ORI Labs','DRL 1.1','alta'],
  ['Abuso de delegação Kerberos','T1558.001','Elastic','Elastic 2.0','alta'],
  ['Container privilegiado iniciado','T1610','ORI Labs','DRL 1.1','alta'],
  ['Coleta de arquivos compactados','T1560','SigmaHQ','DRL 1.1','baixa'],
  ['Shadow copy removida','T1490','SigmaHQ','DRL 1.1','crítica']
];

const CORR = [
  ['Múltiplas falhas de login seguidas de sucesso','5 min','5 eventos · mesma origem','crítica','ativa'],
  ['Movimento lateral entre hosts','10 min','3 hosts · mesmo usuário','alta','ativa'],
  ['Beacon com jitter','30 min','6 conexões · mesmo destino','alta','ativa'],
  ['Exfiltração progressiva','1 h','volume > 500 MB · destino externo','crítica','desabilitada'],
  ['Escalonamento seguido de acesso a segredo','15 min','2 eventos · mesmo host','alta','ativa'],
  ['Reconhecimento em múltiplos ativos','20 min','10 eventos · mesma origem','média','desabilitada'],
  ['Conta desativada em uso','1 h','1 evento · pós-revogação','alta','ativa'],
  ['Pico de erros em aplicação financeira','5 min','taxa > 3σ','média','desabilitada']
].map((c, i) => ({ id: 'RC-' + String(51 + i), n: c[0], win: c[1], cond: c[2], sev: c[3], st: c[4] }));

const PLAYBOOKS = [
  ['Contenção de host comprometido','Isolamento via EDR + revogação de sessão', true, 42],
  ['Bloqueio de IOC em firewall','Aplica lista de bloqueio no perímetro', true, 118],
  ['Desativação de conta suspeita','Bloqueio no diretório + ticket ITSM', false, 17],
  ['Coleta forense de endpoint','Snapshot de memória e disco', false, 6],
  ['Notificação de incidente crítico','Abre guerra e aciona plantão', true, 23],
  ['Enriquecimento de alerta','Consulta threat intel e reputação', true, 240],
  ['Isolamento de namespace Kubernetes','Quarentena de pods suspeitos', false, 4],
  ['Escalonamento para o cliente','Registra e notifica o responsável', true, 88]
].map((p, i) => ({ id: 'PB-' + String(21 + i), n: p[0], d: p[1], on: p[2], runs: p[3] }));

const sources = [
  { n:'Firewall perimetral', t:'FortiGate · syslog', eps:1840, last:'agora', st:'ok' },
  { n:'VPN corporativa', t:'FortiClient · syslog', eps:320, last:'agora', st:'ok' },
  { n:'Windows AD', t:'Winlogbeat · 12 hosts', eps:640, last:'há 2 min', st:'ok' },
  { n:'Linux Syslog', t:'Rsyslog · 28 hosts', eps:410, last:'agora', st:'ok' },
  { n:'Proxy web', t:'Squid · syslog', eps:275, last:'há 1 min', st:'degradado' },
  { n:'AWS CloudTrail', t:'S3 · polling', eps:96, last:'há 6 min', st:'ok' },
  { n:'Kubernetes', t:'Fluent Bit · 3 clusters', eps:520, last:'agora', st:'ok' },
  { n:'Endpoint EDR', t:'Agente ORI · 142 hosts', eps:730, last:'agora', st:'ok' },
  { n:'Banco de dados', t:'Auditoria nativa', eps:58, last:'há 4 min', st:'degradado' },
  { n:'Zabbix', t:'Webhook', eps:12, last:'há 12 min', st:'ok' },
  { n:'AD (coletor legado)', t:'Coletor WMI', eps:0, last:'há 3 h', st:'offline' },
  { n:'Aplicação financeira', t:'API REST', eps:140, last:'agora', st:'ok' }
];

const PIPES = [
  ['Entrada syslog','coletor-01..04','ok','620 k/min'],
  ['Fila de buffer','mensageria','ok','lag 0'],
  ['Normalização','modelo canônico','ok','1,2 M/min'],
  ['Enriquecimento','geoip + intel','ok','1,1 M/min'],
  ['Detecção em tempo real','motor ORI','ok','p95 180 ms'],
  ['Correlação','janela 5 min','ok','8 regras'],
  ['Indexação quente','cluster-01','ok','p95 240 ms'],
  ['Arquivamento frio','destino externo','erro','falha há 12 min']
].map(p => ({ n: p[0], s: p[1], st: p[2], m: p[3] }));

const assets = Array.from({ length: 14 }, (_, i) => {
  const names = ['srv-ad-01','srv-dc-02','vpn-gw-01','fw-edge-01','app-fin-04','db-clientes','k8s-node-07','est-ws-112','srv-backup-03','pc-rh-22','srv-mail-01','pc-dir-08','srv-file-02','k8s-node-11'];
  return {
    n: names[i], t: pick(['Servidor','Servidor','Estação','Rede','Container']),
    os: pick(['Windows Server 2022','Ubuntu 22.04','Windows 11','RHEL 9','Kubernetes 1.29']),
    ag: pick(['agente ativo','agente ativo','sem agente']),
    crit: pick(['alta','média','baixa']), last: pick(['agora','há 2 min','há 15 min','há 1 h'])
  };
});

const CANON = [
  ['@timestamp','data/hora','todos','sim'], ['tenant_id','texto','contexto','sim'],
  ['event.action','texto','todos','sim'], ['event.outcome','enum','todos','não'],
  ['source.ip','ip','firewall, vpn','sim'], ['destination.ip','ip','firewall, proxy','não'],
  ['user.name','texto','ad, linux','sim'], ['user.role','texto','ad','não'],
  ['host.name','texto','todos','sim'], ['process.name','texto','edr, linux','não'],
  ['process.command_line','texto','edr, linux','não'], ['network.bytes','número','firewall, proxy','não'],
  ['rule.mitre.id','texto','motor de detecção','sim'], ['severity','enum','motor de detecção','sim'],
  ['cloud.provider','texto','cloudtrail','não']
].map(c => ({ f: c[0], t: c[1], o: c[2], r: c[3] }));

const RETENTION = [
  ['ori-alerts-*','90 dias',412,'ok'], ['ori-events-*','30 dias',1840,'ok'], ['ori-events-quente','7 dias',520,'ok'],
  ['ori-audit-*','365 dias',18,'ok'], ['ori-threatintel-*','180 dias',6,'ok'], ['ori-dlq-*','14 dias',21,'atenção'],
  ['ori-cases-*','365 dias',4,'ok'], ['ori-metrics-*','15 dias',88,'ok']
].map(r => ({ i: r[0], d: r[1], g: r[2], st: r[3] }));

const users = [
  ['Marina Alves','marina.alves@norteenergia.com','Administrador','produção'],
  ['João Prado','joao.prado@norteenergia.com','Analista SOC','produção'],
  ['Rita Nunes','rita.nunes@norteenergia.com','Analista SOC','homologação'],
  ['Lucas Ferraz','lucas.ferraz@norteenergia.com','Leitor','produção'],
  ['Camila Duarte','camila.duarte@portoazul.com','Administrador','produção'],
  ['Pedro Lima','pedro.lima@portoazul.com','Analista SOC','produção'],
  ['Sofia Braga','sofia.braga@meridiansaude.com','Analista SOC','produção'],
  ['Tiago Reis','tiago.reis@meridiansaude.com','Leitor','homologação']
].map((u, i) => ({ n: u[0], e: u[1], r: u[2], env: u[3], last: pick(['hoje, 08:12','ontem, 22:40','há 3 dias','hoje, 06:55']), st: i === 6 ? 'convite pendente' : 'ativo' }));

const HEALTH = [
  ['Ingestão','ok','1,2 M eventos/min','coletor-01..04'], ['Indexação','ok','p95 240 ms','6 índices quentes'],
  ['Correlação','ok','8 regras ativas','janela 5 min'], ['Motor de detecção','ok','26 regras carregadas','versão 4.3.0'],
  ['API pública','ok','p95 120 ms','v1 + v2'], ['Armazenamento','atenção','78% do cluster','2,4 TB de 3 TB'],
  ['Mensageria','ok','lag 0','12 partições'], ['Backups','ok','último há 4 h','retenção 14 dias']
];

/* ---------------- geração de dados (dependente de "agora") ---------------- */
let rules = [], alerts = [], cases = [], audit = [], IOCs = [];

const distMin = () => Math.floor(Math.pow(rnd(), 3) * 525600);
const distMinWide = () => Math.floor(Math.pow(rnd(), 2) * 525600);

function buildData() {
  _seed = 20261227;
  const NOW = Date.now();

  rules = RULE_LIB.map((r, i) => ({
    id: 'R-' + String(101 + i), name: r[0], mitre: r[1], vendor: r[2], lic: r[3], sev: r[4],
    status: i < 6 ? 'ativa' : 'desabilitada',
    updated: `0${1 + (i % 9)}/11/2026`
  }));

  alerts = Array.from({ length: 2400 }, (_, i) => {
    const r = pick(rules);
    const min = distMin();
    return {
      id: 'A-' + String(9200 + i), rule: r.name, sev: r.sev, mitre: r.mitre,
      ts: NOW - min * 60e3, src: pick(SRC_NAMES), asset: pick(ASSET_NAMES),
      status: i < 8 ? 'novo' : pick(['novo','novo','em análise','atribuído']),
      tenant: pick(TENANTS).id, env: pick(ENVS)
    };
  }).sort((a, b) => b.ts - a.ts);

  cases = Array.from({ length: 14 }, (_, i) => ({
    id: 'C-' + String(410 + i),
    title: pick(['Acesso suspeito à VPN','Movimento lateral em AD','Exfiltração de dados financeiros','Beacon C2 em estação','Escalonamento em servidor de aplicação','Abuso de conta de serviço','Container privilegiado em produção','Túnel DNS em filial','Dump de credenciais em endpoint']),
    sev: pick(SEVS), owner: pick(['M. Alves','J. Prado','R. Nunes','L. Ferraz','—']),
    status: pick(['aberto','em análise','aguardando cliente','aberto']),
    ts: NOW - distMinWide() * 60e3, count: Math.floor(rnd() * 12) + 2, tenant: pick(TENANTS).id
  })).sort((a, b) => b.ts - a.ts);

  audit = Array.from({ length: 420 }, (_, i) => ({
    ts: NOW - distMinWide() * 60e3,
    user: pick(['marina.alves','joao.prado','rita.nunes','api-cloud']),
    act: pick(['Habilitou regra','Desabilitou regra','Reconheceu alerta','Encerrou caso','Alterou retenção','Convidou usuário','Exportou relatório','Executou playbook','Alterou período de consulta']),
    res: pick(['R-107','A-9204','C-412','ori-events-*','Playbook Contenção']),
    ip: `10.20.${i % 8}.${20 + (i % 200)}`, ok: i % 6 === 0 ? 'negado' : 'ok'
  })).sort((a, b) => b.ts - a.ts);

  IOCs = [
    ['IP','185.220.101.'], ['IP','45.133.1.'], ['domínio','cdn-update-'], ['hash','a1b2c3d4e5f6'], ['IP','198.51.100.']
  ].map((t, i) => ({
    v: t[0] === 'domínio' ? `${t[1]}${i}.top` : t[0] === 'hash' ? `${t[1]}${i + 7}a9` : `${t[1]}${10 + i}`,
    t: t[0], src: pick(['Feeds ORI','AbuseCH','CISA','VirusTotal']), conf: pick(['alta','média','alta']),
    ts: NOW - distMin() * 60e3, st: i % 4 === 0 ? 'bloqueado' : 'monitorado'
  }));
}

/* ---------------- helpers de período ---------------- */
const inRange = ts => ts >= RANGE.from && ts <= RANGE.to;
const tenantAlerts = () => alerts.filter(a => a.tenant === curTenant() && a.env === curEnv() && inRange(a.ts));
const F = () => (state.flt[state.route] = state.flt[state.route] || {});

function agoTs(ts) {
  const m = Math.max(0, Math.round((Date.now() - ts) / 60000));
  if (m < 1) return 'agora';
  if (m < 60) return `há ${m} min`;
  if (m < 1440) return `há ${Math.floor(m / 60)} h`;
  if (m < 43200) return `há ${Math.floor(m / 1440)} d`;
  return `há ${Math.floor(m / 43200)} meses`;
}

/* ---------------- agrupamento em série temporal ---------------- */
const STEPS = [
  [5 * 60e3, '5 min'], [15 * 60e3, '15 min'], [30 * 60e3, '30 min'],
  [3600e3, '1 h'], [3 * 3600e3, '3 h'], [6 * 3600e3, '6 h'],
  [86400e3, '1 dia'], [3 * 86400e3, '3 dias'], [7 * 86400e3, '7 dias'], [30 * 86400e3, '30 dias']
];
function series(list, from, to) {
  const span = Math.max(to - from, 60e3);
  let st = STEPS[STEPS.length - 1];
  for (const s of STEPS) { if (span / s[0] <= 36) { st = s; break; } }
  const step = st[0];
  const n = Math.max(2, Math.ceil(span / step));
  const values = new Array(n).fill(0);
  for (const a of list) {
    let i = Math.floor((a.ts - from) / step);
    if (i < 0) i = 0;
    if (i >= n) i = n - 1;
    values[i]++;
  }
  const labels = [];
  for (let i = 0; i < n; i++) {
    const d = new Date(from + i * step);
    labels.push(step < 86400e3
      ? `${pad2(d.getHours())}:${pad2(d.getMinutes())}`
      : `${pad2(d.getDate())}/${pad2(d.getMonth() + 1)}`);
  }
  return { labels, values, unit: st[1] };
}

/* ---------------- gráficos SVG ---------------- */
let _gid = 0;
function lineChart(vals, { w = 760, h = 210, labels = [], color = '#22d3ee' } = {}) {
  const id = 'g' + (++_gid), pad = { l: 44, r: 12, t: 14, b: 26 };
  const max = Math.max(...vals, 1) * 1.12, min = 0;
  const X = i => pad.l + i * ((w - pad.l - pad.r) / Math.max(1, vals.length - 1));
  const Y = v => h - pad.b - ((v - min) / (max - min)) * (h - pad.t - pad.b);
  const line = vals.map((v, i) => `${i ? 'L' : 'M'}${X(i).toFixed(1)},${Y(v).toFixed(1)}`).join(' ');
  const area = `${line} L${X(vals.length - 1).toFixed(1)},${h - pad.b} L${X(0).toFixed(1)},${h - pad.b} Z`;
  const ticks = [0, .5, 1].map(t => {
    const v = Math.round(min + (max - min) * t), y = Y(v).toFixed(1);
    return `<line class="ax" x1="${pad.l}" x2="${w - pad.r}" y1="${y}" y2="${y}"/><text class="ax-t" x="${pad.l - 8}" y="${(+y + 4)}" text-anchor="end">${v}</text>`;
  }).join('');
  const step = Math.max(1, Math.ceil(labels.length / 6));
  const xl = labels.map((l, i) => i % step === 0 ? `<text class="ax-t" x="${X(i).toFixed(1)}" y="${h - 6}" text-anchor="middle">${esc(l)}</text>` : '').join('');
  return `<svg class="chart" viewBox="0 0 ${w} ${h}" role="img" aria-label="Série temporal do período selecionado">
    <defs><linearGradient id="${id}" x1="0" y1="0" x2="0" y2="1">
      <stop offset="0" stop-color="${color}" stop-opacity=".26"/><stop offset="1" stop-color="${color}" stop-opacity="0"/>
    </linearGradient></defs>
    ${ticks}<path d="${area}" fill="url(#${id})"/>
    <path d="${line}" fill="none" stroke="${color}" stroke-width="2.2" stroke-linejoin="round" stroke-linecap="round"/>${xl}
  </svg>`;
}

function barChart(items, { w = 520, rowH = 34, labelW = 150, color = '#22d3ee' } = {}) {
  const max = Math.max(...items.map(i => i.v), 1), h = items.length * rowH + 8;
  const bw = w - labelW - 56;
  return `<svg class="chart" viewBox="0 0 ${w} ${h}" role="img" aria-label="Ranking do período">
    ${items.map((it, i) => {
      const y = i * rowH + 4, len = Math.max(2, (it.v / max) * bw);
      return `<text class="ax-t" x="0" y="${y + 15}">${esc(it.k)}</text>
        <rect x="${labelW}" y="${y + 4}" width="${bw}" height="12" rx="6" fill="#12293d"/>
        <rect x="${labelW}" y="${y + 4}" width="${len}" height="12" rx="6" fill="${it.c || color}"/>
        <text class="ax-t" x="${w - 4}" y="${y + 15}" text-anchor="end">${nf(it.v)}</text>`;
    }).join('')}
  </svg>`;
}

function donut(segs, centerLabel = 'alertas') {
  const total = segs.reduce((a, b) => a + b.v, 0) || 1, r = 52, c = 2 * Math.PI * r;
  let off = 0;
  const arcs = segs.map(s => {
    const len = c * s.v / total;
    const el = `<circle cx="75" cy="75" r="${r}" fill="none" stroke="${s.c}" stroke-width="16" stroke-dasharray="${len.toFixed(1)} ${(c - len).toFixed(1)}" stroke-dashoffset="${(-off).toFixed(1)}" transform="rotate(-90 75 75)"/>`;
    off += len;
    return el;
  }).join('');
  return `<svg class="donut" viewBox="0 0 150 150" width="150" height="150" role="img" aria-label="Distribuição por severidade no período">
    ${arcs}<text x="75" y="72" text-anchor="middle" class="donut-num">${total}</text>
    <text x="75" y="90" text-anchor="middle" class="donut-lb">${esc(centerLabel)}</text></svg>`;
}

/* ---------------- componentes ---------------- */
const badge = (txt, kind, dot = true) => `<span class="badge b-${kind}${dot ? '' : ' no-dot'}">${esc(txt)}</span>`;
const sevBadge = s => badge(s, SEVK[s] || 'low');
const statusBadge = s => badge(s, s === 'novo' ? 'info' : s === 'fechado' ? 'off' : s === 'em análise' ? 'warn' : s === 'atribuído' ? 'ok' : 'low');
const srcBadge = st => badge(st === 'ok' ? 'operacional' : st === 'degradado' ? 'degradado' : 'offline', st === 'ok' ? 'ok' : st === 'degradado' ? 'warn' : 'crit');
const periodChip = () => `<span class="badge b-info no-dot">${icon('clock', 12)} ${esc(RANGE.label)}</span>`;
const breakGlassChip = () => currentBreakGlass()
  ? `<span class="badge b-warn no-dot">${icon('lock', 12)} break-glass · ${esc(contextKey())}</span>`
  : '';
const hiddenMetaChip = () => tenantIsDesignated(TENANTS[state.tenant])
  ? ''
  : `<span class="badge b-off no-dot">${icon('lock', 12)} Metadados ocultos</span>`;

function kpi(label, val, delta, ic, tone = '') {
  return `<article class="kpi">
    <div class="kpi-top"><span class="kpi-lb">${esc(label)}</span><span class="kpi-ic ${tone}">${icon(ic, 15)}</span></div>
    <strong class="kpi-val">${val}</strong><span class="kpi-dt ${tone}">${esc(delta)}</span>
  </article>`;
}

function table(cols, rows, emptyMsg = 'Nenhum registro encontrado.') {
  if (!rows.length) return emptyState('Sem dados no período', emptyMsg);
  return `<div class="table-wrap"><table class="table">
    <thead><tr>${cols.map(c => `<th scope="col"${c.w ? ` style="width:${c.w}"` : ''}>${esc(c.label)}</th>`).join('')}</tr></thead>
    <tbody>${rows.map(r => `<tr>${cols.map(c => `<td>${c.render ? c.render(r) : esc(r[c.k])}</td>`).join('')}</tr>`).join('')}</tbody>
  </table></div>`;
}

function emptyState(title, text) {
  return `<div class="empty">${icon('inbox', 28)}<strong>${esc(title)}</strong><span>${esc(text)}</span></div>`;
}

function skeleton() {
  return `<div class="skeleton">
    <div class="sk" style="width:32%;height:26px"></div>
    <div style="display:grid;grid-template-columns:repeat(4,1fr);gap:16px;margin-top:12px">
      ${'<div class="sk" style="height:96px;border-radius:14px"></div>'.repeat(4)}
    </div>
    <div class="sk" style="height:220px;border-radius:14px;margin-top:16px"></div>
  </div>`;
}

function sel(name, label, opts, val) {
  return `<label class="field"><span class="lbl">${esc(label)}</span>
    <select class="select" data-flt="${name}">
      ${opts.map(o => `<option value="${esc(o)}"${(val || '') === o ? ' selected' : ''}>${esc(o || 'Todas')}</option>`).join('')}
    </select></label>`;
}
function txt(name, label, val) {
  return `<label class="field grow"><span class="lbl">${esc(label)}</span>
    <input class="input" type="search" data-flt="${name}" value="${esc(val || '')}" placeholder="Digite para filtrar"></label>`;
}

/* ---------------- 16 telas ---------------- */
function renderOverview() {
  const list = tenantAlerts();
  const crit = list.filter(a => a.sev === 'crítica').length;
  const cs = cases.filter(c => c.tenant === curTenant() && inRange(c.ts));
  const deg = sources.filter(s => s.st !== 'ok').length;
  const sevCount = SEVS.map(s => ({ k: s, v: list.filter(a => a.sev === s).length, c: SEVCOLOR[s] }));
  const s = series(list, RANGE.from, RANGE.to);
  const topSrc = SRC_NAMES.map(n => ({ k: n, v: list.filter(a => a.src === n).length }))
    .sort((a, b) => b.v - a.v).slice(0, 5).filter(x => x.v > 0);
  const priority = list.filter(a => a.status === 'novo').slice(0, 5);
  const empty = list.length === 0;

  return `
  <header class="page-head">
    <div><h1 id="pageTitle">Visão geral</h1>
      <p class="sub">${esc(tenantLabel())} · ambiente ${esc(curEnv())} ${periodChip()} ${hiddenMetaChip()} ${breakGlassChip()}</p></div>
    <div class="head-actions">
      <button class="btn btn-ghost" data-act="refresh">${icon('clock', 16)} Atualizar</button>
      <button class="btn btn-primary" data-act="new-case">${icon('plus', 16)} Novo caso</button>
    </div>
  </header>
  ${tenantIsDesignated(TENANTS[state.tenant]) ? '' :
    `<p class="note">${icon('lock', 14)} Este tenant não possui designação formal: metadados ocultos por padrão.</p>`}
  <section class="kpis" aria-label="Indicadores do período">
    ${kpi('Alertas no período', nf(list.length), `agrupado por ${s.unit}`, 'bell')}
    ${kpi('Críticos', nf(crit), 'exigem triagem', 'alert', 'crit')}
    ${kpi('Casos abertos', nf(cs.length), 'no período selecionado', 'shield')}
    ${kpi('Fontes com problema', nf(deg), `de ${sources.length} conectores (agora)`, 'server', deg ? 'warn' : 'ok')}
  </section>
  <div class="grid-2">
    <article class="card">
      <header class="card-head"><div><h2>Alertas no período</h2><p class="sub">Agrupado por ${esc(s.unit)}</p></div>${periodChip()}</header>
      <div class="card-body">${empty ? emptyState('Nenhum alerta no período', 'Ajuste o seletor de período na barra superior para ampliar a janela.') : lineChart(s.values, { labels: s.labels })}</div>
    </article>
    <article class="card">
      <header class="card-head"><div><h2>Severidade</h2><p class="sub">Distribuição da fila</p></div></header>
      <div class="card-body sev-body">
        ${empty ? emptyState('Sem alertas', 'Nada a exibir neste período.') :
          donut(sevCount) + `<ul class="legend">${sevCount.map(x => `<li><i style="background:${x.c}"></i>${esc(x.k)}<strong>${x.v}</strong></li>`).join('')}</ul>`}
      </div>
    </article>
  </div>
  <div class="grid-2">
    <article class="card">
      <header class="card-head"><div><h2>Prioridade agora</h2><p class="sub">Alertas novos mais recentes do período</p></div><a class="link" href="#/alerts">Ver fila ${icon('arrow', 14)}</a></header>
      ${table([
        { label: 'Severidade', render: a => sevBadge(a.sev) },
        { label: 'Regra', render: a => `<strong>${esc(a.rule)}</strong><em class="cell-sub">${a.id} · ${esc(a.mitre)}</em>` },
        { label: 'Origem', k: 'src' },
        { label: 'Quando', render: a => agoTs(a.ts) }
      ], priority, 'Nenhum alerta novo dentro do período selecionado.')}
    </article>
    <article class="card">
      <header class="card-head"><div><h2>Origens com mais alertas</h2><p class="sub">Top 5 fontes do período</p></div></header>
      <div class="card-body">${topSrc.length ? barChart(topSrc) : emptyState('Sem dados', 'Nenhuma origem com alertas neste período.')}</div>
    </article>
  </div>`;
}

function renderAlerts() {
  const f = F();
  let all = tenantAlerts();
  const base = all.length;
  if (f.sev) all = all.filter(a => a.sev === f.sev);
  if (f.st) all = all.filter(a => a.status === f.st);
  if (f.src) all = all.filter(a => a.src === f.src);
  if (f.q) all = all.filter(a => (a.rule + a.id + a.asset).toLowerCase().includes(f.q.toLowerCase()));
  const total = all.length;
  const rows = all.slice(0, 40);
  const selCount = state.selected.size;
  return `
  <header class="page-head">
    <div><h1 id="pageTitle">Alertas</h1>
      <p class="sub">${total} de ${base} alertas no ambiente ${esc(curEnv())} · exibindo ${rows.length}${selCount ? ` · ${selCount} selecionados` : ''} ${periodChip()} ${breakGlassChip()}</p></div>
    <div class="head-actions"><button class="btn btn-ghost" data-act="refresh">${icon('clock', 16)} Atualizar</button></div>
  </header>
  <p id="filterStatus" role="status" class="sr-only">${total} alertas encontrados no período selecionado.</p>
  <div class="card">
    <div class="filters">
      ${sel('sev', 'Severidade', ['', 'crítica', 'alta', 'média', 'baixa'], f.sev)}
      ${sel('st', 'Status', ['', 'novo', 'em análise', 'atribuído', 'fechado'], f.st)}
      ${sel('src', 'Origem', ['', ...SRC_NAMES], f.src)}
      ${txt('q', 'Buscar regra, ID ou ativo', f.q)}
    </div>
    ${table([
      { label: 'Severidade', render: a => sevBadge(a.sev) },
      { label: 'Regra', render: a => `<button class="link-btn" data-act="alert" data-id="${a.id}">${esc(a.rule)}</button><em class="cell-sub">${a.id} · ${esc(a.mitre)}</em>` },
      { label: 'Origem', render: a => `${esc(a.src)}<em class="cell-sub">${esc(a.asset)}</em>` },
      { label: 'Quando', render: a => agoTs(a.ts) },
      { label: 'Status', render: a => statusBadge(a.status) },
      { label: '', w: '168px', render: a => `<div class="row-actions">
          ${canAct() ? `<button class="btn btn-sm btn-secondary" data-act="ack" data-id="${a.id}">Reconhecer</button>` : ''}
          <button class="btn btn-sm btn-ghost" data-act="alert" data-id="${a.id}">Abrir</button></div>` }
    ], rows, 'Nenhum alerta corresponde ao período e aos filtros aplicados.')}
  </div>`;
}

function renderInvestigation() {
  const f = F();
  const cs = cases.filter(c => c.tenant === curTenant());
  const cur = cs.find(c => c.id === f.case) || cs[0];
  if (!cur) return `<header class="page-head"><div><h1 id="pageTitle">Investigação</h1><p class="sub">Nenhum caso disponível ${periodChip()}</p></div></header>${emptyState('Sem casos', 'Crie um caso para iniciar a investigação.')}`;
  const items = tenantAlerts().slice(0, 9);
  return `
  <header class="page-head">
    <div><h1 id="pageTitle">Investigação</h1><p class="sub">Linha do tempo e evidências do caso ${esc(cur.id)} ${periodChip()} ${hiddenMetaChip()} ${breakGlassChip()}</p></div>
    <div class="head-actions">
      ${canAct() ? `<button class="btn btn-secondary" data-act="escalate" data-id="${cur.id}">${icon('arrow', 16)} Escalonar</button>` : ''}
      ${isAdmin() ? `<button class="btn btn-danger" data-act="close-case" data-id="${cur.id}">Encerrar caso</button>` : ''}
    </div>
  </header>
  <div class="card" style="margin-bottom:var(--s4)">
    <div class="filters" style="border-bottom:1px solid var(--line-2)">
      <label class="field grow"><span class="lbl">Caso</span>
        <select class="select" data-flt="case">${cs.map(c => `<option value="${c.id}"${c.id === cur.id ? ' selected' : ''}>${c.id} · ${esc(c.title)}</option>`).join('')}</select>
      </label>
    </div>
  </div>
  <div class="grid-2">
    <article class="card">
      <header class="card-head"><div><h2>Linha do tempo</h2><p class="sub">Eventos correlacionados no período</p></div>${badge(items.length + ' eventos', 'info', false)}</header>
      <div class="card-body">
        ${items.length ? `<div class="timeline">${items.map(a => `<div class="tl">
            <span class="tl-dot" style="background:${SEVCOLOR[a.sev]}"></span>
            <div class="tl-body">
              <strong>${esc(a.rule)}</strong>
              <div class="tl-meta"><span>${agoTs(a.ts)}</span><span>${esc(a.src)}</span><span>${esc(a.asset)}</span>${sevBadge(a.sev)}</div>
            </div></div>`).join('')}</div>`
          : emptyState('Sem eventos no período', 'Amplie o período na barra superior para ver a linha do tempo completa.')}
      </div>
    </article>
    <article class="card">
      <header class="card-head"><div><h2>Resumo do caso</h2><p class="sub">${esc(cur.id)}</p></div>${sevBadge(cur.sev)}</header>
      <div class="card-body" style="display:flex;flex-direction:column;gap:var(--s4)">
        <h3 style="font-size:var(--fs-lg);font-weight:650">${esc(cur.title)}</h3>
        <dl class="kv">
          <dt>Responsável</dt><dd>${esc(cur.owner)}</dd>
          <dt>Status</dt><dd>${statusBadge(cur.status)}</dd>
          <dt>Aberto em</dt><dd>${fmtDT(cur.ts)}</dd>
          <dt>Alertas no período</dt><dd>${items.length}</dd>
        </dl>
        <div>
          <p class="lbl" style="margin-bottom:8px">Técnicas MITRE</p>
          ${[...new Set(items.slice(0, 5).map(a => a.mitre))].map(m => `<span class="tag">${esc(m)}</span>`).join('') || '<span class="sub">Sem eventos no período</span>'}
        </div>
      </div>
    </article>
  </div>`;
}

function renderCases() {
  const rows = cases.filter(c => c.tenant === curTenant() && inRange(c.ts));
  const all = cases.filter(c => c.tenant === curTenant());
  return `
  <header class="page-head">
    <div><h1 id="pageTitle">Casos</h1><p class="sub">${rows.length} de ${all.length} casos abertos no período ${periodChip()} ${hiddenMetaChip()}</p></div>
    <div class="head-actions">${canAct() ? `<button class="btn btn-primary" data-act="new-case">${icon('plus', 16)} Novo caso</button>` : ''}</div>
  </header>
  <section class="kpis" aria-label="Indicadores do período">
    ${kpi('Abertos', nf(rows.filter(c => c.status === 'aberto').length), 'aguardando triagem', 'inbox')}
    ${kpi('Em análise', nf(rows.filter(c => c.status === 'em análise').length), 'em andamento', 'search')}
    ${kpi('Aguardando cliente', nf(rows.filter(c => c.status === 'aguardando cliente').length), 'pendência externa', 'clock', 'warn')}
    ${kpi('Críticos', nf(rows.filter(c => c.sev === 'crítica').length), 'prioridade máxima', 'alert', 'crit')}
  </section>
  <div class="card">
    ${table([
      { label: 'Caso', render: c => `<strong>${esc(c.id)}</strong><em class="cell-sub">${esc(c.title)}</em>` },
      { label: 'Severidade', render: c => sevBadge(c.sev) },
      { label: 'Status', render: c => statusBadge(c.status) },
      { label: 'Responsável', k: 'owner' },
      { label: 'Alertas', render: c => c.count },
      { label: 'Aberto em', render: c => fmtDT(c.ts) },
      { label: '', w: '150px', render: c => `<div class="row-actions"><button class="btn btn-sm btn-ghost" data-act="go" data-id="investigation">Investigar</button></div>` }
    ], rows, 'Nenhum caso aberto dentro do período selecionado.')}
  </div>`;
}

function renderRules() {
  const f = F();
  const list = tenantAlerts();
  const hitsOf = r => list.filter(a => a.rule === r.name).length;
  let rows = rules;
  if (f.st) rows = rows.filter(r => r.status === f.st);
  if (f.sev) rows = rows.filter(r => r.sev === f.sev);
  if (f.q) rows = rows.filter(r => (r.name + r.mitre + r.vendor + r.id).toLowerCase().includes(f.q.toLowerCase()));
  const active = rules.filter(r => r.status === 'ativa').length;
  return `
  <header class="page-head">
    <div><h1 id="pageTitle">Regras de detecção</h1>
      <p class="sub">${active} ativas · ${rules.length - active} desabilitadas ${periodChip()}</p></div>
    <div class="head-actions">${isAdmin() ? `<button class="btn btn-primary" data-act="new-rule">${icon('plus', 16)} Nova regra</button>` : ''}</div>
  </header>
  <p class="note">${icon('alert', 14)} O pacote importado chega com todas as regras desabilitadas. Habilite apenas o que fizer sentido para o ambiente monitorado.</p>
  <div class="card">
    <div class="filters">
      ${sel('st', 'Status', ['', 'ativa', 'desabilitada'], f.st)}
      ${sel('sev', 'Severidade', ['', 'crítica', 'alta', 'média', 'baixa'], f.sev)}
      ${txt('q', 'Buscar nome, MITRE ou vendor', f.q)}
    </div>
    ${table([
      { label: 'Regra', render: r => `<strong>${esc(r.name)}</strong><em class="cell-sub">${r.id} · ${esc(r.mitre)}</em>` },
      { label: 'Severidade', render: r => sevBadge(r.sev) },
      { label: 'Fonte', render: r => `${esc(r.vendor)}<em class="cell-sub">${esc(r.lic)}</em>` },
      { label: 'Status', render: r => badge(r.status, r.status === 'ativa' ? 'ok' : 'off') },
      { label: 'Acionamentos no período', render: r => nf(hitsOf(r)) },
      { label: '', w: '140px', render: r => `<div class="row-actions">${isAdmin()
          ? `<button class="btn btn-sm btn-secondary" data-act="toggle-rule" data-id="${r.id}">${r.status === 'ativa' ? 'Desabilitar' : 'Habilitar'}</button>`
          : ''}</div>` }
    ], rows, 'Nenhuma regra corresponde aos filtros aplicados.')}
  </div>`;
}

function renderCorrelation() {
  const rows = CORR;
  return `
  <header class="page-head">
    <div><h1 id="pageTitle">Correlação</h1><p class="sub">${rows.filter(r => r.st === 'ativa').length} regras ativas de ${rows.length}</p></div>
  </header>
  <div class="card">
    ${table([
      { label: 'Regra', render: r => `<strong>${esc(r.n)}</strong><em class="cell-sub">${r.id}</em>` },
      { label: 'Janela', k: 'win' },
      { label: 'Condição', k: 'cond' },
      { label: 'Severidade', render: r => sevBadge(r.sev) },
      { label: 'Status', render: r => badge(r.st, r.st === 'ativa' ? 'ok' : 'off') }
    ], rows)}
  </div>`;
}

function renderIntel() {
  return `
  <header class="page-head">
    <div><h1 id="pageTitle">Threat intel</h1><p class="sub">Indicadores monitorados e feeds ativos</p></div>
    <div class="head-actions"><button class="btn btn-ghost" data-act="refresh">${icon('clock', 16)} Atualizar feeds</button></div>
  </header>
  <section class="kpis" aria-label="Indicadores do período">
    ${kpi('Indicadores', nf(IOCs.length), 'em monitoramento', 'radar')}
    ${kpi('Bloqueados', nf(IOCs.filter(i => i.st === 'bloqueado').length), 'aplicados no perímetro', 'shield', 'ok')}
    ${kpi('Feeds ativos', '4', 'ORI, AbuseCH, CISA, VT', 'flow')}
    ${kpi('Confiança alta', nf(IOCs.filter(i => i.conf === 'alta').length), 'indicadores verificados', 'check', 'ok')}
  </section>
  <div class="card">
    ${table([
      { label: 'Indicador', render: i => `<strong>${esc(i.v)}</strong>` },
      { label: 'Tipo', k: 't' },
      { label: 'Fonte', k: 'src' },
      { label: 'Confiança', render: i => badge(i.conf, i.conf === 'alta' ? 'ok' : 'warn', false) },
      { label: 'Última observação', render: i => agoTs(i.ts) },
      { label: 'Status', render: i => badge(i.st, i.st === 'bloqueado' ? 'crit' : 'info') }
    ], IOCs)}
  </div>`;
}

function renderPlaybooks() {
  const list = PLAYBOOKS;
  return `
  <header class="page-head">
    <div><h1 id="pageTitle">Playbooks</h1><p class="sub">Automação de resposta a incidentes</p></div>
  </header>
  <section class="kpis" aria-label="Indicadores do período">
    ${kpi('Ativos', nf(list.filter(p => p.on).length), `de ${list.length} cadastrados`, 'bolt')}
    ${kpi('Execuções hoje', '38', '+12% vs. ontem', 'flow')}
    ${kpi('Taxa de sucesso', '96%', 'últimas 24 h', 'check', 'ok')}
    ${kpi('Tempo médio', '42 s', 'por execução', 'clock')}
  </section>
  <div class="pb-grid">
    ${list.map(p => `<article class="card pb">
      <header class="card-head">
        <div><h2>${esc(p.n)}</h2><p class="sub">${p.id} · ${p.runs} execuções</p></div>
        ${badge(p.on ? 'ativo' : 'pausado', p.on ? 'ok' : 'off')}
      </header>
      <div class="card-body"><p class="pb-d">${esc(p.d)}</p></div>
      <footer class="card-foot">
        ${isAdmin() ? `<button class="btn btn-sm btn-secondary" data-act="toggle-pb" data-id="${p.id}">${p.on ? 'Pausar' : 'Ativar'}</button>` : ''}
        ${canAct() ? `<button class="btn btn-sm btn-primary" data-act="run-pb" data-id="${p.id}">Executar</button>` : ''}
      </footer>
    </article>`).join('')}
  </div>`;
}

function renderSources() {
  return `
  <header class="page-head">
    <div><h1 id="pageTitle">Fontes de log</h1><p class="sub">Conectores, volume e saúde da coleta</p></div>
    <div class="head-actions">${isAdmin() ? `<button class="btn btn-primary" data-act="new-source">${icon('plus', 16)} Nova fonte</button>` : ''}</div>
  </header>
  <section class="kpis" aria-label="Indicadores do período">
    ${kpi('Fontes', nf(sources.length), 'conectores cadastrados', 'server')}
    ${kpi('Operacionais', nf(sources.filter(s => s.st === 'ok').length), 'coletando normalmente', 'check', 'ok')}
    ${kpi('Degradadas', nf(sources.filter(s => s.st === 'degradado').length), 'verificar latência', 'alert', 'warn')}
    ${kpi('Offline', nf(sources.filter(s => s.st === 'offline').length), 'sem eventos recentes', 'alert', 'crit')}
  </section>
  <div class="card">
    ${table([
      { label: 'Fonte', render: s => `<strong>${esc(s.n)}</strong><em class="cell-sub">${esc(s.t)}</em>` },
      { label: 'Eventos/min', render: s => nf(s.eps) },
      { label: 'Último evento', k: 'last' },
      { label: 'Status', render: s => srcBadge(s.st) },
      { label: '', w: '140px', render: s => `<div class="row-actions"><button class="btn btn-sm btn-ghost" data-act="test-src" data-id="${s.n}">Testar</button></div>` }
    ], sources)}
  </div>`;
}

function renderIngestion() {
  const list = tenantAlerts();
  const s = series(list, RANGE.from, RANGE.to);
  const vals = s.values.map(v => v * 12);
  const hasData = list.length > 0;
  return `
  <header class="page-head">
    <div><h1 id="pageTitle">Ingestão</h1><p class="sub">Pipelines de dados em tempo real ${periodChip()}</p></div>
  </header>
  <div class="grid-2">
    <article class="card">
      <header class="card-head"><div><h2>Volume no período</h2><p class="sub">Eventos normalizados (milhares) · agrupado por ${esc(s.unit)}</p></div></header>
      <div class="card-body">${hasData ? lineChart(vals, { labels: s.labels, color: '#25c163' }) : emptyState('Sem volume no período', 'Nenhum evento normalizado dentro da janela selecionada.')}</div>
    </article>
    <article class="card">
      <header class="card-head"><div><h2>Situação dos pipelines</h2><p class="sub">${PIPES.filter(p => p.st === 'ok').length} de ${PIPES.length} operacionais</p></div></header>
      <div class="card-body" style="display:flex;flex-direction:column;gap:10px">
        ${PIPES.map(p => `<div style="display:flex;align-items:center;gap:12px;justify-content:space-between;padding:10px 12px;border:1px solid var(--line-2);border-radius:10px;background:var(--surface-2)">
          <div><strong style="font-size:14px">${esc(p.n)}</strong><em class="cell-sub">${esc(p.s)}</em></div>
          <div style="display:flex;align-items:center;gap:10px"><span class="sub">${esc(p.m)}</span>${badge(p.st === 'ok' ? 'ok' : 'erro', p.st === 'ok' ? 'ok' : 'crit', false)}</div>
        </div>`).join('')}
      </div>
    </article>
  </div>
  <div class="error-state" role="status">
    ${icon('alert', 24)}
    <strong>Pipeline "Arquivamento frio" falhou há 12 minutos</strong>
    <p>Não foi possível enviar o lote das 03:10 para o destino externo. Os eventos permanecem no buffer e serão reprocessados automaticamente.</p>
    <button class="btn btn-secondary btn-sm" data-act="retry-pipe">Tentar novamente</button>
  </div>`;
}

function renderAssets() {
  return `
  <header class="page-head">
    <div><h1 id="pageTitle">Ativos</h1><p class="sub">Inventário monitorado</p></div>
  </header>
  <section class="kpis" aria-label="Indicadores do período">
    ${kpi('Ativos', nf(assets.length), 'no inventário', 'layers')}
    ${kpi('Com agente', nf(assets.filter(a => a.ag === 'agente ativo').length), 'coletando telemetria', 'check', 'ok')}
    ${kpi('Sem agente', nf(assets.filter(a => a.ag !== 'agente ativo').length), 'cobertura parcial', 'alert', 'warn')}
    ${kpi('Criticidade alta', nf(assets.filter(a => a.crit === 'alta').length), 'prioridade de proteção', 'shield', 'crit')}
  </section>
  <div class="card">
    ${table([
      { label: 'Ativo', render: a => `<strong>${esc(a.n)}</strong><em class="cell-sub">${esc(a.t)}</em>` },
      { label: 'Sistema', k: 'os' },
      { label: 'Agente', render: a => badge(a.ag, a.ag === 'agente ativo' ? 'ok' : 'warn', false) },
      { label: 'Criticidade', render: a => sevBadge(a.crit === 'alta' ? 'alta' : a.crit === 'média' ? 'média' : 'baixa') },
      { label: 'Último evento', k: 'last' }
    ], assets)}
  </div>`;
}

function renderCanonical() {
  return `
  <header class="page-head">
    <div><h1 id="pageTitle">Modelo canônico</h1><p class="sub">Campos padronizados do ORI SIEM</p></div>
  </header>
  <p class="note">${icon('alert', 14)} Todo evento normalizado precisa dos campos obrigatórios abaixo. Mapeamentos são aplicados por conector antes da detecção.</p>
  <div class="card">
    ${table([
      { label: 'Campo', render: c => `<strong>${esc(c.f)}</strong>` },
      { label: 'Tipo', k: 't' },
      { label: 'Origem', k: 'o' },
      { label: 'Obrigatório', render: c => badge(c.r, c.r === 'sim' ? 'ok' : 'off', false) }
    ], CANON)}
  </div>`;
}

function renderRetention() {
  const items = RETENTION.map(r => ({ k: r.i.replace('ori-', '').replace('-*', ''), v: r.g }));
  return `
  <header class="page-head">
    <div><h1 id="pageTitle">Retenção e índices</h1><p class="sub">Políticas de armazenamento e uso do cluster</p></div>
  </header>
  <div class="grid-2">
    <article class="card">
      <header class="card-head"><div><h2>Uso por índice</h2><p class="sub">Gigabytes armazenados</p></div></header>
      <div class="card-body">${barChart(items, { labelW: 130 })}</div>
    </article>
    <article class="card">
      <header class="card-head"><div><h2>Cluster</h2><p class="sub">2,4 TB de 3 TB utilizados</p></div></header>
      <div class="card-body" style="display:flex;flex-direction:column;gap:14px">
        <div class="hcard"><strong>78% de uso</strong><span>capacidade total do cluster</span><div class="bar"><i style="width:78%;background:var(--amber)"></i></div></div>
        <div class="hcard"><strong>Índice mais antigo</strong><span>ori-events-* · 30 dias</span></div>
        <div class="hcard"><strong>Fila de descarte</strong><span>ori-dlq-* · 21 GB · atenção</span></div>
      </div>
    </article>
  </div>
  <div class="card">
    ${table([
      { label: 'Índice', render: r => `<strong>${esc(r.i)}</strong>` },
      { label: 'Retenção', k: 'd' },
      { label: 'Tamanho', render: r => `${nf(r.g)} GB` },
      { label: 'Status', render: r => badge(r.st, r.st === 'ok' ? 'ok' : 'warn', false) }
    ], RETENTION)}
  </div>`;
}

function renderUsers() {
  const dom = t => t.id === 'norte' ? 'norteenergia' : t.id === 'porto' ? 'portoazul' : 'meridiansaude';
  const rows = users.filter(u => TENANTS.some(t => u.e.includes(dom(t))));
  return `
  <header class="page-head">
    <div><h1 id="pageTitle">Usuários e papéis</h1><p class="sub">Acessos, papéis e ambientes por cliente</p></div>
    <div class="head-actions">${isAdmin() ? `<button class="btn btn-primary" data-act="new-user">${icon('plus', 16)} Convidar usuário</button>` : ''}</div>
  </header>
  <div class="grid-3">
    ${TENANTS.map(t => `<article class="card"><header class="card-head"><div><h2>${esc(tenantName(t))}</h2><p class="sub">${tenantIsDesignated(t) ? 'cliente · multi-tenant' : 'tenant sem designação'}</p></div>${tenantIsDesignated(t) ? badge('isolado', 'info', false) : badge('metadados ocultos', 'off', false)}</header>
      <div class="card-body"><dl class="kv"><dt>Usuários</dt><dd>${tenantIsDesignated(t) ? users.filter(u => u.e.includes(dom(t))).length : 'oculto'}</dd>
      <dt>Ambientes</dt><dd>${tenantIsDesignated(t) ? 'produção, homologação' : 'oculto'}</dd><dt>Papéis</dt><dd>${tenantIsDesignated(t) ? 'Administrador, Analista SOC, Leitor' : 'oculto'}</dd></dl></div></article>`).join('')}
  </div>
  <div class="card">
    ${table([
      { label: 'Usuário', render: u => `<strong>${esc(u.n)}</strong><em class="cell-sub">${esc(u.e)}</em>` },
      { label: 'Papel', k: 'r' },
      { label: 'Ambiente', render: u => badge(u.env, u.env === 'produção' ? 'info' : 'low', false) },
      { label: 'Último acesso', k: 'last' },
      { label: 'Status', render: u => badge(u.st, u.st === 'ativo' ? 'ok' : 'warn') }
    ], rows)}
  </div>`;
}

function renderAudit() {
  const f = F();
  let rows = audit.filter(r => inRange(r.ts));
  const base = rows.length;
  if (f.q) rows = rows.filter(r => (r.user + r.act + r.res).toLowerCase().includes(f.q.toLowerCase()));
  return `
  <header class="page-head">
    <div><h1 id="pageTitle">Auditoria</h1><p class="sub">${rows.length} de ${base} registros no período ${periodChip()} ${breakGlassChip()}</p></div>
    <div class="head-actions"><button class="btn btn-ghost" data-act="export-audit">${icon('arrow', 16)} Exportar</button></div>
  </header>
  <div class="card">
    <div class="filters">${txt('q', 'Buscar usuário, ação ou recurso', f.q)}</div>
    ${table([
      { label: 'Quando', render: r => fmtDT(r.ts) },
      { label: 'Usuário', render: r => `<strong>${esc(r.user)}</strong>` },
      { label: 'Ação', k: 'act' },
      { label: 'Recurso', k: 'res' },
      { label: 'IP', k: 'ip' },
      { label: 'Resultado', render: r => badge(r.ok, r.ok === 'ok' ? 'ok' : 'crit', false) }
    ], rows.slice(0, 60), 'Nenhum registro de auditoria dentro do período selecionado.')}
  </div>`;
}

function renderSystem() {
  const bg = currentBreakGlass();
  return `
  <header class="page-head">
    <div><h1 id="pageTitle">Sistema</h1><p class="sub">Saúde dos serviços e configuração do console</p></div>
  </header>
  <div class="grid-3">
    ${HEALTH.map(h => `<article class="card"><header class="card-head"><div><h2>${esc(h[0])}</h2><p class="sub">${esc(h[3])}</p></div>${badge(h[1] === 'ok' ? 'ok' : 'atenção', h[1] === 'ok' ? 'ok' : 'warn')}</header>
      <div class="card-body"><div class="hcard" style="border:0;background:transparent;padding:0"><strong>${esc(h[2])}</strong><span>${h[1] === 'ok' ? 'sem incidentes' : 'monitorar de perto'}</span></div></div></article>`).join('')}
  </div>
  <div class="card" style="margin-bottom:var(--s4)">
    <header class="card-head"><div><h2>Contexto de acesso</h2><p class="sub">${esc(contextKey())}</p></div>
      ${bg ? badge('break-glass ativo', 'warn') : badge('acesso padrão', 'off')}</header>
    <div class="card-body" style="display:flex;flex-direction:column;gap:12px">
      <dl class="kv">
        <dt>Contexto</dt><dd>${esc(contextKey())}</dd>
        <dt>Papel atual</dt><dd>${esc(ROLES[state.role].name)}</dd>
        <dt>Acesso ao tenant</dt><dd>${roleCanAccessTenant(currentRole(), curTenant()) ? 'permitido' : 'negado (fail-closed)'}</dd>
        <dt>Break-glass</dt><dd>${bg ? esc(bg.reason || 'habilitado para este contexto') : 'inativo'}</dd>
      </dl>
      ${isAdmin() ? `<div style="display:flex;gap:8px;flex-wrap:wrap">
        <button class="btn btn-secondary btn-sm" data-act="bg-on">Ativar break-glass neste contexto</button>
        <button class="btn btn-ghost btn-sm" data-act="bg-off">Encerrar break-glass</button>
      </div>` : ''}
    </div>
  </div>
  <div class="card">
    <header class="card-head"><div><h2>Configuração do console</h2><p class="sub">Preferências aplicadas a este ambiente</p></div></header>
    <div class="card-body" style="display:flex;flex-direction:column;gap:12px">
      ${[['Alertas críticos exigem aprovação para encerramento', true], ['Regras importadas iniciam desabilitadas', true], ['Retenção mínima de auditoria de 365 dias', true], ['Exportação automática de relatórios semanais', false]]
        .map((c, i) => `<div style="display:flex;align-items:center;justify-content:space-between;gap:16px;padding:10px 12px;border:1px solid var(--line-2);border-radius:10px;background:var(--surface-2)">
          <span style="font-size:14px;color:var(--tx-2)">${esc(c[0])}</span>
          <button class="switch" role="switch" aria-checked="${c[1]}" aria-label="${esc(c[0])}" data-act="toggle-cfg" data-id="${i}"></button>
        </div>`).join('')}
    </div>
  </div>`;
}

/* ---------------- definição das 16 telas ---------------- */
const SCREENS = [
  { id: 'overview', g: 'Plataforma', t: 'Visão geral', i: 'grid', d: 'Panorama operacional', r: renderOverview },
  { id: 'alerts', g: 'Detecção e Hunting', t: 'Alertas', i: 'bell', d: 'Fila de alertas', r: renderAlerts },
  { id: 'investigation', g: 'Detecção e Hunting', t: 'Investigação', i: 'search', d: 'Linha do tempo do incidente', r: renderInvestigation },
  { id: 'cases', g: 'Resposta e Automação', t: 'Casos', i: 'shield', d: 'Gestão de casos', r: renderCases },
  { id: 'rules', g: 'Detecção e Hunting', t: 'Regras de detecção', i: 'list', d: 'Regras e técnicas MITRE', r: renderRules },
  { id: 'correlation', g: 'Detecção e Hunting', t: 'Correlação', i: 'branch', d: 'Regras de correlação', r: renderCorrelation },
  { id: 'intel', g: 'Inteligência (CTI)', t: 'Threat intel', i: 'radar', d: 'Indicadores e feeds', r: renderIntel },
  { id: 'playbooks', g: 'Resposta e Automação', t: 'Playbooks', i: 'bolt', d: 'Automação de resposta', r: renderPlaybooks },
  { id: 'sources', g: 'Coleta e Dados', t: 'Fontes de log', i: 'server', d: 'Conectores e saúde', r: renderSources },
  { id: 'ingestion', g: 'Coleta e Dados', t: 'Ingestão', i: 'flow', d: 'Pipelines e volume', r: renderIngestion },
  { id: 'assets', g: 'Coleta e Dados', t: 'Ativos', i: 'layers', d: 'Inventário', r: renderAssets },
  { id: 'canonical', g: 'Coleta e Dados', t: 'Modelo canônico', i: 'db', d: 'Campos e mapeamento', r: renderCanonical },
  { id: 'retention', g: 'Coleta e Dados', t: 'Retenção e índices', i: 'clock', d: 'Políticas de armazenamento', r: renderRetention },
  { id: 'users', g: 'Governança, Risco e Conformidade', t: 'Usuários e papéis', i: 'users', d: 'Acessos, papéis e ambientes', r: renderUsers },
  { id: 'audit', g: 'Governança, Risco e Conformidade', t: 'Auditoria', i: 'book', d: 'Trilha de auditoria', r: renderAudit },
  { id: 'system', g: 'Plataforma', t: 'Sistema', i: 'gear', d: 'Saúde e configuração', r: renderSystem }
];
const GROUPS = ['Plataforma', 'Coleta e Dados', 'Detecção e Hunting', 'Inteligência (CTI)', 'Vulnerabilidades', 'Resposta e Automação', 'Governança, Risco e Conformidade', 'Experiência e Relatórios'];

/* ---------------- navegação ---------------- */
function renderNav() {
  $('#nav').innerHTML = GROUPS.filter(g => SCREENS.some(s => s.g === g)).map(g => `<div class="nav-group">
    <p class="nav-title">${esc(g)}</p>
    ${SCREENS.filter(s => s.g === g).map(s => `<a class="nav-item" href="#/${s.id}" data-nav-id="${s.id}" aria-label="${esc(s.t)}" title="${esc(s.t)}">${icon(s.i)}<span>${esc(s.t)}</span></a>`).join('')}
  </div>`).join('');
  markNav();
}
function markNav() {
  $$('.nav-item').forEach(a => {
    if (a.dataset.navId === state.route) a.setAttribute('aria-current', 'page');
    else a.removeAttribute('aria-current');
  });
}

function renderScreen(instant = false) {
  const s = SCREENS.find(x => x.id === state.route) || SCREENS[0];
  state.route = s.id;
  refreshRange();
  $('#crumbs').innerHTML = `<a href="#/overview">ORI SIEM</a><span class="sep">/</span><span>${esc(s.g)}</span><span class="sep">/</span><strong>${esc(s.t)}</strong>`;
  document.title = `${s.t} · ORI SIEM`;
  markNav();
  const main = $('#main');
  main.setAttribute('aria-labelledby', 'pageTitle');
  const paintNow = () => { main.removeAttribute('aria-busy'); main.innerHTML = s.r(); window.scrollTo(0, 0); };
  if (instant) return paintNow();
  main.setAttribute('aria-busy', 'true');
  main.innerHTML = skeleton();
  clearTimeout(renderScreen._t);
  renderScreen._t = setTimeout(paintNow, 160);
}
function paint() {
  const s = SCREENS.find(x => x.id === state.route) || SCREENS[0];
  $('#main').innerHTML = s.r();
}
function go(id) {
  if (!SCREENS.some(s => s.id === id)) id = 'overview';
  if (location.hash === '#/' + id) renderScreen();
  else location.hash = '#/' + id;
}

/* ---------------- painel do seletor de período ---------------- */
function openTimePanel() {
  const p = $('#timePanel');
  p.hidden = false;
  $('#timeBtn').setAttribute('aria-expanded', 'true');
  renderTimePanel();
  const first = p.querySelector('.tp-q');
  if (first) first.focus();
}
function closeTimePanel() {
  const p = $('#timePanel');
  if (!p) return;
  p.hidden = true;
  $('#timeBtn').setAttribute('aria-expanded', 'false');
}
function renderTimePanel() {
  const p = $('#timePanel');
  const cur = resolveRange();
  p.innerHTML = `
  <div class="tp-grid">
    <div class="tp-quick" role="listbox" aria-label="Faixas rápidas">
      <p class="nav-title" style="padding:6px 10px 4px">Faixas rápidas</p>
      ${QUICK.map(q => `<button class="tp-q" role="option"
          aria-selected="${timeSel.type === 'quick' && timeSel.id === q.id}"
          data-act="tp-quick" data-id="${q.id}">
          ${icon('clock', 14)}<span>${esc(q.label)}</span><span class="chk">${icon('check', 14)}</span>
        </button>`).join('')}
    </div>
    <div class="tp-custom">
      <div class="tp-tabs" role="tablist" aria-label="Período personalizado">
        <button class="tp-tab" role="tab" aria-selected="${tpTab === 'absolute'}" data-act="tp-tab" data-id="absolute">Absoluto</button>
        <button class="tp-tab" role="tab" aria-selected="${tpTab === 'relative'}" data-act="tp-tab" data-id="relative">Relativo</button>
      </div>
      <div class="tp-body" id="tpBody"></div>
    </div>
  </div>
  <div class="tp-foot">
    <span class="now">${icon('calendar', 14)}<span>Período atual: <strong>${esc(cur.label)}</strong></span></span>
    <button class="btn btn-ghost btn-sm" data-act="tp-close">Fechar</button>
  </div>`;
  renderTpBody();
}
function renderTpBody() {
  const body = $('#tpBody');
  if (!body) return;
  if (tpTab === 'absolute') {
    const cur = resolveRange();
    const f = timeSel.type === 'absolute' ? timeSel.from : cur.from;
    const t = timeSel.type === 'absolute' ? timeSel.to : cur.to;
    body.innerHTML = `
      <div class="tp-row">
        <label class="field grow"><span class="lbl">Início</span>
          <input class="input" type="datetime-local" id="tpFrom" aria-describedby="tpErr" value="${toLocalInput(f)}"></label>
        <label class="field grow"><span class="lbl">Fim</span>
          <input class="input" type="datetime-local" id="tpTo" aria-describedby="tpErr" value="${toLocalInput(t)}"></label>
      </div>
      <p class="tp-err" id="tpErr" role="alert"></p>
      <div><button class="btn btn-primary btn-sm" data-act="tp-apply-abs">Aplicar período</button></div>`;
  } else {
    const n = timeSel.type === 'relative' ? timeSel.n : 30;
    const u = timeSel.type === 'relative' ? timeSel.unit : 'm';
    body.innerHTML = `
      <div class="tp-row">
        <label class="field grow"><span class="lbl">Últimos</span>
          <input class="input" type="number" min="1" step="1" id="tpN" aria-describedby="tpErr" value="${n}"></label>
        <label class="field grow"><span class="lbl">Unidade</span>
          <select class="select" id="tpUnit" aria-describedby="tpErr">
            <option value="m"${u === 'm' ? ' selected' : ''}>minutos</option>
            <option value="h"${u === 'h' ? ' selected' : ''}>horas</option>
            <option value="d"${u === 'd' ? ' selected' : ''}>dias</option>
          </select></label>
      </div>
      <p class="sub" style="font-size:12px">O período termina em "agora" e é recalculado a cada nova consulta.</p>
      <p class="tp-err" id="tpErr" role="alert"></p>
      <div><button class="btn btn-primary btn-sm" data-act="tp-apply-rel">Aplicar período</button></div>`;
  }
}
function tpApplyAbs() {
  const err = $('#tpErr');
  const fv = $('#tpFrom').value, tv = $('#tpTo').value;
  if (!fv || !tv) { err.textContent = 'Informe data e hora de início e fim.'; return; }
  const from = new Date(fv).getTime(), to = new Date(tv).getTime();
  if (isNaN(from) || isNaN(to)) { err.textContent = 'Data inválida. Verifique os campos.'; return; }
  if (from >= to) { err.textContent = 'O início deve ser anterior ao fim.'; return; }
  timeSel = { type: 'absolute', from, to };
  closeTimePanel();
  refreshRange();
  toast('Período aplicado: ' + RANGE.label);
  renderScreen(true);
}
function tpApplyRel() {
  const err = $('#tpErr');
  const n = parseInt($('#tpN').value, 10);
  const unit = $('#tpUnit').value;
  if (!Number.isFinite(n) || n < 1) { err.textContent = 'Informe um valor inteiro maior que zero.'; return; }
  if (n > 3650) { err.textContent = 'Valor máximo: 3650.'; return; }
  timeSel = { type: 'relative', n, unit };
  closeTimePanel();
  refreshRange();
  toast('Período aplicado: ' + RANGE.label);
  renderScreen(true);
}
function tpQuick(id) {
  timeSel = { type: 'quick', id };
  closeTimePanel();
  refreshRange();
  toast('Período aplicado: ' + RANGE.label);
  renderScreen(true);
}

/* ---------------- inert / foco para drawer e modal ---------------- */
function syncInert(on){
  const app = document.getElementById('app');
  if (!app) return;
  if (on) {
    app.setAttribute('inert', '');
    app.setAttribute('aria-hidden', 'true');
  } else {
    app.removeAttribute('inert');
    app.removeAttribute('aria-hidden');
  }
}
function updateInert(){
  const dr = $('#drawerRoot');
  const md = $('#modalRoot');
  const open = !!(dr && dr.innerHTML) || !!(md && md.innerHTML);
  syncInert(open);
}

/* ---------------- drawer / modal / toast ---------------- */
let pendingOk = null;

function openAlert(id) {
  const a = alerts.find(x => x.id === id);
  if (!a) return;
  const ownerTenant = TENANTS.find(t => t.id === a.tenant);
  $('#drawerRoot').innerHTML = `<button class="scrim" data-act="close-drawer" aria-label="Fechar detalhes"></button>
  <aside class="drawer" role="dialog" aria-modal="true" aria-labelledby="drwTitle">
    <header class="drawer-head">
      <div><p class="eyebrow">${esc(a.id)}</p><h2 id="drwTitle">${esc(a.rule)}</h2></div>
      <button class="icon-btn" data-act="close-drawer" aria-label="Fechar">${icon('close')}</button>
    </header>
    <div class="drawer-body">
      <div style="display:flex;gap:8px;flex-wrap:wrap">${sevBadge(a.sev)}${statusBadge(a.status)}${badge(a.mitre, 'info', false)}</div>
      <dl class="kv">
        <dt>Quando</dt><dd>${fmtDT(a.ts)} <em class="cell-sub" style="display:inline">(${agoTs(a.ts)})</em></dd>
        <dt>Origem</dt><dd>${esc(a.src)}</dd>
        <dt>Ativo</dt><dd>${esc(a.asset)}</dd>
        <dt>Cliente</dt><dd>${esc(tenantName(ownerTenant))}</dd>
        <dt>Ambiente</dt><dd>${esc(a.env)}</dd>
        <dt>Técnica MITRE</dt><dd>${esc(a.mitre)}</dd>
      </dl>
      <div>
        <p class="lbl" style="margin-bottom:8px">Ações sugeridas</p>
        <div style="display:flex;flex-direction:column;gap:8px">
          <button class="btn btn-secondary" data-act="run-pb" data-id="PB-21">Isolar ativo</button>
          <button class="btn btn-secondary" data-act="run-pb" data-id="PB-22">Bloquear IOC</button>
        </div>
      </div>
    </div>
    <footer class="drawer-foot">
      <button class="btn btn-ghost" data-act="close-drawer">Fechar</button>
      ${canAct() ? `<button class="btn btn-primary" data-act="ack" data-id="${a.id}">Reconhecer</button>` : ''}
    </footer>
  </aside>`;
  document.body.classList.add('no-scroll');
  const f = $('#drawerRoot .drawer button');
  if (f) f.focus();
  updateInert();
}
function closeDrawer() {
  $('#drawerRoot').innerHTML = '';
  document.body.classList.remove('no-scroll');
  updateInert();
}

function confirmBox(title, text, label, tone, fn) {
  pendingOk = fn;
  $('#modalRoot').innerHTML = `<button class="scrim" data-act="modal-cancel" aria-label="Cancelar"></button>
  <div class="modal" role="alertdialog" aria-modal="true" aria-labelledby="mTitle">
    <h3 id="mTitle">${esc(title)}</h3><p>${esc(text)}</p>
    <div class="modal-foot">
      <button class="btn btn-ghost" data-act="modal-cancel">Cancelar</button>
      <button class="btn ${tone === 'danger' ? 'btn-danger' : 'btn-primary'}" data-act="modal-ok">${esc(label)}</button>
    </div>
  </div>`;
  const f = $('#modalRoot .modal-foot button:last-child');
  if (f) f.focus();
  updateInert();
}

function openCloud() {
  $('#modalRoot').innerHTML = `<button class="scrim" data-act="modal-cancel" aria-label="Fechar"></button>
  <div class="modal" role="dialog" aria-modal="true" aria-labelledby="cTitle">
    <h3 id="cTitle">ORI Cloud</h3>
    <p>Atalhos de sincronização e backup deste ambiente.</p>
    <div style="display:flex;flex-direction:column;gap:8px">
      <button class="btn btn-secondary" data-act="cloud-item">Sincronizar pacote de regras</button>
      <button class="btn btn-secondary" data-act="cloud-item">Backup da configuração</button>
      <button class="btn btn-secondary" data-act="cloud-item">Exportar relatório do dia</button>
    </div>
    <div class="modal-foot"><button class="btn btn-ghost" data-act="modal-cancel">Fechar</button></div>
  </div>`;
  updateInert();
}

function toast(msg, tone = 'ok') {
  const el = document.createElement('div');
  el.className = 'toast ' + tone;
  el.innerHTML = `${icon(tone === 'danger' ? 'alert' : 'check', 16)}<span>${esc(msg)}</span>`;
  $('#toastRoot').append(el);
  setTimeout(() => { el.classList.add('out'); setTimeout(() => el.remove(), 240); }, 3200);
}

/* ---------------- ações ---------------- */
function ackAlert(id) {
  const a = alerts.find(x => x.id === id);
  if (!a) return;
  a.status = 'em análise';
  toast(`Alerta ${id} reconhecido`);
  closeDrawer();
  paint();
}
function toggleRule(id) {
  const r = rules.find(x => x.id === id);
  if (!r) return;
  r.status = r.status === 'ativa' ? 'desabilitada' : 'ativa';
  toast(`Regra ${r.id} ${r.status === 'ativa' ? 'habilitada' : 'desabilitada'}`);
  paint();
}
function togglePb(id) {
  const p = PLAYBOOKS.find(x => x.id === id);
  if (!p) return;
  p.on = !p.on;
  toast(`Playbook ${p.id} ${p.on ? 'ativado' : 'pausado'}`);
  paint();
}

/* (2) Troca de tenant: valida id, papel e break-glass; (4) limpa a seleção. */
function switchTenant(rawId) {
  const target = resolveTenantId(rawId);
  if (!target.ok) return { ok:false, reason:target.reason };

  if (!roleCanAccessTenant(currentRole(), target.id) && !currentBreakGlass()) {
    return { ok:false, reason:`Acesso negado: papel ${ROLES[state.role].name} não tem acesso ao tenant de destino` };
  }

  const idx = TENANTS.findIndex(t => t.id === target.id);
  if (idx < 0) return { ok:false, reason:'Fail-closed: id desconhecido' };

  state.tenant = idx;
  state.selected.clear();     /* seleção limpa na troca de tenant */
  return { ok:true, id:target.id };
}

/* ---------------- busca global ---------------- */
function bindSearch() {
  const input = $('#globalSearch'), box = $('#searchResults');
  input.addEventListener('input', () => {
    const q = input.value.trim().toLowerCase();
    if (!q) { box.hidden = true; input.setAttribute('aria-expanded', 'false'); return; }
    const res = [];
    SCREENS.forEach(s => {
      if ((s.t + ' ' + s.g + ' ' + s.d).toLowerCase().includes(q)) res.push({ t: s.t, k: 'Tela', act: 'go', id: s.id, ic: s.i });
    });
    tenantAlerts().filter(a => a.rule.toLowerCase().includes(q) || a.id.toLowerCase().includes(q)).slice(0, 4)
      .forEach(a => res.push({ t: a.rule, k: `Alerta ${a.id}`, act: 'alert', id: a.id, ic: 'bell' }));
    rules.filter(r => r.name.toLowerCase().includes(q)).slice(0, 3)
      .forEach(r => res.push({ t: r.name, k: `Regra ${r.id}`, act: 'go', id: 'rules', ic: 'list' }));
    box.hidden = false;
    input.setAttribute('aria-expanded', 'true');
    box.innerHTML = res.length
      ? res.slice(0, 8).map(r => `<button class="sr-item" role="option" data-act="${r.act}" data-id="${esc(r.id)}">${icon(r.ic, 16)}<span><strong>${esc(r.t)}</strong><em>${esc(r.k)}</em></span></button>`).join('')
      : `<p class="sr-empty">Nenhum resultado para "${esc(input.value)}".</p>`;
  });
  input.addEventListener('keydown', e => {
    if (e.key === 'Escape') { input.value = ''; box.hidden = true; input.blur(); }
    if (e.key === 'Enter') { const first = box.querySelector('.sr-item'); if (first) first.click(); }
  });
  document.addEventListener('click', e => {
    if (!e.target.closest('.search')) { box.hidden = true; input.setAttribute('aria-expanded', 'false'); }
  });
}

/* ---------------- eventos globais ---------------- */
function bindGlobal() {
  document.addEventListener('click', e => {
    const el = e.target.closest('[data-act]');
    if (!el) return;
    const act = el.dataset.act, id = el.dataset.id;
    switch (act) {
      case 'go': go(id); break;
      case 'alert': openAlert(id); break;
      case 'alerts-shortcut': go('alerts'); break;
      case 'close-drawer': closeDrawer(); break;
      case 'ack': ackAlert(id); break;
      case 'refresh': buildData(); refreshRange(); toast('Dados atualizados'); renderScreen(true); break;
      case 'new-case':
        confirmBox('Abrir novo caso', 'Um caso em branco será criado e atribuído a você.', 'Criar caso', 'primary', () => toast('Caso criado com sucesso'));
        break;
      case 'new-rule': confirmBox('Nova regra de detecção', 'A regra será criada desabilitada, conforme a política do pacote.', 'Criar regra', 'primary', () => toast('Regra criada (desabilitada)')); break;
      case 'new-source': confirmBox('Nova fonte de log', 'O conector será criado em modo de teste.', 'Criar fonte', 'primary', () => toast('Fonte criada em modo de teste')); break;
      case 'new-user': confirmBox('Convidar usuário', 'O convite será enviado por e-mail e expira em 72 horas.', 'Enviar convite', 'primary', () => toast('Convite enviado')); break;
      case 'toggle-rule': toggleRule(id); break;
      case 'toggle-pb': togglePb(id); break;
      case 'run-pb': confirmBox('Executar playbook', 'A automação será enfileirada e pode alterar o estado de ativos.', 'Executar', 'primary', () => toast('Playbook enfileirado')); break;
      case 'close-case': confirmBox('Encerrar caso', 'O caso será fechado e a trilha de auditoria registrará a ação.', 'Encerrar caso', 'danger', () => toast('Caso encerrado')); break;
      case 'escalate': toast('Caso escalonado para o plantão'); break;
      case 'test-src': toast('Conexão testada com sucesso'); break;
      case 'retry-pipe': toast('Reprocessamento solicitado'); break;
      case 'export-audit': toast('Exportação da trilha iniciada'); break;
      case 'cloud': openCloud(); break;
      case 'cloud-item': $('#modalRoot').innerHTML = ''; updateInert(); toast('Ação Cloud enfileirada'); break;
      case 'toggle-cfg': {
        const on = el.getAttribute('aria-checked') === 'true';
        el.setAttribute('aria-checked', String(!on));
        toast(!on ? 'Configuração ativada' : 'Configuração desativada');
        break;
      }
      case 'modal-ok': { const fn = pendingOk; pendingOk = null; $('#modalRoot').innerHTML = ''; updateInert(); if (fn) fn(); break; }
      case 'modal-cancel': pendingOk = null; $('#modalRoot').innerHTML = ''; updateInert(); break;
      case 'nav-toggle': {
        const app = $('#app');
        const collapsed = app.dataset.nav === 'collapsed';
        app.dataset.nav = collapsed ? 'expanded' : 'collapsed';
        $('#navToggle').setAttribute('aria-expanded', String(collapsed));
        break;
      }
      case 'menu-open': $('#app').dataset.mobile = 'open'; $('#scrim').hidden = false; break;
      case 'menu-close': $('#app').dataset.mobile = 'closed'; $('#scrim').hidden = true; break;

      case 'tp-open': {
        const p = $('#timePanel');
        if (p.hidden) openTimePanel(); else closeTimePanel();
        break;
      }
      case 'tp-close': closeTimePanel(); $('#timeBtn').focus(); break;
      case 'tp-quick': tpQuick(id); break;
      case 'tp-tab': tpTab = id; renderTimePanel(); break;
      case 'tp-apply-abs': tpApplyAbs(); break;
      case 'tp-apply-rel': tpApplyRel(); break;

      /* break-glass por contexto (tenant + ambiente) */
      case 'bg-on': {
        if (!isAdmin()) { toast('Apenas Administrador pode ativar break-glass', 'danger'); break; }
        setBreakGlass(contextKey(), { enabled:true, reason:'Suporte emergencial aprovado para este contexto', by: currentRole(), at: Date.now() });
        toast(`Break-glass ativo em ${contextKey()}`);
        renderScreen(true);
        break;
      }
      case 'bg-off': {
        if (!isAdmin()) { toast('Apenas Administrador pode encerrar break-glass', 'danger'); break; }
        setBreakGlass(contextKey(), null);
        toast(`Break-glass encerrado em ${contextKey()}`);
        renderScreen(true);
        break;
      }
    }
  });

  document.addEventListener('click', e => {
    const p = $('#timePanel');
    if (p && !p.hidden && !e.target.closest('.time-wrap')) closeTimePanel();
  });

  $('#main').addEventListener('change', e => {
    const f = e.target.closest('[data-flt]');
    if (!f) return;
    F()[f.dataset.flt] = f.value;
    paint();
  });
  let t;
  $('#main').addEventListener('input', e => {
    const f = e.target.closest('input[data-flt]');
    if (!f) return;
    clearTimeout(t);
    t = setTimeout(() => { F()[f.dataset.flt] = f.value; paint(); }, 180);
  });

  document.addEventListener('keydown', e => {
    if (e.key === '/' && !/input|textarea|select/i.test(document.activeElement.tagName)) {
      e.preventDefault(); $('#globalSearch').focus();
    }
    if (e.key === 'Escape') {
      const p = $('#timePanel');
      if (p && !p.hidden) { closeTimePanel(); $('#timeBtn').focus(); return; }
      if ($('#modalRoot').innerHTML) { pendingOk = null; $('#modalRoot').innerHTML = ''; updateInert(); return; }
      if ($('#drawerRoot').innerHTML) { closeDrawer(); return; }
      if ($('#app').dataset.mobile === 'open') { $('#app').dataset.mobile = 'closed'; $('#scrim').hidden = true; }
    }
  });

  /* contexto (tenant fail-closed, ambiente, papel) */
  const st = $('#selTenant'), se = $('#selEnv'), sr = $('#selRole');
  st.innerHTML = TENANTS.map(t => `<option value="${t.id}">${esc(tenantName(t))}</option>`).join('');
  se.innerHTML = ENVS.map((t, i) => `<option value="${i}">${esc(t)}</option>`).join('');
  sr.innerHTML = ROLES.map((t, i) => `<option value="${i}">${esc(t.name)}</option>`).join('');
  st.value = curTenant();

  st.addEventListener('change', () => {
    const res = switchTenant(st.value);
    if (!res.ok) {
      st.value = curTenant();
      toast(res.reason, 'danger');
      return;
    }
    renderScreen(true);
    toast(`Cliente: ${tenantLabel()}`);
  });
  se.addEventListener('change', () => { state.env = +se.value; renderScreen(true); toast(`Ambiente: ${ENVS[state.env]}`); });
  sr.addEventListener('change', () => {
    state.role = +sr.value;
    if (!roleCanAccessTenant(currentRole(), curTenant()) && !currentBreakGlass()) {
      const fallback = ROLE_TENANTS[currentRole()] && ROLE_TENANTS[currentRole()][0];
      if (fallback) { state.tenant = TENANTS.findIndex(t => t.id === fallback); state.selected.clear(); st.value = curTenant(); }
      toast('Papel sem acesso ao tenant atual: contexto ajustado (fail-closed)', 'danger');
    }
    renderScreen(true);
    toast(`Papel: ${ROLES[state.role].name}`);
  });
}

/* ---------------- inicialização ---------------- */
function init() {
  buildData();

  /* tenant via URL (?tenant=id) com fail-closed e checagem de papel — sem storage */
  try {
    const params = new URLSearchParams(location.search || '');
    const raw = params.get('tenant');
    if (raw !== null) {
      const res = switchTenant(raw);
      if (!res.ok) console.warn(res.reason + ': ' + raw);
    }
  } catch (_) {}

  renderNav();
  bindGlobal();
  bindSearch();
  state.route = (location.hash || '#/overview').replace('#/', '') || 'overview';
  if (!SCREENS.some(s => s.id === state.route)) state.route = 'overview';
  renderScreen();
  window.addEventListener('hashchange', () => {
    state.route = (location.hash || '#/overview').replace('#/', '') || 'overview';
    renderScreen();
    const app = $('#app');
    if (app.dataset.mobile === 'open') { app.dataset.mobile = 'closed'; $('#scrim').hidden = true; }
  });
}
document.addEventListener('DOMContentLoaded', init);