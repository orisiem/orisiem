"use strict";
/* ORI SIEM — Centro de Comando SOC/NOC multi-tenant/IAM (protótipo local).
   Dados 100% sintéticos e isolados por cliente/tenant + ambiente.
   Sem rede, sem CDN, sem backend, sem dados reais. RBAC/ABAC são simulados;
   ações destrutivas exigem papel autorizado, aprovação + dry-run por padrão. */

/** Atalhos DOM ($/$$), escape HTML (esc) e número pt-BR (fmt). Todo texto dinâmico passa por esc(). */
const $ = (sel, root) => (root || document).querySelector(sel);
const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));
const esc = (s) => String(s == null ? "" : s).replace(/[&<>"']/g, (c) =>
  ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
const fmt = (n, dec) => Number(n).toLocaleString("pt-BR", {
  minimumFractionDigits: dec || 0, maximumFractionDigits: dec || 0 });
/** Minúsculas sem acento p/ busca e filtros ("critica" encontra "Crítica"). */
const normalizeText = (v) => String(v == null ? "" : v).toLowerCase()
  .normalize("NFD").replace(/[\u0300-\u036f]/g, "");

const SEV_LABEL = { critica: "Crítica", alta: "Alta", media: "Média", baixa: "Baixa" };
/* Fator sintético que escala KPIs marcados escalaComPeríodo conforme o período. */
const PERIOD_FACTOR = { "24h": 0.18, "7d": 1, "30d": 3.9, "90d": 11.2 };
const PERIOD_LABEL = { "24h": "últimas 24 horas", "7d": "últimos 7 dias", "30d": "últimos 30 dias", "90d": "últimos 90 dias" };
const CHART_COLORS = ["#00a8d8", "#0a2a52", "#00d4ff", "#5b728e", "#07875f", "#d99a00"];

/* ---------- Multi-tenant / IAM (catálogo sintético) ----------
   Um único operador central pode atender vários clientes, mas só enxerga UM
   tenant por vez. Alertas/auditoria são clonados por tenant+ambiente e nunca
   misturados; a troca limpa busca/seleção e recarrega rótulos, KPIs e fila. */
const TENANTS = [
  { id:"cliente-a", short:"Cliente A", name:"Cliente A (sintético)", code:"tenant-a", suffix:"a",
    segment:"Financeiro (fictício)", plan:"Enterprise", scale:1, posture:86, eps:18420,
    collectors:[312,316], feeds:[8,9], users:8940, privileged:214, mfa:97.1, sessions:184,
    idp:"OIDC", idpDetail:"OIDC + MFA push/WebAuthn · SCIM", isolation:"Partição lógica + RLS por tenant_id",
    key:"KMS dedicada (simulada)", retention:"400 dias", region:"região lab-1", status:"Ativo" },
  { id:"cliente-b", short:"Cliente B", name:"Cliente B (sintético)", code:"tenant-b", suffix:"b",
    segment:"Indústria / OT (fictício)", plan:"Business", scale:0.62, posture:78, eps:9200,
    collectors:[188,194], feeds:[7,9], users:4230, privileged:96, mfa:91.4, sessions:87,
    idp:"SAML 2.0", idpDetail:"SAML 2.0 + MFA TOTP · JIT", isolation:"Schema separado + RLS por tenant_id",
    key:"KMS compartilhada com chave por tenant (simulada)", retention:"180 dias", region:"região lab-2", status:"Ativo" },
  { id:"cliente-c", short:"Cliente C", name:"Cliente C (sintético)", code:"tenant-c", suffix:"c",
    segment:"Varejo digital (fictício)", plan:"Enterprise Plus", scale:1.38, posture:91, eps:26750,
    collectors:[421,428], feeds:[9,9], users:13280, privileged:301, mfa:99.2, sessions:296,
    idp:"OIDC", idpDetail:"OIDC + MFA resistente a phishing (WebAuthn) · SCIM", isolation:"Índice/fila dedicados + RLS por tenant_id",
    key:"KMS dedicada + rotação trimestral (simulada)", retention:"730 dias", region:"região lab-1", status:"Ativo" }
];
const CONTEXT_ENVS = [
  { id:"producao", label:"Produção", short:"PROD", scale:1, note:"Operação contínua 24×7" },
  { id:"homologacao", label:"Homologação", short:"HML", scale:0.4, note:"Validação pré-produção" },
  { id:"laboratorio", label:"Laboratório", short:"LAB", scale:0.15, note:"Testes e treinamento" }
];
/* RBAC: view/investigate/assign/request/approve/adminIam/audit/breakGlass.
   Especialista centralizado é o pool MSSP: atende A e C, nunca B (ABAC). */
const ROLES = [
  { id:"soc-n1", label:"Analista SOC N1", initials:"N1", scope:"Triagem do tenant ativo",
    perms:{view:true,investigate:true,assign:true,request:true,approve:false,adminIam:false,audit:false,breakGlass:false} },
  { id:"soc-n2", label:"Analista SOC N2", initials:"N2", scope:"Investigação e contenção assistida",
    perms:{view:true,investigate:true,assign:true,request:true,approve:false,adminIam:false,audit:true,breakGlass:false} },
  { id:"soc-n3", label:"Analista SOC N3", initials:"N3", scope:"Resposta avançada e aprovação técnica",
    perms:{view:true,investigate:true,assign:true,request:true,approve:true,adminIam:false,audit:true,breakGlass:true} },
  { id:"soc-coord", label:"Coordenador SOC", initials:"CO", scope:"Gestão do turno e aprovações",
    perms:{view:true,investigate:true,assign:true,request:true,approve:true,adminIam:true,audit:true,breakGlass:true} },
  { id:"especialista-central", label:"Especialista centralizado", initials:"EC", scope:"Pool central · somente tenants designados",
    tenants:["cliente-a","cliente-c"],
    perms:{view:true,investigate:true,assign:true,request:true,approve:true,adminIam:false,audit:true,breakGlass:false} },
  { id:"admin-iam", label:"Administrador IAM", initials:"IA", scope:"Tenants, federação, papéis e sessões",
    perms:{view:true,investigate:true,assign:false,request:true,approve:true,adminIam:true,audit:true,breakGlass:true} },
  { id:"auditor", label:"Auditor (somente leitura)", initials:"AU", scope:"Leitura e exportação de evidências",
    perms:{view:true,investigate:true,assign:false,request:false,approve:false,adminIam:false,audit:true,breakGlass:false} }
];
const tenantById = (id) => TENANTS.find((t) => t.id === id) || TENANTS[0];
const envById = (id) => CONTEXT_ENVS.find((e) => e.id === id) || CONTEXT_ENVS[0];
const roleById = (id) => ROLES.find((r) => r.id === id) || ROLES[1];

/* ---------- Ícones SVG próprios (stroke, sem biblioteca) ---------- */
const ICON_PATHS = {
  command: '<rect x="3" y="3" width="8" height="8" rx="2"/><rect x="13" y="3" width="8" height="5" rx="2"/><rect x="13" y="10" width="8" height="11" rx="2"/><rect x="3" y="13" width="8" height="8" rx="2"/>',
  chart: '<path d="M4 20V10M10 20V4M16 20v-8M22 20H2"/>',
  bell: '<path d="M18 16H6c1.2-1.6 2-3 2-6a4 4 0 0 1 8 0c0 3 .8 4.4 2 6ZM10 20a2.2 2.2 0 0 0 4 0"/>',
  target: '<circle cx="12" cy="12" r="9"/><circle cx="12" cy="12" r="5"/><circle cx="12" cy="12" r="1.2" fill="currentColor"/>',
  grid: '<rect x="3" y="3" width="18" height="18" rx="2"/><path d="M3 9h18M3 15h18M9 3v18M15 3v18"/>',
  bug: '<rect x="8" y="7" width="8" height="13" rx="4"/><path d="M12 7V4M8 11H4M8 16H4M16 11h4M16 16h4M9 4l3 3 3-3"/>',
  server: '<rect x="3" y="4" width="18" height="7" rx="2"/><rect x="3" y="13" width="18" height="7" rx="2"/><path d="M7 7.5h.1M7 16.5h.1"/>',
  user: '<circle cx="12" cy="8" r="4"/><path d="M4 21c1.5-4 4.5-6 8-6s6.5 2 8 6"/>',
  network: '<circle cx="12" cy="5" r="2.5"/><circle cx="5" cy="19" r="2.5"/><circle cx="19" cy="19" r="2.5"/><path d="M12 7.5 6 16.8M12 7.5l6 9.3M7.5 19h9"/>',
  monitor: '<rect x="3" y="4" width="18" height="12" rx="2"/><path d="M9 20h6M12 16v4"/>',
  cloud: '<path d="M7 18a4.5 4.5 0 0 1-.4-9A6 6 0 0 1 18.3 11 3.8 3.8 0 0 1 17.5 18Z"/>',
  factory: '<path d="M3 21V10l6 4v-4l6 4V6h6v15Z"/><path d="M7 17h.1M12 17h.1M17 17h.1"/>',
  zap: '<path d="M13 2 4 14h6l-1 8 9-12h-6Z"/>',
  clock: '<circle cx="12" cy="12" r="9"/><path d="M12 7v5l3.5 2"/>',
  shield: '<path d="M12 3 20 6v6c0 5-3.4 8-8 9-4.6-1-8-4-8-9V6Z"/><path d="m9 12 2 2 4-4.5"/>',
  activity: '<path d="M3 12h4l2.5-6 4 12L16 12h5"/>',
  lock: '<rect x="5" y="11" width="14" height="9" rx="2"/><path d="M8 11V8a4 4 0 0 1 8 0v3M12 15v2"/>',
  eye: '<path d="M2.5 12S6 5.5 12 5.5 21.5 12 21.5 12 18 18.5 12 18.5 2.5 12 2.5 12Z"/><circle cx="12" cy="12" r="3"/>',
  search: '<circle cx="11" cy="11" r="7"/><path d="m20 20-3.8-3.8"/>',
  check: '<path d="m4.5 12.5 5 5 10-11"/>',
  alert: '<path d="M12 3 2.5 20h19Z"/><path d="M12 10v4M12 17.5v.1"/>',
  database: '<ellipse cx="12" cy="5.5" rx="8" ry="3"/><path d="M4 5.5v13c0 1.7 3.6 3 8 3s8-1.3 8-3v-13M4 12c0 1.7 3.6 3 8 3s8-1.3 8-3"/>',
  key: '<circle cx="8" cy="15" r="4.5"/><path d="m11.2 11.8 8.3-8.3M16 7l3 3M13.5 9.5l2.5 2.5"/>',
  ban: '<circle cx="12" cy="12" r="9"/><path d="m6 6 12 12"/>',
  refresh: '<path d="M20 12a8 8 0 1 1-2.3-5.6M20 3v5h-5"/>',
  file: '<path d="M6 2h8l5 5v15H6Z"/><path d="M14 2v5h5M9 13h6M9 17h6"/>',
  arrow: '<path d="M5 12h14M14 6l6 6-6 6"/>',
  play: '<path d="m7 4 13 8-13 8Z"/>',
  pause: '<path d="M9 5v14M15 5v14"/>',
  layers: '<path d="m12 3 9 5-9 5-9-5Z"/><path d="m3 13 9 5 9-5"/>'
};
/** SVG inline do ícone `name` (fallback: activity), decorativo p/ leitores de tela. */
const icon = (name, cls) =>
  '<svg class="' + esc(cls || "") + '" viewBox="0 0 24 24" aria-hidden="true" focusable="false">' +
  (ICON_PATHS[name] || ICON_PATHS.activity) + "</svg>";

/* ---------- Navegação ---------- */
const NAV_GROUPS = [
  { title: "Comando", items: ["comando", "executivo"] },
  { title: "Detecção e resposta", items: ["operacoes", "cti", "mitre", "identidade", "rede", "endpoint"] },
  { title: "Exposição", items: ["vulnerabilidades", "ativos", "cloud", "ot"] },
  { title: "Automação e governança", items: ["soar", "sla", "compliance", "iam"] }
];

/* ---------- Dados sintéticos das seções ----------
   kpis: [rótulo, valor, sufixo, variação, direção, decimais, escalaComPeríodo]
   rows: {sev, cells}; prefixos SEV:/PILL:/METER: viram componentes. */
const SECTIONS = [
{ id:"comando", icon:"command", title:"Centro de Comando", accent:"SOC / NOC", badge:"7", badgeHot:true,
  desc:"Área de operação em tempo real: fila priorizada, saúde da plataforma, ações rápidas com aprovação e auditoria." },
{ id:"executivo", icon:"chart", title:"Executivo", accent:"Visão geral",
  desc:"Postura de segurança consolidada para liderança: risco, incidentes, cobertura e tendência.",
  kpis:[["Índice de postura",86,"/100","▲ 4 pts","good",0,false],["Incidentes abertos",23,"","▼ 18%","good",0,true],
        ["Alertas críticos",7,"","▲ 2","bad",0,true],["Cobertura de ativos",94.2,"%","▲ 1,3 pp","good",1,false]],
  trendTitle:"Eventos de segurança por dia", trend:[420,510,468,620,585,540,690,640,598,720,665,610],
  barsTitle:"Incidentes por categoria", bars:[["Phishing",34],["Malware",21],["Acesso indevido",16],["Exfiltração",6],["Outro",12]],
  table:{caption:"Principais riscos em acompanhamento",cols:["Risco","Área","Severidade","Tendência","Responsável (fictício)"],
    rows:[{sev:"critica",cells:["Tentativas de acesso a VPN sem MFA","Identidade","SEV:critica","PILL:Subindo","Equipe IAM"]},
      {sev:"alta",cells:["Servidores legados sem EDR","Endpoint","SEV:alta","PILL:Estável","Equipe Infra"]},
      {sev:"alta",cells:["Campanha de phishing direcionada","E-mail / CTI","SEV:alta","PILL:Subindo","Equipe SOC"]},
      {sev:"media",cells:["Vulnerabilidades altas vencendo SLA","Vulnerabilidades","SEV:media","PILL:Caindo","Equipe VulnMgmt"]},
      {sev:"baixa",cells:["Certificados expirando em 60 dias","Ativos / ASM","SEV:baixa","PILL:Estável","Equipe Plataforma"]}]}},
{ id:"operacoes", icon:"bell", title:"Operações / Alertas", accent:"SOC", badge:"41",
  desc:"Fila operacional do SOC: volume, triagem, escalonamentos e alertas recentes aguardando ação.",
  kpis:[["Alertas no período",1284,"","▼ 9%","good",0,true],["Aguardando triagem",41,"","▲ 6","bad",0,false],
        ["Escalonados p/ N2/N3",58,"","▼ 4%","good",0,true],["Falso-positivo",12.6,"%","▼ 2,1 pp","good",1,false]],
  trendTitle:"Alertas por dia", trend:[180,205,190,232,214,168,150,198,221,207,186,172],
  barsTitle:"Alertas por fonte", bars:[["EDR",342],["Firewall",286],["Identidade",214],["E-mail",198],["Cloud",144],["OT",100]],
  table:{caption:"Alertas recentes (sintéticos)",cols:["ID","Alerta","Fonte","Severidade","Status"],
    rows:[{sev:"critica",cells:["ALT-9001","Execução de processo suspeito em servidor","EDR","SEV:critica","PILL:Em análise"]},
      {sev:"alta",cells:["ALT-9002","Múltiplas falhas de login seguidas de sucesso","Identidade","SEV:alta","PILL:Escalonado"]},
      {sev:"alta",cells:["ALT-9003","Conexão para domínio recém-registrado","Firewall","SEV:alta","PILL:Em análise"]},
      {sev:"media",cells:["ALT-9004","Anexo com macro bloqueado","E-mail","SEV:media","PILL:Contido"]},
      {sev:"baixa",cells:["ALT-9005","Varredura de portas externa","NDR","SEV:baixa","PILL:Encerrado"]}]}},
{ id:"cti", icon:"target", title:"CTI", accent:"Inteligência de ameaças", badge:"17",
  desc:"Indicadores de comprometimento, campanhas acompanhadas e correlação de inteligência com o ambiente.",
  kpis:[["IOCs ativos",3420,"","▲ 12%","flat",0,true],["IOCs com match interno",17,"","▼ 5","good",0,true],
        ["Campanhas monitoradas",9,"","—","flat",0,false],["Feeds saudáveis",8,"/9","▼ 1","bad",0,false]],
  trendTitle:"Novos IOCs por dia", trend:[310,420,380,510,470,390,350,480,530,460,410,445],
  barsTitle:"IOCs por tipo", bars:[["Domínio",1240],["IP",980],["Hash",760],["URL",440]],
  table:{caption:"Campanhas e indicadores em destaque (fictícios)",cols:["Campanha / IOC","Tipo","Severidade","Confiança","Ação"],
    rows:[{sev:"critica",cells:["Campanha 'Maré Alta' — phishing bancário","Campanha","SEV:critica","METER:92","Bloqueio ativo"]},
      {sev:"alta",cells:["dominio-exemplo-suspeito.invalid","Domínio","SEV:alta","METER:85","Bloqueio ativo"]},
      {sev:"media",cells:["Hash de loader conhecido (sintético)","Hash","SEV:media","METER:74","Monitorando"]},
      {sev:"baixa",cells:["IP de scanner público conhecido","IP","SEV:baixa","METER:60","Observação"]}]}},
{ id:"vulnerabilidades", icon:"bug", title:"Vulnerabilidades", accent:"Gestão de exposição", badge:"63", badgeHot:true,
  desc:"Vulnerabilidades por severidade, exploração conhecida, SLA de correção e ativos mais expostos.",
  kpis:[["Vulns. abertas",1847,"","▼ 6%","good",0,false],["Críticas abertas",63,"","▼ 11","good",0,false],
        ["Com exploração conhecida",14,"","▲ 3","bad",0,false],["Correção no prazo",88.4,"%","▲ 3 pp","good",1,false]],
  trendTitle:"Vulnerabilidades abertas (estoque)", trend:[2050,2010,1980,1945,1920,1895,1888,1860,1852,1847,1839,1831],
  barsTitle:"Abertas por severidade", bars:[["Crítica",63],["Alta",412],["Média",894],["Baixa",478]],
  table:{caption:"Vulnerabilidades prioritárias (CVEs fictícios)",cols:["CVE (fictício)","Ativo afetado","Severidade","CVSS","Prazo"],
    rows:[{sev:"critica",cells:["CVE-0000-1001","Gateway VPN (lab)","SEV:critica","9,8","2 dias"]},
      {sev:"critica",cells:["CVE-0000-1002","Servidor de arquivos (lab)","SEV:critica","9,1","4 dias"]},
      {sev:"alta",cells:["CVE-0000-1003","Aplicação web interna","SEV:alta","8,2","9 dias"]},
      {sev:"media",cells:["CVE-0000-1004","Estações administrativas","SEV:media","6,5","21 dias"]},
      {sev:"baixa",cells:["CVE-0000-1005","Impressoras de rede","SEV:baixa","3,9","45 dias"]}]}},
{ id:"ativos", icon:"server", title:"Ativos / ASM", accent:"Superfície de ataque",
  desc:"Inventário descoberto, exposição externa, serviços publicados e ativos sem dono ou cobertura.",
  kpis:[["Ativos inventariados",12480,"","▲ 2%","flat",0,false],["Expostos à internet",312,"","▼ 8","good",0,false],
        ["Sem cobertura EDR",148,"","▼ 22","good",0,false],["Sem responsável",37,"","▲ 4","bad",0,false]],
  trendTitle:"Ativos descobertos por dia", trend:[42,55,48,61,57,39,33,52,64,58,49,51],
  barsTitle:"Ativos por tipo", bars:[["Estações",6420],["Servidores",2180],["Rede",940],["Cloud",1740],["OT/IoT",1200]],
  table:{caption:"Exposições externas em revisão (sintéticas)",cols:["Ativo","Serviço","Severidade","Cobertura","Dono"],
    rows:[{sev:"alta",cells:["portal-exemplo.invalid","HTTPS / login","SEV:alta","PILL:Monitorado","Equipe Web"]},
      {sev:"alta",cells:["vpn-exemplo.invalid","VPN","SEV:alta","PILL:Monitorado","Equipe Rede"]},
      {sev:"media",cells:["api-exemplo.invalid","API pública","SEV:media","PILL:Parcial","Equipe Produto"]},
      {sev:"baixa",cells:["status-exemplo.invalid","Página de status","SEV:baixa","PILL:Monitorado","Equipe Plataforma"]}]}},
{ id:"identidade", icon:"user", title:"Identidade / UEBA", accent:"Comportamento", badge:"26",
  desc:"Risco de identidade, contas privilegiadas, anomalias comportamentais e adoção de MFA.",
  kpis:[["Contas monitoradas",8940,"","▲ 1%","flat",0,false],["Usuários de alto risco",26,"","▼ 7","good",0,false],
        ["Adoção de MFA",97.1,"%","▲ 0,8 pp","good",1,false],["Contas privilegiadas",214,"","▼ 12","good",0,false]],
  trendTitle:"Anomalias comportamentais por dia", trend:[28,34,31,42,38,25,21,36,40,35,30,27],
  barsTitle:"Anomalias por tipo", bars:[["Login incomum",96],["Acesso a dados",64],["Viagem impossível",41],["Privilégio",33]],
  table:{caption:"Identidades em revisão (pseudônimos sintéticos)",cols:["Identidade","Sinal","Severidade","Risco","Status"],
    rows:[{sev:"critica",cells:["usuario.lab01","Login fora do padrão + acesso sensível","SEV:critica","METER:94","PILL:Contido"]},
      {sev:"alta",cells:["svc-backup-lab","Uso fora da janela esperada","SEV:alta","METER:81","PILL:Em análise"]},
      {sev:"media",cells:["usuario.lab02","Downloads acima da média","SEV:media","METER:63","PILL:Monitorando"]},
      {sev:"baixa",cells:["usuario.lab03","Novo dispositivo cadastrado","SEV:baixa","METER:38","PILL:Validado"]}]}},
{ id:"rede", icon:"network", title:"Rede / NDR", accent:"Tráfego e detecção",
  desc:"Detecções de rede, tráfego anômalo, segmentação e comunicações com destinos de risco.",
  kpis:[["Fluxos analisados",48.6," mi","▲ 5%","flat",1,true],["Detecções NDR",176,"","▼ 14%","good",0,true],
        ["Destinos bloqueados",92,"","▲ 9","flat",0,true],["Segmentos monitorados",38,"/40","▲ 2","good",0,false]],
  trendTitle:"Detecções de rede por dia", trend:[22,27,24,31,29,19,16,26,30,25,21,20],
  barsTitle:"Detecções por protocolo", bars:[["DNS",58],["HTTPS",47],["SMB",29],["RDP",18],["Outro",24]],
  table:{caption:"Detecções de rede recentes (sintéticas)",cols:["Detecção","Origem → Destino","Severidade","Volume","Ação"],
    rows:[{sev:"critica",cells:["Beaconing periódico","srv-lab-04 → externo.invalid","SEV:critica","1,2 MB","Bloqueado"]},
      {sev:"alta",cells:["Tunelamento DNS suspeito","ws-lab-118 → resolver externo","SEV:alta","840 KB","Bloqueado"]},
      {sev:"media",cells:["Varredura interna de SMB","ws-lab-072 → segmento servidores","SEV:media","—","Em análise"]},
      {sev:"baixa",cells:["Novo serviço publicado internamente","srv-lab-09 → LAN","SEV:baixa","—","Registrado"]}]}},
{ id:"endpoint", icon:"monitor", title:"Endpoint / EDR", accent:"Estações e servidores",
  desc:"Cobertura e saúde do EDR, detecções em endpoints, isolamento e quarentenas.",
  kpis:[["Endpoints com EDR",11240,"","▲ 180","good",0,false],["Cobertura",98.7,"%","▲ 0,4 pp","good",1,false],
        ["Detecções no período",264,"","▼ 11%","good",0,true],["Em quarentena",11,"","▲ 2","bad",0,false]],
  trendTitle:"Detecções EDR por dia", trend:[34,41,37,48,43,29,24,39,45,40,35,32],
  barsTitle:"Detecções por técnica", bars:[["Execução",82],["Persistência",51],["Credenciais",44],["Mov. lateral",37],["Outro",50]],
  table:{caption:"Endpoints em atenção (sintéticos)",cols:["Endpoint","Detecção","Severidade","Agente","Status"],
    rows:[{sev:"critica",cells:["ws-lab-118","Processo injetado em navegador","SEV:critica","PILL:Saudável","PILL:Isolado"]},
      {sev:"alta",cells:["srv-lab-04","Serviço novo sem assinatura","SEV:alta","PILL:Saudável","PILL:Em análise"]},
      {sev:"media",cells:["ws-lab-072","Macro executada e bloqueada","SEV:media","PILL:Saudável","PILL:Contido"]},
      {sev:"baixa",cells:["ws-lab-205","Agente desatualizado","SEV:baixa","PILL:Atrasado","PILL:Agendado"]}]}},
{ id:"cloud", icon:"cloud", title:"Cloud", accent:"CSPM / CWPP", badge:"19",
  desc:"Postura em nuvem, configurações de risco, identidades cloud e cargas protegidas.",
  kpis:[["Contas / projetos",64,"","▲ 3","flat",0,false],["Achados críticos",19,"","▼ 6","good",0,false],
        ["Buckets públicos",2,"","▼ 3","good",0,false],["Score de postura",91,"/100","▲ 3 pts","good",0,false]],
  trendTitle:"Achados cloud por dia", trend:[18,22,20,26,23,15,12,21,24,20,17,16],
  barsTitle:"Achados por serviço", bars:[["IAM",64],["Storage",48],["Rede",41],["Compute",36],["Banco de dados",22]],
  table:{caption:"Achados cloud prioritários (sintéticos)",cols:["Achado","Conta (fictícia)","Severidade","Recurso","Status"],
    rows:[{sev:"critica",cells:["Chave de acesso antiga sem rotação","conta-lab-prod","SEV:critica","IAM user","PILL:Em correção"]},
      {sev:"alta",cells:["Regra de rede aberta para o mundo","conta-lab-rede","SEV:alta","Security group","PILL:Em análise"]},
      {sev:"media",cells:["Snapshot sem criptografia","conta-lab-dados","SEV:media","Volume","PILL:Agendado"]},
      {sev:"baixa",cells:["Tag de custo ausente","conta-lab-dev","SEV:baixa","Instância","PILL:Registrado"]}]}},
{ id:"ot", icon:"factory", title:"OT", accent:"Ambiente industrial",
  desc:"Ativos e detecções em tecnologia operacional, segmentação IT/OT e protocolos industriais.",
  kpis:[["Ativos OT monitorados",1260,"","▲ 40","good",0,false],["Detecções OT",23,"","▼ 4","good",0,true],
        ["Zonas segmentadas",14,"/15","▲ 1","good",0,false],["Acessos remotos OT",6,"","—","flat",0,true]],
  trendTitle:"Eventos OT por dia", trend:[4,6,5,8,7,3,2,6,7,5,4,4],
  barsTitle:"Ativos OT por nível", bars:[["Nível 3",180],["Nível 2",340],["Nível 1",520],["Nível 0",220]],
  table:{caption:"Eventos OT em revisão (sintéticos)",cols:["Evento","Zona","Severidade","Protocolo","Status"],
    rows:[{sev:"alta",cells:["Comando de escrita fora de janela","Célula A (lab)","SEV:alta","Modbus/TCP","PILL:Em análise"]},
      {sev:"media",cells:["Novo dispositivo na rede OT","Utilidades (lab)","SEV:media","Ethernet/IP","PILL:Validando"]},
      {sev:"media",cells:["Acesso remoto de fornecedor","DMZ OT (lab)","SEV:media","VPN + jump host","PILL:Aprovado"]},
      {sev:"baixa",cells:["Varredura passiva concluída","Planta (lab)","SEV:baixa","—","PILL:Registrado"]}]}},
{ id:"soar", icon:"zap", title:"SOAR / Playbooks", accent:"Automação", badge:"9",
  desc:"Execuções de playbooks, tempo economizado, aprovações humanas e taxa de sucesso.",
  kpis:[["Execuções no período",932,"","▲ 21%","good",0,true],["Taxa de sucesso",96.8,"%","▲ 1,2 pp","good",1,false],
        ["Horas economizadas",148," h","▲ 18%","good",0,true],["Aguardando aprovação",9,"","▲ 3","bad",0,false]],
  trendTitle:"Execuções de playbooks por dia", trend:[118,142,131,168,154,102,88,139,161,148,126,119],
  barsTitle:"Execuções por playbook", bars:[["Phishing",312],["Bloqueio IOC",248],["Isolamento EDR",96],["Reset de senha",174],["Outro",102]],
  table:{caption:"Playbooks em destaque (sintéticos)",cols:["Playbook","Gatilho","Severidade típica","Sucesso","Última execução"],
    rows:[{sev:"alta",cells:["Contenção de phishing","Alerta de e-mail","SEV:alta","METER:98","há 12 min"]},
      {sev:"critica",cells:["Isolamento de endpoint","Detecção EDR crítica","SEV:critica","METER:95","há 1 h"]},
      {sev:"media",cells:["Bloqueio de IOC","Match de CTI","SEV:media","METER:99","há 26 min"]},
      {sev:"baixa",cells:["Enriquecimento de alerta","Novo alerta","SEV:baixa","METER:97","há 4 min"]}]}},
{ id:"sla", icon:"clock", title:"SLA / MTTR", accent:"Desempenho operacional",
  desc:"Tempos de detecção, triagem e resolução por severidade e cumprimento de SLAs do SOC.",
  kpis:[["MTTD médio",18," min","▼ 22%","good",0,false],["MTTR médio",4.6," h","▼ 15%","good",1,false],
        ["SLA cumprido",93.5,"%","▲ 2,4 pp","good",1,false],["Casos vencendo em 24 h",8,"","▲ 2","bad",0,false]],
  trendTitle:"MTTR médio por dia (horas)", trend:[6.2,5.9,6.4,5.6,5.8,5.1,4.9,5.4,5.2,4.8,4.6,4.5],
  barsTitle:"Casos por faixa de resolução", bars:[["< 1 h",214],["1–4 h",386],["4–24 h",172],["1–3 dias",58],["> 3 dias",19]],
  table:{caption:"SLA por severidade (metas sintéticas)",cols:["Severidade","Meta de triagem","Meta de resolução","Cumprimento","Casos"],
    rows:[{sev:"critica",cells:["SEV:critica","15 min","4 h","METER:91","23"]},
      {sev:"alta",cells:["SEV:alta","1 h","24 h","METER:94","118"]},
      {sev:"media",cells:["SEV:media","4 h","72 h","METER:96","342"]},
      {sev:"baixa",cells:["SEV:baixa","24 h","7 dias","METER:98","366"]}]}},
{ id:"mitre", icon:"grid", title:"MITRE ATT&CK", accent:"Cobertura de detecção",
  desc:"Cobertura de detecção por tática do MITRE ATT&CK e técnicas mais observadas (sintético).",
  kpis:[["Cobertura de técnicas",78.4,"%","▲ 3,1 pp","good",1,false],["Técnicas observadas",41,"","▲ 5","flat",0,true],
        ["Regras ativas",486,"","▲ 24","good",0,false],["Lacunas prioritárias",12,"","▼ 4","good",0,false]],
  trendTitle:"Detecções mapeadas por dia", trend:[96,118,104,136,124,84,71,112,129,117,101,94],
  barsTitle:"Detecções por tática (top 5)", bars:[["Initial Access",182],["Execution",164],["Persistence",121],["Cred. Access",98],["Lateral Movement",76]],
  mitre:[["Recon",62,18],["Initial Access",88,182],["Execution",91,164],["Persistence",84,121],["Priv. Esc.",73,47],
         ["Defense Evasion",69,58],["Cred. Access",81,98],["Discovery",77,54],["Lateral Mov.",74,76],
         ["Collection",66,33],["C2",79,61],["Exfiltration",71,22],["Impact",83,29]],
  table:{caption:"Técnicas mais observadas (sintéticas)",cols:["Técnica","Tática","Severidade","Detecções","Cobertura"],
    rows:[{sev:"alta",cells:["T1566 Phishing","Initial Access","SEV:alta","182","METER:92"]},
      {sev:"alta",cells:["T1059 Command Interpreter","Execution","SEV:alta","164","METER:90"]},
      {sev:"media",cells:["T1078 Valid Accounts","Persistence","SEV:media","121","METER:85"]},
      {sev:"media",cells:["T1003 Credential Dumping","Cred. Access","SEV:media","98","METER:80"]},
      {sev:"baixa",cells:["T1046 Network Discovery","Discovery","SEV:baixa","54","METER:76"]}]}},
{ id:"compliance", icon:"shield", title:"Compliance", accent:"LGPD / ISO 27001",
  desc:"Aderência a controles LGPD e ISO/IEC 27001, evidências, não conformidades e auditoria (sintético).",
  kpis:[["Controles aderentes",87.6,"%","▲ 2,2 pp","good",1,false],["Não conformidades abertas",11,"","▼ 3","good",0,false],
        ["Evidências vencendo",6,"","▲ 1","bad",0,false],["Dias p/ auditoria",74,"","—","flat",0,false]],
  trendTitle:"Aderência de controles (%)", trend:[82,83,83.5,84,85,85.4,86,86.3,86.8,87.1,87.4,87.6],
  barsTitle:"Controles por domínio", bars:[["Governança",42],["Identidade",38],["Dados/LGPD",45],["Operação",51],["Fornecedores",24]],
  table:{caption:"Controles em atenção (sintéticos)",cols:["Controle","Referência","Severidade","Aderência","Prazo"],
    rows:[{sev:"alta",cells:["Revisão de acessos privilegiados","ISO 27001 A.5.15","SEV:alta","METER:72","18 dias"]},
      {sev:"alta",cells:["Registro de operações de tratamento","LGPD Art. 37","SEV:alta","METER:78","25 dias"]},
      {sev:"media",cells:["Gestão de vulnerabilidades","ISO 27001 A.8.8","SEV:media","METER:84","40 dias"]},
      {sev:"baixa",cells:["Conscientização e treinamento","ISO 27001 A.6.3","SEV:baixa","METER:93","60 dias"]}]}},
{ id:"iam", icon:"key", title:"Administração IAM & Tenants", accent:"Multi-tenant · RBAC/ABAC", badge:"3",
  desc:"Clientes/tenants sintéticos, papéis e políticas de acesso, especialistas centralizados, federação MFA/OIDC/SAML, sessões, break-glass, auditoria e isolamento de dados.",
  kpis:[["Tenants ativos",3,"","Cliente A/B/C","flat",0,false],["Usuários no tenant",8940,"","só contexto ativo","flat",0,false],
        ["Cobertura MFA",97.1,"%","meta 100%","good",1,false],["Sessões ativas",184,"","só contexto ativo","flat",0,false]],
  trendTitle:"Sessões por dia", trend:[142,158,149,171,164,121,98,156,176,168,159,184],
  barsTitle:"Usuários por papel", bars:[["SOC N1",42],["SOC N2",31],["SOC N3",14],["Especialistas",18],["Auditores",9]],
  table:{caption:"Inventário de tenants (sintético) — clique para investigar",cols:["Cliente / tenant","Segmento","Severidade","Federação","Isolamento"],
    rows:[{sev:"baixa",cells:["Cliente A (sintético) · tenant-a","Financeiro (fictício)","SEV:baixa","OIDC + MFA","Partição lógica + RLS"]},
      {sev:"media",cells:["Cliente B (sintético) · tenant-b","Indústria / OT (fictício)","SEV:media","SAML 2.0 + MFA","Schema separado + RLS"]},
      {sev:"baixa",cells:["Cliente C (sintético) · tenant-c","Varejo digital (fictício)","SEV:baixa","OIDC + WebAuthn","Índice dedicado + RLS"]}]}}
];
/** Seção de SECTIONS pelo id (undefined se inexistente). */
const sectionById = (id) => SECTIONS.find((s) => s.id === id);

/* ---------- Fila priorizada de alertas (sintética) ---------- */
const ALERTS = [
 {id:"ALT-9001",score:98,sev:"critica",title:"Execução de processo suspeito em servidor",source:"EDR",asset:"srv-lab-04",owner:"Não atribuído",status:"Novo",ageMin:14,slaMin:46,env:"producao",technique:"T1059 · Execution",desc:"Processo filho incomum iniciado a partir de serviço, com tentativa de conexão externa logo em seguida.",evidence:["Processo pai: serviço de aplicação (lab)","Destino: externo.invalid (domínio .invalid, sintético)","Hash sem reputação conhecida (fictício)"],playbook:"Isolamento de endpoint"},
 {id:"ALT-9007",score:95,sev:"critica",title:"Beaconing periódico para destino externo",source:"NDR",asset:"srv-lab-04",owner:"Ana N2 (lab)",status:"Em análise",ageMin:32,slaMin:28,env:"producao",technique:"T1071 · C2",desc:"Conexões regulares a cada 60s com jitter baixo, padrão compatível com beaconing.",evidence:["Intervalo médio: 60s ± 3s","Volume: 1,2 MB no período","Destino bloqueado no perímetro (simulado)"],playbook:"Bloqueio de IOC"},
 {id:"ALT-9012",score:91,sev:"critica",title:"Login privilegiado fora do padrão + acesso sensível",source:"Identidade",asset:"usuario.lab01",owner:"Não atribuído",status:"Novo",ageMin:9,slaMin:51,env:"identidade",technique:"T1078 · Valid Accounts",desc:"Autenticação fora do horário e da rede habituais seguida de leitura ampla de dados.",evidence:["Rede de origem incomum (lab)","MFA aprovado por push (sintético)","Leitura de 340 objetos em 5 min"],playbook:"Reset de senha + revogar sessões"},
 {id:"ALT-9002",score:88,sev:"alta",title:"Múltiplas falhas de login seguidas de sucesso",source:"Identidade",asset:"vpn-exemplo.invalid",owner:"Bruno N2 (lab)",status:"Escalonado",ageMin:74,slaMin:166,env:"identidade",technique:"T1110 · Brute Force",desc:"42 falhas em 10 minutos e um sucesso posterior para a mesma conta.",evidence:["42 falhas / 10 min","Sucesso após falhas (lab)","Sem MFA no acesso VPN (sintético)"],playbook:"Bloqueio temporário de conta"},
 {id:"ALT-9018",score:84,sev:"alta",title:"Chave cloud antiga sem rotação usada",source:"Cloud",asset:"conta-lab-prod",owner:"Não atribuído",status:"Novo",ageMin:51,slaMin:189,env:"cloud",technique:"T1078.004 · Cloud Accounts",desc:"Chave com 410 dias sem rotação realizou chamadas de API incomuns.",evidence:["Idade da chave: 410 dias","Serviços acessados fora do perfil","Conta fictícia de laboratório"],playbook:"Desativar chave cloud"},
 {id:"ALT-9003",score:79,sev:"alta",title:"Conexão para domínio recém-registrado",source:"Firewall",asset:"ws-lab-118",owner:"Carla N1 (lab)",status:"Em análise",ageMin:96,slaMin:144,env:"producao",technique:"T1568 · Dynamic Resolution",desc:"Estação resolveu e conectou em domínio com 2 dias de registro e match parcial de CTI.",evidence:["Domínio: dominio-exemplo-suspeito.invalid","Confiança CTI: 85% (sintética)","Sem download observado"],playbook:"Bloqueio de IOC"},
 {id:"ALT-9024",score:72,sev:"media",title:"Comando de escrita OT fora de janela",source:"OT",asset:"Célula A (lab)",owner:"Diego OT (lab)",status:"Em análise",ageMin:130,slaMin:590,env:"ot",technique:"T0855 · Unauthorized Command",desc:"Escrita Modbus/TCP fora da janela de manutenção aprovada.",evidence:["Protocolo: Modbus/TCP (lab)","Origem: jump host autorizado","Sem impacto de processo observado"],playbook:"Validar com operação OT"},
 {id:"ALT-9004",score:64,sev:"media",title:"Anexo com macro bloqueado em e-mail",source:"E-mail",asset:"caixa.lab@exemplo.invalid",owner:"Carla N1 (lab)",status:"Contido",ageMin:210,slaMin:510,env:"producao",technique:"T1566 · Phishing",desc:"Anexo com macro bloqueado na entrega; campanha correlacionada no CTI.",evidence:["Campanha sintética 'Maré Alta'","3 destinatários no lab","Nenhuma execução registrada"],playbook:"Contenção de phishing"}
];

const QUICK_ACTIONS = [
 {id:"isolate",icon:"ban",label:"Isolar endpoint",hint:"EDR · contenção imediata",target:"ws-lab-118",impact:"Endpoint perde rede, exceto canal do agente EDR.",rollback:"Liberar isolamento no console EDR."},
 {id:"block-ioc",icon:"shield",label:"Bloquear IOC",hint:"Firewall + DNS + proxy",target:"dominio-exemplo-suspeito.invalid",impact:"Domínio/IP bloqueado em todo o perímetro.",rollback:"Remover regra de bloqueio versionada."},
 {id:"reset-password",icon:"key",label:"Resetar senha",hint:"Identidade · revoga sessões",target:"usuario.lab01",impact:"Usuário precisa redefinir senha e refazer MFA.",rollback:"Não reversível; novo reset assistido."},
 {id:"run-playbook",icon:"zap",label:"Executar playbook",hint:"SOAR · contenção de phishing",target:"Campanha 'Maré Alta' (lab)",impact:"Remove mensagens, bloqueia IOCs e abre caso.",rollback:"Restaurar mensagens da quarentena."},
 {id:"disable-key",icon:"lock",label:"Desativar chave cloud",hint:"IAM cloud · acesso programático",target:"conta-lab-prod / chave antiga",impact:"Integrações que usam a chave param de autenticar.",rollback:"Reativar a chave ou emitir nova."},
 {id:"open-case",icon:"file",label:"Abrir caso major",hint:"Incidente + comunicação",target:"ALT-9001 + ALT-9007 (mesmo ativo)",impact:"Convoca N3, gestão e comunicação de crise.",rollback:"Rebaixar caso com registro de decisão."}
];

const HEALTH = [
 {icon:"database",label:"Ingestão de logs",detail:"18.420 EPS · atraso 4s",pct:96,status:"Saudável"},
 {icon:"activity",label:"Motor de detecção",detail:"486 regras · fila 12 eventos",pct:94,status:"Saudável"},
 {icon:"target",label:"Feeds de CTI",detail:"8/9 atualizados · 1 atrasado 2h",pct:89,status:"Atenção"},
 {icon:"server",label:"Coletores e agentes",detail:"312/316 reportando",pct:98.7,status:"Saudável"},
 {icon:"zap",label:"SOAR",detail:"9 aprovações aguardando",pct:92,status:"Atenção"}
];

const RISKY_ASSETS = [
 {name:"srv-lab-04",detail:"Servidor · 2 alertas críticos correlacionados",sev:"critica",score:98},
 {name:"vpn-exemplo.invalid",detail:"Gateway VPN · sem MFA (lab)",sev:"alta",score:88},
 {name:"conta-lab-prod",detail:"Cloud · chave antiga em uso",sev:"alta",score:84},
 {name:"ws-lab-118",detail:"Estação · IOC + processo injetado",sev:"alta",score:79},
 {name:"Célula A (lab)",detail:"OT · escrita fora de janela",sev:"media",score:72}
];

/* Estado mutável da UI. tenantId/contextEnv/roleId formam o contexto IAM;
   alertas e auditoria vivem em mapas por tenant+ambiente (isolamento). */
const state = {
  activeId: "comando",
  tenantId: "cliente-a",
  contextEnv: "producao",
  roleId: "soc-n2",
  queueStatus: "Todos",
  queueSort: "score",
  selected: new Set(),
  live: true,
  eps: 18420,
  pendingApproval: null,
  lastFocus: null,
  shortcutsReturn: null,
  searchHits: [],
  searchActive: -1,
  alertsByContext: {},
  auditByContext: {},
  sessionsRevoked: {},
  breakGlassByContext: {},
  abacResult: null
};
const currentTenant = () => tenantById(state.tenantId);
const currentEnv = () => envById(state.contextEnv);
const currentRole = () => roleById(state.roleId);
const contextKey = () => state.tenantId + ":" + state.contextEnv;
const contextLabel = () => currentTenant().name + " · " + currentEnv().label + " · " + currentRole().label;
const can = (perm) => !!(currentRole().perms && currentRole().perms[perm]);
const roleCanAccessTenant = (role, tenantId) => !role.tenants || role.tenants.indexOf(tenantId) !== -1;
/** Sufixo que separa IDs/ativos fora do contexto padrão (Cliente A/Produção preserva os IDs originais). */
function contextSuffix() {
  const t = currentTenant(), e = currentEnv();
  if (t.id === "cliente-a" && e.id === "producao") return "";
  return "-" + t.suffix.toUpperCase() + (e.id === "producao" ? "" : "-" + e.short);
}
/** Clona os alertas-modelo para o contexto ativo (IDs, ativos e donos próprios do tenant). */
function activeAlerts() {
  const key = contextKey();
  if (!state.alertsByContext[key]) {
    const t = currentTenant(), suffix = contextSuffix();
    state.alertsByContext[key] = ALERTS.map((a, i) => Object.assign({}, a, {
      id: a.id + suffix,
      asset: suffix ? a.asset + "-" + t.suffix + (state.contextEnv === "producao" ? "" : "-" + currentEnv().short.toLowerCase()) : a.asset,
      owner: a.owner === "Não atribuído" ? a.owner : a.owner.replace("(lab)", "(" + t.short + ")"),
      score: Math.max(35, Math.min(99, a.score + (t.id === "cliente-b" ? -4 : t.id === "cliente-c" ? 2 : 0) - (state.contextEnv === "producao" ? 0 : 6))),
      ageMin: a.ageMin + i * (t.id === "cliente-a" ? 0 : 7),
      tenantId: t.id, contextEnv: state.contextEnv
    }));
  }
  return state.alertsByContext[key];
}
const findAlert = (id) => activeAlerts().find((a) => a.id === id);
/** Auditoria somente do contexto ativo (trocar de tenant não expõe a trilha do outro). */
function activeAudit() {
  const key = contextKey();
  if (!state.auditByContext[key]) {
    const t = currentTenant();
    state.auditByContext[key] = [
      {time:"há 4 min",title:"Playbook de enriquecimento concluído",detail:"ALT-9024" + contextSuffix() + " enriquecido com contexto OT · " + t.code + " (simulado)."},
      {time:"há 12 min",title:"Contenção de phishing executada",detail:"3 mensagens em quarentena · aprovação N3 · " + t.short + "."},
      {time:"há 26 min",title:"Bloqueio de IOC aplicado",detail:"dominio-exemplo-suspeito.invalid · dry-run validado · " + currentEnv().label + "."},
      {time:"há 1 h",title:"Login federado com MFA",detail:currentRole().label + " autenticado via " + t.idp + " · sessão vinculada a " + t.code + "."}
    ];
  }
  return state.auditByContext[key];
}
/** Aprovações SOAR pendentes escaladas p/ tenant/ambiente (badge, pílula e saúde batem). */
const soarApprovals = () => Math.max(1, Math.round(9 * currentTenant().scale * currentEnv().scale));
/** Ações rápidas com alvos do tenant/ambiente ativos (mesmos IDs/ativos da fila). */
function activeQuickActions() {
  const suffix = contextSuffix(), t = currentTenant();
  const assetSuffix = suffix ? "-" + t.suffix + (state.contextEnv === "producao" ? "" : "-" + currentEnv().short.toLowerCase()) : "";
  const targets = {
    "isolate": "ws-lab-118" + assetSuffix,
    "reset-password": "usuario.lab01" + assetSuffix,
    "disable-key": "conta-lab-prod" + assetSuffix + " / chave antiga",
    "open-case": "ALT-9001" + suffix + " + ALT-9007" + suffix + " (mesmo ativo)"
  };
  return QUICK_ACTIONS.map((a) => Object.assign({}, a, {
    target: targets[a.id] || (suffix ? a.target + " · " + t.short + "/" + currentEnv().short : a.target)
  }));
}
/** Saúde operacional escalada para o tenant/ambiente ativos. */
function activeHealth() {
  const t = currentTenant(), e = currentEnv();
  return HEALTH.map((h, i) => {
    if (i === 0) return Object.assign({}, h, { detail: fmt(Math.round(t.eps * e.scale)) + " EPS · atraso " + (t.id === "cliente-b" ? 9 : 4) + "s" });
    if (i === 2) return Object.assign({}, h, { detail: t.feeds[0] + "/" + t.feeds[1] + " atualizados", pct: Math.round(1000 * t.feeds[0] / t.feeds[1]) / 10, status: t.feeds[0] === t.feeds[1] ? "Saudável" : "Atenção" });
    if (i === 1) return Object.assign({}, h, { detail: fmt(Math.round(486 * t.scale * e.scale)) + " regras · fila 12 eventos" });
    if (i === 3) return Object.assign({}, h, { detail: t.collectors[0] + "/" + t.collectors[1] + " reportando", pct: Math.round(1000 * t.collectors[0] / t.collectors[1]) / 10 });
    if (i === 4) return Object.assign({}, h, { detail: soarApprovals() + " aprovações aguardando" });
    return h;
  });
}
/** Ativos de risco com nomes próprios do tenant ativo. */
function activeRiskyAssets() {
  const suffix = contextSuffix(), t = currentTenant();
  return RISKY_ASSETS.map((r) => Object.assign({}, r, {
    name: suffix ? r.name + "-" + t.suffix : r.name,
    detail: r.detail + " · " + t.short + "/" + currentEnv().short
  }));
}

/* ---------- Gráficos SVG próprios ---------- */
/** Gráfico de linha SVG acessível (role=img + aria-label) a partir de valores numéricos. */
function lineChart(values, label) {
  const w = 640, h = 216, pL = 46, pR = 14, pT = 16, pB = 28;
  const max = Math.max.apply(null, values) * 1.15 || 1;
  const min = Math.min(0, Math.min.apply(null, values));
  const x = (i) => pL + (i * (w - pL - pR)) / Math.max(1, values.length - 1);
  const y = (v) => pT + (1 - (v - min) / ((max - min) || 1)) * (h - pT - pB);
  const pts = values.map((v, i) => x(i).toFixed(1) + "," + y(v).toFixed(1)).join(" ");
  let grid = "";
  for (let g = 0; g <= 3; g++) {
    const gv = min + ((max - min) * g) / 3, gy = y(gv);
    grid += '<line x1="' + pL + '" y1="' + gy + '" x2="' + (w - pR) + '" y2="' + gy + '" stroke="#d7e5f2"/>' +
      '<text x="' + (pL - 6) + '" y="' + (gy + 4) + '" text-anchor="end" font-size="11" fill="#5b728e">' + esc(fmt(Math.round(gv))) + "</text>";
  }
  const dots = values.map((v, i) => '<circle cx="' + x(i) + '" cy="' + y(v) + '" r="3.4" fill="#00a8d8" stroke="#fff" stroke-width="1.5"><title>' +
    esc(fmt(v, Number.isInteger(v) ? 0 : 1)) + "</title></circle>").join("");
  return '<svg class="chart" viewBox="0 0 ' + w + " " + h + '" role="img" focusable="false" aria-label="' + esc(label) + '">' + grid +
    '<polygon points="' + pL + "," + (h - pB) + " " + pts + " " + x(values.length - 1).toFixed(1) + "," + (h - pB) + '" fill="rgba(0,212,255,.15)"/>' +
    '<polyline points="' + pts + '" fill="none" stroke="#0077a8" stroke-width="2.6" stroke-linejoin="round"/>' + dots + "</svg>";
}
/** Barras horizontais SVG; items = pares [rótulo, valor]. */
function barChart(items, label) {
  const w = 640, rowH = 34, pL = 152, pR = 66, pT = 8, h = pT * 2 + items.length * rowH;
  const max = Math.max.apply(null, items.map((d) => d[1])) || 1;
  const rows = items.map((d, i) => {
    const bw = ((w - pL - pR) * d[1]) / max, yy = pT + i * rowH;
    return '<text x="' + (pL - 8) + '" y="' + (yy + 17) + '" text-anchor="end" font-size="12" fill="#0a1f38">' + esc(d[0]) + "</text>" +
      '<rect x="' + pL + '" y="' + (yy + 4) + '" width="' + Math.max(2, bw).toFixed(1) + '" height="18" rx="5" fill="' +
      CHART_COLORS[i % CHART_COLORS.length] + '"><title>' + esc(d[0]) + ": " + esc(fmt(d[1])) + "</title></rect>" +
      '<text x="' + (pL + bw + 8) + '" y="' + (yy + 17) + '" font-size="12" font-weight="650" fill="#0a2a52">' + esc(fmt(d[1])) + "</text>";
  }).join("");
  return '<svg class="chart" viewBox="0 0 ' + w + " " + h + '" role="img" focusable="false" aria-label="' + esc(label) + '">' + rows + "</svg>";
}
/** Donut SVG com legenda; items = pares [rótulo, valor], cores de CHART_COLORS. */
function donutChart(items, label) {
  const total = items.reduce((s, d) => s + d[1], 0) || 1;
  const cx = 110, cy = 110, r = 84, circ = 2 * Math.PI * r;
  let offset = 0;
  const segs = items.map((d, i) => {
    const frac = d[1] / total;
    const seg = '<circle cx="' + cx + '" cy="' + cy + '" r="' + r + '" fill="none" stroke="' + CHART_COLORS[i % CHART_COLORS.length] +
      '" stroke-width="30" stroke-dasharray="' + (frac * circ).toFixed(1) + " " + circ.toFixed(1) +
      '" stroke-dashoffset="' + (-offset * circ).toFixed(1) + '" transform="rotate(-90 ' + cx + " " + cy + ')"><title>' +
      esc(d[0]) + ": " + esc(fmt(d[1])) + "</title></circle>";
    offset += frac; return seg;
  }).join("");
  const legend = items.map((d, i) => '<span><i class="swatch" style="background:' + CHART_COLORS[i % CHART_COLORS.length] + '"></i>' +
    esc(d[0]) + " · " + esc(fmt(d[1])) + "</span>").join("");
  return '<svg class="chart" viewBox="0 0 220 220" role="img" aria-label="' + esc(label) + '" style="max-width:238px;margin:auto">' + segs +
    '<text x="' + cx + '" y="' + (cy - 2) + '" text-anchor="middle" font-size="26" font-weight="850" fill="#0a2a52">' + esc(fmt(total)) + "</text>" +
    '<text x="' + cx + '" y="' + (cy + 20) + '" text-anchor="middle" font-size="11" fill="#5b728e">total no período</text></svg>' +
    '<div class="legend">' + legend + "</div>";
}
/** Topologia sintética coletores -> ingestão -> detecção -> SOAR em SVG. */
function topologySvg() {
  const node = (x, y, label, sub, color) =>
    '<g><rect x="' + (x - 62) + '" y="' + (y - 26) + '" width="124" height="52" rx="12" fill="#fff" stroke="' + color + '" stroke-width="2"/>' +
    '<circle cx="' + (x - 42) + '" cy="' + y + '" r="6" fill="' + color + '"/>' +
    '<text x="' + (x - 28) + '" y="' + (y - 2) + '" font-size="12.5" font-weight="750" fill="#0a1f38">' + esc(label) + "</text>" +
    '<text x="' + (x - 28) + '" y="' + (y + 15) + '" font-size="10.5" fill="#5b728e">' + esc(sub) + "</text></g>";
  return '<svg class="topology" viewBox="0 0 640 300" role="img" focusable="false" aria-label="Mapa operacional sintético: internet e usuários passam por perímetro e identidade até servidores, cloud e OT, todos monitorados pelo ORI SIEM">' +
    '<defs><marker id="arr" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse"><path d="M0 0L10 5L0 10z" fill="#8499b1" stroke="none"/></marker></defs>' +
    '<path d="M150 70h110M150 150h110M150 230h110M390 70h110M390 150h110M390 230h110M325 96v28M325 176v28" stroke="#b9d2e8" stroke-width="2" fill="none" marker-end="url(#arr)"/>' +
    node(88, 70, "Internet", "tráfego externo", "#8499b1") + node(88, 150, "Usuários", "estações + VPN", "#00a8d8") +
    node(88, 230, "E-mail / Web", "phishing e navegação", "#00a8d8") +
    node(325, 70, "Perímetro", "FW · WAF · DNS", "#0a2a52") + node(325, 150, "Identidade", "MFA · UEBA", "#0a2a52") +
    node(325, 230, "ORI SIEM", "detecção + SOAR", "#0077a8") +
    node(562, 70, "Servidores", "srv-lab-04" + (contextSuffix() ? "-" + currentTenant().suffix : "") + " em risco", "#c4002b") +
    node(562, 150, "Cloud", "conta-lab-prod" + (contextSuffix() ? "-" + currentTenant().suffix : ""), "#d99a00") +
    node(562, 230, "OT", "célula A · " + currentTenant().short, "#07875f") + "</svg>";
}

/* ---------- Componentes ---------- */
/** Badge de severidade; cellHtml traduz prefixos SEV:/PILL:/METER: e plainCell os remove p/ texto puro. */
const sevBadge = (sev) => '<span class="sev sev-' + esc(sev) + '">' + esc(SEV_LABEL[sev] || sev) + "</span>";
function cellHtml(cell) {
  const s = String(cell);
  if (s.indexOf("SEV:") === 0) return sevBadge(s.slice(4));
  if (s.indexOf("PILL:") === 0) return '<span class="pill">' + esc(s.slice(5)) + "</span>";
  if (s.indexOf("METER:") === 0) {
    const v = Math.max(0, Math.min(100, Number(s.slice(6)) || 0));
    return '<span class="bar-cell">' + esc(fmt(v)) + '%<span class="meter" role="img" aria-label="' + esc(fmt(v)) +
      ' por cento"><i style="width:' + v + '%"></i></span></span>';
  }
  return esc(s);
}
const plainCell = (cell) => {
  const s = String(cell);
  if (s.indexOf("SEV:") === 0) return SEV_LABEL[s.slice(4)] || s.slice(4);
  if (s.indexOf("PILL:") === 0) return s.slice(5);
  if (s.indexOf("METER:") === 0) return s.slice(6);
  return s;
};
/** Cartão KPI clicável; kpi segue o formato documentado em SECTIONS, factor escala se kpi[6]. */
function kpiHtml(kpi, factor, secId, idx, iconName) {
  const value = kpi[6] ? kpi[1] * factor : kpi[1];
  return '<button type="button" class="kpi" data-action="kpi" data-section="' + esc(secId) + '" data-index="' + idx +
    '" aria-label="Detalhe do indicador ' + esc(kpi[0]) + ': ' + esc(fmt(value, kpi[5])) + esc(kpi[2]) +
    ', variação ' + esc(kpi[3]) + ' em relação ao período anterior">' +
    '<span class="kpi-top"><span class="kpi-label">' + esc(kpi[0]) + '</span><span class="kpi-icon">' + icon(iconName || "activity") + "</span></span>" +
    '<span class="kpi-value">' + esc(fmt(value, kpi[5])) + esc(kpi[2]) + "</span>" +
    '<span class="kpi-delta delta-' + esc(kpi[4]) + '">' + esc(kpi[3]) + ' <span aria-hidden="true">·</span> vs. período anterior</span>' +
    '<span class="kpi-foot">Clique para detalhar →</span></button>';
}
/** Grade MITRE de cobertura [tática, %, detecções]; compact reduz o detalhe. */
function mitreHtml(items, compact) {
  const level = (v) => v >= 85 ? 3 : v >= 75 ? 2 : v >= 68 ? 1 : 0;
  const levelLabel = ["Lacuna", "Parcial", "Boa", "Forte"];
  return '<div class="mitre-grid">' + items.map((m) =>
    '<button type="button" class="mitre-cell mitre-l' + level(m[1]) + '" data-action="mitre" data-tactic="' + esc(m[0]) +
    '" data-coverage="' + m[1] + '" data-detections="' + (m[2] || 0) + '" aria-label="Tática ' + esc(m[0]) +
    ", cobertura " + m[1] + " por cento, " + (m[2] || 0) + ' detecções. Abrir detalhe">' +
    "<strong>" + esc(fmt(m[1])) + "%</strong><span>" + esc(m[0]) + "</span><small>" + levelLabel[level(m[1])] +
    (compact ? "" : " · " + fmt(m[2] || 0) + " det.") + "</small></button>").join("") + "</div>" +
    '<div class="mitre-legend"><span>■ Lacuna &lt;68%</span><span>■ Parcial 68–74%</span><span>■ Boa 75–84%</span><span>■ Forte ≥85%</span></div>';
}
/* Classe/texto de SLA a partir dos minutos restantes (limiares 30/120 min). */
const slaClass = (min) => min < 30 ? "sla-breach" : min < 120 ? "sla-warn" : "sla-ok";
const slaText = (min) => min < 60 ? min + " min p/ SLA" : Math.floor(min / 60) + "h" + String(min % 60).padStart(2, "0") + " p/ SLA";

/* ---------- Fila de alertas ---------- */
/** Alertas do tenant ativo filtrados por status + severidade/domínio/busca, ordenados por state.queueSort. */
function filteredAlerts() {
  const sev = $("#filterSeverity").value;
  const env = $("#filterEnv").value;
  const q = normalizeText($("#globalSearch").value.trim());
  let list = activeAlerts().filter((a) =>
    (state.queueStatus === "Todos" || a.status === state.queueStatus) &&
    (sev === "all" || a.sev === sev) &&
    (env === "all" || a.env === env) &&
    (!q || normalizeText(a.id + " " + a.title + " " + a.asset + " " + a.source + " " +
      a.technique + " " + (SEV_LABEL[a.sev] || "")).indexOf(q) !== -1));
  const sevRank = { critica: 0, alta: 1, media: 2, baixa: 3 };
  list = list.slice().sort((a, b) =>
    state.queueSort === "sla" ? a.slaMin - b.slaMin :
    state.queueSort === "age" ? a.ageMin - b.ageMin :
    state.queueSort === "severity" ? (sevRank[a.sev] - sevRank[b.sev] || b.score - a.score) :
    b.score - a.score);
  return list;
}
/** Linha da fila de um alerta (checkbox, score, SLA, ações via data-action). */
function alertRowHtml(a) {
  const checked = state.selected.has(a.id) ? " checked" : "";
  return '<article class="alert-row sev-border-' + esc(a.sev) + '" data-alert-row="' + esc(a.id) + '">' +
    '<input class="alert-check" type="checkbox" data-select-alert="' + esc(a.id) + '"' + checked +
      ' aria-label="Selecionar alerta ' + esc(a.id) + '">' +
    '<div class="priority-score"><strong aria-hidden="true">' + esc(a.score) + '</strong><span aria-hidden="true">prioridade</span>' +
    '<span class="sr-only">Score de prioridade ' + esc(a.score) + ' de 100</span></div>' +
    '<button type="button" class="alert-main" data-action="alert-detail" data-id="' + esc(a.id) + '">' +
      '<span class="alert-title"><span class="alert-id">' + esc(a.id) + "</span>" + sevBadge(a.sev) +
      '<span class="pill ' + (a.status === "Novo" ? "warn" : a.status === "Contido" ? "ok" : "") + '">' + esc(a.status) + "</span>" +
      '<span class="pill neutral">' + esc(currentTenant().short) + " · " + esc(currentEnv().short) + "</span>" +
      "<strong>" + esc(a.title) + "</strong></span>" +
      '<span class="alert-meta"><span>Ativo <b>' + esc(a.asset) + "</b></span><span>Fonte <b>" + esc(a.source) + "</b></span>" +
      "<span>" + esc(a.technique) + "</span><span>Idade <b>" + esc(a.ageMin) + ' min</b></span>' +
      '<span class="sla ' + slaClass(a.slaMin) + '">' + esc(slaText(a.slaMin)) + "</span>" +
      "<span>Resp. <b>" + esc(a.owner) + "</b></span></span></button>" +
    '<div class="alert-actions">' +
      '<button type="button" class="mini-btn primary" data-action="alert-detail" data-id="' + esc(a.id) + '">' + icon("search") + "Investigar</button>" +
      '<button type="button" class="mini-btn" data-action="alert-assign" data-id="' + esc(a.id) + '">' + icon("user") + "Atribuir</button>" +
      '<button type="button" class="mini-btn danger" data-action="alert-escalate" data-id="' + esc(a.id) + '">' + icon("arrow") + "Escalonar</button>" +
    "</div></article>";
}
/** HTML da fila filtrada (ou estado vazio); renderQueue injeta no DOM e atualiza contador/barra em lote. */
function queueHtml() {
  const list = filteredAlerts();
  if (!list.length) return '<div class="empty-state"><strong>Nenhum alerta na fila de ' + esc(currentTenant().name) + '</strong><br>com os filtros atuais. Ajuste severidade, domínio, status ou busca — alertas de outros tenants não são exibidos aqui.</div>';
  return '<div class="alert-list">' + list.map(alertRowHtml).join("") + "</div>";
}
function renderQueue() {
  const wrap = $("#queueWrap");
  const hadFocusInside = !!(wrap && wrap.contains(document.activeElement));
  if (wrap) wrap.innerHTML = queueHtml();
  if (hadFocusInside && wrap && !wrap.contains(document.activeElement)) {
    const title = $("#queueTitle");
    if (title) title.focus({ preventScroll: true });
  }
  const count = $("#queueCount");
  if (count) count.textContent = filteredAlerts().length + " de " + activeAlerts().length + " alertas · " + currentTenant().short + "/" + currentEnv().short;
  renderBulkBar();
}
/** Mostra/oculta a barra de ações em lote conforme state.selected. */
function renderBulkBar() {
  const bar = $("#bulkBar");
  if (!bar) return;
  const n = state.selected.size;
  bar.classList.toggle("visible", n > 0);
  const label = $("#bulkLabel");
  if (label) label.textContent = n + (n === 1 ? " alerta selecionado" : " alertas selecionados");
}
/** Timeline das 6 auditorias mais recentes; renderAudit injeta em #auditTimeline se existir. */
function auditHtml() {
  return '<ol class="timeline">' + activeAudit().slice(0, 6).map((e) =>
    "<li><time>" + esc(e.time) + "</time><strong>" + esc(e.title) + "</strong><span>" + esc(e.detail) + "</span></li>").join("") + "</ol>";
}
function renderAudit() {
  const el = $("#auditTimeline");
  if (el) el.innerHTML = auditHtml();
  const iam = $("#iamAuditTimeline");
  if (iam) iam.innerHTML = auditHtml();
}

/* ---------- Centro de Comando ---------- */
/** KPIs do Centro de Comando calculados da fila/contexto ativos (cartão e drawer usam a mesma fonte). */
function commandKpis() {
  const crit = activeAlerts().filter((a) => a.sev === "critica" && a.status !== "Contido").length;
  const unassigned = activeAlerts().filter((a) => a.owner === "Não atribuído").length;
  return [
    ["Alertas críticos ativos", crit, "", "▲ fila priorizada", "bad", 0, false],
    ["Sem responsável", unassigned, "", "atribuir agora", "bad", 0, false],
    ["MTTD médio", 18, " min", "▼ 22%", "good", 0, false],
    ["MTTR médio", 4.6, " h", "▼ 15%", "good", 1, false],
    ["SLA cumprido", 93.5, "%", "▲ 2,4 pp", "good", 1, false],
    ["IOCs com match", 17, "", "▼ 5 no período", "good", 0, true]
  ];
}
/** KPI de seção já escalado p/ tenant/ambiente, com o texto final exibido no cartão. */
function displayedKpi(sec, kpi, factor) {
  const copy = kpi.slice();
  const tenantScale = currentTenant().scale * currentEnv().scale;
  if (sec.id === "executivo" && kpi[0] === "Índice de postura") copy[1] = currentTenant().posture;
  else if (sec.id !== "comando" && sec.id !== "iam" &&
           ["%", "/100", " min", " h"].indexOf(kpi[2]) === -1 && !kpi[6]) {
    copy[1] = Math.max(1, Math.round(kpi[1] * tenantScale));
  }
  const value = copy[6] ? copy[1] * factor : copy[1];
  return { kpi: copy, value: value, text: fmt(value, copy[5]) + copy[2] };
}
/** HTML completo do Centro de Comando (hero, fila, ações rápidas, saúde, MITRE, auditoria). */
function commandHtml(factor, periodLabel) {
  const mitre = sectionById("mitre").mitre;
  const crit = activeAlerts().filter((a) => a.sev === "critica" && a.status !== "Contido").length;
  const kpis = commandKpis();
  const kpiIcons = ["alert", "user", "activity", "clock", "check", "target"];
  const statuses = ["Todos", "Novo", "Em análise", "Escalonado", "Contido"];
  const t = currentTenant(), e = currentEnv(), firstCrit = activeAlerts().find((a) => a.sev === "critica") || activeAlerts()[0];
  const coverage = Math.round((90 + t.posture / 20) * 10) / 10;
  return '' +
  '<div class="command-hero">' +
    '<section class="hero-main" aria-label="Situação operacional de ' + esc(t.name) + '">' +
      '<span class="hero-kicker">' + esc(t.name) + " · " + esc(e.label) + ' · dados isolados</span>' +
      "<h2>" + crit + " alertas críticos exigem decisão neste turno</h2>" +
      "<p>Contexto exclusivo de <strong>" + esc(t.short) + "</strong> (" + esc(t.code) + "): nenhum alerta de outro cliente entra nesta fila. " +
      "Prioridade recomendada: investigar " + esc(firstCrit.id) + " em <strong>" + esc(firstCrit.asset) + "</strong>, validar contenção em dry-run e só então aprovar isolamento.</p>" +
      '<div class="hero-actions">' +
        '<button type="button" class="btn btn-on-dark" data-action="alert-detail" data-id="' + esc(firstCrit.id) + '">' + icon("search") + "Investigar " + esc(firstCrit.id) + "</button>" +
        '<button type="button" class="btn btn-outline-dark" data-action="quick" data-id="isolate">' + icon("ban") + "Isolar endpoint (aprovação)</button>" +
        '<button type="button" class="btn btn-outline-dark" data-action="goto" data-target="iam">' + icon("key") + "IAM &amp; Tenants</button>" +
      "</div></section>" +
    '<div class="hero-stat danger"><span>Postura · ' + esc(t.short) + "</span><strong>" + t.posture + '/100</strong><small>meta 90 · ' + esc(t.segment) + "</small></div>" +
    '<div class="hero-stat info"><span>Ingestão · ' + esc(e.short) + '</span><strong id="heroEps">' + fmt(Math.round(t.eps * e.scale)) + '</strong><small>eventos/segundo neste tenant</small></div>' +
    '<div class="hero-stat good"><span>Cobertura de ativos</span><strong>' + fmt(coverage, 1) + '%</strong><small>' + fmt(t.collectors[0]) + "/" + fmt(t.collectors[1]) + " coletores reportando</small></div>" +
  "</div>" +

  '<div class="kpi-grid" role="group" aria-label="Indicadores operacionais">' +
    kpis.map((k, i) => kpiHtml(k, factor, "comando", i, kpiIcons[i])).join("") + "</div>" +

  '<div class="grid-command"><div class="stack">' +
    '<section class="card" id="queueCard" aria-labelledby="queueTitle">' +
      '<div class="card-head"><div><h3 id="queueTitle" tabindex="-1">' + icon("bell") + "Fila de alertas priorizada</h3>" +
      '<p class="card-sub">Fila exclusiva do tenant ativo. Score combina severidade, ativo, CTI, exploração e SLA.</p></div>' +
      '<span class="pill" id="queueCount"></span></div>' +
      '<div class="queue-toolbar"><div class="chip-row" role="group" aria-label="Filtrar por status">' +
        statuses.map((s) => '<button type="button" class="chip" data-action="queue-status" data-status="' + esc(s) +
          '" aria-pressed="' + (state.queueStatus === s) + '">' + esc(s) + "</button>").join("") + "</div>" +
        '<div class="queue-tools"><button type="button" class="mini-btn" data-action="bulk-select-visible">Selecionar visíveis</button>' +
        '<label for="queueSort">Ordenar</label>' +
        '<select id="queueSort"><option value="score">Prioridade</option><option value="sla">SLA mais urgente</option>' +
        '<option value="severity">Severidade</option><option value="age">Mais recentes</option></select></div></div>' +
      '<div class="bulk-bar" id="bulkBar"><strong id="bulkLabel" role="status" aria-live="polite">0 selecionados</strong>' +
        '<button type="button" class="btn btn-on-dark" data-action="bulk-assign">Atribuir a mim</button>' +
        '<button type="button" class="btn btn-outline-dark" data-action="bulk-escalate">Escalonar (aprovação)</button>' +
        '<button type="button" class="btn btn-outline-dark" data-action="bulk-clear">Limpar seleção</button></div>' +
      '<div id="queueWrap">' + queueHtml() + "</div></section>" +

    '<div class="grid-2">' +
      '<section class="card"><h3>' + icon("activity") + 'Volume de alertas</h3><p class="card-sub">Tendência sintética · ' + esc(periodLabel) + ".</p>" +
        lineChart([180,205,190,232,214,168,150,198,221,207,186,172].map((v) => Math.round(v * factor)), "Volume de alertas no período") + "</section>" +
      '<section class="card"><h3>' + icon("chart") + 'Alertas por severidade</h3><p class="card-sub">Distribuição da fila e do período.</p>' +
        donutChart([["Crítica", Math.round(58 * factor) || 7], ["Alta", Math.round(214 * factor)], ["Média", Math.round(612 * factor)], ["Baixa", Math.round(400 * factor)]], "Alertas por severidade") + "</section>" +
    "</div>" +

    '<section class="card"><div class="card-head"><div><h3>' + icon("grid") + "Mapa MITRE ATT&amp;CK</h3>" +
      '<p class="card-sub">Cobertura de detecção por tática. Clique numa célula para ver lacunas e ações.</p></div>' +
      '<button type="button" class="mini-btn" data-action="goto" data-target="mitre">Abrir MITRE ' + icon("arrow") + "</button></div>" +
      mitreHtml(mitre, true) + "</section>" +
  "</div>" +

  '<div class="stack">' +
    '<section class="card" aria-labelledby="quickTitle"><h3 id="quickTitle">' + icon("zap") + "Ações rápidas</h3>" +
      '<p class="card-sub">Alvos do tenant ativo; papel sem permissão é bloqueado (RBAC). Toda ação destrutiva pede aprovação e nasce em <strong>dry-run</strong>.</p>' +
      '<div class="quick-grid">' + activeQuickActions().map((a) =>
        '<button type="button" class="quick-action" data-action="quick" data-id="' + esc(a.id) + '">' +
        '<span class="qa-icon">' + icon(a.icon) + "</span><span><strong>" + esc(a.label) + "</strong><span>" + esc(a.hint) +
        '</span></span><span class="approval-tag">Aprovação</span></button>').join("") + "</div></section>" +

    '<section class="card" aria-labelledby="healthTitle"><h3 id="healthTitle">' + icon("activity") + "Saúde da operação</h3>" +
      '<p class="card-sub">Coleta, detecção, CTI e automação do tenant ativo.</p><div class="health-list">' +
      activeHealth().map((h, i) => '<button type="button" class="health-item" data-action="health" data-index="' + i +
        '" style="background:none;border:0;text-align:left;color:inherit;padding:0" aria-label="Detalhe de ' + esc(h.label) +
        ': ' + esc(h.status) + ', ' + h.pct + ' por cento">' +
        '<span class="qa-icon">' + icon(h.icon) + "</span><span><strong>" + esc(h.label) + "</strong><span>" + esc(h.detail) + "</span></span>" +
        '<span class="pill ' + (h.status === "Saudável" ? "ok" : "warn") + '" aria-hidden="true">' + esc(h.status) + "</span>" +
        '<span class="meter" aria-hidden="true"><i style="width:' + h.pct + '%"></i></span></button>').join("") +
      "</div></section>" +

    '<section class="card" aria-labelledby="riskTitle"><h3 id="riskTitle">' + icon("alert") + "Ativos em maior risco</h3>" +
      '<p class="card-sub">Clique para abrir contexto e ações recomendadas.</p><div class="risk-list">' +
      activeRiskyAssets().map((r, i) => '<button type="button" class="risk-item" data-action="risk" data-index="' + i + '">' +
        sevBadge(r.sev) + "<span><strong>" + esc(r.name) + "</strong><span>" + esc(r.detail) + "</span></span>" +
        '<strong><span class="sr-only">Score de risco </span>' + r.score + "</strong></button>").join("") + "</div></section>" +

    '<section class="card" aria-labelledby="auditTitle"><div class="card-head"><div><h3 id="auditTitle">' + icon("file") +
      'Auditoria recente</h3><p class="card-sub">Trilha somente deste tenant/ambiente: quem fez, o quê, com qual aprovação.</p></div>' +
      '<button type="button" class="mini-btn" data-action="export-audit">' + icon("file") + "Exportar</button></div>" +
      '<div id="auditTimeline">' + auditHtml() + "</div></section>" +
  "</div></div>" +

  '<section class="card"><div class="card-head"><div><h3>' + icon("network") + "Mapa operacional</h3>" +
    '<p class="card-sub">Fluxo sintético do tenant ativo: usuários, perímetro, identidade, servidores, cloud e OT — sem tráfego de outros clientes.</p></div>' +
    '<button type="button" class="mini-btn" data-action="goto" data-target="rede">Abrir Rede/NDR ' + icon("arrow") + "</button></div>" +
    topologySvg() + "</section>";
}

/* ---------- Administração IAM & Tenants ---------- */
const ABAC_SCENARIOS = [
  { id:"mesmo-tenant", label:"N2 · mesmo tenant · dispositivo gerenciado", decision:"Permitir",
    detail:"tenant_id da sessão = tenant_id do recurso, MFA válido e risco baixo: acesso liberado e auditado." },
  { id:"outro-tenant", label:"Especialista central · tenant não designado", decision:"Negar",
    detail:"Pool central só acessa tenants designados (Cliente A/C). Cliente B é negado antes de qualquer consulta de dados." },
  { id:"producao-risco", label:"Produção · risco alto · fora do turno", decision:"Step-up MFA + aprovação",
    detail:"Atributos de risco/horário elevam a exigência: novo MFA resistente a phishing e aprovação do coordenador." },
  { id:"auditor-acao", label:"Auditor · tentar isolar endpoint", decision:"Negar (somente leitura)",
    detail:"RBAC do auditor não inclui contenção; a tentativa é registrada na auditoria do tenant." }
];
const permCell = (v) => v === true ? '<span class="perm perm-yes">Permitido</span>'
  : v === "cond" ? '<span class="perm perm-cond">Condicional</span>' : '<span class="perm perm-no">Negado</span>';
/** Banner de contexto exibido em toda tela: deixa explícito o isolamento por tenant. */
function contextBannerHtml() {
  const t = currentTenant(), e = currentEnv(), r = currentRole();
  return '<div class="context-banner" role="note" aria-label="Contexto ativo e isolamento de dados">' +
    icon("lock") + "<span><strong>" + esc(t.name) + " · " + esc(e.label) + " · " + esc(r.label) + "</strong> — " +
    "você está vendo somente dados sintéticos deste cliente/ambiente. Trocar o tenant no topo limpa busca/seleção e recarrega fila, KPIs, busca e auditoria sem misturar clientes.</span>" +
    '<span class="pill ok">' + esc(t.code) + " · isolado</span></div>";
}
/** Diagrama SVG do isolamento: tenants -> gateway IAM (RBAC/ABAC) -> dados segregados. */
function isolationSvg() {
  const box = (x, y, title, sub, color) =>
    '<g><rect x="' + x + '" y="' + y + '" width="150" height="54" rx="12" fill="#fff" stroke="' + color + '" stroke-width="2"/>' +
    '<text x="' + (x + 75) + '" y="' + (y + 23) + '" text-anchor="middle" font-size="12.5" font-weight="750" fill="#0a1f38">' + esc(title) + "</text>" +
    '<text x="' + (x + 75) + '" y="' + (y + 40) + '" text-anchor="middle" font-size="10.5" fill="#5b728e">' + esc(sub) + "</text></g>";
  return '<svg class="topology iam-diagram" viewBox="0 0 640 250" role="img" focusable="false" aria-label="Isolamento multi-tenant: Cliente A, B e C passam pelo gateway IAM com RBAC e ABAC e acessam somente seus dados segregados, sem caminho entre clientes">' +
    '<defs><marker id="arrIam" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto"><path d="M0 0L10 5L0 10z" fill="#8499b1" stroke="none"/></marker></defs>' +
    '<path d="M170 47h70M170 125h70M170 203h70M400 47h70M400 125h70M400 203h70" stroke="#b9d2e8" stroke-width="2" fill="none" marker-end="url(#arrIam)"/>' +
    box(20, 20, "Cliente A", "tenant-a", "#00a8d8") + box(20, 98, "Cliente B", "tenant-b", "#d99a00") + box(20, 176, "Cliente C", "tenant-c", "#07875f") +
    box(245, 98, "Gateway IAM", "RBAC + ABAC + MFA", "#0a2a52") +
    box(470, 20, "Dados A", "RLS + chave própria", "#00a8d8") + box(470, 98, "Dados B", "schema separado", "#d99a00") + box(470, 176, "Dados C", "índice dedicado", "#07875f") +
    "</svg>";
}
/** KPIs IAM do tenant ativo (cartão e drawer usam a mesma fonte). */
function iamKpis() {
  const t = currentTenant(), e = currentEnv();
  return [
    ["Tenants ativos", 3, "", "Cliente A · B · C", "flat", 0, false],
    ["Usuários · " + t.short, t.users, "", "somente tenant ativo", "flat", 0, false],
    ["Cobertura MFA · " + t.short, t.mfa, "%", "meta 100%", t.mfa >= 97 ? "good" : "bad", 1, false],
    ["Sessões ativas · " + t.short, t.sessions, "", e.label + " · revogáveis", "flat", 0, false],
    ["Contas privilegiadas", t.privileged, "", "revisão periódica", "flat", 0, false],
    ["Postura · " + t.short, t.posture, "/100", t.plan, t.posture >= 85 ? "good" : "bad", 0, false]
  ];
}
/** HTML da tela Administração IAM & Tenants (tudo sintético, sem rede). */
function iamHtml(sec, factor, periodLabel) {
  const t = currentTenant(), e = currentEnv(), r = currentRole();
  const kpis = iamKpis();
  const rbacCols = ["Ver / investigar", "Atribuir", "Solicitar playbook", "Aprovar destrutivo", "Admin. IAM/tenants", "Auditoria / exportar", "Break-glass"];
  const rbacRows = {
    "soc-n1": [true, true, "cond", false, false, false, false],
    "soc-n2": [true, true, true, false, false, true, false],
    "soc-n3": [true, true, true, true, false, true, "cond"],
    "soc-coord": [true, true, true, true, true, true, "cond"],
    "especialista-central": ["cond", "cond", "cond", "cond", false, "cond", false],
    "admin-iam": [true, false, true, true, true, true, "cond"],
    "auditor": [true, false, false, false, false, true, false]
  };
  const specialists = [
    ["Esp. Forense (lab)", "DFIR / endpoint", "Cliente A · Cliente C", "JIT 4 h · MFA WebAuthn", "Ativo neste turno"],
    ["Esp. Cloud (lab)", "CSPM / IAM cloud", "Cliente A · Cliente C", "JIT por caso aprovado", "Sob demanda"],
    ["Esp. OT (lab)", "Rede industrial", "Cliente B (designação separada)", "Janela de manutenção", "Não acessa A/C"],
    ["Esp. CTI (lab)", "Inteligência de ameaças", "Todos, sem dados brutos do cliente", "IOCs anonimizados", "Ativo"]
  ];
  const sessions = [
    ["operador." + t.suffix + "01", r.label, "Notebook gerenciado (lab)", "MFA válido", "há 38 min", "Baixo"],
    ["analista." + t.suffix + "02", "Analista SOC N2", "VDI corporativa (lab)", "MFA válido", "há 1 h 12 min", "Baixo"],
    ["svc-coletor-" + t.suffix, "Conta de serviço", "Coletor " + t.code, "Certificado mTLS", "contínua", "Médio"],
    ["auditor." + t.suffix, "Auditor (somente leitura)", "Navegador gerenciado (lab)", "MFA válido", "há 22 min", "Baixo"]
  ];
  const bg = state.breakGlassByContext[contextKey()];
  const abac = state.abacResult || ABAC_SCENARIOS[0];
  return '' +
  '<div class="iam-hero"><section class="hero-main" aria-label="Contexto IAM ativo">' +
    '<span class="hero-kicker">Multi-tenant · identidade · isolamento</span>' +
    "<h2>" + esc(t.name) + " em " + esc(e.label) + ", como " + esc(r.label) + "</h2>" +
    "<p>Um SOC central atende vários clientes, mas cada sessão fica presa a <strong>um tenant</strong>: " +
    "o <code>tenant_id</code> acompanha login, consultas, filas, cache, arquivos e auditoria. Trocar de cliente troca o contexto inteiro — nunca mistura dados.</p>" +
    '<div class="hero-actions"><button type="button" class="btn btn-on-dark" data-action="goto" data-target="comando">' + icon("command") + "Operar " + esc(t.short) + "</button>" +
    '<button type="button" class="btn btn-outline-dark" data-action="export-audit">' + icon("file") + "Exportar auditoria do tenant</button></div></section>" +
    '<div class="hero-stat info"><span>Federação · ' + esc(t.short) + "</span><strong>" + esc(t.idp) + "</strong><small>" + esc(t.idpDetail) + "</small></div>" +
    '<div class="hero-stat good"><span>MFA · ' + esc(t.short) + "</span><strong>" + fmt(t.mfa, 1) + '%</strong><small>' + fmt(t.users) + " usuários · " + fmt(t.privileged) + " privilegiados</small></div>" +
    '<div class="hero-stat danger"><span>Break-glass</span><strong>' + (bg ? "Ativo (simulado)" : "Selado") + "</strong><small>dupla aprovação · TTL 30 min · alerta ao SOC</small></div></div>" +

  '<div class="kpi-grid" role="group" aria-label="Indicadores IAM do tenant ativo">' +
    kpis.map((k, i) => kpiHtml(k, 1, "iam", i, "key")).join("") + "</div>" +

  '<section class="card iam-block" aria-labelledby="tenantCardsTitle"><div class="card-head"><div>' +
    '<h3 id="tenantCardsTitle">' + icon("layers") + "Clientes / tenants</h3>" +
    '<p class="card-sub">Selecione para trocar o contexto inteiro da operação. O tenant ativo fica destacado; os demais não têm dados carregados nesta tela.</p></div></div>' +
    '<div class="tenant-grid">' + TENANTS.map((x) => {
      const active = x.id === t.id, allowed = roleCanAccessTenant(r, x.id);
      return '<button type="button" class="tenant-card-btn' + (active ? " active" : "") + '" data-action="tenant-switch" data-tenant="' + esc(x.id) +
        '" aria-pressed="' + active + '" aria-label="Ativar ' + esc(x.name) + (active ? " (ativo)" : "") + (allowed ? "" : " — sem designação para o papel atual") + '">' +
        '<span class="tenant-card-top"><strong>' + esc(x.name) + '</strong><span class="pill ' + (active ? "ok" : allowed ? "neutral" : "warn") + '">' +
        (active ? "Ativo" : allowed ? x.status : "Sem designação") + "</span></span>" +
        /* Sem designação, nem metadado do cliente aparece (usuários,
           MFA, postura, IdP, retenção são informação do tenant). */
        (allowed
          ? "<span>" + esc(x.code) + " · " + esc(x.segment) + " · " + esc(x.plan) + "</span>" +
            "<span>" + fmt(x.users) + " usuários · MFA " + fmt(x.mfa, 1) + "% · postura " + x.posture + "/100</span>" +
            "<span>" + esc(x.idpDetail) + "</span><span>" + esc(x.isolation) + " · retenção " + esc(x.retention) + "</span>"
          : "<span>Sem designação para o papel atual — metadados ocultos.</span>") +
        "</button>";
    }).join("") + "</div>" +
    '<div class="table-wrap iam-table-wrap"><table data-section="iam"><caption>' + esc(sec.table.caption) + " · contexto: " + esc(t.short) + "</caption><thead><tr>" +
      sec.table.cols.map((c) => '<th scope="col">' + esc(c) + "</th>").join("") + '<th scope="col">Contexto</th></tr></thead><tbody>' +
      sec.table.rows.map((row, i) => '<tr data-sev="' + esc(row.sev || "") + '" data-env="identidade" data-text="' +
        esc(row.cells.map(plainCell).join(" ").toLowerCase()) + '">' +
        row.cells.map((c) => "<td>" + cellHtml(c) + "</td>").join("") +
        '<td><button type="button" class="mini-btn' + (TENANTS[i].id === t.id ? " primary" : "") + '" data-action="tenant-switch" data-tenant="' + esc(TENANTS[i].id) + '">' +
        (TENANTS[i].id === t.id ? "Ativo" : "Ativar") + "</button></td></tr>").join("") +
      '<tr class="empty-row" hidden><td colspan="' + (sec.table.cols.length + 1) + '">Nenhum tenant corresponde aos filtros atuais.</td></tr>' +
    "</tbody></table></div></section>" +

  '<div class="grid-2">' +
  '<section class="card iam-block" aria-labelledby="rbacTitle"><h3 id="rbacTitle">' + icon("shield") + "Matriz RBAC</h3>" +
    '<p class="card-sub">Papel atual destacado: <strong>' + esc(r.label) + "</strong> — " + esc(r.scope) + ". “Condicional” exige aprovação, designação de tenant ou step-up.</p>" +
    '<div class="table-wrap"><table class="iam-matrix"><caption>Permissões por papel (simuladas e aplicadas aos botões desta demo)</caption><thead><tr><th scope="col">Papel</th>' +
      rbacCols.map((c) => '<th scope="col">' + esc(c) + "</th>").join("") + '<th scope="col">Usar</th></tr></thead><tbody>' +
      ROLES.map((role) => '<tr' + (role.id === r.id ? ' class="current-role"' : "") + '><th scope="row">' + esc(role.label) +
        (role.tenants ? "<small>somente Cliente A/C</small>" : "") + "</th>" +
        rbacRows[role.id].map((v) => "<td>" + permCell(v) + "</td>").join("") +
        '<td><button type="button" class="mini-btn' + (role.id === r.id ? " primary" : "") + '" data-action="role-switch" data-role="' + esc(role.id) + '">' +
        (role.id === r.id ? "Atual" : "Assumir") + "</button></td></tr>").join("") +
    "</tbody></table></div></section>" +

  '<section class="card iam-block" aria-labelledby="abacTitle"><h3 id="abacTitle">' + icon("target") + "Políticas ABAC</h3>" +
    '<p class="card-sub">Além do papel, a decisão usa atributos da sessão, do recurso e do ambiente — avaliados a cada ação.</p>' +
    '<ul class="policy-list">' +
      "<li><strong>tenant_id</strong><span>Sessão e recurso precisam ter o mesmo tenant; divergência nega antes da consulta.</span></li>" +
      "<li><strong>Ambiente</strong><span>Produção exige MFA forte; homologação/laboratório não acessam dados de produção.</span></li>" +
      "<li><strong>Dispositivo e rede</strong><span>Endpoint gerenciado + rede conhecida; fora disso, step-up MFA ou negação.</span></li>" +
      "<li><strong>Risco e horário</strong><span>Risco alto ou fora do turno pede aprovação do coordenador.</span></li>" +
      "<li><strong>Classificação do dado</strong><span>Dados sensíveis do cliente exigem finalidade/caso vinculado e exportação auditada.</span></li></ul>" +
    '<div class="chip-row" role="group" aria-label="Simular decisão ABAC">' +
      ABAC_SCENARIOS.map((s) => '<button type="button" class="chip" data-action="abac-scenario" data-scenario="' + esc(s.id) +
        '" aria-pressed="' + (abac.id === s.id) + '">' + esc(s.label) + "</button>").join("") + "</div>" +
    '<div class="abac-result" id="abacResult" role="status" aria-live="polite"><strong>Decisão: ' + esc(abac.decision) + "</strong><span>" + esc(abac.detail) + "</span></div></section></div>" +

  '<section class="card iam-block" aria-labelledby="specialistsTitle"><h3 id="specialistsTitle">' + icon("user") + "Especialistas centralizados (SOC central / MSSP)</h3>" +
    '<p class="card-sub">Pool compartilhado de especialistas, acesso <strong>just-in-time</strong> e um tenant por vez: designação explícita, expiração curta, MFA forte e auditoria no cliente atendido. Sem designação, nem a lista de alertas aparece.</p>' +
    '<div class="table-wrap"><table><caption>Especialistas e designações sintéticas</caption><thead><tr><th scope="col">Especialista</th><th scope="col">Especialidade</th><th scope="col">Tenants designados</th><th scope="col">Acesso</th><th scope="col">Status</th></tr></thead><tbody>' +
      specialists.map((s) => "<tr>" + s.map((c, i) => i === 0 ? '<th scope="row">' + esc(c) + "</th>" : "<td>" + esc(c) + "</td>").join("") + "</tr>").join("") +
    "</tbody></table></div></section>" +

  '<section class="card iam-block" aria-labelledby="federationTitle"><h3 id="federationTitle">' + icon("key") + "Federação MFA · OIDC · SAML</h3>" +
    '<p class="card-sub">Cada cliente federa com seu IdP; grupos do IdP viram papéis RBAC e o provisionamento é por SCIM/JIT. Teste abaixo é local/simulado — nenhuma rede é chamada.</p>' +
    '<div class="tenant-grid">' + TENANTS.map((x) => {
      const allowed = roleCanAccessTenant(r, x.id);
      return '<article class="federation-card' + (x.id === t.id ? " active" : "") + '"><span class="tenant-card-top"><strong>' + esc(x.short) + (allowed ? " · " + esc(x.idp) : "") + '</strong>' +
      '<span class="pill ' + (x.id === t.id ? "ok" : allowed ? "neutral" : "warn") + '">' + (x.id === t.id ? "Tenant ativo" : allowed ? x.code : "Sem designação") + "</span></span>" +
      (allowed
        ? "<span>" + esc(x.idpDetail) + "</span><span>MFA " + fmt(x.mfa, 1) + "% · step-up em ações destrutivas · sessão vinculada ao tenant</span>" +
          '<button type="button" class="mini-btn" data-action="iam-test" data-tenant="' + esc(x.id) + '">' + icon("check") + "Testar federação (simulado)</button>"
        : "<span>Federação oculta sem designação para este tenant.</span>") +
      "</article>";
    }).join("") +
    "</div></section>" +

  '<div class="grid-2">' +
  '<section class="card iam-block" aria-labelledby="sessionsTitle"><h3 id="sessionsTitle">' + icon("monitor") + "Sessões ativas · " + esc(t.short) + "</h3>" +
    '<p class="card-sub">Somente sessões de ' + esc(t.code) + "/" + esc(e.short) + ". Revogar exige papel de administração IAM/coordenação e aprovação.</p>" +
    '<div class="table-wrap"><table><caption>Sessões sintéticas do tenant ativo</caption><thead><tr><th scope="col">Identidade</th><th scope="col">Papel</th><th scope="col">Dispositivo</th><th scope="col">Autenticação</th><th scope="col">Início</th><th scope="col">Risco</th><th scope="col">Ação</th></tr></thead><tbody>' +
      sessions.map((s, i) => {
        const sid = t.id + ":" + e.id + ":" + i, revoked = !!state.sessionsRevoked[sid];
        return "<tr>" + s.map((c, j) => j === 0 ? '<th scope="row">' + esc(c) + "</th>" : "<td>" + esc(c) + "</td>").join("") +
          '<td>' + (revoked ? '<span class="pill warn">Revogada</span>'
            : '<button type="button" class="mini-btn danger" data-action="session-revoke" data-session="' + esc(sid) + '" data-identity="' + esc(s[0]) + '">Revogar</button>') + "</td></tr>";
      }).join("") +
    "</tbody></table></div></section>" +

  '<section class="card iam-block break-glass" aria-labelledby="breakGlassTitle"><h3 id="breakGlassTitle">' + icon("alert") + "Break-glass (acesso emergencial)</h3>" +
    '<p class="card-sub">Conta de emergência selada por tenant, fora do uso diário. Quebrar o selo exige justificativa, dupla aprovação (N3 + coordenação), MFA de hardware, TTL de 30 minutos, alerta imediato ao SOC e revisão pós-uso obrigatória.</p>' +
    '<ul class="policy-list"><li><strong>Status em ' + esc(t.short) + '</strong><span>' + (bg ? "Ativo (simulado) até o fim do TTL; toda ação está sendo auditada." : "Selado. Nenhum acesso emergencial em curso.") + "</span></li>" +
    "<li><strong>Seu papel</strong><span>" + esc(r.label) + (can("breakGlass") ? " pode solicitar, com dupla aprovação." : " não pode solicitar break-glass.") + "</span></li>" +
    "<li><strong>Escopo</strong><span>Somente " + esc(t.code) + "/" + esc(e.short) + "; não concede acesso a outros clientes.</span></li></ul>" +
    '<button type="button" class="btn btn-danger" data-action="break-glass">' + icon("key") + (bg ? "Revisar break-glass ativo" : "Solicitar break-glass (aprovação)") + "</button></section></div>" +

  '<div class="grid-2">' +
  '<section class="card iam-block" aria-labelledby="isolationTitle"><h3 id="isolationTitle">' + icon("lock") + "Isolamento entre tenants</h3>" +
    '<p class="card-sub">Defesa em profundidade para que um cliente nunca veja, altere ou infira dados de outro.</p>' + isolationSvg() +
    '<ul class="policy-list">' +
      "<li><strong>Dados</strong><span>" + esc(t.isolation) + "; tenant_id obrigatório em toda consulta.</span></li>" +
      "<li><strong>Criptografia</strong><span>" + esc(t.key) + ".</span></li>" +
      "<li><strong>Filas, cache e arquivos</strong><span>Namespaces por tenant; exportações nomeadas e auditadas por cliente.</span></li>" +
      "<li><strong>Testes</strong><span>Casos cross-tenant (ler/escrever/buscar outro cliente) devem falhar e gerar alerta.</span></li>" +
      "<li><strong>Retenção</strong><span>" + esc(t.retention) + " em " + esc(t.region) + " para " + esc(t.short) + ".</span></li></ul></section>" +

  '<section class="card iam-block" aria-labelledby="iamAuditTitle"><div class="card-head"><div><h3 id="iamAuditTitle">' + icon("file") +
    'Auditoria IAM · ' + esc(t.short) + '</h3><p class="card-sub">Login federado, troca de tenant/papel, JIT, sessões, break-glass e negações — só deste contexto (' + esc(periodLabel) + ").</p></div>" +
    '<button type="button" class="mini-btn" data-action="export-audit">' + icon("file") + "Exportar</button></div>" +
    '<div id="iamAuditTimeline">' + auditHtml() + "</div></section></div>";
}

/** HTML de uma seção: comando/IAM têm telas próprias; demais montam KPIs/gráficos/tabela sintéticos do tenant ativo. */
function sectionHtml(sec, factor, periodLabel) {
  if (sec.id === "comando") {
    return '<div class="panel-head"><div><h2>Centro de Comando <span class="accent">· ' + esc(currentTenant().short) + " / " + esc(currentEnv().label) + '</span></h2>' +
      "<p>" + esc(sec.desc) + " Período: " + esc(periodLabel) + ".</p></div>" +
      '<div class="panel-actions"><button type="button" class="btn btn-ghost" data-action="goto" data-target="operacoes">' + icon("bell") + "Fila completa</button>" +
      '<button type="button" class="btn btn-primary" data-action="new-case">' + icon("file") + "Novo caso</button></div></div>" +
      contextBannerHtml() + commandHtml(factor, periodLabel);
  }
  if (sec.id === "iam") {
    return '<div class="panel-head"><div><h2>' + esc(sec.title) + ' <span class="accent">· ' + esc(sec.accent) + "</span></h2>" +
      "<p>" + esc(sec.desc) + " Período: " + esc(periodLabel) + ".</p></div>" +
      '<div class="panel-actions"><button type="button" class="btn btn-ghost" data-action="goto" data-target="comando">' + icon("command") + "Voltar ao comando</button>" +
      '<button type="button" class="btn btn-primary" data-action="export-audit">' + icon("file") + "Exportar auditoria</button></div></div>" +
      contextBannerHtml() + iamHtml(sec, factor, periodLabel);
  }
  const tenantScale = currentTenant().scale * currentEnv().scale;
  const noScale = ["sla", "compliance", "vulnerabilidades"].indexOf(sec.id) !== -1;
  const trend = sec.trend.map((v) => Math.round(v * (noScale ? tenantScale : factor) * 10) / 10);
  const bars = sec.bars.map((d) => [d[0], Math.max(1, Math.round(d[1] * (noScale ? tenantScale : factor)))]);
  const env = sec.id === "cloud" ? "cloud" : sec.id === "ot" ? "ot" : sec.id === "identidade" ? "identidade" : "producao";
  let extra = "";
  if (sec.mitre) {
    extra = '<section class="card" style="margin-bottom:var(--gap)" aria-label="Mapa de cobertura MITRE ATT&amp;CK">' +
      "<h3>" + icon("grid") + "Mapa de cobertura por tática</h3>" +
      '<p class="card-sub">Clique numa tática para ver cobertura, detecções, lacunas e próxima ação.</p>' +
      mitreHtml(sec.mitre, false) + "</section>";
  }
  const donut = sec.id === "executivo"
    ? '<section class="card"><h3>' + icon("chart") + 'Distribuição de incidentes</h3><p class="card-sub">Participação por categoria.</p>' +
      donutChart(bars, "Distribuição de incidentes por categoria") + "</section>" : "";
  const tenantKpis = sec.kpis.map((k) => displayedKpi(sec, k, factor).kpi);
  return '<div class="panel-head"><div><h2>' + esc(sec.title) + ' <span class="accent">· ' + esc(sec.accent) + "</span></h2>" +
    "<p>" + esc(sec.desc) + " Período: " + esc(periodLabel) + " · " + esc(currentTenant().name) + ".</p></div>" +
    '<div class="panel-actions"><button type="button" class="btn btn-ghost" data-action="goto" data-target="comando">' + icon("command") + "Voltar ao comando</button>" +
    '<button type="button" class="btn btn-primary" data-action="section-action" data-section="' + esc(sec.id) + '">' + icon("zap") + "Ação recomendada</button></div></div>" +
    contextBannerHtml() +
    '<div class="kpi-grid">' + tenantKpis.map((k, i) => kpiHtml(k, factor, sec.id, i, sec.icon)).join("") + "</div>" +
    '<div class="grid-2">' +
      '<section class="card"><h3>' + icon("activity") + esc(sec.trendTitle) + '</h3><p class="card-sub">Tendência sintética de ' + esc(currentTenant().short) + ' no período.</p>' +
        lineChart(trend, sec.trendTitle) + "</section>" +
      '<section class="card"><h3>' + icon("chart") + esc(sec.barsTitle) + '</h3><p class="card-sub">Totais sintéticos de ' + esc(currentTenant().short) + ' no período.</p>' +
        barChart(bars, sec.barsTitle) + "</section>" + donut + "</div>" + extra +
    '<section class="card"><div class="card-head"><div><h3>' + icon("layers") + "Registros operacionais</h3>" +
      '<p class="card-sub">Registros somente de ' + esc(currentTenant().name) + '. Clique numa linha ou no botão Investigar para abrir o detalhe.</p></div></div>' +
      '<div class="table-wrap"><table data-section="' + esc(sec.id) + '"><caption>' + esc(sec.table.caption) + " · " + esc(currentTenant().short) + "</caption><thead><tr>" +
      sec.table.cols.map((c) => '<th scope="col">' + esc(c) + "</th>").join("") + '<th scope="col">Ação</th></tr></thead><tbody>' +
      sec.table.rows.map((r, i) => '<tr class="clickable" data-section="' + esc(sec.id) +
        '" data-index="' + i + '" data-sev="' + esc(r.sev || "") + '" data-env="' + env + '" data-text="' +
        esc(r.cells.map(plainCell).join(" ").toLowerCase()) + '">' +
        r.cells.map((c) => "<td>" + cellHtml(c) + "</td>").join("") +
        '<td><button type="button" class="mini-btn" data-action="row" data-section="' + esc(sec.id) +
        '" data-index="' + i + '" aria-label="Investigar ' + esc(plainCell(r.cells[0])) + '">Investigar →</button></td></tr>').join("") +
      '<tr class="empty-row" hidden><td colspan="' + (sec.table.cols.length + 1) + '">Nenhum registro deste tenant corresponde aos filtros atuais.</td></tr>' +
      "</tbody></table></div></section>";
}

/* ---------- Navegação / render ---------- */
/** Monta a navegação lateral (abas) a partir de NAV_GROUPS/SECTIONS em #navGroups. */
function buildNav() {
  $("#navGroups").innerHTML = NAV_GROUPS.map((g) =>
    '<div class="nav-group"><div class="nav-group-title">' + esc(g.title) + '</div><ul class="nav-list" role="tablist" aria-label="' + esc(g.title) + '">' +
    g.items.map((id) => {
      const sec = sectionById(id);
      const badge = id === "iam" ? "3" : id === "comando"
        ? String(activeAlerts().filter((a) => a.sev === "critica" && a.status !== "Contido").length)
        : sec.badge ? String(Math.max(1, Math.round(Number(sec.badge) * currentTenant().scale * currentEnv().scale))) : "";
      return '<li role="presentation"><button type="button" role="tab" id="tab-' + esc(id) + '" aria-controls="panel-' + esc(id) +
        '" aria-selected="' + (id === state.activeId) + '" tabindex="' + (id === state.activeId ? "0" : "-1") +
        '" data-nav="' + esc(id) + '" aria-label="' + esc(sec.title) + (badge ? ", " + esc(badge) + " itens em " + esc(currentTenant().short) : "") +
        '" title="' + esc(sec.title) + " · " + esc(currentTenant().short) + '"><span class="nav-icon">' + icon(sec.icon) + '</span>' +
        '<span class="nav-label" aria-hidden="true">' + esc(sec.title) + "</span>" +
        (badge ? '<span class="nav-badge' + (sec.badgeHot ? " hot" : "") + '" aria-hidden="true">' + esc(badge) + "</span>" : "") +
        "</button></li>";
    }).join("") + "</ul></div>").join("");
}
/** Ativa a seção `id` (aba, painel, título/breadcrumb); focusTab move o foco p/ a aba. */
function activate(id, focusTab) {
  state.activeId = id;
  $$("[data-nav]").forEach((btn) => {
    const on = btn.dataset.nav === id;
    btn.setAttribute("aria-selected", String(on));
    btn.tabIndex = on ? 0 : -1;
    if (on && focusTab) btn.focus();
  });
  $$(".panel").forEach((p) => { p.hidden = p.id !== "panel-" + id; });
  const sec = sectionById(id);
  $("#pageTitle").textContent = sec.title;
  $("#breadcrumbTenant").textContent = currentTenant().short + " · " + currentEnv().short;
  $("#breadcrumbSection").textContent = sec.title;
  document.title = "ORI SIEM — " + sec.title + " · " + currentTenant().short + "/" + currentEnv().short;
  const sidebarWasOpen = $("#sidebar").classList.contains("open");
  closeSidebar(false);
  if (sidebarWasOpen && !focusTab) $("#main").focus();
  applyFilters(false);
}
/** Re-renderiza todos os painéis do tenant ativo (período × tenant × ambiente) e reaplica filtros. */
function render() {
  const period = $("#filterPeriod").value;
  const factor = (PERIOD_FACTOR[period] || 1) * currentTenant().scale * currentEnv().scale;
  $("#panels").innerHTML = SECTIONS.map((sec) =>
    '<section class="panel" role="tabpanel" id="panel-' + esc(sec.id) + '" aria-labelledby="tab-' + esc(sec.id) + '"' +
    (sec.id === state.activeId ? "" : " hidden") + ">" + sectionHtml(sec, factor, PERIOD_LABEL[period]) + "</section>").join("");
  $$(".table-wrap").forEach((wrap) => {
    const cap = $("caption", wrap);
    wrap.tabIndex = 0;
    wrap.setAttribute("role", "region");
    wrap.setAttribute("aria-label", "Tabela rolável: " + (cap ? cap.textContent.trim() : "registros operacionais"));
  });
  const sort = $("#queueSort");
  if (sort) sort.value = state.queueSort;
  renderQueue();
  applyFilters(false);
}
/** Re-renderiza nav, contexto e painéis mantendo a tela ativa (contadores sempre atuais). */
function refreshOperationalUI() {
  buildNav(); updateContextUI(); render(); activate(state.activeId, false);
}
/** Filtra linhas da seção ativa (severidade/domínio/busca), atualiza #filterStatus; announce atualiza a busca. */
function applyFilters(announce) {
  const sev = $("#filterSeverity").value;
  const env = $("#filterEnv").value;
  const q = normalizeText($("#globalSearch").value.trim());
  const panel = $("#panel-" + state.activeId);
  let visible = 0, total = 0;
  if (panel) {
    $$("tbody tr[data-sev]", panel).forEach((row) => {
      total++;
      const ok = (sev === "all" || row.dataset.sev === sev) &&
                 (env === "all" || row.dataset.env === env) &&
                 (!q || normalizeText(row.dataset.text).indexOf(q) !== -1);
      row.hidden = !ok;
      if (ok) visible++;
    });
    const empty = $(".empty-row", panel);
    if (empty) empty.hidden = visible !== 0;
  }
  if (state.activeId === "comando") {
    renderQueue();
    visible = filteredAlerts().length; total = activeAlerts().length;
  }
  const sec = sectionById(state.activeId);
  const statusText = currentTenant().short + "/" + currentEnv().short + " · " + sec.title + ": " +
    visible + " de " + total + (state.activeId === "iam" ? " tenants do inventário exibidos" :
      " registros deste tenant exibidos") +
    (sev !== "all" ? " · severidade " + SEV_LABEL[sev] : "") +
    (env !== "all" ? " · domínio filtrado" : "") +
    (q ? ' · busca "' + q + '"' : "") + ". Outros clientes não são incluídos.";
  const statusEl = $("#filterStatus");
  if (!statusEl.textContent) statusEl.textContent = statusText;
  else {
    clearTimeout(state.filterStatusTimer);
    state.filterStatusTimer = setTimeout(() => {
      if (statusEl.textContent !== statusText) statusEl.textContent = statusText;
    }, 500);
  }
  if (announce) updateSearchResults();
}

/** Atualiza todos os rótulos de contexto (topo, sidebar, operador, saúde, sino, EPS, busca). */
function updateContextUI() {
  const t = currentTenant(), e = currentEnv(), r = currentRole();
  $("#tenantSelect").value = t.id;
  $("#contextEnvSelect").value = e.id;
  $("#roleSelect").value = r.id;
  $("#contextSummary").textContent = contextLabel() + " · dados isolados";
  $("#breadcrumbTenant").textContent = t.short + " · " + e.short;
  $("#shiftTitle").textContent = "Turno SOC · " + t.short;
  $("#shiftInfo").textContent = e.label + " · " + e.note.toLowerCase();
  $("#sidebarTenant").textContent = t.name;
  $("#sidebarTenantMeta").textContent = t.code + " · " + t.segment;
  $("#sidebarIsolation").textContent = "Isolamento ativo · " + t.isolation;
  $("#operatorAvatar").textContent = r.initials;
  $("#operatorName").textContent = "Operador SOC (lab)";
  $("#operatorRole").textContent = r.label + " · " + t.short + "/" + e.short;
  const colPct = Math.round(1000 * t.collectors[0] / t.collectors[1]) / 10;
  const feedPct = Math.round(1000 * t.feeds[0] / t.feeds[1]) / 10;
  $("#collectorsValue").textContent = t.collectors[0] + "/" + t.collectors[1];
  $("#collectorsBar").style.width = colPct + "%";
  $("#collectorsMeter").setAttribute("aria-label", "Coletores de " + t.short + " saudáveis: " + fmt(colPct, 1) + " por cento");
  $("#feedsValue").textContent = t.feeds[0] + "/" + t.feeds[1];
  $("#feedsBar").style.width = feedPct + "%";
  $("#feedsMeter").setAttribute("aria-label", "Feeds CTI saudáveis: " + fmt(feedPct, 1) + " por cento");
  state.eps = Math.round(t.eps * e.scale);
  $("#epsValue").textContent = fmt(state.eps) + " EPS";
  const critCount = activeAlerts().filter((a) => a.sev === "critica" && a.status !== "Contido").length;
  $("#bellCount").textContent = critCount;
  $("#alertBell").setAttribute("aria-label", "Abrir fila de alertas críticos, " + critCount + " críticos em " + t.short);
  const feedsLate = t.feeds[1] - t.feeds[0];
  $("#feedPillText").textContent = feedsLate === 0 ? "OK" : feedsLate + (feedsLate === 1 ? " atrasado" : " atrasados");
  $("#feedPill").className = "status-pill " + (feedsLate === 0 ? "ok" : "warn");
  const approvals = soarApprovals();
  $("#soarPillText").textContent = approvals + (approvals === 1 ? " aprovação" : " aprovações");
  $("#globalSearch").placeholder = "Buscar em " + t.short + "/" + e.short + ": alerta, ativo, IOC, CVE, usuário…  ( / )";
  $("#globalSearch").setAttribute("aria-label", "Busca global somente em " + t.name + ", ambiente " + e.label);
  document.title = "ORI SIEM — " + sectionById(state.activeId).title + " · " + t.short + "/" + e.short;
}
/** Nega ação sem permissão RBAC/ABAC: toast + auditoria do tenant, sem executar nada. */
function denyAction(actionLabel, reason) {
  addAudit("Acesso negado (RBAC/ABAC)", actionLabel + " · " + currentRole().label + " · " + reason);
  toast("Acesso negado", actionLabel + ": " + reason, "alert");
  return false;
}
/** Troca tenant/ambiente/papel com isolamento: valida designação, limpa busca/seleção e recarrega tudo. */
function switchContext(next, sourceLabel) {
  const tenantId = next.tenantId || state.tenantId;
  const roleId = next.roleId || state.roleId;
  const contextEnv = next.contextEnv || state.contextEnv;
  /* Fail-closed: id desconhecido (DOM adulterado) NÃO cai no tenant/
     papel padrão — mantém o contexto atual e nega, sem carregar dado. */
  if (!TENANTS.some((x) => x.id === tenantId)
      || !ROLES.some((x) => x.id === roleId)
      || !CONTEXT_ENVS.some((x) => x.id === contextEnv)) {
    updateContextUI();
    return denyAction("Trocar contexto",
      "tenant/ambiente/papel desconhecido; contexto atual mantido, nenhum dado carregado.");
  }
  const role = roleById(roleId);
  if (!roleCanAccessTenant(role, tenantId)) {
    updateContextUI();
    return denyAction("Trocar para " + tenantById(tenantId).name,
      role.label + " só acessa tenants designados (Cliente A/C); nenhum dado de " + tenantById(tenantId).short + " foi carregado.");
  }
  const before = contextLabel();
  const focusBefore = document.activeElement;
  state.tenantId = tenantId;
  state.contextEnv = contextEnv;
  state.roleId = role.id;
  state.selected.clear();
  state.queueStatus = "Todos";
  state.abacResult = null;
  $("#globalSearch").value = "";
  hideSearchResults();
  closeDrawer();
  if (!$("#modalScrim").hidden) closeApproval();
  buildNav();
  updateContextUI();
  render();
  activate(state.activeId, false);
  if (focusBefore && focusBefore.isConnected && focusBefore !== document.body) focusBefore.focus();
  else if (focusBefore && focusBefore !== document.body) $("#main").focus();
  addAudit("Contexto IAM alterado", before + " → " + contextLabel() + " (" + (sourceLabel || "seletor de contexto") + "). Dados do contexto anterior não foram misturados.");
  toast("Contexto isolado: " + currentTenant().short,
    currentEnv().label + " · " + currentRole().label + ". Fila, KPIs, busca e auditoria agora são só deste cliente.");
  return true;
}

/* ---------- Toast / auditoria ---------- */
/** Toast efêmero (~9s) em #toastRegion (aria-live polite); kind="alert" anuncia de forma assertiva. */
function toast(title, detail, kind) {
  const el = document.createElement("div");
  el.className = "toast";
  if (kind === "alert") el.setAttribute("role", "alert");
  el.innerHTML = icon(kind === "alert" ? "alert" : "check") + "<div><strong>" + esc(title) + "</strong><span>" + esc(detail) + "</span></div>";
  $("#toastRegion").appendChild(el);
  setTimeout(() => el.remove(), 9000);
}
/** Registra evento no topo da auditoria em memória e re-renderiza a timeline. */
function addAudit(title, detail) {
  activeAudit().unshift({ time: "agora", title: title,
    detail: detail + " [" + currentTenant().code + "/" + currentEnv().short + " · " + currentRole().label + "]" });
  renderAudit();
}

/* ---------- Foco / inert (diálogos e sidebar mobile) ---------- */
const reducedMotion = () => window.matchMedia("(prefers-reduced-motion: reduce)").matches;
/** Devolve o foco a `el` se ele ainda existir; senão foca #main. */
function restoreFocus(el) {
  if (el && el.isConnected && el.focus) el.focus();
  else $("#main").focus();
}
/** Fundo inerte enquanto diálogo/detalhe/atalhos/sidebar mobile estão abertos. */
function syncInert() {
  const dialogOpen = !$("#modalScrim").hidden || !$("#shortcutsScrim").hidden || !$("#detailDrawer").hidden;
  const sidebarOpen = $("#sidebar").classList.contains("open");
  $(".app-shell").inert = dialogOpen;
  $(".skip-link").inert = dialogOpen || sidebarOpen;
  $(".main-column").inert = sidebarOpen && !dialogOpen;
  $("#detailDrawer").inert = !$("#modalScrim").hidden || !$("#shortcutsScrim").hidden;
}

/* ---------- Drawer de detalhe ---------- */
/** Abre o drawer de detalhe com cfg {kicker,title,badges,fields,evidence,timeline,actions}; guarda o foco. */
function openDrawer(cfg) {
  state.lastFocus = document.activeElement;
  $("#drawerKicker").textContent = cfg.kicker || "Detalhe operacional";
  $("#drawerTitle").textContent = cfg.title;
  const badges = (cfg.badges || []).join("");
  const contextFields = [["Cliente / tenant", currentTenant().name], ["Ambiente / papel", currentEnv().label + " · " + currentRole().label]];
  const fields = contextFields.concat(cfg.fields || []).map((f) =>
    '<div class="detail-field"><span>' + esc(f[0]) + "</span><strong>" + esc(f[1]) + "</strong></div>").join("");
  const evidence = cfg.evidence && cfg.evidence.length
    ? '<div class="detail-section"><h3>Evidências (sintéticas)</h3><ul class="evidence-list">' +
      cfg.evidence.map((e) => "<li>" + esc(e) + "</li>").join("") + "</ul></div>" : "";
  const timeline = cfg.timeline && cfg.timeline.length
    ? '<div class="detail-section"><h3>Linha do tempo</h3><ol class="timeline">' +
      cfg.timeline.map((t) => "<li><time>" + esc(t[0]) + "</time><strong>" + esc(t[1]) + "</strong><span>" + esc(t[2] || "") + "</span></li>").join("") +
      "</ol></div>" : "";
  const actions = (cfg.actions || []).map((a) =>
    '<button type="button" class="btn ' + (a.primary ? "btn-primary" : a.danger ? "btn-danger" : "btn-ghost") +
    '" data-drawer-action="' + esc(a.id) + '" data-target="' + esc(a.target || "") + '">' +
    icon(a.icon || "arrow") + esc(a.label) + "</button>").join("");
  $("#drawerBody").innerHTML =
    (badges ? '<div class="detail-badges">' + badges + "</div>" : "") +
    (fields ? '<div class="detail-grid">' + fields + "</div>" : "") +
    (cfg.description ? '<div class="detail-section"><h3>Resumo</h3><p>' + esc(cfg.description) + "</p></div>" : "") +
    evidence + timeline +
    (actions ? '<div class="drawer-actions">' + actions +
      '<p class="action-note">Escopo: somente ' + esc(currentTenant().short) + "/" + esc(currentEnv().short) +
      ". Ações destrutivas exigem papel autorizado, aprovação e começam em dry-run.</p></div>" : "");
  $("#drawerScrim").hidden = false;
  $("#detailDrawer").hidden = false;
  syncInert();
  $("#drawerClose").focus();
}
/** Fecha o drawer e devolve o foco ao elemento que o abriu. */
function closeDrawer() {
  const wasOpen = !$("#detailDrawer").hidden;
  $("#detailDrawer").hidden = true;
  $("#drawerScrim").hidden = true;
  syncInert();
  if (wasOpen) restoreFocus(state.lastFocus);
}
/** Drawer de um alerta: evidências, playbook sugerido e ações (atribuir/escalar/aprovar). */
function alertDetail(a) {
  openDrawer({
    kicker: "Alerta " + a.id + " · score " + a.score + "/100",
    title: a.title,
    badges: [sevBadge(a.sev), '<span class="pill">' + esc(a.status) + "</span>",
             '<span class="pill neutral">' + esc(a.technique) + "</span>",
             '<span class="pill ok">' + esc(currentTenant().short) + " · " + esc(currentEnv().short) + "</span>"],
    fields: [["Ativo", a.asset], ["Fonte", a.source], ["Responsável", a.owner], ["Idade", a.ageMin + " min"],
             ["SLA restante", slaText(a.slaMin)], ["Playbook sugerido", a.playbook]],
    description: a.desc,
    evidence: a.evidence,
    timeline: [["T+" + a.ageMin + " min", "Alerta criado", "Correlação automática do ORI SIEM (lab)."],
               ["T+2 min", "Enriquecimento CTI/ativo", "Contexto de risco e dono do ativo anexados."],
               ["Agora", "Aguardando decisão", "Investigar, atribuir ou aprovar contenção em dry-run."]],
    actions: [
      { id: "assign", label: "Atribuir a mim", icon: "user", target: a.id },
      { id: "playbook", label: "Executar playbook: " + a.playbook, icon: "zap", target: a.id, primary: true },
      { id: "escalate", label: "Escalonar para N3 (aprovação)", icon: "arrow", target: a.id, danger: true },
      { id: "export", label: "Exportar evidências", icon: "file", target: a.id }
    ]
  });
}
/** Drawer genérico de uma linha de tabela de seção (colunas viram campos). */
function rowDetail(sec, row) {
  const fields = sec.table.cols.map((c, i) => [c, plainCell(row.cells[i])]);
  openDrawer({
    kicker: sec.title + " · registro operacional",
    title: plainCell(row.cells[0]),
    badges: [sevBadge(row.sev), '<span class="pill neutral">' + esc(sec.accent) + "</span>"],
    fields: fields,
    description: "Registro sintético da visão " + sec.title + " no contexto de " + currentTenant().name + " (" + currentEnv().label + "). " +
      "Em produção, este painel mostraria eventos brutos, correlações, dono, histórico e links para a evidência original — sempre com RBAC/ABAC e auditoria por tenant.",
    evidence: ["Fonte correlacionada: " + sec.title + " (lab)", "Janela: " + PERIOD_LABEL[$("#filterPeriod").value],
               "Confiança do sinal: alta (dado sintético de demonstração)"],
    timeline: [["Detecção", "Sinal gerado", "Regra/correlação do ORI SIEM."],
               ["Triagem", "Contexto anexado", "Ativo, identidade e CTI enriquecidos."],
               ["Decisão", "Aguardando operador", "Atribuir, executar playbook ou escalar."]],
    actions: [
      { id: "goto-command", label: "Ver na fila do Centro de Comando", icon: "command", primary: true },
      { id: "section-playbook", label: "Executar ação recomendada (aprovação)", icon: "zap", target: sec.id },
      { id: "export", label: "Exportar evidências", icon: "file", target: plainCell(row.cells[0]) }
    ]
  });
}

/* ---------- Modal de aprovação ---------- */
/** Abre o modal de aprovação p/ cfg {title,actionLabel,target,impact,rollback,onApprove}; dry-run nasce marcado. */
function openApproval(cfg) {
  state.pendingApproval = cfg;
  state.lastFocus = document.activeElement;
  $("#modalTitle").textContent = cfg.title;
  $("#modalDesc").textContent = "Ação restrita a " + contextLabel() + ", com aprovação humana, justificativa e trilha de auditoria do tenant.";
  $("#approvalSummary").innerHTML =
    "<div><dt>Cliente / tenant</dt><dd>" + esc(currentTenant().name) + " (" + esc(currentTenant().code) + ")</dd></div>" +
    "<div><dt>Ambiente / papel</dt><dd>" + esc(currentEnv().label) + " · " + esc(currentRole().label) + "</dd></div>" +
    "<div><dt>Ação</dt><dd>" + esc(cfg.actionLabel) + "</dd></div>" +
    "<div><dt>Alvo</dt><dd>" + esc(cfg.target) + "</dd></div>" +
    "<div><dt>Impacto esperado</dt><dd>" + esc(cfg.impact) + "</dd></div>" +
    "<div><dt>Reversão / rollback</dt><dd>" + esc(cfg.rollback) + "</dd></div>";
  $("#dryRun").checked = true;
  // Sem permissão de aprovar destrutivo, só simulação: dry-run travado.
  $("#dryRun").disabled = !can("approve");
  $("#approvalReason").value = "";
  $("#approvalConfirm").checked = false;
  $("#approvalError").hidden = true;
  $("#approvalReason").removeAttribute("aria-invalid");
  $("#approvalConfirm").removeAttribute("aria-invalid");
  $("#modalSubmit").textContent = "Executar simulação (dry-run)";
  $("#modalScrim").hidden = false;
  syncInert();
  $("#approvalReason").focus();
}
/** Fecha o modal, descarta a aprovação pendente e restaura o foco. */
function closeApproval() {
  const wasOpen = !$("#modalScrim").hidden;
  $("#modalScrim").hidden = true;
  state.pendingApproval = null;
  syncInert();
  if (wasOpen) restoreFocus(state.lastFocus);
}
/** Valida justificativa/confirmação e executa a ação simulada (auditoria + toast); nada sai do navegador. */
function submitApproval(ev) {
  ev.preventDefault();
  const cfg = state.pendingApproval;
  if (!cfg) return;
  const reason = $("#approvalReason").value.trim();
  const confirmed = $("#approvalConfirm").checked;
  const dry = $("#dryRun").checked;
  const err = $("#approvalError");
  if (!dry && !can("approve")) {
    err.textContent = currentRole().label + " não pode aprovar ação destrutiva neste tenant; mantenha o dry-run ou escale para N3/Coordenador.";
    err.hidden = false;
    $("#dryRun").checked = true;
    $("#modalSubmit").textContent = "Executar simulação (dry-run)";
    return;
  }
  const approverLabel = $("#approver").value;
  const selfApproval = (currentRole().id === "soc-n3" && approverLabel.includes("N3")) ||
    (currentRole().id === "soc-coord" && approverLabel.includes("Coordenador"));
  if (!dry && selfApproval) {
    err.textContent = "Separação de funções: quem solicita não aprova a própria ação. Escolha outro aprovador.";
    err.hidden = false;
    $("#approver").focus();
    return;
  }
  if (reason.length < 8 || !confirmed) {
    err.textContent = "Informe a justificativa (mín. 8 caracteres) e confirme a revisão de impacto e reversão.";
    err.hidden = false;
    $("#approvalReason").setAttribute("aria-invalid", String(reason.length < 8));
    $("#approvalConfirm").setAttribute("aria-invalid", String(!confirmed));
    (reason.length < 8 ? $("#approvalReason") : $("#approvalConfirm")).focus();
    return;
  }
  $("#approvalReason").removeAttribute("aria-invalid");
  $("#approvalConfirm").removeAttribute("aria-invalid");
  const approver = $("#approver").value;
  const openerInDrawer = !!(state.lastFocus && $("#detailDrawer").contains(state.lastFocus));
  closeApproval();
  closeDrawer();
  if (openerInDrawer) $("#main").focus();
  if (cfg.alertId && !dry && cfg.newStatus) {
    const a = activeAlerts().find((x) => x.id === cfg.alertId);
    if (a) { a.status = cfg.newStatus; if (cfg.newStatus === "Escalonado") a.owner = "N3 plantão (" + currentTenant().short + ")"; }
  }
  if (cfg.bulkIds && !dry) {
    cfg.bulkIds.forEach((id) => {
      const a = activeAlerts().find((x) => x.id === id);
      if (a) { a.status = "Escalonado"; a.owner = "N3 plantão (" + currentTenant().short + ")"; }
      state.selected.delete(id);
    });
  }
  if (cfg.alertId && !dry) state.selected.delete(cfg.alertId);
  if (cfg.onApprove) cfg.onApprove(dry);
  addAudit((dry ? "Dry-run aprovado: " : "Ação aprovada: ") + cfg.actionLabel,
    cfg.target + " · aprovador " + approver + " · justificativa: " + reason.slice(0, 200));
  toast(dry ? "Simulação concluída" : "Ação executada (simulada)",
    cfg.actionLabel + " em " + cfg.target + (dry ? " — nenhum ambiente foi alterado." : " — aplicado somente em " + currentTenant().short + "/" + currentEnv().short + " (simulado)."));
  refreshOperationalUI();
}

/* ---------- Busca global ---------- */
/** Índice da busca global: alertas, telas, linhas de tabela e ações rápidas. */
function searchIndex() {
  const items = [];
  activeAlerts().forEach((a) => items.push({ kind: "Alerta", title: a.id + " · " + a.title,
    sub: currentTenant().short + "/" + currentEnv().short + " · " + a.asset + " · " + SEV_LABEL[a.sev], alertId: a.id }));
  SECTIONS.forEach((sec) => {
    items.push({ kind: "Tela", title: sec.title, sub: sec.accent + " · " + currentTenant().short, section: sec.id });
    if (sec.table) sec.table.rows.forEach((r, i) => items.push({
      kind: sec.title, title: plainCell(r.cells[0]), sub: r.cells.map(plainCell).join(" · "), section: sec.id, row: i }));
  });
  activeQuickActions().forEach((a) => items.push({ kind: "Ação", title: a.label, sub: a.hint + " · " + a.target, quick: a.id }));
  ["RBAC matriz de papéis", "ABAC políticas de atributos", "MFA OIDC SAML federação", "Sessões ativas e revogação",
   "Break-glass acesso emergencial", "Especialistas centralizados JIT", "Isolamento entre tenants"]
    .forEach((term) => items.push({ kind: "IAM", title: term, sub: "Administração IAM & Tenants · " + currentTenant().short, section: "iam" }));
  return items;
}
/** Filtra o índice (mín. 2 chars, máx. 8 hits) e mostra a lista do combobox; anuncia a contagem. */
function updateSearchResults() {
  const input = $("#globalSearch"), box = $("#searchResults");
  const q = input.value.trim().toLowerCase();
  if (q.length < 2) { hideSearchResults(); $("#searchStatus").textContent = ""; return; }
  const hits = searchIndex().filter((it) =>
    normalizeText(it.title + " " + it.sub + " " + it.kind).indexOf(normalizeText(q)) !== -1).slice(0, 8);
  state.searchHits = hits;
  state.searchActive = -1;
  input.removeAttribute("aria-activedescendant");
  box.innerHTML = hits.length ? hits.map((h, i) =>
    '<div role="option" id="search-opt-' + i + '" aria-selected="false" data-search-hit="' + i + '"><span class="sr-kind">' + esc(h.kind) + "</span>" +
    '<span class="sr-main"><strong>' + esc(h.title) + "</strong><span>" + esc(h.sub) + "</span></span></div>").join("")
    : '<div class="search-empty">Nenhum resultado em ' + esc(currentTenant().name) + ' para "' + esc(q) + '". A busca não consulta outros tenants.</div>';
  box.hidden = false;
  input.setAttribute("aria-expanded", "true");
  $("#searchStatus").textContent = hits.length
    ? hits.length + (hits.length === 1 ? " resultado" : " resultados") + " em " + currentTenant().short +
      ". Use as setas para navegar e Enter para abrir."
    : "Nenhum resultado em " + currentTenant().short + " para " + q + ".";
}
/** Marca a opção ativa do combobox (aria-activedescendant + destaque visual). */
function setSearchActive(index) {
  const input = $("#globalSearch"), box = $("#searchResults");
  const opts = $$('[role="option"]', box);
  if (!opts.length) return;
  state.searchActive = (index + opts.length) % opts.length;
  opts.forEach((o, i) => {
    o.classList.toggle("active", i === state.searchActive);
    o.setAttribute("aria-selected", String(i === state.searchActive));
  });
  input.setAttribute("aria-activedescendant", "search-opt-" + state.searchActive);
  opts[state.searchActive].scrollIntoView({ block: "nearest" });
}
function hideSearchResults() {
  $("#searchResults").hidden = true;
  const input = $("#globalSearch");
  input.setAttribute("aria-expanded", "false");
  input.removeAttribute("aria-activedescendant");
  state.searchActive = -1;
}
/** Abre o resultado `h` da busca (alerta, tela/registro ou ação rápida). */
function selectSearchHit(h) {
  hideSearchResults();
  if (!h) return;
  if (h.alertId) { activate("comando", false); const a = activeAlerts().find((x) => x.id === h.alertId); if (a) alertDetail(a); }
  else if (h.quick) quickApproval(h.quick);
  else if (h.section) {
    activate(h.section, false);
    if (typeof h.row === "number") rowDetail(sectionById(h.section), sectionById(h.section).table.rows[h.row]);
  }
}

/* ---------- Sidebar mobile ---------- */
/** Sidebar mobile: abre com fundo inerte e foco no fechar; fechar devolve o foco ao botão de menu. */
function openSidebar() {
  $("#sidebar").classList.add("open");
  $("#scrim").hidden = false;
  $("#menuBtn").setAttribute("aria-expanded", "true");
  syncInert();
  $("#sidebarClose").focus();
}
function closeSidebar(restore) {
  const wasOpen = $("#sidebar").classList.contains("open");
  $("#sidebar").classList.remove("open");
  $("#scrim").hidden = true;
  $("#menuBtn").setAttribute("aria-expanded", "false");
  syncInert();
  if (wasOpen && restore !== false) $("#menuBtn").focus();
}

/* ---------- Ações ---------- */
/** Atribui o alerta ao operador (Novo -> Em análise); silent suprime toast/auditoria. */
function assignAlert(id, silent) {
  const a = activeAlerts().find((x) => x.id === id);
  if (!a) return false;
  if (!can("assign")) { denyAction("Atribuir alerta", currentRole().label + " não pode assumir alertas neste tenant."); return false; }
  a.owner = "Você · " + currentRole().initials + " (" + currentTenant().short + ")";
  if (a.status === "Novo") a.status = "Em análise";
  if (!silent) {
    addAudit("Alerta atribuído", id + " assumido por você (" + currentRole().label + ").");
    toast("Alerta atribuído", id + " agora está sob sua responsabilidade.");
    refreshOperationalUI();
  }
  return true;
}
/** Pede aprovação p/ escalar os alertas `ids` ao N3 via modal. */
function escalateApproval(ids) {
  if (!can("request")) return denyAction("Escalonar alerta", currentRole().label + " é somente leitura neste tenant.");
  openApproval({
    title: "Aprovar escalonamento",
    actionLabel: "Escalonar para N3",
    target: ids.join(", "),
    impact: "N3 e coordenação do SOC são acionados; SLA passa a ser acompanhado pela gestão.",
    rollback: "Rebaixar prioridade com registro de decisão.",
    alertId: ids.length === 1 ? ids[0] : null,
    bulkIds: ids.slice(),
    newStatus: "Escalonado"
  });
}
/** Pede aprovação p/ a ação rápida `id` do contexto ativo via modal. */
function quickApproval(id) {
  const a = activeQuickActions().find((x) => x.id === id);
  if (!a) return;
  if (!can("request")) return denyAction(a.label, currentRole().label + " não pode solicitar ações operacionais neste tenant.");
  openApproval({ title: "Aprovar ação rápida", actionLabel: a.label, target: a.target, impact: a.impact, rollback: a.rollback });
}
/** Despacha cliques [data-action] dos painéis/fila (detalhe, atribuir, aprovar, navegar etc.). */
function handleAction(btn) {
  const action = btn.dataset.action;
  if (action === "goto") { activate(btn.dataset.target, false); $("#main").focus(); }
  else if (action === "alert-detail") {
    const a = activeAlerts().find((x) => x.id === btn.dataset.id);
    if (a) alertDetail(a);
  }
  else if (action === "alert-assign") assignAlert(btn.dataset.id, false);
  else if (action === "alert-escalate") escalateApproval([btn.dataset.id]);
  else if (action === "quick") quickApproval(btn.dataset.id);
  else if (action === "new-case") quickApproval("open-case");
  else if (action === "queue-status") {
    state.queueStatus = btn.dataset.status;
    $$('[data-action="queue-status"]').forEach((c) => c.setAttribute("aria-pressed", String(c === btn)));
    renderQueue(); applyFilters(false);
  }
  else if (action === "bulk-assign") {
    if (!can("assign")) { denyAction("Atribuição em massa", currentRole().label + " não pode assumir alertas."); return; }
    state.selected.forEach((id) => assignAlert(id, true));
    addAudit("Atribuição em massa", state.selected.size + " alertas assumidos por você (" + currentRole().label + ").");
    toast("Alertas atribuídos", state.selected.size + " alertas sob sua responsabilidade.");
    state.selected.clear(); refreshOperationalUI();
  }
  else if (action === "bulk-select-visible") {
    filteredAlerts().forEach((a) => state.selected.add(a.id));
    renderQueue();
  }
  else if (action === "bulk-escalate") escalateApproval(Array.from(state.selected));
  else if (action === "bulk-clear") { state.selected.clear(); renderQueue(); }
  else if (action === "row") {
    const sec = sectionById(btn.dataset.section);
    rowDetail(sec, sec.table.rows[Number(btn.dataset.index)]);
  }
  else if (action === "kpi") {
    const sec = sectionById(btn.dataset.section);
    const period = $("#filterPeriod").value;
    const factor = (PERIOD_FACTOR[period] || 1) * currentTenant().scale * currentEnv().scale;
    const source = sec.id === "comando" ? commandKpis() : sec.id === "iam" ? iamKpis() : sec.kpis;
    const list = source.map((k) => [k[0], displayedKpi(sec, k, sec.id === "iam" ? 1 : factor).text]);
    const item = list[Number(btn.dataset.index)] || ["Indicador", "—"];
    openDrawer({
      kicker: sec.title + " · indicador",
      title: item[0],
      badges: ['<span class="pill">' + esc(item[1]) + "</span>"],
      fields: [["Valor atual", item[1]], ["Período", PERIOD_LABEL[$("#filterPeriod").value]],
               ["Fonte", sec.title + " · " + currentTenant().code + " (sintético)"], ["Atualização", state.live ? "Tempo real simulado" : "Pausada"]],
      description: "Indicador operacional calculado a partir de eventos normalizados, contexto de ativo/identidade e regras de correlação. " +
        "Clique nas telas relacionadas para agir sobre os registros que compõem este número.",
      actions: [
        { id: "goto-command", label: "Abrir Centro de Comando", icon: "command", primary: true },
        { id: "export", label: "Exportar evidências", icon: "file", target: item[0] }
      ]
    });
  }
  else if (action === "mitre") {
    const cov = Number(btn.dataset.coverage);
    openDrawer({
      kicker: "MITRE ATT&CK · tática",
      title: btn.dataset.tactic,
      badges: ['<span class="pill">Cobertura ' + cov + '%</span>', '<span class="pill neutral">' + btn.dataset.detections + " detecções</span>"],
      fields: [["Cobertura", cov + "%"], ["Detecções no período", btn.dataset.detections],
               ["Nível", cov >= 85 ? "Forte" : cov >= 75 ? "Boa" : cov >= 68 ? "Parcial" : "Lacuna"],
               ["Próxima revisão", "Sprint de detecção (lab)"]],
      description: cov >= 85
        ? "Cobertura forte: manter testes de detecção e revisar falsos-positivos."
        : "Há lacuna de cobertura: priorizar novas regras, fontes de log e testes adversariais controlados para esta tática.",
      evidence: ["Regras mapeadas revisadas (lab)", "Técnicas observadas correlacionadas com CTI", "Testes de detecção sintéticos"],
      actions: [
        { id: "goto-mitre", label: "Abrir tela MITRE completa", icon: "grid", primary: true },
        { id: "section-playbook", label: "Criar tarefa de cobertura (aprovação)", icon: "zap", target: "mitre" }
      ]
    });
  }
  else if (action === "risk") {
    const r = activeRiskyAssets()[Number(btn.dataset.index)];
    openDrawer({
      kicker: "Ativo em risco · score " + r.score,
      title: r.name,
      badges: [sevBadge(r.sev), '<span class="pill">Score ' + r.score + "/100</span>"],
      fields: [["Ativo", r.name], ["Contexto", r.detail], ["Dono", "Equipe responsável (lab)"], ["Última varredura", "há 2 h (sintético)"]],
      description: "Ativo priorizado pela combinação de alertas ativos, exposição, vulnerabilidades e criticidade de negócio.",
      evidence: [r.detail, "Correlação com fila de alertas do Centro de Comando", "Inventário ASM atualizado (lab)"],
      actions: [
        { id: "goto-command", label: "Ver alertas na fila", icon: "bell", primary: true },
        { id: "quick-isolate", label: "Isolar / conter (aprovação)", icon: "ban" },
        { id: "export", label: "Exportar evidências", icon: "file", target: r.name }
      ]
    });
  }
  else if (action === "health") {
    const h = activeHealth()[Number(btn.dataset.index)];
    openDrawer({
      kicker: "Saúde da operação",
      title: h.label,
      badges: ['<span class="pill ' + (h.status === "Saudável" ? "ok" : "warn") + '">' + esc(h.status) + "</span>"],
      fields: [["Status", h.status], ["Detalhe", h.detail], ["Saúde", h.pct + "%"], ["Fonte", "Telemetria sintética"]],
      description: "Componente monitorado continuamente. Degradação aqui impacta detecção, SLA e confiança operacional.",
      actions: [{ id: "export", label: "Exportar diagnóstico", icon: "file", target: h.label, primary: true }]
    });
  }
  else if (action === "section-action") {
    if (!can("request")) { denyAction("Ação recomendada", currentRole().label + " é somente leitura neste tenant."); return; }
    const sec = sectionById(btn.dataset.section);
    openApproval({
      title: "Aprovar ação recomendada",
      actionLabel: "Ação recomendada · " + sec.title,
      target: "Registros prioritários de " + sec.title + " · " + currentTenant().short + "/" + currentEnv().short,
      impact: "Executa o playbook padrão da visão " + sec.title + " sobre os registros prioritários.",
      rollback: "Reverter pelo histórico do playbook no SOAR."
    });
  }
  else if (action === "export-audit") {
    if (!can("audit")) { denyAction("Exportar auditoria", currentRole().label + " não tem permissão de auditoria/exportação."); return; }
    addAudit("Auditoria exportada", "Relatório somente de " + currentTenant().code + "/" + currentEnv().short + " gerado (simulado).");
    toast("Auditoria exportada", "Evidências de " + currentTenant().short + " geradas (simulação local, sem outros tenants).");
  }
  else if (action === "tenant-switch") switchContext({ tenantId: btn.dataset.tenant }, "tela IAM & Tenants");
  else if (action === "role-switch") switchContext({ roleId: btn.dataset.role }, "matriz RBAC");
  else if (action === "abac-scenario") {
    const scenario = ABAC_SCENARIOS.find((x) => x.id === btn.dataset.scenario);
    if (scenario) {
      state.abacResult = scenario;
      $$('[data-action="abac-scenario"]').forEach((c) => c.setAttribute("aria-pressed", String(c === btn)));
      const box = $("#abacResult");
      if (box) box.innerHTML = "<strong>Decisão: " + esc(scenario.decision) + "</strong><span>" + esc(scenario.detail) + "</span>";
      addAudit("Simulação ABAC", scenario.label + " → " + scenario.decision + ".");
    }
  }
  else if (action === "iam-test") {
    const target = tenantById(btn.dataset.tenant);
    if (!TENANTS.some((x) => x.id === btn.dataset.tenant)
        || !roleCanAccessTenant(currentRole(), target.id)) {
      denyAction("Testar federação", "tenant desconhecido ou sem designação para o papel atual."); return;
    }
    if (!can("adminIam")) { denyAction("Testar federação de " + target.short, "exige Administrador IAM ou Coordenador SOC."); return; }
    addAudit("Teste de federação (simulado)", target.short + " · " + target.idpDetail + " · nenhuma rede chamada, nenhum dado do cliente acessado.");
    toast("Federação validada (simulada)", target.short + " · " + target.idp + " · MFA e mapeamento de grupos OK.");
  }
  else if (action === "session-revoke") {
    if (!can("adminIam")) { denyAction("Revogar sessão", "exige Administrador IAM ou Coordenador SOC."); return; }
    const sid = btn.dataset.session, identity = btn.dataset.identity;
    openApproval({
      title: "Aprovar revogação de sessão",
      actionLabel: "Revogar sessão IAM",
      target: identity + " · " + currentTenant().code + "/" + currentEnv().short,
      impact: "A sessão é encerrada e a identidade precisa autenticar de novo com MFA neste tenant.",
      rollback: "Novo login federado com MFA; a sessão revogada não é restaurada.",
      onApprove: (dry) => { if (!dry) state.sessionsRevoked[sid] = true; }
    });
  }
  else if (action === "break-glass") {
    if (state.breakGlassByContext[contextKey()]) {
      if (!can("breakGlass") && !can("audit")) { denyAction("Revisar break-glass", currentRole().label + " não acessa a trilha de emergência."); return; }
      openDrawer({
        kicker: "Break-glass · " + currentTenant().code, title: "Acesso emergencial ativo (simulado)",
        badges: ['<span class="pill warn">TTL 30 min</span>', '<span class="pill">' + esc(currentTenant().short) + "</span>"],
        fields: [["Escopo", currentTenant().code + "/" + currentEnv().short], ["Revisão", "Pós-uso obrigatória"],
                 ["Aprovações", "N3 + coordenação (simuladas)"], ["Outros tenants", "Sem acesso"]],
        description: "Toda ação do break-glass fica na auditoria deste tenant e exige revisão ao encerrar o TTL.",
        actions: [{ id: "export", label: "Exportar trilha do break-glass", icon: "file", target: "break-glass " + currentTenant().code, primary: true }]
      });
      return;
    }
    if (!can("breakGlass")) { denyAction("Solicitar break-glass", currentRole().label + " não pode quebrar o selo de emergência."); return; }
    openApproval({
      title: "Aprovar break-glass",
      actionLabel: "Ativar acesso emergencial (dupla aprovação)",
      target: currentTenant().code + "/" + currentEnv().short + " · TTL 30 min",
      impact: "Acesso emergencial temporário somente neste tenant, com alerta ao SOC e auditoria integral.",
      rollback: "Expiração automática em 30 min ou revogação pelo coordenador; revisão pós-uso obrigatória.",
      onApprove: (dry) => { if (!dry) state.breakGlassByContext[contextKey()] = true; }
    });
  }
}
/** Despacha botões [data-drawer-action] do drawer de detalhe. */
function handleDrawerAction(btn) {
  const id = btn.dataset.drawerAction, target = btn.dataset.target;
  if (id === "assign") { if (assignAlert(target, false)) closeDrawer(); }
  else if (id === "escalate") escalateApproval([target]);
  else if (id === "playbook") {
    if (!can("request")) { denyAction("Executar playbook", currentRole().label + " é somente leitura neste tenant."); return; }
    const a = activeAlerts().find((x) => x.id === target);
    openApproval({
      title: "Aprovar playbook SOAR",
      actionLabel: a ? a.playbook : "Playbook",
      target: target + (a ? " · " + a.asset : ""),
      impact: "Contenção automatizada conforme playbook, com registro de cada passo.",
      rollback: "Desfazer contenção pelo histórico do SOAR.",
      alertId: target, newStatus: "Contido"
    });
  }
  else if (id === "section-playbook") {
    if (!can("request")) { denyAction("Ação recomendada", currentRole().label + " é somente leitura neste tenant."); return; }
    const sec = sectionById(target);
    openApproval({
      title: "Aprovar ação recomendada",
      actionLabel: "Ação recomendada · " + (sec ? sec.title : target),
      target: "Registros prioritários · " + currentTenant().short + "/" + currentEnv().short,
      impact: "Executa o playbook padrão sobre os registros prioritários.",
      rollback: "Reverter pelo histórico do playbook no SOAR."
    });
  }
  else if (id === "quick-isolate") quickApproval("isolate");
  else if (id === "goto-command") { closeDrawer(); activate("comando", false); }
  else if (id === "goto-mitre") { closeDrawer(); activate("mitre", false); }
  else if (id === "export") {
    if (!can("audit")) { denyAction("Exportar evidências", currentRole().label + " não tem permissão de auditoria/exportação."); return; }
    addAudit("Evidências exportadas", (target || "Registro") + " · pacote somente de " + currentTenant().code + " gerado (simulado).");
    toast("Evidências exportadas", "Pacote de " + currentTenant().short + " gerado com trilha de auditoria (simulação).");
  }
}

/* ---------- Inicialização e eventos ---------- */
/** Abre/fecha o diálogo de atalhos com fundo inerte e retorno de foco. */
function openShortcuts() {
  state.shortcutsReturn = document.activeElement;
  $("#shortcutsScrim").hidden = false;
  syncInert();
  $("#shortcutsClose").focus();
}
function closeShortcuts() {
  if ($("#shortcutsScrim").hidden) return;
  $("#shortcutsScrim").hidden = true;
  syncInert();
  restoreFocus(state.shortcutsReturn);
}
/** Prende o Tab dentro de `container` (modal/drawer/atalhos/sidebar) p/ acessibilidade de teclado. */
function trapTab(container, ev) {
  const focusables = $$('button, [href], input, select, textarea, [tabindex]:not([tabindex="-1"])', container)
    .filter((el) => !el.disabled && el.getClientRects().length > 0);
  if (!focusables.length) return;
  const first = focusables[0], last = focusables[focusables.length - 1];
  if (ev.shiftKey && document.activeElement === first) { ev.preventDefault(); last.focus(); }
  else if (!ev.shiftKey && document.activeElement === last) { ev.preventDefault(); first.focus(); }
}

/* Boot: monta nav/painéis e liga eventos delegados (clique, teclado/atalhos, filtros, relógio/EPS simulados). */
document.addEventListener("DOMContentLoaded", () => {
  buildNav();
  updateContextUI();
  render();
  activate("comando", false);

  document.addEventListener("click", (ev) => {
    const nav = ev.target.closest("[data-nav]");
    if (nav) { activate(nav.dataset.nav, false); return; }
    const hit = ev.target.closest("[data-search-hit]");
    if (hit) { selectSearchHit(state.searchHits[Number(hit.dataset.searchHit)]); return; }
    const drawerBtn = ev.target.closest("[data-drawer-action]");
    if (drawerBtn) { handleDrawerAction(drawerBtn); return; }
    const btn = ev.target.closest("[data-action]");
    if (btn) { handleAction(btn); }
    else {
      const row = ev.target.closest("tr.clickable");
      if (row) handleAction({ dataset: { action: "row", section: row.dataset.section, index: row.dataset.index } });
    }
    if (!ev.target.closest(".global-search")) hideSearchResults();
  });

  document.addEventListener("change", (ev) => {
    if (ev.target.matches("[data-select-alert]")) {
      if (ev.target.checked) state.selected.add(ev.target.dataset.selectAlert);
      else state.selected.delete(ev.target.dataset.selectAlert);
      renderBulkBar();
    }
    if (ev.target.id === "queueSort") { state.queueSort = ev.target.value; renderQueue(); }
    if (ev.target.id === "dryRun") {
      $("#modalSubmit").textContent = ev.target.checked ? "Executar simulação (dry-run)" : "Executar ação aprovada";
    }
  });

  document.addEventListener("keydown", (ev) => {
    const typing = /INPUT|TEXTAREA|SELECT/.test(document.activeElement.tagName);
    if (ev.key === "Escape") {
      if (!$("#modalScrim").hidden) closeApproval();
      else if (!$("#shortcutsScrim").hidden) closeShortcuts();
      else if (!$("#detailDrawer").hidden) closeDrawer();
      else if ($("#sidebar").classList.contains("open")) closeSidebar();
      else hideSearchResults();
      return;
    }
    if (ev.key === "Tab") {
      if (!$("#modalScrim").hidden) trapTab($(".modal", $("#modalScrim")), ev);
      else if (!$("#shortcutsScrim").hidden) trapTab($(".modal", $("#shortcutsScrim")), ev);
      else if (!$("#detailDrawer").hidden) trapTab($("#detailDrawer"), ev);
      else if ($("#sidebar").classList.contains("open")) trapTab($("#sidebar"), ev);
      if (document.activeElement === $("#globalSearch")) hideSearchResults();
      return;
    }
    /* Combobox da busca global: setas/Home/End/Enter com aria-activedescendant. */
    if (document.activeElement === $("#globalSearch") && !$("#searchResults").hidden) {
      if (ev.key === "ArrowDown") { ev.preventDefault(); setSearchActive(state.searchActive + 1); return; }
      if (ev.key === "ArrowUp") { ev.preventDefault(); setSearchActive(state.searchActive - 1); return; }
      if (ev.key === "Home") { ev.preventDefault(); setSearchActive(0); return; }
      if (ev.key === "End") { ev.preventDefault(); setSearchActive(state.searchHits.length - 1); return; }
      if (ev.key === "Enter" && state.searchActive >= 0) {
        ev.preventDefault(); selectSearchHit(state.searchHits[state.searchActive]); return;
      }
    } else if (document.activeElement === $("#globalSearch") && ev.key === "ArrowDown" &&
               $("#globalSearch").value.trim().length >= 2) {
      ev.preventDefault(); updateSearchResults(); setSearchActive(0); return;
    }
    if (!typing && ev.key === "/") { ev.preventDefault(); $("#globalSearch").focus(); $("#globalSearch").select(); }
    if (!typing && ev.key === "?") openShortcuts();
    const navBtn = ev.target.closest ? ev.target.closest("[data-nav]") : null;
    if (navBtn && ["ArrowDown", "ArrowRight", "ArrowUp", "ArrowLeft", "Home", "End"].indexOf(ev.key) !== -1) {
      const tabs = $$("[data-nav]"), i = tabs.indexOf(navBtn);
      let next = null;
      if (ev.key === "ArrowDown" || ev.key === "ArrowRight") next = tabs[(i + 1) % tabs.length];
      if (ev.key === "ArrowUp" || ev.key === "ArrowLeft") next = tabs[(i - 1 + tabs.length) % tabs.length];
      if (ev.key === "Home") next = tabs[0];
      if (ev.key === "End") next = tabs[tabs.length - 1];
      if (next) { ev.preventDefault(); activate(next.dataset.nav, true); }
    }
  });

  $("#globalSearch").addEventListener("input", () => { applyFilters(true); });
  $("#globalSearch").addEventListener("focus", updateSearchResults);
  $("#searchResults").addEventListener("mouseover", (ev) => {
    const opt = ev.target.closest("[data-search-hit]");
    if (opt) setSearchActive(Number(opt.dataset.searchHit));
  });
  $("#approvalReason").addEventListener("input", (ev) => ev.target.removeAttribute("aria-invalid"));
  $("#approvalConfirm").addEventListener("change", (ev) => ev.target.removeAttribute("aria-invalid"));
  window.addEventListener("resize", () => {
    if (window.innerWidth > 820 && $("#sidebar").classList.contains("open")) closeSidebar(false);
  });
  $("#filterPeriod").addEventListener("change", render);
  $("#filterSeverity").addEventListener("change", () => applyFilters(false));
  $("#filterEnv").addEventListener("change", () => applyFilters(false));
  $("#filterReset").addEventListener("click", () => {
    $("#filterPeriod").value = "7d";
    $("#filterSeverity").value = "all";
    $("#filterEnv").value = "all";
    $("#globalSearch").value = "";
    state.queueStatus = "Todos";
    hideSearchResults();
    render();
    toast("Filtros limpos", "Período de 7 dias, todas as severidades e domínios — contexto " + contextLabel() + " mantido.");
  });
  $("#globalFilters").addEventListener("submit", (ev) => ev.preventDefault());
  $("#contextBar").addEventListener("submit", (ev) => ev.preventDefault());
  $("#tenantSelect").addEventListener("change", (ev) => switchContext({ tenantId: ev.target.value }, "seletor de cliente/tenant"));
  $("#contextEnvSelect").addEventListener("change", (ev) => switchContext({ contextEnv: ev.target.value }, "seletor de ambiente"));
  $("#roleSelect").addEventListener("change", (ev) => switchContext({ roleId: ev.target.value }, "seletor de papel do operador"));

  $("#menuBtn").addEventListener("click", openSidebar);
  $("#sidebarClose").addEventListener("click", () => closeSidebar());
  $("#scrim").addEventListener("click", () => closeSidebar());
  $("#drawerClose").addEventListener("click", closeDrawer);
  $("#drawerScrim").addEventListener("click", closeDrawer);
  $("#modalClose").addEventListener("click", closeApproval);
  $("#modalCancel").addEventListener("click", closeApproval);
  $("#approvalForm").addEventListener("submit", submitApproval);
  $("#shortcutsBtn").addEventListener("click", openShortcuts);
  $("#shortcutsClose").addEventListener("click", closeShortcuts);

  $("#alertBell").addEventListener("click", () => {
    activate("comando", false);
    $("#filterSeverity").value = "critica";
    applyFilters(false);
    const card = $("#queueCard");
    if (card) card.scrollIntoView({ behavior: reducedMotion() ? "auto" : "smooth", block: "start" });
    const queueTitle = $("#queueTitle");
    if (queueTitle) queueTitle.focus({ preventScroll: true });
    toast("Fila crítica · " + currentTenant().short, "Mostrando apenas alertas críticos deste tenant/ambiente.");
  });
  $("#newCaseBtn").addEventListener("click", () => quickApproval("open-case"));
  $("#densityToggle").addEventListener("click", (ev) => {
    const on = document.body.classList.toggle("compact");
    ev.currentTarget.setAttribute("aria-pressed", String(on));
    toast(on ? "Densidade compacta" : "Densidade confortável", "Layout ajustado para o seu ritmo de operação.");
  });
  $("#cloudShortcut").addEventListener("click", () => activate("cloud", false));
  $("#liveToggle").addEventListener("click", (ev) => {
    state.live = !state.live;
    ev.currentTarget.setAttribute("aria-pressed", String(state.live));
    ev.currentTarget.title = state.live ? "Pausar atualização simulada" : "Retomar atualização simulada";
    ev.currentTarget.innerHTML = icon(state.live ? "pause" : "play") +
      '<span class="sr-only">' + (state.live ? "Pausar" : "Retomar") + " atualização simulada</span>";
    $("#updatedAt").textContent = state.live ? "Atualizado agora" : "Atualização pausada";
    toast(state.live ? "Tempo real retomado" : "Tempo real pausado",
      state.live ? "Indicadores voltam a atualizar (simulado)." : "A tela fica congelada para investigação.");
  });

  /* Relógio do turno + EPS simulado */
  const tickClock = () => {
    const now = new Date();
    $("#shiftClock").textContent = now.toLocaleTimeString("pt-BR");
  };
  tickClock();
  setInterval(tickClock, 1000);
  setInterval(() => {
    if (!state.live) return;
    const base = currentTenant().eps * currentEnv().scale;
    state.eps = Math.round(Math.max(base * 0.65, Math.min(base * 1.4, state.eps + (Math.random() - 0.48) * base * 0.05)));
    $("#epsValue").textContent = fmt(state.eps) + " EPS";
    const hero = $("#heroEps");
    if (hero) hero.textContent = fmt(state.eps);
    $("#updatedAt").textContent = "Atualizado " + new Date().toLocaleTimeString("pt-BR");
  }, 5000);
});
