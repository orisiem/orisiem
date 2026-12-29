'use strict';
/* ============================================================
   ORI SIEM · Internacionalização PT/EN (sem dependências)
   ------------------------------------------------------------
   - Idioma padrão: PT. A escolha persiste em localStorage
     (chave "ori.lang") e vale para console, login e PWA.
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
    /* ---------- navegação: grupos e telas ---------- */
    'Visão geral': 'Overview',
    'Operação e Resposta': 'Operations & Response',
    'Investigação e Hunting': 'Investigation & Hunting',
    'Detecção e Inteligência': 'Detection & Intelligence',
    'Dados e Ativos': 'Data & Assets',
    'Administração': 'Administration',
    'Alertas': 'Alerts',
    'Investigação': 'Investigation',
    'Casos': 'Cases',
    'Regras de detecção': 'Detection rules',
    'Correlação': 'Correlation',
    'Fontes de log': 'Log sources',
    'Ingestão': 'Ingestion',
    'Ativos': 'Assets',
    'Modelo canônico': 'Canonical model',
    'Retenção e índices': 'Retention & indexes',
    'Usuários e papéis': 'Users & roles',
    'Auditoria': 'Audit',
    'Sistema': 'System',
    'Panorama operacional': 'Operational overview',
    'Fila de alertas': 'Alert queue',
    'Linha do tempo do incidente': 'Incident timeline',
    'Gestão de casos': 'Case management',
    'Regras e técnicas MITRE': 'Rules and MITRE techniques',
    'Regras de correlação': 'Correlation rules',
    'Indicadores e feeds': 'Indicators & feeds',
    'Automação de resposta': 'Response automation',
    'Conectores e saúde': 'Connectors & health',
    'Pipelines e volume': 'Pipelines & volume',
    'Inventário': 'Inventory',
    'Campos e mapeamento': 'Fields & mapping',
    'Políticas de armazenamento': 'Storage policies',
    'Acessos, papéis e ambientes': 'Access, roles & environments',
    'Trilha de auditoria': 'Audit trail',
    'Saúde e configuração': 'Health & configuration',

    /* ---------- casca do console (index.html / barra superior) ---------- */
    'Ir para o conteúdo': 'Skip to content',
    'Operações de Segurança — ORI SIEM': 'Security Operations — ORI SIEM',
    'Navegação principal': 'Main navigation',
    'Recolher menu lateral': 'Collapse sidebar',
    'Recolher menu': 'Collapse menu',
    'Atalhos ORI Cloud': 'ORI Cloud shortcuts',
    'dados sintéticos · ORI v0.9.0': 'synthetic data · ORI v0.9.0',
    'Telas do ORI SIEM': 'ORI SIEM screens',
    'Buscar telas, alertas, regras…': 'Search screens, alerts, rules…',
    'Busca global': 'Global search',
    'Selecionar período de tempo': 'Select time range',
    'Seletor de período de tempo': 'Time range picker',
    'Cliente (multi-tenant)': 'Tenant (multi-tenant)',
    'Papel do usuário': 'User role',
    'Ir para a fila de alertas': 'Go to the alert queue',
    'Instalar app': 'Install app',
    'Instalar no iPhone/iPad:': 'Install on iPhone/iPad:',
    'Compartilhar': 'Share',
    'e depois em': 'and then',
    'Adicionar à Tela de Início': 'Add to Home Screen',
    'toque em': 'tap',
    'Trilha de navegação': 'Breadcrumb',
    'Abrir menu': 'Open menu',
    'ORI SIEM · Console': 'ORI SIEM · Console',

    /* ---------- seletor de período ---------- */
    'Últimos 15 minutos': 'Last 15 minutes',
    'Últimos 30 minutos': 'Last 30 minutes',
    'Última 1 hora': 'Last 1 hour',
    'Últimas 4 horas': 'Last 4 hours',
    'Últimas 12 horas': 'Last 12 hours',
    'Últimas 24 horas': 'Last 24 hours',
    'Hoje': 'Today',
    'Ontem': 'Yesterday',
    'Últimos 7 dias': 'Last 7 days',
    'Últimos 30 dias': 'Last 30 days',
    'Últimos 90 dias': 'Last 90 days',
    'Últimos 6 meses': 'Last 6 months',
    'Último 1 ano': 'Last 1 year',
    'Faixas rápidas': 'Quick ranges',
    'Período personalizado': 'Custom range',
    'Absoluto': 'Absolute',
    'Relativo': 'Relative',
    'Início': 'Start',
    'Fim': 'End',
    'Aplicar período': 'Apply range',
    'Últimos': 'Last',
    'Unidade': 'Unit',
    'minutos': 'minutes',
    'horas': 'hours',
    'dias': 'days',
    'O período termina em "agora" e é recalculado a cada nova consulta.': 'The range ends at "now" and is recalculated on every query.',
    'Período atual:': 'Current range:',
    'Informe data e hora de início e fim.': 'Enter the start and end date and time.',
    'Data inválida. Verifique os campos.': 'Invalid date. Check the fields.',
    'O início deve ser anterior ao fim.': 'The start must be before the end.',
    'Informe um valor inteiro maior que zero.': 'Enter an integer greater than zero.',
    'Valor máximo: 3650.': 'Maximum value: 3650.',

    /* ---------- ações e termos comuns ---------- */
    'Fechar': 'Close',
    'Fechar detalhes': 'Close details',
    'Cancelar': 'Cancel',
    'Executar': 'Run',
    'Reconhecer': 'Acknowledge',
    'Atualizar': 'Refresh',
    'Exportar': 'Export',
    'Testar': 'Test',
    'Tentar novamente': 'Try again',
    'Habilitar': 'Enable',
    'Desabilitar': 'Disable',
    'Ativar': 'Activate',
    'Pausar': 'Pause',
    'Escalar': 'Escalate',
    'Escalonar': 'Escalate',
    'Novo caso': 'New case',
    'Nova regra': 'New rule',
    'Nova fonte': 'New source',
    'Convidar usuário': 'Invite user',
    'Digite para filtrar': 'Type to filter',
    'Sem dados': 'No data',
    'Sem dados no período': 'No data in the period',
    'Nada a exibir neste período.': 'Nothing to show in this period.',
    'Ver fila': 'View queue',
    'Todas': 'All',
    'não': 'no',

    /* ---------- cabeçalhos de tabela e rótulos ---------- */
    'Aberto em': 'Opened at',
    'Ação': 'Action',
    'Acionamentos no período': 'Triggers in the period',
    'Agente': 'Agent',
    'Ambiente': 'Environment',
    'Ativo': 'Asset',
    'Campo': 'Field',
    'Caso': 'Case',
    'Condição': 'Condition',
    'Confiança': 'Confidence',
    'Criticidade': 'Criticality',
    'Eventos/min': 'Events/min',
    'Fonte': 'Source',
    'Indicador': 'Indicator',
    'Índice': 'Index',
    'Origem': 'Source',
    'Papel': 'Role',
    'Recurso': 'Resource',
    'Regra': 'Rule',
    'Responsável': 'Owner',
    'Severidade': 'Severity',
    'Status': 'Status',
    'Tamanho': 'Size',
    'Tipo': 'Type',
    'Usuário': 'User',
    'Última observação': 'Last seen',
    'Último acesso': 'Last access',
    'Último evento': 'Last event',
    'data/hora': 'date/time',
    'Quando': 'When',
    'Cliente': 'Tenant',
    'Técnica MITRE': 'MITRE technique',
    'Técnicas MITRE': 'MITRE techniques',

    /* ---------- severidades, status, ambientes, papéis ---------- */
    'crítica': 'critical',
    'alta': 'high',
    'média': 'medium',
    'baixa': 'low',
    'atenção': 'warning',
    'em análise': 'in progress',
    'Em análise': 'In progress',
    'em andamento': 'in progress',
    'em monitoramento': 'monitoring',
    'atribuído': 'assigned',
    'aguardando triagem': 'awaiting triage',
    'Abertos': 'Open',
    'Críticos': 'Critical',
    'Bloqueados': 'Blocked',
    'Operacionais': 'Operational',
    'Degradadas': 'Degraded',
    'ativa': 'active',
    'desabilitada': 'disabled',
    'agente ativo': 'active agent',
    'sem agente': 'no agent',
    'Sem agente': 'No agent',
    'Com agente': 'With agent',
    'convite pendente': 'pending invite',
    'cobertura parcial': 'partial coverage',
    'exigem triagem': 'need triage',
    'pendência externa': 'external dependency',
    'metadados ocultos': 'hidden metadata',
    'Metadados ocultos': 'Hidden metadata',
    'tenant sem designação': 'undesignated tenant',
    'acesso padrão': 'standard access',
    'break-glass ativo': 'break-glass active',
    'sem incidentes': 'no incidents',
    'monitorar de perto': 'monitor closely',
    'coletando normalmente': 'collecting normally',
    'coletando telemetria': 'collecting telemetry',
    'produção': 'production',
    'homologação': 'staging',
    'produção, homologação': 'production, staging',
    'Administrador': 'Administrator',
    'Analista SOC': 'SOC Analyst',
    'Leitor': 'Viewer',
    'Administrador, Analista SOC, Leitor': 'Administrator, SOC Analyst, Viewer',
    'permitido': 'allowed',
    'negado (fail-closed)': 'denied (fail-closed)',
    'inativo': 'inactive',
    'habilitado para este contexto': 'enabled for this context',
    'Confiança alta': 'High confidence',
    'Criticidade alta': 'High criticality',
    'Aguardando cliente': 'Awaiting customer',
    'destino externo': 'external destination',
    'versão 4.3.0': 'version 4.3.0',
    /* ---------- conteúdo das telas ---------- */
    'Alertas no período': 'Alerts in the period',
    'Alertas novos mais recentes do período': 'Newest alerts in the period',
    'Ajuste o seletor de período na barra superior para ampliar a janela.': 'Adjust the time range picker in the top bar to widen the window.',
    'Amplie o período na barra superior para ver a linha do tempo completa.': 'Widen the range in the top bar to see the full timeline.',
    'Sem eventos no período': 'No events in the period',
    'Sem volume no período': 'No volume in the period',
    'Nenhum evento normalizado dentro da janela selecionada.': 'No normalized events within the selected window.',
    'Nenhum alerta corresponde ao período e aos filtros aplicados.': 'No alerts match the selected period and filters.',
    'Nenhum alerta no período': 'No alerts in the period',
    'Nenhum alerta novo dentro do período selecionado.': 'No new alerts within the selected period.',
    'Nenhum caso aberto dentro do período selecionado.': 'No open cases within the selected period.',
    'Nenhum registro de auditoria dentro do período selecionado.': 'No audit records within the selected period.',
    'Nenhuma regra corresponde aos filtros aplicados.': 'No rules match the applied filters.',
    'Nenhuma origem com alertas neste período.': 'No sources with alerts in this period.',
    'Eventos correlacionados no período': 'Correlated events in the period',
    'Eventos normalizados (milhares) · agrupado por 5 min': 'Normalized events (thousands) · grouped by 5 min',
    'agrupado por 5 min': 'grouped by 5 min',
    'Agrupado por 5 min': 'Grouped by 5 min',
    'Distribuição da fila': 'Queue distribution',
    'Origens com mais alertas': 'Top sources by alerts',
    'Ranking do período': 'Period ranking',
    'Série temporal do período selecionado': 'Time series of the selected period',
    'Top 5 fontes do período': 'Top 5 sources in the period',
    'Volume no período': 'Volume in the period',
    'Indicadores do período': 'Indicators in the period',
    'Indicadores monitorados e feeds ativos': 'Monitored indicators and active feeds',
    'indicadores verificados': 'indicators checked',
    'Feeds ativos': 'Active feeds',
    'Atualizar feeds': 'Refresh feeds',
    'Fontes com problema': 'Sources with issues',
    'Conectores, volume e saúde da coleta': 'Connectors, volume and collection health',
    'conectores cadastrados': 'registered connectors',
    'Situação dos pipelines': 'Pipeline status',
    'Pipelines de dados em tempo real': 'Real-time data pipelines',
    'Fila de buffer': 'Buffer queue',
    'Fila de descarte': 'Discard queue',
    'Inventário monitorado': 'Monitored inventory',
    'no inventário': 'in the inventory',
    'Campos padronizados do ORI SIEM': 'ORI SIEM standardized fields',
    'Todo evento normalizado precisa dos campos obrigatórios abaixo. Mapeamentos são aplicados por conector antes da detecção.': 'Every normalized event requires the fields below. Mappings are applied per connector before detection.',
    'modelo canônico': 'canonical model',
    'Obrigatório': 'Required',
    'Políticas de armazenamento e uso do cluster': 'Storage policies and cluster usage',
    'Uso por índice': 'Usage by index',
    'Índice mais antigo': 'Oldest index',
    'Gigabytes armazenados': 'Gigabytes stored',
    'capacidade total do cluster': 'total cluster capacity',
    'Armazenamento': 'Storage',
    'Cluster': 'Cluster',
    'Indexação': 'Indexing',
    'Indexação quente': 'Hot indexing',
    'Arquivamento frio': 'Cold archiving',
    'Backups': 'Backups',
    'Retenção': 'Retention',
    'retenção 14 dias': '14-day retention',
    'Janela': 'Window',
    'janela 5 min': '5 min window',
    'Acessos, papéis e ambientes por cliente': 'Access, roles and environments per tenant',
    'Ambientes': 'Environments',
    'Papéis': 'Roles',
    'Usuários': 'Users',
    'cliente · multi-tenant': 'tenant · multi-tenant',
    'Auditoria nativa': 'Native auditing',
    'Contexto de acesso': 'Access context',
    'Contexto': 'Context',
    'Papel atual': 'Current role',
    'Acesso ao tenant': 'Tenant access',
    'Ativar break-glass neste contexto': 'Enable break-glass for this context',
    'Encerrar break-glass': 'End break-glass',
    'Configuração do console': 'Console settings',
    'Preferências aplicadas a este ambiente': 'Preferences applied to this environment',
    'Alertas críticos exigem aprovação para encerramento': 'Critical alerts require approval to close',
    'Regras importadas iniciam desabilitadas': 'Imported rules start disabled',
    'Retenção mínima de auditoria de 365 dias': 'Minimum audit retention of 365 days',
    'Exportação automática de relatórios semanais': 'Automatic weekly report export',
    'Suporte emergencial aprovado para este contexto': 'Emergency support approved for this context',
    'Linha do tempo': 'Timeline',
    'Resumo do caso': 'Case summary',
    'Casos abertos': 'Open cases',
    'Prioridade agora': 'Priority now',
    'prioridade de proteção': 'protection priority',
    'prioridade máxima': 'highest priority',
    'Buscar nome, MITRE ou vendor': 'Search name, MITRE or vendor',
    'Buscar regra, ID ou ativo': 'Search rule, ID or asset',
    'Buscar usuário, ação ou recurso': 'Search user, action or resource',
    'Taxa de sucesso': 'Success rate',
    'Tempo médio': 'Average time',
    'Execuções hoje': 'Runs today',
    'por execução': 'per run',
    'verificar latência': 'check latency',
    'últimas 24 h': 'last 24 h',
    'Sem alertas': 'No alerts',
    'Sem casos': 'No cases',
    'sem eventos recentes': 'no recent events',
    'no período selecionado': 'in the selected period',
    '· ambiente': '· environment',
    '· exibindo': '· showing',
    'Não foi possível enviar o lote das 03:10 para o destino externo. Os eventos permanecem no buffer e serão reprocessados automaticamente.': 'The 03:10 batch could not be sent to the external destination. The events remain in the buffer and will be reprocessed automatically.',
    'O pacote importado chega com todas as regras desabilitadas. Habilite apenas o que fizer sentido para o ambiente monitorado.': 'The imported pack arrives with all rules disabled. Enable only what makes sense for the monitored environment.',
    'volume > 500 MB · destino externo': 'volume > 500 MB · external destination',

    /* ---------- drawer, modal, toasts, confirmações ---------- */
    'Ações sugeridas': 'Suggested actions',
    'Isolar ativo': 'Isolate asset',
    'Bloquear IOC': 'Block IOC',
    'Atalhos de sincronização e backup deste ambiente.': 'Sync and backup shortcuts for this environment.',
    'Sincronizar pacote de regras': 'Sync rule pack',
    'Backup da configuração': 'Back up settings',
    'Exportar relatório do dia': "Export today's report",
    'Ação Cloud enfileirada': 'Cloud action queued',
    'Abrir novo caso': 'Open new case',
    'Um caso em branco será criado e atribuído a você.': 'A blank case will be created and assigned to you.',
    'Criar caso': 'Create case',
    'Caso criado com sucesso': 'Case created successfully',
    'Nova regra de detecção': 'New detection rule',
    'A regra será criada desabilitada, conforme a política do pacote.': 'The rule will be created disabled, per the pack policy.',
    'Criar regra': 'Create rule',
    'Regra criada (desabilitada)': 'Rule created (disabled)',
    'Nova fonte de log': 'New log source',
    'O conector será criado em modo de teste.': 'The connector will be created in test mode.',
    'Criar fonte': 'Create source',
    'Fonte criada em modo de teste': 'Source created in test mode',
    'O convite será enviado por e-mail e expira em 72 horas.': 'The invite will be sent by email and expires in 72 hours.',
    'Enviar convite': 'Send invite',
    'Convite enviado': 'Invite sent',
    'Executar playbook': 'Run playbook',
    'A automação será enfileirada e pode alterar o estado de ativos.': 'The automation will be queued and may change asset state.',
    'Playbook enfileirado': 'Playbook queued',
    'Encerrar caso': 'Close case',
    'O caso será fechado e a trilha de auditoria registrará a ação.': 'The case will be closed and the action recorded in the audit trail.',
    'Caso encerrado': 'Case closed',
    'Caso escalonado para o plantão': 'Case escalated to the on-call team',
    'Conexão testada com sucesso': 'Connection tested successfully',
    'Reprocessamento solicitado': 'Reprocessing requested',
    'Exportação da trilha iniciada': 'Trail export started',
    'Dados atualizados': 'Data refreshed',
    'Configuração ativada': 'Setting enabled',
    'Configuração desativada': 'Setting disabled',
    'Apenas Administrador pode ativar break-glass': 'Only an Administrator can enable break-glass',
    'Apenas Administrador pode encerrar break-glass': 'Only an Administrator can end break-glass',
    'Papel sem acesso ao tenant atual: contexto ajustado (fail-closed)': 'Role has no access to the current tenant: context adjusted (fail-closed)',
    'Fail-closed: id desconhecido': 'Fail-closed: unknown id',

    /* ---------- login ---------- */
    'ORI SIEM · Acesso': 'ORI SIEM · Sign in',
    'Entrar no console': 'Sign in to the console',
    'Use suas credenciais corporativas. O acesso é registrado na trilha de auditoria.': 'Use your corporate credentials. Access is recorded in the audit trail.',
    'E-mail corporativo': 'Corporate email',
    'nome@empresa.com': 'name@company.com',
    'Senha': 'Password',
    'Confiar neste dispositivo (MFA em 30 dias)': 'Trust this device (MFA for 30 days)',
    'Esqueci a senha': 'Forgot password',
    'Entrar': 'Sign in',
    'Ambiente de demonstração com dados sintéticos.': 'Demo environment with synthetic data.',
    'Informe um e-mail corporativo válido e uma senha com pelo menos 4 caracteres.': 'Enter a valid corporate email and a password with at least 4 characters.',
    'Autenticando…': 'Authenticating…',

    /* ---------- nomes de regras, playbooks, casos e fontes (conteúdo das telas) ---------- */
    'Força bruta em VPN': 'VPN brute force',
    'Login fora do horário corporativo': 'Login outside business hours',
    'Escalonamento de privilégio local': 'Local privilege escalation',
    'Exfiltração via consultas DNS': 'Exfiltration via DNS queries',
    'Beacon C2 periódico': 'Periodic C2 beacon',
    'Beacon com jitter': 'Beacon with jitter',
    'Execução via PowerShell codificado': 'Encoded PowerShell execution',
    'Criação de conta privilegiada': 'Privileged account creation',
    'Desativação de trilha de auditoria': 'Audit trail disabling',
    'Dump de credenciais em memória': 'In-memory credential dumping',
    'Persistência em tarefa agendada': 'Persistence via scheduled task',
    'Scan de portas interno': 'Internal port scan',
    'Acesso anômalo a banco de dados': 'Anomalous database access',
    'Movimento lateral entre hosts': 'Lateral movement between hosts',
    'Uso de credencial após revogação': 'Credential use after revocation',
    'Transferência em massa para nuvem': 'Bulk transfer to cloud',
    'Alteração de regra de firewall': 'Firewall rule change',
    'Múltiplas falhas de login seguidas de sucesso': 'Multiple failed logins followed by success',
    'Conta desativada em uso': 'Disabled account in use',
    'Acesso a segredo em cofre': 'Vault secret access',
    'Escalonamento seguido de acesso a segredo': 'Escalation followed by secret access',
    'Abuso de delegação Kerberos': 'Kerberos delegation abuse',
    'Reconhecimento de domínio': 'Domain reconnaissance',
    'Reconhecimento em múltiplos ativos': 'Reconnaissance across multiple assets',
    'Implantação de serviço suspeito': 'Suspicious service deployment',
    'Execução de binário não confiável': 'Untrusted binary execution',
    'Shadow copy removida': 'Shadow copy deleted',
    'Envio externo de anexo sensível': 'Sensitive attachment sent externally',
    'Exfiltração progressiva': 'Progressive exfiltration',
    'Túnel DNS': 'DNS tunnel',
    'Pico de erros em aplicação financeira': 'Error spike in financial application',
    'Container privilegiado iniciado': 'Privileged container started',
    'Acesso suspeito à VPN': 'Suspicious VPN access',
    'Abuso de conta de serviço': 'Service account abuse',
    'Túnel DNS em filial': 'DNS tunnel at branch office',
    'Beacon C2 em estação': 'C2 beacon on workstation',
    'Container privilegiado em produção': 'Privileged container in production',
    'Isolamento via EDR + revogação de sessão': 'EDR isolation + session revocation',
    'Bloqueio de IOC em firewall': 'IOC blocking at the firewall',
    'Bloqueio no diretório + ticket ITSM': 'Directory block + ITSM ticket',
    'Contenção de host comprometido': 'Compromised host containment',
    'Coleta forense de endpoint': 'Endpoint forensic collection',
    'Snapshot de memória e disco': 'Memory and disk snapshot',
    'Desativação de conta suspeita': 'Suspicious account disabling',
    'Quarentena de pods suspeitos': 'Suspicious pod quarantine',
    'Isolamento de namespace Kubernetes': 'Kubernetes namespace isolation',
    'Notificação de incidente crítico': 'Critical incident notification',
    'Abre guerra e aciona plantão': 'Opens war room and pages on-call',
    'Registra e notifica o responsável': 'Records and notifies the owner',
    'Aplica lista de bloqueio no perímetro': 'Applies block list at the perimeter',
    'aplicados no perímetro': 'applied at the perimeter',
    'Consulta threat intel e reputação': 'Threat intel and reputation lookup',
    'Enriquecimento de alerta': 'Alert enrichment',
    'Escalonamento para o cliente': 'Escalation to the customer',
    'Firewall perimetral': 'Perimeter firewall',
    'VPN corporativa': 'Corporate VPN',
    'Banco de dados': 'Database',
    'Proxy web': 'Web proxy',
    'Coletor WMI': 'WMI collector',
    'AD (coletor legado)': 'AD (legacy collector)',
    'Entrada syslog': 'Syslog input',
    'Mensageria': 'Messaging',
    'Rede': 'Network',
    'Servidor': 'Server',
    'Estação': 'Workstation',
    'Container': 'Container',
    'API pública': 'Public API',
    'Detecção em tempo real': 'Real-time detection',
    'Normalização': 'Normalization',
    'Enriquecimento': 'Enrichment',
    'motor de detecção': 'detection engine',
    'Motor de detecção': 'Detection engine',
    'motor ORI': 'ORI engine',
    'Coleta de arquivos compactados': 'Compressed file collection',
    'Feeds ORI': 'ORI Feeds',
    'Fontes': 'Sources',
    'Indicadores': 'Indicators',
    'Desabilitou regra': 'Disabled rule',
    'Habilitou regra': 'Enabled rule',
    'Executou playbook': 'Ran playbook',
    'Exportou relatório': 'Exported report',
    'Aplicação financeira': 'Financial application',
    'Automação de resposta a incidentes': 'Incident response automation',
    'Saúde dos serviços e configuração do console': 'Service health and console configuration',
    'domínio': 'domain',
    'número': 'number'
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
    [/^(.+) · ambiente (.+)$/, function (m) { return m[1] + ' · ' + trRaw(m[2]) + ' environment'; }],
    [/^([a-z]+):(produção|homologação)$/, function (m) { return m[1] + ':' + trRaw(m[2]); }],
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
