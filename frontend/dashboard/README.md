# ORI SIEM — Centro de Comando SOC/NOC multi-tenant (dashboard local)

Área de operação do **ORI SIEM**: command center SOC/NOC estático, minimalista
em azul-marinho/ciano, pensado para operação rápida de analistas N1/N2/N3,
coordenação, especialistas centralizados (SOC central/MSSP), administradores
IAM, auditores e liderança — atendendo vários clientes sem misturar dados.

> **Dados 100% sintéticos e isolados por tenant.** Nenhum dado real, nenhuma
> chamada de rede, nenhum backend, nenhuma biblioteca ou CDN externo. IAM,
> RBAC/ABAC, federação e break-glass são **simulados localmente**; ações
> destrutivas exigem papel autorizado, aprovação humana e nascem em **dry-run**.

## Arquivos

| Arquivo | Descrição |
|---|---|
| `index.html` | Shell: sidebar, seletores de tenant/ambiente/papel, topbar, drawer, modal de aprovação, atalhos |
| `styles.css` | Tema azul-marinho/ciano, contexto multi-tenant, IAM, responsivo, acessibilidade, impressão |
| `app.js` | Tenants/papéis sintéticos, dados isolados por contexto, fila, busca, gráficos/mapas SVG, RBAC/ABAC |
| `dashboard.test.js` | Render tests em Node puro (stub de DOM, sem dependências/CDN) |
| `README.md` | Este documento |

## Como abrir

```bash
# opção 1: abrir index.html direto no navegador (sem servidor)
# opção 2: servidor local simples
cd ~/workspace/projetos/siem-soar/frontend/dashboard
python3 -m http.server 8000
# http://localhost:8000 — Ctrl+C para encerrar
```

Não precisa instalar nada nem ter internet.

## Contexto multi-tenant / IAM

No topo da tela, três seletores definem o **contexto isolado** da sessão:

- **Cliente / tenant:** Cliente A, Cliente B ou Cliente C (todos sintéticos,
  com segmento, plano, postura, usuários, MFA, coletores, EPS e federação
  próprios).
- **Ambiente:** Produção, Homologação ou Laboratório.
- **Papel do operador:** Analista SOC N1/N2/N3, Coordenador SOC, Especialista
  centralizado, Administrador IAM ou Auditor (somente leitura).

Trocar qualquer seletor **recarrega o contexto inteiro**: breadcrumb, título
da página, card do tenant e do operador na sidebar, saúde/coletores, sino de
críticos, EPS, hero, KPIs, fila de alertas (IDs/ativos próprios do cliente),
busca global, drawer, modal de aprovação e auditoria passam a mostrar somente
o cliente/ambiente selecionado. A troca limpa busca e seleção em massa, fecha
drawer/modal e registra o evento na auditoria do novo contexto — **dados de
outros tenants não são carregados nem misturados**. Cada tela exibe um banner
com o contexto ativo e o isolamento.

RBAC é aplicado de verdade na demo: o **Auditor** é somente leitura (atribuir,
escalar, ações rápidas e playbooks são negados e auditados); revogar sessão e
testar federação exigem Administrador IAM/Coordenador; break-glass exige
N3/Coordenador/Administrador IAM. O **Especialista centralizado** só acessa os
tenants designados (Cliente A/C): tentar abrir o Cliente B é negado antes de
carregar qualquer dado.

## Área de operação

### Menu lateral (ícones SVG + badges do tenant ativo)
- **Comando:** Centro de Comando, Executivo
- **Detecção e resposta:** Operações/Alertas, CTI, MITRE ATT&CK, Identidade/UEBA, Rede/NDR, Endpoint/EDR
- **Exposição:** Vulnerabilidades, Ativos/ASM, Cloud, OT
- **Automação e governança:** SOAR/Playbooks, SLA/MTTR, Compliance LGPD/ISO,
  **Administração IAM & Tenants**
- Card de turno com relógio ao vivo, card do tenant ativo com isolamento,
  saúde da plataforma do cliente e operador com papel/contexto.

### Topo operacional
- **Seletores de cliente/tenant, ambiente e papel** + resumo do contexto
  isolado (`aria-live`) e aviso de dados separados por tenant.
- **Busca global** (`/`) restrita ao tenant/ambiente ativo: alertas, telas,
  registros, ações e termos IAM (RBAC, ABAC, MFA/OIDC/SAML, break-glass…).
- Status ao vivo (simulado): ingestão EPS do tenant, detecção, feeds CTI,
  aprovações SOAR.
- Filtros globais: período, severidade, domínio (infra/cloud/OT/identidade)
  + limpar (mantém o contexto de tenant).
- Pausar/retomar tempo real, densidade compacta/confortável, sino de críticos
  do tenant, **Novo caso**.

### Centro de Comando (tela inicial)
- Hero de situação do cliente ativo: críticos do turno, ativo prioritário,
  postura/EPS/cobertura próprios do tenant.
- KPIs clicáveis: críticos, sem responsável, MTTD, MTTR, SLA, matches de CTI.
- **Fila de alertas priorizada** (score 0–100) somente do tenant/ambiente:
  severidade, ativo, técnica MITRE, idade, contagem de SLA, responsável;
  filtros por status, ordenação (prioridade/SLA/severidade/recentes),
  seleção em massa (“Selecionar visíveis” respeita os filtros) com
  atribuir/escalonar (respeitando RBAC); contadores, badges, sino e hero
  são recalculados após cada ação aprovada.
- **Ações rápidas com aprovação:** isolar endpoint, bloquear IOC, resetar senha,
  executar playbook, desativar chave cloud, abrir caso major — alvos do tenant.
- Saúde da operação, ativos em maior risco, auditoria recente exportável
  (somente do contexto ativo).
- Gráficos de volume/severidade, **mapa MITRE** clicável e **mapa operacional**
  (usuários → perímetro/identidade → servidores/cloud/OT).

### Administração IAM & Tenants (nova tela)
- **Clientes/tenants:** cards e inventário de Cliente A/B/C (segmento, plano,
  usuários, MFA, postura, federação, isolamento, retenção) com ativação de
  contexto em um clique.
- **Matriz RBAC:** 7 papéis × ver/investigar, atribuir, solicitar playbook,
  aprovar destrutivo, administrar IAM/tenants, auditoria/exportar e
  break-glass — Permitido/Condicional/Negado em texto (nunca só cor), papel
  atual destacado e botão para assumir outro papel.
- **Políticas ABAC:** `tenant_id` obrigatório, ambiente, dispositivo/rede,
  risco/horário e classificação do dado, com simulador de decisão
  (Permitir / Negar / Step-up MFA + aprovação) anunciado via `aria-live`.
- **Especialistas centralizados:** pool do SOC central/MSSP com acesso
  just-in-time, designação por tenant, expiração curta e MFA forte; sem
  designação, nem a lista de alertas do cliente aparece.
- **MFA · OIDC · SAML:** federação por cliente (OIDC, SAML 2.0, WebAuthn
  resistente a phishing), SCIM/JIT, step-up em ações destrutivas e teste de
  federação simulado (sem rede; exige papel de administração).
- **Sessões ativas** do tenant/ambiente (identidade, papel, dispositivo,
  autenticação, risco) com revogação via aprovação.
- **Break-glass:** conta emergencial selada por tenant, dupla aprovação,
  MFA de hardware, TTL de 30 min, alerta ao SOC e revisão pós-uso.
- **Isolamento entre tenants:** diagrama e controles — RLS/`tenant_id` em toda
  consulta, schema/índice/fila segregados, chave KMS por tenant, namespaces de
  cache/arquivos e testes cross-tenant que devem falhar.
- **Auditoria IAM** do contexto ativo: login federado, troca de
  tenant/ambiente/papel, JIT, sessões, break-glass e negações RBAC/ABAC.

### Detalhes clicáveis (drawer)
Alertas, KPIs, linhas de tabela, células MITRE, ativos de risco e itens de
saúde abrem painel lateral com cliente/tenant, ambiente/papel, campos, resumo,
evidências, linha do tempo e ações (atribuir, playbook, escalar, exportar).

### Aprovação segura
Toda ação destrutiva abre modal com **cliente/tenant, ambiente/papel**,
ação/alvo/impacto/rollback, **dry-run marcado por padrão**, justificativa
obrigatória, aprovador, janela e confirmação explícita. O resultado entra na
auditoria do tenant e gera toast; fora de dry-run, o efeito (status do alerta,
revogação de sessão, break-glass) vale somente naquele contexto (simulação).

### Telas especializadas (15)
Executivo, Operações, CTI, Vulnerabilidades, Ativos/ASM, Identidade/UEBA,
Rede/NDR, Endpoint/EDR, Cloud, OT, SOAR, SLA/MTTR, MITRE ATT&CK (mapa completo
por tática), Compliance LGPD/ISO e Administração IAM & Tenants — KPIs,
tendências e tabelas escalados/rotulados pelo tenant e ambiente ativos.

## Acessibilidade e responsivo

- Seletores de contexto com `<label>` visível; troca de tenant anunciada por
  toast. Foco visível com contorno de alto contraste (claro e escuro) e
  `scroll-padding` para não ficar sob a topbar fixa; alvos ≥ 40px (nav 44px,
  checkbox 24px — WCAG 2.5.8).
- Busca global como combobox APG: `role="combobox/listbox/option"`,
  `aria-activedescendant`, setas/Home/End/Enter/Esc e contagem de resultados
  anunciada em live region; o EPS simulado (5s) não é live region.
- Abas com `role="tablist/tab/tabpanel"`, setas/Home/End, skip-link; no
  trilho de ícones (≤1020px) o nome acessível vem do `aria-label`.
- Drawer, modais e sidebar mobile com fundo `inert`, contenção de Tab, Esc e
  retorno de foco; erro do formulário de aprovação com `aria-invalid`,
  `aria-describedby` e foco no campo inválido.
- Tabelas semânticas (`caption`, `th scope`), ação por botão real (linha não
  vira `role="button"`) e região rolável focável/rotulada pela caption.
- Contraste WCAG 2.2 AA calculado dos tokens (texto ≥ 4,5:1; bordas de
  controle/foco ≥ 3:1) — regressão em `tests/test_frontend_a11y_static.py`.
- Severidade e permissões nunca são só cor: sempre com rótulo em texto.
- Responsivo: sidebar vira trilho de ícones (≤1020px) e menu off-canvas
  (≤820px); barra de contexto, grades IAM e fila se adaptam; tabelas
  (incl. matriz RBAC) rolam horizontalmente; topbar deixa de ser fixa em
  viewport baixa (zoom 200%).
- `prefers-reduced-motion` (CSS e scroll via JS) e `forced-colors`
  respeitados; folha de impressão básica (banner de contexto imprime;
  seletores interativos não).

## Verificação

```bash
node --check app.js                                   # sintaxe OK
node --test dashboard.test.js                         # 16 render tests (Node puro)
grep -RInE 'https?://|//cdn|url\(http|fetch\(|XMLHttpRequest|WebSocket' \
  index.html styles.css app.js
# → sem recursos externos nem chamadas de rede (zero CDN/rede)
```

Os render tests carregam o `app.js` real num stub mínimo de DOM (sem jsdom,
sem rede) e exercitam as 16 telas, contadores/badges por tenant/ambiente,
escalação em dry-run, seleção em massa (incl. “Selecionar visíveis”), busca
global (sem acento, combobox por teclado), drawer, modal de aprovação,
filtros e troca de tenant com isolamento de fila/busca/auditoria. A suíte
Python também os executa via `tests/test_dashboard_render.py` (pula se não
houver Node no ambiente).

## Limitações (intencionais)

- Sem backend, autenticação real, persistência ou dados reais; clientes,
  nomes, domínios `.invalid`, CVEs `CVE-0000-*`, IDs e pessoas são fictícios.
  OIDC/SAML/MFA/break-glass são representações visuais e regras locais, não
  integração com IdP.
- Próximos passos: ligar à API local do ORI SIEM com `tenant_id` imposto no
  servidor (RLS), federação real OIDC/SAML, WebSocket por tenant e testes
  automatizados de UI/cross-tenant.
