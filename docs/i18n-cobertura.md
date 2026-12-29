# i18n PT/EN — cobertura da tradução

Branch `feat/i18n-en` · Implementação: 2026-12-29 · Sem push/deploy (aguarda publicação pelo fluxo normal de release).

## Como funciona

- **Mecanismo**: `frontend/dashboard/i18n.js` (console/login/PWA) e `site/i18n.js`
  (página de apresentação) — JS puro, sem dependências e sem build.
- **Seletor PT/EN** visível na barra superior do console, no topo do cartão de
  login e no menu da página de apresentação. A escolha persiste em
  `localStorage` (`ori.lang`); o padrão é **PT**. Trocar de idioma recarrega a
  página (o DOM nasce em PT e é traduzido na carga).
- **Tradução**: dicionário PT→EN cuja chave é o texto PT real das telas
  (fonte da verdade = arquivos do repo), aplicado aos nós de texto do DOM e
  aos atributos `placeholder`, `title` e `aria-label`. Um `MutationObserver`
  traduz tudo o que a SPA renderiza depois (telas, drawer, modal, toasts,
  resultados de busca, erros de formulário) — ou seja, ao trocar para EN,
  **a interface e a documentação/ajuda exibida dentro do produto** (descrições
  de telas e módulos, textos de ajuda, estados vazios, guia de período,
  mensagens do sistema) mudam junto.
- **Fallback**: o que não estiver no dicionário permanece em PT — nunca some
  nem quebra.
- **Números**: `Intl.NumberFormat` passa a `en-US` em EN (patch mínimo em
  `app.js`); datas `dd/mm/aaaa` permanecem no formato atual.
- **PWA**: `i18n.js` entrou no app shell do service worker e o cache subiu
  para `ori-v2`.

## Números (medidos sobre as 16 telas renderizadas)

| Item | Quantidade |
|---|---|
| Dicionário do console (`frontend/dashboard/i18n.js`) | **439 termos** |
| Padrões dinâmicos (contadores, tempos relativos, toasts) | **57 regras** |
| Dicionário da página de apresentação (`site/i18n.js`) | **115 termos** |
| Fragmentos de texto renderizados nas 16 telas | 518 |
| Fragmentos traduzidos em EN | 376 (73% do total bruto) |
| Fallback PT | 142 — ver classificação abaixo |

Dos 142 fragmentos em fallback, **~122 não são texto de interface**: nomes
próprios de pessoas/tenants e e-mails (23), identificadores e dados técnicos
(77 — IDs de regras/casos, nomes de índices `ori-*`, produtos, técnicas) e
números/medições (22). Os ~20 restantes são termos **idênticos em inglês**
(Status, Cluster, Container, Playbooks, Threat intel, Offline, SIEM, IP,
Webhook, API REST, Kerberoasting, Linux Syslog, Endpoint EDR…).

## Cobertura por área

| Área | Cobertura |
|---|---|
| Navegação (6 grupos + 16 telas + descrições) | **100%** |
| Barra superior, busca global, seletor de período | **100%** |
| Cabeçalhos de tabela, botões, badges de severidade/status | **100%** |
| Ambientes (produção/homologação), papéis (Administrador/Analista SOC/Leitor) | **100%** |
| Drawer de alerta, modal de confirmação, modal ORI Cloud, toasts | **100%** |
| Tela Sistema (contexto, break-glass, configurações) | **100%** |
| Página de login (incl. validações e "Autenticando…") | **100%** |
| Página de apresentação (`site/`) — hero, funções, disciplinas, edições, downloads, documentação, rodapé | **100%** dos textos |
| Nomes de regras de detecção, playbooks e casos (conteúdo das telas) | Traduzidos |
| Contadores compostos ("3 de 12 alertas… · exibindo 3") e tempos relativos ("há 5 min", "hoje, 06:55") | Via padrões dinâmicos |

## O que ficou em fallback PT (e por quê)

- **Nomes próprios e dados sintéticos**: tenants (Norte Energia, Porto Azul
  Logística, Meridian Saúde), pessoas, e-mails, hostnames, nomes de índices,
  IDs (R-101, C-416, PB-22), técnicas MITRE e nomes de produtos de terceiros —
  não se traduzem.
- **Textos compostos raros** com dados embutidos fora dos padrões cobertos
  (ex.: linha de saúde `ori-dlq-* · 21 GB · atenção`, sufixos de KPI) —
  permanecem em PT até ganharem padrão próprio.
- **`<meta name="description">`** das páginas e o rodapé de versão do login
  (`ORI SIEM v4.3.0 · suporte: …`) — fora do DOM visível/escopo.
- **Documentos longos do repositório** (`docs/*.md`, guia ORIQL completo):
  são documentação do repo, não texto exibido dentro do produto; a tradução
  deles é a frente separada de documentação EN (pacote Adapta). Dentro do
  produto, toda a ajuda/descrição exibida está coberta.
- `frontend/dashboard-legacy/` e `frontend/dashboard-updates/` — versões
  legadas, fora do escopo (o console atual é `frontend/dashboard/`).

## Validação feita

- `node --check` em `i18n.js` (console e site), `app.js` e `sw.js` — OK.
- Teste unitário do tradutor (43 casos: dicionário, padrões, fallback,
  padrão PT) — OK.
- `node frontend/dashboard/dashboard.test.js` — 16 telas + fail-closed OK
  (as strings PT-fonte não mudaram; a tradução é camada de DOM).
- Servido via `python3 -m http.server`: `index.html`, `login.html`,
  `i18n.js`, `site/index.html` e `site/i18n.js` respondem 200 e referenciam
  o `i18n.js`.
