# 04 — Configuração

Versão do documento: 1.0.0 — 2026-12-27

## 1. Como a configuração chega ao pacote

O `ori_vulnfix` **não lê** `config.example.json` automaticamente: o arquivo é
referência de parâmetros. A CLI recebe os mesmos valores por flags; a API
Python recebe objetos (`PlanPolicy`, `MaintenanceWindow`, `CanaryPolicy`).

    config.example.json   →  referência documental
    flags da CLI          →  operação
    objetos Python        →  integração

## 2. `config.example.json` campo a campo

| Campo | Significado | Onde é usado |
|---|---|---|
| `database` | caminho do SQLite (`--db`) | `Store` |
| `scanner_database` | banco do `ori_vulnscan` (leitura) | `ScannerReader` |
| `catalog` | catálogo de correções | `FixResolver.load_catalog` |
| `intel` | inteligência CVE/KEV/EPSS | `FixResolver.set_intel` |
| `agent.adapter` | nome do adaptador | informativo (injeção no código) |
| `agent.note` | lembrete de que a execução real é do ORI AGENT | informativo |
| `approval.ttl_hours` | validade da aprovação (72) | `ApprovalService(ttl_hours=)` |
| `approval.exige_separacao_de_funcoes` | criador não aprova | `rbac.check_separation` |
| `approval.trava_por_digest` | plano alterado é recusado | `ApprovalService` / executor |
| `policy.dry_run` | simulação por padrão | `PlanPolicy.dry_run` |
| `policy.exigir_aprovacao` | execução exige aprovação | `PlanPolicy.exigir_aprovacao` |
| `policy.exigir_snapshot` | snapshot obrigatório | `PlanPolicy.exigir_snapshot` |
| `policy.parar_em_falha` | falha trava o lote | `PlanPolicy.parar_em_falha` |
| `policy.permitir_reboot` | permite passo com reinício | `PlanPolicy.permitir_reboot` |
| `policy.max_hosts_por_lote` | tamanho do lote | `PlanPolicy.max_hosts_por_lote` |
| `policy.pilot_percent` | % do grupo piloto | `PlanPolicy.pilot_percent` |
| `policy.max_steps` | teto de passos do plano | `PlanPolicy.max_steps` |
| `policy.canary.mode` | `hosts` ou `percent` | `CanaryPolicy.mode` |
| `policy.canary.hosts` | quantidade no canário | `CanaryPolicy.hosts` |
| `policy.canary.percent` | percentual no canário | `CanaryPolicy.percent` |
| `policy.canary.max_hosts` | teto do canário | `CanaryPolicy.max_hosts` |
| `policy.window.weekdays` | dias (0=segunda … 6=domingo) | `MaintenanceWindow` |
| `policy.window.start` / `end` | horário `HH:MM` | `MaintenanceWindow` |
| `policy.window.tz` | fuso `±HH:MM` | `MaintenanceWindow` |
| `mitigation.ttl_days_default` | prazo padrão (30) | `MitigationService` |
| `mitigation.ttl_days_max` | prazo máximo (180) | `MitigationService` |
| `mitigation.justificativa_min` | mínimo de caracteres (10) | `MitigationService` |
| `retest.fonte` | origem do re-teste | informativo |
| `retest.nunca_fechar_por_declaracao` | regra fixa | `RetestService` |

## 3. Janela de manutenção

Formato:

    {"weekdays": [0,1,2,3,4], "start": "22:00", "end": "05:00", "tz": "-03:00"}

- `start <= end`: janela dentro do mesmo dia; o dia em `weekdays` é o dia local.
- `start > end`: a janela cruza a meia-noite; o dia em `weekdays` é o dia em
  que ela **começa**. Ex.: `weekdays=[0]`, `22:00–05:00` cobre segunda 22:00
  até terça 05:00.
- `start == end` é rejeitado (`PolicyError`).
- Fora da janela, o plano nasce `aguardando_janela` e o executor recusa a
  execução (`fora da janela de manutencao`).
- `next_open(now)` calcula a próxima abertura para exibição no dashboard.

## 4. Canário e lote

- `canary.mode = "hosts"` → `canary.hosts` hosts (padrão 1).
- `canary.mode = "percent"` → `ceil(total × percent / 100)`, limitado por
  `canary.max_hosts`.
- Sempre no mínimo 1 e no máximo o total de hosts.
- Grupo explícito no host (`--group canario|piloto|producao`) tem prioridade
  sobre a escolha automática.
- `pilot_percent` define o grupo piloto a partir do restante (0 desativa).
- `max_hosts_por_lote` define os lotes exibidos em `risk.lotes`.

## 5. Aprovação

- TTL padrão: 72 h (`ApprovalService(ttl_hours=72)`).
- A aprovação grava `plan_digest`; o executor recalcula e compara.
- `submit` limpa aprovações anteriores e recalcula o digest.
- Papéis: somente `approver` e `admin` aprovam/rejeitam.
- Separação: `created_by` ≠ aprovador; `created_by` ≠ executor.

## 6. Credenciais (cofre)

| Referência | Regra |
|---|---|
| `env:NOME` | variável de ambiente precisa existir e não ser vazia |
| `file:/caminho` | arquivo precisa existir, ser legível e **não** ter bits de grupo/outros (`chmod 600`) |
| `inline:`, `plain:`, `texto:`, `senha:` | recusados com `VaultError` |

O valor é resolvido em memória apenas pela integração; o banco guarda só a
referência. O executor valida a referência e audita `credencial.resolvida`
com `segredo_exposto: false`. Relatórios mascaram campos sensíveis.

## 7. Banco e caminhos

| Item | Padrão | Observação |
|---|---|---|
| Banco do remediador | `ori_vulnfix.db` (`--db`) | SQLite local |
| Banco do scanner | `../ori_vulnscan/ori.db` (`--scanner-db`) | aberto em `mode=ro` |
| Catálogo | `data/fixdb/fixes.json` | resolvido a partir da raiz do pacote |
| Inteligência | `data/fixdb/intel.example.json` | idem; pode ser substituído por `--intel` |
| Diretório de dados | `<raiz do pacote>/data/fixdb/` | calculado em `cli._data_path` |

## 8. Catálogo de correções

Campos aceitos por entrada:

| Campo | Uso |
|---|---|
| `id` | identificador da correção |
| `product` / `aliases` | casa com `FindingRef.product` |
| `kind` | `patch` · `config` · `mitigation` |
| `target` | `package` · `os` · `config` · `none` |
| `package` | nome do pacote (para rollback) |
| `intervals` | faixas `[[min_incl, max_excl], …]` |
| `fixed_version` | versão alvo mínima (obrigatória para `patch`) |
| `check_id` | usado quando `kind=config` |
| `config_key` / `config_value` | ajuste de configuração |
| `cves` | CVEs associadas (alimenta priorização) |
| `requires_reboot` | exige reinício |
| `pre_snapshot` | exige snapshot antes |
| `rollback` | plano de reversão da entrada |
| `time_estimate_min` / `break_risk` | impacto estimado no plano |
| `available: false` + `reason` + `mitigation.rotas` | entrada sem patch |
| `example` | marca dados fictícios |
| `enabled` | desliga a entrada sem apagar |

## 9. Inteligência

Formatos aceitos por `normalize_intel`:

    {"CVE-X": {"cvss": 9.8, "epss": 0.9, "kev": true}}
    {"kev": ["CVE-X"], "epss": {"CVE-X": 0.9}, "cvss": {"CVE-X": 9.8}}
    {"cves": {"CVE-X": {"cvss": 9.8, "epss": 0.9, "kev": true}}}

Priorização: KEV (35) > SSVC (até 25) > EPSS (até 20) > CVSS (até 20) >
exposição (até 10) > criticidade (até 8), score limitado a 100, faixas
P0 (75+) · P1 (50+) · P2 (25+) · P3.

## 10. SLA

Herdado do scanner: crítico 7 · alto 15 · médio 30 · baixo 90 · informativo
180 dias. O cálculo usa `sla_due` do achado; na ausência, `first_seen` + dias
da severidade.