# 02 — Arquitetura do ORI VULN REMEDIATION

Versão do documento: 1.0.0 — 2026-12-27
Pacote: `ori_vulnfix` (componente ORI VULN REMEDIATION), ao lado do
ORI VULN SCANNER (`ori_vulnscan`).

## 1. Visão geral

O pacote transforma um achado do scanner em correção rastreável:

    achado → ativo/inventário → correção disponível → plano
           → aprovação humana → execução controlada → re-teste

Cada etapa é um módulo próprio, com estado persistido, auditado e
reversível. O pacote não detecta vulnerabilidade, não reimplementa motor de
atualização e não guarda segredo.

## 2. Fronteiras (o que este pacote NÃO faz)

| Fora de escopo | Quem faz |
|---|---|
| Varredura de portas, banner, TLS, CVE | `ori_vulnscan` (scanner) |
| Motor de atualização de pacotes no endpoint | ORI AGENT / rotina de atualização do ORI |
| Armazenamento de segredo | Cofre do ambiente (`env:` / `file:`) |
| Decisão de corrigir sem humano | Ninguém — aprovação é obrigatória |
| Fechar achado sem nova varredura | Ninguém — o re-teste decide |
| Exploração de vulnerabilidade | Fora do escopo do produto |

O `ori_vulnfix` **consome** o scanner (leitura) e **devolve** o resultado ao
ciclo de vida do achado do scanner (escrita por callback injetado).

## 3. Diagrama em texto

    ┌──────────────────────────────┐
    │  ori_vulnscan (detecção)     │
    │  finding (achado) + target   │
    └──────────────┬───────────────┘
                   │ leitura somente-leitura
                   ▼
    adapter.ScannerReader ── FindingRef.from_scanner()
                   │
                   ▼
    resolver.FixResolver ── catálogo local (data/fixdb/fixes.json)
                   │        + intel do ORI (CVE/KEV/EPSS, dict)
                   │  FixResolution: opção | motivo + mitigação
                   ▼
    planner.RemediationPlanner ── policy.PlanPolicy
                   │   janela (MaintenanceWindow), canário (CanaryPolicy),
                   │   lote, snapshot, reinício, dry-run
                   │  Plan: rascunho | aguardando_janela | bloqueado |
                   │        aguardando_aprovacao
                   ▼
    approvals.ApprovalService ── approver/admin, separação de funções,
                   │            trava por digest, TTL de 72 h
                   │  Plan: aprovado
                   ▼
    executor.RemediationExecutor ── dry-run (padrão) | real
                   │        │
                   │        ├── agent.OriAgentAdapter → ORI AGENT (produção)
                   │        │        FakeOriAgent (testes/simulação)
                   │        └── rollback.RollbackService (falha de verificação)
                   │  Execution + StepResult; Plan: executado | parcial |
                   │        falhou | revertido
                   ▼
    retest.RetestService ── novo scan do ori_vulnscan
                   │  Verification: confirmado | reaberto | agendado
                   │  Plan: verificado (só se confirmado)
                   ▼
    adapter.make_finding_updater ── ciclo de vida do achado no scanner
                                    (resolvido / aberto; 'mitigado' só anota)

    mitigation.MitigationService ── rota paralela quando não há patch:
                   │  proposta → aprovada → expirada/encerrada
                   └─ achado recebe 'mitigado' com prazo (nunca 'resolvido')

    governance.GovernanceService ── leitura consolidada do tenant
    report ── JSON / CSV / Markdown do ciclo
    cli ── interface de operação

## 4. Módulos e responsabilidades

| Módulo | Responsabilidade | Depende de |
|---|---|---|
| `version.py` | versão, data, versão mínima do scanner | — |
| `models.py` | domínio: `FindingRef`, `FixOption`, `HostTarget`, `PlanStep`, `Plan`, `Approval`, `Execution`, `StepResult`, `Verification`, `Mitigation`; enums; `stable_digest` | — |
| `store.py` | SQLite documento-JSON; `docs`, `audit`, `meta`; escopo obrigatório por tenant | `models` |
| `audit.py` | constantes de ação e `AuditLog` (grava, verifica, lista) | `store` |
| `vault.py` | validação e resolução de referência `env:` / `file:` | — |
| `rbac.py` | papéis, permissões, separação de funções, `can_execute_plan` | `models` |
| `versions.py` | comparação normalizada de versões; `is_vulnerable`, `is_fixed_after`, `in_ranges` | — |
| `policy.py` | `MaintenanceWindow`, `CanaryPolicy`, `PlanPolicy`, estados extras do plano | `models` |
| `resolver.py` | achado → `FixResolution`; normalização da intel; rejeição de alvo inválido | `models`, `versions` |
| `planner.py` | achado + inventário → `Plan` (passos, grupos, janela, impacto, rollback, bloqueios, digest) | `models`, `policy`, `resolver` |
| `approvals.py` | `ApprovalService`; `compute_plan_digest`; submit/approve/reject; estado da aprovação | `store`, `audit`, `rbac`, `models` |
| `agent.py` | contrato `OriAgentAdapter` e `FakeOriAgent` em memória | — |
| `rollback.py` | `RollbackService`; `target_type`, `config_adjustment`; reversão por host | `agent`, `store`, `audit`, `rbac` |
| `executor.py` | `RemediationExecutor`; `hydrate_config_steps`; execução controlada | `agent`, `approvals`, `rollback`, `policy`, `rbac`, `versions` |
| `retest.py` | `RetestService`; agenda e registra o novo scan; fecha/reabre | `store`, `audit`, `models` |
| `mitigation.py` | `MitigationService`; mitigação/compensação com prazo e aceite de risco | `store`, `audit`, `rbac`, `models` |
| `governance.py` | `GovernanceService`; dashboard do tenant; SLA herdado | `store`, `audit`, `rbac`, `approvals` |
| `adapter.py` | `ScannerReader`, `load_findings`, `load_inventory`, `make_finding_updater`, `ScannerBridge` | `models`, `retest` |
| `report.py` | `collect_cycle`, `sanitize`, `to_json`, `to_csv`, `to_markdown`, `write_report` | `governance`, `models` |
| `cli.py` / `__main__.py` | interface de linha de comando | todos os serviços |

## 5. Fluxo de dados de uma remediação

1. `ScannerReader.findings(tenant)` lê documentos `kind='finding'` do banco do
   scanner em modo somente-leitura e converte via `FindingRef.from_scanner()`.
2. `load_inventory()` combina hosts cadastrados no `ori_vulnfix` (`kind='host'`)
   com alvos do scanner (`kind='target'`), ignorando CIDR.
3. `FixResolver.resolve(finding, host_doc)` procura no catálogo local a
   entrada de pacote, SO, config ou mitigação. Devolve `FixOption` + `target`
   + `confidence` + `evidence`, ou `reason` + rota de mitigação.
4. `RemediationPlanner.build_plan()` monta 5 passos por host:
   `validar_alvo → snapshot → aplicar_correcao → verificar_local →
   agendar_reteste`; atribui grupo (canário/piloto/produção), calcula
   impacto, embute rollback, valida bloqueios e calcula o digest.
5. `ApprovalService.submit()` → `approve()` grava a aprovação com o digest.
6. `RemediationExecutor.run()` revalida papel, estado, digest, expiração e
   janela; executa em dry-run ou real, host a host, na ordem dos grupos;
   verifica localmente após aplicar; em falha, faz rollback do host e trava o
   lote.
7. `RetestService.register_result()` recebe o resultado de um novo scan e
   decide: ausente = resolvido; presente = reaberto com motivo.
8. `make_finding_updater()` escreve o resultado no documento do achado do
   scanner e acrescenta evento.

## 6. Máquinas de estado

### Plano (`Plan.status`)

| Estado | Significado | Origem |
|---|---|---|
| `rascunho` | montado sem passos executáveis | planner (sem correção) |
| `aguardando_janela` | montado, fora da janela; nunca executa | planner |
| `bloqueado` | há bloqueio impeditivo | planner |
| `aguardando_aprovacao` | submetido, aguarda decisão | planner / submit |
| `aprovado` | aprovação válida registrada | approvals |
| `rejeitado` | decisão negativa com motivo | approvals |
| `executando` | reservado ao ciclo de execução | executor |
| `executado` | todos os hosts concluíram | executor |
| `parcial` | parte dos hosts concluiu | executor / re-teste |
| `falhou` | nenhum host concluiu ou falha geral | executor |
| `revertido` | rollback concluído | rollback / executor |
| `verificado` | re-teste confirmou a correção | retest |
| `cancelado` | reservado | — |

### Passo (`PlanStep.status`)

`pendente` · `executando` · `concluido` · `falhou` · `ignorado` (lote
travado) · `revertido`.

### Execução (`Execution.status`) e host

Execução: `executando` · `concluida` · `parcial` · `falhou` · `simulacao`.
Host (`host_status`): `pendente` · `em_andamento` · `concluido` · `falhou` ·
`pulado`.

### Achado (ciclo de vida no scanner)

`aberto` · `em_correcao` · `re_teste` · `aceito` · `resolvido`.
`mitigado` **não** é estado do ciclo de vida do scanner: é registrado no
campo `mitigation_status` com `mitigation_deadline`, para não fingir
resolução.

### Mitigação (`Mitigation.status`)

`proposta` · `aprovada` · `rejeitada` · `expirada` · `encerrada`.

### Verificação (`Verification.status`)

`agendado` · `confirmado` · `reaberto`.

## 7. Persistência (SQLite)

Banco local (`--db`, padrão `ori_vulnfix.db`), três tabelas:

- `docs(id, tenant_id, kind, version, data, created_at, updated_at)` — um
  documento JSON por entidade; `kind` restrito a `plan`, `approval`,
  `execution`, `verification`, `mitigation`, `host`, `fixoption`, `setting`.
- `audit(seq, ts, tenant_id, actor, role, action, subject, detail, prev_hash,
  hash)` — cadeia encadeada por SHA-256.
- `meta(key, value)` — `schema_version`.

`Store` exige `tenant_id` em toda operação: não existe consulta global
implícita. `version` é incrementado a cada escrita.

## 8. Multi-tenant, RBAC e auditoria

- **Isolamento:** `get/list/put/delete` recebem `tenant_id`; `GovernanceService`
  recusa tenant vazio; o plano é bloqueado quando os achados misturam tenants.
- **RBAC:** `viewer` (leitura) · `operator` (criar plano, executar, rollback,
  mitigação) · `approver` (aprovar plano/mitigação) · `admin` (tudo).
  Separação de funções: criador não aprova; criador não executa.
- **Auditoria:** toda transição grava ação, ator, papel, tenant, sujeito e
  detalhe. `audit --verify` recalcula a cadeia e aponta a primeira linha
  adulterada.

## 9. Contrato de integração com o scanner

Por injeção, sem import rígido:

    ScannerBridge(store,
        finding_provider,     # tenant -> list[dict]  (achados)
        finding_updater,      # (tenant, id, status, detail) -> bool
        inventory_provider,   # tenant -> list[dict]  (alvos)
        scan_runner)          # (tenant, hosts) -> {"scan_id", "findings"}

Se o pacote do scanner não estiver presente, o `ori_vulnfix` continua
funcionando com dados fornecidos por arquivo (`--findings-file`).

## 10. Pontos de extensão

| Ponto | Como estender |
|---|---|
| Nova correção | entrada em `data/fixdb/fixes.json` (pacote, SO, config ou mitigação) |
| Novo alvo gerenciável | `host-add` com `--group`, `--criticality`, `--exposure` |
| Novo adaptador real | implementar `OriAgentAdapter` sobre o ORI AGENT e injetar no executor |
| Nova fonte de inteligência | `resolver.set_intel(dict)` no formato `{cve: {kev, epss, cvss}}` |
| Novo relatório | `report.collect_cycle` + formato próprio |