# Changelog — ORI VULN REMEDIATION

Formato baseado em Keep a Changelog. Datas em AAAA-MM-DD.

## [1.0.0] — 2026-12-27

### Parte 1 — Fundação
- Pacote Python stdlib `ori_vulnfix` (remediação assistida integrada ao ORI VULN SCANNER).
- `version.py`, `__init__.py`.
- `models.py`: domínio completo (FindingRef, FixOption, HostTarget, PlanStep,
  Plan, Approval, Execution, StepResult, Verification, Mitigation), enums de
  papel, status, severidade e ciclo de vida, SLA por severidade, `stable_digest`.
- `store.py`: SQLite documento-JSON (`docs`, `audit`, `meta`), escopo
  obrigatório por tenant, kinds restritos.
- `audit.py`: constantes de ação e `AuditLog`.
- `vault.py`: referência `env:` / `file:` com checagem de permissão; recusa
  segredo em claro.
- `rbac.py`: papéis viewer/operator/approver/admin, permissões nomeadas,
  separação de funções, `can_execute_plan`.
- Documento `docs/01_ESTUDO_REMEDIACAO.md` (estudo de remediação assistida,
  conceitos públicos, tabela comparativa e princípios).

### Parte 2 — Núcleo
- `versions.py`: normalização (pré-release, letra de patch, p-level, época, `~`,
  revisão de distro, `+build` ignorado), `is_vulnerable`, `is_fixed_after`,
  `in_ranges`.
- `policy.py`: `MaintenanceWindow` (janela semanal com fuso e virada de dia),
  `CanaryPolicy` (hosts/percent), `PlanPolicy` (lote, snapshot, aprovação,
  `parar_em_falha=True`, reboot, dry-run, piloto, max_steps), estados
  `bloqueado` e `aguardando_janela`.
- `resolver.py`: `FixResolver` (pacote, SO, config, sem patch), `FixResolution`,
  normalização da intel em três formatos, confiança, evidência, motivo, rota de
  mitigação; rejeita alvo ≤ versão instalada; nunca inventa versão.
- `planner.py`: `RemediationPlanner` e `PlannedStep(PlanStep)`; 5 passos por
  host; grupos canário → piloto → produção; janela; impacto; rollback embutido;
  bloqueios; digest; lotes.
- `data/fixdb/fixes.json`: catálogo de exemplo com 6 entradas (patch, KEV, SO,
  config TLS, config de serviço, sem patch).
- `data/fixdb/intel.example.json`: inteligência de exemplo.

### Parte 3 — Aprovação, execução, rollback e re-teste
- `approvals.py`: `ApprovalService`, `compute_plan_digest`; submit/approve/reject;
  papel exigido; separação de funções; trava por digest; TTL de 72 h; motivo
  obrigatório na rejeição; `approval_state`.
- `agent.py`: contrato `OriAgentAdapter` (reutiliza o ORI AGENT, sem duplicar
  motor) e `FakeOriAgent` em memória para testes e simulação.
- `executor.py`: `RemediationExecutor`; só plano aprovado e dentro da janela;
  dry-run por padrão; ordem canário → piloto → produção; progresso por host;
  parada automática em falha; verificação local após aplicar; rollback
  automático; `Execution`/`StepResult`; `hydrate_config_steps`.
- `rollback.py`: `RollbackService`; reversão por host só do que foi executado;
  manual e automático; nunca reverte host intocado; auditoria.
- `retest.py`: `RetestService`; agenda e registra o novo scan; ausente =
  resolvido, presente = reaberto com motivo; `Verification` com data, scan_id e
  fingerprint; nunca fecha por declaração.

### Parte 4 — Mitigação, governança, integração, relatório e CLI
- `mitigation.py`: `MitigationService`; tipos de mitigação; justificativa,
  responsável, prazo, aceite de risco com autor; aprovação com separação;
  rejeição; renovação; `expire_scan`; achado fica `mitigado` (nunca `resolvido`).
- `governance.py`: `GovernanceService`; dashboard por tenant; aprovações
  pendentes/expiradas; execuções com falha; achados sem correção; mitigações
  expiradas/expirando; verificações; SLA herdado; matriz de papéis.
- `adapter.py`: `ScannerReader` (leitura `mode=ro`), `load_findings`,
  `load_inventory`, `make_finding_updater`, `ScannerBridge` — contrato por
  injeção, sem import rígido do scanner.
- `report.py`: `collect_cycle`, `sanitize`, JSON/CSV/Markdown, `write_report`.
- `cli.py` + `__main__.py`: init, host-add, plan-build, plan-submit,
  plan-approve, plan-reject, plan-execute, plan-rollback, retest-schedule,
  retest-register, mitigation-create, mitigation-approve,
  mitigation-expire-scan, mitigation-list, gov-dashboard, report, audit.
- `config.example.json` e `README.md`.

### Parte 5 — Testes
- Suíte `unittest` sem rede: 96 testes em 7 arquivos, com `tests/fixtures.py`.
- `FakeOriAgent`, banco do scanner de fixture, SQLite temporário, sem socket e
  sem `subprocess`.

### Parte 6 — Documentação
- `docs/00_INDICE.md`, `02_ARQUITETURA.md`, `03_DECISOES.md` (15 ADRs),
  `04_CONFIGURACAO.md`, `05_USO.md`, `06_TESTES.md`, `07_LIMITACOES.md`.
- `VERSION` e `CHANGELOG.md` consolidados.

### Correções (errata da Parte 5, aplicada em `executor.py`)
- Rollback automático passou a receber a visão do plano com os status correntes
  dos passos (`plan_view["steps"] = steps`), evitando `ignorado` por "nenhum
  passo tocado".
- `hydrate_config_steps` passou a hidratar também o passo `verificar_local`
  (config_key, config_value, to_version, kind), fechando a verificação de
  configuração.

### Segurança
- Nenhum check destrutivo; nenhuma exploração; nenhum comando real no pacote.
- Segredo só por referência (`env:` / `file:` com `chmod 600`), nunca persistido.
- Trilha de auditoria encadeada por SHA-256 com verificação de integridade.
- Relatórios mascaram campos sensíveis.
- Execução real exige aprovação válida, separação de funções e janela.

### Princípios
- Dry-run por padrão.
- Aprovação humana obrigatória, com separação de funções e trava por digest.
- Nenhum achado resolvido sem re-teste.
- Falha em canário trava o lote.
- Sem patch = mitigação com prazo, nunca resolução.
- Somente biblioteca padrão; sem nomes de fabricantes no produto.