# 06 — Testes

Versão do documento: 1.0.0 — 2026-12-27

## 1. Como rodar

    cd packages/ori_vulnfix
    python3 -m unittest discover -s tests -t . -v

Por arquivo:

    python3 -m unittest tests.test_versions -v
    python3 -m unittest tests.test_resolver_planner -v
    python3 -m unittest tests.test_approvals -v
    python3 -m unittest tests.test_executor_rollback -v
    python3 -m unittest tests.test_retest -v
    python3 -m unittest tests.test_mitigation_governance -v
    python3 -m unittest tests.test_adapter_cli -v

Requisitos: Python 3.12 (stdlib). Sem rede, sem socket, sem dependência.

## 2. Contagem

**96 testes** distribuídos em 7 arquivos:

| Arquivo | Testes |
|---|---|
| `test_versions.py` | 14 |
| `test_resolver_planner.py` | 23 |
| `test_approvals.py` | 9 |
| `test_executor_rollback.py` | 13 |
| `test_retest.py` | 7 |
| `test_mitigation_governance.py` | 16 |
| `test_adapter_cli.py` | 14 |
| **Total** | **96** |

A referência anterior a "94" ficou defasada: a contagem exata dos arquivos
entregues na PARTE 5 é 96.

## 3. O que cada arquivo prova

### `test_versions.py` (14)
Ordenação numérica; zeros finais iguais; letra de patch (`1.0.1f`); `p`-level
(`8.9p1`); pré-release antes da final; `~`; época; `+build` ignorado; revisão
de distro (`7.4.33-1ubuntu1`); versão inválida; `is_vulnerable`;
`is_fixed_after`; `in_ranges` com faixas, limites `None` e intervalo malformado.

### `test_resolver_planner.py` (23)
Resolver: pacote (patch), pacote KEV com reinício, atualização de SO, config
TLS, config de serviço, sem patch → rota de mitigação, produto desconhecido →
mitigação genérica, rejeição de alvo ≤ instalada, rejeição sem versão alvo,
ordem de risco KEV > EPSS > CVSS.
Planejador: 5 passos por host e sequência; impacto de reinício; digest estável
e sensível a alteração; grupos 1 canário / 2 piloto / 7 produção e ordem;
grupos explícitos; fora da janela → `aguardando_janela`; dentro → pendente;
bloqueios (host fora do inventário, sem snapshot, reinício não permitido, host
desabilitado, tenant divergente, tenant múltiplo); achado sem correção → aviso
+ mitigação.

### `test_approvals.py` (9)
Papel exigido e auditoria de negação; separação de funções; aprovação grava
status/digest/expiração (+72 h); dupla aprovação recusada; plano alterado após
aprovação é detectado e recusado pelo executor; aprovação expirada recusada;
rejeição exige motivo; nova submissão limpa aprovações e recalcula digest;
auditoria gravada e cadeia íntegra.

### `test_executor_rollback.py` (13)
Dry-run não chama o agente e não muda host nem plano; execução real aplica
2.4.51, verifica e grava `executado`; ordem canário → piloto → produção;
falha no canário trava o lote (restantes `pulado`), rollback automático
`revertido` e plano `revertido`; falha de verificação dispara rollback
automático e marca o passo de aplicar como `revertido`; recusa sem aprovação,
com criador como executor e fora da janela; rollback manual reverte só o host
tocado; host intocado nunca é revertido (`ignorado`, zero chamadas); rollback
exige permissão; rollback de config restaura valor anterior; rollback
auditado e cadeia íntegra.

### `test_retest.py` (7)
Re-teste exige plano executado; agendar não fecha nada; achado ausente
confirma, fecha e grava `scan_id`/data; achado presente reabre com motivo
`reaberto_por_reteste` e registra fingerprint; exige `scan_id`; plano sem
achados não é confirmado; auditoria de re-teste e de reabertura + cadeia
íntegra.

### `test_mitigation_governance.py` (16)
Mitigação: justificativa e tipo obrigatórios; prazo validado (0, 999, passado);
padrão 30 dias; aprovação exige separação e papel; aprovação deixa achado
`mitigado` (nunca `resolvido`) com prazo e aceite de risco com autor;
rejeição exige motivo; `expire_scan` expira e reabre; janela de expiração;
renovação exige nova justificativa e prazo maior; auditoria.
Governança: tenant obrigatório; contagens do dashboard; RBAC e matriz de
papéis; isolamento por tenant; SLA por severidade herdado do scanner.

### `test_adapter_cli.py` (14)
Leitura somente-leitura do banco do scanner (insert falha) e banco ausente;
`FindingRef.from_scanner`; filtros de `load_findings`; inventário misto (store
+ alvos do scanner, CIDR ignorado); `make_finding_updater` aplica
`resolvido`/`aberto`, `mitigado` só anota prazo e id inexistente retorna False;
`ScannerBridge` com `scan_runner` injetado e erro sem `scan_runner`;
`hydrate_config_steps` preenche aplicar e verificar, recalcula digest e recusa
plano aprovado; execução real de plano de configuração; `sanitize` mascara
segredos; CLI ponta a ponta; relatório não contém valor de segredo.

## 4. Errata aplicada ao executor (PARTE 3 → PARTE 5)

Dois ajustes pontuais em `executor.py`, necessários para o fluxo de rollback
automático e para a verificação de configuração:

1. **Rollback automático com status correntes.** Em `RemediationExecutor.run`,
   o rollback passou a receber uma visão do plano com `steps` já atualizados
   (`plan_view["steps"] = steps`), em vez do documento original — sem isso,
   `RollbackService` via "nenhum passo tocado" e devolvia `ignorado`.
2. **Hidratação também no passo de verificação.** `hydrate_config_steps` passou
   a preencher `config_key`/`config_value`/`to_version` e a marcar
   `kind = "config"` tanto no passo `aplicar_correcao` quanto no
   `verificar_local`.

## 5. Alvos simulados

| Simulador | Uso |
|---|---|
| `tests/fixtures.py` → `finding_dict` | achado no formato do scanner |
| `host_doc` | ativo do inventário |
| `make_store` | SQLite em diretório temporário |
| `make_scanner_db` | banco do scanner com `finding`/`target` |
| `build_plan` | planejador + hidratação + gravação |
| `agent.FakeOriAgent` | pacotes, config, snapshots em memória; `fail_actions`, `verify_mismatch` |

`FakeOriAgent` registra cada chamada em `calls`, o que permite afirmar que o
dry-run não chamou o agente e que rollback de host intocado não gerou chamada.

## 6. O que NÃO é testado com rede real

- Nenhum socket TCP, UDP ou DNS é aberto.
- Nenhum comando de sistema é executado (`subprocess` não é usado).
- Nenhuma atualização de pacote real acontece: o agente é sempre o falso.
- O adaptador real do ORI AGENT não é exercitado — só o contrato e o falso.
- A leitura do scanner usa banco SQLite de fixture, não o scanner rodando.
- TLS, SNMP e banners pertencem ao `ori_vulnscan`, não a este pacote.

A variável `ORI_TEST_SECRET` é definida e removida dentro do próprio teste,
apenas para provar que o relatório não vaza o valor.

## 7. Como ampliar a suíte

1. **Nova correção:** adicione entrada ao catálogo de fixture e um caso em
   `test_resolver_planner.py` (opção, `target`, `confidence`, `rollback`).
2. **Novo bloqueio no planejador:** adicione o caso e verifique `status ==
   bloqueado` e o `tipo` em `risk.bloqueios`.
3. **Nova falha do agente:** use `fail_actions={("host", "acao")}` e verifique
   `host_status`, `aborted_reason` e `rollbacks`.
4. **Nova transição:** estenda o teste correspondente e confirme que
   `store.audit_verify()` continua verdadeiro.
5. **Novo relatório:** crie formato e um teste de `sanitize` + conteúdo.
6. **Adaptador real:** crie um duplo de `OriAgentAdapter` que registre as
   chamadas e rode a mesma suíte de execução contra ele.