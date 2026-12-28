# ORI VULN REMEDIATION (pacote `ori_vulnfix`)

Remediacao assistida integrada ao ORI VULN SCANNER (`ori_vulnscan`).
Transforma achado em correcao rastreavel: achado -> ativo -> correcao ->
plano -> aprovacao humana -> execucao controlada -> re-teste.

Somente biblioteca padrao do Python. Sem rede, sem segredo em codigo,
sem nomes de fabricantes no produto. Execucao real e delegada ao adaptador
do ORI AGENT; este pacote traz um agente falso em memoria (`FakeOriAgent`).

## Instalacao

Nao ha dependencias: copie o pacote ou instale localmente.

    cd packages/ori_vulnfix
    python3 -m ori_vulnfix --help

## Inicio rapido (fluxo completo)

    DB="--db ori.db"
    python3 -m ori_vulnfix $DB init
    python3 -m ori_vulnfix $DB host-add --tenant ten_A --actor ops --role operator \
        --host 10.0.0.5 --asset-id AST-001 --criticality high --exposure internet \
        --group producao
    python3 -m ori_vulnfix $DB plan-build --tenant ten_A --actor ops --role operator \
        --scanner-db ../ori_vulnscan/ori.db --window-start 22:00 --window-end 05:00
    python3 -m ori_vulnfix $DB plan-submit  --tenant ten_A --actor ops --role operator --plan pln_x
    python3 -m ori_vulnfix $DB plan-approve --tenant ten_A --actor apr --role approver --plan pln_x
    python3 -m ori_vulnfix $DB plan-execute --tenant ten_A --actor exec --role operator --plan pln_x        # dry-run
    python3 -m ori_vulnfix $DB plan-execute --tenant ten_A --actor exec --role operator --plan pln_x --real
    python3 -m ori_vulnfix $DB retest-schedule --tenant ten_A --actor ops --role operator --plan pln_x
    python3 -m ori_vulnfix $DB retest-register --tenant ten_A --actor ops --role operator \
        --plan pln_x --scan-id scan_123 --scanner-db ../ori_vulnscan/ori.db
    python3 -m ori_vulnfix $DB report --tenant ten_A --actor viewer --role viewer --format md
    python3 -m ori_vulnfix $DB audit --verify
    python3 -m ori_vulnfix $DB gov-dashboard --tenant ten_A --actor viewer --role viewer

**Importante:** aprovacao exige separacao de funcoes — quem cria o plano nao
aprova; quem aprova nao executa; quem cria nao executa. Use atores distintos
nos comandos (`ops`, `apr`, `exec`).

## Principios

1. Dry-run por padrao (`--real` so com aprovacao valida e dentro da janela).
2. Nenhuma execucao sem aprovacao humana registrada (trava por digest).
3. Nenhum achado fechado sem re-teste.
4. Falha em canario trava o lote; rollback automatico por host.
5. Sem patch -> mitigacao com justificativa, prazo e aceite de risco;
   achado fica 'mitigado', nunca 'resolvido'.
6. Credencial apenas por referencia (`env:` / `file:` com `chmod 600`).

## Modulos

| Modulo | Responsabilidade |
|---|---|
| `models.py` | dominio, enums, digest estavel |
| `store.py` / `audit.py` / `vault.py` / `rbac.py` | persistencia multi-tenant, auditoria encadeada, cofre, RBAC |
| `versions.py` / `resolver.py` / `planner.py` / `policy.py` | versoes, resolucao de correcao, plano, janela/canario |
| `approvals.py` / `agent.py` / `executor.py` / `rollback.py` / `retest.py` | aprovacao, adaptador, execucao, reversao, re-teste |
| `mitigation.py` / `governance.py` / `adapter.py` / `report.py` / `cli.py` | mitigacao, governanca, ponte com o scanner, relatorio, CLI |

## Documentacao completa

Ver `docs/` (a ser entregue na PARTE 6): estudo de remediacao assistida,
arquitetura, decisoes, configuracao, uso, testes e limitacoes.

Versao atual: 1.0.0 — 2026-12-27.