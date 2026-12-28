<!-- packages/ori_vulnscan/docs/05_USO.md -->
# 05 — Uso e operacao

## Fluxo diario

1. `scan-run --dry-run` para conferir hosts e politicas.
2. `scan-run` dentro da janela autorizada.
3. `findings-list --tier P0` para o que exige acao imediata.
4. `finding-transition --id ... --to em_correcao`.
5. Depois da correcao: `finding-transition --id ... --to re_teste`.
6. Novo `scan-run`: achado ausente em re-teste e resolvido automaticamente.
7. `report --format md --out relatorio.md` para o cliente.
8. `audit --verify` apos cada ciclo para provar integridade.

## Estados do achado

`aberto` -> `em_correcao` -> `re_teste` -> `resolvido`
Aceite de risco: qualquer estado ativo -> `aceito` (justificativa minima de
10 caracteres e obrigatoria). `resolvido` que reaparece reabre automaticamente
como `aberto` com evento `reaberto_por_regressao`.

## SLA (dias)

critico 7 | alto 15 | medio 30 | baixo 90 | informativo 180.

## Comandos

    ori_vulnscan init
    ori_vulnscan tenant-add --name NOME
    ori_vulnscan target-add --tenant T --value IP/CIDR --authorized --authorization-ref REF
    ori_vulnscan policy-set --tenant T --authorized-net CIDR [...]
    ori_vulnscan intel-load --nvd ... --kev ... --epss ... --dir data/intel
    ori_vulnscan scan-run --tenant T --policy P [--dry-run] [--force-window]
    ori_vulnscan findings-list --tenant T [--status aberto] [--tier P0]
    ori_vulnscan finding-transition --tenant T --id F --to em_correcao --actor NOME
    ori_vulnscan report --tenant T --format md --out arquivo.md
    ori_vulnscan audit --verify