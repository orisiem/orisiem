<!-- packages/ori_vulnscan/README.md -->
# ORI VULN SCANNER (pacote `ori_vulnscan`)

Modulo de busca e varredura de vulnerabilidades do ORI SIEM. 100% Python
standard library, codigo original, sem verificacoes copiadas de produto
proprietario. Cada check nasce de especificacao publica (RFC, CVE, ciclo de
vida do fabricante).

## Instalacao

Nao ha dependencias: copie o pacote ou instale localmente.

    cd packages/ori_vulnscan
    python3 -m unittest discover -s tests -t .   # testes
    python3 -m ori_vulnscan --help               # CLI

## Inicio rapido

    python3 -m ori_vulnscan --db ori.db init
    python3 -m ori_vulnscan --db ori.db tenant-add --name "Cliente A"
    python3 -m ori_vulnscan --db ori.db target-add --tenant "Cliente A" \
        --value 10.0.0.5 --authorized --authorization-ref CHG-2026-001 \
        --criticality high --exposure internet --asset-id AST-001
    python3 -m ori_vulnscan --db ori.db policy-set --tenant "Cliente A" \
        --authorized-net 10.0.0.0/24 --exclude 10.0.0.9 --port 22 --port 443 \
        --window 22:00-05:00 --weekdays 1 2 3 4 5 --tz -03:00 \
        --intensity max_hosts=32 --intensity port_rate=50
    python3 -m ori_vulnscan --db ori.db scan-run --tenant "Cliente A" \
        --policy <policy_id> --intel-dir data/intel
    python3 -m ori_vulnscan --db ori.db report --tenant "Cliente A" \
        --format md --out relatorio.md
    python3 -m ori_vulnscan --db ori.db audit --verify

## Documentacao

- [01 — Estudo comparativo](docs/01_ESTUDO_COMPARATIVO.md)
- [02 — Arquitetura](docs/02_ARQUITETURA.md)
- [03 — Decisoes de projeto](docs/03_DECISOES.md)
- [04 — Configuracao](docs/04_CONFIGURACAO.md)
- [05 — Uso e operacao](docs/05_USO.md)
- [06 — Testes](docs/06_TESTES.md)
- [07 — Seguranca da varredura](docs/07_SEGURANCA_DA_VARREDURA.md)
- [08 — Limites conhecidos](docs/08_LIMITACOES.md)

Versao atual: 1.0.0 — 2026-12-27. Ver [CHANGELOG.md](CHANGELOG.md).