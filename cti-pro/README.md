# ORI SIEM — Módulo CTI Profissional (`ori_cti_pro`)

Módulo de Inteligência de Ameaças do ORI SIEM, 100% original, escrito apenas com
biblioteca padrão do Python e SQLite. Sem rede real: toda coleta usa transporte
injetável e o transporte padrão é o `TransporteNulo` (recusa qualquer acesso).

## Conteúdo
- `sql/schema_cti_pro.sql` — esquema SQL (multi-tenant por `tenant_id`)
- `ori_cti_pro/` — módulos Python
- `examples/` — catálogo sintético, bundle de exemplo e esquema de tela
- `tests/` — suíte `unittest` com transportes e relógio falsos
- `docs/` — arquitetura, uso, decisões e testes
- `install_cti_pro.py` — instalador (cria banco, aplica esquema, semeia dados)

## Execução rápida
    python install_cti_pro.py --db ori_cti.db --tenant tenant-demo
    python -m unittest discover -s tests -t . -v
    python -m ori_cti_pro.cli --db ori_cti.db --tenant tenant-demo relatorio --formato html

## Requisitos
Python 3.10+ (somente stdlib). Nenhum nome de fornecedor ou produto de mercado
é usado nos arquivos; apenas nomes de padrões públicos abertos e da matriz
pública de táticas e técnicas de adversário.