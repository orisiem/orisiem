# ORI SIEM — pacote de análise (risco, timeline, hunting, enriquecimento)

Implementação original em Python stdlib, inspirada apenas em conceitos públicos de
SIEMs e XDRs de mercado. Nenhum código, regra, texto ou layout
proprietário foi copiado. Dados sintéticos, sem credenciais, sem rede.

## Estrutura
- `ori_siem/models.py` — modelo canônico mínimo (entidades, sinais, eventos, notas).
- `ori_siem/risk_engine.py` — score de risco de entidades explicável (0–100).
- `ori_siem/timeline_builder.py` — linha do tempo unificada e agrupamento em clusters.
- `ori_siem/hunt_assisted.py` — hunting assistido com DSL e executor próprios.
- `ori_siem/enrichment.py` — enriquecimento local com cache, TTL e proveniência.
- `ori_siem/viz_svg.py` — visualizações SVG originais.
- `ori_siem/pipeline.py` e `cli.py` — orquestração e linha de comando.
- `data/` — dados sintéticos. `tests/` — testes unittest. `docs/` — documentação.

## Executar
```bash
python -m unittest discover -s tests -v
python -m ori_siem.cli demo --data data --out out