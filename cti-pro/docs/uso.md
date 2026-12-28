# Uso — Módulo CTI do ORI SIEM

## Instalação
    cd cti-pro
    python install_cti_pro.py --db ori_cti.db --tenant tenant-demo
    # sem dados sintéticos:
    python install_cti_pro.py --db ori_cti.db --tenant tenant-demo --sem-seed

## Testes
    cd cti-pro
    python -m unittest discover -s tests -t . -v

## Uso programático
```python
from ori_cti_pro import Banco, Sessao, FonteServico, IndicadorServico, CorrelacaoServico

banco = Banco("ori_cti.db"); banco.aplicar_schema()
ses = Sessao(banco, "tenant-demo", "ana.silva", "analista_cti")

fonte = FonteServico(ses).criar(nome="feed-aberto", tipo="feed", confiabilidade="B")
ind = IndicadorServico(ses)
r = ind.registrar(tipo="dominio", valor="C2-Exemplo.NET",
                  source_id=fonte["id"], confianca=80, tlp="AMBER")
# r => {'acao': 'criado', 'indicador_id': 1, ...}

cor = CorrelacaoServico(ses)
cor.ingerir_evento({"event_uid": "ev-1", "dominio": "sub.c2-exemplo.net"})
alertas = cor.varrer()