# ORI FEEDS — Catálogo curado e conectores leves de CTI

**Versão:** 1.0.0 · **Data:** 27/12/2026 · **Projeto:** ORI SIEM
**Pacote:** `ori_feeds` · **Dependências:** apenas Python 3.10+ stdlib

---

## 1. Objetivo

Fornecer ao ORI SIEM uma camada de ingestão de inteligência de ameaças que:

- mantém um **catálogo curado** de fontes públicas e confiáveis (Brasil e mundo);
- coleta **de forma incremental** (ETag, If-Modified-Since, janela delta, cursor TAXII);
- guarda **apenas indicadores vivos** — expiração automática por TTL, sem histórico infinito;
- **governa o disco**: orçamento total (padrão 500 MB), teto por feed e poda por valor;
- integra-se ao **módulo CTI existente** com o **mesmo modelo de indicador**, sem duplicar tabelas;
- registra **proveniência e licença** de cada fonte, respeitando os termos de uso.

---

## 2. Arquitetura


<!-- Documento parcial: trechos recuperados dos blocos do chat; texto completo na rodada de documentação final. -->

```bash
python -m ori_feeds list                 # catálogo completo
python -m ori_feeds sync                 # coleta incremental dos feeds habilitados
python -m ori_feeds sync cisa_kev nvd_cve
python -m ori_feeds sync --dry-run       # valida sem gravar
python -m ori_feeds sync --force         # ignora ETag/If-Modified-Since
python -m ori_feeds usage                # uso de disco por feed
python -m ori_feeds prune --budget-mb 300
python -m ori_feeds expire               # só TTL
python -m ori_feeds lookup 45.155.205.233
python -m ori_feeds export --feed cisa_kev --format csv
python -m ori_feeds allowlist add '*.gov.br'
python -m ori_feeds sources              # atribuição/licença registrada
python -m ori_feeds validate             # confere URLs (online)
python -m ori_feeds selftest             # executa os testes
```

```python
from ori_feeds import store, sync
from ori_feeds.config import Config

conn = store.connect("ori_cti.db")
store.ensure_schema(conn)
cfg = Config.load()
report = sync.sync_feeds(conn, cfg)
print(report.inserted, report.updated, report.governance.after_bytes)
```

```sql
SELECT feed_id, confidence, severity, of_source, of_license, of_tags
FROM cti_indicators
WHERE itype = 'ip' AND value = :ip AND feed_id IS NOT NULL
ORDER BY confidence DESC;
```

```bash
python -m unittest discover -s tests -v
```
