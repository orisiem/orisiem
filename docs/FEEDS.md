# Feeds e vulnerabilidades

Parsers offline (texto → objetos) e priorização por risco de exposição.
O download fica separado (`orisiem.net.fetch_text`) e os testes rodam sem rede.

## Fontes suportadas

| Fonte | Função | Saída |
|---|---|---|
| CISA KEV (JSON) | `parse_kev` | `KevEntry` (cve, vendor, product, datas, ransomware) |
| FIRST EPSS (CSV) | `parse_epss` | `EpssEntry` (cve, score, percentile) |
| NVD 2.0 (JSON) | `parse_nvd` | `NvdEntry` (cve, cvss, severity, descrição) |
| OSV.dev (JSON) | `parse_osv` | `OsvEntry` (id, aliases, severidade, versões corrigidas) |
| MISP (JSON) | `parse_misp_attributes` | `Indicator` (kind, valor, TLP, confiança) |
| STIX 2.1 (bundle) | `parse_stix_indicators` | `Indicator` (ip, domain, url, hash) |

## Uso

```python
from orisiem.feeds import parse_kev, parse_epss, parse_nvd
from orisiem.net import fetch_text
from orisiem.vulns import VulnStore

store = VulnStore()
store.add_kev(parse_kev(fetch_text("https://www.cisa.gov/.../known_exploited_vulnerabilities.json")))
store.add_epss(parse_epss(fetch_text("https://epss.cyentia.com/epss_scores-current.csv")))
store.add_nvd(parse_nvd(fetch_text("https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-0001")))

for vuln, score in store.prioritize(asset_criticality=80, exposure=70, limit=20):
    print(vuln.cve, vuln.cvss, vuln.epss, vuln.kev, score)
```

## Priorização

`VulnStore.prioritize` usa `orisiem.risk.exposure_score`:

```
30% criticidade do ativo + 25% exposição + 20% CVSS normalizado + 25% evidência de exploração
```

O componente de exploração vale 100 quando o CVE está em KEV; senão `100 × EPSS`;
senão 0. KEV aplicável a ativo crítico sobe ao topo mesmo com CVSS/EPSS baixos.

## Mapeamento MISP → indicador

| Tipo MISP | `kind` |
|---|---|
| `ip-src`, `ip-dst`, `ip`, `ip-src\|port`, `ip-dst\|port` | `ip` |
| `domain`, `hostname`, `domain\|ip` | `domain` |
| `url`, `uri`, `link` | `url` |
| `sha256`, `sha1`, `md5`, `filename\|sha256` | `hash` |

Outros tipos são ignorados. TLP vem da tag `tlp:*` (padrão `CLEAR`); `to_ids` eleva
a confiança para 80 (senão 50). O timestamp do MISP é data de alteração — o TTL de
validade é decisão do operador.

## Mapeamento STIX 2.1 → indicador

Reconhece padrões simples `[tipo:propriedade = 'valor']`:

| Tipo STIX | `kind` |
|---|---|
| `ipv4-addr`, `ipv6-addr` | `ip` |
| `domain-name` | `domain` |
| `url` | `url` |
| `file:hashes...` | `hash` |

Objetos de outro tipo (malware, threat-actor, relationship) são ignorados.
`valid_until` e `confidence` do objeto STIX são preservados.

## Segurança e licenças

- `fetch_text` só aceita HTTPS público: recusa `http://`, host interno/loopback e
  redirecionamento.
- Respeite os termos de cada fonte (EPSS e KEV são públicos; MISP/STIX exigem
  licença e TLP da comunidade). Nunca redistribua feed sem direito.
- Indicador de uma única fonte comunitária nunca deve bloquear por si.

## Testes

```bash
python -m unittest tests.test_feeds -v
```

Todos os testes são offline: usam amostras sintéticas em texto.
