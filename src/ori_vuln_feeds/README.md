# ori_vuln_feeds — vulnerabilidades (mock/fixture, sem rede)

Pacote do ORI SIEM que normaliza feeds públicos de vulnerabilidade num
registro único e pontua o risco. **Nenhuma rede, nenhuma chave, nenhum
custo**: os conectores são mock/fixture (payload em memória, fixture
sintética embutida ou arquivo local). Feed remoto real, se um dia
existir, entra por conector próprio com credencial em cofre.

## Fontes e formatos aceitos

| Fonte | Parser / conector mock | Formato |
|---|---|---|
| CVE/NVD | `parse_nvd` / `MockNvdConnector` | NVD API 2.0 `{"vulnerabilities":[{"cve":{...}}]}` (CVSS, CWE, CPE) |
| CISA KEV | `parse_cisa_kev` / `MockCisaKevConnector` | catálogo KEV (`cveID`, `dateAdded`, `dueDate`, ransomware) |
| EPSS (FIRST) | `parse_epss` / `MockEpssConnector` | JSON `{"data":[{cve,epss,percentile,date}]}` ou CSV diário com comentários `#model_version...` |
| OSV | `parse_osv` / `MockOsvConnector` | objeto, lista ou `{"vulns":[...]}` (pacotes, faixas, correções; score calculado do vetor CVSS v3) |
| GitHub Advisory | `parse_github_advisory` / `MockGitHubAdvisoryConnector` | REST (`ghsa_id`, `cve_id`, `cvss`, `vulnerabilities`) e GraphQL (`identifiers[]` CVE/GHSA) |

Item inválido vai para quarentena (`ParseResult.rejected/errors`), sem
derrubar a ingestão; `strict=True` levanta na hora. Subcampo malformado
(ex.: `affected: ["x"]`, `cvss: "9.8"`) é ignorado, não derruba o parse.
Limites de tamanho (10 MiB) e quantidade (100 mil) por payload.
`from_file` recusa URL. Score NaN/inf (EPSS/CVSS) é rejeitado no parse e
saneado no score (vale como ausente + `data_gaps`, nunca máximo).
Campos-lista aceitos como string (`sources: "nvd"`) são um item só.

## Uso

```python
import sys; sys.path.insert(0, "src")
from ori_vuln_feeds import load_demo_store, ExposureContext

store = load_demo_store()          # 5 fixtures sintéticas fundidas, sem rede
for record, risk in store.ranked(ExposureContext("internet", "critical")):
    print(record.canonical_id, risk.score, risk.priority, risk.reasons)
```

Com payload próprio (ex.: arquivo baixado pelo operador):

```python
from ori_vuln_feeds import MockNvdConnector, VulnerabilityStore
store = VulnerabilityStore()
store.ingest(MockNvdConnector.from_file("nvd.json").fetch())
```

A `VulnerabilityStore` funde o mesmo CVE vindo de fontes diferentes
(resolvendo aliases GHSA ↔ CVE), inclusive o caso-ponte em que um
registro novo liga dois existentes. `export_json()`/`import_json()`
fazem round-trip preservando fontes, aliases, KEV, EPSS e CVSS
(`import_json` devolve `(novos, fundidos, rejeitados)`).

## Score de risco (0–100, explicável)

| Componente | Teto | Regra |
|---|---|---|
| CVSS | 35 | `score/10 × 35`; só rótulo de severidade → estimativa sinalizada em `data_gaps` |
| EPSS | 30 | probabilidade × 25 + percentil × 5 |
| CISA KEV | 25 | consta no KEV 15 + ransomware conhecido 5 + urgência de prazo (vencido/≤7d: 5; ≤30d: 2,5) |
| Exposição | 10 | internet 7 / interno 3,5 / isolado 0 + criticidade do ativo (low 0 … critical 3) |

Dado ausente vale 0 e aparece em `data_gaps` — nada é inventado.
Bandas: ≥85 `critical`/P1, ≥65 `high`/P2, ≥45 `medium`/P3, ≥25
`low`/P4, senão `informational`/P5, com SLA sugerido em dias
(encurtado pelo prazo KEV; vencido → 1 dia).

## Testes

```bash
python3 -m unittest tests.test_vuln_feeds tests.test_qa_cti_feeds_vuln_quality -v
```

Fixtures são fictícias (produto "exemplo-web", domínios `.invalid`),
só com a forma dos payloads públicos. Código original, somente
biblioteca padrão. Licença proposta Apache-2.0.
