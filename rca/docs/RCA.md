# ORI SIEM — Análise de Causa Raiz Automática (RCA) · v1.0.0 · 27/12/2026

Funcionalidade original do ORI SIEM. Código Python stdlib, sem dependências externas, dados 100% sintéticos.

## 1. Visão geral
A partir de um alerta ou caso, o motor reconstrói a linha do tempo correlacionada, monta o grafo de entidades e o raio de impacto (blast radius), gera hipóteses de causa raiz ranqueadas com pontuação, evidências e o que falta confirmar, sugere próximas verificações e playbook, registra tudo no caso com trilha de auditoria encadeada por hash e NUNCA executa ação destrutiva sem aprovação humana.

## 2. Estudo curto de conceitos públicos de mercado
Sem copiar código, regras ou esquemas de nenhum produto. Conceitos públicos observados:
- Correlação temporal com decaimento e coesão de janela (CNCF; Datadog Watchdog/Cortex; Splunk ITSI).
- Grafo de entidades e relações de ação/conexão (Google Security Operations — Security Graph; Microsoft Sentinel — investigation graph).
- Expansão de escopo por consultas de exploração (Sentinel; Chronicle investigation views).
- Blast radius por criticidade e proximidade (Sentinel/UEBA; Splunk impacted services).
- Change correlation (mudança recente como causa provável).
- Hipóteses de causa raiz ranqueadas com narrativa explicável (causal graph para ataques multiestágio).
- Remediação em camadas graduadas com aprovação humana (human-in-the-loop).
- Timeline de incidente ordenada pelo primeiro evento anômalo (Sentinel incident timeline; ITSI Events Timeline).

Referências conceituais:
- Google Security Operations — Security Graph: https://docs.cloud.google.com/chronicle/docs/soar/investigate/working-with-cases/explore-entities-and-alerts-investigation
- Microsoft Sentinel — investigação de incidentes: https://learn.microsoft.com/en-us/azure/sentinel/investigate-incidents
- Microsoft Sentinel — UEBA: https://learn.microsoft.com/en-us/azure/sentinel/identify-threats-with-entity-behavior-analytics
- Splunk ITSI — Investigate episodes: https://docs.splunk.com/Documentation/ITSI/latest/EA/Investigate
- Splunk ITSI — Correlation searches: https://help.splunk.com/en/splunk-it-service-intelligence/splunk-it-service-intelligence/detect-and-act-on-notable-events/4.20/event-correlation/overview-of-correlation-searches-in-itsi
- CNCF — RCA multi-sinal: https://www.cncf.io/blog/2026/08/24/automating-root-cause-analysis-at-scale-multi-signal-correlation-for-cloud-native-incident-response

## 3. Arquitetura

| Arquivo | Responsabilidade |
|---|---|
| `ori/rca/__init__.py` | Exporta `RCAEngine` e `__version__`. |
| `ori/rca/models.py` | `Entity`, `TimelineEvent`, `parse_ts`, `iso`, `PIVOT_KINDS`, `SEVERITY_WEIGHT`. |
| `ori/rca/timeline.py` | `Timeline` e `build_timeline`: janela temporal, pivôs, intervalos, coesão, truncamento. |
| `ori/rca/graph.py` | `build_graph`: nós/arestas, BFS de até `max_hops`, tiers por salto, `blast_score`. |
| `ori/rca/scoring.py` | `DEFAULT_WEIGHTS`, 7 templates de hipótese, `score_hypotheses`, `confidence_label`. |
| `ori/rca/playbooks.py` | `PLAYBOOKS` PB-01..PB-07 com passos e `approval_required`. |
| `ori/rca/actions.py` | `ACTION_CATALOG` e `ActionGate` (propose/approve/reject/execute). |
| `ori/rca/store.py` | `CaseStore`: JSON de casos/ações e auditoria hash-chain SHA-256. |
| `ori/rca/engine.py` | `RCAEngine`: orquestra e integra correlação, CTI, observabilidade e change feed. |
| `ori/rca/demo_data.py` | Caso sintético `CASE-2026-1118-007`. |
| `ori/rca/api.py` | HTTP stdlib: painel e rotas `/api/rca/*`. |
| `ori/rca/ui/rca_panel.html` | Painel do console, grafo em SVG, sem CDN e sem rede. |
| `tests/test_rca.py` | Testes unittest. |

Fluxo: `seed` (alerta) → `build_timeline` → `build_graph` → contexto (CTI, mudanças, observabilidade, baseline) → `score_hypotheses` → playbook + `next_checks` → `ActionGate.propose` → `append_audit` → `save_rca`.

## 4. Algoritmo de pontuação

score = clamp( Σ peso_i × fator_i , 0 , 1 ) × 100

| Fator | Peso | O que mede |
|---|---|---|
| `temporal` | 0,16 | coesão temporal da janela × aderência do padrão |
| `entity_overlap` | 0,14 | fração de eventos aderentes (×1,5, teto 1) |
| `cti` | 0,18 | indicador malicioso do tipo esperado na CTI |
| `change` | 0,14 | mudança recente correlacionada (1,0 com palavra-chave; 0,35 genérica) |
| `observability` | 0,12 | desvio máximo do sinal aderente |
| `mitre` | 0,12 | técnica do template observada |
| `blast` | 0,08 | raio de impacto normalizado |
| `baseline` | −0,10 | linha de base conhecida como legítima |

Faixas: ≥ 75 alta · ≥ 50 média · ≥ 25 baixa · < 25 descartada. Hipóteses abaixo de `min_score = 12` são removidas.

Coesão temporal: `exp(-(0.6 × intervalo_médio + 0.4 × distância_média_ao_alerta) / 45)`.

Blast radius: `raw = Σ criticidade(kind) × 0.55^hop` (hop > 0); `score = raw / (raw + 4)`.
Criticidade: asset 1,00 · cloud_resource 0,95 · user 0,90 · process 0,70 · domain 0,60 · ip 0,50 · file 0,50.

Templates: `credential_compromise`, `exploited_vulnerability`, `malicious_execution`, `lateral_movement`, `data_exfiltration`, `change_misconfiguration`, `availability_failure`.

## 5. Configuração

| Chave | Padrão | Uso |
|---|---|---|
| `window_before_min` | 120 | janela antes do alerta |
| `window_after_min` | 30 | janela depois do alerta |
| `max_events` | 500 | teto de eventos da timeline |
| `max_hops` | 3 | profundidade do blast radius |
| `min_score` | 12,0 | corte de hipóteses |
| `weights` | default | pesos por fator |
| `ORI_RCA_DATA_DIR` | `.ori_rca` | diretório de casos e auditoria |
| `ORI_RCA_TOKEN` | — | token exigido em `X-ORI-Token` |

## 6. Uso

```python
from ori.rca import RCAEngine
from ori.rca.store import CaseStore

engine = RCAEngine(CaseStore(".ori_rca"))
rca = engine.run(case_id, alert_event, correlated_events)
```

```bash
python -m unittest discover -s tests -v
python -m ori.rca.api --port 8787
```

Rotas: `GET /api/rca/cases`; `GET /api/rca/case/{id}`; `GET /api/rca/case/{id}/audit`; `POST /api/rca/case/{id}/actions/{pid}/approve|reject|execute`.

## 7. Integrações

```python
engine = RCAEngine(
    store,
    providers={
        "cti": lambda seed: ori_cti.lookup([e.value for e in seed.entities]),
        "observability": lambda seed: ori_obs.anomalies(window="120m"),
        "changes": lambda seed: ori_changes.recent(asset="srv-fin-02"),
        "baseline": lambda seed: ori_baseline.is_known_benign(seed),
    },
)
```

## 8. Segurança e governança
- `propose()` cria sempre `pending_approval`; o motor não tem caminho para aprovar.
- `approve()`/`reject()` rejeitam identidades reservadas (`engine`, `system`, `auto`, `rca`, `bot`, `ia`, `automation`).
- `execute()` exige status `approved` e é dry-run por padrão.
- Toda transição grava entrada na trilha hash-chain SHA-256 (`prev` + `hash`), verificável por `verify_audit`.
- Textos de tela escapados; sem credenciais; sem dados reais (IPs 198.51.100.0/24 e 203.0.113.0/24).

## 9. Testes
Cobertura: janela e ordenação da timeline; exclusão de eventos não relacionados; janela customizada; coesão 0..1; grafo e blast radius; hipóteses ordenadas; CTI aumenta pontuação; baseline benigno reduz 10 pontos; evidências e lacunas presentes; integridade e detecção de adulteração da auditoria; motor nunca executa ações; aprovação exige humano; execução exige aprovação; rejeição bloqueia execução; painel sem recursos externos.

## 10. Limitações e roadmap
1. Correlação por pivôs explícitos (usuário, ativo, IP, processo); não há inferência causal bayesiana.
2. Deduplicação de repetição simples (sem fingerprint de sequência).
3. Blast radius estático na janela, não preditivo.
4. Execução das ações é registro de intenção (dry-run) até homologação de conectores reais.
5. Pontuação determinística de propósito, sem ML.
Roadmap: inferência causal, fingerprint de sequência, blast radius preditivo por topologia, integração com CMDB.

## 11. Changelog
### 1.0.0 — 27/12/2026
- Versão inicial completa: timeline, grafo, blast radius, hipóteses ranqueadas, playbooks, ações com aprovação, auditoria hash-chain, API, painel SVG e testes.

## 12. Licença e créditos
Código original do ORI SIEM, sem código de terceiros.
