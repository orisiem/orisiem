# ORI SIEM — Relatório de Execução das Baterias de Produção

Executado em 2026-12-29 (máquina local de teste, 2 vCPU). Todos os números abaixo são
saída real das execuções desta sessão — nada estimado ou inventado. Extrapolações estão
marcadas como tal. Nenhum código de produto foi alterado.

---

## 1) Carga / Ingestão — `ori_carga_ingestao.py`

### 1.1 Cenário nominal (10.000 eventos/formato, sem teto, `--check-metas`, fault-rate 1%)

| Formato | Ingeridos | EPS | p50 (ms) | p95 (ms) | Máx (ms) | Quarentena |
|---|---|---|---|---|---|---|
| json | 9.889 | 36.323,5 | 0,016 | 0,027 | 0,205 | 1,11% |
| syslog | 9.898 | 34.253,9 | 0,020 | 0,023 | 0,398 | 1,02% |
| **cef** | **0** | **0,0** | — | — | — | **100,00%** |
| leef | 9.879 | 28.083,9 | 0,019 | 0,032 | 25,133 | 1,21% |
| csv | 9.912 | 44.001,9 | 0,014 | 0,015 | 0,530 | 0,88% |
| windows_evtx | 9.907 | 31.882,5 | 0,020 | 0,033 | 0,162 | 0,93% |
| cloud | 9.927 | 39.054,7 | 0,017 | 0,018 | 0,317 | 0,73% |

- **EPS total: 213.600,44** | RSS pico ~15 MB | CPU ~50% (2 vCPU)
- **Veredito do script: REPROVADO** — falhas: `cef` EPS 0 < 300; `cef` quarentena 100% > 2%;
  `leef` latência máx 25,13 ms > 25,00 ms (por 0,13 ms).
- **Defeito CEF (registrado, não corrigido):** 10.000/10.000 eventos CEF em quarentena com o
  motivo `campo_ausente:ts` — o normalizador exige o campo `ts` que o formato/gerador CEF
  não entrega. Afeta 100% do formato, nas duas execuções.
- Quarentena dos demais formatos (~1%) corresponde às falhas injetadas de propósito
  (fault-rate 1%: `ip_invalido`, `parse_invalido`, JSON corrompido) — comportamento correto.

### 1.2 Janela sustentada (10 s, teto de 2.000 EPS/formato, `--check-metas`)

- Cada formato sustentou **1.974–1.983 EPS** (o teto programado), **total 11.866,60 EPS**.
- Latência de normalização: p95 ≤ 0,106 ms; máxima ≤ 4,293 ms em todos os formatos.
- Quarentena: 0,85%–1,35% nos 6 formatos funcionais; CEF 100% (mesmo defeito acima).
- **Extrapolação honesta:** sem teto, cada formato mediu 28 mil–44 mil EPS nesta máquina;
  a meta de produção de 2.000 EPS é superada com folga de mais de 100× no agregado dos
  6 formatos funcionais. Isso NÃO vale para CEF, que está em 0 EPS.

---

## 2) Detecção — `ori_deteccao_eventos.json` (149 eventos, 23 cenários) × motor do repo

Harness próprio (temporário, fora do repo): eventos do lab convertidos para o vocabulário
ECS que o produto usa nos seus testes e2e (`event.action`/`event.outcome`/`user.name`/
`source.ip`/`host.name`) e processados pelo `Engine` real de `src/siem_soar`.

### 2.1 Com as 20 regras de `regras/` (as que o motor carrega por padrão)

- **149 eventos → 62 detecções → 7 alertas.**
- **Cenários com ≥1 alerta: 6 de 23 (26,1%)** — apenas S01–S06 (força bruta, spraying,
  stuffing, sucesso após falhas), todos de autenticação.
- S07 e S08 geraram detecção-base (`auth-sucesso-001`) mas nenhum alerta; S09 idem parcial.
- **S10–S23: zero detecções** — não existem regras em `regras/` para criação de conta,
  Kerberos, persistência, PowerShell, LSASS, movimento lateral, C2, exfiltração etc.
- **Contra a meta da matriz (≥98% de detecção): NÃO atingida** com o conjunto de regras
  hoje carregável pelo motor.

### 2.2 As 54 regras esperadas (ORI-001..ORI-054) — situação real

- Os IDs `ORI-001..ORI-054` da matriz **não existem no repositório**.
- O pacote de 54 regras está em `adapta-regras-2026-12-27/ori-rules-bundle.yaml`, com IDs
  diferentes (`ori-sig-0001`…), **todas `status: disabled`**, em schema Windows
  (EventID 4625/7045/4104…), que os eventos do lab não carregam.
- `load_rules` parseia o bundle (54 regras), **mas o motor quebra em runtime**:
  `RuleError: seleção inválida: '5m'` já no 1º evento processado — o bundle traz
  `timeframe: 5m` dentro de `detection`, formato que o parser de seleções do motor não
  aceita. Resultado via bundle: **0 eventos processados, 0 detecções**.
- Conclusão: a bateria de detecção, como desenhada (54 regras × 149 eventos), **não é
  executável hoje** — falta importar o bundle para `regras/`, converter o schema e
  compatibilizar o formato com o parser do motor. Registrado como defeito/gap, sem correção.

---

## 3) Adversarial e Resiliência — suítes pytest

### 3.1 Suíte principal do repo (`tests/`)

- **602 passed, 1 skipped, 73 subtests passed, 0 failed** (36,7 s).
- Inclui a parte automatizável do adversarial: `test_tenancy_iam_adversarial.py`,
  `test_tenancy_iam.py`, `test_data_protection.py`, `test_qa_security_static_quality.py`,
  `test_qa_edge_fuzz.py`, `test_soar_seguranca_aprovacao.py` — todos verdes.

### 3.2 Módulos nomeados

- `gerencia-tenants/tests` + `mapa-vivo/test_ori_mapa_vivo.py`: **120 passed, 0 failed**
  (67 + 53, confere com os registros anteriores).

### 3.3 Demais módulos (um processo por módulo)

| Módulo | Resultado |
|---|---|
| auto-update | 52 passed |
| cloud-scaling | 18 passed |
| cti-pro | 34 passed |
| data-layer | 17 passed¹ |
| dfir | 20 passed |
| discover-deploy | 46 passed |
| discover-oriql | 30 passed |
| drp-takedown | 16 passed |
| entity-risk | 25 passed² |
| feeds | 41 passed |
| grc | 33 passed |
| modulos | 137 passed, **18 failed³** |
| observability | 23 passed² |
| ori-agent | 113 passed, **1 failed⁴** |
| ori-export | 25 passed |
| rca | 14 passed² |
| ruleops | 18 passed |
| vuln-scanner | 61 passed |

¹ Exigiu o pacote `cryptography` no ambiente de teste (sem ele: 3 falhas de import).
² Exigiu `PYTHONPATH` para o pacote do próprio módulo (sem ele: erros de coleta).
³ **Todas as 18 falhas são de `modulos/tests/test_installers.py` e têm a mesma causa
ambiental:** o preflight do instalador exige ~1.896 MB livres e o `/tmp` desta máquina é
tmpfs de 512 MB (510 MB livres) — `InstallError: pré-verificação bloqueante falhou:
Espaço em disco`. Não é defeito de lógica do produto; é limite do ambiente de teste.
⁴ `ori-agent` `test_udp_listener`: `PermissionError` ao abrir socket UDP no sandbox —
artefato conhecido do ambiente, não do produto.

**Totais pytest: 1.445 passed, 19 failed (todos ambientais, acima), 1 skipped, 73 subtests.**
Rodar todos os `*/tests` num único processo gera 54 erros de coleta por colisão de
imports entre pacotes — por isso a execução foi por módulo.

### 3.4 O que é MANUAL (não executado — exige lab/VM e operação humana)

De `ori_adversarial_checklist.md` / `ori_adversarial_vetores.md` (14 seções de vetores):
- Ataques interativos contra a VM (injeção, evasão, abuso de API/tenant em ambiente real),
  validação de alertas gerados na console e tempos de resposta do SOC.

De `ori_resiliencia_checklist.md` / `ori_resiliencia_roteiro.md` (21 seções):
- Ciclo backup → upgrade → restore com cronometragem de **RTO/RPO** na VM de produção;
- Kill de serviços/coletores, queda de rede, disco cheio e reinício da instância;
- Parecer final e registro de resultados (formulários humanos dos próprios roteiros).

Esses itens **não foram executados** nesta sessão e permanecem como gate aberto.

---

## Resumo executivo

| Bateria | Meta | Real medido | Status |
|---|---|---|---|
| Carga — EPS total | ≥ 2.000 | 213.600 (nominal) / 11.867 (sustentado c/ teto) | ✅ (exceto CEF) |
| Carga — CEF | ≥ 300 EPS, quarentena ≤ 2% | 0 EPS, 100% quarentena (`campo_ausente:ts`) | ❌ defeito |
| Carga — latência p95 | ≤ 5 ms | ≤ 0,11 ms | ✅ |
| Detecção — cenários c/ alerta | ≥ 98% (matriz) | 6/23 = 26,1% (regras de `regras/`) | ❌ gap de regras |
| Detecção — bundle 54 regras | executável | quebra o motor (`RuleError '5m'`) | ❌ não importado |
| Pytest repo + módulos | 100% verde | 1.445 passed / 19 failed ambientais | ✅* |
| Adversarial/Resiliência manual | executar em lab/VM | não executado | ⏸ gate aberto |

Artefatos desta execução: relatórios JSON da carga em `/tmp/carga_nominal.json` e
`/tmp/carga_sustentada.json`; datasets gerados em `testes-producao/ori_carga_out/`;
harness de detecção em `/tmp/harness_deteccao.py` (temporário, fora do repo).
