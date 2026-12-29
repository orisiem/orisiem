<!-- ori_carga_metas_roteiro.md -->
# ORI Teste de Carga e Ingestão — Metas Numéricas e Roteiro

**Agente:** ORI Teste de Carga e Ingestão
**Alvo:** ORI SIEM em ambiente local/lab e na VM existente (2 vCPU, 2 GiB RAM)
**Restrições absolutas:** sem cobrança, sem recursos em nuvem, sem tráfego real externo.
**Dados:** 100% sintéticos — IPs `10.99.0.0/16`, usuários `usuario.testeNN`, hosts `host-lab-NN`, domínios `*.exemplo-teste.local`.

---

## 1. Escopo do teste

| Item | Definição |
|---|---|
| Formatos cobertos | 7 (JSON, syslog, CEF, LEEF, CSV, Windows EVTX-like JSON, nuvem JSON) |
| Cenários | 3 por formato: leve (1.000 ev.), nominal (10.000 ev.), sustentado (300 s) |
| Testes transversais | 4: teto de RAM, teto de CPU, taxa de quarentena, integridade de destino |
| Total de testes | 21 + 4 = **25** |
| Destino da carga | arquivo local (`ori_canonico_*.jsonl`) ou loopback `127.0.0.1` |
| Defeitos injetados | 1% (`--fault-rate 0.01`) para validar a rota de quarentena |

---

## 2. Tabela de metas numéricas

### 2.1 Throughput (EPS sustentado)

| Formato | EPS alvo | Janela de medição | Tolerância |
|---|---|---|---|
| JSON | 400 | 300 s contínuos | -5% |
| syslog (RFC5424) | 400 | 300 s contínuos | -5% |
| CEF | 300 | 300 s contínuos | -5% |
| LEEF 2.0 | 300 | 300 s contínuos | -5% |
| CSV | 300 | 300 s contínuos | -5% |
| Windows EVTX-like JSON | 150 | 300 s contínuos | -5% |
| Nuvem JSON | 150 | 300 s contínuos | -5% |
| **Total agregado** | **2.000** | 300 s contínuos | -5% |

### 2.2 Latência de normalização (por evento, medida localmente)

| Métrica | Meta | Limite de reprovação |
|---|---|---|
| p50 | ≤ 1,5 ms | > 3,0 ms |
| p95 | ≤ 5,0 ms | > 5,0 ms |
| máximo absoluto | ≤ 25,0 ms | > 25,0 ms |

### 2.3 Quarentena

| Métrica | Meta | Reprovação |
|---|---|---|
| Taxa de quarentena | ≤ 2,0% dos eventos tentados | > 2,0% |
| Quarentena por falha de parse | ≤ 1,0% | > 1,0% |
| Quarentena por IP fora do lab | ≤ 1,0% | > 1,0% |
| Eventos perdidos no destino | 0 | ≥ 1 |

### 2.4 Recursos da VM (2 vCPU, 2 GiB RAM)

| Recurso | Meta | Reprovação |
|---|---|---|
| RSS pico do processo | ≤ 1.024 MB | > 1.024 MB |
| RSS médio | ≤ 768 MB | > 768 MB |
| CPU (2 vCPU) | ≤ 70% | > 70% |
| CPU (1 núcleo) | ≤ 140% | > 140% |
| Swap usado durante o teste | 0 MB | > 64 MB |
| Duração total da bateria completa | ≤ 90 min | > 120 min |

### 2.5 Critérios de aprovação / reprovação

**APROVADO** quando TODOS os itens forem verdadeiros:
1. EPS total ≥ 2.000 e cada formato ≥ sua meta individual.
2. p95 ≤ 5,0 ms e máximo ≤ 25,0 ms em todos os formatos.
3. Quarentena ≤ 2,0% em todos os formatos.
4. RSS pico ≤ 1.024 MB e CPU ≤ 70% de 2 vCPU.
5. Zero eventos perdidos no destino.
6. Nenhum acesso externo registrado (rede em loopback/arquivo).

**REPROVADO** se qualquer item acima falhar — registrar formato, métrica, valor medido, valor da meta e horário.

**APROVADO COM RESSALVA** (não bloqueia, exige registro): EPS entre 95% e 100% da meta, ou p95 entre 4,0 e 5,0 ms.

---

## 3. Roteiro de execução — passo a passo (somente local/lab)

1. **Preparar diretório de trabalho**
   `mkdir -p ~/ori_carga_out && cd ~/ori_carga_out`
   Copiar para a pasta os arquivos `ori_carga_ingestao.py` e este roteiro.

2. **Confirmar que o ambiente é local/lab**
   `hostname` e `ip -brief addr` — confirmar que só há interfaces locais/lab; anotar o nome do host no relatório.

3. **Verificar recursos da VM (2 vCPU / 2 GiB)**
   `nproc` (esperado: 2) e `free -m` (esperado: ~2.048 MB total, swap ≥ 0).
   Se `nproc` ≠ 2, registrar a diferença no relatório antes de continuar.

4. **Verificar Python**
   `python3 --version` (esperado: 3.9+). `psutil` é opcional; sem ele o script usa `/proc` e `resource`.

5. **Validar que o coletor do ORI está local (se aplicável)**
   Se o ORI expõe endpoint local, confirmar que o endereço é `127.0.0.1` ou `localhost`.
   Nunca informar IP público, domínio externo ou endpoint de nuvem.

6. **Teste de fumaça — 200 eventos por formato**
   `python3 ori_carga_ingestao.py --events 200 --formats all --outdir ./smoke`
   Conferir que os 7 formatos aparecem na saída e que a quarentena fica ≤ 2%.

7. **Inspecionar amostras geradas**
   `head -n 2 ./smoke/dataset_json.jsonl ./smoke/dataset_syslog.log ./smoke/dataset_cef.cef ./smoke/dataset_leef.leef ./smoke/dataset_csv.csv ./smoke/dataset_windows_evtx.jsonl ./smoke/dataset_cloud.jsonl`
   Confirmar visualmente: só `10.99.x.x`, `host-lab-NN`, `usuario.testeNN`, `*.exemplo-teste.local`.

8. **Cenário leve — 1.000 eventos por formato**
   `python3 ori_carga_ingestao.py --events 1000 --formats all --outdir ./leve --json-report ./leve/relatorio.json`
   Anotar EPS, p95 e RSS de cada formato.

9. **Cenário nominal — 10.000 eventos por formato**
   `python3 ori_carga_ingestao.py --events 10000 --formats all --outdir ./nominal --json-report ./nominal/relatorio.json`

10. **Cenário sustentado — 300 s por formato**
    `python3 ori_carga_ingestao.py --events 5000 --duration 300 --formats json --outdir ./sustentado`
    Repetir o comando trocando `--formats` por cada um dos outros 6 formatos.
    (Se o tempo total passar de 90 min, rodar em lotes e somar no relatório final.)

11. **Medição de recursos durante o cenário sustentado (terminal separado)**
    `while true; do ps -o rss=,pcpu= -p $(pgrep -f ori_carga_ingestao.py) >> ./recursos.log; sleep 5; done`
    Interromper com Ctrl+C ao fim do passo 10. Calcular RSS pico/médio e CPU média.

12. **Conferir integridade do destino**
    `wc -l ./sustentado/ori_canonico_*.jsonl` — comparar com o total de eventos ingeridos informado no relatório (diferença deve ser 0).

13. **Rodar a avaliação automática contra as metas**
    `python3 ori_carga_ingestao.py --events 10000 --duration 300 --formats all --check-metas --outdir ./final --json-report ./final/relatorio_final.json`
    Código de saída 0 = APROVADO; 1 = REPROVADO.

14. **Consolidar o relatório final**
    Reunir os JSON de `leve`, `nominal`, `sustentado` e `final` em um único documento com: EPS por formato, EPS total, p50/p95/máx, quarentena por motivo, RSS pico/médio, CPU (1 núcleo e 2 vCPU), veredito e lista de falhas.

15. **Registrar evidências e encerrar**
    Salvar `relatorio_final.json`, `recursos.log` e a saída do terminal. Confirmar no encerramento: nenhum recurso em nuvem criado, nenhum tráfego externo enviado, nenhum custo gerado.

---

## 4. Proibições do teste

- Não apontar `--syslog-udp` ou qualquer sink para endereço fora de `127.0.0.1` / `localhost` / `::1`.
- Não usar dados reais de clientes, IPs públicos, domínios reais ou credenciais.
- Não criar instâncias, buckets, filas ou qualquer recurso em nuvem.
- Não gerar carga contra alvos externos, mesmo de teste.
- Não elevar `--fault-rate` acima de 5% (distorce a medição de quarentena).

---

## 5. O que é necessário para executar

1. Host local ou acesso à VM (2 vCPU, 2 GiB) com Python 3.9+.
2. Confirmação de que o ORI SIEM (coletor/ingestão) está instalado e ouvindo em loopback, com porta e formato de entrada informados.
3. Esquema canônico do ORI (nomes exatos dos campos) para ajustar `_canon`/`_validate`, se divergente.
4. Janela de execução de ~90 minutos sem outros processos concorrentes na VM.
5. Autorização explícita para rodar a bateria completa na VM existente.