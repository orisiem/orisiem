ori_resiliencia_roteiro.md
# ORI SIEM — Roteiro de Teste de Resiliência e Operação
Ambiente: laboratório local + VM existente · Dados: 100% fictícios/sintéticos

- Versão do roteiro: 1.0.0
- Data-base: 28/12/2026
- Agente executor: ORI Teste de Resiliência e Operação
- Versões sob teste: v1.1.0 (base) → v1.2.0 (alvo do upgrade)
- Custo previsto: R$ 0,00

## 0. Regras invioláveis (valem para todos os cenários)

| Regra | Definição |
|---|---|
| Hosts | Apenas `host-lab-01` … `host-lab-12` |
| Rede | Apenas `10.99.0.0/16` |
| Usuários | Apenas `usuario.teste01` … `usuario.teste12` |
| Custo | R$ 0,00 — nenhum recurso pago, nenhuma cobrança |
| Nuvem | Nenhum recurso criado, nenhuma credencial de nuvem montada |
| Tráfego externo | Bloqueado. Sem internet, sem domínio público, sem e-mail/SMS reais |
| Dados | Nenhum dado real de cliente, colaborador ou produção |
| Regra de ouro | Dúvida sobre escopo = **ABORTAR** o passo e registrar `BLOQ` |

## 1. Metas globais (alvo × reprovação)

| Métrica | Alvo | Reprova se |
|---|---|---|
| RTO global (retorno ao serviço) | 60 min | > 60 min |
| RPO global (perda máxima de dados) | 15 min | > 15 min |
| Gate de healthcheck | 100% dos passos | 1 falha não prevista |

### 1.1 Alvos por cenário (base do resumo numérico)

| Cenário | RTO alvo | RPO alvo | Duração estimada |
|---|---|---|---|
| C01 Preparação e isolamento | — | — | 20 min |
| C02 Healthcheck baseline | 5 min | — | 10 min |
| C03 Snapshot pré-atualização | 10 min | 0 | 15 min |
| C04 Backup completo → restore | 60 min | 15 min | 75 min |
| C05 Incremental + PITR | 45 min | 15 min | 60 min |
| C06 Upgrade v1.1.0 → v1.2.0 | 30 min | 15 min | 45 min |
| C07 Rollback para v1.1.0 | 20 min | 15 min | 30 min |
| C08 Retenção de logs hot/cold/frozen | 15 min | 0 | 40 min |
| C09 Disco cheio | 15 min | 15 min | 45 min |
| C10 Reinício de serviço | 5 min | 5 min | 20 min |
| C11 Reinício do host | 15 min | 15 min | 25 min |
| C12 Validação final e limpeza | — | — | 30 min |
| **TOTAL** | **60 min (global)** | **15 min (global)** | **415 min (6h55)** |

## 2. Convenção de evidências
- Nome padrão: `EV-C<cenário>-<passo>.<ext>` (ex.: `EV-C04-05.txt`).
- Toda evidência guarda: data/hora UTC, host `host-lab-NN`, usuário `usuario.testeNN`, comando executado e saída.
- Evidência ausente = passo **não aprovado**.

## 3. Cenários

### C01 — Preparação e isolamento do ambiente
**Objetivo:** garantir que nada sai do lab e que nada gera cobrança.
**Pré-condições:** VM existente acessível; janela de manutenção aprovada.

| Passo | Ação | Tempo |
|---|---|---|
| 1.1 | Validar inventário: somente `host-lab-NN`, nenhum host real/terceiro | 5 min |
| 1.2 | Confirmar rede `10.99.0.0/16` e regra de bloqueio (DROP/REJECT) para qualquer destino fora dela | 5 min |
| 1.3 | Confirmar ausência de credenciais de nuvem no ambiente (`env` sem AWS/AZURE/GCP/TOKEN) e billing/telemetria desligados | 5 min |
| 1.4 | Registrar baseline: versão do ORI, CPU, RAM, disco livre, nº de índices, contagem de documentos sintéticos | 5 min |
| 1.5 | Congelar mudanças e abrir o registro de evidências | — |

**Aprovação:** 1.1–1.3 com saída negativa comprovada; baseline salvo em `EV-C01-04.json`.
**Reprovação:** qualquer host fora do padrão, qualquer rota para fora de `10.99.0.0/16`, qualquer credencial de nuvem presente.

### C02 — Healthcheck baseline
**Objetivo:** estabelecer o gate que será reutilizado em C06, C07, C10 e C11.

| Passo | Ação | Tempo |
|---|---|---|
| 2.1 | `curl -fsS http://host-lab-01:8080/health/live` → HTTP 200 | 2 min |
| 2.2 | `curl -fsS http://host-lab-01:8080/health/ready` → HTTP 200 e `status=ready` | 2 min |
| 2.3 | Verificar dependências: banco, fila de ingestão, indexador, armazenamento de objetos — todas `up` | 3 min |
| 2.4 | Medir p95 em 30 requisições sintéticas e registrar o baseline | 3 min |

**Aprovação:** todos 200; p95 ≤ 2 s; nenhuma dependência `down`.
**Reprovação:** qualquer não-200; p95 > 5 s; dependência `down`; baseline não registrado.

### C03 — Snapshot pré-atualização
**Objetivo:** garantir ponto de retorno antes de qualquer mudança de versão.

| Passo | Ação | Tempo |
|---|---|---|
| 3.1 | Pausar ingestão sintética e forçar checkpoint do banco | 5 min |
| 3.2 | Criar snapshot nomeado `ori-snap-pre-v120-<AAAAMMDD-HHMM>` | 5 min |
| 3.3 | Validar integridade: checksum, contagem de arquivos, `restore --dry-run` | 3 min |
| 3.4 | Registrar metadados (versão, tamanho, hash, tempo de criação) | 2 min |

**Aprovação:** criação ≤ 10 min (RTO alvo); checksum válido; metadados completos.
**Reprovação:** snapshot sem checksum; criação > 10 min; dry-run com erro.
**Regra:** C06 só inicia com C03 **APROVADO**.

### C04 — Backup completo → restore (RTO/RPO)
**Objetivo:** medir o pior caso real de recuperação total.

| Passo | Ação | Tempo |
|---|---|---|
| 4.1 | Executar backup completo para `local://backup-lab` | 25 min |
| 4.2 | Validar artefato: tamanho, checksum, catálogo de índices | 5 min |
| 4.3 | Restaurar em ambiente limpo (`host-lab-09`, `usuario.teste09`) | 30 min |
| 4.4 | Validar dados: contagens idênticas + amostra de 200 documentos sintéticos + todos os índices presentes | 5 min |
| 4.5 | Medir RTO (início do restore → healthcheck ready) e RPO (timestamp do último evento pré-backup × timestamp do backup) | 5 min |
| 4.6 | Teste negativo: corromper cópia do artefato e confirmar que o restore falha explicitamente, sem escrita parcial | 5 min |
| 4.7 | Consolidar evidências `EV-C04-01` … `EV-C04-07` | — |

**Aprovação:** RTO ≤ 60 min; RPO ≤ 15 min; contagens idênticas; artefato corrompido rejeitado.
**Reprovação:** RTO ou RPO acima do alvo; divergência de contagem; restore "bem-sucedido" com dado corrompido.
**Ação:** repetir 1×; se repetir, marcar `FAIL` e bloquear o go/no-go.

### C05 — Backup incremental + restore point-in-time (PITR)
**Objetivo:** comprovar a granularidade do RPO de 15 min.

| Passo | Ação | Tempo |
|---|---|---|
| 5.1 | Iniciar carga sintética contínua (`usuario.teste05`, `10.99.5.x`) com marcação de timestamps | 10 min |
| 5.2 | Executar 3 backups incrementais em intervalo de 5 min | 15 min |
| 5.3 | Restaurar em `host-lab-10` até o ponto T-10 min | 20 min |
| 5.4 | Contar eventos posteriores ao ponto e validar integridade da cadeia incremental | 10 min |
| 5.5 | Validar que incremental órfão (sem base) é rejeitado | 5 min |

**Aprovação:** perda ≤ 15 min (RPO); cadeia íntegra; incremental órfão rejeitado.
**Reprovação:** perda > 15 min; incremental aplicado sem base; restauração parcial silenciosa.

### C06 — Upgrade de versão (v1.1.0 → v1.2.0)
**Pré-condição:** C03 **APROVADO**.

| Passo | Ação | Tempo |
|---|---|---|
| 6.1 | Registrar versão atual, hashes e caminho dos artefatos locais | 5 min |
| 6.2 | Aplicar upgrade a partir do repositório local (zero download externo) | 15 min |
| 6.3 | Repetir healthcheck completo (C02) | 5 min |
| 6.4 | Validação funcional: ingerir 500 eventos sintéticos, buscar por `host-lab-03`, disparar 1 alerta sintético, conferir no painel | 15 min |
| 6.5 | Medir duração da janela de indisponibilidade | 5 min |
| 6.6 | Confirmar que a v1.1.0 permanece disponível offline para rollback | — |

**Aprovação:** janela ≤ 30 min; healthcheck 100%; 4 validações funcionais OK; nenhum erro 5xx.
**Reprovação:** janela > 30 min; erro de migração; falha funcional.
**Ação:** reprovou → executar C07 (rollback) e registrar `FAIL` no upgrade.

### C07 — Rollback para v1.1.0
**Objetivo:** provar que a volta é mais rápida que a ida.

| Passo | Ação | Tempo |
|---|---|---|
| 7.1 | Declarar rollback (gatilho: falha em C06 ou regressão simulada) | 2 min |
| 7.2 | Parar serviços e restaurar artefatos v1.1.0 | 10 min |
| 7.3 | Restaurar schema/dados do snapshot C03 se houver incompatibilidade | 10 min |
| 7.4 | Healthcheck + repetir validação funcional 6.4 | 10 min |
| 7.5 | Medir RTO de rollback (início do rollback → ready) | 3 min |

**Aprovação:** RTO ≤ 20 min; healthcheck 100%; 4 validações OK; perda ≤ RPO.
**Reprovação:** RTO > 20 min; perda acima do RPO; serviço parcialmente funcional.

### C08 — Retenção de logs (hot / cold / frozen)
**Objetivo:** comprovar política de ciclo de vida e consulta em camada fria.

| Passo | Ação | Tempo |
|---|---|---|
| 8.1 | Gerar 15 índices diários sintéticos (~1 GB no total) | 15 min |
| 8.2 | Validar política: hot 0–2 dias, cold 3–14 dias, frozen > 14 dias (índices com data retroativa ou relógio adiantado) | 10 min |
| 8.3 | Validar transição hot→cold e cold→frozen preservando busca | 5 min |
| 8.4 | Consultar índice em frozen e medir tempo de resposta | 5 min |
| 8.5 | Validar expurgo do que excedeu a retenção | 5 min |
| 8.6 | Conferir uso de disco por camada contra a expectativa | 5 min |

**Aprovação:** todas as transições no prazo; busca em frozen ≤ 10 s; expurgo remove só o expirado; 100% dos logs são sintéticos.
**Reprovação:** log retido além do prazo; índice frozen ilegível; expurgo apagando dado dentro da retenção; qualquer log real presente.

### C09 — Disco cheio e recuperação
**Pré-condição:** usar **apenas** o volume dedicado `ori-data-lab` (20 GB) — nunca o disco do sistema.

| Passo | Ação | Tempo |
|---|---|---|
| 9.1 | Encher o volume até 100% com arquivo sintético (`fallocate`/`dd`), monitorando a cada 1 min | 10 min |
| 9.2 | Observar: escrita bloqueada, alerta de capacidade disparado, nenhuma corrupção de índice | 10 min |
| 9.3 | Verificar ingestão: pausa com buffer ou descarte explícito conforme política — nunca corrupção silenciosa | 10 min |
| 9.4 | Liberar espaço e confirmar retomada automática | 10 min |
| 9.5 | Medir tempo de recuperação e revalidar contagens | 5 min |

**Aprovação:** RTO ≤ 15 min após liberar espaço; alerta emitido; nenhum índice corrompido; perda ≤ RPO.
**Reprovação:** corrupção de índice; serviço não retoma sozinho; alerta não disparado; perda acima do RPO.

### C10 — Reinício de serviço (crash não planejado)
**Objetivo:** provar restart automático, reconexão e idempotência.

| Passo | Ação | Tempo |
|---|---|---|
| 10.1 | `kill -9` no processo/contêiner de ingestão em `host-lab-01` | 2 min |
| 10.2 | Medir tempo até restart automático e reconexão da fila | 5 min |
| 10.3 | Reenviar 100 eventos sintéticos duplicados e confirmar ausência de duplicidade e de perda | 8 min |
| 10.4 | Confirmar healthcheck e alerta de indisponibilidade | 5 min |

**Aprovação:** RTO ≤ 5 min; zero duplicidade; zero perda; alerta emitido.
**Reprovação:** serviço não volta sozinho; duplicidade na busca; evento perdido.

### C11 — Reinício do host / queda simulada
**Objetivo:** validar religada ordenada da stack.

| Passo | Ação | Tempo |
|---|---|---|
| 11.1 | Reboot controlado de `host-lab-01` | 5 min |
| 11.2 | Confirmar subida automática na ordem: banco → indexador → API → ingestão | 5 min |
| 11.3 | Revalidar integridade: índices, fila, contagens, healthcheck | 10 min |
| 11.4 | Medir RTO do host | 5 min |

**Aprovação:** RTO ≤ 15 min; ordem de dependências respeitada; healthcheck 100%.
**Reprovação:** serviço não sobe; ordem invertida gerando erro; dado inconsistente após reboot.

### C12 — Validação final, evidências e limpeza

| Passo | Ação | Tempo |
|---|---|---|
| 12.1 | Consolidar tempos medidos × alvos (tabela de desvio) | 8 min |
| 12.2 | Listar desvios e ações corretivas | 7 min |
| 12.3 | Remover dados sintéticos, volumes de teste e snapshots temporários | 10 min |
| 12.4 | Confirmar zero cobrança, zero recurso em nuvem, zero tráfego externo | 3 min |
| 12.5 | Emitir parecer go/no-go assinado por `usuario.teste01` e revisado por `usuario.teste12` | 2 min |

**Aprovação:** 100% das evidências anexadas; limpeza confirmada; parecer emitido.
**Reprovação:** evidência faltante; resíduo de teste deixado no ambiente.

## 4. Critério global de aprovação da bateria
- 12 cenários executados, 60 passos com evidência.
- Nenhum `FAIL` em passo marcado como gate (C03, C04, C06, C07, C09, C10, C11).
- RTO global ≤ 60 min e RPO global ≤ 15 min em **todos** os cenários que os medem.
- Zero custo, zero recurso em nuvem, zero tráfego externo comprovados em C12.

## 5. Critérios de parada imediata (stop-the-line)
1. Qualquer indício de dado real no ambiente.
2. Qualquer conexão bem-sucedida para fora de `10.99.0.0/16`.
3. Qualquer cobrança, trial ou recurso criado em nuvem.
4. Corrupção de índice/banco não prevista no cenário.
5. Falta de snapshot válido (C03) antes de qualquer mutação de versão.

## 6. Premissas técnicas (ajustar ao stack real, sem mudar os alvos)
- Stack assumida: contêineres via `docker compose` + `systemd` na VM + armazenamento de objetos local (tipo MinIO).
- Endpoints de health em `:8080/health/live` e `:8080/health/ready`.
- Política de retenção assumida: hot 0–2 d, cold 3–14 d, frozen > 14 d.
- Volume de teste `ori-data-lab` de 20 GB dedicado, separado do disco do sistema.
- Se alguma premissa não valer, o cenário é reexecutado com o parâmetro real e a premissa é registrada como desvio.