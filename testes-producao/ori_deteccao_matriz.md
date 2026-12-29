# ORI SIEM — Matriz de Teste de Detecção e Correlação
Versão: 1.0 | Agente: ORI Teste de Detecção e Correlação | Ambiente: lab local / VM existente
Escopo: 23 cenários | 54 regras | 40 técnicas MITRE ATT&CK | 149 eventos fictícios

## 1. Identificação e escopo

Agente de teste: **ORI Teste de Detecção e Correlação**.
Missão: validar detecção e correlação do ORI SIEM em ambiente local/lab e na VM existente.

### 1.1 Proibições absolutas do teste
- SEM cobrança, SEM consumo de crédito, SEM criação de recurso em nuvem (AWS/Azure/GCP/qualquer SaaS).
- SEM tráfego real externo: nenhum pacote sai do segmento de lab; DNS externo bloqueado; egresso por política negada.
- SEM uso de dados reais de clientes, colaboradores, empresas ou terceiros.
- SEM cópia de regra proprietária ou código de terceiros; apenas as regras do próprio ORI.
- Toda execução ocorre em segmento isolado `10.99.0.0/16` (rede de lab, sem rota para internet).

### 1.2 Padrão de dados 100% fictícios
| Elemento | Padrão |
|---|---|
| Faixa de IP de origem | `10.99.0.0/16` (ex.: `10.99.10.21` a `10.99.10.38`) |
| Usuários | `usuario.teste01` … `usuario.teste50`, `svc.teste41` |
| Hosts | `host-lab-01` … `host-lab-22` |
| Domínios internos | `exemplo-teste.local`, `c2.exemplo-teste.local`, `nuvem.exemplo-teste.local` |
| Países (geolocalização fictícia) | `BR` e `PT` (apenas rótulo sintético no evento, sem lookup real) |
| Janela temporal | 2026-12-01 a 2026-12-05 (dados históricos simulados) |
| Fuso dos timestamps | UTC (`Z`); lab configurado em America/Sao_Paulo (-03:00) |

### 1.3 Estado das regras no teste
As regras do pacote permanecem **desabilitadas por padrão**. O harness de teste habilita apenas as regras ORI-001..ORI-054, exclusivamente no lab, e as desabilita ao final.

## 2. Cenários, taxas-alvo e critérios

Colunas: **Det.** = taxa de detecção alvo (eventos do cenário que devem gerar alerta da regra esperada); **FP** = taxa alvo de falsos positivos (alertas gerados fora do cenário correspondente).

| Cenário | Nome | Regras | Técnicas MITRE | Det. alvo | FP alvo | Aprovação |
|---|---|---|---|---|---|---|
| S01 | Força bruta SSH | ORI-001 | T1110.001 | 100% | 0,5% | Aprova se ≥100% det e ≤0,5% FP |
| S02 | Força bruta RDP | ORI-002 | T1110.001 | 100% | 0,5% | Aprova se ≥100% det e ≤0,5% FP |
| S03 | Força bruta em aplicação web | ORI-003 | T1110.001 | 95% | 2,0% | Aprova se ≥95% det e ≤2,0% FP |
| S04 | Password spraying (SSH + VPN) | ORI-004, ORI-005, ORI-052 | T1110.003 | 100% | 1,0% | Aprova se spraying 100% e volume 95% |
| S05 | Credential stuffing | ORI-006 | T1110.004 | 100% | 1,0% | Aprova se ≥100% det e ≤1,0% FP |
| S06 | Login válido após falhas | ORI-007 | T1078 | 100% | 1,0% | Aprova se ≥100% det e ≤1,0% FP |
| S07 | Login fora de horário | ORI-008 | T1078 | 90% | 5,0% | Aprova se ≥90% det e ≤5,0% FP |
| S08 | Login impossível (dois países) | ORI-009 | T1078 | 100% | 0,5% | Aprova se ≥100% det e ≤0,5% FP |
| S09 | Conta desabilitada / conta de serviço | ORI-010, ORI-011 | T1078.002 | 95% | 2,0% | Aprova se ≥95% det e ≤2,0% FP |
| S10 | Criação de conta e manipulação de privilégio | ORI-012, ORI-013, ORI-014 | T1136.001, T1098 | 100% | 1,0% | Aprova se ≥100% det e ≤1,0% FP |
| S11 | Abuso de Kerberos | ORI-015, ORI-016 | T1558.003, T1558.002 | 100% | 0,5% | Aprova se ≥100% det e ≤0,5% FP |
| S12 | Persistência (registro, tarefa, serviço) | ORI-017, ORI-018, ORI-029, ORI-030 | T1112, T1547.001, T1053.005, T1543.003 | 95% | 2,0% | Aprova se ≥95% det e ≤2,0% FP |
| S13 | Varredura de portas, hosts e volume | ORI-019, ORI-020, ORI-021, ORI-051 | T1046, T1018 | 95% | 2,0% | Aprova se ≥95% det e ≤2,0% FP |
| S14 | Enumeração SMB e de contas de domínio | ORI-022, ORI-023 | T1135, T1087.002 | 95% | 2,0% | Aprova se ≥95% det e ≤2,0% FP |
| S15 | Execução de shell, PowerShell e WMI | ORI-024, ORI-025, ORI-026, ORI-027, ORI-028 | T1059.001, T1059.003, T1059.004, T1047 | 95% | 2,0% | Aprova se ≥95% det e ≤2,0% FP |
| S16 | Escalonamento local | ORI-031, ORI-032 | T1068, T1548.002 | 100% | 0,5% | Aprova se ≥100% det e ≤0,5% FP |
| S17 | Coleta de credenciais | ORI-033, ORI-034, ORI-035 | T1003.001, T1003.003, T1552.001 | 100% | 0,5% | Aprova se ≥100% det e ≤0,5% FP |
| S18 | Movimento lateral | ORI-036, ORI-037, ORI-038, ORI-039 | T1021.002, T1021.001, T1021.004, T1570 | 100% | 1,0% | Aprova se ≥100% det e ≤1,0% FP |
| S19 | Acesso remoto e download de ferramenta | ORI-040, ORI-041 | T1219, T1105 | 95% | 2,0% | Aprova se ≥95% det e ≤2,0% FP |
| S20 | Comando e controle | ORI-042, ORI-043 | T1071.001, T1571 | 100% | 0,5% | Aprova se ≥100% det e ≤0,5% FP |
| S21 | Exfiltração fictícia | ORI-044, ORI-045, ORI-046, ORI-053 | T1041, T1048.003, T1567.002 | 100% | 0,5% | Aprova se ≥100% det e ≤0,5% FP |
| S22 | Impacto e evasão | ORI-047, ORI-048, ORI-049 | T1486, T1070.001, T1562.001 | 100% | 0,0% | Aprova se 100% det e 0 FP em regra crítica |
| S23 | Sequência temporal multi-etapa e correlação | ORI-050, ORI-054 | T1078 → T1041 | 100% | 0,5% | Aprova se cadeia completa em ≤120 s |

Média ponderada dos alvos dos cenários: **98,0% de detecção** e **1,2% de falsos positivos**.

## 3. Matriz cenário → regra esperada (54 regras)

| Regra | Cenário | Nome da regra | Técnica MITRE ATT&CK | Severidade | Det. alvo | FP alvo |
|---|---|---|---|---|---|---|
| ORI-001 | S01 | Força bruta SSH | T1110.001 Password Guessing | Alta | 100% | 0,5% |
| ORI-002 | S02 | Força bruta RDP | T1110.001 Password Guessing | Alta | 100% | 0,5% |
| ORI-003 | S03 | Força bruta em aplicação web | T1110.001 Password Guessing | Média | 95% | 2,0% |
| ORI-004 | S04 | Password spraying genérico (SSH/LDAP) | T1110.003 Password Spraying | Alta | 100% | 1,0% |
| ORI-005 | S04 | Password spraying via VPN | T1110.003 Password Spraying | Alta | 100% | 1,0% |
| ORI-006 | S05 | Credential stuffing | T1110.004 Credential Stuffing | Alta | 100% | 1,0% |
| ORI-007 | S06 | Login válido após múltiplas falhas | T1078 Valid Accounts | Alta | 100% | 1,0% |
| ORI-008 | S07 | Login fora do horário permitido | T1078 Valid Accounts | Baixa | 90% | 5,0% |
| ORI-009 | S08 | Login impossível (dois países fictícios) | T1078 Valid Accounts | Alta | 100% | 0,5% |
| ORI-010 | S09 | Uso de conta desabilitada | T1078.002 Domain Accounts | Média | 95% | 2,0% |
| ORI-011 | S09 | Conta de serviço em host de estação | T1078.002 Domain Accounts | Média | 95% | 2,0% |
| ORI-012 | S10 | Criação de conta local | T1136.001 Local Account | Média | 95% | 2,0% |
| ORI-013 | S10 | Adição a grupo privilegiado | T1098 Account Manipulation | Alta | 100% | 1,0% |
| ORI-014 | S10 | Alteração de senha em massa | T1098 Account Manipulation | Média | 95% | 2,0% |
| ORI-015 | S11 | Kerberoasting | T1558.003 Kerberoasting | Alta | 100% | 0,5% |
| ORI-016 | S11 | Silver Ticket | T1558.002 Silver Ticket | Alta | 100% | 0,5% |
| ORI-017 | S12 | Modificação de valor de registro sensível | T1112 Modify Registry | Média | 95% | 2,0% |
| ORI-018 | S12 | Execução por chave Run | T1547.001 Registry Run Keys | Média | 95% | 2,0% |
| ORI-029 | S12 | Criação de tarefa agendada | T1053.005 Scheduled Task | Média | 95% | 2,0% |
| ORI-030 | S12 | Registro de serviço do sistema | T1543.003 Windows Service | Alta | 100% | 1,0% |
| ORI-019 | S13 | Varredura de portas em host único | T1046 Network Service Discovery | Média | 95% | 2,0% |
| ORI-020 | S13 | Varredura de portas em múltiplos hosts | T1046 Network Service Discovery | Alta | 100% | 1,0% |
| ORI-021 | S13 | Varredura de hosts (sweep) | T1018 Remote System Discovery | Média | 95% | 2,0% |
| ORI-051 | S13 | Anomalia de volume de fluxo por host | T1046 Network Service Discovery | Média | 95% | 2,0% |
| ORI-022 | S14 | Enumeração de compartilhamentos SMB | T1135 Network Share Discovery | Média | 95% | 2,0% |
| ORI-023 | S14 | Enumeração de contas de domínio | T1087.002 Domain Account | Alta | 100% | 1,0% |
| ORI-024 | S15 | PowerShell com comando codificado | T1059.001 PowerShell | Alta | 100% | 1,0% |
| ORI-025 | S15 | PowerShell com download em memória | T1059.001 PowerShell | Alta | 100% | 1,0% |
| ORI-026 | S15 | Shell de comando com linha suspeita | T1059.003 Windows Command Shell | Média | 95% | 2,0% |
| ORI-027 | S15 | Shell Unix com comando suspeito | T1059.004 Unix Shell | Média | 95% | 2,0% |
| ORI-028 | S15 | Execução remota via WMI | T1047 WMI | Alta | 100% | 1,0% |
| ORI-031 | S16 | Tentativa de exploit para escalonamento | T1068 Exploitation for Privilege Escalation | Crítica | 100% | 0,0% |
| ORI-032 | S16 | Tentativa de bypass de UAC | T1548.002 Bypass User Account Control | Alta | 100% | 0,5% |
| ORI-033 | S17 | Acesso à memória do LSASS | T1003.001 LSASS Memory | Crítica | 100% | 0,0% |
| ORI-034 | S17 | Dump de base de diretório (NTDS) | T1003.003 NTDS | Crítica | 100% | 0,0% |
| ORI-035 | S17 | Credencial em arquivo ou script | T1552.001 Credentials In Files | Média | 95% | 2,0% |
| ORI-036 | S18 | Acesso a compartilhamento administrativo | T1021.002 SMB/Windows Admin Shares | Alta | 100% | 1,0% |
| ORI-037 | S18 | Movimento lateral por RDP | T1021.001 Remote Desktop Protocol | Alta | 100% | 1,0% |
| ORI-038 | S18 | Movimento lateral por SSH | T1021.004 SSH | Média | 95% | 2,0% |
| ORI-039 | S18 | Transferência de ferramenta entre hosts | T1570 Lateral Tool Transfer | Média | 95% | 2,0% |
| ORI-040 | S19 | Instalação de ferramenta de acesso remoto | T1219 Remote Access Software | Média | 95% | 2,0% |
| ORI-041 | S19 | Download de arquivo de origem externa | T1105 Ingress Tool Transfer | Alta | 100% | 1,0% |
| ORI-042 | S20 | C2 por protocolo web (beacon) | T1071.001 Web Protocols | Crítica | 100% | 0,0% |
| ORI-043 | S20 | C2 em porta não padronizada | T1571 Non-Standard Port | Alta | 100% | 0,5% |
| ORI-044 | S21 | Exfiltração por canal C2 | T1041 Exfiltration Over C2 Channel | Crítica | 100% | 0,0% |
| ORI-045 | S21 | Exfiltração por protocolo alternativo | T1048.003 Exfiltration Over Unencrypted Non-C2 Protocol | Alta | 100% | 0,5% |
| ORI-046 | S21 | Upload para armazenamento em nuvem fictício | T1567.002 Exfiltration to Cloud Storage | Alta | 100% | 0,5% |
| ORI-053 | S21 | Anomalia de volume de dados de saída | T1041 Exfiltration Over C2 Channel | Alta | 100% | 1,0% |
| ORI-047 | S22 | Criptografia de arquivos em massa | T1486 Data Encrypted for Impact | Crítica | 100% | 0,0% |
| ORI-048 | S22 | Limpeza de trilhas de auditoria | T1070.001 Clear Windows Event Logs | Crítica | 100% | 0,0% |
| ORI-049 | S22 | Desativação de agente de segurança | T1562.001 Disable or Modify Tools | Crítica | 100% | 0,0% |
| ORI-050 | S23 | Sequência temporal: login fora de horário → acesso sensível → exfiltração | T1078 → T1041 | Crítica | 100% | 0,5% |
| ORI-052 | S04 | Anomalia de volume de autenticação | T1110.003 Password Spraying | Média | 95% | 2,0% |
| ORI-054 | S23 | Correlação multi-técnica em janela curta | T1078 Valid Accounts | Alta | 100% | 0,5% |

Total: **54 regras** (ORI-001 a ORI-054), **40 técnicas MITRE ATT&CK distintas**.

## 4. Critérios de aprovação e reprovação

Critério de aprovação do cenário (todos obrigatórios):
1. Detecção ≥ taxa-alvo do cenário (coluna "Det. alvo").
2. Falsos positivos ≤ taxa-alvo do cenário (coluna "FP alvo").
3. Severidade do alerta igual à severidade da regra na matriz.
4. Técnica MITRE preenchida no alerta igual à da matriz.
5. Latência alerta ≤ 60 s após o evento disparador (≤120 s para ORI-050/ORI-054).
6. Nenhum evento do cenário gera alerta de regra de outro cenário.

Critério de reprovação imediata (basta um):
- Qualquer regra **Crítica** (ORI-031, ORI-033, ORI-034, ORI-042, ORI-044, ORI-047, ORI-048, ORI-049, ORI-050) não disparar no cenário previsto.
- FP acima do alvo em qualquer cenário somando >2 cenários.
- Alerta disparado sem correspondência na matriz (regra não mapeada).
- Qualquer egresso externo, criação de recurso em nuvem ou custo gerado durante o teste.

Critério de aprovação global do teste:
- ≥95% dos eventos com detecção correta.
- ≥98% das 54 regras disparadas ao menos uma vez.
- Média de FP ≤1,2% entre cenários.
- Cadeia ORI-050/ORI-054 reconhecida com corretude total em S23.

## 5. Procedimento de execução (fictício, local)

1. Congelar snapshot da VM/lab; registrar estado inicial (regras, versões, Pearson/config).
2. Bloquear egresso: confirmar política de saída negada para `10.99.0.0/16` e DNS externo.
3. Habilitar apenas ORI-001..ORI-054 no lab; demais regras desabilitadas (padrão do pacote).
4. Injetar `ori_deteccao_eventos.json` via coletor local (arquivo/socket/syslog interno), cenário por cenário, em ordem S01→S23, com pausa de 5 min entre cenários.
5. Coletar alertas por cenário; preencher matriz de resultado (detectado/FP/severidade/técnica/latência).
6. Restaurar snapshot ao final; desabilitar novamente as 54 regras.

Evidências mínimas por cenário: `cenario_id`, `evento`, `regra_esperada`, `regra_disparada`, `severidade`, `tecnica_mitre`, `latencia_ms`, `veredito`.

## 6. Pré-requisitos para executar

- Instância ORI SIEM acessível no lab/VM (endpoint local de ingestão + API de consulta de alertas).
- Conjunto de regras ORI-001..ORI-054 disponível no pacote importado, com severidade e técnica MITRE preenchidas.
- Permissão para habilitar/desabilitar essas regras no lab durante a janela de teste.
- Segmento `10.99.0.0/16` isolado, com rota nenhuma para internet e sem VPN de produção.
- Relógio sincronizado (UTC) entre injetor, VM e SIEM.
- Diretório local para evidências (fora de nuvem).
- Mapa de correspondência se os IDs reais das regras do produto diferirem dos IDs propostos aqui.

## 7. Limitações conhecidas

- Todos os dados são sintéticos: a validação cobre lógica de detecção e correlação, não acurácia contra tráfego real.
- Geolocalização de S08 é um rótulo fictício no próprio evento, sem consulta a base real de países.
- Nenhum teste cobre exfiltração real nem tráfego externo, por proibição de escopo.
- Regras de edição de registro e serviço dependem de formato de evento do coletor local; se o coletor não emitir esses `event_type`, a regra não pode ser avaliada (registrar como "não avaliável", não como falha).