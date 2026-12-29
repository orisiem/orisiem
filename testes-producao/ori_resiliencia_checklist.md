ori_resiliencia_checklist.md
# ORI SIEM — Checklist de Produção (Go / No-Go)
Gate de liberação para produção · Dados 100% fictícios/sintéticos

- Versão: 1.0.0
- Data-base: 28/12/2026
- Responsável pelo gate: `usuario.teste01` (Coordenador de lab)
- Regra: **nenhum item em branco**. Qualquer `FAIL` em item marcado com (G) bloqueia o go.

## 1. Responsáveis fictícios do lab

| Usuário | Papel no teste |
|---|---|
| usuario.teste01 | Coordenador de lab — decide go/no-go |
| usuario.teste02 | Operador de infraestrutura |
| usuario.teste03 | Armazenamento / banco |
| usuario.teste04 | SRE de plantão |
| usuario.teste05 | Analista SOC (validação funcional) |
| usuario.teste06 | Segurança / isolamento de rede |
| usuario.teste07 | Observabilidade |
| usuario.teste08 | Plataforma / upgrade |
| usuario.teste09 | Logs e retenção |
| usuario.teste10 | Evidências e registro |
| usuario.teste11 | Capacidade e disco |
| usuario.teste12 | Auditoria interna — revisão do parecer |

## 2. Itens de verificação

| # | Item (go/no-go) | Cenário | Responsável | Evidência exigida | Resultado |
|---|---|---|---|---|---|
| 1 | (G) Escopo somente fictício: hosts `host-lab-NN` | C01 | usuario.teste06 | EV-C01-01 (lista de hosts) | ☐ PASS ☐ FAIL ☐ BLOQ |
| 2 | (G) IPs exclusivamente em `10.99.0.0/16` | C01 | usuario.teste06 | EV-C01-02 (tabela de rotas) | ☐ PASS ☐ FAIL ☐ BLOQ |
| 3 | (G) Usuários apenas `usuario.testeNN` | C01 | usuario.teste06 | EV-C01-02 (lista de usuários) | ☐ PASS ☐ FAIL ☐ BLOQ |
| 4 | (G) Saída externa bloqueada, zero tráfego real | C01 | usuario.teste06 | EV-C01-03 (teste de bloqueio) | ☐ PASS ☐ FAIL ☐ BLOQ |
| 5 | (G) Nenhuma credencial de nuvem montada / billing off | C01 | usuario.teste02 | EV-C01-03 (saída de `env`) | ☐ PASS ☐ FAIL ☐ BLOQ |
| 6 | Baseline de recursos registrado | C01 | usuario.teste02 | EV-C01-04 (JSON baseline) | ☐ PASS ☐ FAIL ☐ BLOQ |
| 7 | Janela aprovada e mudanças congeladas | C01 | usuario.teste01 | EV-C01-05 (registro da janela) | ☐ PASS ☐ FAIL ☐ BLOQ |
| 8 | (G) `/health/live` = 200 | C02 | usuario.teste04 | EV-C02-01 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 9 | (G) `/health/ready` = 200 (`ready`) | C02 | usuario.teste04 | EV-C02-02 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 10 | (G) Dependências (banco, fila, indexador, objetos) `up` | C02 | usuario.teste04 | EV-C02-03 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 11 | p95 ≤ 2 s e métricas coletando | C02 | usuario.teste07 | EV-C02-04 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 12 | (G) Snapshot pré-upgrade criado no prazo (≤ 10 min) | C03 | usuario.teste03 | EV-C03-02 (nome + duração) | ☐ PASS ☐ FAIL ☐ BLOQ |
| 13 | (G) Integridade/checksum do snapshot validada | C03 | usuario.teste03 | EV-C03-03 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 14 | Metadados do snapshot registrados (versão, hash, tempo) | C03 | usuario.teste10 | EV-C03-04 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 15 | (G) Backup completo íntegro (checksum + catálogo) | C04 | usuario.teste03 | EV-C04-02 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 16 | (G) Restore em ambiente limpo concluído | C04 | usuario.teste03 | EV-C04-03 (log do restore) | ☐ PASS ☐ FAIL ☐ BLOQ |
| 17 | (G) Dados pós-restore idênticos (contagens + amostra) | C04 | usuario.teste05 | EV-C04-04 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 18 | (G) RTO medido ≤ 60 min | C04 | usuario.teste10 | EV-C04-05 (cronômetro) | ☐ PASS ☐ FAIL ☐ BLOQ |
| 19 | (G) RPO medido ≤ 15 min | C04 | usuario.teste10 | EV-C04-05 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 20 | (G) Artefato corrompido rejeitado corretamente | C04 | usuario.teste03 | EV-C04-06 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 21 | Cadeia incremental completa e íntegra | C05 | usuario.teste03 | EV-C05-02 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 22 | (G) Restore PITR com perda ≤ 15 min | C05 | usuario.teste03 | EV-C05-03/04 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 23 | (G) Upgrade aplicado com artefatos locais (sem download) | C06 | usuario.teste08 | EV-C06-01/02 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 24 | (G) Validação funcional pós-upgrade (4 checks) | C06 | usuario.teste05 | EV-C06-04 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 25 | Janela de upgrade ≤ 30 min | C06 | usuario.teste10 | EV-C06-05 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 26 | (G) Rollback executado com sucesso | C07 | usuario.teste08 | EV-C07-02 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 27 | (G) RTO de rollback ≤ 20 min | C07 | usuario.teste10 | EV-C07-05 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 28 | (G) Validação funcional pós-rollback OK | C07 | usuario.teste05 | EV-C07-04 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 29 | Transição hot→cold validada | C08 | usuario.teste09 | EV-C08-02/03 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 30 | (G) Transição cold→frozen validada e consultável ≤ 10 s | C08 | usuario.teste09 | EV-C08-03/04 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 31 | Expurgo remove apenas o que excedeu a retenção | C08 | usuario.teste09 | EV-C08-05 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 32 | Uso de disco por camada dentro do limite | C08 | usuario.teste11 | EV-C08-06 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 33 | (G) Disco 100% sem corrupção de índice/banco | C09 | usuario.teste11 | EV-C09-02/03 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 34 | (G) Alerta de capacidade disparado | C09 | usuario.teste07 | EV-C09-02 (alerta) | ☐ PASS ☐ FAIL ☐ BLOQ |
| 35 | (G) Retomada automática após liberar espaço ≤ 15 min | C09 | usuario.teste11 | EV-C09-04/05 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 36 | (G) Reinício de serviço com reconexão ≤ 5 min | C10 | usuario.teste04 | EV-C10-02 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 37 | (G) Idempotência: sem duplicidade e sem perda | C10 | usuario.teste05 | EV-C10-03 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 38 | (G) Reinício de host com subida ordenada ≤ 15 min | C11 | usuario.teste02 | EV-C11-02/04 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 39 | Dados sintéticos e volumes de teste removidos | C12 | usuario.teste02 | EV-C12-03 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 40 | (G) Zero cobrança, zero recurso em nuvem, zero tráfego externo | C12 | usuario.teste01 | EV-C12-04 | ☐ PASS ☐ FAIL ☐ BLOQ |
| 41 | (G) Parecer go/no-go emitido e revisado | C12 | usuario.teste01 + usuario.teste12 | EV-C12-05 | ☐ PASS ☐ FAIL ☐ BLOQ |

Total: **41 itens**, sendo **25 itens de gate (G)**.

## 3. Parecer final

| Campo | Preenchimento |
|---|---|
| Total de itens | 41 |
| PASS | ___ |
| FAIL | ___ |
| BLOQ | ___ |
| Itens de gate com FAIL | ___ |
| RTO global medido (min) | ___ |
| RPO global medido (min) | ___ |
| Decisão | ☐ GO  ☐ NO-GO |
| Emitido por / hora | usuario.teste01 — ___/___/______ __:__ |
| Revisado por / hora | usuario.teste12 — ___/___/______ __:__ |

**Regra de decisão:** GO somente com 0 FAIL em itens (G), RTO ≤ 60 min, RPO ≤ 15 min e item 40 aprovado.