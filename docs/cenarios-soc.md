# Cenários operacionais SOC ponta a ponta

Fluxo exercitado por `tests/test_cenarios_soc_e2e.py` (dados 100%
sintéticos, IPs de documentação, domínios `.invalid`):

```
registro bruto → ingestão/normalização → CTI → regra/correlação
→ alerta → caso com SLA → playbook (ticket imediato; ação destrutiva
só com aprovação humana nominal, retomada sem duplicar passos)
→ contenção → resolução → MTTA/MTTR e cumprimento de SLA
```

Código: `src/siem_soar/soc.py` (`SocPipeline`, `alert_from_vuln`),
`src/siem_soar/cases.py` (`CaseManager`, SLA por severidade, métricas),
regras em `regras/cenarios-soc.yml`, playbooks em
`playbooks/cenarios-soc.yml`.

## Cenários

| Cenário | Detecção | Resposta com aprovação |
|---|---|---|
| Brute force | 5 falhas/5 min (`corr-bruteforce-001`) | bloquear IP |
| Ransomware | shadow copy (`ransom-shadow-001`); 20 renomeações `.locked`/2 min (`corr-ransomware-001`) | isolar host |
| Phishing + CTI | e-mail com URL → clique (`corr-phishing-001`) + match de IOC (`CTI-001`) | quarentena do remetente |
| Exfiltração | egresso ≥100 MB p/ destino externo (`exfil-egresso-001`); interno/pequeno não alerta | bloquear destino |
| Cloud key | CloudTrail `CreateAccessKey` → `AttachUserPolicy` (`corr-cloud-chave-001`) | desativar chave |
| OT/ICS | escrita Modbus em texto livre ou estruturada (`ot-escrita-001`); leitura não alerta | isolar origem |
| Vulnerabilidade KEV | ranking KEV+EPSS+CVSS+exposição → `VULN-KEV-001` | remediação priorizada (sem ação destrutiva) |
| Caso/SOAR | ticket imediato, `paused_approval`, aprovação/recusa nominal auditada | retomada com `already_done` nos passos feitos |
| SLA/MTTR | ack/resolução por severidade, estouro, falso positivo fora do MTTR, reabertura | métricas MTTA/MTTR/SLA% |
| Multi-tenant | correlação, casos, métricas e leitura isolados por cliente; evento de outro tenant recusado | — |

## SLA padrão (ack / resolução)

critical 15 min/4 h · high 30 min/8 h · medium 2 h/24 h ·
low 8 h/72 h · informational 24 h/7 d. O relógio começa no
`created_at` do alerta (hora do evento), nunca na hora da leitura.
Política substituível via `CaseManager(sla=...)`.

## Defeitos de integração corrigidos nesta frente

1. Regra sobre campo em lista (`event.category: ot`) nunca casava —
   `match_value` agora casa qualquer elemento da lista.
2. Alerta CTI nascia com hora da leitura — agora usa a hora do evento
   (SLA/MTTR corretos) e remetente `email.from.address` casa IOC.
3. CTI enriquecia depois das regras — agora antes (`threat.*` visível
   à detecção e ao contexto do alerta).
4. Contexto de alerta/correlação só tinha usuário/IP/host — ampliado
   (destino, URL, remetente, arquivo, bytes, cloud) p/ playbooks.
5. Linha OT `timestamp plc-01 modbus write ...` perdia `host.name` e o
   isolamento era pulado em silêncio — host/protocolo extraídos.
6. Carimbo `ori.tenant_id` sumia na normalização e evento de outro
   cliente não era recusado — preservado como campo canônico.
7. Aprovação SOAR exigia reprocessar o evento/duplicava ticket —
   `SocPipeline.approve/reject` retoma só o passo pendente.
8. Regex OT casava leitura (`read holding registers`) — exige
   write/control/stop/force.
