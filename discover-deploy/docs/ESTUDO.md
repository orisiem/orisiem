# docs/ESTUDO.md — estudo comparativo (Passo 1, vendor-neutro)

| Modelo | Prós | Contras | Papel no ORI SIEM |
|---|---|---|---|
| A. Varredura ativa a partir do servidor | Universal, sem credencial | Só vê exposto; gera ruído | Núcleo (implantado) |
| B. Identidade (DNS SRV, LDAP, Kerberos) | Domínio sem credencial | Depende de DNS | Confirmador de domínio (implantado) |
| C. Agentless (SNMP/CLI/SMB) | Cobre o que não aceita agente | Credencial sensível | Sugerido pelo plano (implantado) |
| D. Agente via SSH/WinRM | Telemetria completa | Exige aprovação e credencial | Dry-run + execução aprovada (implantado) |
| E. Descoberta contínua + CMDB | Inventário vivo | Precisa de timer | `first/last seen` + `reconcile` (implantado) |
| F. Passiva (espelho/NetFlow) | Zero impacto | Precisa sensor | Pendente (fase posterior) |
| G. Vulnerabilidade/exploração | Diagnóstico de falhas | Risco alto, escopo distinto | Excluído |

**Combinação escolhida:** A + B + C + D, cíclica com E, sob escopo de autorização e dry-run.