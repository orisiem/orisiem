# ORI AGENT

**Agente universal único do ORI SIEM** — um só artefato instalado no endpoint ou
servidor, com coletores modulares ativados por política assinada, fila durável
store-and-forward, transporte único com TLS mútuo, correlação local declarativa,
auditoria encadeada e auto-proteção básica.

| Item | Valor |
|---|---|
| Versão | 1.0.0 |
| Data | 2026-12-27 |
| Esquema de evento | `ori-ecs/v1` |
| Protocolo de transporte | `v1` |
| Runtime | Python 3.11+ (somente biblioteca padrão) |
| Alvo padrão | Ubuntu Server 22.04 / 24.04 |
| Outros alvos | Demais distribuições Linux; Windows Server (conceitual) |

---

## O que ele resolve

Um agente só, instalado no host, que substitui a necessidade de vários agentes:

- **Logs:** arquivos, syslog (UDP/TCP/arquivo), log de eventos do sistema, journal;
- **Endpoint (EDR):** processos, rede, arquivos, logon, persistência;
- **Correlação local (XDR leve):** regras declarativas que **emitem sinais** e nunca ações;
- **Proteção instalada:** lê estado e eventos da solução já presente no host, por contrato neutro, sem motor próprio e sem marca;
- **Inventário:** hardware, software, serviços, portas em escuta.

Entregues com: envelope canônico, fila local durável, TLS mútuo, token por
tenant/host, heartbeat com métricas do próprio agente, política assinada com
precedência tenant → grupo → host, atualização assinada com verificação de hash,
modo silencioso, desinstalação limpa, auditoria encadeada por hash.

**O que ele não é:** não é motor antivírus, não executa comando remoto, não abre
conexão de entrada e não substitui o servidor do ORI SIEM.

---

## Início rápido

### 1. Testar sem instalar

```bash
python3 -m ori_agent self-test
python3 -m ori_agent version