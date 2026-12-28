# 01 — Visão geral do ORI AGENT

**Produto:** ORI AGENT
**Versão:** 1.0.0
**Data:** 2026-12-27
**Esquema de evento:** ori-ecs/v1
**Protocolo:** v1

## 1. O que é

O ORI AGENT é o agente universal único do ORI SIEM: **um único artefato** instalado
no endpoint ou servidor que substitui a necessidade de vários agentes especializados.

Ele reúne, num só processo:

| Capacidade | Módulo | Estado nesta versão |
|---|---|---|
| Coleta de arquivos de log | `files` | Real |
| Coleta syslog (UDP/TCP/arquivo) | `syslog` | Real |
| Log de eventos do sistema operacional | `winevent` | Conceitual (arquivo JSONL) |
| Journal do sistema | `journald` | Real via comando fixo ou arquivo |
| Telemetria de endpoint (EDR) | `edr` | Real em Linux (`/proc`) + simulado |
| Estado e eventos da proteção instalada | `av` | Neutro por contrato |
| Inventário de host | `inventory` | Real |
| Simulação para teste | `simulated` | Real |

Além dos coletores, o núcleo entrega:

- **Envelope canônico ORI-ECS v1** para todo evento;
- **Fila local durável** com store-and-forward (SQLite em modo WAL);
- **Transporte único** com TLS mútuo e token por tenant/host;
- **Correlação local declarativa** (XDR leve) que emite sinais, nunca ações;
- **Gestão central** por política assinada, com precedência tenant → grupo → host;
- **Atualização assinada** com verificação de hash e reversão automática;
- **Auditoria local encadeada por hash**;
- **Auto-proteção básica** e menor privilégio.

## 2. O que o ORI AGENT não é

- **Não é um motor antivírus.** Ele lê o estado e os eventos da solução já instalada.
- **Não executa comando remoto.** Não existe endpoint de shell. Ações são um conjunto fechado.
- **Não inicia conexão de entrada.** O agente só faz polling e envio de saída.
- **Não substitui o servidor do SIEM.** Ele coleta, normaliza, correlaciona e entrega.

## 3. Princípios de projeto

1. **Um artefato.** Instalação, atualização e remoção por um caminho só.
2. **Núcleo sem terceiros.** Somente biblioteca padrão do Python 3.11+.
3. **Nada ligado por padrão.** Todo módulo e toda regra nascem desabilitados.
4. **Coleta é leitura.** Nenhum coletor escreve no host fora do diretório de dados.
5. **Só o assinado vale.** Política e atualização exigem verificação criptográfica.
6. **Sem shell remoto.** Cinco ações permitidas, todas idempotentes.
7. **Perder é contabilizado.** Todo descarte incrementa contador persistente.
8. **Falha é isolada.** Módulo que falha é reiniciado sem derrubar o núcleo.
9. **Auditoria é do cliente.** Trilha local append-only, encadeada por hash.
10. **Multi-tenant é nativo.** `tenant_id` e credencial por host fazem parte do envelope.

## 4. Fluxo em uma linha
