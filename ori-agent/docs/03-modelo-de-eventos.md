# 03 — Modelo de eventos ORI-ECS v1

Todo evento, de qualquer coletor, é convertido para este envelope antes de
entrar na fila. O modelo é o contrato entre o agente e o servidor do ORI SIEM.

## 1. Campos obrigatórios

| Campo | Tipo | Descrição |
|---|---|---|
| `schema` | string | Sempre `ori-ecs/v1` |
| `event_id` | string | Identificador ordenável por tempo (26 caracteres) |
| `ts` | string | Data/hora do evento em ISO-8601 UTC com milissegundos |
| `ts_epoch` | number | Mesmo instante em epoch (campo aditivo, para ordenação) |
| `ts_ingest` | string | Momento em que o agente montou o envelope |
| `tenant_id` | string | Tenant do evento |
| `host_id` | string | Identificador do host |
| `agent_version` | string | Versão do agente |
| `policy_version` | integer | Versão da política aplicada |
| `seq` | integer | Sequência monotônica por host; nunca reinicia |
| `category` | string | Classe do evento (`log`, `edr`, `security_tool`, `inventory`, `xdr`) |
| `module` | string | Módulo de origem (`files`, `syslog`, `edr.process`, ...) |
| `action` | string | Ação semântica (`log_line`, `process_start`, ...) |
| `severity` | integer | Severidade ORI de 0 a 10 |

## 2. Campos opcionais

| Campo | Tipo | Descrição |
|---|---|---|
| `source` | string | Tipo técnico neutro da origem |
| `outcome` | string | `success`, `failure`, `unknown` |
| `host` | objeto | `name`, `os`, `os_version`, `ip[]` |
| `user` | objeto | `name`, `uid`, `domain` |
| `process` | objeto | `pid`, `ppid`, `name`, `cmdline`, `exe`, `sha256`, `parent_name` |
| `file` | objeto | `path`, `sha256`, `size` |
| `network` | objeto | `src_ip`, `src_port`, `dest_ip`, `dest_port`, `proto` |
| `mitre` | objeto | `tactic`, `technique` |
| `raw` | objeto | `text`, `truncated`, `bytes` |
| `labels` | objeto | Metadados do coletor (nunca segredo) |
| `correlation` | objeto | Presente apenas em sinais de correlação |
| `status` | objeto | Estado da proteção instalada (módulo `av`) |
| `inventory` | objeto | Instantâneo de inventário (módulo `inventory`) |

## 3. Severidade ORI (0–10)

| Faixa | Significado |
|---|---|
| 0–1 | Informação |
| 2–3 | Baixo |
| 4–5 | Médio |
| 6–7 | Alto |
| 8–9 | Crítico |
| 10 | Emergência |

## 4. Regras do modelo

1. `seq` é único e monotônico por host; é a chave de deduplicação no servidor.
2. `event_id` é único por evento; gerado no agente.
3. Campo ausente é `null` ou objeto vazio, nunca `"N/A"`.
4. `raw.text` é truncado em 4096 bytes por coletor; `raw.truncated` indica corte.
5. `labels` nunca contém token, senha, chave ou certificado.
6. `module` e `source` são nomes técnicos neutros; **não** contêm marca de fabricante.
7. `correlation` só existe em evento com `category = "xdr"`.

## 5. Exemplos

### 5.1 Linha de arquivo de log

```json
{
  "schema": "ori-ecs/v1",
  "event_id": "01JGF3K7V9WQ2M8N4P6R0T2X5Y",
  "ts": "2026-12-27T14:03:11.482Z",
  "ts_epoch": 1798380191.482,
  "ts_ingest": "2026-12-27T14:03:11.503Z",
  "tenant_id": "tnt_9f2c",
  "host_id": "host_7f31a0",
  "agent_version": "1.0.0",
  "policy_version": 14,
  "seq": 918273,
  "category": "log",
  "module": "files",
  "source": "local_file",
  "action": "log_line",
  "severity": 2,
  "outcome": "success",
  "host": {"name": "srv-app-01", "os": "linux", "os_version": "6.8.0", "ip": ["10.0.4.12"]},
  "user": {},
  "process": {},
  "file": {"path": "/var/log/app/api.log"},
  "network": {},
  "mitre": {},
  "raw": {"text": "2026-12-27 14:03:11 ERROR falha ao conectar", "truncated": false, "bytes": 47},
  "labels": {"collector": "files", "path": "/var/log/app/api.log"},
  "correlation": null
}