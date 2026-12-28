<!-- packages/ori_vulnscan/docs/02_ARQUITETURA.md -->
# 02 — Arquitetura

## Camadas

1. **Dominio** (`models.py`, `versions.py`): dataclasses, enums de severidade,
   ciclo de vida, SLA, comparacao de versao.
2. **Persistencia** (`store.py`): SQLite documento-JSON com escopo obrigatorio
   por tenant; trilha `audit` encadeada por hash.
3. **Governanca** (`policy.py`, `vault.py`, `audit.py`): autorizacao de alvo,
   janela, exclusao, referencia de credencial, auditoria.
4. **Descoberta** (`discovery.py`): interface `Transport` (real e fake),
   probes TCP/HTTP/TLS/SNMP e parser X.509 proprio.
5. **Verificacao** (`checks/`): registro de checks com metadados; familias
   `tls`, `versao`, `eol`, `config`.
6. **Inteligencia e priorizacao** (`intel.py`, `prioritization.py`): NVD/KEV/EPSS
   locais, arvore SSVC e score multimodal.
7. **Gestao de achado** (`findings.py`): `upsert` com impressao digital,
   transicao de estado, SLA, re-teste.
8. **Orquestracao** (`engine.py`, `ratelimit.py`): varredura com token bucket e
   bloqueio de checks destrutivos.
9. **Interface** (`cli.py`, `report.py`): CLI e relatorios JSON/CSV/Markdown.

## Fluxo de uma varredura

    policy + targets -> authorize -> expand (exclusoes, limite)
       -> janela? -> scan_id + auditoria
       -> por host: por porta: bucket.acquire -> connect
           -> banner/http/tls -> ServiceInfo
           -> checks aplicaveis -> cruzamento CVE
           -> enriquecimento (CVSS/EPSS/KEV/SSVC) -> score/tier
           -> upsert por fingerprint
       -> auto-resolve de re-teste -> auditoria de fim -> ScanResult

## Multi-tenant

Toda leitura e escrita recebe `tenant_id` explicito. Nao existe consulta sem
escopo. A trilha de auditoria guarda o tenant em cada linha.