# ORI SIEM — Módulo GRC (ori_grc)

## 1. Objetivo
Fornecer governança, risco e conformidade multi-tenant sobre uma base única de controles,
evidências, auditoria, riscos e políticas, integrada aos achados do SIEM.

## 2. Camadas
| Camada | Módulo | Responsabilidade |
|---|---|---|
| Persistência | `db.py`, `schema.sql` | SQLite, savepoint reentrante, bootstrap de tenant |
| Integridade | `audit_trail.py` | Cadeia de hash por tenant (SHA-256, elo gênesis) |
| Acesso | `rbac.py`, `constants.py` | 4 papéis, matriz de permissões, erros de domínio |
| Catálogos | `frameworks.py`, `catalog/*.json` | 16 frameworks/leis + frameworks do cliente |
| Mapeamento | `mapping.py` | 1 controle → N frameworks, cobertura %, lacunas, crosswalk |
| Controles | `controls.py` | Controles internos, evidências com hash, testes, renovação |
| Auditoria | `audit.py`, `findings.py` | Programa, checklist, PBC, entrevistas, achados, planos, follow-up |
| Riscos | `risks.py` | Registro, apetite, matriz 5×5, residual, vínculos |
| Conformidade | `policies.py` | Políticas, aceites, exceções, KRIs, painel, snapshots |
| Integração | `siem_bridge.py` | Alerta/varredura/DFIR → achado de auditoria |
| Saída | `reports.py` | Relatório de auditoria JSON/HTML e executivo HTML |

## 3. Modelo multi-tenant
Toda tabela de negócio carrega `tenant_id`. `db.require_tenant` valida o tenant em cada
operação de escrita; consultas sempre filtram por `tenant_id`. Frameworks de catálogo têm
`tenant_id NULL` (globais) e frameworks do cliente têm `tenant_id` próprio — `get_framework`
rejeita framework de outro tenant.

## 4. RBAC
Papéis: **administrador GRC**, **auditor**, **auditado**, **somente leitura**.
Permissões granulares em `ROLE_PERMISSIONS`. Segregação de funções é verificada além do RBAC:
quem cria o achado não aprova; o líder do programa não encerra; o responsável pelo plano não
verifica o follow-up; o aprovador da exceção é diferente de quem a registra.

## 5. Trilha encadeada
Cada escrita chama `audit_trail.record`, que encadeia
`prev_hash | tenant | ator | papel | ação | entidade | id | payload canônico | timestamp`
em SHA-256. `verify_chain` recalcula a cadeia inteira e devolve o primeiro elo quebrado.

## 6. Catálogos
Arquivos JSON próprios com campos declarados (`control_fields`, `safeguard_fields`). O
catálogo `iso_27002` espelha o `iso_27001` (93 diretrizes) com textos de diretriz originais.
`cis_v8` achata 18 controles e 54 salvaguardas. `crosswalk.json` define grupos de equivalência
que mapeiam 1 controle interno para vários frameworks em uma chamada.

## 7. Fluxo de auditoria
programa → cronograma → checklist gerado dos catálogos → PBC → entrevistas → conclusão de itens
→ achado → aprovação (SoD) → plano de ação → follow-up (SoD) → encerramento do achado →
encerramento do programa com hash do relatório.