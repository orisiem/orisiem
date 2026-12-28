<!-- docs/ARQUITETURA.md -->
# Arquitetura do ORI DFIR

## Camadas
1. **Governança** (`store.py`, `rbac.py`): SQLite como repositório; toda entidade é vinculada a `tenant_id` e a um caso; RBAC por caso com quatro papéis (`lead_examiner`, `analyst`, `reviewer`, `readonly`); trilha de auditoria global encadeada por SHA-256 e bloqueada por gatilhos SQL (append-only).
2. **Evidências** (`evidence.py`): registro com ID único no padrão `EV-<codigo>-<seq>`, origem, coletor, data/hora UTC, tamanho e SHA-256 calculado na coleta; reverificação sob demanda; cadeia de custódia append-only com encadeamento criptográfico por evidência (`prev_hash`/`entry_hash`, `seq`); cópias de trabalho marcadas (`is_working_copy`, `parent_evidence_id`); legal hold no caso. O módulo só abre arquivos de evidência em leitura (`rb`) e bloqueia o parsing se o hash divergir.
3. **Aquisição** (`acquisition.py`): plano por tipo de fonte (`disk`, `memory`, `network`, `cloud`, `logs`) com checklist rastreável (cada item marcável com nota) e registro do método. O módulo orquestra e registra; não embute nem executa binários de terceiros.
4. **Parsers** (`parsers/`): originais sobre formatos abertos — logs texto/syslog (`textlog`/`syslog`), artefatos CSV/TSV/JSON com mapeamento de campos (`structured`), linhas de metadados bodyfile (`bodyfile`, eventos MACB). Registro extensível por `register_parser`.
5. **Normalização e super-timeline** (`timeutil.py`, `timeline.py`): todo timestamp vira UTC com o original e o offset preservados; eventos deduplicados por chave determinística na inserção; filtros por período, entidade, fonte e ação.
6. **IOCs e CTI** (`ioc.py`): extração por padrões (IPv4, domínio, URL, e-mail, MD5/SHA-1/SHA-256, CVE) com proveniência caso → evidência → evento → timestamp; exportação no contrato `ori.cti.indicator.v1` para o CTI do ORI.
7. **Achados** (`findings.py`): todo achado exige ≥1 citação validada (evidência + artefato + timestamp); revisão com segregação de funções.
8. **Relatório** (`report.py`): HTML pronto para PDF com identificação, sumário, metodologia, evidências e custódia em anexo, super-timeline, achados citados, IOCs e conclusões; hash SHA-256 do conteúdo técnico; fluxo `draft → approved → issued`, em que a emissão exige aprovação humana por pessoa diferente do autor do rascunho.
9. **Interface** (`cli.py`): comandos para todo o fluxo.

## Fluxo
`caso → vínculos → plano de aquisição → registro de evidência (hash + custódia) → parser → eventos normalizados → super-timeline → IOCs → achados citados → rascunho de relatório → aprovação humana → emissão`.