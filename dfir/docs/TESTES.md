<!-- docs/TESTES.md -->
# Testes do ORI DFIR

## Execução

A partir da raiz que contém `ori_dfir/` e `tests/`:

```
python -m unittest discover -s tests -v
```

Executar um arquivo isolado:

```
python -m unittest tests.test_custody -v
python -m unittest tests.test_analysis -v
python -m unittest tests.test_report_findings -v
```

Todos os fixtures são sintéticos, criados em diretório temporário no `setUp` e removidos no `tearDown`. Nenhum teste toca dados reais ou rede.

## Cobertura por arquivo

### `tests/test_custody.py` — evidência, hash, custódia e governança

| Teste | O que valida |
|---|---|
| `test_hash_at_registration_and_custody_chain` | SHA-256 e tamanho calculados na coleta; custódia inicia em `seq=1` com ação `registered`; encadeamento íntegro |
| `test_reverify_ok_and_mismatch` | Reverificação grava `verified_ok`; adulteração do arquivo levanta `IntegrityError` e grava `verified_mismatch`; a cadeia continua íntegra (append-only) |
| `test_custody_is_append_only` | `UPDATE`/`DELETE` em `custody` e em `audit_log` são bloqueados por gatilho SQL; cadeia de auditoria íntegra |
| `test_rbac_readonly_cannot_register` | Papel `readonly` não registra evidência (`PermissionDenied`) |
| `test_working_copy_marked_and_original_untouched` | Cópia de trabalho marcada (`is_working_copy`, `parent_evidence_id`), mesmo hash; original segue conferindo; custódia do original registra `working_copy_issued` |
| `test_legal_hold_requires_lead` | Legal hold exige perito responsável; ativação e liberação registradas |
| `test_custody_trail_reports_chain_validity` | Consulta da custódia devolve `chain_valid=True` e todas as entradas em ordem |

### `tests/test_analysis.py` — parsers, super-timeline, IOCs e CTI

| Teste | O que valida |
|---|---|
| `test_syslog_parser_normalizes_tz_and_keeps_raw` | Syslog com `--tz -180` vira `2026-12-27T09:00:00Z`; `timestamp_raw` e `tz_offset_minutes` preservados; entidade extraída (`alice`, `admin`); ações classificadas (`auth.success`, `auth.failure`); linha sem timestamp contada como erro; custódia grava `analyzed` |
| `test_structured_csv_and_json_parsers` | CSV com colunas padrão; JSON com `field_map` customizado; offset `+02:00` vira UTC corretamente |
| `test_bodyfile_parser_emits_macb_events` | Bodyfile gera 4 eventos (`fs.atime`, `fs.mtime`, `fs.ctime`, `fs.crtime`) |
| `test_super_timeline_merges_dedupes_and_filters` | Fusão de múltiplas fontes; ordenação por UTC; cópia do mesmo log não duplica (`events_duplicated=2`); filtros por janela e por entidade (case-insensitive); estatísticas |
| `test_ioc_extraction_and_cti_export_with_provenance` | Extração de IPv4, URL, CVE; domínio contido em URL é descartado como ruído; exportação `ori.cti.indicator.v1` com `case_code` e proveniência (evidência, evento, `first_seen_utc`) |
| `test_parse_blocked_when_evidence_tampered` | Evidência adulterada: parsing é bloqueado com `IntegrityError` e a custódia grava `analyze_blocked_integrity` |

### `tests/test_report_findings.py` — planos, achados, relatório e multi-tenant

| Teste | O que valida |
|---|---|
| `test_acquisition_plan_checklist` | Template de plano (memória) nasce com todos os itens `done=False`; plano `open`; marcar item com nota; item inexistente gera erro |
| `test_finding_requires_citation_and_records_provenance` | Achado sem citação é rejeitado; citação com evento preenche `artifact_id` e `timestamp_utc` a partir do evento |
| `test_finding_citation_must_match_event_evidence` | Citação que aponta evidência inexistente (ou evento de outra evidência) é rejeitada |
| `test_finding_review_segregation` | Autor não pode revisar o próprio achado; `reviewer` pode |
| `test_annotation_requires_case_entity` | Anotação vinculada a evidência e evento válidos é gravada |
| `test_report_workflow_requires_human_approval` | Rascunho contém caso, achado e hash da evidência; emissão antes da aprovação é bloqueada; analista e autor do rascunho não podem aprovar; `reviewer` aprova; emissão marca `issued` com data; `check_report_integrity` confere o hash do conteúdo |
| `test_tenant_isolation_and_rbac` | Mesmo código de caso em outro tenant é permitido e isolado; `readonly` não registra evidência nem emite relatório |

## Teste rápido de fumaça (fora do unittest)

Depois de salvar todos os arquivos:

```
python -c "from ori_dfir.timeutil import parse_timestamp, utc_now; print(utc_now()); print(parse_timestamp('Dec 27 06:00:00', -180, 2026))"
```

Saída esperada:

```
<data atual em UTC no formato YYYY-MM-DDTHH:MM:SSZ>
('2026-12-27T09:00:00Z', -180)
```

## Interpretação dos resultados

- `OK` em todos os testes = implementação consistente com as regras de negócio documentadas (hash, custódia append-only, deduplicação, citação, aprovação humana, isolamento por tenant).
- Os testes validam o comportamento do módulo; eles não substituem a validação das evidências reais contra a fonte original, que continua sendo responsabilidade do perito.