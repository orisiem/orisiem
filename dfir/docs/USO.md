<!-- docs/USO.md -->
# Uso do ORI DFIR

## Pré-requisitos

- Python 3.10 ou superior (somente biblioteca padrão).
- Estrutura do pacote `ori_dfir/` no diretório de trabalho (ou instalado no `PYTHONPATH`).
- Um banco SQLite por implantação (`--db`); um mesmo banco atende vários tenants, e toda operação exige `--tenant`.

## CLI — fluxo completo de um caso

Todos os comandos abaixo rodam a partir do diretório que contém o pacote `ori_dfir/`.

### 1. Criar o caso (o criador entra automaticamente como perito responsável)

```
python -m ori_dfir.cli --db caso.db --tenant acme case-new \
  --code INC-2026-01 --title "Incidente X" --description "descricao do caso" --actor alice
```

### 2. Vincular a equipe e os papéis

Papéis: `lead_examiner` (perito responsável), `analyst` (analista), `reviewer` (revisor), `readonly` (somente leitura).

```
python -m ori_dfir.cli --db caso.db --tenant acme member-set --case INC-2026-01 --user bruno --role analyst --actor alice
python -m ori_dfir.cli --db caso.db --tenant acme member-set --case INC-2026-01 --user carla --role reviewer --actor alice
python -m ori_dfir.cli --db caso.db --tenant acme member-set --case INC-2026-01 --user diego --role readonly --actor alice
```

### 3. Registrar o plano de aquisição (fontes: disk, memory, network, cloud, logs)

```
python -m ori_dfir.cli --db caso.db --tenant acme plan-new --case INC-2026-01 --actor bruno --source-type logs
python -m ori_dfir.cli --db caso.db --tenant acme plan-new --case INC-2026-01 --actor bruno --source-type memory --method "captura de RAM documentada"
```

### 4. Marcar itens do checklist do plano

O plano devolve um id (ex.: `1`) e os itens têm chaves fixas (`authorization`, `hash_post`, `custody_logged` etc.).

```
python -m ori_dfir.cli --db caso.db --tenant acme plan-item --case INC-2026-01 --actor bruno --plan 1 --item authorization --note "ordem interna 7/2026"
python -m ori_dfir.cli --db caso.db --tenant acme plan-item --case INC-2026-01 --actor bruno --plan 1 --item authorization --undo
```

### 5. Registrar a evidência (calcula o SHA-256 na coleta e abre a custódia)

```
python -m ori_dfir.cli --db caso.db --tenant acme evidence-add --case INC-2026-01 --actor bruno \
  --path ./auth.log --label auth.log --source-type logs \
  --origin "web01:/var/log/auth.log" --collector bruno \
  --collected-at 2026-12-27T06:00:00Z --notes "coleta inicial"
```

O ID gerado segue o padrão `EV-<codigo>-<sequencial>`, por exemplo `EV-INC-2026-01-0001`.

### 6. Reverificar a integridade sob demanda

```
python -m ori_dfir.cli --db caso.db --tenant acme evidence-verify --case INC-2026-01 --actor bruno \
  --evidence EV-INC-2026-01-0001 --reason "conferencia antes da analise"
```

Divergência de hash interrompe o fluxo (retorna erro) e grava `verified_mismatch` na custódia.

### 7. Consultar a cadeia de custódia (append-only, encadeada)

```
python -m ori_dfir.cli --db caso.db --tenant acme custody --case INC-2026-01 --actor diego --evidence EV-INC-2026-01-0001
```

O retorno traz `chain_valid` (encadeamento SHA-256 íntegro) e as entradas em ordem.

### 8. Legal hold no caso (somente perito responsável)

```
python -m ori_dfir.cli --db caso.db --tenant acme hold --case INC-2026-01 --actor alice --reason "ordem interna 42/2026"
python -m ori_dfir.cli --db caso.db --tenant acme hold --case INC-2026-01 --actor alice --reason "encerramento" --release
```

### 9. Executar parsers sobre a evidência

Parsers disponíveis: `syslog` (alias `textlog`), `structured` (CSV/TSV/JSON), `bodyfile` (linhas MACB).

```
python -m ori_dfir.cli --db caso.db --tenant acme parse --case INC-2026-01 --actor bruno \
  --evidence EV-INC-2026-01-0001 --parser syslog --tz -180 --year 2026
```

Artefato CSV/JSON com nomes de coluna próprios (mapeamento por `--options`):

```
python -m ori_dfir.cli --db caso.db --tenant acme parse --case INC-2026-01 --actor bruno \
  --evidence EV-INC-2026-01-0002 --parser structured \
  --options '{"field_map":{"timestamp":"ts","entity":"usuario","action":"evento","description":"detalhe"}}'
```

`--no-dedupe` mantém eventos repetidos por evidência (contagem por cópia).

### 10. Ver a super-timeline (UTC, filtros e exportação CSV)

```
python -m ori_dfir.cli --db caso.db --tenant acme timeline --case INC-2026-01 --actor bruno
python -m ori_dfir.cli --db caso.db --tenant acme timeline --case INC-2026-01 --actor bruno --csv > timeline.csv
python -m ori_dfir.cli --db caso.db --tenant acme timeline --case INC-2026-01 --actor bruno \
  --start 2026-12-27T04:00:00Z --end 2026-12-27T06:00:00Z --entity alice --source-type logs --action auth.
```

### 11. Extrair IOCs e exportar para o CTI do ORI

```
python -m ori_dfir.cli --db caso.db --tenant acme iocs --case INC-2026-01 --actor bruno --scan-events
python -m ori_dfir.cli --db caso.db --tenant acme iocs --case INC-2026-01 --actor bruno \
  --scan-evidence EV-INC-2026-01-0001
python -m ori_dfir.cli --db caso.db --tenant acme iocs --case INC-2026-01 --actor bruno --export > cti.json
python -m ori_dfir.cli --db caso.db --tenant acme iocs --case INC-2026-01 --actor bruno
```

A exportação usa o contrato `ori.cti.indicator.v1` e carrega proveniência completa (tenant, caso, evidência, evento, contexto).

### 12. Registrar achado citando evidência + evento

Formato de `--cite`: `EVIDENCIA:EVENTO:TIMESTAMP_UTC:NOTA` (evento, timestamp e nota são opcionais).

```
python -m ori_dfir.cli --db caso.db --tenant acme finding-new --case INC-2026-01 --actor bruno \
  --title "Acesso remoto externo bem-sucedido" --severity high \
  --desc "Login aceito para alice a partir de 203.0.113.7." \
  --cite "EV-INC-2026-01-0001:1:2026-12-27T09:00:00Z:linha de aceite do sshd"
```

Achado sem citação é rejeitado. A revisão do achado (`review_finding`, via API) exige papel `reviewer` e pessoa diferente do autor.

### 13. Anotação

```
python -m ori_dfir.cli --db caso.db --tenant acme annotation --case INC-2026-01 --actor diego \
  --text "nota do revisor" --evidence EV-INC-2026-01-0001 --event 1
```

### 14. Relatório: rascunho → aprovação humana → emissão

```
python -m ori_dfir.cli --db caso.db --tenant acme report-draft --case INC-2026-01 --actor bruno \
  --summary "Resumo executivo..." --methodology "Metodologia..." --conclusions "Conclusoes..." \
  --out rascunho.html

python -m ori_dfir.cli --db caso.db --tenant acme report-approve --case INC-2026-01 --actor carla --report 1 --notes "revisado"

python -m ori_dfir.cli --db caso.db --tenant acme report-issue --case INC-2026-01 --actor carla --report 1 --out final.html
```

Regras: a emissão só ocorre após aprovação; quem gerou o rascunho não pode aprovar; o aprovador deve ter papel `reviewer` (ou `lead_examiner`). O HTML é pronto para PDF (impressão) e traz o hash SHA-256 do conteúdo técnico.

## API Python

```python
from ori_dfir import Store
from ori_dfir.evidence import register_evidence, verify_evidence, get_custody_trail, create_working_copy
from ori_dfir.parsers import parse_evidence
from ori_dfir.timeline import build_super_timeline, timeline_to_csv, timeline_stats
from ori_dfir.ioc import scan_case_events, export_cti
from ori_dfir.findings import create_finding, review_finding, add_annotation
from ori_dfir.report import create_report_draft, approve_report, issue_report

with Store("caso.db") as store:
    case = store.create_case("acme", "INC-2026-02", "Caso via API", "descricao", "alice")
    cid = case["id"]
    store.add_member("acme", cid, "alice", "bruno", "analyst")

    ev = register_evidence(
        store, tenant_id="acme", case_id=cid, actor="bruno", path="auth.log",
        label="auth.log", source_type="logs", origin="web01:/var/log/auth.log",
        collector="bruno", collected_at_utc="2026-12-27T06:00:00Z",
    )
    parse_evidence(store, tenant_id="acme", case_id=cid, actor="bruno",
                   evidence_id=ev["id"], parser_kind="syslog",
                   tz_offset_minutes=-180, default_year=2026)

    rows = build_super_timeline(store, tenant_id="acme", case_id=cid, actor="bruno")
    print(timeline_stats(rows))

    verify_evidence(store, tenant_id="acme", case_id=cid, actor="bruno", evidence_id=ev["id"])
    scan_case_events(store, tenant_id="acme", case_id=cid, actor="bruno")

    f = create_finding(store, tenant_id="acme", case_id=cid, actor="bruno",
                       title="Acesso remoto", severity="high", description="...",
                       citations=[{"evidence_id": ev["id"], "event_id": rows[0]["id"]}])

    draft = create_report_draft(store, tenant_id="acme", case_id=cid, actor="bruno",
                                summary="...", methodology="...", conclusions="...")
    approve_report(store, tenant_id="acme", case_id=cid, actor="carla",
                   report_id=draft["report_id"])
    final = issue_report(store, tenant_id="acme", case_id=cid, actor="carla",
                         report_id=draft["report_id"])
    open("final.html", "w", encoding="utf-8").write(final["html"])
```

## Cópia de trabalho (API)

```python
from ori_dfir.evidence import create_working_copy

copy = create_working_copy(store, tenant_id="acme", case_id=cid, actor="bruno",
                           evidence_id=ev["id"], dest_dir="./work",
                           reason="copia para analise")
# copy["is_working_copy"] == True; copy["parent_evidence_id"] == ev["id"]
```

O original permanece intocado; a custódia registra `working_copy_issued` na evidência original e a cópia entra como nova evidência marcada.

## Códigos de saída da CLI

- `0` — sucesso.
- `2` — erro de domínio (validação, permissão, integridade, objeto não encontrado), com a mensagem no `stderr`.

## Erros comuns

| Mensagem | Causa provável | Correção |
|---|---|---|
| `usuario 'x' nao possui vinculo com o caso` | usuário sem vínculo | `member-set` com o perito responsável |
| `papel 'readonly' nao permite a acao '...'` | RBAC | usar papel adequado |
| `hash divergente na evidencia ...` | arquivo alterado após o registro | registrar novamente como nova evidência; nunca editar o original |
| `timestamp syslog sem ano exige default_year` | log syslog sem ano | informar `--year` |
| `segregacao de funcoes: ...` | autor tentando aprovar o próprio rascunho/achado | usar `reviewer` diferente |
| `relatorio precisa estar aprovado antes da emissao` | emissão antes da aprovação | rodar `report-approve` |