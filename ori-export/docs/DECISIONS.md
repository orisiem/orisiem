# Decisões de arquitetura (ADR) — ORI EXPORT 1.0.0

## ADR-01 — Somente Python stdlib
**Decisão:** nenhuma dependência externa.
**Motivo:** instalação offline no ORI SIEM, superfície de supply chain zero.
**Consequência:** PNG/SVG exigem fonte bitmap e encoder próprios (ver `formats/imaging.py`).

## ADR-02 — Projeção estrita pelo perfil do contexto
**Decisão:** só colunas do perfil do contexto são exportadas; o resto é descartado.
**Motivo:** evita exportar PII/segredos presentes no dataset mas fora da tela.
**Consequência:** `ExportResult.warnings` informa colunas descartadas.

## ADR-03 — Proveniência embutida no artefato
**Decisão:** a marca viaja dentro do arquivo, não só no nome/metadado externo.
**Motivo:** o arquivo continua rastreável fora do ORI.
**Consequência:** CSV usa linhas `#` (com opção `csv_header=name` para pipelines);
JSONL usa a primeira linha `{"_provenance": ...}`.

## ADR-04 — Mascaramento por padrão
**Decisão:** `mask_rows` roda sempre, salvo `options.masking="none"` com papel mínimo.
**Motivo:** LGPD por padrão e não por configuração.
**Consequência:** `masked_fields` é registrado na proveniência e na auditoria.

## ADR-05 — Assíncrono por limiar de linhas e de bytes
**Decisão:** acima de `async_threshold_rows`/`profile.sync_rows` vira job; acima de
`max_sync_bytes` o artefato síncrono é promovido a job já concluído.
**Motivo:** evita resposta HTTP gigante e perda de trabalho.
**Consequência:** cliente precisa tratar os dois modos (`mode: sync|async`).

## ADR-06 — Auditoria obrigatória e autocontida
**Decisão:** toda exportação grava evento; o download também grava.
**Motivo:** rastreabilidade completa, inclusive da auditoria.
**Consequência:** um sink precisa estar configurado (padrão em memória para testes).

## ADR-07 — XLSX e imagens sem bibliotecas
**Decisão:** XLSX via `zipfile` + XML; PNG via `zlib` + CRC32 e fonte 5×7 embutida.
**Motivo:** ADR-01.
**Consequência:** recursos avançados de planilha/imagem ficam fora de escopo (ver LIMITATIONS).