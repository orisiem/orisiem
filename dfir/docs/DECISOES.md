<!-- docs/DECISOES.md -->
# Decisões de projeto (ADRs resumidos)

- **ADR-01 — SQLite + gatilhos append-only.** Simplicidade de implantação e custódia à prova de modificação: `BEFORE UPDATE/DELETE` levantam `RAISE(ABORT)`. A integridade contra alteração no arquivo é adicionalmente verificável pelos encadeamentos de hash.
- **ADR-02 — Evidência nunca é escrita.** O módulo abre apenas em `rb`; análise ocorre sobre o arquivo registrado ou sobre cópia de trabalho marcada. Parsing é bloqueado quando o hash diverge.
- **ADR-03 — UTC canônico com proveniência temporal.** Timestamps normalizados em `YYYY-MM-DDTHH:MM:SSZ`; o texto original e o offset aplicado ficam em colunas próprias. Timestamp syslog exige ano informado (sem inferência silenciosa).
- **ADR-04 — Deduplicação determinística na inserção.** Chave SHA-256 de (timestamp UTC, fonte, entidade, ação, descrição) com índice único por caso; opção `dedupe=False` preserva cópias por evidência.
- **ADR-05 — Sem binários de terceiros.** Aquisição é orquestração e registro: o módulo descreve método e checklist, não executa ferramentas.
- **ADR-06 — Citação obrigatória em achados.** Um achado sem citação é rejeitado; a citação com evento exige que o evento pertença à evidência citada.
- **ADR-07 — Portão de aprovação humana no relatório.** Emissão sem aprovação é impossível; aprovação pelo próprio autor do rascunho é bloqueada (segregação de funções).
- **ADR-08 — Exportação CTI com contrato próprio.** `ori.cti.indicator.v1` carrega proveniência completa; a adoção no CTI do ORI é um adapter sobre esse contrato.
- **ADR-09 — Extensão por registro.** `register_parser(slug, classe)` permite novos parsers sem alterar o núcleo.