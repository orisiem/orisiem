<!-- docs/LIMITACOES.md -->
# Limitações conhecidas (versão 1.0.0)

- Parsers cobrem formatos abertos (texto/syslog, CSV/TSV/JSON, bodyfile). Formatos binários de artefatos de sistema operacional, navegador, e-mail ou contêineres forenses não são interpretados nesta versão; artefatos desses tipos devem ser exportados em CSV/JSON por ferramenta externa e então ingeridos como evidência.
- A aquisição é registro/orquestração: o módulo não cria imagem, não captura memória e não bloqueia escrita no dispositivo; o método e o checklist documentam essas etapas.
- Sem linha de comando de pesquisa livre no índice de eventos; filtros são por período, entidade, fonte e prefixo de ação.
- Timestamps syslog sem ano exigem ano explícito; sem ele a linha é rejeitada e registrada como erro do artefato.
- A deduplicação por chave determinística pode ocultar eventos legítimos idênticos no mesmo segundo; use `--no-dedupe` quando a contagem por evidência for relevante.
- A integridade da custódia é verificável por encadeamento de hash dentro do banco; a proteção contra troca deliberada do arquivo SQLite exige backup externo e corporativo do próprio banco.
- CTI: o contrato `ori.cti.indicator.v1` é exportado; o envio efetivo ao CTI depende do adaptador de integração no ORI SIEM.
- Sem criptografia em repouso no banco SQLite nesta versão; recomenda-se volume protegido na implantação.