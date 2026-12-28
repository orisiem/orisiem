# Changelog — ORI DRP & TAKEDOWN

## [1.0.0] — 2026-12-27
### Adicionado
- Cadastro de ativos protegidos por tenant (marca, domínio oficial, perfil oficial, executivo, app).
- Achados (findings) tipificados com fonte, severidade, confiança, indicadores e escore.
- Evidências por achado com hash SHA-256 e marcação de dado pessoal.
- Máquina de estados do takedown (triagem → aprovação → pacote → envio → acompanhamento → removido/recusado/reincidente/encerrado).
- Gate de aprovação humana obrigatório antes de qualquer envio (segregação: aprovador ≠ solicitante).
- Catálogo de canais oficiais por tipo de plataforma, com SLA por canal.
- Pacote de evidências gerado automaticamente (JSON + Markdown) com hash do pacote.
- Alertas de SLA (primeira resposta e resolução).
- Ponte de hunting: achado de hunting vira caso DRP com uma referência.
- Auditoria encadeada por hash (append-only) com verificação de integridade.
- Minimização LGPD (redação de e-mail/telefone/CPF) e retenção configurável.
- CLI `python -m ori_drp` e bateria de testes `unittest`.