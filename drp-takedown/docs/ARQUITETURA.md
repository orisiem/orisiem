# Arquitetura — ORI DRP & TAKEDOWN

## Camadas
- **Modelos (`models.py`)**: entidades, enums e (de)serialização estável para o banco.
- **Persistência (`store.py`)**: SQLite com DDL versionada, isolamento lógico por `tenant_id` em todas as tabelas de cliente, índices por tenant/status.
- **Auditoria (`audit.py`)**: log append-only, encadeado por hash (`prev_hash + evento canônico`), verificável por `verify_chain`.
- **Governança (`governance.py`)**: papéis aprovadores, segregação solicitante ≠ aprovador, minimização de dado pessoal (redação de e-mail/telefone/CPF/cartão), pseudonimização e retenção.
- **Catálogo de canais (`catalog.py`)**: papéis de canal oficial (registrador, registro, hospedagem, CDN, rede social, loja, buscador, lista de bloqueio, provedor de disputa, CERT, autoridade) com SLA e preferência por tipo de achado. Nenhum nome de fabricante/plataforma embutido; o contato real é configurado pelo operador.
- **Ativos e achados (`assets.py`, `findings.py`)**: inventário do que é oficial e registro dos candidatos (achados) com escore = severidade × confiança × criticidade.
- **Evidências e pacote (`evidence.py`)**: evidências tipadas por achado com SHA-256; checklist mínimo por tipo; geração de pacote JSON + Markdown com hash do pacote.
- **Takedown (`takedown.py`)**: máquina de estados, transições auditadas, gate de aprovação, registro de envio e cálculo de prazos/SLA.
- **Ponte de hunting (`hunting.py`)**: achado de hunting → achado DRP → caso DRP com uma única referência.
- **Fachada (`app.py`) e CLI (`cli.py`)**: composição e operação por linha de comando.

## Fluxo de dados
Ativo oficial + fonte (monitoramento ou hunting)
  → achado (tipo, fonte, severidade, confiança, indicadores)
  → evidências (URL, screenshot referenciada, RDAP/DNS/MX, HTML, hash)
  → caso DRP (triagem)
  → aprovação humana (papel autorizado, solicitante ≠ aprovador)
  → pacote de evidências (hash, minimização LGPD)
  → envio registrado pelo canal oficial
  → acompanhamento (solicitado → em análise → removido/recusado)
  → reincidência (removido → reincidente → novo ciclo)
  → encerramento (com data-limite de retenção)

## Máquina de estados
- triagem → aguardando_aprovacao | descartado | encerrado
- aguardando_aprovacao → aprovado | descartado | encerrado
- aprovado → pacote_gerado | encerrado
- pacote_gerado → solicitado | encerrado
- solicitado → em_analise | removido | recusado | encerrado
- em_analise → removido | recusado | encerrado
- removido → reincidente | encerrado
- reincidente → pacote_gerado | solicitado | encerrado
- recusado → aguardando_aprovacao | encerrado
- descartado e encerrado → terminais