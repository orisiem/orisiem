# Decisões de projeto (ADR resumido)

- **AD-01 — SQLite por padrão.** Zero dependência externa; o mesmo modelo relacional migra para PostgreSQL no SIEM mantendo as tabelas e o `tenant_id`.
- **AD-02 — Auditoria encadeada por hash.** Toda transição e toda escrita de serviço gera evento no `audit_log`; alteração retroativa quebra a cadeia e é detectada.
- **AD-03 — Aprovação humana obrigatória.** Nenhum envio ocorre sem `approved_by`, pacote gerado, canal oficial e papel autorizado. Segregação: solicitante não aprova o próprio pedido.
- **AD-04 — Catálogo por papel, não por marca.** Canais são descritos pelo papel (registrador, hospedagem...). O contato concreto vem da configuração do operador (RDAP/formulário público), o que evita contatos desatualizados e mantém o produto livre de nomes de fabricantes.
- **AD-05 — Só canais oficiais e meios legais.** Nada de acesso indevido, compra de dado ou retaliação; deep/dark web apenas por fonte legítima registrada como evidência.
- **AD-06 — LGPD por padrão.** Evidência marcada como pessoal é redigida no pacote; o hash SHA-256 permanece para integridade. Inclusão integral exige decisão explícita do aprovador e é auditada.
- **AD-07 — Escore simples e explicável.** severidade × confiança × criticidade; sem caixa-preta.
- **AD-08 — Hunting como cidadão de primeira classe.** O achado de hunting carrega `hunting_ref` e origina caso DRP sem redigitação.
- **AD-09 — Pacote imutável por hash e arquivo.** Regeração exige `force=True` e é auditada; o caminho e o hash ficam no caso.
- **AD-10 — SLA é alerta, não promessa.** Prazos vêm do canal e são estimativas; o sistema alerta vencimentos e não afirma remoção.