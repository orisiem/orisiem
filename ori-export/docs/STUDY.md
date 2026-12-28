# Estudo — Exportação em SIEMs de ponta (genérico)

Versão do documento: 1.0.0 · Data: 2026-12-27 · Produto: ORI SIEM · Pacote: ORI EXPORT

## 1. Contexto × formatos × boas práticas
(ver tabela da Parte 1 — contexto, formatos predominantes, limites usuais,
assíncrono/agendamento, marca d'água e ACL, boa prática consolidada)

## 2. Oportunidades de diferenciação
(ver tabela "Onde o ORI EXPORT faz melhor que o padrão")

## 3. Conclusões de projeto
- O artefato exportado deve ser **autoexplicativo**: contém a proveniência embutida
  (ator, papel, tenant, filtros, contagem, mascaramento e assinatura).
- O mascaramento é o **padrão**, não a exceção; desmascarar é exceção auditada.
- Exportação é sempre **por contexto** (perfil), nunca "tabela inteira".
- Volume grande vira **job assíncrono** com token, status e expiração.
- Toda exportação — inclusive a da própria auditoria — gera evento de auditoria.