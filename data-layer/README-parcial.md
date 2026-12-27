# ORI SIEM — Camada de Dados (Pacote 07)

Versão: 1.0.0 · Data: 2026-12-27 · Status: entregue

## 1. Escopo do pacote

Este pacote entrega **somente a Camada de Dados** do ORI SIEM:

1. Estratégia de índices por camada (Hot / Cold / Frozen), rotação e dimensionamento.
2. Normalização — 2 agentes n8n novos: qualidade de normalização e detector de schema drift com modo seguro.
3. Armazenamento em camadas — reforço do tiering: políticas por tenant/fonte, migração com hash SHA-256 antes/depois, busca cross-tier e thaw auditado.
4. Backup agendado, criptografado (AES-256-GCM), com verificação de integridade e relatório.
5. Snapshot por camada/tenant (ponto no tempo), retenção, restauração **apenas com aprovação humana** e teste periódico de restauração.

Não altera escopo já entregue; apenas integra a esta camada.

## 2. Arquitetura de dados
