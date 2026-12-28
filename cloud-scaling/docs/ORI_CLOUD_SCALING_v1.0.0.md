# ORI CLOUD SCALING — Dimensionamento de infraestrutura em nuvem

- Versão: **1.0.0** · Data: **27/12/2026**
- Pacote: `ori_siem/core/ori_scaling` (Python ≥ 3.9, **somente stdlib**)
- Status: **implantado** (Fase 1, pacote único ORI CLOUD SCALING)
- Integração: console → aba **Cloud** (`console/static/js/cloud/scaling.js`)

## Changelog
- 1.0.0 (27/12/2026) — Pacote inicial: catálogo de perfis manuais (Lab, Pequeno,
  Médio, Grande, Enterprise), modelo de custo configurável, motor de auto scaling
  por regras com histerese + janela de estabilização + cooldown, guardrail de teto
  de custo com aprovação humana, modo seguro DRY-RUN por padrão, auditoria com
  motivo por métrica, simulador de séries sintéticas, CLI, especificação e
  módulo JS da tela Cloud, 17 testes unittest.

## 1. Escopo
Dimensionar a infraestrutura em nuvem do ORI SIEM — manualmente (perfis prontos)
ou automaticamente (auto scaling por regras) — com custo previsível e segurança
operacional. Nenhum nome de fabricante no produto: unidades abstratas (vCPU, GB).

## 2. Arquitetura