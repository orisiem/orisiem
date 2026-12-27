# Dashboards ORI SIEM

O dashboard é o centro de comando SOC/NOC do ORI SIEM: uma área de operação pensada para analistas N1/N2/N3, coordenação, liderança e equipes enxutas.

## Telas

1. Centro de Comando
2. Executivo
3. Operações/Alertas
4. CTI
5. Vulnerabilidades
6. Ativos/ASM
7. Identidade/UEBA
8. Rede/NDR
9. Endpoint/EDR
10. Cloud
11. OT
12. SOAR/Playbooks
13. SLA/MTTR
14. MITRE ATT&CK
15. Compliance LGPD/ISO
16. Administração IAM & Tenants (multi-tenant, RBAC/ABAC, federação, sessões, break-glass)

## Recursos operacionais

- Menu lateral com ícones e badges recalculados por tenant/ambiente e após
  cada ação aprovada (sino de críticos, hero e KPIs acompanham a fila real).
- Contexto isolado no topo (cliente/tenant, ambiente, papel): trocar recarrega
  fila, KPIs, busca, drawer, modal e auditoria só daquele cliente, sem misturar.
- Busca global com atalho `/`, combobox por teclado e tolerância a acento
  ("critica" encontra "Crítica"), restrita ao tenant ativo.
- Fila de alertas priorizada por score, severidade, SLA e responsável, com
  filtros de status/severidade/domínio/período, ordenação e seleção em massa
  ("Selecionar visíveis" respeita os filtros; atribuir/escalonar em lote).
- KPIs clicáveis (drawer mostra o mesmo valor do cartão, já escalado por
  tenant/período) e drawer de detalhes de alertas, linhas, MITRE e saúde.
- Mapa MITRE ATT&CK clicável.
- Mapa operacional de usuários, perímetro, identidade, servidores, cloud e OT,
  com ativos rotulados pelo tenant ativo.
- Ações rápidas e escalação com modal de aprovação, impacto, rollback e
  dry-run padrão (dry-run não altera status nem limpa a seleção em massa).
- Auditoria recente por tenant e exportação de evidências simulada.
- Acessibilidade, teclado, responsividade e impressão da tela ativa.

## Executar

```bash
cd frontend/dashboard
python3 -m http.server 8000
# http://localhost:8000
```

## Limitações atuais

Dados 100% sintéticos, sem backend, autenticação real ou persistência;
RBAC/ABAC e federação são simulados localmente. A integração com API local e
WebSocket está no roadmap.

## Testes de renderização

```bash
node --test frontend/dashboard/dashboard.test.js   # Node puro, sem CDN/rede
python3 -m unittest tests.test_dashboard_render    # mesmo suíte via Python
```

Os render tests carregam o `app.js` real num stub mínimo de DOM e cobrem as
16 telas, contadores/badges, dry-run de escalação, seleção em massa, busca,
drawer, modal, filtros e troca de tenant.

Documentação detalhada: [frontend/dashboard/README.md](../frontend/dashboard/README.md).
