# docs/CHANGELOG.md — ORI SIEM (documento versionado)

## 2.15.0 — 27/12/2026 — ORI DISCOVER & DEPLOY (pacote único)

### Adicionado
- Pacote Python `ori_discover` (stdlib only) com motor de descoberta, modelo de inventário,
  planejador dry-run, executor com aprovação, manifesto assinado e auditoria encadeada.
- CLI `discover`, `plan`, `apply`, `inventory` (list/stats/export/reconcile), `audit verify`.
- Testes automatizados (unittest) com sonda simulada, sem rede real.
- Documentação: README, ARQUITETURA, DECISOES, MANUAL, SEGURANCA, TESTES, LIMITACOES, ESTUDO.
- Exemplo de configuração `config/ori-discover.example.json`.

### Implantado x pendente (escopo 2.15)
- Implantado: descoberta ativa, identidade/AD via DNS SRV, inventário com first/last seen,
  sugestão de método, dry-run, execução com aprovação, auditoria verificável, reconciliação CMDB.
- Pendente: descoberta passiva, topologia L2, IPv6, assinatura assimétrica, helpers WinRM/agentless
  (executáveis do servidor ORI), UI de aprovação.

### Consolidação herdada
- O bloco consolidado de **Fase 1 e Pacotes 2.1 a 2.14** è mantido no documento mestre
  `docs/CHANGELOG.md` do repositório ORI SIEM. Este pacote **acrescenta** o registro 2.15.0
  sem alterar os anteriores; a versão, a data (27/12/2026) e a distinção
  implantado × pendente seguem o padrão do mestre.