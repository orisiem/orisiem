# README.md — ORI SIEM · ORI DISCOVER & DEPLOY 2.15.0 (27/12/2026)

Descoberta automática de rede + planejamento/implantação assistida do ORI AGENT.
Pacote Python **somente biblioteca padrão**, código original do ORI SIEM. Nenhum nome de fabricante no produto.

## Escopo
- Descoberta ativa **apenas** em redes explicitamente autorizadas (`allowed_networks`).
- Inventário canônico de ativos (host, IP, MAC quando visível, SO + confiança, serviços, domínio, primeira/última vez visto, tenant_id).
- Plano de implantação em **dry-run** por ativo (SSH, WinRM, agentless, manual).
- Execução real somente com aprovação humana por hash + travas de ambiente + manifesto assinado.
- Auditoria encadeada de toda descoberta e de toda tentativa de instalação.

## Estrutura