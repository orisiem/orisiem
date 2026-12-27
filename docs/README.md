# Documentação ORI SIEM

## Comece aqui

- [Guia rápido](guia-rapido.md) — instalar, rodar demo, processar logs e abrir dashboard.
- [Arquitetura](arquitetura.md) — visão atual e arquitetura-alvo.
- [Roadmap](roadmap.md) — fases, prioridades e critérios de evolução.
- [Índice completo](indice.md) — todos os documentos, gerado automaticamente.

## Operação

- [Runbook operacional](runbook-operacional.md) — passo a passo de instalação/validação, rotina do SOC, manutenção, troubleshooting, critérios da meta de 98% e comandos testados.
- [Publicação GitHub/GitLab](publicacao-github-gitlab.md) — estado da publicação e gates de release.

- [Instalação no Ubuntu Server](instalacao-ubuntu-server.md) — instalador automático/idempotente, systemd, Docker/Podman/UFW, backup, upgrade e healthcheck.
- [Dashboards](dashboards.md) — centro de comando SOC/NOC e telas especializadas.
- [Ingestão e normalização](ingestao-normalizacao.md) — todos os formatos de log e normalização automática.
- [CTI](cti.md) — IOCs offline, confiança, expiração e match.
- [Feeds CTI e vulnerabilidades](feeds-cti-vulnerabilidades.md) — fontes prioritárias, licenças e governança.
- [Multi-tenant e IAM](multi-tenant-iam.md) — isolamento por cliente, RBAC+ABAC, MFA/OIDC/SAML, break-glass e auditoria.
- [Agentes n8n](n8n.md) — 26 workflows importáveis: ingestão, CTI, SOAR com aprovação, CI, cloud, relatórios e compliance.

## Código e desenvolvimento

- [Módulos](modulos.md) — responsabilidade de cada pacote e arquivo principal.
- [Referência do código](referencia-codigo.md) — API pública gerada das docstrings.
- [API e CLI](api-cli.md) — uso programático e comandos locais/offline.
- [Fluxos](fluxos.md) — log até alerta, CTI, vulnerabilidades, dashboard e falhas.
- [Cenários SOC](cenarios-soc.md) — brute force, ransomware, phishing, exfiltração, cloud, OT, KEV, SLA/MTTR e multi-tenant ponta a ponta.
- [Regras e playbooks](regras-playbooks.md) — sintaxe, segurança e checklist.
- [Testes e exemplos](testes-exemplos.md) — mapa da suíte, fixtures e benchmarks.
- [Decisões técnicas](decisoes-tecnicas.md) — ADRs e decisões pendentes.
- [Glossário](glossario.md) — termos do produto e de cybersecurity.
- [Guia do desenvolvedor](guia-desenvolvedor.md) — ambiente, padrões e entrega.
- [MVP executável e testes](mvp-executavel-e-testes.md)
- [Contribuição](../CONTRIBUTING.md)
- [Segurança](../SECURITY.md)
- [Changelog](../CHANGELOG.md)

## Princípios

1. Operação simples para analistas reais.
2. Código original e interoperável.
3. Dados sintéticos em exemplos e testes.
4. SOAR seguro: dry-run, aprovação, rollback e auditoria.
5. CTI/vulnerabilidades com proveniência, licença e TTL.
6. Privacidade e LGPD desde o desenho.
