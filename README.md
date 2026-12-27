<p align="center">
  <img src="docs/assets/ori-siem-logo.webp" alt="Logotipo ORI SIEM — ondas formando olho e escudo" width="280">
</p>

<h1 align="center">ORI SIEM</h1>

<p align="center">
  <strong>Veja. Decida. Responda. Prove.</strong><br>
  SIEM + SOAR open source, original, em português, para PMEs, MSSPs e SOCs que precisam de operação simples, auditável e soberana.
</p>

<p align="center">
  <img alt="Status: MVP" src="https://img.shields.io/badge/status-MVP-blue">
  <img alt="Python 3.11+" src="https://img.shields.io/badge/Python-3.11%2B-3776AB?logo=python&logoColor=white">
  <img alt="Licença Apache-2.0" src="https://img.shields.io/badge/licen%C3%A7a-Apache--2.0-green">
  <img alt="Testes" src="https://img.shields.io/badge/testes-286%20passando-brightgreen">
  <img alt="Dados sintéticos" src="https://img.shields.io/badge/dados-sint%C3%A9ticos-lightgrey">
</p>

> **Orí**, em iorubá, remete a cabeça, consciência e intuição. No ORI SIEM, é o cérebro operacional que enxerga eventos, correlaciona risco, decide com o analista e registra evidência.

> ⚠️ **Estado atual:** MVP em desenvolvimento, publicado no repositório público oficial [github.com/orisiem/orisiem](https://github.com/orisiem/orisiem). Ainda não é produto de produção e a marca deve passar por verificação formal antes do uso comercial. Não use dados reais de clientes em laboratório sem avaliação de privacidade, segurança e base legal. Operação passo a passo, troubleshooting e critérios da meta de qualidade de 98%: [Runbook operacional](docs/runbook-operacional.md).

## Por que ORI SIEM?

Ferramentas tradicionais podem ser caras, complexas, presas a fornecedor ou difíceis de operar para equipes enxutas. O ORI SIEM nasce com outra proposta:

- **Operação primeiro:** fila priorizada, contexto em um clique e ações com aprovação.
- **Vendor-agnostic:** logs de qualquer fonte, normalizados automaticamente.
- **CTI e vulnerabilidades no caso:** IOC, KEV, EPSS, CVSS, exposição e criticidade juntos.
- **SOAR seguro:** dry-run por padrão, aprovação humana, rollback e auditoria.
- **Soberania e previsibilidade:** auto-hospedável, código aberto e exportação sem pedágio.
- **Brasil no centro:** pt-BR, LGPD, ISO 27001 e realidade de PMEs/MSSPs desde o desenho.

## Funcionalidades do MVP

### Logs universais e normalização automática

Aceita registros misturados no mesmo arquivo/fluxo e detecta o formato por evento:

- JSON, JSONL e wrappers de eventos;
- Syslog RFC 3164 e RFC 5424;
- CEF e LEEF;
- CSV/TSV;
- XML e Windows Event XML/JSON;
- `key=value`;
- Apache/Nginx;
- AWS CloudTrail, Azure e GCP;
- firewall, proxy, DNS, e-mail, EDR e OT;
- texto livre com extração de entidades.

A normalização produz campos canônicos em estilo ECS, projeção OCSF-like, severidade unificada, timestamps em UTC, MITRE ATT&CK inferido, score de qualidade/confiança, quarentena segura e schema evolution sem perder campos desconhecidos.

Detalhes: [Ingestão e normalização](docs/ingestao-normalizacao.md).

### Detecção e correlação

- Regras declarativas originais em YAML, inspiradas em conceitos públicos de detecção sem copiar conteúdo proprietário.
- Correlações de força bruta, sucesso após falhas, port scan, password spraying e sequências temporais.
- Agrupamento de alertas e priorização por risco, SLA e contexto.

### CTI e feeds de ameaça

- IOCs JSON, JSONL, CSV e STIX-like, com dedupe, confiança, expiração, allowlist e match contra eventos.
- Conectores mock/offline para MISP, OpenCTI, OTX, AbuseIPDB, URLhaus, MalwareBazaar e ThreatFox.
- Arquitetura preparada para STIX/TAXII e feeds oficiais, sempre respeitando licença, termos, TTL, proveniência e confiança de cada fonte.

Detalhes: [CTI](docs/cti.md) e [Feeds CTI e vulnerabilidades](docs/feeds-cti-vulnerabilidades.md).

### Vulnerabilidades e exposição

- Conectores mock/offline para CVE/NVD, CISA KEV, EPSS, OSV e GitHub Advisory.
- Score explicável combinando exploração conhecida, probabilidade, severidade, exposição e criticidade do ativo.
- Priorização orientada por risco: **KEV > contexto de exploração > EPSS + CVSS + exposição + criticidade**.

### SOAR seguro

- Playbooks YAML.
- Dry-run por padrão.
- Aprovação humana obrigatória para ações destrutivas.
- Conectores simulados/auditáveis no MVP.
- Registro de decisão, impacto e rollback esperado.

### Multi-tenant e IAM avançado

- Isolamento forte por cliente/ambiente em ingestão, eventos, alertas, casos, CTI, vulnerabilidades e dashboards; correlação nunca mistura clientes.
- Administração centralizada de especialistas com concessões por tenant/ambiente e validade.
- RBAC+ABAC deny-by-default: platform admin, tenant admin, SOC manager, analistas N1/N2/N3, CTI, auditor e cliente somente leitura.
- `platform_admin` não lê dados de cliente; break-glass temporário, aprovado e auditado.
- MFA, interfaces OIDC/SAML, sessões revogáveis, chaves por tenant e auditoria encadeada por hash.

Detalhes: [Multi-tenant e IAM](docs/multi-tenant-iam.md).

### Agentes n8n

26 workflows importáveis cobrindo ingestão, CTI, vulnerabilidades, alertas,
SOAR com aprovação humana, tickets, notificações, dashboards, backup,
healthcheck, qualidade, GitHub/GitLab CI, cloud, relatórios, EDR/NDR/CSPM/OT
e compliance — sem credenciais embutidas. Detalhes: [n8n](docs/n8n.md).

### Dashboards operacionais

Centro de comando SOC/NOC local, sem CDN e com dados sintéticos:

- Centro de Comando;
- Executivo;
- Operações/Alertas;
- CTI;
- Vulnerabilidades;
- Ativos/ASM;
- Identidade/UEBA;
- Rede/NDR;
- Endpoint/EDR;
- Cloud;
- OT;
- SOAR/Playbooks;
- SLA/MTTR;
- MITRE ATT&CK;
- Compliance LGPD/ISO.

Inclui busca global, fila priorizada, mapa MITRE, mapa operacional, drawer de detalhes, ações rápidas com aprovação, acessibilidade e layout responsivo.

Detalhes: [Dashboard](frontend/dashboard/README.md).

## Arquitetura

```mermaid
flowchart LR
    A[Fontes de log] --> B[Coletores / Agente]
    B --> C[Gateway seguro]
    C --> D[Detecção de formato]
    D --> E[Normalização ECS / OCSF]
    E --> F[Enriquecimento CTI + ativos + identidade]
    F --> G[Correlação e detecção]
    G --> H[Alertas e casos]
    H --> I[Dashboards SOC]
    H --> J[SOAR com aprovação]
    J --> K[EDR / Firewall / IAM / ITSM]
    E --> L[(Armazenamento quente e frio)]
    F --> M[(CTI / Vulnerabilidades)]
```

Arquitetura-alvo: coletores leves, fila durável, normalização OCSF, busca quente, armazenamento frio em Parquet/Iceberg, PostgreSQL para casos, motor de workflow durável, OIDC/MFA/RBAC-ABAC, multi-tenancy testado, observabilidade da própria plataforma e evidência verificável.

Detalhes: [Arquitetura](docs/arquitetura.md).

## Instalação rápida

Requisitos do MVP:

- Python 3.11 ou superior;
- Git;
- navegador moderno para o dashboard;
- PyYAML 6.x (única dependência externa do núcleo; declarada em `pyproject.toml` e `requirements.txt`).

```bash
git clone https://github.com/orisiem/orisiem.git
cd orisiem
python3 --version
python3 -m pip install -r requirements.txt
python3 -m unittest discover -s tests -v
```


### Ubuntu Server (instalação automática)

```bash
./install.sh install --dry-run --mode lab --yes
sudo ./install.sh install --mode lab --yes
sudo ./install.sh healthcheck
```

O instalador é idempotente e configura usuário de serviço, permissões,
`systemd`, healthcheck, upgrade (preservando a configuração instalada) e
desinstalação, com opções nativa, Docker, Podman e UFW restrito por origem.
Backup gera checksum SHA-256 e pode ser cifrado (GPG AES-256); o restore
valida checksum e conteúdo antes de extrair. Detalhes:
[Instalação no Ubuntu Server](docs/instalacao-ubuntu-server.md).

## Uso

### Demonstração do backend MVP

```bash
python3 backend/mvp.py --demo
```

### Processar eventos e IOCs

```bash
PYTHONPATH=src python3 -m siem_soar \
  --eventos exemplos/eventos.jsonl \
  --iocs exemplos/iocs.json \
  --tenant cliente-a --ambiente prod
```

### Processar logs misturados

```bash
PYTHONPATH=src python3 -m siem_soar \
  --eventos exemplos/formatos/logs-mistos.log \
  --timezone America/Sao_Paulo \
  --mostrar-eventos
```

### Dashboard

```bash
cd frontend/dashboard
python3 -m http.server 8000
# Abra http://localhost:8000
```

Também é possível abrir `frontend/dashboard/index.html` diretamente no navegador.

### Docker Compose de laboratório

```bash
docker compose up --build
```

A imagem (`Dockerfile` multi-stage, usuário não-root) roda a demo CLI sobre `exemplos/eventos.jsonl` e sai; o compose aplica rootfs somente-leitura, `cap_drop: ALL`, `no-new-privileges`, limites de CPU/memória/PIDs e `network_mode: none`. Use apenas dados sintéticos em laboratório. (Build/smoke Docker rodam no CI do GitHub; neste ambiente local sem Docker o comando segue pendente de validação em host com Docker — ver [runbook](docs/runbook-operacional.md#9-comandos-testados-nesta-revisão) e [DevOps/CI/release](docs/devops-ci-release.md).)

## Testes e qualidade

```bash
python3 -m unittest discover -s tests -v
node --check frontend/dashboard/app.js
```

Estado verificado em 25/12/2026:

- **286 testes executados**;
- suíte aprovada;
- **22 expected failures** documentadas para comportamentos ainda em evolução;
- sintaxe JavaScript do dashboard aprovada.

O CI em `.github/workflows/ci.yml` (GitHub) e `.gitlab-ci.yml` (GitLab) instala as dependências declaradas (`requirements.txt`; CI também `requirements-dev.txt`), roda gates de hardening/versão/segredos (`scripts/check_gates.py`), `pip-audit`, testes Python 3.11/3.12/3.13, dashboard sem CDN, instalador em dry-run e (no GitHub) build/smoke Docker sem push e CodeQL. Espelho local: `./scripts/ci_local.sh`. Release por tag `vX.Y.Z` com SBOM CycloneDX, checksums e assinatura keyless: [docs/devops-ci-release.md](docs/devops-ci-release.md).

## Estrutura do repositório

```text
.
├── .github/                 # CI, templates e automação do GitHub
├── agente/                  # Agente/coletor local
├── backend/                 # MVP executável
├── coletores/               # Coletores e integrações
├── docs/                    # Arquitetura, guias e decisões
├── exemplos/                # Fixtures sintéticas
├── frontend/dashboard/      # Centro de comando SOC/NOC
├── playbooks/               # Playbooks SOAR YAML
├── regras/                  # Regras de detecção YAML
├── scripts/                 # Benchmarks e utilitários
├── src/
│   ├── siem_soar/           # Núcleo: ingestão, correlação, CTI, SOAR
│   ├── ori_api_cli/         # API/CLI
│   ├── ori_cti_connectors/  # Conectores CTI
│   └── ori_vuln_feeds/      # Feeds de vulnerabilidades
└── tests/                   # Testes automatizados
```

## Roadmap

### Agora — MVP operacional

- [x] Ingestão universal e normalização automática
- [x] Correlação e regras YAML
- [x] CTI offline e conectores mock
- [x] Vulnerabilidades e score de risco
- [x] SOAR com dry-run e aprovação
- [x] Dashboards SOC/NOC
- [ ] Ligar dashboard à API local
- [ ] Persistência e casos investigáveis

### Próximo — piloto

- [ ] Autenticação OIDC/MFA e RBAC
- [ ] Multi-tenancy testado
- [ ] Coletores e agente empacotados
- [ ] Feeds reais BYOK com cofre de segredos
- [ ] Pilotos com PMEs/MSSPs usando dados autorizados
- [x] Hardening de Docker/Compose, SBOM, checksums, assinatura keyless e pipeline de release (primeira release ainda não publicada)

### Depois — plataforma completa

- [ ] XDR/UEBA/NDR integrados
- [ ] ASM e gestão contínua de exposição
- [ ] DFIR e evidência verificável
- [ ] Cloud, identidade, e-mail e OT
- [ ] Marketplace de conectores, regras e playbooks
- [ ] Alta disponibilidade e escala horizontal

Detalhes: [Roadmap](docs/roadmap.md).

## Operação e suporte

- [Runbook operacional](docs/runbook-operacional.md) — instalação passo a passo, rotina diária/semanal, manutenção, troubleshooting e critérios mensuráveis da meta de 98% (ainda não atingida; pendências listadas sem maquiagem).
- [Guia rápido](docs/guia-rapido.md) e [instalação no Ubuntu Server](docs/instalacao-ubuntu-server.md).
- Bugs e propostas: [issues do repositório oficial](https://github.com/orisiem/orisiem/issues); vulnerabilidades pelo canal privado descrito em [SECURITY.md](SECURITY.md).

## Documentação do código

- [Índice completo](docs/indice.md)
- [Módulos](docs/modulos.md) e [referência pública gerada](docs/referencia-codigo.md)
- [API e CLI](docs/api-cli.md), [fluxos](docs/fluxos.md) e [regras/playbooks](docs/regras-playbooks.md)
- [Guia do desenvolvedor](docs/guia-desenvolvedor.md), [decisões técnicas](docs/decisoes-tecnicas.md) e [glossário](docs/glossario.md)

Regenere índice/referência após mudar docstrings ou documentos: `python3 scripts/generate_docs_index.py`.

## Segurança e privacidade

- Nunca envie segredos, tokens, senhas, CPF ou dados reais em issues, logs ou fixtures.
- Use somente IPs de documentação, domínios `.invalid` e CVEs fictícios em exemplos.
- Ações destrutivas devem nascer em dry-run e exigir aprovação humana.
- Feeds externos só devem ser usados conforme licença e termos da fonte.
- Vulnerabilidades do próprio ORI SIEM devem seguir [SECURITY.md](SECURITY.md), sem divulgação pública antes da correção.

## Contribuição

Contribuições são bem-vindas: código, testes, documentação, regras, playbooks, conectores, acessibilidade e tradução.

Leia [CONTRIBUTING.md](CONTRIBUTING.md) e o [Código de Conduta](CODE_OF_CONDUCT.md) antes de abrir issue ou pull request.

## Licença

Distribuído sob a licença [Apache-2.0](LICENSE).

O código é original. Conceitos públicos de SIEM, SOAR, CTI, MITRE ATT&CK, ECS e OCSF podem inspirar interoperabilidade, mas código, regras, textos e ativos proprietários de terceiros não devem ser copiados para este repositório.

## Aviso

O ORI SIEM é uma ferramenta de apoio à operação de segurança. Ele não substitui análise humana, governança, resposta a incidentes, validação jurídica ou controles compensatórios. Decisões de bloqueio, isolamento, reset de credencial e outras ações de impacto devem ser aprovadas por responsáveis autorizados.
