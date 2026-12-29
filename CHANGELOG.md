# Changelog

Todas as mudanças relevantes do ORI SIEM serão documentadas aqui.

O formato segue, de forma simplificada, [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e versionamento semântico quando houver releases.

## [Não lançado]

## [0.11.1] - 2026-12-29

### Corrigido
- **Normalizador CEF**: cadeia de timestamp ts → rt → start → end → ingestão, com registro da origem (`timestamp_source`); quarentena só para evento realmente inválido. Medido: 9.899/10.000 eventos ingeridos, 30.153 EPS nominais e 1.979,8 EPS sustentados, com 1,01% de quarentena (somente falhas injetadas) — antes: 0 EPS e 100% de quarentena.
- **Pacote de 54 regras (ori-sig-*)**: o importador converte agregações Sigma (timeframe/count) em regras de correlação do motor e ignora escalares em `detection`, eliminando o `RuleError: seleção inválida: '5m'`. Medido: 54/54 regras importadas, 0 erros (64 regras no motor), com registro regra a regra em `adapta-regras-2026-12-27/conversao-registro.md` e prova funcional de correlação (brute force 4625).
- Suíte do repositório: 602 testes aprovados, 0 falhas (sem regressões). Detecção do laboratório segue 6/23: o pacote importado usa schema Windows e os eventos do lab são ECS — mapeamento de campos é a próxima rodada.

## [0.11.0] - 2026-12-29

### Adicionado
- **Internacionalização PT/EN**: seletor de idioma no console, no login, no PWA e na página de apresentação; a troca muda a interface e a ajuda/documentação exibida no produto; escolha persistida, padrão PT, fallback para PT nas strings sem tradução. Cobertura medida em `docs/i18n-cobertura.md`.
- **Testes de produção executados** (`testes-producao/RELATORIO-EXECUCAO.md`): carga sustentada acima de 11.800 EPS agregados no laboratório (meta 2.000), suíte com 1.445 testes aprovados e 19 falhas ambientais documentadas.
- **Defeitos registrados (correção na próxima rodada)**: normalizador CEF rejeita 100% dos eventos (campo `ts` ausente no CEF) e o pacote de 54 regras de detecção ainda não importado ao motor (detecção medida: 6/23 cenários com as 20 regras atuais).

## [0.10.0] - 2026-12-29

### Adicionado
- Módulo NTA (Gerência de Tenants e Acessos), Mapa Vivo e blindagem de dados (excluir/exportar só dos donos).

## [0.9.0] - 2026-12-28

### Adicionado
- **Console responsivo** (tablet e celular): camada de media queries sobre o CSS original — sidebar recolhivel no tablet, menu hamburguer com overlay no celular, KPIs 4-2-1 colunas, tabelas com rolagem contida, alvos de toque de 44 px e seletor de tempo em painel de largura total.
- **App instalavel (PWA)**: manifest.webmanifest, service worker com cache do app shell, botao "Instalar app" (Android) e instrucao de instalacao no iOS — o console instala na tela inicial direto do navegador, sem loja de aplicativos.

## [0.8.0] - 2026-12-27

### Adicionado
- **Modulos agrupados em 8 disciplinas** por associacao de servicos (plataforma, coleta e dados, deteccao e hunting, inteligencia/CTI, vulnerabilidades, resposta e automacao, governanca/GRC, experiencia e relatorios): administracao por disciplina no registro, com testes.
- **Salvaguardas operacionais por disciplina**: agrupamento organizacional (a mesma pessoa executa todas as tarefas, sem restricao por disciplina); acao destrutiva com confirmacao e auditoria, automacao em dry-run por padrao, menor privilegio tecnico por servico e privilegio de sistema apenas da Plataforma — travado por testes.

## [0.7.0] - 2026-12-27

### Adicionado
- **CTI Pro** (`cti-pro/`): inteligencia de ameacas completa — 34 testes.
- **GRC** (`grc/`): 17 catalogos normativos, auditoria completa, riscos — 33 testes.
- **Integracao e sincronia** (`integracao/`): barramento entre modulos com blindagem de tenants — 42 testes, bateria adversarial aprovada.
- **RuleOps** (`ruleops/`): regra habilitada gera playbook e runbook automaticamente — 18 testes.
- **Update Watch completo** (`auto-update/`): upgrade e downgrade, snapshot obrigatorio verificavel, relatorio final e rollback automatico — 52 testes.
- Tela de atualizacoes do console e agentes n8n de orquestracao (ruleops e sincronia).
- Registro de modulos: 27 modulos reais.

## [0.6.0] - 2026-12-27

### Adicionado

- ORI Agent: agente único (logs, EDR/XDR, antivírus, inventário) com módulos por política, fila local e transporte mTLS — 113/114 testes (1 erro de UDP restrito ao ambiente sandbox).
- ORI Vuln Fix: remediação assistida de vulnerabilidades (plano, aprovação por digest imutável, canário, rollback, re-teste) — 96/96 testes.
- ORI DFIR: investigação forense com cadeia de custódia e super-timeline — 20/20 testes.
- ORI Feeds: 29 fontes curadas de CTI/vulnerabilidades com governança de disco (teto 500 MB) — 41/41 testes.
- ORI DRP & Takedown: monitoramento de marca e derrubada por canais oficiais — 16/16 testes.
- ORI Discover & Deploy: descoberta de rede autorizada e implantação automática planejada — 46/46 testes.
- ORI Export: exportação governada (CSV, JSON, TXT, HTML/PDF, SVG, PNG, XLSX) com máscara LGPD — 25/25 testes.
- ORI Cloud Scaling: dimensionamento e autoescala de nuvem com teto de custo e aprovação — 18/18 testes.
- ORI Módulos + Instaladores: 22 módulos selecionáveis, resolvedor de dependências, perfis, pacote por cliente e instaladores completo/seletivo com assistente gráfico (Linux e Windows Server) — 145/147 testes (2 dependem de disco real em /tmp).
- RCA (causa raiz automática) 14/14, Observabilidade 23/23, Risco de entidade 25/25, Camada de dados 17/17.
- Site de apresentação do produto em site/index.html.
- Agentes n8n de orquestração, saúde e por função (novas e anteriores).

### Corrigido

- Discover/ORIQL: histograma com soma zero, durações coladas (1h/15m) no tokenizador, alias explícito no validador e count puro no timechart — 30/30 testes.
- Console v4.3 com seletor de período global e CI verde (594 testes do núcleo).


### Corrigido

- Instalador Ubuntu Server: identidade/diretórios criados antes do venv (instalação nova nativa falhava no `chown` para grupo inexistente), validação real de CIDR/porta/bind (incl. recusa de `0.0.0.0/0`), uninstall não exige mais `--acknowledge-no-tls`, upgrade preserva mode/runtime/bind/porta/UFW instalados e linhas extras da config, troca de runtime derruba o contêiner antigo, healthcheck aguarda o serviço responder e usa `curl` (runtime em contêiner não tem Python no host), `write_file` não afrouxa permissões do diretório pai, setgid do checkout não vaza para a árvore instalada e segredos do checkout (`.env`, chaves) não são copiados.
- CI Python (GitHub Actions e GitLab CI) falhava em ambiente limpo com `ModuleNotFoundError: yaml`: PyYAML agora declarada em `pyproject.toml`/`requirements.txt`, instalada nos dois CIs e pelo `install.sh` (`python3-yaml` + venv com system-site-packages). README atualizado (286 testes, URL oficial, instalação com dependências).

### Adicionado

- Instalador Ubuntu Server: backup com sidecar SHA-256, cifra opcional GPG simétrico AES-256 (`--encrypt`/`--passphrase-file`), retenção (`--keep`), `verify-backup` e `restore` validado (checksum, manifesto, somente árvores do ORI SIEM, sem links/setuid/`../`, backup pré-restore), staging sem tocar no host (`--root-prefix`), `--disable-ufw`, `--container-image`, `--wait` e testes de ciclo de vida em staging (nativo/Docker/Podman).
- DevOps/CI/release: `Dockerfile` multi-stage não-root + `.dockerignore`, hardening de todos os compose (cap_drop, no-new-privileges, limites, portas só localhost, imagens fixadas — n8n saiu de `:latest`), gates bloqueantes (`scripts/check_gates.py`) e `pip-audit` nos dois CIs, CodeQL, Dependabot pip/docker/actions, SBOM CycloneDX determinístico, checksums SHA-256, assinatura keyless cosign + proveniência em release por tag `vX.Y.Z`, espelho local `scripts/ci_local.sh`, verificação `scripts/verify_release.sh` e guia `docs/devops-ci-release.md`. Versão com fonte única (`siem_soar.__version__` 0.5.0; `pyproject.toml` dinâmico, corrigindo a divergência 0.4.0 × 0.5.0).

- Runbook operacional (`docs/runbook-operacional.md`): instalação e validação passo a passo, rotina diária/semanal do SOC, manutenção, troubleshooting, critérios mensuráveis da meta de qualidade de 98% (ainda não atingida, pendências listadas) e tabela de comandos testados/não testados.
- README, suporte, segurança, conduta, contribuição e guias atualizados para o repositório público oficial `github.com/orisiem/orisiem` (removidas referências obsoletas ao estado pré-publicação e URL placeholder); documento de publicação refeito com pendências honestas (CI público a confirmar, espelho GitLab pendente).

- Estrutura profissional de repositório GitHub.
- README com identidade visual, arquitetura, funcionalidades, instalação, uso, testes e roadmap.
- Templates de issue e pull request.
- GitHub Actions para testes Python e verificação do dashboard.
- Guias de contribuição, conduta, segurança e suporte.
- Documentação organizada de arquitetura, dashboards, CTI/feeds e roadmap.
- Documentação completa do código: docstrings, módulos, API/CLI, fluxos, regras/playbooks, testes/exemplos, decisões, glossário e guia do desenvolvedor.
- Multi-tenancy com isolamento por cliente/ambiente, administração centralizada de especialistas, IAM RBAC+ABAC, papéis N1/N2/N3/CTI/auditor/cliente, MFA/OIDC/SAML (interfaces), sessões revogáveis, chaves por tenant, break-glass e auditoria encadeada por hash.
- Gerador determinístico de índice e referência pública por AST (`scripts/generate_docs_index.py`).

## [0.4.0] - 2026-12-25

### Adicionado

- Ingestão universal de logs com detecção automática por registro.
- Normalização ECS/OCSF-like, quarentena, qualidade/confiança e schema evolution.
- Centro de comando SOC/NOC com 15 telas operacionais e dados sintéticos.
- Módulo CTI offline com IOCs, dedupe, confiança, expiração e allowlist.
- Conectores mock de CTI e vulnerabilidades.
- Score explicável de vulnerabilidade e risco.
- Correlação, regras YAML e playbooks SOAR com dry-run/aprovação.
- Suíte com 250 testes executados e 22 expected failures documentadas.

## [0.1.0] - 2026-12-25

### Adicionado

- MVP inicial SIEM+SOAR original.
- Ingestão JSON/JSONL e syslog.
- Correlação inicial e playbook simulado.
- Documentação inicial de produto, arquitetura e roadmap.
