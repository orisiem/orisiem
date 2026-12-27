# Changelog

Todas as mudanças relevantes do ORI SIEM serão documentadas aqui.

O formato segue, de forma simplificada, [Keep a Changelog](https://keepachangelog.com/pt-BR/1.1.0/) e versionamento semântico quando houver releases.

## [Não lançado]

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
