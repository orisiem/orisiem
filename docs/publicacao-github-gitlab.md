# Publicação GitHub e GitLab — ORI SIEM

> **Status:** publicado no GitHub em
> [github.com/orisiem/orisiem](https://github.com/orisiem/orisiem)
> (repositório público, branch padrão `main`, licença Apache-2.0).
> Espelho no GitLab: **pendente, ainda não confirmado**.

## O que já está no repositório

- Código, dashboards, documentação completa (inclui
  [runbook operacional](runbook-operacional.md)), licença Apache-2.0.
- GitHub Actions: `.github/workflows/ci.yml` (gates de hardening +
  `pip-audit`, Python 3.11/3.12/3.13, dashboard sem CDN, instalador
  dry-run, Docker build/smoke sem push, SBOM), `codeql.yml` e
  `release.yml` (tag `vX.Y.Z`: build, SBOM CycloneDX, SHA256SUMS,
  assinatura keyless cosign; publicação só em tag). Detalhes:
  [devops-ci-release.md](devops-ci-release.md).
- GitLab CI: `.gitlab-ci.yml` (mesmos gates/matriz + instalador dry-run;
  `package:release` manual em tag gera dist+SBOM+checksums).
- Templates de issue/PR, Dependabot, CONTRIBUTING, SECURITY, CODE_OF_CONDUCT.

## Pendências de confirmação (não presumir)

- [ ] Confirmar CI do GitHub verde (Actions) no commit publicado mais recente.
- [ ] Criar/confirmar o espelho `orisiem/orisiem` no GitLab e pipeline verde
      (test/dashboard/installer); opcionalmente configurar mirror
      GitHub → GitLab.
- [ ] Confirmar marca no INPI (classes 9/42) e domínio `orisiem.com` antes de
      uso comercial.
- [ ] Primeira release com SBOM, checksums e assinatura (ainda não há
      release/tag publicada).

## Publicar uma nova versão (mantenedor)

1. Suíte completa verde localmente e CI verde no GitHub
   (`python3 -m unittest discover -s tests -v` +
   `node --check frontend/dashboard/app.js`).
2. Atualizar `CHANGELOG.md` e a versão em `src/siem_soar/__init__.py`
   (`__version__`, fonte única; `pyproject.toml` lê dela). Ver
   [DevOps/CI/release](devops-ci-release.md).
3. Regenerar a documentação gerada:
   `python3 scripts/generate_docs_index.py` e conferir com `--check`.
4. Revisar o diff em busca de segredo, CPF ou dado real — só dados sintéticos.
5. Commit e push somente com aprovação do mantenedor; criar tag/release
   somente após os gates abaixo.

## Gates antes de release público/produção

- Corrigir ou justificar uma a uma as expected failures da suíte.
- Critérios mensuráveis e bloqueantes da meta de 98% no
  [runbook operacional](runbook-operacional.md#8-critérios-da-meta-de-98).
- Revisão jurídica de licenças de feeds/CTI e da marca.
- Nenhum dado real/cliente em repositório ou CI; apenas sintéticos.
