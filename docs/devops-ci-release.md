# DevOps, CI e Release — ORI SIEM

> Estado: pipelines prontos e validados localmente; **nenhuma release
> publicada** por este trabalho. Tag/release/push só com aprovação do Chefe.
> Guia de publicação dos repositórios: [publicacao-github-gitlab.md](publicacao-github-gitlab.md).

## Pipelines

| Gate | GitHub Actions | GitLab CI | Local |
|---|---|---|---|
| Versão/deps/Docker/compose/segredos/Dependabot | `ci.yml` job `gates` | stage `validate` | `scripts/check_gates.py` |
| Vulnerabilidades de dependências | `pip-audit -r requirements.txt` | idem | idem, se instalado |
| Testes Python 3.11/3.12/3.13 | job `testes` (matriz) | `test:python3.11/12/13` | `python3 -m unittest discover -s tests` |
| Dashboard sem CDN + sintaxe JS | job `dashboard` | stage `dashboard` | `node --check` + grep |
| Instalador Ubuntu dry-run (lab/produção) | job `installer` | stage `installer` | `bash -n` + `--dry-run` |
| Docker build + smoke endurecido (sem push) | job `docker` | — (sem dind privilegiado) | se houver Docker |
| SAST | `codeql.yml` (Python + JS, semanal) | — | — |
| SBOM CycloneDX | artefato `sbom-ci` (30 dias) | artefato do `validate` | `scripts/generate_sbom.py` |
| Atualização de dependências | Dependabot pip/docker/actions (semanal) | — | — |

Espelho completo em um comando: `./scripts/ci_local.sh`
(`SKIP_TESTS=1` pula a suíte). Ausência local de Docker/pip-audit vira
aviso explícito; no CI remoto ambos são **bloqueantes** (sem
`allow_failure`, sem job opcional).

Regras dos workflows: `permissions: contents: read` por padrão (escrita
só no job de publicação da release), actions fixadas por tag maior,
sem `pull_request_target`, timeout por job, concorrência que cancela
CI obsoleto (release nunca cancela).

### Branch protection recomendada (ao publicar)

Exigir, antes de merge em `main`: `Gates…`, `Testes Python 3.11/3.12/3.13`,
`Dashboard`, `Instalador…`, `Docker…` e CodeQL; proibir force-push;
revisor obrigatório no environment `release`.

## Dependências declaradas

- Runtime: **somente PyYAML 6.x**, em sincronia entre `pyproject.toml`
  (`[project] dependencies`) e `requirements.txt` — o gate falha se
  divergirem. Todo o resto é biblioteca padrão.
- Desenvolvimento/CI: `requirements-dev.txt` (`build`, `pip-audit`),
  espelhado em `[project.optional-dependencies] dev`. Nunca instalar
  em produção.
- Imagens: base `python:3.12-slim-bookworm` fixada por tag (Dependabot
  `docker` propõe atualizações); n8n/observabilidade fixadas por tag,
  nunca `:latest` (gate). **Antes de produção contínua:** fixar também
  por digest (`imagem:tag@sha256:…`) e registrar no changelog.

## Docker e Compose (hardening)

- `Dockerfile` multi-stage: venv só com `requirements.txt`, runtime
  mínimo (src/regras/playbooks/exemplos), `USER 10001:10001`,
  `HEALTHCHECK`, labels OCI, entrypoint `python -m siem_soar`,
  `.dockerignore` sem segredos/testes/docs.
- `docker-compose.yml` (demo CLI): build local, `network_mode: none`,
  rootfs somente-leitura + tmpfs, `cap_drop: ALL`,
  `no-new-privileges`, limites CPU/memória/PIDs, log rotacionado,
  saída em volume nomeado. Uso: `docker compose up --build`.
- `automations/n8n/docker-compose.yml` e
  `infra/observability/compose.observability.yml`: mesmo hardening,
  portas **só em 127.0.0.1**, segredos via `.env`/arquivo local nunca
  commitado. O compose gerado pelo `install.sh` segue o mesmo padrão.
- O gate `check_gates.py` trava regressões: `:latest`, falta de
  `cap_drop`/`no-new-privileges`/limites ou porta fora de localhost
  reprovam o CI.

## Versionamento

- **SemVer** (`MAJOR.MINOR.PATCH`); pré-1.0, `MINOR` pode quebrar API
  (documentar no changelog), `PATCH` só corrige.
- **Fonte única:** `siem_soar.__version__` em `src/siem_soar/__init__.py`;
  `pyproject.toml` lê via versão dinâmica do setuptools. Pacotes
  internos (`ori_api_cli`, `ori_cti_connectors`, `ori_vuln_feeds`) têm
  versão própria de módulo, independente da release do produto.
- Tag de release: `vX.Y.Z` **idêntica** à versão do núcleo
  (`check_gates.py --release-tag vX.Y.Z` reprova divergência).
- `CHANGELOG.md` (Keep a Changelog): seção `[Não lançado]` acumula;
  ao lançar, renomear para `[X.Y.Z] - AAAA-MM-DD`.

## Release: SBOM, checksums e assinatura

Fluxo (`.github/workflows/release.yml`, só em tag `v*.*.*`;
`workflow_dispatch` é ensaio sem publicar):

1. Gates + `pip-audit` + suíte completa (release não pula CI).
2. `python -m build` → sdist + wheel em `dist/`.
3. SBOM **CycloneDX 1.5** (`dist/sbom.cdx.json`, determinístico, gerado
   por `scripts/generate_sbom.py` só com biblioteca padrão) e
   `dist/SHA256SUMS` (`scripts/make_checksums.py`).
4. **Assinatura keyless Sigstore/cosign** de cada artefato
   (`cosign sign-blob --bundle`), com OIDC do GitHub — nenhum segredo
   de longa duração — mais atestação de proveniência
   (`actions/attest-build-provenance`).
5. Publicação da GitHub Release apenas no job `publish`, protegido
   pelo environment `release` (configurar revisor obrigatório).

No GitLab, `package:release` é **manual** em tag e gera os mesmos
`dist/` + SBOM + checksums como artefatos (90 dias); assinatura keyless
via OIDC do GitLab (`cosign` com `SIGSTORE_ID_TOKEN` do job) e criação
da release são passos humanos documentados — nada automático.

### Verificar uma release baixada

```bash
./scripts/verify_release.sh <diretório-dos-artefatos> vX.Y.Z
# confere SHA256SUMS e cada bundle cosign contra a (fail-closed:
# sem bundle ou sem cosign, retorna erro)
# identidade .../release.yml@refs/tags/vX.Y.Z (issuer token.actions.githubusercontent.com)
```

### Checklist de release (humano)

1. `[Não lançado]` do changelog revisado; versão do núcleo bumpada.
2. `./scripts/ci_local.sh` verde; CI remoto verde em `main`.
3. Tag `vX.Y.Z` criada e enviada **após aprovação**; acompanhar o
   workflow `Release` e aprovar o environment `release`.
4. Baixar os artefatos publicados e rodar `verify_release.sh`.
5. Anunciar só depois da verificação; rollback = retirar a release e
   publicar `PATCH` novo (nunca reutilizar tag/versão).

## Segredos no CI

Nenhum segredo é necessário para CI nem para assinar (OIDC keyless).
Tokens de publicação são os efêmeros da plataforma (`GITHUB_TOKEN` com
`contents: write` só no job `publish`; no GitLab, job manual). Segredos
de runtime (n8n, Grafana) vivem em `.env`/arquivos locais fora do Git,
cobertos por `.gitignore`/`.dockerignore` e pela varredura de segredos
óbvios do gate.
