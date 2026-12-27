# Supply chain e licenças — ORI SIEM

> Auditoria de 2026-12-25 sobre o repositório local (nada publicado).
> Este documento é inventário e política operacional, **não é parecer
> jurídico**. Termos de feeds e componentes mudam: reconfirme na fonte
> oficial antes de ativar feed, embutir componente ou vender serviço.

## Resumo executivo

- O **núcleo é original e Apache-2.0**, com **uma única dependência de
  runtime**: PyYAML 6.x (MIT). Frontend sem CDN, sem `package.json`,
  sem dependência JS. Conectores CTI/vulnerabilidades são parsers/mock
  offline: **nenhum dado de feed de terceiro está no repositório**
  (fixtures sintéticas, domínios `.invalid`, IPs de documentação).
- O risco de licença **não está no núcleo**, e sim em três bordas:
  1. **n8n** (automação opcional): Sustainable Use License (fair-code,
     **não é open source OSI**) — restringe hospedar/oferecer a terceiros;
  2. **Grafana** (observabilidade opcional): AGPL-3.0 — ok sem modificação
     interna; modificar + oferecer via rede dispara obrigações;
  3. **Feeds CTI "gratuitos"**: abuse.ch (URLhaus/ThreatFox/MalwareBazaar),
     AbuseIPDB e AlienVault OTX têm gratuidade **não comercial** —
     uso em produto/MSSP pode exigir assinatura/contrato. Ver matriz.
- Supply chain: Dependabot (pip/docker/actions/terraform), CodeQL
  (Python + JS), `pip-audit` e SBOM CycloneDX no CI. Falta, antes de
  release público: pin por **digest** das imagens, lockfile com hashes,
  secret scanning/push protection ativados no GitHub (configuração do
  repositório, não vai no código), assinatura de artefatos e SBOM da
  imagem final (Syft/Trivy), além do SBOM declarado.

## Matriz — componentes de software

| Componente | Onde | Licença | Redistribuir/embutir | Risco / ação |
|---|---|---|---|---|
| ORI SIEM (núcleo, dashboard, regras, docs) | repo | Apache-2.0 | Sim, com LICENSE+NOTICE | Baixo. Manter NOTICE atualizado |
| PyYAML ≥6,<7 | runtime (`requirements.txt`, `pyproject.toml`) | MIT | Sim, com aviso de copyright | Baixo. Única dep. de runtime; aparece no SBOM com licença |
| setuptools ≥68 | build (`pyproject.toml`) | MIT | Só build | Baixo. Teto de major a definir |
| build, pip-audit | dev/CI (`requirements-dev.txt`) | MIT / Apache-2.0 | Não vão em produção | Baixo. Transitivas só no CI |
| Python 3.11–3.13 / imagem `python:3.12-slim-bookworm` | runtime/CI/Dockerfile | PSF-2.0 (+ pacotes Debian próprios) | Sim | Baixo. Fixar digest antes de release |
| Node.js 20 (só `node --check`) | CI | MIT | Não distribuído | Baixo |
| GitHub Actions (checkout/setup-*/upload-artifact/build-push) | CI | MIT (build-push/setup-buildx: Apache-2.0/MIT) | Não distribuído | Médio-baixo: pin por tag maior (`@v4`); considerar pin por SHA |
| CodeQL Action | CI | MIT (uso do CodeQL sujeito aos termos GitHub) | Não distribuído | Baixo em repo público; repo privado pode exigir GHAS |
| n8n (imagem fixada, workflows JSON originais) | `automations/n8n/` opcional | **Sustainable Use License 1.0 (fair-code, não OSI)** | Uso interno próprio: sim. **Hospedar para clientes/MSSP ou white-label: exige acordo comercial** | **Alto se virar oferta a terceiros.** Workflows nossos são Apache-2.0; a plataforma, não. Não anunciar o conjunto como "100% open source" |
| Prometheus + node-exporter | `infra/observability/` opcional | Apache-2.0 | Sim, com avisos | Baixo. Tags fixadas; falta digest |
| Grafana 11.4.0 | `infra/observability/` opcional | **AGPL-3.0-only** | Uso interno sem modificar: ok. Modificar e oferecer via rede: publicar fonte correspondente | Médio. Não embutir em produto fechado; manter como componente separado e substituível |
| Terraform CLI | IaC lab | BUSL-1.1 (HashiCorp) | Não distribuído | Médio-baixo. Preferir **OpenTofu (MPL-2.0)** como caminho documentado |
| Providers `oracle/oci`, `hetznercloud/hcloud` | `infra/terraform/` | MPL-2.0 | Não distribuídos | Baixo. Teto de major aplicado; commitar `.terraform.lock.hcl` no 1º `init` |
| Ansible + coleção `community.general` | `infra/ansible/` | GPL-3.0-or-later (coleção) | Não distribuído; só automação do operador | Baixo. Coleção agora declarada em `requirements.yml` |
| Ubuntu 24.04 / pacotes apt (ufw, fail2ban, docker.io…) | instalador/lab | Licenças próprias por pacote (GPL etc.) | Instalados no host do operador, não redistribuídos | Baixo. Se um dia houver appliance/imagem própria, inventariar pacotes de SO no SBOM |

## Matriz — feeds e dados (conectores mock; nenhum dado real no repo)

Regra de ouro: **conector é nosso (Apache-2.0); dado é de quem publica.**
Antes de ligar qualquer feed real, registrar fonte, termos vigentes,
data da verificação, finalidade (interna × comercial/MSSP), política de
redistribuição/cache e atribuição exigida. Feed restrito não se
redistribui nem se usa para treinar IA sem autorização expressa.

| Fonte | Termos (verificado 2026-12-25) | Uso comercial/MSSP | Atribuição |
|---|---|---|---|
| CISA KEV | CC0-1.0 | Livre | Não exigida (creditar mesmo assim; sem logo/endorsement) |
| FIRST EPSS / CVSS | Uso livre; atribuição solicitada | Livre | "See EPSS at first.org/epss"; CVSS com score+vetor |
| CVE Program (MITRE) | Licença perpétua royalty-free | Livre | Reproduzir designação de copyright + termos em cada cópia |
| NVD (NIST) | Domínio público (obra do governo dos EUA); termos da API | Livre | "This product uses the NVD API but is not endorsed or certified by the NVD" |
| GitHub Advisory Database | CC-BY-4.0 | Livre | Creditar GitHub, link da licença, indicar alterações |
| OSV.dev | **Por fonte** (CC-BY-4.0, CC0, CC-BY-SA, Apache-2.0, MIT; algumas sem licença declarada) | Depende da fonte do registro | Preservar licença/atribuição por registro; filtrar fontes NC/SA se incompatível |
| MITRE ATT&CK / CWE / CAPEC | Termos MITRE: royalty-free p/ pesquisa, desenvolvimento e uso comercial | Livre com condições | Reproduzir designação de copyright + licença; marcas são da MITRE, sem endorsement |
| SigmaHQ (regras) | Detection Rule License 1.1 (DRL-1.1) | Livre, inclusive comercial | **Manter autor + link da regra, inclusive nas telas de match/alerta** |
| Emerging Threats Open | Regras abertas (BSD-3-Clause/MIT conforme conjunto); ET Pro é comercial | ET Open: sim; ET Pro: contrato | Manter avisos; nunca misturar ET Pro no repo |
| abuse.ch Feodo Tracker / SSLBL / YARAify | CC0 (termos atualizados 2026-10-21) | Livre | Creditar abuse.ch |
| abuse.ch **URLhaus / ThreatFox / MalwareBazaar** | Grátis só p/ **uso sem fins lucrativos** (fair use, usuário autenticado); uso comercial pode exigir **assinatura via Spamhaus**; treino de IA proibido sem consentimento | **Não presumir** — contrato/assinatura ou rota de contribuidor | Creditar; sem redistribuição fora dos termos |
| AbuseIPDB | Tier gratuito **não comercial**; planos pagos p/ uso comercial | Plano pago | Conforme plano |
| AlienVault OTX (LevelBlue) | Grátis p/ uso **não comercial** (EULA) | Autorização/contrato | Conforme EULA |
| VirusTotal | API pública **não comercial**; comercial é contrato | Contrato | Conforme contrato; BYOK do cliente não transfere o direito |
| MISP / OpenCTI (plataformas, se um dia hospedadas) | MISP: AGPL-3.0; OpenCTI core: Apache-2.0 (EE proprietário) | Hospedar = obrigações próprias | Avaliar antes de embutir/hospedar; hoje só parser do formato |
| CERT.br e fontes governamentais BR | Termos próprios por lista/serviço | Verificar por fonte | Creditar; não presumir CC0 |
| GreyNoise / Shodan / Censys / urlscan / Exploit-DB | Contratos/termos próprios (Exploit-DB: GPL-2.0 no conteúdo) | Contrato/BYOK | Conforme contrato |

Consequência prática: a antiga classificação de abuse.ch/AbuseIPDB como
"base aberta P0" estava errada para uso comercial e foi corrigida em
`docs/feeds-cti-vulnerabilidades.md`. Para um MSSP, a base P0 segura é
KEV + EPSS + CVE/NVD + GHSA/OSV (fontes permissivas) + MITRE + Sigma
(DRL-1.1) + ET Open + Feodo/SSLBL (CC0); o resto entra como P1/BYOK com
contrato do cliente ou assinatura própria.

## Controles implementados

- **Dependabot** (`.github/dependabot.yml`): github-actions, pip, docker
  (raiz, `automations/n8n`, `infra/observability`) e terraform
  (oracle/hetzner), semanal. Limite: o ecossistema docker do Dependabot
  enxerga `Dockerfile`/`docker-compose.yml`; o arquivo
  `compose.observability.yml` pode não ser detectado — revisar pins
  manualmente até renomear ou confirmar suporte.
- **CodeQL** (`.github/workflows/codeql.yml`): Python e
  JavaScript/TypeScript, `security-extended`, push/PR/semanal,
  permissões mínimas (`security-events: write` só no job).
- **CI** (`.github/workflows/ci.yml`): `pip-audit` sobre
  `requirements.txt`, gates estruturais (`scripts/check_gates.py`,
  incluindo proibição de `:latest`) e SBOM como artefato.
- **SBOM** (`scripts/generate_sbom.py`): CycloneDX 1.5 determinístico do
  inventário declarado, com licença por componente. Não cobre
  transitivas nem pacotes de SO da imagem — em release, gerar também o
  SBOM da imagem final (Syft/Trivy) e arquivar junto com checksums.
- **Segredos**: `.gitignore` cobre `.env*` (exceto `.env.example`),
  chaves, `*.tfvars`/`*.tfstate`, inventário Ansible e senha do Grafana;
  `.dockerignore` espelha isso. Auditoria de histórico (2026-12-25, 8
  commits, 231 blobs): nenhum segredo real — apenas fixtures sintéticas
  de credencial em URL (testes de rejeição, domínios `.invalid`) e nomes
  de variáveis de ambiente. Isso **não** substitui secret scanning:
  ativar no GitHub *Secret scanning + Push protection + Dependabot
  alerts* e, no GitLab, *Secret Detection* (são configurações do
  repositório/plano, fora do código).

## Política para nova dependência/feed/componente

1. Justificativa + alternativa na biblioteca padrão avaliada.
2. Licença SPDX identificada e compatível com Apache-2.0 para o núcleo;
   copyleft (GPL/AGPL) e fair-code só como componente **opcional,
   separado e substituível**, documentado nesta matriz e no NOTICE.
3. Pin de versão (tag; digest para imagem em release), atualização via
   Dependabot e revisão de changelog em major.
4. Entrada no SBOM (licença conhecida em `scripts/generate_sbom.py`) e,
   se houver atribuição exigida, no `NOTICE`.
5. Feed: termos verificados na fonte, finalidade comercial explícita,
   cache/redistribuição/treino de IA respondidos por escrito no PR.
6. Nada de código, regra, texto ou dado proprietário copiado — conceitos
   públicos podem inspirar interoperabilidade (ECS/OCSF/STIX), com
   atribuição quando a licença pedir.

## Riscos residuais e próximos passos (antes de release público)

| # | Risco | Severidade | Ação |
|---|---|---|---|
| 1 | Oferecer n8n hospedado a clientes/MSSP sem acordo comercial | Alta (comercial) | Manter n8n como automação interna do operador ou negociar licença; nunca white-label |
| 2 | Ligar URLhaus/ThreatFox/MalwareBazaar/AbuseIPDB/OTX/VirusTotal em operação comercial com tier gratuito | Alta (comercial) | Assinatura/contrato ou BYOK com direito comprovado; gate no conector |
| 3 | Imagens pinadas por tag, sem digest; n8n pin pode envelhecer (vulns sem update) | Média | Digest no release + revisão mensal de pins |
| 4 | Actions pinadas por tag maior, sem SHA | Média-baixa | Pin por SHA com Dependabot atualizando |
| 5 | Sem lockfile com hashes (`pip install` resolve na hora) | Média | Gerar lock com hashes para release/instalador |
| 6 | SBOM só do declarado; imagem final sem inventário de SO | Média | Syft/Trivy na imagem + assinatura (cosign) e checksums |
| 7 | Secret scanning/push protection dependem de ativar no GitHub/GitLab | Média | Ativar na publicação e registrar evidência |
| 8 | Grafana AGPL modificado e exposto a terceiros sem publicar fonte | Média-baixa | Não modificar; se modificar, cumprir AGPL ou trocar o componente |
| 9 | Marca "ORI SIEM"/domínio sem verificação formal (INPI) | Média (comercial) | Busca INPI classes 9/42 antes de uso comercial |
| 10 | Logo/assets gerados: origem e direito de uso não documentados | Baixa | Registrar proveniência dos ativos em `docs/assets/` |
