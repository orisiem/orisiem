# docs/DECISOES.md — registro de decisões (ADRs)

- **ADR-01 — Somente biblioteca padrão.** Zero dependências: instala em qualquer Ubuntu Server,
  auditável, sem superfície de suprimento. Trade-off: DNS SRV implementado à mão e sem Ed25519 nativo.
- **ADR-02 — Escopo de autorização obrigatório.** Nenhuma varredura sem `allowed_networks`.
  Rede curinga rejeitada. `excluded_networks` cobre faixas sensíveis (ex.: gerência, impressoras).
- **ADR-03 — Dry-run por padrão, aprovação por hash.** O plano é imutável por conteúdo:
  `approval_token = sha256(tenant, versão, dry_run, ações)`. Qualquer alteração invalida o token.
- **ADR-04 — Credencial por referência.** O plano carrega apenas `{"kind":"env","name":"..."}`.
  Valores vivem no ambiente/cofre do servidor ORI. Nada de segredo em argv, JSON do plano ou auditoria.
- **ADR-05 — Comandos em lista, sem shell.** `subprocess.run(argv, shell=False)`. Todos os
  campos vindos de dados (IP, versão, digest, conta) são validados por regex/ipaddress.
- **ADR-06 — Instalador assinado obrigatório.** Nenhum comando remoto além de
  `/usr/lib/ori/ori-agent-installer --version V --sha256 D --non-interactive` (SSH),
  `ori-agent-deploy-winrm` ou `ori-agentless-collector`. Artefato local conferido contra o manifesto.
- **ADR-07 — Heurística de SO com confiança.** Portas + banner somam pesos; sinais concorrentes
  reduzem a confiança; abaixo de 0,25 vira `unknown`; abaixo de 0,50 bloqueia instalação automática.
- **ADR-08 — Auditoria encadeada.** Cada registro inclui `seq`, `prev_hash` e `hash`; `verify`
  aponta o primeiro registro adulterado.
- **ADR-09 — Vendor-neutro.** Nenhum nome de fabricante em código, plano ou documentação do produto.
- **ADR-10 — Sem varredura de vulnerabilidade.** Este pacote descobre e planeja; não explora.