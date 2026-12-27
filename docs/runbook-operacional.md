# Runbook operacional — ORI SIEM

Guia passo a passo para instalar, validar, operar, diagnosticar e manter o
ORI SIEM. Repositório público oficial:
[github.com/orisiem/orisiem](https://github.com/orisiem/orisiem).

> **Limite atual (não ignore):** o ORI SIEM é um MVP em desenvolvimento.
> Dashboard com dados sintéticos, conectores CTI/vulnerabilidades mock/offline
> e SOAR simulado/auditável. **Não é produto de produção.** Não use dados reais
> de clientes sem concluir os gates de autenticação, TLS, privacidade/LGPD,
> persistência, backup/restore testado e revisão de segurança (ver
> [Critérios da meta de 98%](#8-critérios-da-meta-de-98)).

## 1. Pré-requisitos

| Item | Requisito | Como conferir |
|---|---|---|
| Python | 3.11 ou superior | `python3 --version` |
| Git | qualquer versão atual | `git --version` |
| PyYAML | 6.x (única dependência externa do núcleo) | `python3 -c "import yaml; print(yaml.__version__)"` |
| Navegador | moderno, para o dashboard | — |
| Node.js | só para `node --check` do dashboard | `node --version` |
| Ubuntu Server/Debian + `systemd` + `sudo` | só para o instalador | `systemctl --version` |
| Docker/Podman | opcional, só nos runtimes de contêiner | `docker --version` |

## 2. Instalação local (laboratório) — passo a passo

```bash
# 1. Clonar o repositório público
git clone https://github.com/orisiem/orisiem.git
cd orisiem

# 2. Conferir o Python (precisa ser 3.11+)
python3 --version

# 3. Instalar a dependência do núcleo (PyYAML 6.x)
python3 -m pip install -r requirements.txt

# 4. Rodar a suíte completa — deve terminar com "OK"
python3 -m unittest discover -s tests -v
```

Resultado esperado da suíte: `OK (expected failures=22)`. As *expected
failures* são comportamentos conhecidos ainda em evolução, documentados nos
testes — não são regressão, mas também **não** devem ser removidas sem
implementar e provar o comportamento. Qualquer `FAIL`/`ERROR` fora disso é
bloqueante: pare e investigue antes de operar.

> Ambiente isolado (recomendado): `python3 -m venv .venv && . .venv/bin/activate`
> antes do passo 3, para não misturar com o Python do sistema.

## 3. Validação rápida (smoke test)

Execute na raiz do repositório, nesta ordem. Todos devem sair com código 0:

```bash
# a) Demonstração do backend MVP (3 eventos sintéticos em JSON)
python3 backend/mvp.py --demo

# b) Processar eventos + IOCs locais, com isolamento por tenant/ambiente
PYTHONPATH=src python3 -m siem_soar \
  --eventos exemplos/eventos.jsonl \
  --iocs exemplos/iocs.json \
  --tenant cliente-a --ambiente prod

# c) Processar logs misturados (detecção de formato por registro)
PYTHONPATH=src python3 -m siem_soar \
  --eventos exemplos/formatos/logs-mistos.log \
  --timezone America/Sao_Paulo \
  --mostrar-eventos

# d) CLI de IOC/alerta/score
PYTHONPATH=src python3 -m ori_api_cli importar-ioc exemplos/iocs.csv --detalhar
PYTHONPATH=src python3 -m ori_api_cli listar-feeds --ioc exemplos/iocs.json

# e) Sintaxe do dashboard e do instalador
node --check frontend/dashboard/app.js
bash -n install.sh

# f) Instalador em modo simulação (não altera o host, não exige root)
./install.sh install --dry-run --mode lab --yes
```

### Dashboard local

```bash
cd frontend/dashboard
python3 -m http.server 8000
# Abra http://localhost:8000 no navegador. Ctrl+C encerra o servidor.
```

O dashboard atual é estático, sem CDN e com **dados sintéticos**; ainda não
consome a API local (pendente — ver [roadmap](roadmap.md)). Não exponha essa
porta à internet.

### Docker Compose de laboratório

```bash
docker compose up --build
```

> ⚠️ **Pendente de validação:** este comando **não foi testado** na máquina de
> referência desta revisão (Docker ausente). Trate como não verificado até
> rodar em host com Docker e registrar o resultado. Use só dados sintéticos.

## 4. Instalação no Ubuntu Server — passo a passo

Detalhes completos em [instalacao-ubuntu-server.md](instalacao-ubuntu-server.md).
Resumo operacional:

```bash
# 1. Sempre simular antes (não altera o host)
./install.sh install --dry-run --mode lab --yes

# 2. Instalar (laboratório: dashboard só em 127.0.0.1:8080)
sudo ./install.sh install --mode lab --yes

# 3. Validar
sudo ./install.sh healthcheck
sudo systemctl status ori-siem.service
```

Acesso remoto ao laboratório: túnel SSH
(`ssh -L 8080:127.0.0.1:8080 usuario@servidor`), nunca abrir a porta direto.
Produção (quando os gates forem concluídos): manter bind em `127.0.0.1` atrás
de proxy reverso HTTPS com autenticação forte/MFA — o instalador **não**
adiciona TLS nem autenticação ao dashboard.

## 5. Operação diária

### 5.1 Início do turno (checklist)

1. `sudo ./install.sh healthcheck` (ou a suíte local, em laboratório).
2. Conferir serviço e timer: `systemctl status ori-siem.service ori-siem-healthcheck.timer`.
3. Revisar logs recentes: `sudo journalctl -u ori-siem.service -n 100 --no-pager`.
4. Abrir o dashboard e revisar a fila priorizada (severidade, SLA, contexto).
5. Registrar no turno: alertas críticos abertos, ações SOAR aguardando
   aprovação e qualquer degradação conhecida.

### 5.2 Triagem de alerta

1. Confirmar tenant/ambiente — correlação nunca mistura clientes; se misturou,
   é defeito bloqueante, escale.
2. Validar o evento normalizado e o campo original preservado (schema
   evolution): campo desconhecido não pode ter sido descartado.
3. Checar match de CTI: IOC expirado/revogado/allowlisted ou abaixo da
   confiança mínima **não** gera match operacional.
4. Cruzar vulnerabilidade do ativo: prioridade **KEV > exploração conhecida >
   EPSS + CVSS + exposição + criticidade**; score nunca substitui validar o
   ativo afetado.
5. Decidir: falso positivo (registrar motivo), monitorar, ou acionar playbook.

### 5.3 SOAR — regra de ouro

- Playbook nasce em **dry-run**. Passo destrutivo exige **aprovação humana
  nominal**, justificativa, impacto e rollback registrados.
- Nunca use `--executar` fora de ambiente seguro e aprovado; a CLI aceita
  `--aprovar id1,id2` para aprovar passos específicos.
- Conectores do MVP são simulados/auditáveis: nenhuma ação real em
  EDR/firewall/IAM acontece nesta versão.

### 5.4 Rotina semanal/mensal

| Frequência | Tarefa |
|---|---|
| Semanal | Revisar quarentena de ingestão (motivos recorrentes = parser a corrigir) |
| Semanal | Revisar IOCs expirando e confiança dos feeds locais |
| Mensal | Backup + **teste de restauração** em ambiente isolado |
| Mensal | Revisar regras/playbooks: falso positivo, janela, dedupe |
| A cada mudança | Suíte completa, `node --check`, índice de docs regenerado, changelog |

## 6. Manutenção

```bash
# Status e saúde
sudo ./install.sh status
sudo ./install.sh healthcheck

# Backup (app, config, dados e logs; sem o venv)
sudo ./install.sh backup --yes
sudo ls -lh /var/backups/ori-siem/

# Upgrade idempotente (faz backup antes de sincronizar, se já instalado)
git pull --ff-only
sudo ./install.sh upgrade --mode production --runtime native --yes
sudo ./install.sh healthcheck

# Desinstalar preservando dados/config/backups
sudo ./install.sh uninstall --yes

# Desinstalar removendo também dados, config, backups e usuário/grupo
sudo ./install.sh uninstall --purge --yes
```

Copie backups para fora do servidor, cifre em repouso e teste a restauração:
backup local no mesmo disco não protege contra perda do host. Restauração
automatizada **ainda não existe** no instalador (pendente) — hoje é manual a
partir do `.tar.gz`, em ambiente isolado primeiro.

## 7. Troubleshooting

Diagnóstico geral, nesta ordem:

```bash
python3 --version
python3 -m unittest discover -s tests 2>&1 | tail -n 5
sudo systemctl status ori-siem.service --no-pager
sudo journalctl -u ori-siem.service -b --no-pager
sudo ss -ltnp | grep 8080
sudo ./install.sh healthcheck
```

| Sintoma | Causa provável | Verificação / correção |
|---|---|---|
| `ModuleNotFoundError: No module named 'yaml'` | PyYAML não instalado no ambiente (foi a causa de falha de CI em ambiente limpo) | `python3 -m pip install -r requirements.txt`; em venv, confirme que ele está ativado; no Ubuntu, o instalador usa `python3-yaml` + venv com system-site-packages |
| `ModuleNotFoundError: siem_soar` / `ori_api_cli` | `PYTHONPATH=src` ausente ou comando rodado fora da raiz | Rode da raiz do repositório com `PYTHONPATH=src python3 -m siem_soar --help` |
| Suíte termina com `FAIL`/`ERROR` | Regressão real (expected failures aparecem como `x` e o resumo segue `OK`) | Rode o teste isolado com `-v`, corrija antes de operar; não remova expected failure sem implementar o comportamento |
| `install.sh status`/`healthcheck` falha com "Unit ori-siem.service could not be found" e HTTP recusado em `127.0.0.1:8080` | ORI SIEM **não instalado** neste host (comportamento esperado fora de servidor instalado) | Rode primeiro `./install.sh install --dry-run --mode lab --yes`; instale com `sudo` se for o host certo |
| Porta 8080/8000 ocupada | Outro processo escutando | `sudo ss -ltnp \| grep 8080`; escolha outra porta (`--port` no instalador; outro número no `http.server`) |
| Dashboard não abre de outra máquina | Bind padrão só em `127.0.0.1` (proposital) | Túnel SSH ou proxy reverso HTTPS; não exponha sem TLS/autenticação |
| Healthcheck HTTP falhou após instalar | Bind/porta divergentes ou serviço caído | Confira `/etc/ori-siem/ori-siem.env`, `systemctl status` e `journalctl` |
| Docker: permissão/socket | Daemon parado ou usuário sem acesso | `systemctl status docker`; valide com `docker compose version` |
| Podman Compose ausente | Pacote não instalado na distribuição | Instale `podman-compose` da distribuição ou use runtime nativo |
| Log vai para quarentena | Registro inválido/binário/gigante/XML perigoso, ou formato não reconhecido | O lote continua; veja o motivo da quarentena, corrija a fonte/parser e adicione fixture sintética + teste |
| Timestamp deslocado | Log sem fuso assumiu o `--timezone` configurado | Informe o fuso correto da fonte; internamente tudo vira UTC e o assumido é marcado |
| IOC não casa com o evento | IOC expirado/revogado/allowlisted, confiança abaixo do mínimo, ou tipo/valor divergente | `listar-feeds` para conferir ativos/expirados; ajuste `--cti-min-confianca` com critério, não para "fazer casar" |
| Playbook não executa o passo | Dry-run padrão ou passo destrutivo sem aprovação | Esperado: aprove nominalmente (`--aprovar`) e só use `--executar` em ambiente seguro aprovado |
| Links da documentação quebrados / índice desatualizado | Doc nova sem regenerar o índice | `python3 scripts/generate_docs_index.py` e confira com `--check` |

Se nada acima resolver: abra issue no
[repositório oficial](https://github.com/orisiem/orisiem/issues) com versão/
commit, comando exato, saída de erro **sem segredos nem dados reais** e fixture
sintética mínima. Vulnerabilidade do próprio ORI SIEM: siga
[SECURITY.md](../SECURITY.md), nunca issue pública com detalhe explorável.

## 8. Critérios da meta de 98%

A meta de 98% é um **gate de qualidade mensurável**, não um número de
marketing. Só pode ser declarada atingida com evidência registrada (comando,
data, ambiente, resultado) para cada critério — e **nenhum bloqueante aberto**,
independentemente do percentual.

### 8.1 Como medir

Cada categoria vale o peso indicado; dentro dela, critério sem evidência vale
0. Percentual = soma dos pesos comprovados. Meta: **≥ 98/100 e zero
bloqueantes**.

| # | Categoria (peso) | Critério de aceite | Evidência exigida |
|---|---|---|---|
| 1 | Testes (20) | Suíte completa verde em Python 3.11/3.12/3.13 no CI público; expected failures zeradas ou justificadas uma a uma | Link da execução do CI + saída da suíte |
| 2 | Instalação (15) | Clone → dependências → testes → demo funcionam seguindo só este runbook, em máquina limpa; instalador Ubuntu validado em VM limpa (lab e production) | Registro da execução em ambiente limpo |
| 3 | Operação (15) | Healthcheck, backup **e restauração testada**, upgrade e uninstall exercitados; dashboard ligado à API local com dados reais autorizados | Log de healthcheck + teste de restore |
| 4 | Segurança (20) | OIDC/MFA + RBAC/ABAC ativos, TLS no acesso, cofre de segredos, threat model e teste de segurança independente sem achado crítico/alto aberto | Relatório de teste + checklist de hardening |
| 5 | Dados e privacidade (10) | Persistência de alertas/casos/evidências, retenção definida, LGPD revisada, nenhum dado real em repo/CI/fixtures | Revisão registrada + varredura do repositório |
| 6 | Detecção/CTI (10) | Regras/playbooks revisados (falso positivo conhecido), feeds reais BYOK respeitando licença/TTL/proveniência | Revisão por regra/feed |
| 7 | Documentação (10) | README, runbook, troubleshooting e índice atualizados; link check sem quebra; comandos do runbook testados | Saída do link check + tabela da seção 9 |

### 8.2 Bloqueantes (impedem declarar 98% em qualquer percentual)

- Qualquer `FAIL`/`ERROR` na suíte ou CI público vermelho.
- Segredo, CPF ou dado real de cliente em repositório, fixture, log ou issue.
- Ação SOAR destrutiva executável sem dry-run/aprovação/auditoria.
- Vazamento entre tenants (correlação ou leitura cruzada de cliente).
- Dashboard exposto à internet sem TLS e autenticação.
- Backup sem restauração testada sendo tratado como proteção.

### 8.3 Estado atual frente à meta (honesto, sem inventar)

**A meta de 98% ainda não está atingida nem medida formalmente.** Pendências
conhecidas que impedem a declaração:

- [ ] 22 expected failures abertas na suíte (categoria 1 parcial).
- [ ] CI público do GitHub ainda não confirmado verde após a publicação
      (repositório publicado; confirmação da execução é pendente).
- [ ] Espelho/pipeline GitLab não confirmado (pendente).
- [ ] Instalação real em Ubuntu Server (systemd) e healthcheck pós-instalação
      não exercitados nesta revisão — só `--dry-run`.
- [ ] `docker compose up --build` não testado (Docker ausente na máquina de
      referência).
- [ ] Dashboard ainda com dados sintéticos, sem ligação com a API local.
- [ ] Persistência de alertas/casos/evidências pendente.
- [ ] OIDC/MFA/RBAC de produção, TLS e cofre de segredos pendentes.
- [ ] Restauração de backup não testada; restore automatizado inexistente.
- [ ] Marca (INPI) e domínio ainda sem verificação formal registrada.
- [ ] SBOM, assinatura, checksums e releases pendentes.

## 9. Comandos testados nesta revisão

Ambiente: Python 3.12.3, Node v24.22.1, repositório local em 25/12/2026
(America/Sao_Paulo). Somente o que foi executado de fato. É um retrato dessa
data: se a contagem de testes divergir depois, vale a execução atual da
suíte/CI — atualize esta tabela e o README na mesma mudança que alterar os
testes, sem apagar o registro do que não foi testado.

| Comando | Resultado |
|---|---|
| `python3 -m unittest discover -s tests` | ✅ 286 testes, `OK (expected failures=22)` |
| `node --check frontend/dashboard/app.js` | ✅ sem erro de sintaxe |
| `python3 -m compileall -q src backend tests scripts` | ✅ |
| `bash -n install.sh` | ✅ |
| `python3 backend/mvp.py --demo` | ✅ código 0, 3 eventos JSON sintéticos |
| `PYTHONPATH=src python3 -m siem_soar --eventos exemplos/eventos.jsonl --iocs exemplos/iocs.json --tenant cliente-a --ambiente prod` | ✅ código 0, alertas JSON (inclui match CTI) |
| `PYTHONPATH=src python3 -m siem_soar --eventos exemplos/formatos/logs-mistos.log --timezone America/Sao_Paulo --mostrar-eventos` | ✅ código 0 |
| `PYTHONPATH=src python3 -m ori_api_cli importar-ioc exemplos/iocs.csv --detalhar` | ✅ código 0, 3 aceitos / 0 rejeitados |
| `PYTHONPATH=src python3 -m ori_api_cli listar-feeds --ioc exemplos/iocs.json` | ✅ código 0, 2 feeds / 4 indicadores ativos |
| `./install.sh install --dry-run --mode lab --yes` | ✅ código 0, simulação sem alterar o host |
| Dashboard via `python3 -m http.server` + requisição local | ✅ HTTP 200 |
| `./install.sh status` em host **sem** instalação | ⚠️ código 1 esperado: unidade systemd inexistente e HTTP recusado (documentado no troubleshooting) |
| `docker compose up --build` | ⏳ **Não testado** — Docker ausente na máquina de referência |
| `sudo ./install.sh install ...` real + `healthcheck` | ⏳ **Não testado** nesta revisão — exige VM/servidor Ubuntu descartável |
| CI GitHub Actions / pipeline GitLab remotos | ⏳ **Não confirmado** nesta revisão |

## 10. Links

- Repositório oficial: <https://github.com/orisiem/orisiem>
- [Guia rápido](guia-rapido.md) · [Índice completo](indice.md)
- [Instalação no Ubuntu Server](instalacao-ubuntu-server.md)
- [Arquitetura](arquitetura.md) · [Fluxos](fluxos.md) · [Roadmap](roadmap.md)
- [API e CLI](api-cli.md) · [Regras e playbooks](regras-playbooks.md)
- [Ingestão e normalização](ingestao-normalizacao.md) · [CTI](cti.md) ·
  [Feeds CTI e vulnerabilidades](feeds-cti-vulnerabilidades.md)
- [Multi-tenant e IAM](multi-tenant-iam.md) · [Dashboards](dashboards.md) ·
  [Agentes n8n](n8n.md)
- [Publicação GitHub/GitLab](publicacao-github-gitlab.md) ·
  [Testes e exemplos](testes-exemplos.md) ·
  [Guia do desenvolvedor](guia-desenvolvedor.md)
- [Contribuição](../CONTRIBUTING.md) · [Segurança](../SECURITY.md) ·
  [Suporte](../SUPPORT.md) · [Changelog](../CHANGELOG.md)
