# ORI SIEM — Infraestrutura cloud (lab)

Preparação de execução em cloud **sem contratação automática**. Nenhum
`apply` deve ser executado sem aprovação explícita do responsável, conta
própria, revisão de custo e confirmação de que só dados sintéticos serão
usados no laboratório.

## Alvos

| Alvo | Uso | Perfil lab | Custo esperado |
|---|---|---|---|
| Oracle Cloud Always Free | principal | Ampere A1 2 OCPU / 12 GB, Ubuntu 24.04 ARM64, São Paulo/Vinhedo | R$ 0 dentro da franquia |
| Hetzner Cloud | plano B | CX22/CX23 2 vCPU / 4 GB, Ubuntu 24.04 x86_64 | ~€ 4,49–5,99/mês, por hora |

Preços e franquias mudam: confirmar no provedor antes de aprovar.

## Estrutura

- `terraform/oracle/` — VM, VCN/subnet, security list restrita (OpenTofu/Terraform)
- `terraform/hetzner/` — servidor + firewall restrito
- `cloud-init/user-data.yaml` — **template** renderizado pelo OpenTofu
  (`templatefile` com chave pública + CIDR do operador); nunca usar cru
- `ansible/` — configuração idempotente pós-provisionamento
  (`requirements.yml` declara a coleção `community.general`)
- `observability/` — Prometheus/Grafana/node-exporter leves, só localhost,
  com regras de alerta e datasource provisionado
- `scripts/smoke-test.sh` — verificação pós-deploy que **falha alto**
  (listeners públicos, sshd, UFW, canário sintético do dashboard)
- `scripts/backup-lab.sh` — backup externo com checksum e retenção

## Princípios inegociáveis do lab

1. Dashboard **nunca** público: bind `127.0.0.1:8080`, acesso por túnel SSH/VPN.
2. SSH só por chave Ed25519, só usuário `oriops`, só do CIDR do operador
   (`ssh_source_cidr` obrigatório /24–/32, validado; sem default aberto).
   Mesmo CIDR nas duas camadas: firewall do provedor **e** UFW.
3. Somente dados sintéticos; nenhum log real/de cliente.
4. Segredos fora do Git: variáveis via ambiente/cofre, `*.tfvars` ignorados.
   O `.terraform.lock.hcl` gerado no primeiro `init` **deve** ser commitado.
5. Custo travado por validação: Oracle ≤2 OCPU/≤12 GB/boot ≤100 GB;
   Hetzner só CX22/CX23 em nbg1/fsn1/hel1, backups pagos desligados.
6. Egress restrito ao necessário (apt/git 80/443, DNS 53, NTP 123) nos dois
   provedores; ingress só SSH do operador. Sem IPv6 na Hetzner; IMDS legado
   desligado e criptografia em trânsito na Oracle.
7. IaC é a fonte da verdade: destruir e recriar a VM deve ser procedimento testado.

## Quotas e FinOps (pré-voo, antes de qualquer apply)

Oracle (conta **sem PAYG** — fora da franquia a criação falha, não cobra):

- [ ] Home region = São Paulo ou Vinhedo (Always Free só existe nela).
- [ ] Compartment dedicado ao lab (não a tenancy root), MFA na conta.
- [ ] Console → Limits/Quotas: conferir A1 (OCPU/memória), block volume
      (200 GB totais) e IPs públicos já em uso por outros recursos.
- [ ] Budget de alerta em R$ 1 no compartment (tripwire: qualquer cobrança
      > R$ 0 = parar, investigar e remover em 24 h; budget alerta, não bloqueia).
- [ ] `tofu plan` revisado: só os recursos deste módulo, tags
      `project=ori-siem env=lab cost_center=CC-ORI-LAB` em tudo.
- [ ] Pós-apply: custo $0.00 no painel no dia seguinte e na revisão semanal.

Hetzner (plano B, só com teto aprovado):

- [ ] Projeto dedicado ao lab; token de API só desse projeto, via
      `TF_VAR_hcloud_token`, revogado ao encerrar.
- [ ] Preço/hora do CX22/CX23 + IPv4 reconfirmado; teto mensal anotado.
- [ ] Servidor **desligado continua cobrando**: encerrar = `tofu destroy`
      e conferir projeto vazio no console.

State local (padrão) contém OCIDs/IPs: tratar como sensível, backup cifrado
fora da VM, nunca no Git. Backend remoto só com decisão própria.

## Backup e DR

- Lab: **RPO ≤ 24 h** (backup diário), **RTO ≤ 2–4 h** (recriar via IaC +
  restaurar). Snapshot do provedor é rollback, não DR; backup no mesmo
  disco não protege contra perda do host.
- `./scripts/backup-lab.sh <host>` gera o backup na VM (`install.sh backup`),
  copia para **fora** dela (`~/ori-siem-backups`, 0700), grava SHA-256,
  verifica o conteúdo do tar e mantém as 7 cópias mais recentes.
  Completar o 3-2-1-1-0 com cópia offline/segundo local, cifrada em repouso.
- Restore (drill em VM nova, nunca por cima sem conferir):
  1. `./scripts/backup-lab.sh --verify <arquivo.tar.gz>` (checksum+conteúdo).
  2. Recriar a VM via IaC + Ansible (hardening) sem dados reais.
  3. Extrair o tar na raiz da VM nova (`sudo tar -xzf ... -C /`), conferir
     permissões de `/etc/ori-siem`, `/var/lib/ori-siem`, `/var/log/ori-siem`.
  4. `systemctl restart ori-siem.service` + `smoke-test.sh <host>` verde.
  5. Cronometrar o drill; registrar RTO real. Lacuna conhecida: o
     `install.sh` ainda não tem comando `restore` próprio (backlog nº 1).

## Observabilidade

Prometheus/Grafana/node-exporter só em `127.0.0.1` (9090/3000/9100), acesso
por túnel SSH. Retenção 7 dias **e** teto de 512 MB. Regras em
`observability/alerts.yml` (exporter fora, disco >85%, memória >90%,
CPU >90%) visíveis na UI; sem Alertmanager no lab — canal externo e watchdog
fora da VM são decisões pendentes (alerta dentro da VM não detecta a VM caída).
O dashboard estático não expõe `/metrics` e está preso ao loopback: saúde dele
é o canário sintético do `smoke-test.sh`, não scrape do Prometheus.
Imagens fixadas por tag; fixar por digest antes de uso contínuo.

## Fluxo (após aprovação e login do responsável)

```bash
# 0) Validar localmente (sem conta, sem custo)
python3 -m unittest tests.test_infra_cloud -v   # invariantes da IaC
bash -n infra/scripts/*.sh

# 1) Provisionar (escolher UM alvo)
cd infra/terraform/oracle   # ou infra/terraform/hetzner
cp terraform.tfvars.example terraform.tfvars  # preencher localmente, nunca commitar
tofu init && tofu fmt -check && tofu validate && tofu plan  # revisar custo/rede
# tofu apply                # SOMENTE com aprovação explícita

# 2) Configurar
cd ../../ansible
cp inventory.example.ini inventory.ini        # IPs reais, nunca commitar
ansible-galaxy collection install -r requirements.yml
ansible-playbook -i inventory.ini playbook.yml --check --diff
ansible-playbook -i inventory.ini playbook.yml \
  -e ori_repo_url=<url-aprovada> -e ori_repo_version=<tag-ou-commit>

# 3) Validar e proteger
../scripts/smoke-test.sh <host>
../scripts/backup-lab.sh <host>
```

## Gates antes de qualquer dado real

Autenticação forte/MFA no produto, TLS com domínio próprio, persistência
multi-tenant com RLS, KMS, backup externo cifrado com restore testado,
pentest cross-tenant e revisão LGPD/licenças. Lab sintético não é produção.
