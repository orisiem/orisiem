# ORI SIEM lab — Hetzner Cloud (plano B, cobrança por hora)
# NÃO executar apply sem aprovação de teto de custo. Servidor desligado
# continua cobrando: encerrar o lab é `tofu destroy`, não poweroff.
terraform {
  required_version = ">= 1.6, < 2.0"
  required_providers {
    # Teto de major: upgrade de provider é decisão revisada. Commite o
    # .terraform.lock.hcl gerado no 1º init.
    hcloud = { source = "hetznercloud/hcloud", version = ">= 1.44, < 2.0" }
  }
  # State local por padrão (ignorado pelo Git): tratar como sensível.
}

provider "hcloud" {
  token = var.hcloud_token # via TF_VAR_hcloud_token, nunca no Git
}

locals {
  labels = {
    project     = "ori-siem"
    env         = "lab"
    data        = "synthetic-only"
    cost_center = "CC-ORI-LAB"
    managed_by  = "opentofu"
  }
  # Cloud-init renderizado com a chave/CIDR reais do operador (sem isto o
  # oriops nascia sem chave válida e o UFW liberava IP de exemplo).
  user_data = templatefile("${path.module}/../../cloud-init/user-data.yaml", {
    ssh_public_key  = var.ssh_public_key
    ssh_source_cidr = var.ssh_source_cidr
  })
}

resource "hcloud_ssh_key" "operator" {
  name       = "ori-siem-lab-operator"
  public_key = var.ssh_public_key
  labels     = local.labels
}

# Ingress: somente SSH do operador; nenhuma regra web (dashboard privado).
# Egress restrito ao bootstrap/operação (apt/git, DNS, NTP): ao declarar
# regras "out", a Hetzner passa a negar todo o resto da saída.
resource "hcloud_firewall" "lab" {
  name   = "ori-siem-lab-fw"
  labels = local.labels

  rule {
    direction   = "in"
    protocol    = "tcp"
    port        = "22"
    source_ips  = [var.ssh_source_cidr]
    description = "SSH somente operador"
  }
  rule {
    direction       = "out"
    protocol        = "tcp"
    port            = "443"
    destination_ips = ["0.0.0.0/0"]
    description     = "HTTPS apt/git/updates"
  }
  rule {
    direction       = "out"
    protocol        = "tcp"
    port            = "80"
    destination_ips = ["0.0.0.0/0"]
    description     = "HTTP apt mirrors"
  }
  rule {
    direction       = "out"
    protocol        = "udp"
    port            = "53"
    destination_ips = ["0.0.0.0/0"]
    description     = "DNS"
  }
  rule {
    direction       = "out"
    protocol        = "tcp"
    port            = "53"
    destination_ips = ["0.0.0.0/0"]
    description     = "DNS TCP"
  }
  rule {
    direction       = "out"
    protocol        = "udp"
    port            = "123"
    destination_ips = ["0.0.0.0/0"]
    description     = "NTP"
  }
}

resource "hcloud_server" "lab" {
  name         = "ori-siem-lab"
  server_type  = var.server_type # allowlist FinOps: cx22/cx23
  image        = "ubuntu-24.04"
  location     = var.location # allowlist FinOps: nbg1/fsn1/hel1
  ssh_keys     = [hcloud_ssh_key.operator.id]
  firewall_ids = [hcloud_firewall.lab.id]
  user_data    = local.user_data
  labels       = local.labels

  # FinOps explícito: backup automático da Hetzner custa +20% do servidor e
  # NÃO é o DR do lab (backup é externo, ver scripts/backup-lab.sh).
  backups = false
  # Lab descartável e recriável via IaC: sem proteção que impeça o destroy
  # de encerramento (proteção viraria custo esquecido).
  delete_protection  = false
  rebuild_protection = false

  public_net {
    ipv4_enabled = true
    # IPv6 desligado: menos superfície (firewall/UFW do lab são IPv4) e
    # nenhum caminho de entrada fora da política revisada.
    ipv6_enabled = false
  }
}
