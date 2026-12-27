# ORI SIEM lab — Oracle Cloud Always Free (Ampere A1)
# NÃO executar apply sem aprovação explícita e revisão de custo/franquia.
# Autenticação: perfil OCI local do operador (~/.oci/config, chave API ou
# session token) — nenhuma credencial neste repositório. Conta SEM PAYG:
# fora da franquia a criação falha em vez de cobrar.
terraform {
  required_version = ">= 1.6, < 2.0"
  required_providers {
    # Teto de major: upgrade de provider é decisão revisada, não surpresa
    # no próximo init. Commite o .terraform.lock.hcl gerado no 1º init.
    oci = { source = "oracle/oci", version = ">= 5.0, < 7.0" }
  }
  # State local por padrão (ignorado pelo Git). Contém OCIDs/IP: tratar como
  # sensível, backup cifrado fora da VM; backend remoto só com decisão própria.
}

provider "oci" {
  region = var.region # home region da conta (Always Free só existe nela)
}

locals {
  common_tags = {
    project     = "ori-siem"
    env         = "lab"
    data        = "synthetic-only"
    cost_center = "CC-ORI-LAB"
    managed_by  = "opentofu"
  }
  # Cloud-init renderizado com a chave/CIDR reais do operador. Sem isto o
  # oriops nascia sem chave válida e o UFW liberava IP de exemplo (lockout).
  user_data = templatefile("${path.module}/../../cloud-init/user-data.yaml", {
    ssh_public_key  = var.ssh_public_key
    ssh_source_cidr = var.ssh_source_cidr
  })
}

resource "oci_core_vcn" "lab" {
  compartment_id = var.compartment_id
  cidr_block     = "10.42.0.0/16"
  display_name   = "ori-siem-lab-vcn"
  dns_label      = "orisiemlab"
  freeform_tags  = local.common_tags
}

resource "oci_core_internet_gateway" "lab" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.lab.id
  display_name   = "ori-siem-lab-igw"
  freeform_tags  = local.common_tags
}

resource "oci_core_route_table" "lab" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.lab.id
  display_name   = "ori-siem-lab-rt"
  freeform_tags  = local.common_tags
  route_rules {
    destination       = "0.0.0.0/0"
    network_entity_id = oci_core_internet_gateway.lab.id
  }
}

# Ingress: somente SSH do operador. Dashboard NUNCA público (túnel SSH/VPN).
# Egress: somente o necessário ao bootstrap/operação (apt/git HTTPS+HTTP,
# DNS, NTP). Sem egress "all": limita exfiltração e C2 se a VM for invadida.
# A subnet usa ESTA lista; a security list padrão da VCN (SSH 0.0.0.0/0)
# não é associada a nenhuma subnet deste lab.
resource "oci_core_security_list" "lab" {
  compartment_id = var.compartment_id
  vcn_id         = oci_core_vcn.lab.id
  display_name   = "ori-siem-lab-sl"
  freeform_tags  = local.common_tags

  ingress_security_rules {
    protocol = "6" # TCP
    source   = var.ssh_source_cidr
    tcp_options {
      min = 22
      max = 22
    }
    description = "SSH somente operador"
  }

  egress_security_rules {
    protocol    = "6" # TCP
    destination = "0.0.0.0/0"
    tcp_options {
      min = 443
      max = 443
    }
    description = "HTTPS apt/git/updates"
  }
  egress_security_rules {
    protocol    = "6" # TCP
    destination = "0.0.0.0/0"
    tcp_options {
      min = 80
      max = 80
    }
    description = "HTTP apt mirrors"
  }
  egress_security_rules {
    protocol    = "17" # UDP
    destination = "0.0.0.0/0"
    udp_options {
      min = 53
      max = 53
    }
    description = "DNS"
  }
  egress_security_rules {
    protocol    = "6" # TCP
    destination = "0.0.0.0/0"
    tcp_options {
      min = 53
      max = 53
    }
    description = "DNS TCP"
  }
  egress_security_rules {
    protocol    = "17" # UDP
    destination = "0.0.0.0/0"
    udp_options {
      min = 123
      max = 123
    }
    description = "NTP"
  }
}

resource "oci_core_subnet" "lab" {
  compartment_id    = var.compartment_id
  vcn_id            = oci_core_vcn.lab.id
  cidr_block        = "10.42.1.0/24"
  route_table_id    = oci_core_route_table.lab.id
  security_list_ids = [oci_core_security_list.lab.id]
  display_name      = "ori-siem-lab-subnet"
  dns_label         = "lab"
  freeform_tags     = local.common_tags
}

resource "oci_core_instance" "lab" {
  compartment_id      = var.compartment_id
  availability_domain = var.availability_domain
  shape               = "VM.Standard.A1.Flex"
  display_name        = "ori-siem-lab"
  freeform_tags       = local.common_tags

  shape_config {
    ocpus         = var.ocpus         # validado: 1..2 (franquia Always Free)
    memory_in_gbs = var.memory_in_gbs # validado: 4..12 (franquia Always Free)
  }

  source_details {
    source_type             = "image"
    source_id               = var.ubuntu_arm64_image_id # Ubuntu 24.04 ARM64 da região
    boot_volume_size_in_gbs = var.boot_volume_gbs       # validado: 50..100 de 200 GB
  }

  create_vnic_details {
    subnet_id        = oci_core_subnet.lab.id
    assign_public_ip = true # apenas para SSH restrito; dashboard privado
    hostname_label   = "ori-siem-lab"
  }

  # IMDS legado (v1) desligado: só endpoints com token (mitiga SSRF->credencial).
  instance_options {
    are_legacy_imds_endpoints_disabled = true
  }

  launch_options {
    is_pv_encryption_in_transit_enabled = true
  }

  metadata = {
    # A chave também vai no cloud-init para o oriops; o usuário padrão da
    # imagem não é criado (ver user-data.yaml), então esta é só redundância
    # do provedor, não um segundo caminho de acesso.
    ssh_authorized_keys = var.ssh_public_key
    user_data           = base64encode(local.user_data)
  }
}
