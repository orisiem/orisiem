variable "region" {
  type        = string
  description = "Região principal (home region) da conta Always Free, ex.: sa-saopaulo-1, sa-vinhedo-1. Recursos Always Free só existem na home region."
  validation {
    condition     = can(regex("^[a-z]{2}-[a-z]+-[0-9]$", var.region))
    error_message = "region deve ser um identificador OCI válido, ex.: sa-saopaulo-1."
  }
}
variable "compartment_id" {
  type        = string
  description = "OCID do compartment do lab (não commitar valor real). Use compartment dedicado, nunca a tenancy root."
  validation {
    condition     = can(regex("^ocid1\\.(compartment|tenancy)\\.oc1\\.", var.compartment_id)) && !strcontains(var.compartment_id, "SUBSTITUIR")
    error_message = "compartment_id deve ser um OCID de compartment/tenancy."
  }
}
variable "availability_domain" {
  type        = string
  description = "Availability domain, ex.: Uocm:SA-SAOPAULO-1-AD-1 (valor real da conta)."
  validation {
    condition     = length(trimspace(var.availability_domain)) > 0 && !strcontains(var.availability_domain, "SUBSTITUIR")
    error_message = "availability_domain precisa do valor real da conta (placeholder não é aceito)."
  }
}
variable "ubuntu_arm64_image_id" {
  type        = string
  description = "OCID da imagem Ubuntu Server 24.04 ARM64 (aarch64) na região. Imagem x86 não boota no A1."
  validation {
    condition     = can(regex("^ocid1\\.image\\.oc1\\.", var.ubuntu_arm64_image_id)) && !strcontains(var.ubuntu_arm64_image_id, "SUBSTITUIR")
    error_message = "ubuntu_arm64_image_id deve ser um OCID de imagem."
  }
}
variable "ssh_public_key" {
  type        = string
  description = "Chave pública SSH Ed25519 do operador (vai para o usuário oriops via cloud-init)."
  validation {
    condition     = can(regex("^ssh-ed25519 [A-Za-z0-9+/]{40,}={0,3}( |$)", var.ssh_public_key)) && !strcontains(var.ssh_public_key, "SUBSTITUIR")
    error_message = "ssh_public_key deve ser uma chave pública ssh-ed25519 válida (sem placeholder)."
  }
}
variable "ssh_source_cidr" {
  type        = string
  description = "CIDR IPv4 do operador autorizado ao SSH (ideal /32). Obrigatório, sem default aberto."
  validation {
    # CIDR válido, prefixo /24../32: barra 0.0.0.0/0 e faixas largas demais
    # para um único operador (ex.: /8 de provedor inteiro).
    condition = (
      can(cidrhost(var.ssh_source_cidr, 0)) &&
      can(regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}/(2[4-9]|3[0-2])$", var.ssh_source_cidr))
    )
    error_message = "ssh_source_cidr deve ser IPv4 válido com prefixo /24 a /32 (nunca 0.0.0.0/0)."
  }
}
variable "ocpus" {
  type        = number
  default     = 2
  description = "OCPUs A1. Teto do lab: 2 (metade da franquia Always Free de 4, margem para outro uso)."
  validation {
    condition     = var.ocpus >= 1 && var.ocpus <= 2 && floor(var.ocpus) == var.ocpus
    error_message = "Lab Always Free: ocpus inteiro entre 1 e 2."
  }
}
variable "memory_in_gbs" {
  type        = number
  default     = 12
  description = "Memória A1 em GB. Teto do lab: 12 (metade da franquia Always Free de 24)."
  validation {
    condition     = var.memory_in_gbs >= 4 && var.memory_in_gbs <= 12 && floor(var.memory_in_gbs) == var.memory_in_gbs
    error_message = "Lab Always Free: memory_in_gbs inteiro entre 4 e 12."
  }
}
variable "boot_volume_gbs" {
  type        = number
  default     = 80
  description = "Boot volume em GB. Franquia Always Free total de block volume: 200 GB; teto do lab 100 GB deixa margem."
  validation {
    condition     = var.boot_volume_gbs >= 50 && var.boot_volume_gbs <= 100 && floor(var.boot_volume_gbs) == var.boot_volume_gbs
    error_message = "Lab Always Free: boot_volume_gbs inteiro entre 50 e 100."
  }
}
