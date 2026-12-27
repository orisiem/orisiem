variable "hcloud_token" {
  type        = string
  sensitive   = true
  description = "Token da API Hetzner do projeto do lab, via TF_VAR_hcloud_token. Nunca no Git/tfvars."
  validation {
    condition     = length(var.hcloud_token) >= 32
    error_message = "hcloud_token ausente ou curto demais; exporte TF_VAR_hcloud_token."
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
    condition = (
      can(cidrhost(var.ssh_source_cidr, 0)) &&
      can(regex("^([0-9]{1,3}\\.){3}[0-9]{1,3}/(2[4-9]|3[0-2])$", var.ssh_source_cidr))
    )
    error_message = "ssh_source_cidr deve ser IPv4 válido com prefixo /24 a /32 (nunca 0.0.0.0/0)."
  }
}
variable "server_type" {
  type        = string
  default     = "cx22"
  description = "Tipo do servidor. Allowlist FinOps do lab: só CX22/CX23 (2 vCPU/4 GB); tipos maiores exigem nova aprovação de teto."
  validation {
    condition     = contains(["cx22", "cx23"], var.server_type)
    error_message = "Lab Hetzner: server_type somente cx22 ou cx23 (teto de custo aprovado)."
  }
}
variable "location" {
  type        = string
  default     = "nbg1"
  description = "Localização. Allowlist FinOps: Europa (nbg1/fsn1/hel1); regiões fora da UE custam mais."
  validation {
    condition     = contains(["nbg1", "fsn1", "hel1"], var.location)
    error_message = "Lab Hetzner: location somente nbg1, fsn1 ou hel1."
  }
}
