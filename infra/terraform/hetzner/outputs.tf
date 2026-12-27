output "ipv4" {
  value       = hcloud_server.lab.ipv4_address
  description = "IPv4 público (SSH restrito ao CIDR do operador)."
}
output "server_id" {
  value       = hcloud_server.lab.id
  description = "ID do servidor (conferir custo/destroy no console por este ID)."
}
output "ssh_command" {
  value       = "ssh oriops@${hcloud_server.lab.ipv4_address}"
  description = "Acesso do operador (chave Ed25519, somente do CIDR autorizado)."
}
output "dashboard_tunnel_command" {
  value       = "ssh -L 8080:127.0.0.1:8080 oriops@${hcloud_server.lab.ipv4_address} # depois http://127.0.0.1:8080/"
  description = "Dashboard nunca público: acesso somente por túnel SSH."
}
