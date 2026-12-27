output "public_ip" {
  value       = oci_core_instance.lab.public_ip
  description = "IP público (SSH restrito ao CIDR do operador)."
}
output "private_ip" {
  value       = oci_core_instance.lab.private_ip
  description = "IP privado na subnet do lab."
}
output "instance_id" {
  value       = oci_core_instance.lab.id
  description = "OCID da instância (conferir franquia/custo no console por este ID)."
}
output "ssh_command" {
  value       = "ssh oriops@${oci_core_instance.lab.public_ip}"
  description = "Acesso do operador (chave Ed25519, somente do CIDR autorizado)."
}
output "dashboard_tunnel_command" {
  value       = "ssh -L 8080:127.0.0.1:8080 oriops@${oci_core_instance.lab.public_ip} # depois http://127.0.0.1:8080/"
  description = "Dashboard nunca público: acesso somente por túnel SSH."
}
