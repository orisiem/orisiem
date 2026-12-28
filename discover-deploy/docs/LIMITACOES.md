# docs/LIMITACOES.md

- **Somente IPv4.** IPv6 fica para pacote posterior.
- **ICMP** depende de permissão; sem ela, usa TCP connect nas portas de vivacidade.
- **MAC** vem de `/proc/net/arp` (Linux); em outros sistemas retorna vazio.
- **DNS SRV** cobre resposta direta; CNAME extenso e EDNS não são tratados.
- **WinRM e agentless** dependem dos helpers `ori-agent-deploy-winrm` e
  `ori-agentless-collector` presentes no servidor ORI; sem eles a ação falha com registro.
- **Assinatura** é HMAC simétrico (stdlib). A produção pode migrar para Ed25519 quando o
  módulo criptográfico estiver disponível.
- **Sem descoberta passiva** (espelho/NetFlow) e **sem varredura de vulnerabilidade**.
- **Sem descoberta de topologia L2** (LLDP/CDP); apenas ARP local.
- **Captura de banner** é mínima (limite de bytes, sanitização); não substitui fingerprint profundo.