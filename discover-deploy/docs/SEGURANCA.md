# docs/SEGURANCA.md

- **Escopo**: `AuthorizationScope` exige ao menos uma faixa; rejeita `0.0.0.0/0`, IPv6 e alvos
  inválidos; aplica exclusões; o motor reconfere `is_authorized` por alvo (defesa em profundidade).
- **Auditoria**: toda execução registra início, sweep, ativos, domínio, início/fim de ação,
  bloqueios, recusas e resultado. Registros não contêm segredos nem valores de credencial.
  A trilha é append-only com `fsync` e elo por hash (`verify` detecta adulteração).
- **Execução remota**: somente instalador assinado. Sem shell. Argumentos validados
  (`ipaddress`, regex de versão, digest SHA-256, conta SSH). SSH com `BatchMode=yes`,
  `StrictHostKeyChecking=yes` e `known_hosts` obrigatório. WinRM/agentless via helpers oficiais.
- **Aprovação**: token = hash do plano. Alterar qualquer ação invalida a aprovação.
  A execução real exige ainda `ORI_DISCOVER_ALLOW_REAL_APPLY=1` e manifesto válido.
- **Manifesto**: `installers/manifest.json` com `version`, `digests[canal]`, `signed_at`,
  `signature` (HMAC-SHA256). Chave em `ORI_AGENT_INSTALLER_HMAC_KEY`. Sem chave válida, nada roda.
- **Multi-tenant**: inventário e auditoria carimbam `tenant_id`; consultas filtram por tenant.
- **Limites de taxa**: `hosts_per_second` e `connections_per_second` limitam a varredura para
  não derrubar serviços nem acionar bloqueio de rede.