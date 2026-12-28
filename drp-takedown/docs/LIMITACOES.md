# Limitações conhecidas

- **Coleta não incluída.** O módulo registra achados; a coleta (OSINT, feeds, deep/dark) é externa e deve entrar por fonte legítima/licenciada, sem burlar controle de acesso.
- **Envio não é automático.** O sistema registra o pedido e o canal oficial; o envio efetivo é feito pelo operador/portal. Integração com API de plataforma pode ser adicionada quando houver credencial e permissão.
- **Remoção não é garantida nem controlada.** A decisão é do registrador, host ou plataforma; prazos são alertas de SLA, não compromissos.
- **Catálogo de canais requer preenchimento de contato oficial.** Os campos `contact` são marcadores de "onde obter" (RDAP/formulário), não endereços inventados.
- **Cobertura de ccTLD.** Regras e prazos variam por registro nacional; ajustar política do canal.
- **LGPD é minimização técnica, não parecer jurídico.** Bases legais, notificação de titulares e retenção devem ser validadas pelo encarregado/jurídico.
- **Escala.** SQLite atende unidade/SOC pequeno; para grande volume migrar para PostgreSQL mantendo o mesmo esquema e `tenant_id`.
- **Retenção.** O expurgo é lógico (`is_expired`); a rotina de exclusão física/anonimização deve ser agendada pelo operador.
- **Sem nomes de fabricantes no produto.** O estudo comparativo usa apenas categorias de abordagem.