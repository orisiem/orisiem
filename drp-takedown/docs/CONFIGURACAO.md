# Configuração

- Banco: caminho SQLite via `--db` na CLI (padrão `ori_drp.db`) ou `OriDrp(db_path)`.
- Bootstrap: `python -m ori_drp seed` cria o catálogo base de canais oficiais.
- Canais: completar o campo `contact` com o contato oficial real (obtido por RDAP do domínio, RDAP do RIR para IP, ou formulário público da plataforma) usando `ChannelCatalog.add_channel` ou atualizando o registro do canal.
- Canais customizados: `add_channel(platform_type, platform_name, channel_kind, contact, policy_basis, sla_first_response_hours, sla_resolution_hours, escalation_path, official)`.
- SLA por canal: `sla_first_response_hours` e `sla_resolution_hours` definidos por canal; alertas gerados por `TakedownService.sla_alerts`.
- Papéis aprovadores: `APPROVER_ROLES` = coordenador, juridico, dpo, aprovador (ajustável em `governance.py`).
- Retenção: `DEFAULT_RETENTION_DAYS = 365`; use `governance.retention_due` / `is_expired` para rotina de expurgo.
- Diretório de pacotes: `out_dir` em `build_package` (padrão `ori_drp_pacotes/`).