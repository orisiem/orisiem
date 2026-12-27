# Procedimentos de Rollback — ORI SIEM

## SIEM (ORI)
1. Backup automático antes de qualquer aplicação: `/var/backups/ori-update/siem/<ID>/`
   contendo `payload.tar.gz` e `manifest.json` (sha256 + inventário de arquivos).
2. Rollback automático ocorre quando falha a aplicação, um teste de fumaça ou o
   health check — sem aguardar aprovação (contenção de incidente).
3. Rollback manual:
   ```bash
   ori-update-siem.py --list-backups
   ori-update-siem.py --rollback <BACKUP_ID>