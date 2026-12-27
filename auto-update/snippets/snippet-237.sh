# 1) instalar
sudo ./install.sh

# 2) simulação integral (nenhuma mutação)
sudo /opt/ori-update/bin/ori-update-daily.sh --check-only --ignore-window

# 3) relatório diário em modo leitura
sudo /opt/ori-update/bin/ori-update-report.py --print

# 4) importar os 2 workflows no n8n (Workflows → Import from File)
#    n8n/ori-daily-check.json
#    n8n/ori-report-approvals.json
#    e definir as variáveis de ambiente ORI_OWNER_EMAIL / webhooks

# 5) habilitar timers
sudo systemctl enable --now ori-update-{system,siem,agents,intel,apts,report}.timer
systemctl list-timers 'ori-update-*'

# 6) auditoria
sudo tail -n 5 /var/lib/ori-update/audit/$(date -u +%F).jsonl