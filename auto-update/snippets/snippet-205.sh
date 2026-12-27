sudo cp bin/ori-update-siem.py /opt/ori-update/bin/
sudo chmod 0755 /opt/ori-update/bin/ori-update-siem.py
sudo cp systemd/ori-update-siem.service systemd/ori-update-siem.timer /etc/systemd/system/

# 1) verificação sem efeito
sudo /usr/bin/python3 /opt/ori-update/bin/ori-update-siem.py --check-only --ignore-window

# 2) simulação completa (dry-run)
sudo /usr/bin/python3 /opt/ori-update/bin/ori-update-siem.py --ignore-window

# 3) backups existentes / rollback manual simulado
sudo /usr/bin/python3 /opt/ori-update/bin/ori-update-siem.py --list-backups
sudo /usr/bin/python3 /opt/ori-update/bin/ori-update-siem.py --rollback 20261227T031500Z

# 4) habilitar
sudo systemctl daemon-reload
sudo systemctl enable --now ori-update-siem.timer
systemctl list-timers 'ori-update-*'