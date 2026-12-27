sudo install -d -m 0755 /opt/ori-update/{bin,lib,etc,docs,systemd}
sudo cp -r lib bin etc docs systemd /opt/ori-update/
sudo install -d -m 0750 /etc/ori-update /var/lib/ori-update /var/log/ori-update /var/backups/ori-update
sudo cp etc/ori-update/config.json /etc/ori-update/config.json
sudo cp etc/ori-update/inventory.json /etc/ori-update/inventory.json
sudo chmod 0755 /opt/ori-update/bin/*.py

# validação em dry-run (padrão: nada é aplicado)
sudo /usr/bin/python3 /opt/ori-update/bin/ori-update-system.py --apply --ignore-window

# unidades
sudo cp systemd/ori-update.target systemd/ori-update-system.* /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now ori-update-system.timer

# trilha de auditoria
sudo tail -n 5 /var/lib/ori-update/audit/$(date -u +%F).jsonl