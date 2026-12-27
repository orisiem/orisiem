sudo cp bin/ori-update-agents.py /opt/ori-update/bin/
sudo chmod 0755 /opt/ori-update/bin/ori-update-agents.py
sudo cp systemd/ori-update-agents.service systemd/ori-update-agents.timer /etc/systemd/system/

# 1) leitura de versões e plano (sem efeito)
sudo /usr/bin/python3 /opt/ori-update/bin/ori-update-agents.py --check-only --ignore-window

# 2) simulação completa do canário e promoção
sudo /usr/bin/python3 /opt/ori-update/bin/ori-update-agents.py --ignore-window \
     --target-version 2.7.0

# 3) restringir a um grupo específico
sudo /usr/bin/python3 /opt/ori-update/bin/ori-update-agents.py --ignore-window \
     --target-version 2.7.0 --group canario

# 4) habilitar
sudo systemctl daemon-reload
sudo systemctl enable --now ori-update-agents.timer
systemctl list-timers 'ori-update-*'