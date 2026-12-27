sudo cp bin/ori-update-apts.py /opt/ori-update/bin/
sudo chmod 0755 /opt/ori-update/bin/ori-update-apts.py
sudo cp systemd/ori-update-apts.service systemd/ori-update-apts.timer /etc/systemd/system/

# 1) consulta e simulação (não grava snapshot nem mapeamento)
sudo /usr/bin/python3 /opt/ori-update/bin/ori-update-apts.py --check-only --ignore-window

# 2) simulação completa com mapeamento de regras
sudo /usr/bin/python3 /opt/ori-update/bin/ori-update-apts.py --ignore-window \
     --rules-dir /var/lib/ori-siem/rules

# 3) segunda execução (já com snapshot): confirma detecção de "sem mudança"
sudo /usr/bin/python3 /opt/ori-update/bin/ori-update-apts.py --ignore-window

# 4) inspeção dos artefatos
sudo jq '.meta' /var/lib/ori-siem/apts/profiles.json
sudo tail -n 3 /var/lib/ori-siem/apts/profiles-history.jsonl
sudo jq '.tecnicas | length' /var/lib/ori-siem/apts/attack-mapping.json

# 5) habilitar
sudo systemctl daemon-reload
sudo systemctl enable --now ori-update-apts.timer
systemctl list-timers 'ori-update-*'