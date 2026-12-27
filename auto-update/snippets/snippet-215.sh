sudo cp bin/ori-update-intel.py /opt/ori-update/bin/
sudo chmod 0755 /opt/ori-update/bin/ori-update-intel.py
sudo cp systemd/ori-update-intel.service systemd/ori-update-intel.timer /etc/systemd/system/

# 1) consulta e simulação (não grava bases nem alertas)
sudo /usr/bin/python3 /opt/ori-update/bin/ori-update-intel.py --check-only --ignore-window

# 2) simulação completa com todas as bases
sudo /usr/bin/python3 /opt/ori-update/bin/ori-update-intel.py --ignore-window

# 3) apenas CVE/KEV/EPSS, sem regras e sem CTI
sudo /usr/bin/python3 /opt/ori-update/bin/ori-update-intel.py --ignore-window \
     --sources nvd,kev,epss --no-rules --no-cti

# 4) proveniência acumulada
sudo cat /var/lib/ori-siem/intel/provenance.json

# 5) habilitar
sudo systemctl daemon-reload
sudo systemctl enable --now ori-update-intel.timer
systemctl list-timers 'ori-update-*'