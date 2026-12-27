sudo /opt/ori-update/bin/ori-update-daily.sh --check-only
sudo /opt/ori-update/bin/ori-update-report.py --print
systemctl list-timers 'ori-update-*'