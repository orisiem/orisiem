# verificação sem efeito
sudo ori-update-daily.sh --check-only

# execução real (exige mode=enforce)
sudo ori-update-daily.sh

# aprovações
sudo ori-update-approvals.py list
sudo ori-update-approvals.py approve <ID> --by admin