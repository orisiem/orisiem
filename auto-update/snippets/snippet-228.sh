# listar pendentes
curl -s -X POST https://n8n.exemplo.local/webhook/ori-approvals \
  -H 'Content-Type: application/json' -d '{"action":"list"}'

# aprovar
curl -s -X POST https://n8n.exemplo.local/webhook/ori-approvals \
  -H 'Content-Type: application/json' \
  -d '{"action":"approve","id":"apr-20261227-ab12cd","by":"admin","note":"janela aprovada"}'