# Agentes/workflows n8n — ORI SIEM

Catálogo de **26 workflows importáveis** em
[`automations/n8n/workflows/`](../automations/n8n/workflows/), gerados por
`scripts/generate_n8n_workflows.py` (fonte única: não edite o JSON à mão).
Originais, **sem credenciais embutidas**, importam **inativos**
(`active: false`): revise, teste com dados sintéticos e ative um a um.

> **Licença:** os workflows são Apache-2.0, mas a plataforma n8n usa a
> **Sustainable Use License** (fair-code, **não é open source OSI**): uso
> interno próprio é permitido; hospedar o n8n para clientes/MSSP,
> white-label ou deixar terceiros criarem/editarem workflows exige acordo
> comercial com a n8n. Ver [Supply chain e licenças](supply-chain-licencas.md).

## Catálogo

| # | Workflow | Gatilho | Endpoint ORI |
|---|---|---|---|
| 01 | Ingestão de logs | webhook `ori-01-ingestao-logs` | `POST /api/v1/ingest` |
| 02 | CTI feeds | cron `0 */2 * * *` | `POST /api/v1/cti/sync` |
| 03 | Vulnerabilidades KEV/EPSS/NVD/OSV | cron `30 3 * * *` | `POST /api/v1/vuln/sync` |
| 04 | Triagem de alertas | webhook | `POST /api/v1/alerts/triage` |
| 05 | SOAR aprovação humana | webhook `ori-soar` | ver fluxo abaixo |
| 06 | Tickets/ITSM | webhook | `POST /api/v1/tickets` |
| 07 | Notificações | webhook | `POST /api/v1/notify` |
| 08 | Dashboards refresh | cron `*/15 * * * *` | `POST /api/v1/dashboards/refresh` |
| 09 | Backup | cron `0 2 * * *` | `POST /api/v1/backup/run` |
| 10 | Healthcheck | cron `*/5 * * * *` | `GET /healthz` |
| 11 | Qualidade/testes | cron `0 6 * * 1-5` | `POST /api/v1/quality/run` |
| 12 | GitHub CI | webhook | `POST /api/v1/ci/github` |
| 13 | GitLab CI | webhook | `POST /api/v1/ci/gitlab` |
| 14 | Cloud custos/FinOps | cron `0 7 * * *` | `POST /api/v1/cloud/costs` |
| 15 | Cloud saúde | cron `*/10 * * * *` | `GET /api/v1/cloud/health` |
| 16 | Relatório executivo | cron `0 8 * * 1` | `POST /api/v1/reports/executive` |
| 17 | Relatório SLA/MTTR | cron `0 8 * * *` | `POST /api/v1/reports/sla` |
| 18 | Identidade/UEBA | webhook | `POST /api/v1/identity/events` |
| 19 | Ativos/ASM | webhook | `POST /api/v1/assets/sync` |
| 20 | Endpoint/EDR | webhook | `POST /api/v1/edr/events` |
| 21 | Rede/NDR | webhook | `POST /api/v1/ndr/events` |
| 22 | Cloud CSPM/CNAPP | webhook | `POST /api/v1/cloud/findings` |
| 23 | OT/ICS passivo | webhook | `POST /api/v1/ot/events` |
| 24 | Compliance LGPD/ISO | cron `0 9 1 * *` | `POST /api/v1/compliance/report` |
| 25 | Casos/DFIR | webhook | `POST /api/v1/cases` |
| 26 | Retenção/arquivamento | cron `30 1 * * *` | `POST /api/v1/retention/run` |

Crons rodam no fuso `America/Sao_Paulo` (fixado no workflow e no compose).

## Instalação (Ubuntu Server + Docker)

```bash
cd automations/n8n
cp .env.example .env   # preencha no servidor, nunca commite
docker compose up -d
```

O compose fixa bind em `127.0.0.1:5678`: exponha somente atrás de reverse
proxy HTTPS (Caddy/Nginx/Cloudflare Tunnel) com autenticação, rate-limit e
limite de tamanho de corpo. Em produção fixe `N8N_IMAGE` por versão/digest
testado em lab. Backup do volume `n8n_data` e da `N8N_ENCRYPTION_KEY` em
cofre separado (sem a chave, credenciais do n8n não são recuperáveis).

## Variáveis (sem segredo no JSON)

- `ORI_API_URL` — base da API do ORI (HTTPS em produção).
- `ORI_API_TOKEN` — token de serviço, escopo mínimo; só é enviado para
  `ORI_API_URL`, **nunca** para `ORI_NOTIFY_URL`.
- `ORI_WEBHOOK_SECRET` — segredo dos webhooks de entrada, 32+ caracteres.
- `ORI_NOTIFY_URL` — serviço **interno confiável** de notificação/aprovação
  (obrigatório para o 05; recebe a `resume_url`, por isso nunca aponte para
  e-mail/chat direto).
- `ORI_TENANT_ID` — tenant dos agendamentos; vazio = `all-tenants` (o token
  precisa ter esse escopo; relatórios/backup/retenção iteram no servidor).
- `N8N_ENCRYPTION_KEY` — chave forte em cofre.

Os workflows leem `ORI_*` via `$env`, o que exige
`N8N_BLOCK_ENV_ACCESS_IN_NODE=false` (já no compose). Consequência: quem
pode **editar** workflow pode ler essas variáveis — restrinja a edição a
administradores e ative 2FA/SSO no n8n.

## Contrato dos webhooks de entrada

Todo webhook (01, 04–07, 12, 13, 18–23, 25) falha fechado, nesta ordem:

1. **Segredo**: header `x-ori-webhook-secret` (ou `x-gitlab-token`, para o
   GitLab usar o *secret token* nativo) igual a `ORI_WEBHOOK_SECRET`
   (mín. 32 caracteres), senão `401 {"ok":false,"error":"nao_autorizado"}`
   sem processar. GitHub não manda header estático: o reverse proxy valida
   a assinatura HMAC (`X-Hub-Signature-256`) e injeta
   `x-ori-webhook-secret` + `x-ori-tenant-id` internamente, removendo
   qualquer header homônimo vindo de fora.
2. **Envelope** (Code node, sem exceção para o chamador): corpo objeto JSON
   (array só no 01), máx. 1 MB; `tenant_id` via header `x-ori-tenant-id`,
   corpo ou query — divergência entre fontes é rejeitada; formato
   `[A-Za-z0-9][A-Za-z0-9_-]{1,63}`; `environment` em
   `prod|staging|lab|dev` (padrão `prod`); chaves sensíveis
   (`authorization`, `password`, `api_key`, tokens, `__proto__` etc.) são
   removidas recursivamente do payload. Inválido →
   `400 {"ok":false,"error":"<codigo>"}`.
3. **Idempotência**: `Idempotency-Key` de `idempotency-key`,
   `x-github-delivery`, `x-gitlab-event-uuid`, `event_id`/`idempotency_key`
   do corpo ou, na falta, hash determinístico do conteúdo (retry idêntico
   não duplica; eventos distintos com payload idêntico colidem — envie
   `event_id`). Obrigatória explícita no 05/06/07/25 (efeito colateral:
   SOAR, ticket, notificação, caso).
4. **Entrega**: `POST` autenticado à API com `Idempotency-Key` e
   `X-ORI-Tenant-Id`, timeout 30 s, **sem seguir redirect** (não vaza o
   `Authorization`), retry 3×/5 s com a mesma chave. Sucesso →
   `202 {"ok":true,"status":"aceito","idempotency_key":...}`; falha após
   retries → `502` genérico com a chave (o chamador pode repetir com a
   mesma chave sem duplicar).

A API do ORI continua obrigada a **vincular token ↔ tenant** e a honrar a
`Idempotency-Key` (mesma chave + mesmo tenant = mesmo resultado, sem novo
efeito). O workflow valida formato; quem autoriza é o servidor.

Exemplo sintético:

```bash
curl -X POST https://n8n.exemplo.invalid/webhook/ori-04-alertas-triagem \
  -H 'Content-Type: application/json' \
  -H 'x-ori-webhook-secret: <segredo>' \
  -H 'idempotency-key: alerta-sintetico-0001' \
  -d '{"tenant_id":"tenant-demo","environment":"lab","event_id":"alerta-sintetico-0001","severity":"high"}'
```

## Agendamentos: idempotência, erro e alerta

Cada execução leva `Idempotency-Key: <workflow>-<slot>` (slot = minuto,
hora, dia ou mês conforme o cron): rodar duas vezes no mesmo slot — manual
ou por retry — não duplica backup/relatório/retenção. Para forçar nova
execução fora do slot, chame a API diretamente com outra chave. Falha após
retries: alerta em `ORI_NOTIFY_URL` (sem token da API) e a execução é
marcada como erro (`StopAndError`), para o *Error Workflow* do n8n (crie um
e associe em *Settings → Error Workflow* de cada workflow; ele não vem no
catálogo para manter os 26). Histórico: sucesso sem payload
(`saveDataSuccessExecution: none`), erro com dados e poda em 14 dias no
compose.

## SOAR com aprovação humana (05)

1. Webhook autenticado + envelope com `action` obrigatória e
   `Idempotency-Key` explícita → registra solicitação em
   `POST /api/v1/soar/requests` com `dry_run:true, approval_required:true`.
   A API responde `request_id` (sem ele, `502` e nada segue).
2. Pede aprovação ao serviço interno (`ORI_NOTIFY_URL`) com `tenant_id`,
   `request_id`, `action` e `resume_url`; responde `202 pending_approval`
   ao chamador e aguarda no *Wait* (limite 24 h).
3. O aprovador aprova/recusa **no ORI, autenticado** (separação de funções:
   aprovador ≠ solicitante; expiração e decisão ficam no servidor). Só
   então o ORI chama a `resume_url` — ela apenas acorda o workflow, **não
   aprova nada**: link vazado/prefetch de scanner não executa.
4. Ao acordar, o workflow ignora o payload da retomada e consulta
   `GET /api/v1/soar/requests/<request_id>/approval`. Só executa
   (`POST /api/v1/soar/execute`, somente `request_id` + `tenant_id`,
   idempotência `<request_id>:execute`) se `status:"approved"` com
   `approver_id` presente e diferente de `requested_by`. Recusa, pendência
   ou expiração → auditoria `soar_nao_aprovado`, sem executar. Execução,
   falha de execução e falha de verificação também são auditadas
   (`POST /api/v1/audit`); falha de auditoria após executar marca a
   execução como erro — reexecutar é seguro pela idempotência.

Contrato que a API precisa honrar: `approval` devolve
`{status: approved|rejected|pending|expired, approver_id, requested_by}`;
`execute` só aceita `request_id` aprovado, não expirado e ainda não
executado. OT (23) é só ingestão passiva: nenhuma ação automática.

## Importar e testar

n8n → *Workflows → Import from File* → cada JSON. Confira endpoints e
variáveis, ative um a um e teste com dados sintéticos (webhook sem segredo
→ 401; tenant divergente → 400; mesmo `event_id` duas vezes → um efeito;
SOAR sem aprovação → nada executa). Validação automatizada local, sem rede
nem credenciais:

```bash
python3 scripts/generate_n8n_workflows.py          # regenera os 26 JSON
python3 scripts/generate_n8n_workflows.py --check  # falha se JSON divergir/extra
python3 -m unittest tests.test_n8n_workflows       # grafo, segurança, JS simulado
```

Limite honesto: os testes validam JSON/grafo/regras e executam o JS de
validação localmente; importação e execução reais no n8n (versão fixada)
precisam ser confirmadas em lab antes de produção.
