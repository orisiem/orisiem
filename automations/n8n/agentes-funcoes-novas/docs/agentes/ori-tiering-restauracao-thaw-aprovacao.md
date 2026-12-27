# ori-tiering-restauracao-thaw-aprovacao

| Versão | Data | Changelog |
|--------|------|-----------|
| 1.0.0 | 2026-12-27 | Criação do agente: restauração (thaw) sob demanda com aprovação humana e auditoria |

## 1. Objetivo
Restaurar (thaw) índices das camadas Cold/Frozen sob demanda, com pausa
explícita para aprovação humana e registro completo de auditoria.

## 2. Gatilho
Webhook `POST /webhook/ori-tiering-restauracao-thaw-aprovacao`.

## 3. Fluxo passo a passo
1. `Webhook Thaw` recebe o pedido.
2. `Validar Tenant` rejeita (400) se `tenant_id` ausente.
3. `Validar Pedido` exige `indice` e `solicitante` não vazios; senão 422.
4. `Pedir Aprovacao` envia pedido ao `ORI_ALERT_WEBHOOK` com destinatário
   `ORI_APPROVER_EMAIL` e o link de retomada `$execution.resumeUrl`.
5. `Aguardar Aprovacao` (Wait, resume por webhook) **pausa a execução**.
6. `Aprovado` verifica `decisao = "aprovado"` (case-insensitive).
   Negado → `Responder Negado` (403), sem executar nada.
7. `Executar Thaw` chama `POST /api/v1/tiering/thaw`.
8. `Registrar Auditoria` grava em `POST /api/v1/auditoria` (quem pediu, quem aprovou, resultado).
9. `Responder 200` devolve `{ok:true, indice, status:"thaw_executado"}`.
10. Falha em qualquer etapa → `Responder Erro` (500).

## 4. Entradas e saídas
- **Entrada:** `{tenant_id, indice, solicitante, justificativa}`.
- **Retomada (aprovação):** `{decisao:"aprovado"|"negado", aprovador}`.
- **Saída:** HTTP 200 (executado), 403 (negado), 400/422 (validação), 500 (erro).

## 5. Configuração
- Path do webhook: `ori-tiering-restauracao-thaw-aprovacao`.
- O nó Wait usa `resume: webhook` com sufixo `aprovacao`; o link é montado
  dinamicamente em `$execution.resumeUrl`.
- Timeout do thaw: 120 s; retentativas: 2.
- Aprovador: variável `ORI_APPROVER_EMAIL`.

## 6. Variáveis de ambiente
`ORI_API_URL`, `ORI_API_TOKEN`, `ORI_ALERT_WEBHOOK`, `ORI_APPROVER_EMAIL`.

## 7. Endpoints
- `POST /api/v1/tiering/thaw`
- `POST /api/v1/auditoria`

## 8. Regras de segurança
- `tenant_id` obrigatório no webhook (400 sem ele).
- Credenciais apenas por `$env`.
- **Ação destrutiva/oneroso somente com aprovação humana:** sem `decisao = "aprovado"`
  o thaw não é executado (403).
- Toda execução gera registro de auditoria com solicitante e aprovador.

## 9. Exemplo com dados sintéticos
Pedido:

    POST /webhook/ori-tiering-restauracao-thaw-aprovacao
    {
      "tenant_id": "tnt-sint-01",
      "indice": "ori-sint-2025.11",
      "solicitante": "u.sint.analista1",
      "justificativa": "Investigacao CASE-2026-0001"
    }

Retomada da aprovação:

    POST <resumeUrl>
    {"decisao":"aprovado","aprovador":"ciso@tnt-sint-01.sint.local"}

Resposta final: `{"ok":true,"indice":"ori-sint-2025.11","status":"thaw_executado"}`

Negado: `{"decisao":"negado"}` → HTTP 403 `{"ok":false,"erro":"thaw nao aprovado"}`

## 10. Importação e teste
1. Importar o JSON e ativar.
2. Enviar o pedido de exemplo; confirmar que a execução fica **em espera** no nó Wait
   e que o pedido de aprovação chegou ao webhook.
3. Retomar com `decisao:"negado"` → confirmar 403 e nenhuma chamada a `/tiering/thaw`.
4. Repetir retomando com `decisao:"aprovado"` → confirmar 200 e registro em `/auditoria`.
5. Enviar sem `tenant_id` → 400; sem `indice` → 422.