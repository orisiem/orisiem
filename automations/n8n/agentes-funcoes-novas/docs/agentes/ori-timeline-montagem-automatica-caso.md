# ori-timeline-montagem-automatica-caso

| Versão | Data | Changelog |
|--------|------|-----------|
| 1.0.0 | 2026-12-27 | Criação do agente: montagem automática da timeline unificada ao criar caso |

## 1. Objetivo
Ao criar um caso, montar automaticamente a timeline unificada da entidade
(janela padrão de 72 horas) e anexá-la ao caso, dando contexto imediato ao analista.

## 2. Gatilho
Webhook `POST /webhook/ori-timeline-montagem-automatica-caso`.

## 3. Fluxo passo a passo
1. `Webhook Caso` recebe `tenant_id`, `caso_id`, `entidade` e `janela_horas`.
2. `Validar Tenant` rejeita com 400 se `tenant_id` ausente.
3. `Montar Timeline` chama `POST /api/v1/casos/{caso_id}/timeline/montar`.
4. `Anexar Timeline ao Caso` faz `PATCH /api/v1/casos/{caso_id}` com eventos e total.
5. `Responder 200` devolve `{ok:true, caso_id, eventos}`.
6. Falha em qualquer etapa → `Responder Erro` (500).

## 4. Entradas e saídas
- **Entrada:** `{tenant_id, caso_id, entidade, janela_horas}`.
- **Saída:** HTTP 200 com total de eventos; caso com campo `timeline_eventos`.

## 5. Configuração
- Path do webhook: `ori-timeline-montagem-automatica-caso`.
- Janela padrão: 72 h (sobrescrita pelo payload).
- Timeout da montagem: 45 s; retentativas: 2.

## 6. Variáveis de ambiente
`ORI_API_URL`, `ORI_API_TOKEN`.

## 7. Endpoints
- `POST /api/v1/casos/{id}/timeline/montar`
- `PATCH /api/v1/casos/{id}`

## 8. Regras de segurança
- `tenant_id` obrigatório no webhook (400 sem ele).
- Credenciais apenas por `$env`.
- Anexa dados ao caso (PATCH aditivo); nenhuma exclusão.

## 9. Exemplo com dados sintéticos
Requisição:

    POST /webhook/ori-timeline-montagem-automatica-caso
    {
      "tenant_id": "tnt-sint-01",
      "caso_id": "CASE-2026-0005",
      "entidade": "u.sint.analista3",
      "janela_horas": 72
    }

Resposta: `{"ok":true,"caso_id":"CASE-2026-0005","eventos":42}`

## 10. Importação e teste
1. Importar o JSON e ativar.
2. Enviar o payload de exemplo e conferir 200 com total de eventos.
3. Enviar sem `tenant_id` e conferir 400.
4. Validar no caso que `timeline_eventos` foi preenchido.