# ori-rca-automatica-caso-critico

| Versão | Data | Changelog |
|--------|------|-----------|
| 1.0.0 | 2026-12-27 | Criação do agente: RCA automática ao abrir caso crítico |

## 1. Objetivo
Quando um caso crítico é aberto no ORI SIEM, executar a análise de causa raiz
automaticamente e anexar hipóteses, evidências e confiança ao caso.

## 2. Gatilho
Webhook `POST /webhook/ori-rca-automatica-caso-critico` (chamado pelo ORI na abertura do caso).

## 3. Fluxo passo a passo
1. `Webhook Caso` recebe o payload do caso.
2. `Validar Tenant` verifica `body.tenant_id` não vazio → ausente vai para `Rejeitar sem Tenant` (400).
3. `Severidade Critica` verifica `body.severidade = "critica"` (case-insensitive).
   Não crítica → `Responder 200` sem executar RCA.
4. `Executar RCA` chama `POST /api/v1/rca/executar`.
5. `Anexar ao Caso` faz `PATCH /api/v1/casos/{caso_id}/rca` com hipóteses/evidências.
6. `Responder 200` devolve `{ok:true, caso_id, rca:"processado"}`.
7. Falha em qualquer etapa → `Responder Erro` (500).

## 4. Entradas e saídas
- **Entrada:** `{tenant_id, caso_id, titulo, host, ip, severidade}`.
- **Saída:** HTTP 200 com `caso_id`; caso atualizado com bloco `rca`.
- **Códigos:** 200 sucesso, 400 sem `tenant_id`, 500 falha.

## 5. Configuração
- Path do webhook: `ori-rca-automatica-caso-critico`.
- Timeout da RCA: 30 s; retentativas: 2.
- Ajuste do critério de severidade no nó `Severidade Critica`.

## 6. Variáveis de ambiente
`ORI_API_URL`, `ORI_API_TOKEN`.

## 7. Endpoints
- `POST /api/v1/rca/executar`
- `PATCH /api/v1/casos/{id}/rca`

## 8. Regras de segurança
- `tenant_id` obrigatório: webhook rejeita com 400 sem o campo.
- Credenciais apenas por `$env`.
- Sem ação destrutiva: apenas anexa análise ao caso (PATCH aditivo).

## 9. Exemplo com dados sintéticos
Requisição:

    POST /webhook/ori-rca-automatica-caso-critico
    {
      "tenant_id": "tnt-sint-01",
      "caso_id": "CASE-2026-0001",
      "titulo": "Beaconing suspeito para dominio externo",
      "host": "srv-sint-app-07",
      "ip": "10.20.30.77",
      "severidade": "critica"
    }

Resposta: `{"ok":true,"caso_id":"CASE-2026-0001","rca":"processado"}`

Teste negativo (sem tenant):

    { "caso_id": "CASE-2026-0002", "severidade": "critica" }
    -> HTTP 400 {"ok":false,"erro":"tenant_id obrigatorio"}

## 10. Importação e teste
1. Importar o JSON e ativar.
2. Copiar a URL de produção do nó Webhook.
3. Enviar o payload de exemplo com `curl` e conferir 200.
4. Enviar sem `tenant_id` e conferir 400.
5. Enviar com `severidade:"media"` e conferir 200 sem chamada à API de RCA.