# ori-discover-exportacao-agendada

| Versão | Data | Changelog |
|--------|------|-----------|
| 1.0.0 | 2026-12-27 | Criação do agente: exportação agendada de relatórios de busca por tenant |

## 1. Objetivo
Permitir que relatórios de busca (Discover) sejam exportados de forma agendada
em CSV ou JSON, por tenant, com destino controlado por variável de ambiente.

## 2. Gatilho
Webhook `POST /webhook/ori-discover-exportacao-agendada`.

## 3. Fluxo passo a passo
1. `Webhook Export` recebe o pedido de exportação.
2. `Validar Tenant` rejeita (400) se `body.tenant_id` estiver ausente.
3. `Formato Valido` aceita somente `csv` ou `json` (padrão `csv`); senão 422.
4. `Agendar Exportacao` chama `POST /api/v1/discover/exportacoes` com
   tenant, busca, formato, período, cron e destino (`ORI_EXPORT_SINK`).
5. `Responder 202` devolve `{ok:true, exportacao_id, status}`.
6. Erro na API → `Responder Erro` (500).

## 4. Entradas e saídas
- **Entrada:** `{tenant_id, busca_id, formato, periodo, agendamento_cron}`.
- **Saída:** HTTP 202 com `exportacao_id`; registro de exportação criado.
- **Códigos:** 202, 400, 422, 500.

## 5. Configuração
- Path do webhook: `ori-discover-exportacao-agendada`.
- Destino: variável `ORI_EXPORT_SINK` (nunca fixo no JSON).
- Timeout: 20 s; retentativas: 2.

## 6. Variáveis de ambiente
`ORI_API_URL`, `ORI_API_TOKEN`, `ORI_EXPORT_SINK`.

## 7. Endpoints
- `POST /api/v1/discover/exportacoes`

## 8. Regras de segurança
- `tenant_id` obrigatório (400 sem ele) — garante isolamento por tenant.
- Credenciais apenas por `$env`; destino da exportação vem de variável.
- Exportação é geração de arquivo, não altera dados; nenhuma ação destrutiva.

## 9. Exemplo com dados sintéticos
Requisição:

    POST /webhook/ori-discover-exportacao-agendada
    {
      "tenant_id": "tnt-sint-02",
      "busca_id": "hunt-sint-001",
      "formato": "csv",
      "periodo": "2026-12-01/2026-12-26",
      "agendamento_cron": "0 3 * * *"
    }

Resposta: `{"ok":true,"exportacao_id":"exp-sint-9001","status":"agendada"}`

Teste negativo:

    {"busca_id":"hunt-sint-001","formato":"pdf"}
    -> HTTP 400 {"ok":false,"erro":"tenant_id obrigatorio"}

## 10. Importação e teste
1. Importar o JSON e ativar.
2. Enviar o payload de exemplo e conferir 202.
3. Enviar `formato: "xml"` com tenant e conferir 422.
4. Enviar sem `tenant_id` e conferir 400.