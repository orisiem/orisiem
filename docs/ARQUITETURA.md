# Arquitetura

## Visão geral

```mermaid
flowchart LR
    A["Registros brutos"] --> B["parse_record<br/>JSON · syslog · CEF · kv"]
    B -->|"ParseError"| Q["Quarentena"]
    B --> C["normalize<br/>aliases → schema canônico"]
    C --> D["Event"]
    D --> E["Engine<br/>regras YAML"]
    E --> F["Correlator<br/>janela + cooldown"]
    F --> G["Alert"]
    D --> H["IndicatorStore<br/>CTI"]
    G --> I["incident_score"]
    H --> I
    I --> J["dedup_key"]
    J --> K["Store<br/>SQLite · auditoria"]
    K --> L["Caso"]
    K --> M["API / CLI"]
```

## Camadas

| Camada | Módulos | Papel | Regra de ouro |
|---|---|---|---|
| Modelo | `models`, `errors` | Estruturas imutáveis e exceções | Nenhum efeito colateral |
| Ingestão | `ingest`, `normalize` | Converter texto em campos canônicos | Conteúdo é dado, nunca instrução |
| Detecção | `detect/*` | Casamento de regra e correlação | Operador em allowlist, sem `eval` |
| Priorização | `risk`, `dedup`, `indicators` | Score, dedup e CTI | Score é auditável e explicável |
| Persistência | `store` | Casos, notas, auditoria | Toda escrita de caso gera trilha |
| Identidade | `tenancy` | RBAC e chave de API | `tenant_id` vem da credencial |
| Resposta | `soar` | Playbooks e ações | Dry-run por padrão, aprovação explícita |
| Interface | `api`, `cli`, `pipeline` | Orquestração e exposição | Nenhuma regra de negócio nova aqui |

## Decisões de projeto

| Decisão | Alternativa descartada | Motivo |
|---|---|---|
| `PyYAML` como única dependência | Pydantic, FastAPI no núcleo | Instalar e rodar em qualquer lugar; API é extra |
| Dataclass `frozen` | Classes mutáveis | Evento e alerta são fatos imutáveis |
| Parser próprio de condição | `eval` ou biblioteca de expressão | Zero execução de código; limite de tokens |
| Operadores em `frozenset` | `getattr` dinâmico | Allowlist explícita e testável |
| Store com SQLite | ORM completo | Zero dependência; schema pequeno e legível |
| Auditoria encadeada por hash | Log simples | Detecta alteração retroativa da trilha |
| `tenant_id` da credencial | Campo no payload | Impede forjar evento em nome de outro tenant |
| Dedup por bucket de tempo | Dedup por id de evento | Evita tempestade de alerta idêntico |

## Fronteiras de confiança

1. **Entrada** — o registro bruto é hostil por definição. Parser não executa nada,
não abre caminho, não faz requisição.
2. **Tenant** — a chave de API define o tenant. Nenhum campo do evento altera esse
valor. Consulta sempre filtra por `tenant_id`.
3. **Saída (SOAR)** — ação só existe se estiver registrada em `ActionRegistry`.
Passo com `requires_approval` não roda sem aprovação explícita.
4. **Segredo** — nenhum segredo em código ou YAML; nome da variável de ambiente é
referenciado na configuração.

## O que o núcleo NÃO faz (por escolha)

- Não é agente de endpoint, nem scanner de vulnerabilidade, nem sensor de rede.
- Não tem UI: o dashboard é componente separado em `frontend/dashboard/`.
- Não persiste todos os eventos em disco: a janela em memória tem `maxlen`.
- Não chama API externa: conectores de feed ficam fora do núcleo.

## Extensão

| Quero… | Onde mexer |
|---|---|
| Novo formato de log | `ingest.py`: `parse_record` + `Parsed` |
| Novo alias de campo | `normalize.py`: `ALIASES` |
| Novo operador | `detect/operators.py`: `OPERATORS` + `match_value` |
| Novo tipo de correlação | `detect/correlation.py`: `_validate` e `_threshold_met` |
| Nova ação SOAR | `soar.py`: `ActionRegistry.register` |
| Novo endpoint | `api.py`: `create_app` |
| Nova permissão | `tenancy.py`: `ROLE_PERMISSIONS` |
