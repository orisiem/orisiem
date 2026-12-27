
# Relatório de análise — ORI SIEM Pacote 07 (Discover, ORIQL e Análises)

## Escopo

Entrega do mecanismo de busca (ORIQL), do serviço DISCOVER, do servidor de demonstração, do frontend de consulta e da bateria de testes automatizados.

## Nota sobre o diagnóstico

Nenhum arquivo do ORI foi anexado. Por isso o diagnóstico do código existente **não é verificável** a partir desta entrega. O diagnóstico real deve ser feito rodando a bateria de testes contra o código atual.

## Diagnóstico por item

| Item | Situação |
|---|---|
| DISCOVER: lista, expandir, colunas, filtros, histograma, paginação, exportação | Não verificável sem o código atual — implementado na referência |
| QUERY: campos canônicos, operadores, AND/OR/NOT, agregações, validação, texto livre | Não verificável sem o código atual — implementado na referência |
| ANÁLISES: contagem, top valores, série temporal, percentis, dc, widgets | Não verificável sem o código atual — implementado na referência |

## Arquitetura entregue

- `ori_schema.py` — modelo canônico de campos.
- `oriql.py` — tokenizador, parser, validador e avaliador da ORIQL.
- `ori_discover.py` — paginação, ordenação, histograma UTC e exportação CSV.
- `synth.py` — eventos sintéticos determinísticos.
- `ori_server.py` — servidor da biblioteca padrão em `localhost:8080`.
- `discover.html` — frontend sem CDN.

## Casos de teste

| Caso | O que valida | Resultado esperado |
|---|---|---|
| Parse e precedência | AND antes de OR | Árvore correta |
| NOT com ausentes | Inclusão de eventos sem o campo | Verdadeiro |
| Wildcard, in, regex | Operadores de texto | Linhas corretas |
| exists / is null | Semântica de nulos | Contagens coerentes |
| Campo desconhecido | Validação com sugestão | E_FIELD |
| Erro de sintaxe | Linha e coluna | Posição informada |
| stats / top / timechart | Agregação | Resultado ordenado e preenchido |
| dc e percentis | Agregação numérica | Valores coerentes |
| Tenant | Isolamento | Nenhuma linha de outro tenant |
| Limites UTC | Offset e intervalo semiaberto | Fronteiras corretas |
| Desempenho | 200000 eventos | Menos de 10 s |
| Paginação, CSV, histograma | Discover | Totais consistentes |

## Defeitos e riscos tratados

- tenant_id vindo da consulta → injetado pelo motor.
- Filtro de tempo em fuso local → UTC com intervalo [início, fim).
- Semântica indefinida de nulos → regras explícitas.
- Ambiguidade entre texto livre e campo → texto livre é token sem campo.
- Agregação sem janela de tempo → janela aplicada antes dos estágios.
- Paginação após agregação → paginação sobre o resultado final.
- Erros de sintaxe sem posição → linha, coluna e dica.

## Comandos

```
python -m pytest ori_siem/tests -v
python ori_siem/ori_server.py
```

## Limitações conhecidas

- Sem persistência em índices; dados sintéticos em memória.
- Sem joins nem subconsultas.
- Sem suporte a CIDR.
- Sem agendamento de consultas.
