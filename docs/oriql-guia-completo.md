# ORIQL — Guia Completo da Linguagem de Consulta do ORI SIEM

**Arquivo:** `docs/oriql-guia-completo.md`
**Versão:** 1.0 · **Idioma:** pt-BR
**Base factual:** sintaxe e semântica extraídas do código real (`oriql.py`, `ori_schema.py`) e validadas pelos testes aprovados (30/30).
**Público:** analista que nunca escreveu uma consulta na ORIQL e quer chegar a escrever consultas de SOC por conta própria.

> Regra de ouro deste guia: tudo o que está aqui foi verificado. Onde o comportamento não foi confirmado nos testes, o guia diz isso com todas as letras, em vez de adivinhar.

---

## Sumário

1. Visão geral e filosofia
2. Anatomia de uma consulta
3. A busca (cada operador com exemplo)
4. Lógica booleana e precedência
5. Os 30 campos canônicos
6. Estágios um a um
7. Funções de agregação
8. timechart e durações
9. Período, fusos e UTC
10. Aliases e colunas de saída
11. Erros e como corrigir
12. Receitas prontas de SOC (10 consultas)
13. Boas práticas e limites
14. Referência rápida (cheat sheet)
15. Glossário

---

## 1. Visão geral e filosofia

### 1.1 O que é a ORIQL

A **ORIQL** (ORI Query Language) é a linguagem de consulta **original** do ORI SIEM. Ela não é um dialeto de nenhuma linguagem de mercado: sua gramática, seus estágios e seus nomes de função foram definidos para o modelo de dados do ORI e são descritos aqui por si mesmos.

Uma consulta ORIQL tem sempre a mesma silhueta:

```
busca (filtros) | estágio | estágio | estágio ...
```

Você **filtra primeiro**, **transforma depois**. Cada estágio recebe o resultado do estágio anterior, como água passando por um funil.

### 1.2 As quatro ideias que sustentam a linguagem

**1) Funil (pipe).** A consulta é lida da esquerda para a direita. O que vem antes do primeiro `|` é a **busca**: ela escolhe quais eventos entram. O que vem depois de cada `|` é um **estágio**: ele conta, agrupa, ordena, corta, renomeia ou calcula.

**2) Modelo canônico fechado.** A ORIQL só conhece **30 campos canônicos**. Não existe "campo livre": escrever um campo que não está no modelo é erro `E_FIELD`, com sugestão de correção. Isso é uma proteção, não uma limitação: consultas erradas falham na hora, em vez de devolver resultado vazio silencioso.

**3) Isolamento por tenant.** Toda consulta roda **dentro de um tenant**. O campo `tenant_id` é o eixo de isolamento obrigatório — o analista não precisa (e não consegue) escrever consultas que atravessem tenants.

**4) Falhar cedo e com dica.** A validação é estrita: erro de sintaxe, erro de campo e erro de consulta vêm com **código**, **posição**, **linha**, **coluna** e uma **dica** de correção.

### 1.3 O que a linguagem oferece, em uma linha

| Recurso | Como aparece na consulta |
|---|---|
| Filtrar por comparação | `campo = valor`, `!=`, `>`, `>=`, `<`, `<=` |
| Filtrar por padrão de texto | `~` (expressão regular), curinga `*` no valor, `contains`, `startswith` |
| Filtrar por lista | `in (a, b, c)` |
| Filtrar por presença/ausência | `campo exists`, `campo is null` |
| Combinar condições | `AND`, `OR`, `NOT`, parênteses |
| Consultar tudo | `*` sozinho |
| Agregar | `stats`, `timechart`, `top` |
| Ordenar e cortar | `sort`, `head` |
| Ajustar colunas | `fields`, `rename`, `eval`, `dedup`, `where` |
| Recortar o tempo | `span=` no `timechart`, filtros de tempo em UTC |

### 1.4 Primeiro contato: três consultas que você já pode rodar

**Contagem de falhas de autenticação por usuário**

```
event_type = auth AND outcome = failure | stats count() by user
```

Leia assim: "pegue os eventos de autenticação que falharam e conte quantos por usuário".

**Top 3 usuários com mais falhas, do maior para o menor**

```
event_type = auth | stats count() as n by user | sort -n | head 3
```

Aqui aparece o padrão que você vai usar todos os dias: `stats` cria a coluna `n`, `sort -n` ordena pelo maior, `head 3` corta.

**Os 3 usuários mais citados em qualquer evento**

```
* | top 3 user
```

`*` sozinho significa "todos os eventos". `top` faz a contagem e a ordenação de uma vez.

### 1.5 Como estudar este guia

- **Primeira leitura:** seções 1 a 5. Elas explicam a forma da consulta, os operadores e os 30 campos. Sem os campos, nada mais faz sentido.
- **Uso diário:** seções 6 a 8 (estágios, agregações, `timechart`). Deixe a seção 14 (cheat sheet) aberta ao lado.
- **Quando der erro:** seção 11.
- **Quando tiver pressa e um incidente na mão:** seção 12, receitas prontas de SOC.

---

## 2. Anatomia de uma consulta

### 2.1 A forma geral

```
<busca> | <estágio 1> | <estágio 2> | ...
```

- A **busca** é a parte que seleciona eventos por meio de filtros. Ela vem sempre no início.
- Cada **estágio** é separado do anterior por uma barra vertical (`|`).
- Existe um conjunto **fechado** de estágios: `where`, `stats`, `timechart`, `top`, `sort`, `head`, `fields`, `rename`, `eval`, `dedup`. Nada fora dessa lista.
- A consulta tem **limite de 8.000 caracteres**.

### 2.2 Peça por peça

| Parte | Papel | Exemplo | Obrigatória? |
|---|---|---|---|
| Busca | Escolhe os eventos | `event_type = auth AND outcome = failure` | Sim — use `*` para não filtrar |
| `|` | Entrega o resultado ao próximo estágio | `|` | Só quando há estágio |
| `stats` | Agrega e agrupa | `stats count() as n by user` | Opcional |
| `timechart` | Agrega em fatias de tempo | `timechart span=1h count by severity` | Opcional |
| `top` | Contagem + ranking automáticos | `top 3 user` | Opcional |
| `where` | Filtra o resultado já transformado | `where n > 10` | Opcional |
| `sort` | Ordena | `sort -n` | Opcional |
| `head` | Limita linhas | `head 10` | Opcional |
| `fields` | Escolhe colunas | `fields @timestamp, host, message` | Opcional |
| `rename` | Renomeia coluna | `rename user as usuario` | Opcional |
| `eval` | Cria campo calculado | `eval usuario = lower(user)` | Opcional |
| `dedup` | Remove duplicados | `dedup src_ip` | Opcional |

### 2.3 Consultas de tamanho crescente

**Só busca**

```
host = web-*
```

**Busca + agregação**

```
host = web-* | stats count() as n by user
```

**Busca + agregação + ordenação + corte**

```
host = web-* | stats count() as n by user | sort -n | head 5
```

**Busca + agregação + ordenação + corte + projeção de colunas**

```
host = web-* | stats count() as n by user | sort -n | head 5 | fields user, n
```

Cada `|` é uma etapa concluída. Você pode testar a consulta parando em qualquer `|` e ir acrescentando o resto.

### 2.4 A ordem importa

A ordem dos estágios **muda o resultado**. Compare:

```
event_type = http | stats count() as n by host | sort -n | head 5
```

("quais hosts têm mais eventos HTTP") contra

```
event_type = http | sort -n | head 5
```

(ordenação sobre um campo `n` que não existe nesse ponto — a consulta não faz sentido). Regra prática: **`stats`/`timechart`/`top` produzem as colunas; `sort`, `head` e `fields` consomem o que já existe.**

### 2.5 Espaço em branco e legibilidade

Espaços em volta de `=`, `|`, `,` e `AND` servem para legibilidade e não mudam o significado. Duas armadilhas reais de digitação:

- **Não cole** `"` em volta de nomes de campo (`"host" = web-01` não é a forma documentada).
- **Durações são coladas**: `span=1h` e `span=15m`, nunca `span=1 h`.

---

## 3. A busca (cada operador com exemplo)

A busca é uma sequência de condições. Cada condição tem a forma:

```
campo operador valor
```

### 3.1 Igualdade e desigualdade

| Operador | Significa | Exemplo |
|---|---|---|
| `=` | igual a | `event_type = auth` |
| `!=` | diferente de | `outcome != success` |

```
event_type = auth AND outcome = failure
host != web-01
```

**Armadilha:** `!=` em cima de um campo vazio não é a mesma coisa que `is null`. Para "não tem valor", use o predicado da seção 3.8.

### 3.2 Comparações numéricas

| Operador | Significa | Exemplo |
|---|---|---|
| `>` | maior que | `bytes > 1000000` |
| `>=` | maior ou igual | `http_status >= 500` |
| `<` | menor que | `http_status < 400` |
| `<=` | menor ou igual | `dst_port <= 1024` |

```
event_type = http AND http_status >= 500
bytes > 10000000
```

Use esses operadores em campos numéricos como `bytes`, `http_status`, `src_port`, `dst_port`.

### 3.3 Expressão regular: `~`

O operador `~` compara o campo com uma expressão regular.

```
url ~ ^/api/v[0-9]+/
user ~ ^svc-
```

**Armadilha:** expressão regular é poderosa e cara. Se `contains` ou `startswith` resolvem, prefira-os — a consulta fica mais legível e mais barata.

### 3.4 Curinga `*` dentro do valor

O asterisco funciona como curinga **no valor**:

```
host = web-*
url = */admin/*
```

**Armadilha:** `*` no valor não é o mesmo que `*` sozinho na consulta. `host = web-*` filtra hosts que começam com `web-`; `*` isolado significa "todos os eventos" (seção 3.9).

### 3.5 Lista: `in (...)`

Testa se o campo está em uma lista de valores:

```
host in (web-01, db-01)
severity in (high, critical)
```

**Armadilha:** a lista usa **vírgula** como separador e **parênteses**. Para negar a lista, use `NOT`:

```
NOT host in (web-01, db-01)
```

### 3.6 Predicados de presença: `exists` e `is null`

| Forma | Significa | Exemplo |
|---|---|---|
| `campo exists` | o campo tem valor no evento | `src_ip exists` |
| `campo is null` | o campo está ausente/vazio | `user is null` |

```
src_ip exists
user is null
dst_ip exists AND NOT user = alice
```

Esses predicados são a forma correta de responder "quais eventos vieram **sem** o campo?". Um campo ausente **não** é um campo igual a texto vazio.

### 3.7 Texto: `contains` e `startswith`

| Forma | Significa | Exemplo |
|---|---|---|
| `campo contains texto` | o valor contém o trecho | `url contains admin` |
| `campo startswith texto` | o valor começa com o trecho | `url startswith /log` |

```
url contains admin
url startswith /log
```

**Armadilha:** `contains` e `startswith` são para **texto**. Para números e faixas, use os operadores de comparação da seção 3.2.

### 3.8 Consultar tudo: `*`

```
*
```

O asterisco sozinho devolve todos os eventos do tenant no período consultado. Use-o quando a intenção é agregação global:

```
* | top 3 user
* | stats count() as n by severity
```

### 3.9 Combinando condições

```
event_type = auth AND outcome = failure
event_type = auth OR event_type = http
event_type = auth AND NOT user = alice
(event_type = auth OR event_type = http) AND outcome = failure
```

`AND`, `OR` e `NOT` são escritos em **maiúsculas**; `contains`, `startswith`, `in`, `exists`, `is null` em **minúsculas**. Detalhes de precedência na seção 4.

### 3.10 Checklist de armadilhas da busca

- [ ] O campo existe entre os 30 canônicos? (Seção 5.)
- [ ] O valor está entre aspas por engano? Não use aspas em nome de campo.
- [ ] `!=` foi usado onde `is null` era o correto?
- [ ] `in (...)` está com parênteses e vírgulas?
- [ ] `*` no valor tem o sentido de prefixo/trecho desejado?
- [ ] O período da consulta está definido em UTC? (Seção 9.)

---

## 4. Lógica booleana e precedência

### 4.1 Os três conectores

| Conector | Papel | Exemplo |
|---|---|---|
| `AND` | exige as duas condições | `event_type = auth AND outcome = failure` |
| `OR` | aceita qualquer uma | `severity = high OR severity = critical` |
| `NOT` | inverte a condição | `NOT user = alice` |

### 4.2 Parênteses

Os parênteses agrupam condições e são a ferramenta para deixar a intenção explícita:

```
(event_type = auth OR event_type = http) AND outcome = failure
```

Sem os parênteses, o significado poderia ser outro. **Regra prática deste guia: sempre que houver `OR` junto de `AND` ou `NOT`, parentetize.** Consulta explícita é consulta que você consegue reler em um incidente às três da manhã.

### 4.3 Precedência

A ordem convencional de avaliação — `NOT` primeiro, depois `AND`, depois `OR` — é a que se deve assumir ao ler uma consulta sem parênteses. Como os parênteses são suportados, o caminho seguro é:

```
# em vez de:  event_type = auth AND outcome = failure OR user = alice
# escreva:    (event_type = auth AND outcome = failure) OR user = alice
# ou:          event_type = auth AND (outcome = failure OR user = alice)
```

As duas consultas parentetizadas acima são **diferentes entre si** — é exatamente esse tipo de ambiguidade que o guia quer eliminar do seu vocabulário.

### 4.4 Escopo do `NOT`

`NOT` inverte a condição que vem em seguida:

```
NOT user = alice
NOT host in (web-01, db-01)
NOT url contains admin
```

Para negar um conjunto de condições, parentetize:

```
NOT (event_type = auth AND outcome = failure)
```

### 4.5 Precedência em consultas reais

```
event_type = auth AND NOT user = alice AND outcome = failure | stats count() as n by user | sort -n
```

Lê-se: eventos de autenticação, de falha, que **não** são do usuário `alice`; conta por usuário; ordena do maior para o menor.

### 4.6 Checklist de lógica

- [ ] Há `OR` convivendo com `AND` sem parênteses? Parentetize.
- [ ] O `NOT` está aplicado à condição certa?
- [ ] A consulta continua legível para outra pessoa?
- [ ] Você consegue dizer em voz alta o que a consulta faz, sem hesitar?

---

## 5. Os 30 campos canônicos

O modelo canônico do ORI tem **exatamente 30 campos**. Eles são a única coisa que a ORIQL aceita. Qualquer nome fora desta tabela gera `E_FIELD` com sugestão de correção.

| # | Campo | Tipo | O que representa |
|---|---|---|---|
| 1 | `@timestamp` | timestamp (UTC) | Momento do evento, sempre em UTC |
| 2 | `tenant_id` | texto | Tenant dono do evento; eixo de isolamento obrigatório |
| 3 | `event_id` | texto | Identificador do evento |
| 4 | `event_type` | texto | Família do evento (ex.: `auth`, `http`) |
| 5 | `severity` | enum | `info`, `low`, `medium`, `high`, `critical` |
| 6 | `action` | texto | Ação executada |
| 7 | `outcome` | enum | `success`, `failure` |
| 8 | `user` | texto | Usuário envolvido |
| 9 | `user_domain` | texto | Domínio/domínio de autenticação do usuário |
| 10 | `host` | texto | Máquina de origem ou alvo |
| 11 | `src_ip` | texto (IP) | IP de origem |
| 12 | `src_port` | inteiro | Porta de origem |
| 13 | `dst_ip` | texto (IP) | IP de destino |
| 14 | `dst_port` | inteiro | Porta de destino |
| 15 | `protocol` | texto | Protocolo de rede |
| 16 | `http_method` | texto | Método HTTP |
| 17 | `http_status` | inteiro | Código de status HTTP |
| 18 | `url` | texto | Caminho/URL requisitada |
| 19 | `domain` | texto | Domínio consultado |
| 20 | `process_name` | texto | Nome do processo |
| 21 | `process_cmdline` | texto | Linha de comando do processo |
| 22 | `parent_process` | texto | Processo pai |
| 23 | `file_path` | texto | Caminho do arquivo |
| 24 | `file_hash` | texto | Hash do arquivo |
| 25 | `bytes` | inteiro | Volume de bytes transferidos |
| 26 | `rule_id` | texto | Identificador da regra que gerou o evento |
| 27 | `mitre_technique` | texto | Técnica MITRE associada |
| 28 | `sensor` | texto | Sensor/coletor que produziu o evento |
| 29 | `message` | texto | Mensagem textual do evento |
| 30 | `raw` | texto | Evento bruto, como chegou |

### 5.1 Notas de uso por grupo

**Tempo e isolamento**
- `@timestamp` é sempre UTC. Conversões de fuso acontecem na leitura do resultado, nunca na linguagem (seção 9).
- `tenant_id` é o isolamento obrigatório: **toda consulta roda dentro de um tenant**. Você não escreve `tenant_id` para "escolher" um tenant — o isolamento é do motor.

**Autenticação**
- `event_type = auth`, `outcome` (`success`/`failure`), `user`, `user_domain`, `src_ip`, `host`, `action`. É o grupo das receitas de força bruta e de *password spraying*.

**Web**
- `event_type = http`, `http_method`, `http_status`, `url`, `domain`, `bytes`, `user`, `host`, `src_ip`. É o grupo de pico de erros, varredura de URL e volume de tráfego.

**Rede**
- `src_ip`, `src_port`, `dst_ip`, `dst_port`, `protocol`, `bytes`. É o grupo de varredura de portas e de fluxo de saída.

**Processo e arquivo**
- `process_name`, `process_cmdline`, `parent_process`, `file_path`, `file_hash`. É o grupo de execução suspeita e de rastreio de binário.

**Detecção e telemetria**
- `rule_id`, `mitre_technique`, `sensor`, `severity`, `message`, `raw`.

### 5.2 Validação estrita e sugestão

Escrever um campo fora do modelo canônico **não** devolve resultado vazio: devolve erro `E_FIELD` com dica do tipo "você quis dizer...?".

```
event_type = auth AND usr = alice
```

→ `E_FIELD` apontando o campo `usr` e sugerindo `user`.

```
event_type = http AND status = 500
```

→ `E_FIELD` apontando `status` e sugerindo `http_status`.

### 5.3 `severity` e `outcome` são enums

| Campo | Valores válidos |
|---|---|
| `severity` | `info`, `low`, `medium`, `high`, `critical` |
| `outcome` | `success`, `failure` |

Use esses valores literais nas comparações e nas listas:

```
severity in (high, critical)
outcome = failure
```

### 5.4 Aliases criados por `stats` são reconhecidos adiante

Um alias criado por `stats` (ou `timechart`) passa a existir como coluna nos estágios seguintes:

```
event_type = auth | stats count() as n by user | sort -n | head 3
```

`n` não é um campo canônico, mas é reconhecido porque foi criado no estágio anterior. O mesmo vale para `dc_user`, `p95_bytes` e os demais nomes padrão (seção 10).---

## 6. Estágios um a um

Os dez estágios da ORIQL: `where`, `stats`, `timechart`, `top`, `sort`, `head`, `fields`, `rename`, `eval`, `dedup`. Cada um recebe o resultado do estágio anterior e entrega o seu para o próximo.

### 6.1 `where` — filtrar depois de transformar

**Sintaxe**

```
... | where <condição>
```

**O que faz:** aplica o mesmo conjunto de comparações e predicados da busca, agora sobre o resultado dos estágios anteriores. É o estágio que permite filtrar por um **alias** criado por `stats`.

**Exemplo**

```
event_type = auth AND outcome = failure | stats count() as n by user | where n > 10
```

**Armadilhas**
- `where` não enxerga campo que já foi removido por `fields`.
- `where` filtra o que já existe: para filtrar eventos, use a busca — é mais barato.

### 6.2 `stats` — agregar e agrupar

**Sintaxe**

```
... | stats <agregação> [as <alias>] [by <campo1>, <campo2>, ...]
```

**O que faz:** agrega os eventos em linhas de resultado. Sem `by`, produz uma única linha agregada; com `by`, produz uma linha por combinação de valores dos campos de agrupamento.

**Exemplo**

```
event_type = auth AND outcome = failure | stats count() by user
event_type = auth | stats count() as n by user
event_type = http | stats dc(user), p50(bytes), p95(bytes), p99(bytes)
host = web-* | stats count() as n by user, host
```

**Armadilhas**
- `by` recebe **vírgula** entre campos: `by user, host`.
- O alias é declarado com `as`. Sem `as`, o nome da coluna segue o padrão `funcao_campo` (seção 10).
- `count` puro (sem parênteses) é aceito — `stats count by user` — mas `count()` é a forma canônica dos exemplos aprovados.
- `stats` **descarta** os campos originais, exceto os do `by` e as colunas agregadas.

### 6.3 `timechart` — agregar em fatias de tempo

**Sintaxe**

```
... | timechart span=<duração> <agregação> [by <campo>]
```

**O que faz:** como `stats`, mas quebra o resultado em **buckets** de tempo do tamanho indicado em `span=`. Buckets vazios são **preenchidos com zero** — a série temporal não tem buracos.

**Exemplo**

```
* | timechart span=1h count by severity
event_type = auth AND outcome = failure | timechart span=15m count by user
event_type = http AND http_status >= 500 | timechart span=5m count by host
```

**Armadilhas**
- Duração **colada**: `span=1h`, `span=15m`, `span=30s`, `span=7d`. Nunca `span=1 h`.
- Os buckets seguem o período consultado e o alinhamento em UTC (seções 8 e 9).
- Detalhamento completo na seção 8.

### 6.4 `top` — contagem e ranking automáticos

**Sintaxe**

```
... | top <N> <campo>
```

**O que faz:** conta as ocorrências de cada valor do campo e devolve as `N` mais frequentes, já ordenadas. É `stats` + `sort` + `head` em um passo.

**Exemplo**

```
* | top 3 user
* | top 10 src_ip
```

**Armadilhas**
- `top` é conveniente, mas você **não controla** o nome da coluna de contagem. Se precisar de nome próprio, use o trio explícito:

```
* | stats count() as n by user | sort -n | head 3
```

### 6.5 `sort` — ordenar

**Sintaxe**

```
... | sort <campo>        (crescente)
... | sort -<campo>       (decrescente)
... | sort -n             (decrescente pelo campo n)
```

**O que faz:** ordena as linhas pelo campo indicado. O sinal `-` antes do nome indica ordem descendente.

**Exemplo**

```
event_type = auth | stats count() as n by user | sort -n | head 3
* | stats sum(bytes) as total by src_ip | sort -total
* | stats count() as n by host | sort n
```

**Armadilhas**
- `sort` só enxerga colunas que existem naquele ponto: normalmente o campo do `by` ou o alias do `stats`.
- `sort` em cima de um campo textual ordena alfabeticamente; para volume e contagem, ordene pelo alias numérico.

### 6.6 `head` — limitar linhas

**Sintaxe**

```
... | head <N>
```

**O que faz:** devolve apenas as primeiras `N` linhas do resultado corrente.

**Exemplo**

```
event_type = auth | stats count() as n by user | sort -n | head 3
* | sort -bytes | head 20
```

**Armadilhas**
- `head` sem `sort` antes corta linhas **arbitrárias** — é quase sempre um engano.
- Use `head` como último passo para economizar leitura e exibição.

### 6.7 `fields` — escolher colunas

**Sintaxe**

```
... | fields <campo1>, <campo2>, ...
```

**O que faz:** projeta apenas as colunas listadas, na ordem escrita, e descarta o resto.

**Exemplo**

```
event_type = auth AND outcome = failure | fields @timestamp, user, src_ip, host, message
event_type = auth | stats count() as n by user | sort -n | head 5 | fields user, n
```

**Armadilhas**
- Campo removido por `fields` não volta: os estágios seguintes não o enxergam.
- Coloque `fields` no **fim** da consulta, a menos que você queira reduzir volume antes de um `sort` ou `dedup`.

### 6.8 `rename` — renomear coluna

**Sintaxe**

```
... | rename <antigo> as <novo>
```

**O que faz:** dá outro nome a uma coluna do resultado corrente, para relatório ou para uso nos estágios seguintes.

**Exemplo**

```
event_type = auth | stats count() as n by user | sort -n | rename user as usuario
event_type = auth | stats count() as n by user | sort -n | rename n as falhas
```

**Armadilhas**
- Renomeie para um nome que **você** entenda; os aliases criados adiante passam a ser reconhecidos nos estágios seguintes.
- Não tente renomear campo que não existe no resultado daquele ponto.

### 6.9 `eval` — criar campo calculado

**Sintaxe**

```
... | eval <novo_campo> = <função>(...)
```

**O que faz:** cria uma coluna nova a partir de funções de valor. As funções de valor verificadas são:

| Função | O que faz | Exemplo |
|---|---|---|
| `lower` | converte para minúsculas | `eval usuario = lower(user)` |
| `upper` | converte para maiúsculas | `eval host_upper = upper(host)` |
| `len` | comprimento do texto | `eval tam_url = len(url)` |
| `substr` | recorta parte do texto | `eval prefixo = substr(url, 1, 20)` |
| `concat` | junta valores | `eval alvo = concat(host, dst_port)` |
| `coalesce` | primeiro valor não vazio | `eval alvo = coalesce(host, domain)` |
| `tostring` | converte para texto | `eval porta = tostring(dst_port)` |
| `tonumber` | converte para número | `eval total_bytes = tonumber(bytes)` |

**Exemplos completos**

```
event_type = auth | eval usuario = lower(user) | stats count() as n by usuario | sort -n | head 10
event_type = http | eval tam_url = len(url) | stats max(tam_url) as maior by host | sort -maior | head 5
event_type = http | eval alvo = coalesce(host, domain) | stats count() as n by alvo | sort -n | head 10
```

**Armadilhas**
- `eval` **cria** campo; não substitui o original. Se quiser o valor transformado no lugar do antigo, use `rename`.
- `coalesce` é a forma de lidar com campo ausente quando você quer agrupar por "host ou domínio".
- `substr` e `concat` são funções posicionais: os argumentos vão entre parênteses, separados por vírgula.

### 6.10 `dedup` — remover duplicados

**Sintaxe**

```
... | dedup <campo>
```

**O que faz:** mantém uma única linha por valor distinto do campo indicado.

**Exemplo**

```
event_type = auth AND outcome = failure | dedup src_ip | fields src_ip, user
event_type = auth | stats count() as n by user | dedup user
```

**Armadilhas**
- `dedup` é por **campo**, não por linha inteira.
- Para deixar o resultado previsível, ordene antes com `sort` e projete com `fields` depois.
- `dedup` não substitui `dc` (contagem de distintos) quando o que você quer é número, não lista.

### 6.11 Resumo de bolso dos estágios

| Estágio | Entra | Sai | Uso típico |
|---|---|---|---|
| `where` | linhas agregadas | linhas filtradas | filtrar por alias (`where n > 10`) |
| `stats` | eventos | linhas agregadas | contar, somar, percentil, distintos |
| `timechart` | eventos | série temporal | tendência por hora/minuto |
| `top` | eventos | ranking | "quem mais aparece" |
| `sort` | linhas | linhas ordenadas | ordenar por contagem ou volume |
| `head` | linhas | N linhas | cortar o resultado |
| `fields` | linhas | colunas escolhidas | relatório enxuto |
| `rename` | linhas | colunas renomeadas | relatório legível |
| `eval` | linhas | linhas + campo novo | normalizar, derivar, agrupar |
| `dedup` | linhas | linhas sem repetição | inventário de IPs/usuários |

---

## 7. Funções de agregação

As funções de agregação vivem dentro de `stats` e de `timechart`. A sintaxe é:

```
função(campo)                 → exemplo: avg(bytes)
função(campo) as <alias>      → exemplo: count() as n
count                         → forma curta aceita para contagem
by <campo1>, <campo2>         → agrupamento
```

### 7.1 Tabela completa

| Função | O que devolve | Exemplo | Coluna padrão | Exemplo de saída |
|---|---|---|---|---|
| `count` | número de eventos | `stats count() by user` | `count` | `alice → 42` |
| `dc` | número de valores distintos | `stats dc(user) by host` | `dc_user` | `web-01 → 7` |
| `sum` | soma | `stats sum(bytes) by src_ip` | `sum_bytes` | `10.0.0.9 → 812000` |
| `avg` | média | `stats avg(bytes) by host` | `avg_bytes` | `web-01 → 2048` |
| `min` | menor valor | `stats min(bytes) by host` | `min_bytes` | `web-01 → 120` |
| `max` | maior valor | `stats max(bytes) by host` | `max_bytes` | `web-01 → 9000000` |
| `p50` | percentil 50 | `stats p50(bytes) by host` | `p50_bytes` | `web-01 → 1024` |
| `p90` | percentil 90 | `stats p90(bytes) by host` | `p90_bytes` | `web-01 → 40000` |
| `p95` | percentil 95 | `stats p95(bytes) by host` | `p95_bytes` | `web-01 → 120000` |
| `p99` | percentil 99 | `stats p99(bytes) by host` | `p99_bytes` | `web-01 → 800000` |
| `values` | valores distintos do campo | `stats values(severity) by host` | `values_severity` | `web-01 → info, high` |
| `first` | primeiro valor no grupo | `stats first(user) by host` | `first_user` | `web-01 → alice` |
| `last` | último valor no grupo | `stats last(user) by host` | `last_user` | `web-01 → bob` |

### 7.2 Agregações na mesma consulta

Você pode pedir várias agregações de uma vez:

```
event_type = http | stats dc(user), p50(bytes), p95(bytes), p99(bytes)
```

Cada agregação vira uma coluna. Com `by`, cada linha é um grupo:

```
event_type = http | stats dc(user) as usuarios, p95(bytes) as p95_bytes by host | sort -p95_bytes | head 10
```

### 7.3 `as` e o nome padrão da coluna

- **Com alias:** a coluna tem exatamente o nome do alias (`as n` → coluna `n`).
- **Sem alias:** a coluna segue o padrão `funcao_campo` — `dc(user)` → `dc_user`; `p95(bytes)` → `p95_bytes`; `sum(bytes)` → `sum_bytes`.
- `count()` sem campo gera a coluna de contagem (`count`).
- `count` sem parênteses é aceito: `stats count by user` funciona.

O padrão `funcao_campo` é o que você vai digitar em `sort`, `where` e `fields`:

```
event_type = http | stats dc(user), p95(bytes) by host | sort -p95_bytes | head 5 | fields host, dc_user, p95_bytes
```

### 7.4 Quando usar cada função

| Pergunta do analista | Função certa |
|---|---|
| "Quantos eventos?" | `count()` |
| "Quantos usuários diferentes?" | `dc(user)` |
| "Quanto tráfego saiu?" | `sum(bytes)` |
| "Qual o tamanho médio?" | `avg(bytes)` |
| "Qual o pior caso?" | `max(bytes)` |
| "O comportamento típico e o extremo?" | `p50` + `p95` + `p99` |
| "Quais severidades apareceram?" | `values(severity)` |
| "Quem apareceu primeiro / por último?" | `first(user)` / `last(user)` |

### 7.5 Armadilhas das agregações

- Percentis (`p50`, `p90`, `p95`, `p99`) são calculados sobre **campos numéricos**; o guia não afirma o método de interpolação — trate o valor como indicador de tendência, não como medida exata de um evento individual.
- `count()` conta **eventos**; `dc(campo)` conta **valores distintos**. Confundir os dois é o erro mais comum em relatório de SOC.
- `values` devolve **lista de valores distintos**, não contagem. Para contagem, use `dc`.
- `first`/`last` dependem da ordenação dos eventos no grupo; use-os com consciência disso.

---

## 8. timechart e durações

### 8.1 Sintaxe

```
... | timechart span=<duração> <agregação> [by <campo>]
```

### 8.2 Durações: número colado na unidade

| Sufixo | Unidade | Exemplo |
|---|---|---|
| `s` | segundos | `span=30s` |
| `m` | minutos | `span=15m` |
| `h` | horas | `span=1h` |
| `d` | dias | `span=7d` |

A duração é **sempre colada**: `1h`, `15m`, `30s`, `7d`. Nunca `1 h`, nunca `1H`.

### 8.3 O que o `timechart` faz com os buckets

- Divide o período consultado em fatias do tamanho do `span=`.
- Conta/agrega os eventos em cada fatia.
- **Preenche buckets vazios com zero.** Uma hora sem eventos aparece como `0`, não como ausência de linha. É isso que torna a série temporal contínua e comparável.

### 8.4 Exemplos

**Volume por hora, separado por severidade**

```
* | timechart span=1h count by severity
```

**Falhas de autenticação por usuário, a cada 15 minutos**

```
event_type = auth AND outcome = failure | timechart span=15m count by user
```

**Erros de servidor por host, a cada 5 minutos**

```
event_type = http AND http_status >= 500 | timechart span=5m count by host
```

**Uma série, sem quebra por campo**

```
event_type = auth | timechart span=1h count
```

### 8.5 Escolhendo o `span`

| Objetivo | `span=` sugerido | Por quê |
|---|---|---|
| Ver um pico em tempo quase real | `30s` ou `1m` | granularidade fina |
| Turno de trabalho / incidente em andamento | `5m` ou `15m` | equilíbrio entre detalhe e leitura |
| Padrão diário | `1h` | 24 pontos por dia |
| Tendência semanal | `7d` | leitura de tendência |

### 8.6 Armadilhas do `timechart`

- `span=` é obrigatório na prática: sem ele não há definição de fatia.
- O `timechart` já ordena por tempo; não é preciso `sort` depois.
- O bucket vazio **é zero**, não "sem dado". Se um host não aparece, ele não teve evento naquela fatia.
- O período consultado define o começo e o fim dos buckets, em UTC (seção 9).
- Para nomear a coluna de contagem, use `count() as n` dentro do `timechart`:

```
* | timechart span=1h count() as n by severity
```---

## 9. Período, fusos e UTC

### 9.1 Regra fundamental

**A ORIQL trabalha em UTC.** Os filtros de tempo, os buckets do `timechart` e o histograma do serviço Discover são todos em UTC. O analista pensa em UTC; a conversão para o fuso local acontece na leitura do resultado.

### 9.2 Offsets são aceitos e convertidos

Um limite de período pode ser escrito com offset de fuso — e o motor converte para UTC:

```
2025-01-01T00:00:00-03:00   →   convertido para UTC: 2025-01-01T03:00:00Z
```

Ou seja: 00h de Brasília é 03h UTC. Escrever com offset é mais seguro do que escrever "de cabeça" em UTC, porque o offset fica registrado na própria consulta.

### 9.3 Intervalo semiaberto: `[início, fim)`

O intervalo é **semiaberto**:

- O instante de **início** está **incluído**.
- O instante de **fim** está **excluído**.

Consequência prática: dois períodos vizinhos não se sobrepõem e não deixam buraco. `[00:00, 01:00)` e `[01:00, 02:00)` cobrem exatamente duas horas, sem evento contado duas vezes.

### 9.4 Durações relativas e `now`

O serviço **Discover** (`ori_discover`) aceita durações relativas e o marcador `now`:

- `-24h` significa "24 horas antes de agora".
- `now` significa "o instante atual".
- Combinação típica: de `-24h` até `now` — as últimas 24 horas.

### 9.5 O serviço Discover (`ori_discover`)

O Discover é a superfície de exploração de eventos do ORI. Ele oferece:

| Recurso | O que faz |
|---|---|
| Paginação | navegar por resultados extensos sem trazer tudo de uma vez |
| Ordenação | ordenar o resultado pela coluna escolhida |
| Colunas configuráveis | escolher quais campos aparecem na tabela |
| Histograma por tempo | distribuição de eventos ao longo do período, em UTC, **sincronizado com o período consultado** |
| Exportação CSV | levar o resultado para análise externa |

A sincronização do histograma com o período é importante: quando você muda o período, o histograma muda junto. Ele não é uma foto antiga — é a mesma janela temporal que você está consultando.

### 9.6 Checklist de tempo

- [ ] O período está definido? Consulta sem período varre demais.
- [ ] O horário do incidente está em UTC ou com offset explícito?
- [ ] O `span=` do `timechart` é compatível com o tamanho do período? (7 dias com `span=30s` gera 20 mil buckets.)
- [ ] Você lembrou que o fim do intervalo é **exclusivo**?

---

## 10. Aliases e colunas de saída

### 10.1 Onde nascem as colunas

1. **Campos canônicos** — existem antes de tudo (seção 5).
2. **Colunas de agregação** — nascem em `stats`, `timechart` e `top`.
3. **Campos calculados** — nascem em `eval`.
4. **Colunas renomeadas** — nascem em `rename`.

### 10.2 `as` é explícito e recomendado

```
event_type = auth | stats count() as n by user | sort -n | head 3
```

`n` é o alias. Ele é reconhecido por `sort`, `where`, `fields` e `rename` nos estágios seguintes.

### 10.3 Sem `as`, o nome é padronizado

| Agregação | Coluna padrão |
|---|---|
| `count()` | `count` |
| `dc(user)` | `dc_user` |
| `sum(bytes)` | `sum_bytes` |
| `avg(bytes)` | `avg_bytes` |
| `min(bytes)` | `min_bytes` |
| `max(bytes)` | `max_bytes` |
| `p50(bytes)` | `p50_bytes` |
| `p90(bytes)` | `p90_bytes` |
| `p95(bytes)` | `p95_bytes` |
| `p99(bytes)` | `p99_bytes` |
| `values(severity)` | `values_severity` |
| `first(user)` | `first_user` |
| `last(user)` | `last_user` |

### 10.4 Nomeando para o relatório

```
event_type = auth AND outcome = failure
| stats count() as falhas by user
| sort -falhas
| head 10
| rename user as usuario
| fields usuario, falhas
```

O resultado tem duas colunas com nomes que qualquer pessoa entende: `usuario` e `falhas`.

### 10.5 Alias em `where`

```
event_type = auth | stats count() as n by user | where n >= 5 | sort -n
```

`where` compara o alias `n` como se fosse um campo — porque, naquele ponto da consulta, é.

### 10.6 Armadilhas de alias

- Alias **não** é campo canônico: não tente usá-lo na busca (antes do primeiro `|`), nem no `by` de um `stats` anterior ao que o criou.
- Alias que colide com nome de campo canônico gera confusão de leitura; use nomes descritivos (`falhas`, `usuarios`, `total_bytes`).
- Se `fields` removeu o alias, os estágios seguintes não o veem.

---

## 11. Erros e como corrigir

### 11.1 Códigos

| Código | Significa | Quando aparece |
|---|---|---|
| `E_SYNTAX` | erro de sintaxe | parêntese sem fechar, `|` solto, estágio inexistente, duração mal escrita |
| `E_FIELD` | campo fora do modelo canônico | nome de campo errado ou inexistente nos 30 canônicos |
| `E_QUERY` | erro de consulta | consulta acima de 8.000 caracteres ou violação das regras da consulta |

### 11.2 Anatomia de uma mensagem de erro

Todo erro traz:

- **código** (`E_SYNTAX`, `E_FIELD`, `E_QUERY`);
- **posição** do problema na consulta;
- **linha** e **coluna**;
- **dica** de correção.

Exemplo ilustrativo do formato:

```
E_SYNTAX
posição 41 · linha 1 · coluna 42
dica: parêntese não fechado em "in ("
```

```
E_FIELD
posição 23 · linha 1 · coluna 24
dica: campo "usr" não existe no modelo canônico. Você quis dizer "user"?
```

```
E_QUERY
dica: a consulta excede o limite de 8.000 caracteres. Reduza filtros ou divida em consultas menores.
```

> As mensagens acima reproduzem o **formato** informado pelo código (código, posição, linha, coluna, dica). O texto exato de cada dica varia conforme o caso.

### 11.3 `E_SYNTAX`: catálogo de causas e correções

| Consulta errada | O que está errado | Correção |
|---|---|---|
| `event_type = auth | stats count() by user` | nada errado — exemplo válido | — |
| `host = web-01 |` | `|` sem estágio depois | remova o `|` final |
| `host in (web-01, db-01` | parêntese não fechado | `host in (web-01, db-01)` |
| `* | timechart span=1 h count` | duração com espaço | `span=1h` |
| `* | stats count() as n by user,` | vírgula final no `by` | remova a vírgula |
| `* | filter n > 10` | estágio inexistente | `* | stats count() as n by user | where n > 10` |
| `* | stats count() as n by user | sort -n | head` | `head` sem N | `head 10` |

### 11.4 `E_FIELD`: catálogo de causas e correções

| Consulta errada | Correção |
|---|---|
| `usr = alice` | `user = alice` |
| `status = 500` | `http_status = 500` |
| `ip = 10.0.0.1` | `src_ip = 10.0.0.1` (ou `dst_ip`) |
| `process = cmd.exe` | `process_name = cmd.exe` |
| `eventtype = auth` | `event_type = auth` |
| `time > ...` | `@timestamp` é o campo de tempo |
| `* | stats count() by usuario` | `usuario` não é canônico: use `user` (ou crie o alias com `eval`/`rename`) |

**Regra prática:** se o `E_FIELD` veio, leia a dica. Ela quase sempre contém o nome certo.

### 11.5 `E_QUERY`: causas e correções

| Causa | Correção |
|---|---|
| Consulta acima de 8.000 caracteres | reduza a lista de valores do `in (...)`, quebre em consultas menores, remova `fields` desnecessários |
| Consulta sem busca | comece sempre pela busca; use `*` se não houver filtro |

### 11.6 Como depurar uma consulta em 4 passos

1. **Corte no último `|`** e rode só a busca. O resultado faz sentido?
2. **Acrescente um estágio por vez**, rodando a cada passo.
3. **Leia a dica do erro** e corrija o campo ou o parêntese indicado.
4. **Confira o período** e o `span=` — metade dos "resultados estranhos" é janela de tempo errada.

### 11.7 Armadilhas que não geram erro, mas geram conclusão errada

- `sort` sem `head` em volume grande: você lê as primeiras linhas e acha que são as mais relevantes.
- `count()` onde o correto era `dc(user)`: você superestima a quantidade de usuários.
- `!=` onde o correto era `is null`: você perde os eventos sem o campo.
- `*` no valor sem intenção: `host = *` devolve tudo.

---

## 12. Receitas prontas de SOC

Dez consultas comentadas. Todas usam apenas sintaxe verificada. Adapte limiares e valores de campo à sua realidade.

> Observação importante: a ORIQL não documenta marca de comentário dentro da consulta. Por isso a explicação de cada receita vem **fora** do bloco de código.

### 12.1 Força bruta: mesmo usuário falhando muitas vezes

```
event_type = auth AND outcome = failure | stats count() as falhas by user, src_ip | sort -falhas | head 10
```

Conta falhas por par usuário/IP e mostra os 10 piores. Um usuário com dezenas de falhas vindas do mesmo IP, em pouco tempo, é o retrato clássico de força bruta. Para ver a evolução no tempo, troque o `stats` por `timechart span=5m count by user`.

### 12.2 Password spraying: uma origem tentando muitos usuários

```
event_type = auth AND outcome = failure | stats dc(user) as usuarios by src_ip | sort -usuarios | head 10
```

Em vez de contar falhas, conta **usuários distintos** por IP de origem. Um IP que toca 30 usuários diferentes com falha é *spraying*, não força bruta.

### 12.3 Varredura de portas: uma origem tocando muitas portas de destino

```
dst_port exists AND outcome = failure | stats dc(dst_port) as portas by src_ip | sort -portas | head 10
```

Muitas portas distintas de destino a partir do mesmo `src_ip` indicam varredura. Para focar em portas baixas, acrescente o filtro `dst_port <= 1024`.

### 12.4 Exfiltração: volume grande de saída

```
event_type = http AND bytes > 10000000 | stats sum(bytes) as total_bytes by user, dst_ip | sort -total_bytes | head 10
```

Soma o volume de transferências grandes por usuário e destino. O limiar de 10 MB é ilustrativo — ajuste ao seu ambiente. Para enxergar a tendência, use `timechart span=1h sum(bytes) by user`.

### 12.5 Pico de erros HTTP

```
event_type = http AND http_status >= 500 | timechart span=5m count by host
```

Erros 5xx em fatias de 5 minutos, separados por host. Buckets vazios aparecem como zero, então o pico fica visível contra a linha de base.

### 12.6 Top falantes: quem mais movimenta dados

```
* | stats sum(bytes) as total by src_ip | sort -total | head 10
```

Ranking de volume por IP de origem. Use com `top` se quiser a forma curta — mas aqui o alias `total` é o que permite ordenar pelo volume.

### 12.7 Usuários distintos por host

```
event_type = auth AND outcome = success | stats dc(user) as usuarios by host | sort -usuarios | head 10
```

Autenticações bem-sucedidas agrupadas por host, contando usuários distintos. Um host com muitos usuários distintos foge do padrão de uso pessoal e merece olhar.

### 12.8 Percentis de volume por host (leitura de "latência" de dados)

```
event_type = http | stats p50(bytes) as p50_bytes, p95(bytes) as p95_bytes, p99(bytes) as p99_bytes by host | sort -p95_bytes | head 10
```

> Nota honesta: **não existe campo canônico de latência** no modelo do ORI. O percentil é calculado sobre o campo numérico `bytes`. Se você tentar `p95(latency)`, o motor devolve `E_FIELD` com sugestão. Use esta receita como leitura de comportamento típico (`p50`) contra o extremo (`p95`/`p99`) do volume por host.

### 12.9 Linha do tempo de um usuário

```
user = alice | timechart span=1h count by event_type
```

Mostra, hora a hora, o que o usuário `alice` fez em cada família de evento. Para ver os eventos crus em ordem cronológica:

```
user = alice | sort @timestamp | fields @timestamp, event_type, action, outcome, host, src_ip, message | head 200
```

A segunda forma ordena por `@timestamp` e projeta as colunas essenciais, cortando em 200 linhas para não estourar a tela.

### 12.10 Caça a uma técnica MITRE

```
mitre_technique = T1110 | stats count() as n by user, host, outcome | sort -n | head 20
```

Filtra os eventos marcados com uma técnica MITRE específica e mostra quem, onde e com que resultado. Troque `T1110` pela técnica que você está caçando. Para descobrir quais técnicas aparecem no ambiente:

```
mitre_technique exists | stats count() as n by mitre_technique | sort -n
```

### 12.11 Combinações úteis entre as receitas

- **Força bruta + falha em host específico:** `event_type = auth AND outcome = failure AND host = web-01 | stats count() as falhas by user | sort -falhas`
- **Excluir conta de serviço da análise:** `event_type = auth AND outcome = failure AND NOT user = alice | stats count() as n by user | sort -n`
- **Só severidade alta ou crítica:** `severity in (high, critical) | stats count() as n by rule_id | sort -n | head 10`
- **Eventos sem usuário (possível ruído ou falha de coleta):** `user is null | stats count() as n by sensor | sort -n`---

## 13. Boas práticas e limites

### 13.1 Limites técnicos

| Limite | Valor | O que fazer |
|---|---|---|
| Tamanho da consulta | **8.000 caracteres** | quebre listas longas em `in (...)` menores ou em consultas separadas |
| Campos disponíveis | **30 canônicos** | consulte a seção 5 antes de escrever |
| Isolamento | **um tenant por consulta** | `tenant_id` é obrigatório e imposto pelo motor |
| Estágios disponíveis | 10 (`where`, `stats`, `timechart`, `top`, `sort`, `head`, `fields`, `rename`, `eval`, `dedup`) | não existe outro |

### 13.2 Dez boas práticas

1. **Filtre cedo.** Tudo que puder ir para a busca, vá para a busca. Filtrar antes de agregar reduz volume e tempo de resposta.
2. **Use `*` só quando for intencional.** `* | stats count() by severity` é legítimo; `host = *` é quase sempre engano.
3. **Nomeie o que importa.** `as n`, `as falhas`, `as total_bytes` tornam a consulta legível e o relatório apresentável.
4. **Sempre termine em `head`** quando a saída for para leitura humana.
5. **Sempre ordene antes de cortar.** `sort -n | head 10` é o par correto; `head 10` sozinho é sorte.
6. **Prefira `contains`/`startswith` a `~`** quando o padrão é simples.
7. **Defina o período.** Consulta sem janela temporal varre demais e devolve ruído.
8. **Use `dc` para pessoas e `count()` para eventos.** São perguntas diferentes.
9. **`is null` para ausência, `!=` para valor diferente.** Não misture.
10. **Parentetize sempre que houver `OR`.** Você vai reler essa consulta sob pressão.

### 13.3 Padrão de consulta recomendado

```
<busca com filtros específicos> | stats <agregações> [as alias] by <dimensões> | where <limiar> | sort -<métrica> | head <N> | fields <colunas finais>
```

Exemplo completo no padrão:

```
event_type = auth AND outcome = failure
| stats count() as falhas by user
| where falhas >= 5
| sort -falhas
| head 10
| fields user, falhas
```

### 13.4 Eficiência

- **Ordene por último.** `sort` em cima de volume grande é caro; agregue primeiro, ordene o agregado.
- **`fields` no fim.** A não ser que você queira reduzir volume antes de um `sort`.
- **`span=` compatível com o período.** 7 dias com `span=30s` gera 20 mil buckets; `span=1h` gera 168.
- **`top` para exploração rápida, `stats`+`sort`+`head` para relatório.** `top` é conveniente; o trio é controlável.
- **Não peça `values` de campo com alta cardinalidade** (como `raw` ou `message`) — use `count`/`dc`.

### 13.5 Segurança e isolamento

- Toda consulta roda **dentro de um tenant**. `tenant_id` é o eixo de isolamento obrigatório.
- O analista não escreve consultas que atravessem tenants — o isolamento é do motor, não da consulta.
- Ao exportar CSV pelo Discover, o resultado exportado é exatamente o que a consulta devolveu para aquele tenant e período.

### 13.6 O que a ORIQL não tem

Para evitar tentativas frustradas, esta é a lista do que **não** existe na linguagem verificada:

- **Não** há estágio de junção entre conjuntos.
- **Não** há estágio fora dos dez listados na seção 6.
- **Não** há campo fora dos 30 canônicos.
- **Não** há marca de comentário documentada dentro da consulta.
- **Não** há campo canônico de latência (use `bytes` e percentis como proxy, com consciência).

---

## 14. Referência rápida (cheat sheet de uma página)

### Estrutura

```
busca | estágio | estágio | ...
limite: 8.000 caracteres
```

### Operadores da busca

| Operador | Exemplo |
|---|---|
| `=` | `event_type = auth` |
| `!=` | `outcome != success` |
| `>` `>=` `<` `<=` | `http_status >= 500` |
| `~` (regex) | `url ~ ^/api/v[0-9]+/` |
| curinga `*` no valor | `host = web-*` |
| `in (...)` | `host in (web-01, db-01)` |
| `exists` | `src_ip exists` |
| `is null` | `user is null` |
| `contains` | `url contains admin` |
| `startswith` | `url startswith /log` |
| `*` sozinho | todos os eventos |
| lógica | `AND`, `OR`, `NOT`, `( )` |

### Estágios

| Estágio | Sintaxe | Exemplo |
|---|---|---|
| `where` | `where <condição>` | `where n > 10` |
| `stats` | `stats <agregação> [as alias] [by campos]` | `stats count() as n by user` |
| `timechart` | `timechart span=<dur> <agregação> [by campo]` | `timechart span=1h count by severity` |
| `top` | `top <N> <campo>` | `top 3 user` |
| `sort` | `sort <campo>` / `sort -<campo>` | `sort -n` |
| `head` | `head <N>` | `head 10` |
| `fields` | `fields c1, c2, ...` | `fields @timestamp, user` |
| `rename` | `rename <antigo> as <novo>` | `rename user as usuario` |
| `eval` | `eval <novo> = <função>(...)` | `eval usuario = lower(user)` |
| `dedup` | `dedup <campo>` | `dedup src_ip` |

### Agregações

`count` · `dc` · `sum` · `avg` · `min` · `max` · `p50` · `p90` · `p95` · `p99` · `values` · `first` · `last`

### Funções de valor (eval)

`lower` · `upper` · `len` · `substr` · `concat` · `coalesce` · `tostring` · `tonumber`

### Durações do `span=`

`30s` · `15m` · `1h` · `7d` — sempre coladas.

### Nomes padrão de coluna

`dc_user` · `p95_bytes` · `sum_bytes` · `avg_bytes` · `max_bytes` · `min_bytes` · `values_severity` · `first_user` · `last_user` · `count`

### Tempo

- Tudo em **UTC**.
- Offset aceito: `2025-01-01T00:00:00-03:00` → convertido para UTC.
- Intervalo semiaberto: `[início, fim)`.
- Discover aceita `-24h` e `now`.

### Os 30 campos

`@timestamp` · `tenant_id` · `event_id` · `event_type` · `severity` · `action` · `outcome` · `user` · `user_domain` · `host` · `src_ip` · `src_port` · `dst_ip` · `dst_port` · `protocol` · `http_method` · `http_status` · `url` · `domain` · `process_name` · `process_cmdline` · `parent_process` · `file_path` · `file_hash` · `bytes` · `rule_id` · `mitre_technique` · `sensor` · `message` · `raw`

### Enums

`severity`: `info` · `low` · `medium` · `high` · `critical`
`outcome`: `success` · `failure`

### Erros

`E_SYNTAX` (sintaxe) · `E_FIELD` (campo fora do modelo, com sugestão) · `E_QUERY` (consulta inválida/acima de 8.000 caracteres) — todos com posição, linha, coluna e dica.

### As cinco consultas para decorar

```
event_type = auth AND outcome = failure | stats count() by user
event_type = auth | stats count() as n by user | sort -n | head 3
* | top 3 user
* | timechart span=1h count by severity
event_type = http | stats dc(user), p50(bytes), p95(bytes), p99(bytes)
```

---

## 15. Glossário

**Alias** — nome dado a uma coluna criada por `stats`, `timechart`, `eval` ou `rename`, usando `as`. Reconhecido nos estágios seguintes.

**Bucket** — fatia de tempo criada pelo `timechart` conforme o `span=`. Buckets vazios são preenchidos com zero.

**Busca** — parte inicial da consulta, antes do primeiro `|`, que seleciona eventos por meio de filtros. `*` sozinho seleciona tudo.

**Campo canônico** — um dos 30 campos do modelo do ORI. Únicos nomes aceitos na linguagem.

**Curinga** — o asterisco `*` dentro de um valor (`host = web-*`), que casa com qualquer sequência de caracteres.

**Discover (ori_discover)** — serviço de exploração de eventos do ORI, com paginação, ordenação, colunas configuráveis, histograma por tempo em UTC sincronizado com o período e exportação CSV.

**`dc`** — função de agregação que conta valores distintos de um campo.

**`dedup`** — estágio que mantém uma linha por valor distinto do campo indicado.

**Duração relativa** — forma de período aceita no Discover, como `-24h`, combinada com `now`.

**`E_FIELD`** — erro de campo fora do modelo canônico; traz sugestão "você quis dizer...?".

**`E_QUERY`** — erro de consulta (inclui o limite de 8.000 caracteres).

**`E_SYNTAX`** — erro de sintaxe.

**Estágio** — etapa após um `|` que transforma o resultado anterior. São dez: `where`, `stats`, `timechart`, `top`, `sort`, `head`, `fields`, `rename`, `eval`, `dedup`.

**`eval`** — estágio que cria um campo calculado a partir de funções de valor.

**Expressão regular (`~`)** — operador de comparação por padrão de texto.

**`fields`** — estágio que projeta as colunas escolhidas.

**`head`** — estágio que limita o número de linhas.

**Intervalo semiaberto** — convenção `[início, fim)` usada nos filtros de tempo: início incluído, fim excluído.

**Isolamento multi-tenant** — garantia de que toda consulta roda dentro de um único tenant, com `tenant_id` como eixo obrigatório.

**`is null`** — predicado que testa ausência de valor no campo.

**`exists`** — predicado que testa presença de valor no campo.

**`in (...)`** — operador de lista: `host in (web-01, db-01)`.

**`contains` / `startswith`** — predicados de texto: contém o trecho / começa com o trecho.

**ORIQL** — a linguagem de consulta original do ORI SIEM.

**`p50` / `p90` / `p95` / `p99`** — funções de percentil, calculadas sobre campos numéricos.

**Pipe (`|`)** — separador entre a busca e cada estágio, e entre estágios.

**`rename`** — estágio que renomeia coluna: `rename antigo as novo`.

**`sort`** — estágio de ordenação; `sort campo` crescente, `sort -campo` decrescente.

**`span=`** — parâmetro do `timechart` que define o tamanho do bucket, com a duração colada (`1h`, `15m`, `30s`, `7d`).

**`stats`** — estágio de agregação e agrupamento.

**`timechart`** — estágio de agregação em fatias de tempo, com preenchimento de buckets vazios com zero.

**`top`** — estágio de contagem e ranking automáticos: `top 3 user`.

**UTC** — fuso de referência de toda a linguagem; offsets são aceitos nos limites e convertidos para UTC.

**`where`** — estágio de filtragem após transformação, que enxerga aliases criados antes.

---

*Fim do guia. Base factual: código real (`oriql.py`, `ori_schema.py`) e testes aprovados (30/30).*