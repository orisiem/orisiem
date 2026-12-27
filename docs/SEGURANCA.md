# Segurança

## Modelo de ameaça (resumo)

| Ameaça | Vetor | Controle |
|---|---|---|
| Injeção de código | Conteúdo de log com expressão ou template | Parser sem `eval`; render só lê chaves de dados |
| Exfiltração por SSRF | URL de webhook apontando para host interno | Exige HTTPS; recusa loopback, RFC1918, link-local e redirect |
| Escrita fora do diretório | Nome de arquivo controlado pelo atacante | Sanitização do nome e confinamento ao diretório base |
| Injeção de linha | `reason` com quebra de linha na blocklist | Substituição de `\r`/`\n` |
| Traversal de tenant | Payload com `tenant_id` de outro cliente | Tenant vem da credencial |
| Força bruta de chave | Comparação de chave com temporização | `hmac.compare_digest` |
| Abuso de ingestão | Cliente único saturando a API | Rate limit por chave (`rate_limit_per_minute`, resposta 429) |
| Alteração de trilha | Edição direta do banco | Cadeia de hash com `verify_audit()` |
| Negação de serviço | Condição com milhares de `not` | Limite de 512 tokens |
| Regex catastrófico | Padrão mal escrito na regra | Regex compilado uma vez e cacheado; regra é confiável |

## Controles implementados

- **Sem execução dinâmica:** nenhum `eval`, `exec`, `pickle`, `marshal` no núcleo.
- **Allowlist de operadores:** `OPERATORS` é `frozenset`; nome fora dela → `RuleError`.
- **Allowlist de ações:** nome fora do `ActionRegistry` → `ConnectorError`.
- **Limites:** `MAX_TOKENS = 512`; `max_length` nos corpos da API; `limit` ≤ 1000.
- **Imutabilidade:** `Event` e `Alert` são `frozen`.
- **Auditoria:** criação e atualização de caso geram linha na trilha.
- **Erros tipados:** todas as exceções derivam de `OriError`.
- **Rate limit:** `FixedWindowLimiter` em `orisiem/ratelimit.py`; ativado em
  `create_app(..., rate_limit_per_minute=N)` (padrão 0 = desligado).

## Segredos

- Nenhuma credencial no repositório, em YAML ou em teste.
- O conector de webhook lê o token de uma **variável de ambiente** nomeada em
`token_env`; o nome vai na configuração, o valor nunca.
- Em issue, log ou fixture: apenas IPs de documentação (`203.0.113.0/24`,
`198.51.100.0/24`), domínio `.invalid` e CVEs fictícios.

## Boas práticas para contribuição

1. Não adicionar dependência sem justificar no PR.
2. Não usar `eval`/`exec`/`pickle`; teste estático barra no CI (bandit/ruff).
3. Toda regra nova entra com caso positivo e negativo.
4. Teste de tenant: crie caso em `t1` e verifique que `t2` recebe `404`/`[]`.
5. Mudança de permissão: atualizar `ROLE_PERMISSIONS` e o teste de tenancy.

## Reportar vulnerabilidade

Siga [SECURITY.md](../SECURITY.md): relato privado, sem divulgação pública antes
correção. Inclua versão, passos de reprodução e impacto.

## Limites conhecidos

- Chave de API simples, sem expiração nem rotação automática.
- Rate limit em memória (por processo); em múltiplas instâncias usar limitador
  compartilhado (Redis) ou limitar no proxy.
- Trilha de auditoria em SQLite: protege contra alteração acidental, não contra
  quem controla o arquivo do banco (exportar para WORM em produção).
- A validação de destino do webhook cobre IP literal e nomes reservados; resolve
  DNS apenas quando o host é nome (proteção adicional contra DNS rebinding é
  opcional e depende do ambiente).
