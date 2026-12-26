# QA hardening — estado e patches pendentes

PR gerado a partir da auditoria de código de 26/12/2026.

## Aplicado neste PR

| Arquivo | Mudança |
|---|---|
| `src/siem_soar/connectors.py` | bloqueia SSRF (só HTTPS + destino público, resolve DNS e recusa faixas internas, sem seguir redirect); confina `FileConnector` ao `base_dir`; sanitiza `reason` da blocklist (sem newline); lê JSONL sem `Path.exists()` em texto longo; recusa `Reason` inválido em TTL |
| `tests/test_qa_security_static_quality.py` | promove os 4 testes antes marcados `expectedFailure` |
| `.github/workflows/ci.yml` | adiciona job de qualidade (ruff, bandit, pip-audit, coverage) e job do dashboard com checagem de CDN; timeout e cache |
| `pyproject.toml` | extras `dev`, `[project.urls]`, config ruff/bandit/coverage, versão 0.4.1 |

## Pendente — patches em `rules.py` e `correlation.py`

Aplicar no mesmo PR (os dois `expectedFailure` restantes só podem ser removidos
junto). Sem isso, `test_regex_invalida_vira_erro_de_regra` e
`test_condicao_profunda_nao_estoura_pilha` continuam como `expectedFailure`.

### 1. `src/siem_soar/rules.py`

Teto de tokens (junto da constante `_TOKEN`):

```python
_TOKEN = re.compile(r"\(|\)|[A-Za-z0-9_.*\-]+")
_MAX_CONDITION_TOKENS = 500
```

Em `eval_condition`, depois de tokenizar:

```python
    if len(tokens) > _MAX_CONDITION_TOKENS:
        raise RuleError(f"condição longa demais ({len(tokens)} tokens)")
```

No modificador `re` de `match_value`:

```python
    if modifier == "re":
        try:
            return re.search(str(expected), _as_text(actual), re.IGNORECASE) is not None
        except re.error as exc:
            raise RuleError(f"regex inválido: {expected!r}: {exc}") from exc
```

> Observação: `load_rules` já usa `rglob("*.y*ml")`, então `.yaml` já é aceito.
> O achado inicial de "só .yml" não se confirmou.

### 2. `src/siem_soar/correlation.py`

Importar `bisect` e trocar o `append` por inserção ordenada, para evento fora
de ordem não corromper a janela:

```python
import bisect
...
            buf.insert(
                bisect.bisect_right(buf, event.timestamp, key=lambda h: h.event.timestamp),
                _Hit(rule_id, event),
            )
```

Validar `threshold` **apenas** em `event_count`/`value_count` (a regra
`corr-falha-depois-sucesso-001`, do tipo `temporal_ordered`, não tem threshold
e quebraria a validação ingênua):

```python
        if corr["type"] in ("event_count", "value_count"):
            thr = corr.get("threshold")
            if not isinstance(thr, dict) or not ({"gte", "gt"} & set(thr)):
                raise RuleError(f"{rule.id}: correlation.threshold exige 'gte' ou 'gt'")
```

### 3. Após aplicar os patches

Remover os dois `@unittest.expectedFailure` restantes em
`tests/test_qa_security_static_quality.py`.

## Nota de verificação

Nenhum teste foi executado durante a produção deste PR; a execução fica com o
CI desta pull request.
