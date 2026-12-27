# Guia do desenvolvedor e contribuidor

## Ambiente

```bash
git clone https://github.com/orisiem/orisiem.git && cd orisiem
python3 --version          # 3.11+
python3 -m pip install -r requirements.txt   # PyYAML 6.x, única dependência externa
python3 -m unittest discover -s tests -v
PYTHONPATH=src python3 -m siem_soar --help
PYTHONPATH=src python3 -m ori_api_cli --help
cd frontend/dashboard && python3 -m http.server 8000
```

A única dependência externa do núcleo é PyYAML 6.x. Não use dado real, segredo,
CPF, token ou log de cliente em desenvolvimento, fixture, issue ou benchmark.

## Onde mexer

| Mudança | Comece em | Teste mínimo |
|---|---|---|
| Novo formato de log | `src/siem_soar/ingest.py` | formato, aliases, timestamp, inválido/quarentena |
| Nova regra/correlação | `rules.py`, `correlation.py`, `regras/` | positivo, negativo, janela e dedupe |
| Novo feed CTI | `src/ori_cti_connectors/` | parser, dedupe, TTL, rejeitados, sem rede |
| Novo feed vuln | `src/ori_vuln_feeds/` | parser, fusão, score e quarentena |
| Nova ação SOAR | `connectors.py`, `playbooks.py` | dry-run, aprovação, idempotência, rollback |
| Nova tela | `frontend/dashboard/` | teclado, responsivo, estado vazio/erro, sem CDN |
| Nova API/CLI | `src/ori_api_cli/` | sucesso, erro de uso, stdin/arquivo e saída |

## Padrões

- Docstring pt-BR concisa em módulo, classe e função pública; comentário só
  para decisão, risco ou algoritmo não óbvio.
- Código original; não copiar código/regra/texto proprietário.
- Entrada externa é hostil: limite de tamanho, parser seguro, sem `eval`,
  sem shell, sem caminho fora da base e sem rede implícita.
- Preserve evidência e proveniência; não descarte campo desconhecido.
- Ação destrutiva nasce em dry-run e exige aprovação humana.
- Mudança de contrato atualiza testes, changelog e documentação.

## Documentação

```bash
python3 scripts/generate_docs_index.py
python3 scripts/generate_docs_index.py --check
```

Isso regenera [indice.md](indice.md) e
[referencia-codigo.md](referencia-codigo.md). Guias conceituais ficam em
`docs/`; README de pacote fica junto ao pacote quando houver uso próprio.

## Antes de entregar

1. Rode a suíte completa e `node --check frontend/dashboard/app.js`.
2. Verifique links Markdown e gere o índice.
3. Revise diff em busca de segredo/dado real.
4. Atualize `CHANGELOG.md` se houver mudança visível.
5. Commit somente com arquivos do escopo; push/publicação no repositório oficial somente com aprovação do mantenedor.
