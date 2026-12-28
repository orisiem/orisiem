# 11 — Testes automatizados

## 1. Requisitos

- Python 3.11 ou superior.
- Somente biblioteca padrão (`unittest`).
- Nenhum teste acessa rede externa: o servidor de ingestão é local
  (`127.0.0.1`, porta efêmera).

## 2. Como executar

Do diretório raiz do repositório (onde ficam `ori_agent/` e `tests/`):

```bash
# suíte completa
python3 -m unittest discover -s tests -t . -v

# por arquivo
python3 -m unittest tests.test_crypto_policy -v
python3 -m unittest tests.test_queue -v
python3 -m unittest tests.test_correlate -v
python3 -m unittest tests.test_collectors -v
python3 -m unittest tests.test_transport -v
python3 -m unittest tests.test_engine_e2e -v

# auto-teste interno do agente
python3 -m ori_agent self-test

# versão e esquema
python3 -m ori_agent version