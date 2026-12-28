# ori_ruleops

Automacao do ORI SIEM que transforma uma **regra de deteccao habilitada** em
**playbook de resposta (YAML)** + **runbook operacional (Markdown)**, com
versionamento, aprovacao, cobertura e barramento de eventos.

Pacote 100% original, escrito apenas com biblioteca padrao do Python e SQLite.
Sem rede, sem dependencias externas e sem nomes de fornecedores de mercado.

## Requisitos

- Python 3.8 ou superior
- SQLite (embutido no Python)

## Instalacao

```bash
bash install.sh                 # usa ./ruleops.sqlite3
bash install.sh /var/dados/ori.db