# Guia rápido

## Requisitos

- Python 3.11+
- Git
- Navegador moderno
- Node.js apenas para verificar sintaxe do dashboard

## Clonar e instalar dependências

```bash
git clone https://github.com/orisiem/orisiem.git
cd orisiem
python3 -m pip install -r requirements.txt
```

## Testar a instalação

```bash
python3 -m unittest discover -s tests -v
```

## Rodar demonstração

```bash
python3 backend/mvp.py --demo
```

## Processar logs

Qualquer formato suportado, inclusive misturado:

```bash
PYTHONPATH=src python3 -m siem_soar \
  --eventos exemplos/formatos/logs-mistos.log \
  --timezone America/Sao_Paulo \
  --mostrar-eventos
```

Com IOCs locais:

```bash
PYTHONPATH=src python3 -m siem_soar \
  --eventos exemplos/eventos.jsonl \
  --iocs exemplos/iocs.json \
  --iocs exemplos/iocs.csv \
  --iocs exemplos/iocs-stix.json
```

## Abrir dashboard

```bash
cd frontend/dashboard
python3 -m http.server 8000
```

Abra `http://localhost:8000`.

## Segurança no laboratório

- Use somente dados sintéticos.
- Não exponha serviços locais à internet.
- Não coloque tokens em arquivos versionados.
- Mantenha playbooks em dry-run até validar impacto e rollback.

Operação completa, troubleshooting e critérios da meta de 98%: [runbook operacional](runbook-operacional.md).
