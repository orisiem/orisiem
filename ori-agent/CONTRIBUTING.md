# Como contribuir com o ORI AGENT

## 1. Princípios que não se negociam

1. **Um artefato.** Nada de agente paralelo ou módulo fora do núcleo.
2. **Somente biblioteca padrão.** Nenhuma dependência externa no agente.
3. **Nada ligado por padrão.** Módulo e regra nascem desabilitados.
4. **Coleta é leitura.** Nada de escrita no host fora do diretório de dados.
5. **Só o assinado vale.** Política e atualização exigem verificação.
6. **Sem shell remoto.** Ações são conjunto fechado e idempotente.
7. **Perder é contabilizado.** Descarte incrementa contador persistente.
8. **Falha é isolada.** Módulo falha sem derrubar o núcleo.
9. **Auditoria é do cliente.** Toda ação administrativa vai para a trilha.
10. **Sem marca de fabricante.** No nome, no código, na documentação, nos comentários e nos testes.

Contribuição que quebre um destes princípios não é aceita, mesmo que funcione.

## 2. Requisitos para desenvolver

- Python 3.11 ou superior.
- Sem `pip install` no fluxo do agente.
- Repositório limpo, sem arquivos temporários (`__pycache__`, `*.pyc`).

## 3. Estilo

- Python: PEP 8, `from __future__ import annotations`, tipos em funções públicas.
- Docstrings curtas em português, no início de cada módulo e de cada função pública.
- Nomes de código em inglês; mensagens, logs e documentação em português.
- Sem emoji em código e documentação.
- Linhas de texto em português com acentuação correta; evite abreviações.
- Erros tratados explicitamente; nunca engolir exceção sem contador e sem auditoria.

## 4. Testes

Todo código novo precisa de teste. Comando:

```bash
python3 -m unittest discover -s tests -t . -v
python3 -m ori_agent self-test