<!-- packages/ori_vulnscan/docs/06_TESTES.md -->
# 06 — Testes

## Execucao

    cd packages/ori_vulnscan
    python3 -m unittest discover -s tests -t . -v

## Cobertura por arquivo

| Arquivo | O que valida |
|---|---|
| `test_policy_vault.py` | escopo, autorizacao, exclusao, limite de hosts, janela com virada de dia, cofre `env:`/`file:` e recusa de segredo em claro |
| `test_discovery.py` | comparacao de versao (OpenSSH, OpenSSL, Samba), parse de banner SSH/HTTP, parser X.509 sobre DER sintetico |
| `test_checks.py` | certificado expirado, autoassinado, hostname, protocolo legado, versao vulneravel, EOL, cabecalhos HTTP, porta sensivel e ausencia de check destrutivo |
| `test_intel_priority.py` | consulta NVD local, KEV, EPSS, importacao do CSV do EPSS, arvore SSVC e pesos do score |
| `test_lifecycle_audit.py` | dedupe, transicoes, aceite com justificativa, SLA, re-teste, isolamento por tenant e adulteracao da cadeia de auditoria |
| `test_engine.py` | varredura completa com `FakeTransport`, prioridade P0 por KEV, dedupe entre varreduras, bloqueio fora de escopo/janela, dry-run sem rede e token bucket |

Nenhum teste abre socket: todo acesso passa por `Transport` e o alvo e o
transporte falso de `tests/fakes.py`.