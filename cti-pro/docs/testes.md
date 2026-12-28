# Testes — Módulo CTI do ORI SIEM

## Suíte
    cd cti-pro
    python -m unittest discover -s tests -t . -v

## Cobertura por arquivo
| Arquivo | Foco |
|---|---|
| `test_dedup.py` | dedupe por fonte+tipo+valor, fontes diferentes, normalização canônica |
| `test_confianca_expiracao.py` | decaimento por meia-vida, reforço com teto, expiração/reativação, penalidade |
| `test_allowlist.py` | supressão por subdomínio e CIDR, registro da supressão, remoção da allowlist |
| `test_correlacao.py` | match exato, CIDR, domínio pai (e falso positivo de sufixo), dedupe de alerta, fila e triagem |
| `test_tlp_compartilhamento.py` | teto TLP na exportação, papel sem permissão restrita, importação em outro tenant |
| `test_cobertura_attack.py` | cobertura por técnica, lacunas, mapa de calor das 14 táticas, técnica fora do catálogo |
| `test_ciclo_vida_hunting.py` | ciclo completo de estados, auditoria encadeada, adulteração detectada, caça alimentando confiança |
| `test_isolamento_tenant.py` | isolamento de indicadores/fontes, cadeias de auditoria independentes, RBAC e tenant obrigatório |
| `test_coleta_integracoes.py` | coleta com ETag/304, teto de disco, transporte nulo, contratos de integração, distribuição, relatórios e tela |

## Princípios dos testes
- Nenhuma chamada de rede: `TransporteFalso` (memória) e `TransporteNulo` (recusa).
- Tempo controlado: `RelogioFalso` permite avançar dias sem esperar.
- Banco em memória (`:memory:`) com esquema aplicado em cada teste.
- Asserções sobre auditoria verificam a cadeia completa e a detecção de adulteração.

## Critérios de aceite
- Todos os testes passam em sequência única `discover`.
- `install_cti_pro.py` termina com `"auditoria": {"ok": true}`.
- `python -m ori_cti_pro.cli ... auditar` retorna `ok: true` em bases recém-instaladas.