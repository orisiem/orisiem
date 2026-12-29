# Registro de conversão do bundle (rodada de correção 2026-12-29)

Gerado pela execução real de `_expand_imported_doc` (src/siem_soar/rules.py)
sobre `ori-rules-bundle.yaml`. Formato: id | antes | depois | status.

- ori-sig-0001 | detection keys=['condition', 'selection', 'timeframe'] condition='count(TargetUserName) > 10' timeframe='5m' | ori-sig-0001: base detection={'selection': {'EventID': 4625}, 'condition': 'selection'} + ori-sig-0001-corr: correlation event_count rules=['ori-sig-0001'] group_by=['TargetUserName'] timespan=5m threshold={'gt': 10} | ok
- ori-sig-0002 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-sig-0003 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-sig-0004 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-sig-0005 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-sig-0006 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-ela-0001 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-ela-0002 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-ela-0003 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-ela-0004 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-ela-0005 | detection keys=['condition', 'selection', 'timeframe'] condition='count(source.ip) > 200' timeframe='10m' | ori-ela-0005: base detection={'selection': {'dns.question.type': 'TXT'}, 'condition': 'selection'} + ori-ela-0005-corr: correlation event_count rules=['ori-ela-0005'] group_by=['source.ip'] timespan=10m threshold={'gt': 200} | ok
- ori-ela-0006 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-spl-0001 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-spl-0002 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-spl-0003 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-spl-0004 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-spl-0005 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-spl-0006 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-sen-0001 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-sen-0002 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-sen-0003 | detection keys=['condition', 'selection', 'timeframe'] condition='count(UserPrincipalName) > 5' timeframe='15m' | ori-sen-0003: base detection={'selection': {'MFAResult': 'Denied'}, 'condition': 'selection'} + ori-sen-0003-corr: correlation event_count rules=['ori-sen-0003'] group_by=['UserPrincipalName'] timespan=15m threshold={'gt': 5} | ok
- ori-sen-0004 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-sen-0005 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-sen-0006 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-chr-0001 | detection keys=['condition', 'selection', 'timeframe'] condition='count(events) > 20' timeframe='1h' | ori-chr-0001: base detection={'selection': {'domain.age_days': '< 30'}, 'condition': 'selection'} + ori-chr-0001-corr: correlation event_count rules=['ori-chr-0001'] group_by=[] timespan=1h threshold={'gt': 20} | ok
- ori-chr-0002 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-chr-0003 | detection keys=['condition', 'followed_by', 'selection', 'timeframe'] condition='count(failures) > 10' timeframe='5m' | ori-chr-0003: base detection={'selection': {'outcome': 'failure'}, 'condition': 'selection'} + ori-chr-0003-success: base detection={'selection': {'outcome': 'success'}, 'condition': 'selection'} + ori-chr-0003-corr: correlation temporal_ordered rules=['ori-chr-0003', 'ori-chr-0003-success'] group_by=[] timespan=5m threshold=None | ok | NOTA: condição original 'count(failures) > 10': limiar de contagem não expressível em temporal_ordered; convertida a sequência falha->sucesso na janela
- ori-chr-0004 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-chr-0005 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-chr-0006 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-crs-0001 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-crs-0002 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-crs-0003 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-crs-0004 | detection keys=['condition', 'selection'] condition='count(files) > 500' timeframe=None | ori-crs-0004: base detection={'selection': {'event_simpleName': 'FileRenamed'}, 'condition': 'selection'} + ori-crs-0004-corr: correlation event_count rules=['ori-crs-0004'] group_by=[] timespan=5m threshold={'gt': 500} | ok | NOTA: agregação sem timeframe no original; aplicada a janela padrão do motor (5m)
- ori-crs-0005 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-crs-0006 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-pac-0001 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-pac-0002 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-pac-0003 | detection keys=['condition', 'selection', 'timeframe'] condition='count(source.ip) > 1' timeframe='2m' | ori-pac-0003: base detection={'selection': {'dest_port.distinct': '> 50'}, 'condition': 'selection'} + ori-pac-0003-corr: correlation event_count rules=['ori-pac-0003'] group_by=['source.ip'] timespan=2m threshold={'gt': 1} | ok
- ori-pac-0004 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-pac-0005 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-pac-0006 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-frt-0001 | detection keys=['condition', 'selection', 'timeframe'] condition='count(source.ip) > 20' timeframe='10m' | ori-frt-0001: base detection={'selection': {'action': 'block'}, 'condition': 'selection'} + ori-frt-0001-corr: correlation event_count rules=['ori-frt-0001'] group_by=['source.ip'] timespan=10m threshold={'gt': 20} | ok
- ori-frt-0002 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-frt-0003 | detection keys=['condition', 'selection', 'timeframe'] condition='count(user) > 8' timeframe='5m' | ori-frt-0003: base detection={'selection': {'event.action': 'ssl-login-fail'}, 'condition': 'selection'} + ori-frt-0003-corr: correlation event_count rules=['ori-frt-0003'] group_by=['user'] timespan=5m threshold={'gt': 8} | ok
- ori-frt-0004 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-frt-0005 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-frt-0006 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-waz-0001 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-waz-0002 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-waz-0003 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-waz-0004 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-waz-0005 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok
- ori-waz-0006 | detection keys=['condition', 'selection'] condition='selection' timeframe=None | inalterada (regra de detecção simples) | ok

Total: 54 regras no bundle; 9 convertidas (agregação Sigma), 45 importadas sem conversão; 0 erros.
