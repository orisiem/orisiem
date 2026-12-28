<!-- docs/CONFIGURACAO.md -->
# Configuração

- Banco: `--db caminho.sqlite` (padrão `ori_dfir.db`). Um banco pode atender vários tenants; toda consulta exige `tenant_id`.
- Tenant: `--tenant <id>` (padrão `default`).
- Fuso da fonte: `--tz <minutos>` (ex.: `-180` para UTC-3). Aplicado a timestamps sem fuso; sempre registrado.
- Ano para logs syslog sem ano: `--year <AAAA>` (obrigatório para `syslog`/`textlog` com timestamps RFC3164).
- Mapeamento de colunas no parser estruturado: `--options '{"field_map":{"timestamp":"ts","entity":"usuario","action":"evento","description":"detalhe"}}'`.
- Deduplicação: ativa por padrão; `--no-dedupe` mantém eventos repetidos por evidência.
- Variáveis de ambiente: nenhuma obrigatória. O arquivo de evidência é sempre tratado como somente leitura.