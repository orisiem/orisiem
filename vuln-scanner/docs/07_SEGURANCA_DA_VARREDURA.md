<!-- packages/ori_vulnscan/docs/07_SEGURANCA_DA_VARREDURA.md -->
# 07 — Seguranca da propria varredura

- **Somente alvo autorizado.** `authorized=true` + `authorization_ref` nao
  vazio + valor dentro de `authorized_networks`; qualquer outro caso gera
  `PolicyViolation` e registro de auditoria `scan.bloqueado`.
- **Janela vigiada.** Fora da janela a varredura e recusada (`--force-window`
  apenas para simulacao, com auditoria).
- **Taxa limitada.** Token bucket por varredura (`port_rate`, `burst`), sem
  paralelismo descontrolado nesta versao.
- **Nada destrutivo.** O registro nao tem check destrutivo; o motor confere o
  registro antes de varrer e bloqueia com auditoria se algum aparecer. Nao ha
  brute force de senha, nao ha escrita, nao ha exploracao de vulnerabilidade.
- **Credencial protegida.** Referencia apenas; arquivo de segredo exige
  `chmod 600`; valor nunca e persistido, logado ou colocado em relatorio.
- **Auditoria integral.** Acoes de inicio, bloqueio, servico detectado,
  abertura, atualizacao, regressao, transicao, alteracao de politica, carga de
  inteligencia e fim de scan sao gravadas com hash encadeado e verificavel.
- **Escopo multi-tenant.** Toda consulta exige `tenant_id`.

## Fora de escopo (nao e feito de proposito)

- Exploracao ativa de vulnerabilidade ou prova de conceito de execucao.
- Teste de credencial padrao ou forcagem de senha.
- Alteracao de configuracao no alvo.