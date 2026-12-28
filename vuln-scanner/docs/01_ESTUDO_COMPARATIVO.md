<!-- packages/ori_vulnscan/docs/01_ESTUDO_COMPARATIVO.md -->
# 01 — Estudo comparativo e combinacao adotada

## Como os scanners de ponta funcionam (conceitos publicos)

O modelo de referencia do mercado (scanners do tipo Tenable e equivalentes) se
organiza em sete blocos: (1) varredura sem credencial, baseada em descobrir
portas e ler banners; (2) varredura autenticada, que le pacotes e versoes
dentro do host; (3) biblioteca de verificacoes por familia, cada uma com
metadados de severidade e remate; (4) deteccao de servico e versao convertida
em CPE; (5) cruzamento com bases CVE/NVD, CISA KEV e EPSS; (6) politicas de
alvo, exclusao, janela e taxa; (7) ciclo de remediacao com re-teste.

## Combinacao adotada pelo ORI VULN SCANNER

| Bloco | Adotado | Motivo |
|---|---|---|
| Sem credencial | TCP connect + banner + HEAD + TLS passivo | Inventario minimo sem tocar no estado do host |
| Autenticada | Interface de sonda com credencial por referencia de cofre | Reduz falso negativo sem expor segredo |
| Biblioteca | Checks originais registrados por familia | Licenca aberta, auditavel, sem codigo de terceiros |
| Fingerprint | Banner + regex de produto/versao + CPE | Permite cruzar CVE sem instalar agente |
| Inteligencia | Base local NVD + KEV + EPSS, importadores dos feeds oficiais | Funciona offline e em rede isolada |
| Priorizacao | KEV > SSVC > EPSS + CVSS + exposicao + criticidade | Ordem explicavel e reproduzivel |
| Politica | Redes autorizadas, exclusoes, janela semanal, taxa | Varredura so onde e quando permitido |
| Seguranca | Zero check destrutivo no registro; bloqueio e auditoria | Nao derruba producao |
| Ciclo de vida | aberto > em_correcao > re_teste > aceito > resolvido + SLA | Fecha o ciclo e mede prazo |
| Integracao | Achado carrega `asset_id` do inventario do ORI | Correlaciona com o SIEM |

Justificativa da combinacao (resumo): cada bloco foi escolhido pela menor
dependencia possivel e pela maior explicabilidade do resultado. Nenhuma regra
proprietaria foi reproduzida; toda faixa de versao e toda CVE referenciada
veio de especificacao publica ou da CVE publicada.