<!-- packages/ori_vulnscan/docs/08_LIMITACOES.md -->
# 08 — Limites conhecidos

1. **Deteccao de versao por banner.** Servicos que nao expoem versao no banner
   (ssh sem string, TLS puro, aplicacoes atras de proxy) podem nao ser
   identificados. A ampliacao vem pela varredura autenticada.
2. **Varredura autenticada e ponto de extensao.** A interface existe
   (`credentialed` + `credential_ref`), mas somente a sonda SNMP e o vinculo
   de inventario foram implementados. Sondas SSH/SMB/WMI ficam declaradas e
   desligadas ate a proxima versao.
3. **Comparacao de versao heuristica.** `version_key` normaliza sufixo
   (p, letra). Faixas com backport de distro (ex.: 1.0.1-1ubuntu1) exigem
   a versao exata do fabricante.
4. **Base de inteligencia e snapshot.** Os JSON entregues sao exemplos;
   producao exige carga periodica dos feeds oficiais e confere a data do
   snapshot.
5. **Sem varredura UDP ampla.** Apenas SNMPv1 community public (porta 161)
   quando habilitado.
6. **Sem TLS 1.3 com parametros avancados.** Os checks cobrem versao
   legada, certificado e chave; cipher suite e extensoes avancadas ficam
   para versao futura.
7. **Sem varredura paralela.** Taxa controlada mas host a host, sequencial.
8. **Relatorio sem PDF nativo.** Saida JSON, CSV e Markdown; converter e
   responsabilidade da camada de apresentacao do ORI SIEM.