# ori_sync — Camada de integração e sincronia entre módulos do ORI SIEM

`ori_sync` é o pacote Python (stdlib + SQLite) que coloca todos os módulos do ORI SIEM
em sincronia dentro de cada tenant: núcleo, ingestão, detecção, SOAR, CTI, feeds,
vuln scanner, vuln fix, DFIR, DRP, discover/ORIQL, risco de entidade, RCA,
observabilidade, export, cloud scaling, discover & deploy, agente, atualizações,
módulos, GRC e CTI Pro.

Tudo roda offline com dados sintéticos. Não há rede, não há credencial embutida
(o segredo do IAM nasce em memória a cada processo) e não há dependência externa.

## Estrutura
