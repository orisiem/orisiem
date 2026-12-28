# 01 — Estudo de remediação assistida

Versão do documento: 1.0.0 — 2026-12-27
Pacote: ORI VULN REMEDIATION (`ori_vulnfix`), ao lado do ORI VULN SCANNER
(`ori_vulnscan`).

## 1. Escopo do pacote

O ORI VULN REMEDIATION transforma um achado do scanner em correção rastreável.
Ele **não detecta** (isso é do scanner), **não reimplementa o motor de execução**
(usa o ORI AGENT / rotina de atualização já existente) e **não marca nada como
resolvido por declaração** (o fechamento só existe após re-teste).

Cadeia obrigatória:

    achado → ativo/inventário → correção disponível → plano
           → aprovação humana → execução controlada → verificação (re-teste)

Sem esse vínculo, patch vira risco operacional: quebra serviço, reinicia host
crítico fora de janela, ou fecha como resolvido algo que continua vulnerável.

## 2. Conceitos públicos observados no mercado

Estudo de conceito apenas — nenhuma implementação de terceiro foi copiada e
nenhum nome de fabricante entra no produto ou no código.

**(a) Módulo de vulnerabilidades de referência (mencionado pelo Chefe).**
Inventário de pacotes/SO por agente, correlação com bases CVE/KEV/EPSS,
priorização por severidade + exploração ativa + criticidade do ativo e visão
por agente/host. Conceito adotado: **o scanner detecta; a remediação consome
o mesmo inventário e a mesma inteligência**.

**(b) Gerenciadores de patch.** Catálogo de atualização por SO/pacote, versão
instalada → versão corrigida mínima, dependências, necessidade de reinício e
agendamento por janela de manutenção.

**(c) Orquestradores/CMDB.** Grupos em estágios (canário → piloto → produção),
janelas, aprovação por papel, trilha de auditoria e rollback.

**(d) Verificação.** Nenhuma correção é dada como resolvida por declaração;
somente por nova varredura (re-teste) que não encontra mais a condição
vulnerável.

## 3. Tabela comparativa (conceito → decisão no ORI)

| Conceito | Como o mercado faz | Decisão ORI VULN REMEDIATION |
|---|---|---|
| Achado → correção | versão corrigida por CVE/pacote | Resolver local (`resolver.py`) a partir das bases de inteligência do próprio ORI + inventário; sem rede externa em execução |
| Aplicação | agente no endpoint / rotina de update | Execução SOMENTE via adaptador do ORI AGENT / rotina de atualização já existente, sem duplicar motor |
| Segurança da mudança | janela + canário | dry-run por padrão; canário primeiro; parada automática em falha |
| Reversão | snapshot/backup prévio | snapshot prévio obrigatório no plano; rollback por host, auditado |
| Fechamento | re-scan | re-teste registrado; resolvido só se confirmado; senão, reaberto |
| Sem patch | mitigação | mitigação/compensação + risco aceito com justificativa e prazo |
| Governança | RBAC + auditoria | `tenant_id`, RBAC por papel, auditoria de plano/aprovação/execução/rollback, credenciais só por referência de cofre/env |

## 4. Princípios adotados (não negociáveis)

1. **Dry-run por padrão.** Toda execução nasce em simulação; só vira real com
   aprovação explícita e registrada.
2. **Nenhuma execução sem aprovação humana explícita e registrada**, com
   separação de funções: quem cria não aprova; quem aprova não é o mesmo que
   aprovou a si mesmo.
3. **Nenhum achado marcado resolvido sem re-teste.**
4. **Falha em canário trava o lote.** O primeiro host do grupo canário funciona
   como porta de segurança: se falhar, o restante não executa.
5. **Código 100% original, Python stdlib, sem dependência externa, sem rede
   real nos testes.**
6. **Sem nomes de fabricantes no produto/código.** As referências de mercado
   ficam restritas a este estudo conceitual.

## 5. O que este pacote NÃO faz (de propósito)

- Não explora vulnerabilidade nem executa prova de conceito de ataque.
- Não instala pacote diretamente: delega ao adaptador de execução do ORI.
- Não decide sozinho: sem aprovação humana o plano não sai de "aguardando".
- Não fecha achado por conta própria: depende do resultado do re-teste.
- Não guarda segredo: só referência de cofre (`env:` / `file:`).

## 6. Mapa de módulos (visão antecipada)

| Módulo | Responsabilidade | Parte |
|---|---|---|
| `models.py` | domínio, enums, digest estável | P1 |
| `store.py` | persistência multi-tenant + auditoria encadeada | P1 |
| `audit.py` / `vault.py` / `rbac.py` | governança e segurança | P1 |
| `resolver.py` / `planner.py` | achado → opção de correção → plano | P2 |
| `approvals.py` / `executor.py` / `rollback.py` / `retest.py` | aprovação, execução controlada, reversão, verificação | P3 |
| `mitigation.py` / `governance.py` / `adapter.py` / `cli.py` | mitigação, governança, integração, interface | P4 |
| `tests/` | unittest sem rede, alvos simulados | P5 |
| `docs/02..07` | arquitetura, decisões, configuração, uso, testes, limitações | P6 |