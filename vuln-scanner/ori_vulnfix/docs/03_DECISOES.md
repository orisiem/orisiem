# 03 — Decisões de arquitetura (ADRs)

Versão do documento: 1.0.0 — 2026-12-27

Formato: contexto · decisão · alternativas rejeitadas · consequências.

## ADR-01 — Dry-run por padrão

**Contexto.** Aplicar atualização em produção sem ensaio prévio é a principal
causa de indisponibilidade em remediação automatizada.

**Decisão.** `PlanPolicy.dry_run = True` por padrão; `plan-execute` simula
sem chamar o agente; o modo real exige `--real` e plano aprovado. No dry-run,
o agente não é chamado e o estado do host não muda.

**Alternativas rejeitadas.** (a) Executar direto e registrar depois — risco
de indisponibilidade; (b) simulação só no primeiro host — não permite revisar
o plano inteiro antes da janela.

**Consequências.** Todo plano nasce inofensivo; a execução real é um ato
explícito, auditado como `execucao.inicio` (o dry-run é auditado como
`execucao.simulacao`). O plano permanece `aprovado` após a simulação.

## ADR-02 — Aprovação humana, separação de funções e trava por digest

**Contexto.** Aprovação registrada não basta se o plano puder mudar depois de
aprovado, ou se o mesmo ator criar, aprovar e executar.

**Decisão.** `ApprovalService` exige papel `approver`/`admin`; `created_by`
não aprova nem rejeita; `can_execute_plan()` exige executor diferente do
criador; a aprovação grava `plan_digest` e expira em 72 h. O executor recalcula
o digest e recusa plano alterado (`digest divergente`) ou com aprovação
vencida (`aprovacao expirada`).

**Alternativas rejeitadas.** (a) Aprovar por ID de plano apenas — não detecta
edição posterior; (b) permitir autoaprovação — anula o controle; (c) aprovação
sem prazo — aprovação órfã vira autorização permanente.

**Consequências.** Alterar o plano depois de aprovado exige nova submissão
(`submit` limpa `approvals` e recalcula o digest). `hydrate_config_steps`
recusa plano que já tem aprovação.

## ADR-03 — Canário primeiro e parar em falha

**Contexto.** Um lote grande com um erro de catálogo pode derrubar vários
hosts ao mesmo tempo.

**Decisão.** O planejador ordena os hosts em `canario → piloto → producao`
(`GROUP_ORDER`), com o canário escolhido por `CanaryPolicy` (`hosts` ou
`percent`, limitado por `max_hosts`). `PlanPolicy.parar_em_falha = True` faz o
executor interromper o lote na primeira falha; os hosts restantes recebem
`pulado` e seus passos ficam `ignorado`.

**Alternativas rejeitadas.** (a) Lote único paralelo — falha ampliada;
(b) canário obrigatório manual — atrasa a rotina; o planejador escolhe sozinho.

**Consequências.** Uma falha no canário produz execução `falhou`, plano
`revertido` (quando o rollback do host conclui) e trilha completa do motivo em
`aborted_reason`.

## ADR-04 — Resolvido somente por re-teste

**Contexto.** Declarar correção sem verificação é a forma mais comum de
fechar achado que continua presente.

**Decisão.** `RetestService` só fecha o achado quando o novo scan não o
encontra. `schedule()` apenas registra o agendamento e não altera o plano.
`register_result()` compara os achados do plano com os do novo scan: ausente
→ `resolvido`; presente → `aberto` com motivo `reaberto_por_reteste`. O plano
vira `verificado` apenas quando todos os achados desapareceram.

**Alternativas rejeitadas.** (a) Fechar por confirmação do operador — declaração;
(b) fechar parcialmente — perde o rastro do que restou.

**Consequências.** Re-teste exige plano em `executado`/`parcial`/`verificado`
e `scan_id` obrigatório. `Verification` guarda data, `scan_id` e fingerprint
de cada achado.

## ADR-05 — Mitigação nunca resolve o achado

**Contexto.** Sem patch publicado, a única resposta honesta é compensar o
risco por tempo limitado.

**Decisão.** `MitigationService` cria mitigação com tipo, descrição,
justificativa (mín. 10 caracteres), responsável, prazo (padrão 30 dias, máx.
180) e aceite de risco com autor. Aprovar não muda o status do scanner: o
achado recebe `mitigation_status='mitigado'` e `mitigation_deadline`.
`expire_scan()` expira a mitigação vencida e devolve o achado a `aberto`.
Renovar exige nova justificativa e prazo maior.

**Alternativas rejeitadas.** (a) Tratar mitigação como resolvido — esconde
risco ativo; (b) mitigação sem prazo — compensação vira definitiva.

**Consequências.** O dashboard lista mitigações expiradas e expirando;
`make_finding_updater` mapeia `mitigado` para `None` (só anota).

## ADR-06 — Somente biblioteca padrão

**Contexto.** O ORI roda em ambientes isolados, com janela de mudança
restrita e exigência de auditabilidade.

**Decisão.** `sqlite3`, `json`, `hashlib`, `dataclasses`, `datetime`,
`argparse`, `csv`, `io`, `tempfile`, `unittest`. Nenhuma dependência externa.

**Alternativas rejeitadas.** (a) ORM e validação de schema externos —
dependência e superfície de ataque; (b) agente remoto embutido — duplica o
ORI AGENT.

**Consequências.** Instalação por cópia; leitura de código integral; testes
sem rede.

## ADR-07 — Catálogo local de correções

**Contexto.** Consultar a internet na execução quebra em rede isolada e
introduz variabilidade.

**Decisão.** `FixResolver` lê `data/fixdb/fixes.json` (entradas de pacote,
SO, config e mitigação) e recebe a inteligência do ORI como dicionário
(`{cve: {kev, epss, cvss}}`), com `normalize_intel` aceitando três formatos.

**Alternativas rejeitadas.** (a) Chamada online por CVE — indisponível em
rede isolada; (b) cópia de base de terceiro — licença e manutenção.

**Consequências.** O catálogo entregue é **exemplo** (`"example": true`); em
produção precisa ser alimentado pela inteligência real do ORI. O resolver
nunca inventa versão: sem `fixed_version`, não há correção.

## ADR-08 — Adaptador reutiliza o ORI AGENT

**Contexto.** O ORI já possui agente e rotina de atualização; criar outro
motor geraria divergência de estado e dois lugares para auditar.

**Decisão.** `OriAgentAdapter` define o contrato (snapshot, aplicar pacote,
aplicar atualização de SO, aplicar config, verificar versão/config, restaurar
snapshot, reverter pacote, restaurar config). A implementação real vive no
ORI AGENT. O pacote traz `FakeOriAgent` em memória para testes e simulação;
nunca executa comando real.

**Alternativas rejeitadas.** (a) `subprocess` local — fora do escopo e
inseguro; (b) biblioteca de gerenciamento remoto — dependência e credencial
no processo.

**Consequências.** A troca do agente falso pelo real é uma injeção de objeto;
todo o resto do fluxo não muda.

## ADR-09 — Auditoria encadeada por hash

**Contexto.** Log comum pode ser editado ou apagado sem deixar rastro.

**Decisão.** Cada linha da tabela `audit` guarda `prev_hash` e `hash =
SHA-256(prev_hash | ts | tenant | actor | role | action | subject | detail)`.
`audit --verify` recalcula a cadeia e devolve a primeira linha inválida.

**Alternativas rejeitadas.** (a) Log de texto — sem integridade; (b) WORM
externo — indisponível localmente.

**Consequências.** Adulteração de qualquer campo quebra a cadeia; a
verificação é O(n) e roda sob demanda.

## ADR-10 — Credencial apenas por referência

**Contexto.** Segredo em banco ou relatório é vazamento garantido.

**Decisão.** `credential_ref` aceita apenas `env:NOME` ou `file:/caminho`;
arquivo exige `chmod 600` (grupo/outros não podem ler). `inline:`, `plain:`,
`texto:` e `senha:` são recusados. O executor valida a referência e audita
`credencial.resolvida` com `segredo_exposto: false`. `report.sanitize()`
mascara qualquer campo cujo nome contenha secret/senha/password/token/
credential/api_key.

**Alternativas rejeitadas.** (a) Coluna de senha criptografada — chave no
mesmo banco; (b) variável de ambiente no plano — vaza em log.

**Consequências.** O segredo nunca é persistido nem impresso; o relatório
não contém valor de credencial.

## ADR-11 — Digest estável e hidratação de configuração

**Contexto.** O planejador grava a chave da configuração em
`rollback.chave`, mas o valor alvo vem do catálogo; o passo precisa do valor
para aplicar e verificar.

**Decisão.** `compute_plan_digest()` resume passos, achados e janela. O
helper `hydrate_config_steps(plan, findings, resolver)` re-resolve os achados
de configuração e preenche `config_key`, `config_value` e `to_version` nos
passos de aplicar **e** de verificar, recalculando o digest. Recusa plano que
já tenha aprovação.

**Alternativas rejeitadas.** (a) Alterar o planejador e gravar o valor direto
— mudaria o contrato da PARTE 2; (b) hidratar durante a execução — alteraria
o plano após aprovação.

**Consequências.** O fluxo de CLI hidrata antes de gravar; a trava por digest
continua íntegra.

## ADR-12 — Multi-tenant com escopo obrigatório

**Contexto.** Um banco por instalação com vários clientes exige isolamento
verificável.

**Decisão.** Toda operação de `Store` recebe `tenant_id`; `GovernanceService`
recusa tenant vazio; o planejador bloqueia plano com achados de tenants
diferentes (`tenant_multiplo`) e host de outro tenant (`tenant_divergente`).

**Alternativas rejeitadas.** (a) Um banco por tenant — operação pesada;
(b) filtro opcional — vazamento silencioso.

**Consequências.** Isolamento por construção; testes de isolamento cobrem
leitura cruzada.

## ADR-13 — RBAC de quatro papéis

**Contexto.** Operação, aprovação e leitura têm responsabilidades distintas.

**Decisão.** `viewer`, `operator`, `approver`, `admin`, com permissões
nomeadas (`plano.criar`, `plano.aprovar`, `plano.executar`, `plano.reverter`,
`plano.cancelar`, `mitigacao.criar`, `mitigacao.aprovar`, `catalogo.gerenciar`,
`host.gerenciar`, `auditoria.ler`). Negação gera `acesso.negado` na auditoria.

**Alternativas rejeitadas.** (a) Dois papéis (admin/usuário) — sem separação;
(b) ACL por objeto — complexidade sem ganho neste escopo.

**Consequências.** `governance.role_matrix()` publica a matriz para conferência.

## ADR-14 — Comparação de versão própria e normalizada

**Contexto.** Versões reais misturam `8.9p1`, `1.0.1f`, `2.4.49-beta1`,
`7.4.33-1ubuntu1`, época e `~`.

**Decisão.** `version_key()` normaliza em `(época, faixa pré-release, números,
revisão)`: letra de patch vira nível, `p`/`pl` vira nível, pré-release ordena
antes da final, `~` ordena antes, `+build` é ignorado, revisão de distro é
comparada à parte, zeros finais são descartados.

**Alternativas rejeitadas.** (a) Comparação lexicográfica — erra `2.4.9` vs
`2.4.10`; (b) pacote externo de versionamento — ADR-06.

**Consequências.** Cobre os esquemas usados no catálogo; esquemas exóticos
exigem ajuste (ver `07_LIMITACOES.md`).

## ADR-15 — Rollback somente do que foi executado

**Contexto.** Reverter host intocado pode desfazer mudança alheia à
remediação.

**Decisão.** `RollbackService` só considera passos `aplicar_correcao` com
status `concluido` ou `falhou`. Host sem passo nesses estados devolve
`ignorado` e nenhuma chamada ao agente. A reversão é por tipo: config →
`restaurar_config` com valor anterior; SO → `restaurar_snapshot` (ou reverter
pacote sem snapshot); pacote → `reverter_pacote` para `from_version`.

**Alternativas rejeitadas.** (a) Reverter o lote inteiro por snapshot global
— perde mudanças legítimas; (b) rollback sem auditoria — sem rastro.

**Consequências.** Rollback manual (`rollback_plan`) e automático (falha de
verificação) compartilham o mesmo caminho e gravam `rollback.executado`.