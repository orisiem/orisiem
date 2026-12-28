# 05 — Uso e operação

Versão do documento: 1.0.0 — 2026-12-27

## 0. Convenções

- `--db` aponta o banco do remediador (padrão `ori_vulnfix.db`).
- Todo comando de operação exige `--tenant`, `--actor` e `--role`.
- Papéis: `viewer`, `operator`, `approver`, `admin`.
- Use atores distintos: `ops` (cria), `apr` (aprova), `exec` (executa).
- `plan-execute` é **dry-run por padrão**; `--real` exige aprovação válida.
- O catálogo e a inteligência padrão ficam em `data/fixdb/`.

    DB="--db ori.db"
    T="--tenant ten_A"

## 1. Fluxo feliz completo

### 1.1 Inicializar

    python3 -m ori_vulnfix $DB init

Saída: `banco inicializado em ori.db (versao 1.0.0)`

### 1.2 Cadastrar o ativo

    python3 -m ori_vulnfix $DB host-add $T --actor ops --role operator \
        --host 10.0.0.5 --asset-id AST-001 --criticality high \
        --exposure internet --group producao

Saída:

    {"grupo": "producao", "habilitado": true, "host": "10.0.0.5"}

### 1.3 Montar o plano

Lendo os achados do banco do scanner (somente leitura):

    python3 -m ori_vulnfix $DB plan-build $T --actor ops --role operator \
        --scanner-db ../ori_vulnscan/ori.db \
        --window-start 22:00 --window-end 05:00 --weekdays 0 1 2 3 4 --tz -03:00

Ou a partir de um arquivo de achados:

    python3 -m ori_vulnfix $DB plan-build $T --actor ops --role operator \
        --findings-file achados.json

Filtrando achados específicos (repetível):

    ... --finding fnd_1 --finding fnd_2

Saída (resumida):

    {"plan_id": "pln_ab12...", "status": "aguardando_aprovacao",
     "passos": 5, "bloqueios": [], "avisos": [], "mitigacoes": [],
     "grupos": {"10.0.0.5": "canario"}, "digest": "9f2c..."}

Status possíveis aqui: `aguardando_aprovacao` · `aguardando_janela` ·
`bloqueado` · `rascunho` (quando não há correção para nenhum achado).

### 1.4 Submeter

    python3 -m ori_vulnfix $DB plan-submit $T --actor ops --role operator \
        --plan pln_ab12

### 1.5 Aprovar (outro ator, papel approver)

    python3 -m ori_vulnfix $DB plan-approve $T --actor apr --role approver \
        --plan pln_ab12 --comment "janela confirmada com o cliente"

Saída:

    {"approval_id": "apr_...", "decision": "aprovado",
     "expira_em": "2026-12-30T12:00:00+00:00"}

Rejeição (motivo obrigatório, mínimo 10 caracteres):

    python3 -m ori_vulnfix $DB plan-reject $T --actor apr --role approver \
        --plan pln_ab12 --reason "janela conflita com o fechamento contabil"

### 1.6 Simular (dry-run, padrão)

    python3 -m ori_vulnfix $DB plan-execute $T --actor exec --role operator \
        --plan pln_ab12

Saída:

    {"execution_id": "exe_...", "modo": "simulacao", "status": "simulacao",
     "hosts": {"10.0.0.5": "concluido"}, "abortado": "", "rollbacks": []}

O agente não é chamado; o plano continua `aprovado`.

### 1.7 Executar de verdade

    python3 -m ori_vulnfix $DB plan-execute $T --actor exec --role operator \
        --plan pln_ab12 --real

Saída:

    {"execution_id": "exe_...", "modo": "real", "status": "concluida",
     "hosts": {"10.0.0.5": "concluido"}, "abortado": "", "rollbacks": []}

Ordem executada: `validar_alvo → snapshot → aplicar_correcao →
verificar_local → agendar_reteste`.

### 1.8 Re-teste

Agendar:

    python3 -m ori_vulnfix $DB retest-schedule $T --actor ops --role operator \
        --plan pln_ab12

Registrar o resultado do novo scan:

    python3 -m ori_vulnfix $DB retest-register $T --actor ops --role operator \
        --plan pln_ab12 --scan-id scan_987 \
        --scanner-db ../ori_vulnscan/ori.db

Ou por arquivo:

    ... --scan-id scan_987 --findings-file achados_novo_scan.json

Saída quando o achado sumiu:

    {"verification_id": "ver_...", "status": "confirmado",
     "scan_id": "scan_987", "confirmado": true,
     "resolvidos": ["fnd_1"], "reabertos": []}

Saída quando o achado continua:

    {"status": "reaberto", "confirmado": false,
     "resolvidos": [], "reabertos": ["fnd_1"]}

### 1.9 Relatório e auditoria

    python3 -m ori_vulnfix $DB report $T --actor view --role viewer --format md
    python3 -m ori_vulnfix $DB report $T --actor view --role viewer \
        --format json --out relatorio.json
    python3 -m ori_vulnfix $DB audit --verify

Saída do `audit --verify`:

    {"integridade": true, "registros": 37, "primeiro_invalido": 0}

## 2. Fluxo sem patch (mitigação)

Quando o resolver devolve `sem_patch_publicado`, o `plan-build` mostra o
achado em `mitigacoes` e o plano não recebe passos para ele.

Criar a mitigação:

    python3 -m ori_vulnfix $DB mitigation-create $T --actor ops --role operator \
        --finding fnd_leg --host 10.0.0.9 --tipo bloquear_porta \
        --description "Bloquear porta 23 no firewall do host" \
        --justification "Sem patch publicado; risco mitigado por restricao de rede" \
        --expires-days 30 --scanner-db ../ori_vulnscan/ori.db

Tipos: `desabilitar_servico` · `bloquear_porta` · `segmentar_rede` ·
`endurecer_config` · `monitoramento_reforcado` · `outro`.

Aprovar (outro ator):

    python3 -m ori_vulnfix $DB mitigation-approve $T --actor apr --role approver \
        --id mit_ab12 --accept-risk --comment "aceite formal do cliente" \
        --scanner-db ../ori_vulnscan/ori.db

Efeito: o achado recebe `mitigation_status = "mitigado"` e
`mitigation_deadline`; **não** vira `resolvido`.

Varredura de expiradas (rotina periódica):

    python3 -m ori_vulnfix $DB mitigation-expire-scan $T --actor apr \
        --role approver --scanner-db ../ori_vulnscan/ori.db

Efeito: mitigações vencidas passam a `expirada` e o achado volta a `aberto`.

Listar:

    python3 -m ori_vulnfix $DB mitigation-list $T --actor view --role viewer \
        --status aprovada

## 3. Fluxo de falha (rollback)

### 3.1 Falha detectada na execução

Se o passo falhar, o executor:

1. marca o host como `falhou`;
2. com `parar_em_falha=True`, trava o lote — hosts restantes ficam `pulado`
   e seus passos `ignorado`;
3. em modo real, chama o rollback automático do host (`revertido`);
4. grava `abortado` e audita `execucao.abortada`.

Saída típica:

    {"modo": "real", "status": "falhou",
     "hosts": {"10.0.0.1": "falhou", "10.0.0.2": "pulado",
               "10.0.0.3": "pulado"},
     "abortado": "falha no host 10.0.0.1: passo stp_... (aplicar_correcao)",
     "rollbacks": [{"host": "10.0.0.1", "status": "revertido"}]}

### 3.2 Rollback manual

    python3 -m ori_vulnfix $DB plan-rollback $T --actor ops --role operator \
        --plan pln_ab12 --reason "comportamento divergente em producao"

Só um host:

    ... --plan pln_ab12 --host 10.0.0.5 --reason "reverter host especifico"

Host não alterado devolve `ignorado` e o agente não é chamado.

## 4. Fluxo fora da janela

Se `plan-build` rodar fora da janela, o status é `aguardando_janela` e o
plano não executa. A saída informa `na_janela: false` e `proxima_janela`.
Ao entrar na janela, `plan-submit` e `plan-approve` funcionam normalmente; o
executor revalida a janela no momento da execução e recusa com
`fora da janela de manutencao` se o horário não estiver mais dentro.

## 5. Governança

Dashboard:

    python3 -m ori_vulnfix $DB gov-dashboard $T --actor view --role viewer \
        --scanner-db ../ori_vulnscan/ori.db --expiring-days 7

Mostra: planos por status, aprovações pendentes e expiradas, execuções com
falha, achados sem correção, mitigações por status, mitigações expirando e
expiradas, verificações e SLA por severidade.

Auditoria:

    python3 -m ori_vulnfix $DB audit --tenant ten_A --limit 50
    python3 -m ori_vulnfix $DB audit --verify

## 6. Erros comuns

| Mensagem | Causa | Correção |
|---|---|---|
| `erro: execucao recusada: plano em estado aguardando_aprovacao nao pode ser executado` | `--real` sem aprovação | `plan-submit` + `plan-approve` |
| `erro: execucao recusada: execucao recusada: aprovacao expirada` | passou de 72 h | nova aprovação |
| `erro: execucao recusada: plano alterado apos aprovacao (digest divergente)` | plano editado | `plan-submit` de novo |
| `erro: execucao recusada: separacao de funcoes: criador do plano nao executa` | mesmo ator | usar `exec` |
| `erro: separacao de funcoes: criador do plano nao aprova` | mesmo ator | usar `apr` |
| `erro: rejeicao exige motivo com pelo menos 10 caracteres` | motivo curto | detalhar |
| `erro: fora da janela de manutencao: execucao recusada` | horário | aguardar janela |
| `erro: nenhum achado selecionado para o plano` | filtro sem correspondência | conferir `--finding` |
| `erro: credencial invalida: arquivo de segredo legivel por grupo/outros (use chmod 600)` | permissão | `chmod 600` |
| `erro: tenant_id obrigatorio` | `--tenant` vazio | informar tenant |
| `erro: mitigacao exige justificativa (minimo 10 caracteres)` | justificativa curta | detalhar |
| `erro: mitigacao em estado aprovada nao pode ser aprovada` | dupla aprovação | — |
| `erro: re-teste exige plano executado (estado atual: aprovado)` | ordem errada | executar antes |

Códigos de saída: `0` sucesso; `1` falha de verificação de integridade
(`audit --verify`); `2` erro de comando/validação.

## 7. Rotina sugerida

    diário      mitigation-expire-scan + gov-dashboard
    semanal     plan-build (achados novos) → submit → approve → execute
    pós-janela  retest-schedule → (novo scan) → retest-register
    mensal      report --format md + audit --verify