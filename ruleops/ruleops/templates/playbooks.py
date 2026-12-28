"""Modelos originais de playbook de resposta por categoria de regra.

Cada etapa carrega modo de execucao. Acoes destrutivas nascem com
approval_required=True e mode=dry_run.
"""


def _step(sid, title, action, approval=False):
    return {
        "id": sid,
        "title": title,
        "action": action,
        "mode": "dry_run" if approval else "read_only",
        "approval_required": bool(approval),
    }


TEMPLATES = {
    "brute_force": {
        "triage": [
            _step("t1", "Confirmar volume de falhas", "contar falhas de autenticacao por usuario na janela da regra"),
            _step("t2", "Verificar sucesso apos falhas", "procurar autenticacao bem-sucedida da mesma origem"),
            _step("t3", "Enriquecer origem", "consultar reputacao e ASN do IP de origem"),
        ],
        "containment": [
            _step("c1", "Bloquear origem na borda", "aplicar bloqueio temporario do IP de origem", approval=True),
            _step("c2", "Limitar taxa de autenticacao", "aplicar throttle de autenticacao para a origem", approval=True),
            _step("c3", "Avisar dono da conta alvo", "notificar o responsavel pela identidade afetada"),
        ],
        "eradication": [
            _step("e1", "Revogar sessoes da identidade", "encerrar sessoes ativas do usuario alvo", approval=True),
            _step("e2", "Rotacionar credencial", "solicitar troca de senha e revisar chaves do usuario", approval=True),
        ],
        "recovery": [
            _step("r1", "Liberar acesso apos validacao", "remover throttle e confirmar login legitimo"),
            _step("r2", "Vigiar reincidencia", "acompanhar a origem por 24 horas"),
        ],
        "enrichment": [
            {"source": "cti.offline", "target": "src_ip", "purpose": "reputacao e ASN da origem"},
            {"source": "entity.risk", "target": "user", "purpose": "risco da identidade alvo"},
            {"source": "asset.history", "target": "user", "purpose": "historico de falhas e sucessos"},
        ],
        "closure": [
            "origem bloqueada ou justificada como legitima",
            "identidade alvo confirmada com o dono",
            "evidencias de autenticacao anexadas ao caso",
        ],
    },
    "malware": {
        "triage": [
            _step("t1", "Reputar binario", "consultar hash e assinatura do processo"),
            _step("t2", "Mapear cadeia de processos", "listar processo pai, filhos e linha de comando"),
            _step("t3", "Verificar persistencia", "procurar mecanismos de inicio automatico"),
        ],
        "containment": [
            _step("c1", "Isolar host da rede", "isolamento de rede do host com captura previa", approval=True),
            _step("c2", "Bloquear indicador", "bloquear hash e destino no controle de saida", approval=True),
            _step("c3", "Encerrar processo", "encerrar processo suspeito apos coleta de memoria", approval=True),
        ],
        "eradication": [
            _step("e1", "Remover persistencia", "remover entradas de inicio e servicos criados", approval=True),
            _step("e2", "Restaurar imagem", "restaurar host a partir de imagem confiavel", approval=True),
        ],
        "recovery": [
            _step("r1", "Revalidar host", "varredura completa antes de reconectar"),
            _step("r2", "Reconectar com vigilancia", "devolver host a rede com monitoracao reforcada"),
        ],
        "enrichment": [
            {"source": "cti.offline", "target": "hash", "purpose": "reputacao do binario"},
            {"source": "asset.inventory", "target": "host", "purpose": "criticidade e dono do ativo"},
            {"source": "entity.risk", "target": "user", "purpose": "historico do usuario logado no host"},
        ],
        "closure": [
            "indicadores bloqueados e documentados",
            "host restaurado e validado",
            "cadeia de processos anexada como evidencia",
        ],
    },
    "exfiltration": {
        "triage": [
            _step("t1", "Medir volume por destino", "agregar bytes de saida por destino e por host"),
            _step("t2", "Identificar dados envolvidos", "classificar conteudo enviado quando houver registro"),
            _step("t3", "Checar janela e identidade", "confirmar usuario, horario e contexto do envio"),
        ],
        "containment": [
            _step("c1", "Cortar destino externo", "bloquear destino no proxy e na saida", approval=True),
            _step("c2", "Revogar token da sessao", "invalidar token usado no envio", approval=True),
            _step("c3", "Pausar sincronizacoes do host", "suspender rotinas de sincronizacao do host"),
        ],
        "eradication": [
            _step("e1", "Remover canal de saida", "remover configuracao de envio identificada", approval=True),
            _step("e2", "Rotacionar credenciais", "rotacionar credenciais expostas no canal", approval=True),
        ],
        "recovery": [
            _step("r1", "Avaliar exposicao", "registrar decisao sobre notificacao e obrigacoes"),
            _step("r2", "Restabelecer com limite", "liberar fluxo com teto temporario de volume"),
        ],
        "enrichment": [
            {"source": "cti.offline", "target": "dst_ip", "purpose": "reputacao do destino"},
            {"source": "asset.history", "target": "host", "purpose": "linha de base de volume do ativo"},
            {"source": "entity.risk", "target": "user", "purpose": "contexto da identidade autenticada"},
        ],
        "closure": [
            "destino bloqueado ou justificado",
            "dados envolvidos classificados",
            "evidencias de fluxo anexadas ao caso",
        ],
    },
    "scan": {
        "triage": [
            _step("t1", "Dimensionar a varredura", "contar portas e alvos distintos por origem"),
            _step("t2", "Validar autorizacao", "comparar origem com inventario de scanners autorizados"),
            _step("t3", "Verificar sequencia", "procurar exploracao apos a varredura"),
        ],
        "containment": [
            _step("c1", "Bloquear origem", "bloqueio temporario da origem na borda", approval=True),
            _step("c2", "Limitar taxa na borda", "aplicar limite de taxa para a origem", approval=True),
        ],
        "eradication": [
            _step("e1", "Isolar ativo interno", "isolar ativo interno que originou a varredura", approval=True),
        ],
        "recovery": [
            _step("r1", "Remover bloqueio", "remover bloqueio apos validacao da origem"),
        ],
        "enrichment": [
            {"source": "cti.offline", "target": "src_ip", "purpose": "reputacao da origem"},
            {"source": "asset.inventory", "target": "src_ip", "purpose": "se a origem e ativo interno conhecido"},
        ],
        "closure": [
            "origem classificada como autorizada ou bloqueada",
            "janela de manutencao conferida",
        ],
    },
    "privilege": {
        "triage": [
            _step("t1", "Identificar ator e alvo", "listar quem alterou privilegio e quem recebeu"),
            _step("t2", "Conferir aprovacao", "verificar chamado e aprovador da mudanca"),
            _step("t3", "Comparar politica", "comparar papel atribuido com a politica vigente"),
        ],
        "containment": [
            _step("c1", "Congelar mudanca", "congelar a atribuicao de privilegio", approval=True),
            _step("c2", "Suspender sessoes do ator", "suspender sessoes do ator suspeito", approval=True),
        ],
        "eradication": [
            _step("e1", "Reverter atribuicao", "reverter papel atribuido fora do padrao", approval=True),
        ],
        "recovery": [
            _step("r1", "Reauditar identidades", "revisar privilegios do alvo e do ator"),
        ],
        "enrichment": [
            {"source": "entity.risk", "target": "user", "purpose": "risco do ator e do alvo"},
            {"source": "asset.history", "target": "user", "purpose": "mudancas recentes de privilegio"},
        ],
        "closure": [
            "mudanca justificada por chamado ou revertida",
            "evidencias de atribuicao anexadas",
        ],
    },
    "cloud": {
        "triage": [
            _step("t1", "Identificar acao no plano de controle", "listar API, recurso, regiao e identidade"),
            _step("t2", "Verificar origem", "conferir IP de origem e agente chamador"),
            _step("t3", "Comparar baseline", "comparar com a linha de base da conta"),
        ],
        "containment": [
            _step("c1", "Desativar credencial criada", "desativar chave ou credencial de longa duracao", approval=True),
            _step("c2", "Desanexar politica", "desanexar politica criada fora do padrao", approval=True),
        ],
        "eradication": [
            _step("e1", "Revogar credenciais", "revogar credenciais emitidas no evento", approval=True),
            _step("e2", "Remover papel de confianca", "remover relacao de confianca criada", approval=True),
        ],
        "recovery": [
            _step("r1", "Validar baseline", "revalidar a conta contra a linha de base"),
        ],
        "enrichment": [
            {"source": "cti.offline", "target": "src_ip", "purpose": "origem da chamada"},
            {"source": "entity.risk", "target": "identity", "purpose": "risco da identidade de nuvem"},
        ],
        "closure": [
            "credencial criada removida ou justificada",
            "baseline da conta revalidada",
        ],
    },
    "network": {
        "triage": [
            _step("t1", "Caracterizar fluxo", "medir sessoes, intervalo medio e porta de destino"),
            _step("t2", "Verificar reputacao do destino", "consultar reputacao e idade do dominio"),
            _step("t3", "Correlacionar DNS", "listar consultas DNS associadas ao host"),
        ],
        "containment": [
            _step("c1", "Bloquear destino", "bloquear destino no firewall com registro da regra", approval=True),
            _step("c2", "Isolar segmento", "isolar o segmento de rede do host", approval=True),
        ],
        "eradication": [
            _step("e1", "Encerrar tunel", "encerrar tunel ou redirecionamento identificado", approval=True),
        ],
        "recovery": [
            _step("r1", "Monitorar reincidencia", "acompanhar o destino por 48 horas"),
        ],
        "enrichment": [
            {"source": "cti.offline", "target": "dst_ip", "purpose": "reputacao e idade do destino"},
            {"source": "asset.inventory", "target": "host", "purpose": "papel do ativo na rede"},
        ],
        "closure": [
            "destino bloqueado ou justificado",
            "evidencias de fluxo e DNS anexadas",
        ],
    },
    "identity": {
        "triage": [
            _step("t1", "Montar linha do tempo", "listar eventos de identidade recentes do usuario"),
            _step("t2", "Verificar fator forte", "conferir metodos de MFA e alteracoes recentes"),
            _step("t3", "Comparar contexto", "comparar dispositivo, rede e geografia com o habitual"),
        ],
        "containment": [
            _step("c1", "Revogar sessoes", "revogar sessoes e tokens ativos", approval=True),
            _step("c2", "Reforcar fator", "reforcar exigencia de MFA para a identidade", approval=True),
        ],
        "eradication": [
            _step("e1", "Redefinir credencial", "redefinir credencial com verificacao de identidade", approval=True),
        ],
        "recovery": [
            _step("r1", "Reativar com vigilancia", "reativar acesso com acompanhamento por 72 horas"),
        ],
        "enrichment": [
            {"source": "cti.offline", "target": "src_ip", "purpose": "origem do acesso"},
            {"source": "entity.risk", "target": "user", "purpose": "risco acumulado da identidade"},
        ],
        "closure": [
            "sessoes revogadas e credencial validada com o usuario",
            "evidencias de identidade anexadas",
        ],
    },
    "generic": {
        "triage": [
            _step("t1", "Validar evento", "conferir evento bruto e janela temporal"),
            _step("t2", "Correlacionar contexto", "buscar eventos relacionados por entidade"),
            _step("t3", "Classificar", "classificar como verdadeiro positivo ou falso positivo"),
        ],
        "containment": [
            _step("c1", "Contencao reversivel", "aplicar contencao minima reversivel ao ativo", approval=True),
        ],
        "eradication": [
            _step("e1", "Remover causa", "remover a causa identificada apos aprovacao", approval=True),
        ],
        "recovery": [
            _step("r1", "Revalidar", "revalidar o ativo e os acessos envolvidos"),
        ],
        "enrichment": [
            {"source": "cti.offline", "target": "entity", "purpose": "contexto externo do indicador"},
            {"source": "asset.history", "target": "entity", "purpose": "historico do ativo ou usuario"},
        ],
        "closure": [
            "evento justificado ou tratado",
            "evidencias anexadas ao caso",
        ],
    },
}