"""Playbooks recomendados. Passos 'conter' sempre exigem aprovação humana."""
from __future__ import annotations

PLAYBOOKS: dict[str, dict] = {
    "PB-01": {
        "id": "PB-01",
        "name": "Contenção de credencial comprometida",
        "owner": "SOC Nível 2",
        "steps": [
            {"order": 1, "title": "Confirmar com o usuário os acessos do período", "kind": "verificar", "action": None, "approval_required": False},
            {"order": 2, "title": "Listar sessões e tokens ativos no IdP", "kind": "verificar", "action": None, "approval_required": False},
            {"order": 3, "title": "Revogar sessões e tokens do usuário", "kind": "conter", "action": "revoke_sessions", "approval_required": True},
            {"order": 4, "title": "Bloquear temporariamente o usuário", "kind": "conter", "action": "disable_user", "approval_required": True},
            {"order": 5, "title": "Registrar evidências e encerrar o caso", "kind": "encerrar", "action": None, "approval_required": False},
        ],
    },
    "PB-02": {
        "id": "PB-02",
        "name": "Contenção de serviço explorado",
        "owner": "SOC Nível 2",
        "steps": [
            {"order": 1, "title": "Confirmar exposição e versão do serviço", "kind": "verificar", "action": None, "approval_required": False},
            {"order": 2, "title": "Bloquear o IP de origem na borda", "kind": "conter", "action": "block_ip", "approval_required": True},
            {"order": 3, "title": "Isolar o ativo afetado", "kind": "conter", "action": "isolate_host", "approval_required": True},
            {"order": 4, "title": "Aplicar patch e validar", "kind": "corrigir", "action": "rollback_change", "approval_required": True},
        ],
    },
    "PB-03": {
        "id": "PB-03",
        "name": "Resposta a execução maliciosa em endpoint",
        "owner": "SOC Nível 2",
        "steps": [
            {"order": 1, "title": "Coletar árvore de processos e linha de comando", "kind": "verificar", "action": None, "approval_required": False},
            {"order": 2, "title": "Coletar forense do ativo", "kind": "verificar", "action": "collect_forensics", "approval_required": True},
            {"order": 3, "title": "Isolar o ativo da rede", "kind": "conter", "action": "isolate_host", "approval_required": True},
            {"order": 4, "title": "Bloquear indicadores em CTI", "kind": "conter", "action": "block_ip", "approval_required": True},
        ],
    },
    "PB-04": {
        "id": "PB-04",
        "name": "Contenção de movimento lateral",
        "owner": "SOC Nível 3",
        "steps": [
            {"order": 1, "title": "Listar destinos autenticados a partir do ativo", "kind": "verificar", "action": None, "approval_required": False},
            {"order": 2, "title": "Revogar sessões administrativas ativas", "kind": "conter", "action": "revoke_sessions", "approval_required": True},
            {"order": 3, "title": "Isolar o ativo de origem", "kind": "conter", "action": "isolate_host", "approval_required": True},
        ],
    },
    "PB-05": {
        "id": "PB-05",
        "name": "Contenção de exfiltração de dados",
        "owner": "DPO + SOC Nível 3",
        "steps": [
            {"order": 1, "title": "Quantificar dados acessados e classificá-los", "kind": "verificar", "action": None, "approval_required": False},
            {"order": 2, "title": "Bloquear destino de saída", "kind": "conter", "action": "block_ip", "approval_required": True},
            {"order": 3, "title": "Revogar credenciais do usuário envolvido", "kind": "conter", "action": "revoke_sessions", "approval_required": True},
            {"order": 4, "title": "Acionar avaliação de notificação (LGPD)", "kind": "encerrar", "action": None, "approval_required": False},
        ],
    },
    "PB-06": {
        "id": "PB-06",
        "name": "Reversão de mudança/configuração",
        "owner": "Mudanças + SOC",
        "steps": [
            {"order": 1, "title": "Confirmar aprovador e escopo da mudança", "kind": "verificar", "action": None, "approval_required": False},
            {"order": 2, "title": "Reverter a mudança para a última versão válida", "kind": "corrigir", "action": "rollback_change", "approval_required": True},
            {"order": 3, "title": "Revalidar o ativo após rollback", "kind": "verificar", "action": None, "approval_required": False},
        ],
    },
    "PB-07": {
        "id": "PB-07",
        "name": "Mitigação de falha de disponibilidade",
        "owner": "SRE + SOC",
        "steps": [
            {"order": 1, "title": "Confirmar sintoma em ativos dependentes", "kind": "verificar", "action": None, "approval_required": False},
            {"order": 2, "title": "Reverter deploy recente", "kind": "corrigir", "action": "rollback_change", "approval_required": True},
            {"order": 3, "title": "Registrar post-mortem no caso", "kind": "encerrar", "action": None, "approval_required": False},
        ],
    },
}
