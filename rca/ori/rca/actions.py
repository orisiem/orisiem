"""Ações sugeridas e portão de aprovação humana. O motor NUNCA executa sozinho."""
from __future__ import annotations

import uuid
from datetime import datetime, timezone

from .models import iso
from .store import CaseStore

ACTION_CATALOG: dict[str, dict] = {
    "revoke_sessions": {"label": "Revogar sessões e tokens", "target_kind": "user", "impact": "alto", "reversible": True},
    "disable_user": {"label": "Bloquear conta de usuário", "target_kind": "user", "impact": "alto", "reversible": True},
    "isolate_host": {"label": "Isolar ativo da rede", "target_kind": "asset", "impact": "alto", "reversible": True},
    "block_ip": {"label": "Bloquear IP na borda", "target_kind": "ip", "impact": "médio", "reversible": True},
    "rollback_change": {"label": "Reverter mudança recente", "target_kind": "asset", "impact": "alto", "reversible": True},
    "collect_forensics": {"label": "Coletar forense do ativo", "target_kind": "asset", "impact": "baixo", "reversible": False},
}

RESERVED_APPROVERS = {"", "engine", "system", "auto", "rca", "bot", "ia", "automation"}


class ActionGate:
    """Registra intenção, exige aprovação nominal e só então libera execução (dry-run por padrão)."""

    def __init__(self, store: CaseStore) -> None:
        self.store = store

    # -- interno ---------------------------------------------------------
    @staticmethod
    def _find(actions: list[dict], proposal_id: str) -> dict:
        for a in actions:
            if a["id"] == proposal_id:
                return a
        raise KeyError(f"ação não encontrada: {proposal_id}")

    def _save(self, case_id: str, actions: list[dict]) -> None:
        self.store.save_actions(case_id, actions)

    # -- API -------------------------------------------------------------
    def propose(self, case_id: str, action: str, target: str, rationale: str,
                requested_by: str = "engine") -> dict:
        if action not in ACTION_CATALOG:
            raise ValueError(f"ação desconhecida: {action}")
        actions = self.store.load_actions(case_id)
        proposal = {
            "id": uuid.uuid4().hex[:12],
            "case_id": case_id,
            "action": action,
            "action_label": ACTION_CATALOG[action]["label"],
            "target": target,
            "rationale": rationale,
            "requested_by": requested_by,
            "status": "pending_approval",
            "created_at": iso(datetime.now(timezone.utc)),
            "approval": None,
            "execution": None,
        }
        actions.append(proposal)
        self._save(case_id, actions)
        self.store.append_audit(case_id, requested_by, "action.propose",
                                {"id": proposal["id"], "action": action, "target": target})
        return proposal

    def approve(self, case_id: str, proposal_id: str, approver: str, note: str = "") -> dict:
        if not approver or str(approver).strip().lower() in RESERVED_APPROVERS:
            raise PermissionError("aprovação exige identidade humana identificada")
        actions = self.store.load_actions(case_id)
        p = self._find(actions, proposal_id)
        if p["status"] != "pending_approval":
            raise ValueError(f"ação em estado {p['status']} não pode ser aprovada")
        p["status"] = "approved"
        p["approval"] = {"by": str(approver).strip(), "at": iso(datetime.now(timezone.utc)), "note": note}
        self._save(case_id, actions)
        self.store.append_audit(case_id, p["approval"]["by"], "action.approve",
                                {"id": proposal_id, "action": p["action"], "note": note})
        return p

    def reject(self, case_id: str, proposal_id: str, approver: str, note: str = "") -> dict:
        if not approver or str(approver).strip().lower() in RESERVED_APPROVERS:
            raise PermissionError("rejeição exige identidade humana identificada")
        actions = self.store.load_actions(case_id)
        p = self._find(actions, proposal_id)
        if p["status"] != "pending_approval":
            raise ValueError(f"ação em estado {p['status']} não pode ser rejeitada")
        p["status"] = "rejected"
        p["approval"] = {"by": str(approver).strip(), "at": iso(datetime.now(timezone.utc)), "note": note}
        self._save(case_id, actions)
        self.store.append_audit(case_id, p["approval"]["by"], "action.reject",
                                {"id": proposal_id, "action": p["action"], "note": note})
        return p

    def execute(self, case_id: str, proposal_id: str, executor: str = "analista",
                dry_run: bool = True) -> dict:
        actions = self.store.load_actions(case_id)
        p = self._find(actions, proposal_id)
        if p["status"] != "approved":
            raise PermissionError("ação não aprovada por humano — execução bloqueada")
        p["status"] = "executed_dry_run" if dry_run else "executed"
        p["execution"] = {
            "by": executor,
            "at": iso(datetime.now(timezone.utc)),
            "dry_run": dry_run,
            "note": "Registro de intenção. A execução real depende de conector homologado no ORI.",
        }
        self._save(case_id, actions)
        self.store.append_audit(case_id, executor, "action.execute",
                                {"id": proposal_id, "action": p["action"], "dry_run": dry_run})
        return p
