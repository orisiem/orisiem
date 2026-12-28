# ori_drp/assets.py
"""Cadastro de ativos protegidos (o que é 'oficial' por tenant)."""
from __future__ import annotations

from typing import Any

from .errors import DuplicateError, NotFoundError, ValidationError
from .models import AssetType, Criticality, ProtectedAsset, new_id, utcnow
from .store import Store


class AssetService:
    def __init__(self, store: Store) -> None:
        self.store = store

    # ---- tenants --------------------------------------------------------------
    def create_tenant(self, name: str, *, tenant_id: str | None = None, actor: str = "sistema") -> dict[str, Any]:
        if not name.strip():
            raise ValidationError("Nome do tenant é obrigatório.")
        tid = tenant_id or new_id("ten")
        if self.store.get("tenants", tid):
            raise DuplicateError(f"Tenant já existe: {tid}")
        self.store.insert("tenants", {"id": tid, "name": name.strip(), "created_at": utcnow()})
        self.store.audit(actor=actor, action="tenant.criado", entity="tenant", entity_id=tid,
                         tenant_id=tid, payload={"nome": name})
        self.store.commit()
        return self.store.require("tenants", tid, "tenant")

    def get_tenant(self, tenant_id: str) -> dict[str, Any]:
        return self.store.require("tenants", tenant_id, "tenant")

    # ---- ativos ---------------------------------------------------------------
    def register_asset(
        self,
        tenant_id: str,
        asset_type: AssetType,
        value: str,
        *,
        label: str | None = None,
        criticality: Criticality = Criticality.MEDIUM,
        notes: str | None = None,
        actor: str = "sistema",
    ) -> dict[str, Any]:
        self.get_tenant(tenant_id)
        if not value or not value.strip():
            raise ValidationError("Valor do ativo é obrigatório.")
        clean = value.strip().lower()
        dup = self.store.one(
            "SELECT id FROM protected_assets WHERE tenant_id = ? AND asset_type = ? AND value = ?",
            (tenant_id, asset_type.value, clean),
        )
        if dup:
            raise DuplicateError(f"Ativo já cadastrado: {asset_type.value} = {clean}")
        asset = ProtectedAsset(
            id=new_id("ativo"),
            tenant_id=tenant_id,
            asset_type=asset_type,
            value=clean,
            label=label,
            criticality=criticality,
            active=True,
            notes=notes,
            created_at=utcnow(),
        )
        self.store.insert("protected_assets", asset.to_row())
        self.store.audit(actor=actor, action="ativo.registrado", entity="protected_asset",
                         entity_id=asset.id, tenant_id=tenant_id,
                         payload={"tipo": asset_type.value, "valor": clean})
        self.store.commit()
        return self.store.require("protected_assets", asset.id, "ativo")

    def deactivate_asset(self, asset_id: str, *, actor: str) -> dict[str, Any]:
        asset = self.store.require("protected_assets", asset_id, "ativo")
        self.store.update("protected_assets", "id", asset_id, {"active": 0})
        self.store.audit(actor=actor, action="ativo.desativado", entity="protected_asset",
                         entity_id=asset_id, tenant_id=asset["tenant_id"])
        self.store.commit()
        return self.store.require("protected_assets", asset_id, "ativo")

    def list_assets(self, tenant_id: str, *, active_only: bool = True) -> list[dict[str, Any]]:
        sql = "SELECT * FROM protected_assets WHERE tenant_id = ?"
        if active_only:
            sql += " AND active = 1"
        sql += " ORDER BY asset_type, value"
        return self.store.query(sql, (tenant_id,))

    def get_asset(self, asset_id: str) -> dict[str, Any]:
        return self.store.require("protected_assets", asset_id, "ativo")

    def resolve_indicators(self, tenant_id: str, text: str | None) -> list[dict[str, Any]]:
        """Identifica ativos oficiais mencionados em um texto/indicador."""
        if not text:
            return []
        lowered = text.lower()
        hits = []
        for asset in self.list_assets(tenant_id):
            if asset["value"] and asset["value"] in lowered:
                hits.append(asset)
        return hits