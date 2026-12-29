"""Armazenamento em memória com escopo estrito por tenant (fail-closed)."""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Iterable, Optional


@dataclass
class Store:
    """Repositório único. Toda consulta de tenant é filtrada por tenant_id."""

    tenants: dict = field(default_factory=dict)
    usuarios: dict = field(default_factory=dict)
    convites: dict = field(default_factory=dict)
    sessoes: dict = field(default_factory=dict)        # token_hash -> Sessao
    grupos: dict = field(default_factory=dict)
    concessoes: dict = field(default_factory=dict)
    politicas: dict = field(default_factory=dict)
    campanhas: dict = field(default_factory=dict)
    itens_revisao: dict = field(default_factory=dict)
    breakglass: dict = field(default_factory=dict)
    chaves: dict = field(default_factory=dict)
    certificados: dict = field(default_factory=dict)
    eventos_sinteticos: dict = field(default_factory=dict)   # tenant_id -> canário
    auditoria: list = field(default_factory=list)

    # ------------------------------------------------------------------ #
    # Leituras escopadas
    # ------------------------------------------------------------------ #
    def _do_tenant(self, colecao: Iterable, tenant_id: Optional[str]) -> list:
        if not tenant_id:
            return []          # fail-closed: sem tenant -> nenhuma linha
        return [r for r in colecao if getattr(r, "tenant_id", None) == tenant_id]

    def usuarios_do_tenant(self, tenant_id: Optional[str]) -> list:
        return self._do_tenant(self.usuarios.values(), tenant_id)

    def grupos_do_tenant(self, tenant_id: Optional[str]) -> list:
        return self._do_tenant(self.grupos.values(), tenant_id)

    def concessoes_do_tenant(self, tenant_id: Optional[str]) -> list:
        return self._do_tenant(self.concessoes.values(), tenant_id)

    def politicas_do_tenant(self, tenant_id: Optional[str]) -> list:
        return self._do_tenant(self.politicas.values(), tenant_id)

    def campanhas_do_tenant(self, tenant_id: Optional[str]) -> list:
        return self._do_tenant(self.campanhas.values(), tenant_id)

    def itens_do_tenant(self, tenant_id: Optional[str]) -> list:
        return self._do_tenant(self.itens_revisao.values(), tenant_id)

    def breakglass_do_tenant(self, tenant_id: Optional[str]) -> list:
        return self._do_tenant(self.breakglass.values(), tenant_id)

    def sessoes_do_tenant(self, tenant_id: Optional[str]) -> list:
        return self._do_tenant(self.sessoes.values(), tenant_id)

    def consultar_sem_contexto(self, tabela: str) -> list:
        """Consulta sem tenant é sempre vazia — nunca devolve dado de ninguém."""
        return []