"""(a) Manifesto declarativo por módulo do ORI SIEM.

Regras de validação (qualquer violação levanta ManifestError):
- id: minúsculas, dígitos e hífen; 1 a 41 caracteres; inicia com letra ou dígito.
- nome e descrição não vazios.
- versão semântica X.Y.Z.
- categoria e tipo (core/opcional) dentro dos conjuntos permitidos.
- tamanho estimado em disco >= 0.
- requires / optional_requires / conflicts sem duplicatas e sem auto-referência.
- requires não pode se sobrepor a optional_requires nem a conflicts.
"""
from __future__ import annotations

import re
from dataclasses import dataclass

from .errors import ManifestError

MODULE_ID_RE = re.compile(r"^[a-z0-9][a-z0-9-]{0,40}$")
VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")

CATEGORIES = (
    "core",
    "dados",
    "deteccao",
    "inteligencia",
    "resposta",
    "operacao",
    "interface",
    "integracoes",
)
CATEGORY_ORDER = {nome: indice for indice, nome in enumerate(CATEGORIES)}
TIERS = ("core", "opcional")


@dataclass(frozen=True)
class ModuleManifest:
    """Manifesto imutável de um módulo do ORI SIEM."""

    id: str
    name: str
    description: str
    version: str
    category: str
    requires: tuple = ()
    optional_requires: tuple = ()
    conflicts: tuple = ()
    size_mb: float = 0.0
    tier: str = "opcional"
    tags: tuple = ()

    def __post_init__(self):
        # normaliza para tuplas imutáveis (dataclass congelado)
        for campo in ("requires", "optional_requires", "conflicts", "tags"):
            object.__setattr__(self, campo, tuple(getattr(self, campo)))
        object.__setattr__(self, "size_mb", float(self.size_mb))
        self._validar()

    # ------------------------------------------------------------------ #
    def _validar(self) -> None:
        if not MODULE_ID_RE.match(self.id or ""):
            raise ManifestError(
                f"id inválido: {self.id!r} (use minúsculas, dígitos e hífen, 1-41 caracteres)"
            )
        if not str(self.name).strip():
            raise ManifestError(f"'{self.id}': nome obrigatório")
        if not str(self.description).strip():
            raise ManifestError(f"'{self.id}': descrição obrigatória")
        if not VERSION_RE.match(self.version or ""):
            raise ManifestError(
                f"'{self.id}': versão inválida {self.version!r} (esperado X.Y.Z)"
            )
        if self.category not in CATEGORIES:
            raise ManifestError(
                f"'{self.id}': categoria inválida {self.category!r} "
                f"(válidas: {', '.join(CATEGORIES)})"
            )
        if self.tier not in TIERS:
            raise ManifestError(
                f"'{self.id}': tipo inválido {self.tier!r} (válidos: {', '.join(TIERS)})"
            )
        if self.size_mb < 0:
            raise ManifestError(f"'{self.id}': tamanho estimado não pode ser negativo")
        for campo in ("requires", "optional_requires", "conflicts"):
            valores = getattr(self, campo)
            if len(set(valores)) != len(valores):
                raise ManifestError(f"'{self.id}': '{campo}' contém duplicatas")
            if self.id in valores:
                raise ManifestError(
                    f"'{self.id}': '{campo}' não pode referenciar o próprio módulo"
                )
        sobreposicao_opt = set(self.requires) & set(self.optional_requires)
        if sobreposicao_opt:
            raise ManifestError(
                f"'{self.id}': módulos em 'requires' e 'optional_requires' ao mesmo tempo: "
                f"{', '.join(sorted(sobreposicao_opt))}"
            )
        sobreposicao_conf = set(self.requires) & set(self.conflicts)
        if sobreposicao_conf:
            raise ManifestError(
                f"'{self.id}': módulo não pode ser dependência e conflito ao mesmo tempo: "
                f"{', '.join(sorted(sobreposicao_conf))}"
            )

    # ------------------------------------------------------------------ #
    @property
    def is_core(self) -> bool:
        return self.tier == "core"

    def to_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "version": self.version,
            "category": self.category,
            "requires": list(self.requires),
            "optional_requires": list(self.optional_requires),
            "conflicts": list(self.conflicts),
            "size_mb": self.size_mb,
            "tier": self.tier,
            "tags": list(self.tags),
        }

    @classmethod
    def from_dict(cls, data: dict) -> "ModuleManifest":
        if not isinstance(data, dict):
            raise ManifestError("manifesto deve ser um objeto (dict)")
        obrigatorios = ("id", "name", "description", "version", "category")
        faltando = [c for c in obrigatorios if c not in data]
        if faltando:
            raise ManifestError(f"manifesto sem campo(s) obrigatório(s): {', '.join(faltando)}")
        return cls(
            id=str(data["id"]),
            name=str(data["name"]),
            description=str(data["description"]),
            version=str(data["version"]),
            category=str(data["category"]),
            requires=tuple(data.get("requires") or ()),
            optional_requires=tuple(data.get("optional_requires") or ()),
            conflicts=tuple(data.get("conflicts") or ()),
            size_mb=float(data.get("size_mb", 0.0)),
            tier=str(data.get("tier", "opcional")),
            tags=tuple(data.get("tags") or ()),
        )