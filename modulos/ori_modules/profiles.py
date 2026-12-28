"""(d) Perfis de instalação prontos do ORI SIEM (metapackages puros).

Um perfil apenas declara uma lista de módulos. Ele nunca cria regras,
dependências ou conflitos: tudo é resolvido pelo resolvedor.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Tuple

from .errors import ProfileError
from .registry import REGISTRY

TODOS_OS_MODULOS: Tuple[str, ...] = tuple(sorted(REGISTRY))


@dataclass(frozen=True)
class Profile:
    id: str
    name: str
    description: str
    modules: Tuple[str, ...]

    def as_dict(self) -> dict:
        return {
            "id": self.id,
            "name": self.name,
            "description": self.description,
            "modules": list(self.modules),
        }


PROFILES: Dict[str, Profile] = {
    "essencial": Profile(
        id="essencial",
        name="Essencial",
        description="Base operacional mínima: ingestão, dados, IAM, detecção, console e agente.",
        modules=(
            "nucleo", "iam-multitenant", "camadas-dados",
            "regras-deteccao", "console-dashboards", "agente-ori",
        ),
    ),
    "soc-completo": Profile(
        id="soc-completo",
        name="SOC Completo",
        description="Essencial + CTI, feeds, RCA, busca ORIQL, risco, relatórios, observabilidade e exportação.",
        modules=(
            "nucleo", "iam-multitenant", "camadas-dados",
            "regras-deteccao", "console-dashboards", "agente-ori",
            "cti", "feeds-cti", "rca", "risco-entidade",
            "discover-oriql", "relatorios", "observabilidade", "exportacao",
        ),
    ),
    "completo": Profile(
        id="completo",
        name="Enterprise / Completo",
        description="Todos os módulos do catálogo ORI SIEM, incluindo resposta, nuvem e integrações.",
        modules=TODOS_OS_MODULOS,
    ),
    "forense": Profile(
        id="forense",
        name="Forense (DFIR)",
        description="Investigação e resposta a incidentes: DFIR, busca ORIQL, detecção e exportação de evidências.",
        modules=(
            "nucleo", "iam-multitenant", "camadas-dados",
            "regras-deteccao", "dfir", "discover-oriql",
            "agente-ori", "exportacao", "relatorios",
        ),
    ),
    "vulnerabilidades": Profile(
        id="vulnerabilidades",
        name="Vulnerabilidades",
        description="Gestão de vulnerabilidades: scanner, remediação, descoberta/deploy e observabilidade.",
        modules=(
            "nucleo", "iam-multitenant", "camadas-dados",
            "agente-ori", "vuln-scanner", "vuln-fix",
            "descoberta-deploy", "observabilidade",
        ),
    ),
}


def list_profiles() -> List[Profile]:
    return list(PROFILES.values())


def get_profile(profile_id: str) -> Profile:
    chave = str(profile_id or "").strip().lower()
    if chave not in PROFILES:
        raise ProfileError(
            f"perfil desconhecido: {profile_id!r} "
            f"(disponíveis: {', '.join(sorted(PROFILES))})"
        )
    return PROFILES[chave]