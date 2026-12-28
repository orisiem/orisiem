# ori_drp/catalog.py
"""Catálogo de canais oficiais de takedown e política de SLA.

Sem nomes de fabricantes/plataformas: cada entrada descreve o PAPEL do canal
(registrador, hospedagem, rede social etc.). O contato concreto da entidade
é preenchido pelo operador ao configurar o canal do tenant/plataforma.
"""
from __future__ import annotations

from typing import Any

from .errors import DuplicateError, NotFoundError, ValidationError
from .models import Channel, ChannelKind, FindingType, PlatformType, new_id
from .store import Store

# Canal base -> parâmetros. `contact` é um marcador de "onde obter o contato
# oficial" (RDAP, formulário público da plataforma etc.), nunca um endereço
# inventado.
BASE_CHANNELS: tuple[dict[str, Any], ...] = (
    {
        "platform_type": PlatformType.REGISTRAR,
        "platform_name": "Abuso do registrador do domínio",
        "channel_kind": ChannelKind.EMAIL,
        "contact": "obter: contato de abuso do registrador via consulta RDAP do domínio",
        "policy_basis": "Obrigação de mitigação de DNS Abuse do registrador (contrato de acreditação, gTLD)",
        "sla_first_response_hours": 24,
        "sla_resolution_hours": 72,
        "escalation_path": "Registro do TLD → conformidade do órgão regulador de nomes",
    },
    {
        "platform_type": PlatformType.REGISTRY,
        "platform_name": "Registro do TLD (escalonamento)",
        "channel_kind": ChannelKind.FORM,
        "contact": "obter: formulário público de abuso do registro do TLD",
        "policy_basis": "Política de DNS Abuse do registro; usado só após o registrador não agir",
        "sla_first_response_hours": 48,
        "sla_resolution_hours": 120,
        "escalation_path": "Conformidade contratual do órgão coordenador",
    },
    {
        "platform_type": PlatformType.HOSTING,
        "platform_name": "Abuso do provedor de hospedagem",
        "channel_kind": ChannelKind.EMAIL,
        "contact": "obter: contato de abuso do dono do bloco IP via RDAP do RIR",
        "policy_basis": "Termos de uso do provedor (phishing, fraude, malware, conteúdo ilegal)",
        "sla_first_response_hours": 24,
        "sla_resolution_hours": 72,
        "escalation_path": "CDN/proxy reverso → registrador",
    },
    {
        "platform_type": PlatformType.CDN,
        "platform_name": "Abuso de CDN/proxy reverso",
        "channel_kind": ChannelKind.FORM,
        "contact": "obter: formulário público de abuso da CDN",
        "policy_basis": "Política de abuso da CDN (encaminha ao host de origem)",
        "sla_first_response_hours": 48,
        "sla_resolution_hours": 120,
        "escalation_path": "Host de origem identificado pela própria CDN",
    },
    {
        "platform_type": PlatformType.SOCIAL_NETWORK,
        "platform_name": "Denúncia de impersonação da rede social",
        "channel_kind": ChannelKind.FORM,
        "contact": "obter: formulário oficial de denúncia de impersonação da plataforma",
        "policy_basis": "Política de impersonação/identidade da plataforma",
        "sla_first_response_hours": 48,
        "sla_resolution_hours": 168,
        "escalation_path": "Canal de parceiro/trust & safety, se houver",
    },
    {
        "platform_type": PlatformType.APP_STORE,
        "platform_name": "Denúncia na loja de aplicativos",
        "channel_kind": ChannelKind.FORM,
        "contact": "obter: formulário de denúncia de propriedade intelectual da loja",
        "policy_basis": "Política de publicação e propriedade intelectual da loja",
        "sla_first_response_hours": 48,
        "sla_resolution_hours": 168,
        "escalation_path": "Canal de propriedade intelectual da loja",
    },
    {
        "platform_type": PlatformType.SEARCH_ENGINE,
        "platform_name": "Remoção em buscador",
        "channel_kind": ChannelKind.FORM,
        "contact": "obter: formulário de remoção de conteúdo do buscador",
        "policy_basis": "Política de conteúdo do buscador (não remove o site; reduz alcance)",
        "sla_first_response_hours": 72,
        "sla_resolution_hours": 240,
        "escalation_path": "—",
    },
    {
        "platform_type": PlatformType.BLOCKLIST,
        "platform_name": "Lista de bloqueso/aviso de navegador",
        "channel_kind": ChannelKind.FORM,
        "contact": "obter: formulário de reporte de site inseguro da lista de bloqueio",
        "policy_basis": "Programa de proteção contra phishing/malware da lista",
        "sla_first_response_hours": 12,
        "sla_resolution_hours": 48,
        "escalation_path": "—",
        "notes": "Ação rápida de proteção; não remove o site.",
    },
    {
        "platform_type": PlatformType.DISPUTE_PROVIDER,
        "platform_name": "Provedor de disputa de domínio (UDRP/URS)",
        "channel_kind": ChannelKind.PORTAL,
        "contact": "obter: portal de reclamação do provedor de disputa",
        "policy_basis": "Política Uniforme de Resolução de Disputas de Domínio",
        "sla_first_response_hours": 240,
        "sla_resolution_hours": 1440,
        "escalation_path": "—",
        "notes": "Via administrativa, com custo; remédio limitado a transferência/cancelamento.",
    },
    {
        "platform_type": PlatformType.CERT,
        "platform_name": "CERT/CSIRT de referência",
        "channel_kind": ChannelKind.EMAIL,
        "contact": "obter: contato público do CERT/CSIRT competente",
        "policy_basis": "Coordenação de resposta a incidente",
        "sla_first_response_hours": 72,
        "sla_resolution_hours": 240,
        "escalation_path": "—",
    },
    {
        "platform_type": PlatformType.LAW_ENFORCEMENT,
        "platform_name": "Autoridade policial competente",
        "channel_kind": ChannelKind.PORTAL,
        "contact": "obter: canal oficial da autoridade competente",
        "policy_basis": "Notícia-crime / representação",
        "sla_first_response_hours": 240,
        "sla_resolution_hours": 2880,
        "escalation_path": "—",
        "notes": "Fora do fluxo automático; exige dossiê preservado e validação jurídica.",
    },
)

# Preferência de canal por tipo de achado (ordem = prioridade operacional).
CHANNEL_PREFERENCE: dict[FindingType, tuple[PlatformType, ...]] = {
    FindingType.PHISHING_SITE: (
        PlatformType.BLOCKLIST,
        PlatformType.HOSTING,
        PlatformType.REGISTRAR,
        PlatformType.CDN,
    ),
    FindingType.SIMILAR_DOMAIN: (
        PlatformType.REGISTRAR,
        PlatformType.DISPUTE_PROVIDER,
    ),
    FindingType.FAKE_PROFILE: (PlatformType.SOCIAL_NETWORK,),
    FindingType.FAKE_APP: (PlatformType.APP_STORE,),
    FindingType.MALICIOUS_AD: (PlatformType.SEARCH_ENGINE, PlatformType.SOCIAL_NETWORK),
    FindingType.BRAND_MISUSE: (
        PlatformType.SOCIAL_NETWORK,
        PlatformType.HOSTING,
        PlatformType.SEARCH_ENGINE,
    ),
    FindingType.CREDENTIAL_LEAK: (PlatformType.HOSTING, PlatformType.BLOCKLIST),
    FindingType.DARK_WEB_MENTION: (PlatformType.LAW_ENFORCEMENT,),
}


class ChannelCatalog:
    """Gerencia o catálogo de canais oficiais (por tenant, com base genérica)."""

    def __init__(self, store: Store) -> None:
        self.store = store

    def seed_base(self, actor: str = "sistema") -> int:
        """Insere o catálogo base se ainda não existir. Retorna quantos criou."""
        created = 0
        for spec in BASE_CHANNELS:
            existing = self.store.one(
                "SELECT id FROM channels WHERE platform_type = ? AND platform_name = ? AND tenant_id IS NULL"
                if False
                else "SELECT id FROM channels WHERE platform_type = ? AND platform_name = ?",
                (spec["platform_type"].value, spec["platform_name"]),
            )
            if existing:
                continue
            channel = Channel(id=new_id("canal"), **spec)
            self.store.insert("channels", channel.to_row())
            created += 1
        if created:
            self.store.commit()
            self.store.audit(
                actor=actor,
                action="catalogo.channels_seed",
                entity="channel",
                payload={"criados": created},
            )
            self.store.commit()
        return created

    def add_channel(
        self,
        platform_type: PlatformType,
        platform_name: str,
        channel_kind: ChannelKind,
        contact: str,
        *,
        policy_basis: str | None = None,
        sla_first_response_hours: int = 24,
        sla_resolution_hours: int = 72,
        escalation_path: str | None = None,
        official: bool = True,
        notes: str | None = None,
        actor: str = "sistema",
    ) -> dict[str, Any]:
        if not contact.strip():
            raise ValidationError("Contato oficial do canal é obrigatório.")
        dup = self.store.one(
            "SELECT id FROM channels WHERE platform_type = ? AND platform_name = ?",
            (platform_type.value, platform_name),
        )
        if dup:
            raise DuplicateError(f"Canal já cadastrado: {platform_name}")
        channel = Channel(
            id=new_id("canal"),
            platform_type=platform_type,
            platform_name=platform_name,
            channel_kind=channel_kind,
            contact=contact,
            policy_basis=policy_basis,
            sla_first_response_hours=sla_first_response_hours,
            sla_resolution_hours=sla_resolution_hours,
            escalation_path=escalation_path,
            official=official,
            notes=notes,
        )
        self.store.insert("channels", channel.to_row())
        self.store.audit(
            actor=actor,
            action="canal.criado",
            entity="channel",
            entity_id=channel.id,
            payload={"plataforma": platform_name, "tipo": platform_type.value},
        )
        self.store.commit()
        return self.store.require("channels", channel.id, "canal")

    def get(self, channel_id: str) -> dict[str, Any]:
        return self.store.require("channels", channel_id, "canal")

    def list(self, platform_type: PlatformType | None = None) -> list[dict[str, Any]]:
        if platform_type:
            return self.store.query(
                "SELECT * FROM channels WHERE platform_type = ? ORDER BY platform_name",
                (platform_type.value,),
            )
        return self.store.query("SELECT * FROM channels ORDER BY platform_type, platform_name")

    def recommend(self, finding_type: FindingType) -> list[dict[str, Any]]:
        """Retorna canais oficiais recomendados para o tipo de achado, em ordem."""
        order = CHANNEL_PREFERENCE.get(finding_type, ())
        result: list[dict[str, Any]] = []
        for ptype in order:
            result.extend(
                self.store.query(
                    "SELECT * FROM channels WHERE platform_type = ? AND official = 1 "
                    "ORDER BY sla_resolution_hours",
                    (ptype.value,),
                )
            )
        return result