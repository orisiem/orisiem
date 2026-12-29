"""Modelos de domínio do NTA: enums, relógio injetável e entidades."""
from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from enum import Enum
from typing import Any, Optional


def utcnow() -> datetime:
    return datetime.now(timezone.utc)


def novo_id(prefixo: str) -> str:
    return f"{prefixo}_{secrets.token_hex(8)}"


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class Relogio:
    """Relógio injetável: testes controlam o tempo sem dormir."""

    def __init__(self, inicial: Optional[datetime] = None) -> None:
        self._agora = inicial or utcnow()

    def agora(self) -> datetime:
        return self._agora

    def avancar(self, **kwargs: float) -> datetime:
        self._agora = self._agora + timedelta(**kwargs)
        return self._agora


class Ambiente(str, Enum):
    PRODUCAO = "producao"
    HOMOLOGACAO = "homologacao"
    LABORATORIO = "laboratorio"


AMBIENTES_VALIDOS = {a.value for a in Ambiente}


class EstadoTenant(str, Enum):
    RASCUNHO = "rascunho"
    PROVISIONANDO = "provisionando"
    ATIVO = "ativo"
    RESTRITO = "restrito"
    SUSPENSO = "suspenso"
    ENCERRANDO = "encerrando"
    RETENCAO = "retencao"
    DESCARTADO = "descartado"


TRANSICOES: dict[EstadoTenant, set[EstadoTenant]] = {
    EstadoTenant.RASCUNHO: {EstadoTenant.PROVISIONANDO},
    EstadoTenant.PROVISIONANDO: {EstadoTenant.ATIVO, EstadoTenant.RASCUNHO},
    EstadoTenant.ATIVO: {
        EstadoTenant.RESTRITO,
        EstadoTenant.SUSPENSO,
        EstadoTenant.ENCERRANDO,
    },
    EstadoTenant.RESTRITO: {
        EstadoTenant.ATIVO,
        EstadoTenant.SUSPENSO,
        EstadoTenant.ENCERRANDO,
    },
    EstadoTenant.SUSPENSO: {EstadoTenant.ATIVO, EstadoTenant.ENCERRANDO},
    EstadoTenant.ENCERRANDO: {EstadoTenant.RETENCAO},
    EstadoTenant.RETENCAO: {EstadoTenant.DESCARTADO},
    EstadoTenant.DESCARTADO: set(),
}

#: Estados em que novas operações são bloqueadas e só a leitura é permitida.
ESTADOS_BLOQUEADOS = {
    EstadoTenant.SUSPENSO,
    EstadoTenant.ENCERRANDO,
    EstadoTenant.RETENCAO,
    EstadoTenant.DESCARTADO,
}


@dataclass
class Contexto:
    """Quem está chamando, onde, com qual força de autenticação."""

    ator: str
    papel: str
    tenant_id: Optional[str] = None
    ambiente: Optional[str] = None
    usuario_id: Optional[str] = None
    sessao_id: Optional[str] = None
    is_owner: bool = False
    mfa_level: str = "otp"          # nenhum | otp | forte
    origem_rede: str = "interna"
    dispositivo_confiavel: bool = True
    breakglass_id: Optional[str] = None
    plataforma: bool = False
    hora: Optional[int] = None


@dataclass
class ChaveTenant:
    id: str
    tenant_id: str
    finalidade: str
    criada_em: datetime
    destruida_em: Optional[datetime] = None


@dataclass
class Tenant:
    id: str
    nome: str
    documento: str
    segmento: str
    pais: str
    estado: EstadoTenant
    sensivel: bool
    ambientes: list[str]
    modulos: dict[str, dict]
    cotas: dict[str, dict]
    retencao: dict[str, int]
    legal_hold: bool
    politica: dict
    responsaveis: dict
    criado_em: datetime
    estado_desde: datetime
    chave_id: Optional[str] = None
    canario_marcador: Optional[str] = None
    descartado_em: Optional[datetime] = None
    ultima_exportacao_em: Optional[datetime] = None
    hash_exportacao: Optional[str] = None
    historico: list[dict] = field(default_factory=list)


@dataclass
class Usuario:
    id: str
    tenant_id: str
    email: str
    papel: str
    estado: str = "pendente"        # pendente|ativo|restrito|suspenso|revogado
    mfa_ativa: bool = False
    ultimo_uso: Optional[datetime] = None
    criado_em: datetime = field(default_factory=utcnow)
    is_owner: bool = False
    emergencia: bool = False
    servico: bool = False
    patrocinador: Optional[str] = None
    expira_em: Optional[datetime] = None
    grupos: list[str] = field(default_factory=list)
    motivo_estado: str = ""


@dataclass
class Convite:
    id: str
    token_hash: str
    tenant_id: str
    email: str
    papel: str
    ambiente: str
    criado_por: str
    criado_em: datetime
    expira_em: datetime
    estado: str = "pendente"        # pendente|aceito|expirado|cancelado


@dataclass
class Sessao:
    id: str
    token_hash: str
    usuario_id: Optional[str]
    tenant_id: str
    ambiente: str
    criada_em: datetime
    expira_em: datetime
    mfa_level: str = "otp"
    ip: str = "127.0.0.1"
    revogada_em: Optional[datetime] = None
    breakglass_id: Optional[str] = None


@dataclass
class Grupo:
    id: str
    tenant_id: str
    nome: str
    permissoes: set = field(default_factory=set)   # {(modulo, acao)}
    criado_em: datetime = field(default_factory=utcnow)


@dataclass
class Concessao:
    id: str
    tenant_id: str
    usuario_id: str
    modulo: str
    acao: str
    concedido_por: str
    concedido_em: datetime
    justificativa: str = ""
    expira_em: Optional[datetime] = None
    revogada_em: Optional[datetime] = None
    motivo_revogacao: str = ""


@dataclass
class PoliticaAbac:
    id: str
    tenant_id: str
    nome: str
    atributo: str
    operador: str
    valor: Any
    modulos: tuple = ()
    ativa: bool = True
    criada_em: datetime = field(default_factory=utcnow)


@dataclass
class Campanha:
    id: str
    tenant_id: str
    escopo: str                     # privilegiado|sensivel|padrao|evento
    aberta_em: datetime
    prazo_em: datetime
    estado: str = "aberta"
    fechada_em: Optional[datetime] = None
    itens: list[str] = field(default_factory=list)
    metricas: dict = field(default_factory=dict)


@dataclass
class ItemRevisao:
    id: str
    campanha_id: str
    tenant_id: str
    usuario_id: str
    papel: str
    privilegiado: bool
    escopo: str
    origens: list[str] = field(default_factory=list)
    ultimo_uso_dias: Optional[int] = None
    decisao: Optional[str] = None   # manter|revogar
    justificativa: str = ""
    decidido_por: str = ""
    decidido_em: Optional[datetime] = None
    removido_em: Optional[datetime] = None
    remocao_confirmada: bool = False


@dataclass
class BreakGlass:
    id: str
    tenant_id: str
    ambiente: str
    modulo: str
    acoes: tuple
    solicitante: str
    justificativa: str
    ttl_minutos: int
    criado_em: datetime
    estado: str = "pendente"        # pendente|aprovado|ativo|encerrado|expirado|negado
    aprovado_por: Optional[str] = None
    aprovado_em: Optional[datetime] = None
    expira_em: Optional[datetime] = None
    encerrado_em: Optional[datetime] = None
    motivo_encerramento: str = ""
    revisao_estado: str = "pendente"   # pendente|justificado|encaminhado_incidente
    revisado_por: Optional[str] = None
    revisado_em: Optional[datetime] = None
    sessao_token_hash: Optional[str] = None


@dataclass
class CertificadoDescarte:
    id: str
    tenant_id: str
    emitido_em: datetime
    itens_destruidos: list[str]
    hash_trilha: str