"""Núcleo do módulo CTI: erros, RBAC, relógio e auditoria encadeada por hash."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone

VERSAO_MODULO = "1.0.0"
RE_TENANT = re.compile(r"^[a-z0-9][a-z0-9_-]{1,63}$")


# ---------------------------------------------------------------- exceções
class CtiError(Exception):
    """Base de erros do módulo CTI."""


class ValidacaoError(CtiError):
    pass


class TenantObrigatorio(CtiError):
    pass


class NaoAutorizado(CtiError):
    pass


class NaoEncontrado(CtiError):
    pass


class LimiteDiscoExcedido(CtiError):
    pass


class RedeDesabilitada(CtiError):
    pass


class TlpNegado(CtiError):
    pass


# ------------------------------------------------------------------ tempo
def agora_utc() -> datetime:
    return datetime.now(timezone.utc)


def para_iso(dt: datetime) -> str:
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).isoformat(timespec="seconds")


def de_iso(texto: str) -> datetime:
    dt = datetime.fromisoformat(str(texto))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc)


def json_canonico(obj) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


# ------------------------------------------------------------------- RBAC
PERMISSOES_POR_PAPEL = {
    "admin_tenant": {"*"},
    "gestor_cti": {"cti.ler", "cti.escrever", "cti.coletar", "cti.revisar",
                   "cti.compartilhar", "cti.administrar", "cti.relatorio",
                   "cti.exportar_restrito"},
    "analista_cti": {"cti.ler", "cti.escrever", "cti.revisar", "cti.compartilhar",
                     "cti.relatorio"},
    "analista_soc": {"cti.ler", "cti.revisar", "cti.relatorio"},
    "leitor_cti": {"cti.ler", "cti.relatorio"},
    "coletor": {"cti.ler", "cti.coletar"},
}

TLP_PERMITIDO_POR_PAPEL = {
    "admin_tenant": "RED",
    "gestor_cti": "RED",
    "analista_cti": "AMBER",
    "analista_soc": "GREEN",
    "leitor_cti": "WHITE",
    "coletor": "WHITE",
}


def validar_tenant(tenant_id: str) -> str:
    if tenant_id is None or not str(tenant_id).strip():
        raise TenantObrigatorio("tenant_id é obrigatório em toda operação")
    t = str(tenant_id).strip()
    if not RE_TENANT.match(t):
        raise TenantObrigatorio("tenant_id inválido: use minúsculas, dígitos, '-' e '_'")
    return t


class Sessao:
    """Contexto autenticado de operação: tenant, usuário, papel, relógio e auditoria.

    Toda chamada de serviço recebe uma Sessao; o `tenant_id` nunca é opcional e
    não pode ser sobrescrito por parâmetro de função. O papel do ator fica
    disponível em `papel` e nos aliases `role`/`perfil`, além de `papel_efetivo()`.
    """

    def __init__(self, banco, tenant_id, usuario="operador.ori", papel="admin_tenant", relogio=None):
        self.banco = banco
        self.tenant_id = validar_tenant(tenant_id)
        self.usuario = str(usuario or "operador.ori")
        if papel not in PERMISSOES_POR_PAPEL:
            raise ValidacaoError(f"papel desconhecido: {papel}")
        self.papel = papel
        # aliases para contextos que consultam o papel por outro nome
        self.role = papel
        self.perfil = papel
        self.relogio = relogio or agora_utc

    def papel_efetivo(self) -> str:
        """Retorna o papel do ator na sessão, sempre disponível aos serviços."""
        for attr in ("papel", "role", "perfil"):
            valor = getattr(self, attr, None)
            if isinstance(valor, str) and valor in PERMISSOES_POR_PAPEL:
                return valor
        return "leitor_cti"

    # ---------------------------------------------------------- utilidades
    def agora(self) -> datetime:
        return self.relogio()

    def pode(self, permissao: str) -> bool:
        perms = PERMISSOES_POR_PAPEL.get(self.papel_efetivo(), set())
        return "*" in perms or permissao in perms

    def exigir(self, permissao: str) -> None:
        if not self.pode(permissao):
            raise NaoAutorizado(
                f"papel '{self.papel_efetivo()}' não possui a permissão '{permissao}'")

    def exigir_alguma(self, *permissoes: str) -> None:
        if not any(self.pode(p) for p in permissoes):
            raise NaoAutorizado(
                f"papel '{self.papel_efetivo()}' não possui nenhuma de {list(permissoes)}")

    # --------------------------------------------------- auditoria hash chain
    def auditar(self, acao: str, entidade: str, entidade_id=None, detalhe=None) -> dict:
        ultima = self.banco.um(
            "SELECT seq, hash FROM cti_audit WHERE tenant_id=? ORDER BY seq DESC LIMIT 1",
            (self.tenant_id,))
        seq = (ultima["seq"] if ultima else 0) + 1
        prev = ultima["hash"] if ultima else "GENESIS"
        ts = para_iso(self.agora())
        eid = None if entidade_id is None else str(entidade_id)
        corpo = {
            "tenant_id": self.tenant_id, "seq": seq, "ts": ts, "usuario": self.usuario,
            "acao": acao, "entidade": entidade, "entidade_id": eid,
            "detalhe": detalhe if detalhe is not None else {},
        }
        texto = json_canonico(corpo)
        h = hashlib.sha256((prev + "|" + texto).encode("utf-8")).hexdigest()
        self.banco.x(
            "INSERT INTO cti_audit (tenant_id, seq, ts, usuario, acao, entidade, entidade_id,"
            " detalhe, prev_hash, hash) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (self.tenant_id, seq, ts, self.usuario, acao, entidade, eid,
             json_canonico(corpo["detalhe"]), prev, h))
        return {"seq": seq, "hash": h, "prev_hash": prev}

    def verificar_cadeia(self) -> dict:
        """Recalcula a cadeia de auditoria do tenant e aponta a primeira quebra."""
        linhas = self.banco.q(
            "SELECT * FROM cti_audit WHERE tenant_id=? ORDER BY seq ASC", (self.tenant_id,))
        prev = "GENESIS"
        for i, l in enumerate(linhas, start=1):
            try:
                detalhe = json.loads(l["detalhe"]) if l["detalhe"] else {}
            except (TypeError, ValueError):
                return {"ok": False, "quebra_em": l["seq"], "total": len(linhas),
                        "motivo": "detalhe ilegível"}
            corpo = {"tenant_id": l["tenant_id"], "seq": l["seq"], "ts": l["ts"],
                     "usuario": l["usuario"], "acao": l["acao"], "entidade": l["entidade"],
                     "entidade_id": l["entidade_id"], "detalhe": detalhe}
            esperado = hashlib.sha256((prev + "|" + json_canonico(corpo)).encode("utf-8")).hexdigest()
            if l["seq"] != i or l["prev_hash"] != prev or l["hash"] != esperado:
                return {"ok": False, "quebra_em": l["seq"], "total": len(linhas)}
            prev = l["hash"]
        return {"ok": True, "total": len(linhas)}