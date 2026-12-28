"""Allowlist por tenant: suprime indicadores e registra a supressão."""
from __future__ import annotations

import ipaddress

from .canonical import normalizar
from .core import NaoEncontrado, Sessao, ValidacaoError, para_iso


class AllowlistServico:
    def __init__(self, sessao: Sessao):
        self.s = sessao
        self.b = sessao.banco

    def adicionar(self, *, tipo: str, valor: str, motivo: str = "") -> dict:
        self.s.exigir("cti.administrar")
        valor_norm = normalizar(tipo, valor)
        existente = self.b.um(
            "SELECT * FROM cti_allowlist WHERE tenant_id=? AND tipo=? AND valor_norm=?",
            (self.s.tenant_id, tipo, valor_norm))
        if existente:
            self.b.x("UPDATE cti_allowlist SET ativo=1, motivo=? WHERE id=? AND tenant_id=?",
                     (motivo, existente["id"], self.s.tenant_id))
            self.s.auditar("allowlist.reativada", "cti_allowlist", existente["id"], {"tipo": tipo})
            return self._serializar(self.b.um("SELECT * FROM cti_allowlist WHERE id=?",
                                              (existente["id"],)))
        cur = self.b.x(
            "INSERT INTO cti_allowlist (tenant_id, tipo, valor_norm, motivo, criado_por, criado_em, ativo)"
            " VALUES (?,?,?,?,?,?,1)",
            (self.s.tenant_id, tipo, valor_norm, motivo, self.s.usuario, para_iso(self.s.agora())))
        self.s.auditar("allowlist.criada", "cti_allowlist", cur.lastrowid, {"tipo": tipo})
        return self._serializar(self.b.um("SELECT * FROM cti_allowlist WHERE id=?", (cur.lastrowid,)))

    def remover(self, allowlist_id: int) -> dict:
        self.s.exigir("cti.administrar")
        linha = self.b.um("SELECT * FROM cti_allowlist WHERE id=? AND tenant_id=?",
                          (allowlist_id, self.s.tenant_id))
        if linha is None:
            raise NaoEncontrado("regra de allowlist não encontrada neste tenant")
        self.b.x("UPDATE cti_allowlist SET ativo=0 WHERE id=? AND tenant_id=?",
                 (allowlist_id, self.s.tenant_id))
        self.s.auditar("allowlist.removida", "cti_allowlist", allowlist_id, {})
        return {"id": allowlist_id, "ativo": False}

    def listar(self) -> list[dict]:
        self.s.exigir("cti.ler")
        linhas = self.b.q(
            "SELECT * FROM cti_allowlist WHERE tenant_id=? ORDER BY id DESC", (self.s.tenant_id,))
        return [self._serializar(l) for l in linhas]

    def verificar(self, tipo: str, valor_norm: str):
        """Retorna a linha da allowlist que bloqueia o valor, ou None."""
        linhas = self.b.q(
            "SELECT * FROM cti_allowlist WHERE tenant_id=? AND ativo=1 AND tipo=?",
            (self.s.tenant_id, tipo))
        for l in linhas:
            v = l["valor_norm"]
            if v == valor_norm:
                return l
            if tipo == "dominio" and valor_norm.endswith("." + v):
                return l
            if tipo == "ip":
                if self._ip_cobre(v, valor_norm):
                    return l
        return None

    @staticmethod
    def _ip_cobre(permitido: str, candidato: str) -> bool:
        try:
            if "/" in permitido:
                rede = ipaddress.ip_network(permitido, strict=False)
                alvo = candidato.split("/")[0]
                addr = ipaddress.ip_address(alvo)
                return addr.version == rede.version and addr in rede
            if "/" in candidato:
                rede = ipaddress.ip_network(candidato, strict=False)
                addr = ipaddress.ip_address(permitido)
                return addr.version == rede.version and addr in rede
        except ValueError:
            return False
        return False

    def supressoes(self, limite: int = 200) -> list[dict]:
        self.s.exigir("cti.ler")
        linhas = self.b.q(
            "SELECT * FROM cti_allowlist_suppression WHERE tenant_id=? ORDER BY id DESC LIMIT ?",
            (self.s.tenant_id, int(limite)))
        return [dict(l) for l in linhas]

    @staticmethod
    def _serializar(linha) -> dict:
        return {"id": linha["id"], "tenant_id": linha["tenant_id"], "tipo": linha["tipo"],
                "valor_norm": linha["valor_norm"], "motivo": linha["motivo"],
                "criado_por": linha["criado_por"], "criado_em": linha["criado_em"],
                "ativo": bool(linha["ativo"])}