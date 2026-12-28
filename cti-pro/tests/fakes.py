"""Transportes, relógio e utilitários falsos — zero rede real."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from ori_cti_pro.collect import Resposta, TransporteBase
from ori_cti_pro.core import Sessao
from ori_cti_pro.db import Banco
from ori_cti_pro.sources import FonteServico


class RelogioFalso:
    def __init__(self, inicio: datetime | None = None):
        self._agora = inicio or datetime(2026, 1, 5, 12, 0, tzinfo=timezone.utc)

    def __call__(self) -> datetime:
        return self._agora

    def avancar(self, dias: int = 0, horas: int = 0, minutos: int = 0) -> datetime:
        self._agora = self._agora + timedelta(days=dias, hours=horas, minutes=minutos)
        return self._agora


class TransporteFalso(TransporteBase):
    """Transporte em memória: rotas por URL, suporta 304 via ETag/Last-Modified."""

    def __init__(self):
        self.rotas: dict[str, dict] = {}
        self.chamadas: list[dict] = []
        self.posts: list[dict] = []

    def registrar(self, url: str, corpo, status: int = 200, etag: str | None = "etag-1",
                  last_modified: str | None = None) -> None:
        if isinstance(corpo, (dict, list)):
            dados = json.dumps(corpo).encode("utf-8")
        elif isinstance(corpo, str):
            dados = corpo.encode("utf-8")
        else:
            dados = bytes(corpo or b"")
        self.rotas[url] = {"corpo": dados, "status": status, "etag": etag,
                           "last_modified": last_modified}

    def obter(self, url, etag=None, last_modified=None) -> Resposta:
        self.chamadas.append({"url": url, "etag": etag, "last_modified": last_modified})
        rota = self.rotas.get(url)
        if rota is None:
            return Resposta(404, b"", {})
        if etag and rota["etag"] and etag == rota["etag"]:
            return Resposta(304, b"", {}, rota["etag"], rota["last_modified"])
        if last_modified and rota["last_modified"] and last_modified == rota["last_modified"]:
            return Resposta(304, b"", {}, rota["etag"], rota["last_modified"])
        return Resposta(rota["status"], rota["corpo"], {}, rota["etag"], rota["last_modified"])

    def postar(self, url, payload) -> Resposta:
        self.posts.append({"url": url, "payload": payload})
        return Resposta(202, b"{}")


def ambiente(tenant: str = "tenant-a", papel: str = "admin_tenant",
             usuario: str = "analista.teste", confiabilidade: str = "B") -> SimpleNamespace:
    banco = Banco(":memory:")
    banco.aplicar_schema()
    relogio = RelogioFalso()
    sessao = Sessao(banco, tenant, usuario, papel, relogio)
    fonte = FonteServico(sessao).criar(nome="fonte-teste", tipo="feed",
                                       confiabilidade=confiabilidade, cadencia_min=60,
                                       teto_disco_mb=8,
                                       url_hint="https://exemplo.invalid/f.json")
    return SimpleNamespace(banco=banco, relogio=relogio, sessao=sessao, fonte=fonte)


def nova_sessao(amb, papel: str, usuario: str = "outro.usuario") -> Sessao:
    return Sessao(amb.banco, amb.sessao.tenant_id, usuario, papel, amb.relogio)