"""Trilha de auditoria append-only com hash encadeado."""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Optional

GENESIS = "0" * 64

#: Campos que nunca podem aparecer na trilha.
_CAMPOS_PROIBIDOS = ("senha", "password", "token", "secret", "segredo", "chave_privada")


def _sanitizar(meta: dict) -> dict:
    limpo: dict = {}
    for k, v in meta.items():
        if any(p in str(k).lower() for p in _CAMPOS_PROIBIDOS):
            limpo[k] = "[redigido]"
        else:
            limpo[k] = v
    return limpo


def _canonico(meta: dict) -> str:
    return json.dumps(meta, sort_keys=True, ensure_ascii=False, default=str, separators=(",", ":"))


@dataclass
class EventoAuditoria:
    seq: int
    ts: datetime
    ator: str
    acao: str
    tenant_id: Optional[str]
    ambiente: Optional[str]
    alvo: Optional[str]
    resultado: str
    motivo: str
    meta: dict
    hash_anterior: str
    hash: str = field(default="")

    def to_dict(self) -> dict:
        return {
            "seq": self.seq,
            "ts": self.ts.isoformat(),
            "ator": self.ator,
            "acao": self.acao,
            "tenant_id": self.tenant_id,
            "ambiente": self.ambiente,
            "alvo": self.alvo,
            "resultado": self.resultado,
            "motivo": self.motivo,
            "meta": self.meta,
            "hash_anterior": self.hash_anterior,
            "hash": self.hash,
        }


class TrilhaAuditoria:
    """Encadeia cada evento ao anterior por SHA-256. Nunca reescreve."""

    def __init__(self, store, relogio) -> None:
        self.store = store
        self.relogio = relogio

    def registrar(
        self,
        *,
        ator: str,
        acao: str,
        tenant_id: Optional[str] = None,
        ambiente: Optional[str] = None,
        alvo: Optional[str] = None,
        resultado: str = "sucesso",
        motivo: str = "",
        **meta: Any,
    ) -> EventoAuditoria:
        seq = len(self.store.auditoria) + 1
        anterior = self.store.auditoria[-1].hash if self.store.auditoria else GENESIS
        ts = self.relogio.agora()
        meta_limpo = _sanitizar(dict(meta))
        base = (
            f"{anterior}|{seq}|{ts.isoformat()}|{ator}|{acao}|{tenant_id}|"
            f"{ambiente}|{alvo}|{resultado}|{motivo}|{_canonico(meta_limpo)}"
        )
        h = hashlib.sha256(base.encode("utf-8")).hexdigest()
        ev = EventoAuditoria(
            seq=seq, ts=ts, ator=ator, acao=acao, tenant_id=tenant_id, ambiente=ambiente,
            alvo=alvo, resultado=resultado, motivo=motivo, meta=meta_limpo,
            hash_anterior=anterior, hash=h,
        )
        self.store.auditoria.append(ev)
        return ev

    def verificar_integridade(self) -> bool:
        """Recalcula a cadeia inteira. Falha fechada: qualquer divergência -> False."""
        anterior = GENESIS
        for i, ev in enumerate(self.store.auditoria, start=1):
            if ev.seq != i or ev.hash_anterior != anterior:
                return False
            base = (
                f"{ev.hash_anterior}|{ev.seq}|{ev.ts.isoformat()}|{ev.ator}|{ev.acao}|"
                f"{ev.tenant_id}|{ev.ambiente}|{ev.alvo}|{ev.resultado}|{ev.motivo}|"
                f"{_canonico(ev.meta)}"
            )
            if hashlib.sha256(base.encode("utf-8")).hexdigest() != ev.hash:
                return False
            anterior = ev.hash
        return True

    def ultimo_hash(self) -> str:
        return self.store.auditoria[-1].hash if self.store.auditoria else GENESIS