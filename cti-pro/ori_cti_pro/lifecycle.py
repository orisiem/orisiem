"""Regras de confiança, decaimento, reforço, severidade e expiração."""
from __future__ import annotations

from datetime import datetime, timedelta

from .canonical import TIPOS
from .core import para_iso


def confianca_efetiva(base: int, ultima_vez_visto: datetime, tipo: str, agora: datetime) -> int:
    """Decaimento exponencial por idade usando a meia-vida do tipo.

    conf = base * 0.5 ** (idade_dias / meia_vida_dias)
    """
    meia_vida = TIPOS[tipo]["meia_vida_dias"]
    idade_dias = max(0.0, (agora - ultima_vez_visto).total_seconds() / 86400.0)
    fator = 0.5 ** (idade_dias / float(meia_vida))
    valor = max(0.0, min(100.0, base * fator))
    return int(round(valor))


def faixa_severidade(score: float) -> str:
    if score >= 70:
        return "critica"
    if score >= 50:
        return "alta"
    if score >= 30:
        return "media"
    if score >= 15:
        return "baixa"
    return "informativa"


def severidade_por_confianca(confianca: int, criticidade: int = 3) -> str:
    """Severidade derivada da confiança efetiva (confiança × criticidade do ativo)."""
    criticidade = max(1, min(5, int(criticidade)))
    score = (max(0, min(100, int(confianca))) / 100.0) * (criticidade / 5.0) * 100.0
    return faixa_severidade(score)


def expira_em(ultima_vez_visto: datetime, ttl_dias: int | None = None, tipo: str | None = None) -> str:
    if ttl_dias is None:
        if tipo is None:
            raise ValueError("informe ttl_dias ou tipo")
        ttl_dias = TIPOS[tipo]["ttl_dias"]
    return para_iso(ultima_vez_visto + timedelta(days=int(ttl_dias)))