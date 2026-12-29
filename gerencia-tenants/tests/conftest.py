import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest

RAIZ = Path(__file__).resolve().parents[1]
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))

from ori.nta.models import Contexto, Relogio  # noqa: E402
from ori.nta.service import NTAService  # noqa: E402


@pytest.fixture
def relogio():
    return Relogio(datetime(2026, 1, 10, 12, 0, 0, tzinfo=timezone.utc))


@pytest.fixture
def svc(relogio):
    return NTAService(relogio=relogio, donos={"dono@ori.security"})


@pytest.fixture
def ctx_dono():
    return Contexto(
        ator="dono@ori.security", papel="platform_admin", is_owner=True,
        mfa_level="forte", plataforma=True,
    )


def _criar(svc, ctx, nome, admin_email, **kw):
    t = svc.iniciar_rascunho(
        ctx, nome=nome, documento=kw.pop("documento", "11222333000181"), **kw
    )
    res = svc.confirmar_provisionamento(
        ctx, t.id,
        aprovacoes=["aprov1@ori.security", "aprov2@ori.security"],
        admin_email=admin_email,
    )
    return res["tenant"], res["convite_token"]


@pytest.fixture
def cenario(svc, ctx_dono):
    ta, tok_a = _criar(svc, ctx_dono, "Cliente A", "admin@a.com")
    tb, tok_b = _criar(svc, ctx_dono, "Cliente B", "admin@b.com")
    ua = svc.aceitar_convite(tok_a)
    ub = svc.aceitar_convite(tok_b)
    token_a = svc.criar_sessao(ua.id, ta.id, "producao")
    token_b = svc.criar_sessao(ub.id, tb.id, "producao")
    return {
        "ta": ta, "tb": tb, "ua": ua, "ub": ub,
        "token_a": token_a, "token_b": token_b,
        "ctx_a": svc.resolver_token(token_a),
        "ctx_b": svc.resolver_token(token_b),
        "ctx_dono": ctx_dono,
    }