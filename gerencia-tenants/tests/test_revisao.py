import pytest

from ori.nta.errors import (
    ApprovalRequiredError,
    DeniedError,
    MfaRequiredError,
    ValidationError,
)


def _segundo_admin(svc, ctx_a, ta):
    _c, tok = svc.convidar(ctx_a, ta.id, "adm2@a.com", "tenant_admin", "producao")
    u2 = svc.aceitar_convite(tok)
    token2 = svc.criar_sessao(u2.id, ta.id, "producao")
    return u2, svc.resolver_token(token2)


def test_campanha_privilegiado_gera_itens(svc, cenario):
    ctx_a, ta = cenario["ctx_a"], cenario["ta"]
    camp = svc.abrir_campanha(ctx_a, ta.id, "privilegiado")
    assert len(camp.itens) >= 1
    assert all(svc.store.itens_revisao[i].privilegiado for i in camp.itens)


def test_ninguem_revisa_o_proprio_acesso(svc, cenario):
    ctx_a, ta = cenario["ctx_a"], cenario["ta"]
    camp = svc.abrir_campanha(ctx_a, ta.id, "privilegiado")
    item = next(i for i in camp.itens if svc.store.itens_revisao[i].usuario_id == cenario["ua"].id)
    with pytest.raises(DeniedError):
        svc.decidir(ctx_a, item, "manter", "eu mesmo mantenho o meu acesso")


def test_silencio_revoga_privilegio(svc, cenario):
    ctx_a, ta = cenario["ctx_a"], cenario["ta"]
    camp = svc.abrir_campanha(ctx_a, ta.id, "privilegiado")
    metricas = svc.fechar_campanha(ctx_a, camp.id)
    assert metricas["removidos"] >= 1
    assert metricas["remocoes_confirmadas"] >= 1
    assert svc.store.usuarios[cenario["ua"].id].estado == "revogado"


def test_silencio_mantem_acesso_padrao(svc, cenario):
    ctx_a, ta = cenario["ctx_a"], cenario["ta"]
    _c, tok = svc.convidar(ctx_a, ta.id, "n1@a.com", "analista_n1", "producao")
    u = svc.aceitar_convite(tok)
    camp = svc.abrir_campanha(ctx_a, ta.id, "padrao")
    svc.fechar_campanha(ctx_a, camp.id)
    assert svc.store.usuarios[u.id].estado == "ativo"


def test_manter_privilegio_exige_justificativa(svc, cenario):
    ctx_a, ta = cenario["ctx_a"], cenario["ta"]
    adm2, ctx2 = _segundo_admin(svc, ctx_a, ta)
    camp = svc.abrir_campanha(ctx_a, ta.id, "privilegiado")
    item = next(i for i in camp.itens if svc.store.itens_revisao[i].usuario_id == adm2.id)
    with pytest.raises(ValidationError):
        svc.decidir(ctx_a, item, "manter", "")
    svc.decidir(ctx_a, item, "manter", "responsavel por administrar o tenant")
    assert svc.store.itens_revisao[item].decisao == "manter"


def test_fechar_campanha_derruba_sessao_do_revogado(svc, cenario):
    ctx_a, ta = cenario["ctx_a"], cenario["ta"]
    camp = svc.abrir_campanha(ctx_a, ta.id, "privilegiado")
    svc.fechar_campanha(ctx_a, camp.id)
    with pytest.raises(DeniedError):
        svc.resolver_token(cenario["token_a"])


def test_dormentes_30_45_60_e_emergencia_ignorada(svc, cenario):
    ctx_a, ta = cenario["ctx_a"], cenario["ta"]
    _c, tok = svc.convidar(ctx_a, ta.id, "dormente@a.com", "analista_n1", "producao")
    u = svc.aceitar_convite(tok)
    _c2, tok2 = svc.convidar(ctx_a, ta.id, "emerg@a.com", "tenant_admin", "producao")
    e = svc.aceitar_convite(tok2)
    e.emergencia = True
    svc.relogio.avancar(days=61)
    linhas = svc.varrer_dormentes(ctx_a)
    ids = {l["usuario_id"]: l["nivel"] for l in linhas}
    assert ids.get(u.id) == "suspensao_60"
    assert e.id not in ids


def test_aplicar_dormentes_suspende(svc, cenario):
    ctx_a, ta = cenario["ctx_a"], cenario["ta"]
    _c, tok = svc.convidar(ctx_a, ta.id, "d@a.com", "analista_n1", "producao")
    u = svc.aceitar_convite(tok)
    svc.relogio.avancar(days=61)
    svc.aplicar_dormentes(ctx_a)
    assert svc.store.usuarios[u.id].estado == "suspenso"


def test_breakglass_sem_aprovacao_nao_ativa(svc, cenario):
    bg = svc.solicitar_breakglass(
        cenario["ctx_a"], tenant_id=cenario["ta"].id, ambiente="producao",
        modulo="DET-RULES", acoes=("ver",),
        justificativa="investigacao de incidente critico autorizada pelo cliente",
    )
    with pytest.raises(ApprovalRequiredError):
        svc.ativar_breakglass(bg.id, mfa_confirmado=True)


def test_breakglass_exige_mfa(svc, cenario):
    ctx_a, ta = cenario["ctx_a"], cenario["ta"]
    _adm2, ctx2 = _segundo_admin(svc, ctx_a, ta)
    bg = svc.solicitar_breakglass(
        ctx_a, tenant_id=ta.id, ambiente="producao", modulo="DET-RULES",
        acoes=("ver",), justificativa="investigacao de incidente critico autorizada pelo cliente",
    )
    svc.aprovar_breakglass(ctx2, bg.id)
    with pytest.raises(MfaRequiredError):
        svc.ativar_breakglass(bg.id, mfa_confirmado=False)


def test_breakglass_expira_por_ttl(svc, cenario):
    ctx_a, ta = cenario["ctx_a"], cenario["ta"]
    _adm2, ctx2 = _segundo_admin(svc, ctx_a, ta)
    bg = svc.solicitar_breakglass(
        ctx_a, tenant_id=ta.id, ambiente="producao", modulo="DET-RULES",
        acoes=("ver",), justificativa="investigacao de incidente critico autorizada pelo cliente",
        ttl_minutos=5,
    )
    svc.aprovar_breakglass(ctx2, bg.id)
    ctx_bg = svc.ativar_breakglass(bg.id, mfa_confirmado=True)
    svc.exigir(ctx_bg, "DET-RULES", "ver", tenant_id=ta.id, ambiente="producao")
    svc.relogio.avancar(minutes=6)
    with pytest.raises(DeniedError):
        svc.exigir(ctx_bg, "DET-RULES", "ver", tenant_id=ta.id, ambiente="producao")


def test_breakglass_nao_exporta(svc, cenario):
    ctx_a, ta = cenario["ctx_a"], cenario["ta"]
    _adm2, ctx2 = _segundo_admin(svc, ctx_a, ta)
    bg = svc.solicitar_breakglass(
        ctx_a, tenant_id=ta.id, ambiente="producao", modulo="DET-RULES",
        acoes=("ver", "exportar"), justificativa="investigacao de incidente critico autorizada",
    )
    assert "exportar" not in bg.acoes          # validação de ações rejeita exportar