import pytest

from ori.nta.errors import (
    ConflictError,
    DeniedError,
    MfaRequiredError,
    TenantIsolationError,
    ValidationError,
)


def test_convite_expirado_nao_ativa(svc, cenario):
    ta = cenario["ta"]
    _conv, token = svc.convidar(cenario["ctx_a"], ta.id, "novo@a.com", "analista_n1", "producao")
    svc.relogio.avancar(days=8)
    with pytest.raises(ConflictError):
        svc.aceitar_convite(token)


def test_convite_exige_mfa(svc, cenario):
    ta = cenario["ta"]
    _conv, token = svc.convidar(cenario["ctx_a"], ta.id, "semmfa@a.com", "analista_n1", "producao")
    with pytest.raises(MfaRequiredError):
        svc.aceitar_convite(token, mfa_ativado=False)


def test_nao_pode_convidar_platform_admin(svc, cenario):
    ta = cenario["ta"]
    with pytest.raises(ValidationError):
        svc.convidar(cenario["ctx_a"], ta.id, "x@a.com", "platform_admin", "producao")


def test_definir_papel_revoga_sessoes(svc, cenario):
    ta = cenario["ta"]
    ctx_a = cenario["ctx_a"]
    _c, tok = svc.convidar(ctx_a, ta.id, "n1@a.com", "analista_n1", "producao")
    u = svc.aceitar_convite(tok)
    tkn = svc.criar_sessao(u.id, ta.id, "producao")
    svc.definir_papel(ctx_a, u.id, "analista_n2")
    with pytest.raises(DeniedError):
        svc.resolver_token(tkn)


def test_usuario_nao_altera_o_proprio_papel(svc, cenario):
    ctx_a = cenario["ctx_a"]
    with pytest.raises(DeniedError):
        svc.definir_papel(ctx_a, cenario["ua"].id, "soc_manager")


def test_sessao_exige_mfa_e_revogacao_derruba(svc, cenario):
    ta = cenario["ta"]
    _c, tok = svc.convidar(cenario["ctx_a"], ta.id, "z@a.com", "analista_n1", "producao")
    u = svc.aceitar_convite(tok)
    u.mfa_ativa = False
    with pytest.raises(MfaRequiredError):
        svc.criar_sessao(u.id, ta.id, "producao")


def test_revogar_sessao_derruba_token(svc, cenario):
    ctx_a = cenario["ctx_a"]
    sessao = svc.store.sessoes[__import__("hashlib").sha256(cenario["token_a"].encode()).hexdigest()]
    svc.revogar_sessao(ctx_a, sessao.id, "teste")
    with pytest.raises(DeniedError):
        svc.resolver_token(cenario["token_a"])


def test_concessao_direta_exige_justificativa(svc, cenario):
    ctx_a = cenario["ctx_a"]
    with pytest.raises(ValidationError):
        svc.conceder(ctx_a, cenario["ua"].id, "RES-PLAY", "executar", "curta")


def test_grupo_respeita_tenant(svc, cenario):
    ta = cenario["ta"]
    g = svc.criar_grupo(cenario["ctx_a"], ta.id, "Fila Financeira", [("RES-CASE", "ver")])
    with pytest.raises(TenantIsolationError):
        svc.adicionar_ao_grupo(cenario["ctx_a"], g.id, cenario["ub"].id)


def test_abac_nega_e_nunca_amplia(svc, cenario):
    ctx_a = cenario["ctx_a"]
    ta = cenario["ta"]
    svc.criar_politica_abac(
        ctx_a, ta.id, "Sem laboratorio", "ambiente", "em", ["laboratorio"]
    )
    _c, tok = svc.convidar(ctx_a, ta.id, "n1@a.com", "analista_n1", "producao")
    u = svc.aceitar_convite(tok)
    tkn = svc.criar_sessao(u.id, ta.id, "producao")
    ctx_u = svc.resolver_token(tkn)
    ctx_u.ambiente = "laboratorio"
    with pytest.raises(DeniedError):
        svc.exigir(ctx_u, "RES-CASE", "ver", tenant_id=ta.id, ambiente="producao")


def test_raio_x_mostra_origem_das_permissoes(svc, cenario):
    ctx_a = cenario["ctx_a"]
    r = svc.raio_x(ctx_a, cenario["ua"].id)
    assert r["usuario_id"] == cenario["ua"].id
    assert any(p["modulo"] == "RES-CASE" for p in r["permissoes"])
    assert r["flags"]["privilegio_excessivo"] is True


def test_tenant_admin_nao_acessa_auditoria_de_plataforma(svc, cenario):
    with pytest.raises(DeniedError):
        svc.listar_auditoria(cenario["ctx_a"], escopo="plataforma")


def test_auditoria_de_tenant_e_filtrada(svc, cenario):
    linhas = svc.listar_auditoria(cenario["ctx_a"], escopo="tenant")
    assert all(l["tenant_id"] == cenario["ta"].id for l in linhas)


def test_blindagem_dono_para_exportar(svc, cenario):
    with pytest.raises(DeniedError):
        svc.exportar_dados(cenario["ctx_a"], cenario["ta"].id, "tentativa", ["a@b.com", "c@d.com"])