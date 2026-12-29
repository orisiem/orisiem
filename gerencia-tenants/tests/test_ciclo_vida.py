import pytest

from ori.nta.errors import (
    ApprovalRequiredError,
    ConflictError,
    InvalidTransitionError,
    MfaRequiredError,
    ProvisioningError,
)
from ori.nta.models import Contexto, EstadoTenant


def test_rascunho_nao_cria_chave_nem_canario(svc, ctx_dono):
    t = svc.iniciar_rascunho(ctx_dono, nome="Cliente X", documento="0001")
    assert t.estado == EstadoTenant.RASCUNHO
    assert t.chave_id is None
    assert t.canario_marcador is None
    assert t.id not in svc.store.eventos_sinteticos


def test_provisionamento_ativa_e_cria_insumos(svc, ctx_dono):
    t = svc.iniciar_rascunho(ctx_dono, nome="Cliente X", documento="0001")
    res = svc.confirmar_provisionamento(
        ctx_dono, t.id, aprovacoes=["aprov1@ori.security"], admin_email="adm@x.com"
    )
    assert res["tenant"].estado == EstadoTenant.ATIVO
    assert res["tenant"].chave_id is not None
    assert res["tenant"].canario_marcador is not None
    assert res["convite_token"] is not None
    assert svc.trilha.verificar_integridade()


def test_provisionamento_falha_reverte_tudo(svc, ctx_dono):
    t = svc.iniciar_rascunho(ctx_dono, nome="Cliente X", documento="0001")
    with pytest.raises(ProvisioningError):
        svc.confirmar_provisionamento(
            ctx_dono, t.id, aprovacoes=["aprov1@ori.security"], falhar_em="canario"
        )
    assert svc.store.tenants[t.id].estado == EstadoTenant.RASCUNHO
    assert svc.store.tenants[t.id].chave_id is None
    assert t.id not in svc.store.eventos_sinteticos


def test_transicao_invalida_e_recusada(svc, cenario):
    with pytest.raises(InvalidTransitionError):
        svc._transitar(cenario["ta"], EstadoTenant.DESCARTADO, cenario["ctx_dono"], "teste")


def test_aprovacao_insuficiente_no_provisionamento(svc, ctx_dono):
    t = svc.iniciar_rascunho(ctx_dono, nome="Cliente Y", documento="0002", sensivel=True)
    with pytest.raises(ApprovalRequiredError):
        svc.confirmar_provisionamento(ctx_dono, t.id, aprovacoes=["aprov1@ori.security"])


def test_suspensao_revoga_sessoes(svc, cenario):
    ta = cenario["ta"]
    svc.suspender(cenario["ctx_dono"], ta.id, "inadimplencia")
    assert svc.store.tenants[ta.id].estado == EstadoTenant.SUSPENSO
    with pytest.raises(Exception):
        svc.resolver_token(cenario["token_a"])


def test_reativacao_exige_mfa(svc, cenario):
    ta = cenario["ta"]
    svc.suspender(cenario["ctx_dono"], ta.id, "teste")
    ctx_sem_mfa = Contexto(
        ator="dono@ori.security", papel="platform_admin", is_owner=True, mfa_level="nenhum"
    )
    with pytest.raises(MfaRequiredError):
        svc.reativar(ctx_sem_mfa, ta.id, "reativando")


def test_encerramento_exige_dupla_aprovacao(svc, cenario):
    ta = cenario["ta"]
    with pytest.raises(ApprovalRequiredError):
        svc.iniciar_encerramento(cenario["ctx_dono"], ta.id, "fim de contrato", ["a@x.com"])


def test_descarte_exige_retencao_exige_exportacao_e_emite_certificado(svc, cenario, ctx_dono):
    ta = cenario["ta"]
    aprov = ["ap1@ori.security", "ap2@ori.security"]
    svc.iniciar_encerramento(ctx_dono, ta.id, "fim de contrato", aprov)
    with pytest.raises(ConflictError):
        svc.selar_retencao(ctx_dono, ta.id, "sem exportacao")
    pacote = svc.exportar_dados(ctx_dono, ta.id, "exportacao final", aprov)
    assert pacote["hash"]
    svc.selar_retencao(ctx_dono, ta.id, "retencao selada")
    svc.relogio.avancar(days=31)
    cert = svc.descartar(ctx_dono, ta.id, "descarte apos carencia")
    assert cert.tenant_id == ta.id
    assert svc.store.tenants[ta.id].estado == EstadoTenant.DESCARTADO
    assert svc.store.chaves[ta.chave_id].destruida_em is not None


def test_legal_hold_impede_descarte(svc, cenario, ctx_dono):
    ta = cenario["ta"]
    aprov = ["ap1@ori.security", "ap2@ori.security"]
    svc.iniciar_encerramento(ctx_dono, ta.id, "fim", aprov)
    svc.exportar_dados(ctx_dono, ta.id, "export", aprov)
    svc.selar_retencao(ctx_dono, ta.id, "retencao")
    svc.store.tenants[ta.id].legal_hold = True
    svc.relogio.avancar(days=31)
    with pytest.raises(ConflictError):
        svc.descartar(ctx_dono, ta.id, "tentativa")


def test_trilha_e_append_only_e_verifica_hash(svc, cenario):
    assert svc.trilha.verificar_integridade() is True
    svc.store.auditoria[-1].motivo = "alterado"
    assert svc.trilha.verificar_integridade() is False


def test_canario_registrado_e_verificado(svc, cenario):
    assert svc.verificar_canario() is True
    assert svc.store.eventos_sinteticos[cenario["ta"].id]["tenant_id"] == cenario["ta"].id