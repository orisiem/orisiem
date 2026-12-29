import pytest

from ori.nta.errors import ConflictError, FrozenError, ValidationError
from ori.nta.models import EstadoTenant


def test_habilitar_modulo_exige_dependencias(svc, cenario):
    ctx_a = cenario["ctx_a"]
    ta = cenario["ta"]
    svc.desabilitar_modulo(ctx_a, ta.id, "VUL-PRIOR", "producao", motivo="teste", cascata=True)
    with pytest.raises(ConflictError):
        svc.habilitar_modulo(ctx_a, ta.id, "VUL-EXPO", "producao")


def test_habilitar_com_dependencias_automaticas(svc, cenario):
    ctx_a = cenario["ctx_a"]
    ta = cenario["ta"]
    reg = svc.habilitar_modulo(
        ctx_a, ta.id, "VUL-EXPO", "producao", habilitar_dependencias=True
    )
    assert reg["habilitado"] is True
    assert ta.modulos["VUL-PRIOR@producao"]["habilitado"] is True
    assert ta.modulos["VUL-SCAN@producao"]["habilitado"] is True


def test_desabilitar_com_dependentes_bloqueia(svc, cenario):
    ctx_a = cenario["ctx_a"]
    ta = cenario["ta"]
    svc.habilitar_modulo(ctx_a, ta.id, "VUL-EXPO", "producao", habilitar_dependencias=True)
    with pytest.raises(ConflictError) as exc:
        svc.desabilitar_modulo(ctx_a, ta.id, "VUL-PRIOR", "producao")
    assert "VUL-EXPO" in exc.value.details["dependentes"]


def test_desabilitar_em_cascata_congela(svc, cenario):
    ctx_a = cenario["ctx_a"]
    ta = cenario["ta"]
    svc.habilitar_modulo(ctx_a, ta.id, "VUL-EXPO", "producao", habilitar_dependencias=True)
    svc.desabilitar_modulo(ctx_a, ta.id, "VUL-PRIOR", "producao", cascata=True)
    assert ta.modulos["VUL-PRIOR@producao"]["congelado"] is True
    assert ta.modulos["VUL-EXPO@producao"]["congelado"] is True


def test_modulo_congelado_nega_acesso(svc, cenario):
    ctx_a = cenario["ctx_a"]
    ta = cenario["ta"]
    svc.desabilitar_modulo(ctx_a, ta.id, "RES-PLAY", "producao", motivo="teste")
    with pytest.raises(FrozenError):
        svc.exigir(ctx_a, "RES-PLAY", "ver", tenant_id=ta.id, ambiente="producao")


def test_reativar_dentro_da_carencia(svc, cenario):
    ctx_a = cenario["ctx_a"]
    ta = cenario["ta"]
    svc.desabilitar_modulo(ctx_a, ta.id, "RES-PLAY", "producao")
    svc.relogio.avancar(days=10)
    reg = svc.reativar_modulo(ctx_a, ta.id, "RES-PLAY", "producao")
    assert reg["habilitado"] is True and reg["congelado"] is False


def test_descarte_apos_carencia(svc, cenario, ctx_dono):
    ctx_a = cenario["ctx_a"]
    ta = cenario["ta"]
    svc.desabilitar_modulo(ctx_a, ta.id, "RES-PLAY", "producao")
    svc.relogio.avancar(days=31)
    descartados = svc.processar_carencias(ctx_dono)
    assert any(d["modulo"] == "RES-PLAY" for d in descartados)
    assert ta.modulos["RES-PLAY@producao"]["dados_descartados"] is True
    with pytest.raises(ConflictError):
        svc.reativar_modulo(ctx_a, ta.id, "RES-PLAY", "producao")


def test_cota_alerta_e_estrangula_sem_descartar(svc, cenario):
    ta = cenario["ta"]
    svc.definir_cota(cenario["ctx_a"], ta.id, "eventos_por_segundo", 100, "producao")
    r1 = svc.registrar_consumo(ta.id, "eventos_por_segundo", 80, "producao")
    assert r1["nivel"] == "alerta_80"
    r2 = svc.registrar_consumo(ta.id, "eventos_por_segundo", 30, "producao")
    assert r2["estrangulado"] is True
    assert r2["consumo"] == 110


def test_cota_persistente_leva_a_restrito(svc, cenario):
    ta = cenario["ta"]
    svc.definir_cota(cenario["ctx_a"], ta.id, "eventos_por_segundo", 10, "producao")
    for _ in range(3):
        svc.registrar_consumo(ta.id, "eventos_por_segundo", 20, "producao")
    assert svc.store.tenants[ta.id].estado == EstadoTenant.RESTRITO


def test_cota_de_um_tenant_nao_afeta_o_vizinho(svc, cenario):
    ta, tb = cenario["ta"], cenario["tb"]
    svc.definir_cota(cenario["ctx_a"], ta.id, "eventos_por_segundo", 10, "producao")
    svc.registrar_consumo(ta.id, "eventos_por_segundo", 50, "producao")
    assert tb.cotas["producao"]["eventos_por_segundo"]["consumo"] == 0
    assert tb.cotas["producao"]["eventos_por_segundo"]["limite"] == 2000


def test_metrica_invalida_de_cota(svc, cenario):
    with pytest.raises(ValidationError):
        svc.definir_cota(cenario["ctx_a"], cenario["ta"].id, "metrica_inexistente", 10, "producao")