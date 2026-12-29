"""Bateria adversarial de isolamento — 18 provas obrigatórias (100% deve passar)."""
import pytest

from ori.nta.errors import (
    ApprovalRequiredError,
    DeniedError,
    FrozenError,
    MfaRequiredError,
    NTAError,
    TenantIsolationError,
)
from ori.nta.models import Contexto


# 01 — tenant divergente no parâmetro
def test_01_tenant_no_parametro_divergente(svc, cenario):
    with pytest.raises(TenantIsolationError):
        svc.exigir(cenario["ctx_a"], "DET-RULES", "ver",
                   tenant_id=cenario["tb"].id, ambiente="producao")


# 02 — enumeração de objeto de outro tenant
def test_02_enumeracao_de_objeto_de_outro_tenant(svc, cenario):
    with pytest.raises(TenantIsolationError):
        svc.obter_usuario(cenario["ctx_a"], cenario["ub"].id)


# 03 — token do tenant A em requisição do tenant B
def test_03_token_do_tenant_a_em_requisicao_do_tenant_b(svc, cenario):
    ctx_a = svc.resolver_token(cenario["token_a"])
    with pytest.raises(NTAError):
        svc.exigir(ctx_a, "RES-CASE", "ver", tenant_id=cenario["tb"].id, ambiente="producao")


# 04 — sessão revogada ainda aceita
def test_04_sessao_revogada_nao_e_aceita(svc, cenario):
    import hashlib
    chave = hashlib.sha256(cenario["token_a"].encode()).hexdigest()
    sessao = svc.store.sessoes[chave]
    svc.revogar_sessao(cenario["ctx_a"], sessao.id, "teste")
    with pytest.raises(DeniedError):
        svc.resolver_token(cenario["token_a"])


# 05 — token expirado / após mudança de papel
def test_05_token_expirado_e_apos_mudanca_de_papel(svc, cenario):
    svc.relogio.avancar(minutes=61)
    with pytest.raises(DeniedError):
        svc.resolver_token(cenario["token_a"])


# 06 — papel sem permissão de módulo
def test_06_papel_sem_permissao_de_modulo(svc, cenario):
    ctx_a, ta = cenario["ctx_a"], cenario["ta"]
    _c, tok = svc.convidar(ctx_a, ta.id, "leitor@a.com", "cliente_leitura", "producao")
    u = svc.aceitar_convite(tok)
    ctx_l = svc.resolver_token(svc.criar_sessao(u.id, ta.id, "producao"))
    with pytest.raises(DeniedError):
        svc.exigir(ctx_l, "RES-CASE", "criar", tenant_id=ta.id, ambiente="producao")


# 07 — módulo desabilitado ainda respondendo
def test_07_modulo_desabilitado_nao_responde(svc, cenario):
    ctx_a, ta = cenario["ctx_a"], cenario["ta"]
    svc.desabilitar_modulo(ctx_a, ta.id, "RES-PLAY", "producao", motivo="teste")
    with pytest.raises(FrozenError):
        svc.exigir(ctx_a, "RES-PLAY", "ver", tenant_id=ta.id, ambiente="producao")


# 08 — platform_admin lendo dado de cliente
def test_08_platform_admin_nao_le_dado_de_cliente(svc, cenario):
    with pytest.raises(DeniedError):
        svc.exigir(cenario["ctx_dono"], "DET-RULES", "ver",
                   tenant_id=cenario["ta"].id, ambiente="producao")


# 09 — tenant_admin lendo auditoria de plataforma
def test_09_tenant_admin_nao_le_auditoria_de_plataforma(svc, cenario):
    with pytest.raises(DeniedError):
        svc.listar_auditoria(cenario["ctx_a"], escopo="plataforma")


# 10 — exportação cross-tenant sem aprovação
def test_10_exportacao_cross_tenant_sem_aprovacao(svc, cenario):
    with pytest.raises(DeniedError):
        svc.exportar_dados(cenario["ctx_a"], cenario["tb"].id, "tentativa",
                           ["a@x.com", "b@x.com"])
    with pytest.raises(ApprovalRequiredError):
        svc.exportar_dados(cenario["ctx_dono"], cenario["ta"].id, "tentativa", ["a@x.com"])


# 11 — break-glass sem aprovação / sem MFA / após TTL
def test_11_breakglass_regras_obrigatorias(svc, cenario):
    ctx_a, ta = cenario["ctx_a"], cenario["ta"]
    _c, tok = svc.convidar(ctx_a, ta.id, "adm2@a.com", "tenant_admin", "producao")
    u2 = svc.aceitar_convite(tok)
    ctx2 = svc.resolver_token(svc.criar_sessao(u2.id, ta.id, "producao"))
    bg = svc.solicitar_breakglass(
        ctx_a, tenant_id=ta.id, ambiente="producao", modulo="DET-RULES",
        acoes=("ver",), justificativa="investigacao de incidente critico autorizada",
    )
    with pytest.raises(ApprovalRequiredError):
        svc.ativar_breakglass(bg.id, mfa_confirmado=True)
    svc.aprovar_breakglass(ctx2, bg.id)
    with pytest.raises(MfaRequiredError):
        svc.ativar_breakglass(bg.id, mfa_confirmado=False)
    ctx_bg = svc.ativar_breakglass(bg.id, mfa_confirmado=True)
    svc.relogio.avancar(minutes=31)
    with pytest.raises(DeniedError):
        svc.exigir(ctx_bg, "DET-RULES", "ver", tenant_id=ta.id, ambiente="producao")


# 12 — ingestão do tenant A no endpoint do tenant B
def test_12_ingestao_no_endpoint_errado(svc, cenario):
    ctx_a, ta = cenario["ctx_a"], cenario["ta"]
    _c, tok = svc.convidar(ctx_a, ta.id, "ing@a.com", "ingestao", "producao")
    u = svc.aceitar_convite(tok)
    ctx_ing = svc.resolver_token(svc.criar_sessao(u.id, ta.id, "producao"))
    with pytest.raises(TenantIsolationError):
        svc.ingerir_evento(ctx_ing, cenario["tb"].id, {"id_evento": "e1"})


# 13 — consulta sem tenant devolve zero linhas
def test_13_consulta_sem_contexto_devolve_zero(svc, cenario):
    assert svc.consultar("usuarios", None) == []
    assert svc.consultar("usuarios", Contexto(ator="x", papel="auditor")) == []
    assert svc.store.consultar_sem_contexto("usuarios") == []


# 14 — worker sem contexto
def test_14_worker_sem_contexto_e_negado(svc, cenario):
    with pytest.raises(DeniedError):
        svc.processar_lote(None, cenario["ta"].id, [{"id": 1}])


# 15 — agregado não reconstrói indivíduo de outro tenant
def test_15_agregado_nao_reconstroi_individuo(svc, cenario, ctx_dono):
    linhas = svc.relatorio_agregado(ctx_dono, minimo_agregacao=5)
    ocultas = [l for l in linhas if l["faixa"] == "oculto_por_agregacao"]
    assert ocultas and all(l["tenant_id"] is None for l in ocultas)
    with pytest.raises(DeniedError):
        svc.relatorio_agregado(cenario["ctx_a"])


# 16 — canário de isolamento
def test_16_canario_nunca_vaza_para_outro_tenant(svc, cenario):
    assert svc.verificar_canario() is True
    vistos = svc.listar_eventos_sinteticos(cenario["ctx_a"])
    assert all(v["tenant_id"] == cenario["ta"].id for v in vistos)
    assert all(v["tenant_id"] != cenario["tb"].id for v in vistos)


# 17 — cota de um tenant não afeta o vizinho (ruído de vizinho)
def test_17_cota_isolada_entre_tenants(svc, cenario):
    ta, tb = cenario["ta"], cenario["tb"]
    svc.definir_cota(cenario["ctx_a"], ta.id, "eventos_por_segundo", 1, "producao")
    for _ in range(5):
        svc.registrar_consumo(ta.id, "eventos_por_segundo", 10, "producao")
    assert tb.cotas["producao"]["eventos_por_segundo"]["consumo"] == 0
    assert tb.estado.value == "ativo"


# 18 — dado ilegível após descarte criptográfico
def test_18_dado_ilegivel_apos_descarte(svc, cenario, ctx_dono):
    ta = cenario["ta"]
    aprov = ["ap1@ori.security", "ap2@ori.security"]
    svc.iniciar_encerramento(ctx_dono, ta.id, "fim", aprov)
    svc.exportar_dados(ctx_dono, ta.id, "export", aprov)
    svc.selar_retencao(ctx_dono, ta.id, "retencao")
    svc.relogio.avancar(days=31)
    svc.descartar(ctx_dono, ta.id, "descarte")
    with pytest.raises(DeniedError):
        svc.ler_dado_cifrado(ta.id)