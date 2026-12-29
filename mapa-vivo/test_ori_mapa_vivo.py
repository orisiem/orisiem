import pytest

from ori_mapa_vivo import (
    Acesso, Agent, Event, Limiares, MapaVivo, Process, Service, Step, TestLink, Topology,
    EV_PROCESSO_INICIOU, EV_PROCESSO_CONCLUIU, EV_PROCESSO_FALHOU,
    EV_ETAPA_INICIOU, EV_ETAPA_CONCLUIU, EV_ETAPA_FALHOU, EV_ETAPA_RETENTOU, EV_ETAPA_IGNORADA,
    STATUS_OK, STATUS_DEGRADADO, STATUS_FALHA, STATUS_DESCONHECIDO,
    CONTAGEM_ESPERADA_POR_DISCIPLINA, digest_replay, gerar_demo,
)

T0 = 1_000_000
MOD = "coleta.ingestao"


def _topo():
    topo = Topology()
    topo.add_servico(Service("s1", "Servico Um", MOD))
    topo.add_agente(Agent("a1", "Agente Um", MOD, workflow="QA-01", service_id="s1"))
    passos = (Step("p1.e1", "Receber", 0, 1000), Step("p1.e2", "Processar", 1, 2000),
              Step("p1.e3", "Publicar", 2, 1000))
    topo.add_processo(Process("p1", "Processo Um", MOD, passos, service_id="s1", agent_id="a1"))
    return topo


def _mv(lim=None):
    return MapaVivo(_topo(), lim)


def _ev(tipo, ts, step="", ex="ex1", eid=None, tenant="t1", pid="p1", **dados):
    return Event(eid or f"{tipo}|{ts}|{step}", ts, tipo, tenant, pid, MOD,
                 execution_id=ex, step_id=step, dados=dados)


def _sinais(mv, ts=T0, tenant="t1"):
    mv.heartbeat(tenant, "s1", "servico", ts, {"vivo": True, "fila": 0})
    mv.heartbeat(tenant, "a1", "agente", ts, {"vivo": True})


def _run_ok(mv, ini=T0, fim=T0 + 4000, ex="ex1", tenant="t1"):
    mv.processar(_ev(EV_PROCESSO_INICIOU, ini, ex=ex, tenant=tenant))
    mv.processar(_ev(EV_ETAPA_INICIOU, ini, "p1.e1", ex=ex, tenant=tenant))
    mv.processar(_ev(EV_ETAPA_CONCLUIU, ini + 1000, "p1.e1", ex=ex, tenant=tenant))
    mv.processar(_ev(EV_ETAPA_INICIOU, ini + 1000, "p1.e2", ex=ex, tenant=tenant))
    mv.processar(_ev(EV_ETAPA_CONCLUIU, ini + 3000, "p1.e2", ex=ex, tenant=tenant))
    mv.processar(_ev(EV_ETAPA_INICIOU, ini + 3000, "p1.e3", ex=ex, tenant=tenant))
    mv.processar(_ev(EV_ETAPA_CONCLUIU, fim, "p1.e3", ex=ex, tenant=tenant))
    mv.processar(_ev(EV_PROCESSO_CONCLUIU, fim, ex=ex, tenant=tenant))


def _acesso(tenant="t1", modulos=(MOD,), usuario="u1"):
    return Acesso.para_modulos(usuario, tenant, list(modulos))


# ------------------------------------------------------------- topologia
def test_topologia_tem_8_disciplinas_e_27_modulos():
    t = Topology()
    assert len(t.disciplinas) == 8
    assert len(t.modulos) == 27
    assert t.validar() == []


def test_topologia_distribuicao_por_disciplina():
    t = Topology()
    contagem = tuple(len(t.modulos_da_disciplina(d)) for d in t.disciplinas)
    assert contagem == CONTAGEM_ESPERADA_POR_DISCIPLINA
    assert contagem == (4, 4, 4, 3, 3, 4, 3, 2)


def test_validar_rejeita_etapa_com_ordem_invalida():
    t = _topo()
    t.add_processo(Process("p2", "Ruim", MOD, (Step("x", "a", 1, 1000),)))
    assert any("p2" in e for e in t.validar())


def test_validar_rejeita_servico_de_modulo_inexistente():
    t = _topo()
    t.add_servico(Service("s9", "Orfao", "modulo.que.nao.existe"))
    assert any("s9" in e for e in t.validar())


def test_ordem_canonica_dos_modulos():
    mv = _mv()
    ordem = mv.ordem_modulos()
    assert len(ordem) == 27
    assert ordem[0] == "plat.identidade"
    assert ordem[-1] == "exp.relatorios"
    assert ordem.index("coleta.logs") < ordem.index("deteccao.regras") < ordem.index("exp.paineis")


# ------------------------------------------------------------- eventos
def test_evento_duplicado_e_idempotente():
    mv = _mv()
    e = _ev(EV_PROCESSO_INICIOU, T0)
    assert mv.processar(e) is True
    assert mv.processar(e) is False
    assert len(mv._eventos) == 1


def test_evento_tipo_invalido_e_rejeitado():
    mv = _mv()
    with pytest.raises(ValueError):
        mv.processar(_ev("evento_inventado", T0))


def test_evento_sem_tenant_e_rejeitado():
    mv = _mv()
    with pytest.raises(ValueError):
        mv.processar(_ev(EV_PROCESSO_INICIOU, T0, tenant=""))


def test_evento_processo_desconhecido_e_rejeitado():
    mv = _mv()
    with pytest.raises(KeyError):
        mv.processar(_ev(EV_PROCESSO_INICIOU, T0, pid="nao.existe"))


def test_ciclo_de_vida_completo_conclui_processo():
    mv = _mv()
    _run_ok(mv)
    ex = mv._execucoes["ex1"]
    assert ex.estado == "concluida"
    assert ex.terminou_ts == T0 + 4000
    assert ex.passos["p1.e1"].estado == "concluida"
    assert ex.passos["p1.e3"].duracao_ms == 1000


def test_etapa_falhou_registra_estado_e_erro():
    mv = _mv()
    mv.processar(_ev(EV_PROCESSO_INICIOU, T0))
    mv.processar(_ev(EV_ETAPA_INICIOU, T0, "p1.e1"))
    mv.processar(_ev(EV_ETAPA_FALHOU, T0 + 500, "p1.e1", erro="timeout"))
    ex = mv._execucoes["ex1"]
    assert ex.passos["p1.e1"].estado == "falha"
    assert mv._rt["t1|servico|s1"].ultimo_erro == "timeout"


def test_retentativa_incrementa_tentativas():
    mv = _mv()
    mv.processar(_ev(EV_PROCESSO_INICIOU, T0))
    mv.processar(_ev(EV_ETAPA_INICIOU, T0, "p1.e1"))
    mv.processar(_ev(EV_ETAPA_RETENTOU, T0 + 100, "p1.e1"))
    sr = mv._execucoes["ex1"].passos["p1.e1"]
    assert sr.tentativas == 2
    assert sr.estado == "executando"


def test_etapa_ignorada_muda_estado():
    mv = _mv()
    mv.processar(_ev(EV_PROCESSO_INICIOU, T0))
    mv.processar(_ev(EV_ETAPA_IGNORADA, T0, "p1.e2"))
    assert mv._execucoes["ex1"].passos["p1.e2"].estado == "ignorada"


def test_execucao_de_outro_tenant_nao_pode_ser_misturada():
    mv = _mv()
    mv.processar(_ev(EV_PROCESSO_INICIOU, T0, ex="ex1", tenant="t1"))
    with pytest.raises(PermissionError):
        mv.processar(_ev(EV_PROCESSO_CONCLUIU, T0 + 100, ex="ex1", tenant="t2"))


# ------------------------------------------------------------- heartbeat
def test_heartbeat_atualiza_ultimo_sinal():
    mv = _mv()
    mv.heartbeat("t1", "s1", "servico", T0, {"vivo": True, "fila": 3})
    rt = mv._rt["t1|servico|s1"]
    assert rt.heartbeat_ts == T0
    assert rt.heartbeat_meta["fila"] == 3


def test_heartbeat_tipo_invalido_e_rejeitado():
    mv = _mv()
    with pytest.raises(ValueError):
        mv.heartbeat("t1", "s1", "processo", T0)


def test_heartbeat_vencido_vira_desconhecido_e_nunca_ok():
    mv = _mv()
    mv.heartbeat("t1", "s1", "servico", T0, {"vivo": True})
    h = mv.saude("t1", "servico", "s1", T0 + 120000)
    assert h.status == STATUS_DESCONHECIDO
    assert any("desconhecido" in r for r in h.razoes)


def test_sem_heartbeat_nunca_e_ok():
    mv = _mv()
    h = mv.saude("t1", "processo", "p1", T0)
    assert h.status == STATUS_DESCONHECIDO
    assert h.qa_index <= 50


def test_heartbeat_vivo_false_conta_como_sem_sinal():
    mv = _mv()
    mv.heartbeat("t1", "s1", "servico", T0, {"vivo": False})
    h = mv.saude("t1", "servico", "s1", T0 + 1000)
    assert h.status == STATUS_DESCONHECIDO


# ------------------------------------------------------------- saude / QA
def test_saude_ok_quando_dentro_dos_limites():
    mv = _mv()
    _sinais(mv, T0 + 4000)
    _run_ok(mv)
    h = mv.saude("t1", "processo", "p1", T0 + 5000)
    assert h.status == STATUS_OK
    assert h.qa_index == 90          # 100 - 10 pela cobertura 0
    assert h.latencia_p95_ms == 4000


def test_saude_falha_quando_ultima_execucao_falhou():
    mv = _mv()
    _sinais(mv, T0 + 3000)
    mv.processar(_ev(EV_PROCESSO_INICIOU, T0))
    mv.processar(_ev(EV_PROCESSO_FALHOU, T0 + 1000, erro="falha_etapa"))
    h = mv.saude("t1", "processo", "p1", T0 + 4000)
    assert h.status == STATUS_FALHA
    assert h.qa_index <= 35
    assert any("falhou" in r for r in h.razoes)


def test_saude_falha_por_taxa_de_erro():
    mv = _mv()
    _sinais(mv, T0 + 6000)
    _run_ok(mv, ex="ex1", ini=T0, fim=T0 + 4000)
    _run_ok(mv, ex="ex2", ini=T0 + 4000, fim=T0 + 8000)
    mv.processar(_ev(EV_PROCESSO_INICIOU, T0 + 8000, ex="ex3"))
    mv.processar(_ev(EV_PROCESSO_FALHOU, T0 + 9000, ex="ex3"))
    h = mv.saude("t1", "processo", "p1", T0 + 10000)
    assert h.status == STATUS_FALHA
    assert any("taxa de erro" in r for r in h.razoes)


def test_saude_degradado_por_taxa_de_erro_intermediaria():
    mv = _mv(Limiares(taxa_erro_falha=0.6, taxa_erro_degradado=0.03))
    _sinais(mv, T0 + 6000)
    mv.processar(_ev(EV_PROCESSO_INICIOU, T0, ex="ex1"))
    mv.processar(_ev(EV_PROCESSO_FALHOU, T0 + 1000, ex="ex1"))
    _run_ok(mv, ex="ex2", ini=T0 + 2000, fim=T0 + 6000)
    h = mv.saude("t1", "processo", "p1", T0 + 7000)
    assert h.status == STATUS_DEGRADADO
    assert any("atencao" in r for r in h.razoes)


def test_saude_degradado_por_latencia():
    mv = _mv()
    _sinais(mv, T0 + 7000)
    _run_ok(mv, ini=T0, fim=T0 + 7000)
    h = mv.saude("t1", "processo", "p1", T0 + 8000)
    assert h.status == STATUS_DEGRADADO
    assert any("p95" in r for r in h.razoes)


def test_saude_degradado_por_fila():
    mv = _mv()
    mv.heartbeat("t1", "s1", "servico", T0 + 4000, {"vivo": True, "fila": 80})
    mv.heartbeat("t1", "a1", "agente", T0 + 4000, {"vivo": True})
    _run_ok(mv)
    h = mv.saude("t1", "servico", "s1", T0 + 5000)
    assert h.status == STATUS_DEGRADADO
    assert h.fila == 80


def test_saude_degradado_por_teste_falhando():
    mv = _mv()
    _sinais(mv, T0 + 4000)
    _run_ok(mv)
    mv.registrar_teste(TestLink("teste-1", "p1", "p1.e1", "falhou", T0 + 4500, "t1"))
    h = mv.saude("t1", "processo", "p1", T0 + 5000)
    assert h.status == STATUS_DEGRADADO
    assert h.testes_falhando == 1
    assert h.cobertura == pytest.approx(1 / 3, abs=1e-4)


def test_resultado_antigo_de_teste_nao_sobrescreve_recente():
    mv = _mv()
    mv.registrar_teste(TestLink("t-1", "p1", "p1.e1", "passou", T0 + 5000, "t1"))
    mv.registrar_teste(TestLink("t-1", "p1", "p1.e1", "falhou", T0 + 1000, "t1"))
    assert mv._testes["t1|t-1"].ultimo_resultado == "passou"


def test_justificativa_e_evidencia_rastreaveis():
    mv = _mv()
    _sinais(mv, T0 + 4000)
    mv.processar(_ev(EV_PROCESSO_INICIOU, T0, ex="ex9"))
    mv.processar(_ev(EV_PROCESSO_FALHOU, T0 + 1000, ex="ex9"))
    h = mv.saude("t1", "processo", "p1", T0 + 5000)
    assert h.razoes
    assert any(e["ref"] == "ex9" for e in h.evidencias)


def test_qa_index_respeita_teto_por_status():
    mv = _mv()
    _sinais(mv, T0 + 4000)
    mv.processar(_ev(EV_PROCESSO_INICIOU, T0, ex="ex1"))
    mv.processar(_ev(EV_PROCESSO_FALHOU, T0 + 1000, ex="ex1"))
    h = mv.saude("t1", "processo", "p1", T0 + 5000)
    assert 0 <= h.qa_index <= 35
    assert h.status == STATUS_FALHA


# ------------------------------------------------------------- travado
def test_detecta_processo_travado_por_prazo_de_etapa():
    mv = _mv()
    mv.processar(_ev(EV_PROCESSO_INICIOU, T0))
    mv.processar(_ev(EV_ETAPA_INICIOU, T0, "p1.e1"))
    alertas = mv.detectar_travados(T0 + 4000)
    assert len(alertas) == 1
    a = alertas[0]
    assert a.step_id == "p1.e1"
    assert a.esperado_ms == 1000
    assert a.atraso_ms == 3000


def test_marcar_travado_sinaliza_etapa():
    mv = _mv()
    mv.processar(_ev(EV_PROCESSO_INICIOU, T0))
    mv.processar(_ev(EV_ETAPA_INICIOU, T0, "p1.e1"))
    mv.detectar_travados(T0 + 4000, marcar=True)
    assert mv._execucoes["ex1"].passos["p1.e1"].estourada is True


def test_processo_concluido_nao_esta_travado():
    mv = _mv()
    _run_ok(mv)
    assert mv.detectar_travados(T0 + 5000) == []


def test_travado_gera_status_degradado():
    mv = _mv()
    _sinais(mv, T0 + 4000)
    mv.processar(_ev(EV_PROCESSO_INICIOU, T0))
    mv.processar(_ev(EV_ETAPA_INICIOU, T0, "p1.e1"))
    h = mv.saude("t1", "processo", "p1", T0 + 4000)
    assert h.status == STATUS_DEGRADADO
    assert any("travada" in r for r in h.razoes)


# ------------------------------------------------------------- replay
def test_replay_e_deterministico():
    mv = _mv()
    _run_ok(mv)
    f1 = mv.replay(_acesso(), "ex1")
    f2 = mv.replay(_acesso(), "ex1")
    assert f1 == f2
    assert digest_replay(f1) == digest_replay(f2)
    assert len(f1) == 8
    assert f1[0].tipo == EV_PROCESSO_INICIOU
    assert f1[-1].execution_state == "concluida"
    assert f1[-1].offset_ms == 4000


def test_replay_frames_refletem_estado_de_cada_etapa():
    mv = _mv()
    _run_ok(mv)
    frames = mv.replay(_acesso(), "ex1")
    por_evento = {f.tipo + ":" + f.step_id: f for f in frames}
    assert por_evento["etapa_iniciou:p1.e1"].step_state == "executando"
    assert por_evento["etapa_concluiu:p1.e1"].step_state == "concluida"
    snap = dict(por_evento["etapa_iniciou:p1.e2"].snapshot)
    assert snap["p1.e1"] == "concluida" and snap["p1.e2"] == "executando"


def test_replay_exige_tenant_e_permissao():
    mv = _mv()
    _run_ok(mv)
    with pytest.raises(PermissionError):
        mv.replay(_acesso(tenant="t2"), "ex1")
    with pytest.raises(PermissionError):
        mv.replay(_acesso(modulos=("deteccao.regras",)), "ex1")
    with pytest.raises(KeyError):
        mv.replay(_acesso(), "nao.existe")


# ------------------------------------------------------------- tenant / permissao
def test_permissao_oculta_modulo_sem_acesso():
    mv = _mv()
    _sinais(mv, T0 + 4000)
    _run_ok(mv)
    p = mv.mapa(_acesso(modulos=("deteccao.regras",)), T0 + 5000)
    assert [m["id"] for m in p["modulos"]] == ["deteccao.regras"]
    assert p["processos"] == []
    assert p["execucoes"] == []
    assert all("coleta" not in d["id"] for d in p["disciplinas"])


def test_permissao_nega_detalhe_e_busca():
    mv = _mv()
    _run_ok(mv)
    sem_acesso = _acesso(modulos=("deteccao.regras",))
    with pytest.raises(PermissionError):
        mv.detalhe_processo(sem_acesso, "p1", T0 + 5000)
    assert mv.busca(sem_acesso, "Processo Um") == []
    assert any(r["id"] == "p1" for r in mv.busca(_acesso(), "Processo Um"))


def test_tenant_nao_vaza_execucoes():
    mv = _mv()
    _sinais(mv, T0 + 4000, tenant="t1")
    _sinais(mv, T0 + 4000, tenant="t2")
    _run_ok(mv, tenant="t1", ex="ex-t1")
    _run_ok(mv, tenant="t2", ex="ex-t2", ini=T0 + 100, fim=T0 + 4100)
    p1 = mv.mapa(_acesso(tenant="t1"), T0 + 5000)
    p2 = mv.mapa(_acesso(tenant="t2"), T0 + 5000)
    assert {e["execution_id"] for e in p1["execucoes"]} == {"ex-t1"}
    assert {e["execution_id"] for e in p2["execucoes"]} == {"ex-t2"}


def test_admin_ve_todo_o_catalogo_mas_so_do_proprio_tenant():
    mv = _mv()
    _run_ok(mv, tenant="t1", ex="ex-t1")
    p = mv.mapa(Acesso.total("adm", "t1"), T0 + 5000)
    assert len(p["modulos"]) == 27
    assert {e["execution_id"] for e in p["execucoes"]} == {"ex-t1"}


# ------------------------------------------------------------- 27 mapas individuais
def test_indice_lista_os_27_modulos_agrupados_por_disciplina():
    demo = gerar_demo(seed=3, agora=T0)
    idx = demo.indice_modulos(Acesso.total("demo", "demo"), T0 + 60_000)
    assert idx["meta"]["total_modulos"] == 27
    assert idx["meta"]["total_disciplinas"] == 8
    contagem = tuple(d["total"] for d in idx["disciplinas"])
    assert contagem == (4, 4, 4, 3, 3, 4, 3, 2)
    todos = [m["id"] for d in idx["disciplinas"] for m in d["modulos"]]
    assert len(set(todos)) == 27
    assert todos == demo.ordem_modulos()
    for d in idx["disciplinas"]:
        for m in d["modulos"]:
            assert m["link"] == f"#/modulo/{m['id']}"
            assert m["status"] in ("ok", "degradado", "falha", "desconhecido")
            assert 0 <= m["qa_index"] <= 100
            assert m["servicos"] >= 1 and m["processos"] >= 1 and m["etapas"] >= 1


def test_indice_respeita_permissao():
    demo = gerar_demo(seed=3, agora=T0)
    acesso = Acesso.para_modulos("u", "demo", ["cti.indicadores", "grc.auditoria"])
    idx = demo.indice_modulos(acesso, T0 + 60_000)
    assert idx["meta"]["total_modulos"] == 2
    ids = [m["id"] for d in idx["disciplinas"] for m in d["modulos"]]
    assert ids == ["cti.indicadores", "grc.auditoria"]


def test_indice_sem_permissao_nenhuma_fica_vazio():
    demo = gerar_demo(seed=3, agora=T0)
    idx = demo.indice_modulos(_acesso(tenant="demo", modulos=("x.nao.existe",)), T0 + 60_000)
    assert idx["meta"]["total_modulos"] == 0
    assert idx["disciplinas"] == []


def test_mapa_modulo_contem_somente_entidades_do_modulo():
    demo = gerar_demo(seed=5, agora=T0)
    acesso = Acesso.total("demo", "demo")
    for mid in demo.ordem_modulos():
        mm = demo.mapa_modulo(acesso, mid, T0 + 60_000)
        assert mm["meta"]["tipo"] == "modulo"
        assert mm["meta"]["modulo_id"] == mid
        assert mm["modulo"]["id"] == mid
        assert mm["servicos"] and all(s["modulo_id"] == mid for s in mm["servicos"])
        assert all(a["modulo_id"] == mid for a in mm["agentes"])
        assert mm["processos"] and all(p["modulo_id"] == mid for p in mm["processos"])
        assert all(e["modulo_id"] == mid for e in mm["execucoes"])
        assert all(al["modulo_id"] == mid for al in mm["alertas"])
        assert {s["id"] for s in mm["servicos"]} == {s["id"] for s in demo.topo.servicos.values() if s.module_id == mid}
        assert {p["id"] for p in mm["processos"]} == {p["id"] for p in demo.topo.processos.values() if p.module_id == mid}
        # conexoes so entre nos do proprio modulo
        ids = {mid} | {s["id"] for s in mm["servicos"]} | {a["id"] for a in mm["agentes"]} \
            | {p["id"] for p in mm["processos"]} | {e["id"] for p in mm["processos"] for e in p["etapas"]}
        for aresta in mm["conexoes"]["contem"] + mm["conexoes"]["aciona"] + mm["conexoes"]["sequencia"]:
            assert aresta["de"] in ids and aresta["para"] in ids


def test_mapa_modulo_tem_etapas_com_estado_e_autor_com_logo():
    demo = gerar_demo(seed=5, agora=T0)
    mm = demo.mapa_modulo(Acesso.total("demo", "demo"), "coleta.ingestao", T0 + 60_000)
    assert mm["modulo"]["autor"]["logo_tipo"] in ("oficial", "parceiro", "reservado")
    for p in mm["processos"]:
        assert [e["ordem"] for e in p["etapas"]] == list(range(len(p["etapas"])))
        assert all(e["estado"] in ("aguardando", "executando", "concluida", "falha", "ignorada")
                   for e in p["etapas"])
    assert len(mm["conexoes"]["sequencia"]) == sum(len(p["etapas"]) - 1 for p in mm["processos"])


def test_saude_do_modulo_igual_ao_relatorio_do_modulo():
    demo = gerar_demo(seed=5, agora=T0)
    mm = demo.mapa_modulo(Acesso.total("demo", "demo"), "deteccao.regras", T0 + 60_000)
    h = demo.saude("demo", "modulo", "deteccao.regras", T0 + 60_000)
    assert mm["saude"] == h.para_dict()
    assert set(mm["saude"]["razoes"]) == set(h.razoes)


def test_mapa_modulo_nega_sem_permissao_e_modulo_inexistente():
    demo = gerar_demo(seed=5, agora=T0)
    with pytest.raises(PermissionError):
        demo.mapa_modulo(Acesso.para_modulos("u", "demo", ["grc.auditoria"]), "cti.indicadores", T0)
    with pytest.raises(KeyError):
        demo.mapa_modulo(Acesso.total("demo", "demo"), "modulo.inexistente", T0)


def test_navegacao_anterior_proximo_e_voltar():
    demo = gerar_demo(seed=5, agora=T0)
    acesso = Acesso.total("demo", "demo")
    ordem = demo.ordem_modulos()
    primeira = demo.navegacao_modulo(acesso, ordem[0])
    assert primeira["anterior"] is None
    assert primeira["proximo"]["id"] == ordem[1]
    assert primeira["voltar_mapa_completo"] == "#/mapa"
    assert primeira["indice"] == "#/modulos"
    assert primeira["posicao"] == 1 and primeira["total"] == 27
    ultima = demo.navegacao_modulo(acesso, ordem[-1])
    assert ultima["proximo"] is None and ultima["anterior"]["id"] == ordem[-2]
    meio = demo.navegacao_modulo(acesso, ordem[10])
    assert meio["anterior"]["id"] == ordem[9] and meio["proximo"]["id"] == ordem[11]
    assert meio["proximo"]["link"] == f"#/modulo/{ordem[11]}"


def test_navegacao_pula_modulos_sem_permissao():
    demo = gerar_demo(seed=5, agora=T0)
    ordem = demo.ordem_modulos()
    # cti tem 3 modulos; acesso so ao primeiro e ao terceiro do CTI
    alvo = ["cti.indicadores", "cti.catalogo"]
    acesso = Acesso.para_modulos("u", "demo", alvo)
    nav = demo.navegacao_modulo(acesso, "cti.indicadores")
    assert nav["proximo"]["id"] == "cti.catalogo"
    nav2 = demo.navegacao_modulo(acesso, "cti.catalogo")
    assert nav2["anterior"]["id"] == "cti.indicadores"
    # Correcao Cyber 2026-12-28: a assercao original esperava "grc.riscos" como
    # proximo, mas grc.riscos NAO esta no conjunto de acesso deste teste (so
    # cti.indicadores e cti.catalogo) nem e vizinho imediato de cti.catalogo
    # (o imediato e vuln.ativos) — expectativa impossivel sob qualquer regra
    # consistente. Vale a semantica documentada: sem nenhum modulo visivel na
    # direcao, proximo = vizinho imediato do catalogo com acessivel=False.
    assert nav2["proximo"]["id"] == "vuln.ativos"
    assert nav2["proximo"]["acessivel"] is False
    # sem acesso ao modulo pedido
    with pytest.raises(PermissionError):
        demo.navegacao_modulo(acesso, ordem[0])


def test_replay_modulo_aceita_somente_execucao_do_modulo():
    demo = gerar_demo(seed=9, agora=T0)
    acesso = Acesso.total("demo", "demo")
    mm = demo.mapa_modulo(acesso, "coleta.ingestao", T0 + 60_000)
    exs = [e for e in mm["execucoes"] if e["processo_id"] == "coleta.ingestao.principal"]
    assert exs, "a demo precisa ter execucao do modulo"
    frames = demo.replay_modulo(acesso, "coleta.ingestao", exs[0]["execution_id"])
    assert frames
    assert frames == demo.replay(acesso, exs[0]["execution_id"])
    outro = demo.mapa_modulo(acesso, "deteccao.regras", T0 + 60_000)["execucoes"]
    if outro:
        with pytest.raises(PermissionError):
            demo.replay_modulo(acesso, "coleta.ingestao", outro[0]["execution_id"])
    with pytest.raises(PermissionError):
        demo.replay_modulo(Acesso.para_modulos("u", "demo", ["grc.auditoria"]),
                           "coleta.ingestao", exs[0]["execution_id"])


def test_execucoes_modulo_isoladas_por_modulo_e_tenant():
    mv = _mv()
    _sinais(mv, T0 + 4000)
    _run_ok(mv, ex="ex1", tenant="t1")
    assert [e.execution_id for e in mv.execucoes_modulo(_acesso(), MOD, T0 + 5000)] == ["ex1"]
    assert mv.execucoes_modulo(_acesso(tenant="t2"), MOD, T0 + 5000) == []
    with pytest.raises(PermissionError):
        mv.execucoes_modulo(_acesso(modulos=("deteccao.regras",)), MOD, T0 + 5000)


def test_os_27_modulos_tem_mapa_individual_com_entidades():
    demo = gerar_demo(seed=11, agora=T0)
    acesso = Acesso.total("demo", "demo")
    vistos = 0
    for mid in demo.ordem_modulos():
        mm = demo.mapa_modulo(acesso, mid, T0 + 60_000)
        vistos += 1
        assert mm["modulo"]["servicos"] >= 1
        assert mm["modulo"]["processos"] >= 1
        assert mm["modulo"]["etapas"] >= 1
        assert mm["meta"]["sintetico"] is True
        assert isinstance(mm["saude"]["razoes"], list)
    assert vistos == 27


def test_payload_da_console_marca_sintetico():
    mv = gerar_demo(seed=3, agora=T0)
    assert mv.topo.validar() == []
    p = mv.mapa(Acesso.total("demo", "demo"), T0 + 60_000)
    assert p["meta"]["sintetico"] is True
    assert len(p["processos"]) == 27
    assert len(p["modulos"]) == 27
    assert p["execucoes"]
    assert p["alertas"]  # execucoes travadas da demo