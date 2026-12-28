"""Semeadura de dados sintéticos do catálogo do módulo CTI."""
from __future__ import annotations

from .actors import AtorServico, CampanhaServico
from .attack_matrix import TtpServico
from .correlate import CorrelacaoServico
from .core import Sessao
from .hunting import CacaServico
from .indicators import IndicadorServico
from .sources import FonteServico


def semear_catalogo(sessao: Sessao, catalogo: dict) -> dict:
    resumo = {"fontes": 0, "indicadores": 0, "atores": 0, "campanhas": 0,
              "ttps": 0, "cacas": 0, "eventos": 0, "vinculos": 0}
    svc_fontes = FonteServico(sessao)
    mapa_fontes = {f["nome"]: f["id"] for f in svc_fontes.listar()}
    for f in catalogo.get("fontes", []):
        if f["nome"] in mapa_fontes:
            continue
        nova = svc_fontes.criar(nome=f["nome"], tipo=f["tipo"], confiabilidade=f["confiabilidade"],
                                cadencia_min=f.get("cadencia_min", 1440),
                                teto_disco_mb=f.get("teto_disco_mb", 64),
                                url_hint=f.get("url_hint"), ativo=f.get("ativo", True))
        mapa_fontes[f["nome"]] = nova["id"]
        resumo["fontes"] += 1

    svc_ind = IndicadorServico(sessao)
    for it in catalogo.get("indicadores", []):
        fonte_id = mapa_fontes.get(it.get("fonte")) or svc_fontes.listar()[0]["id"]
        svc_ind.registrar(tipo=it["tipo"], valor=it["valor"], source_id=fonte_id,
                          referencia=it.get("referencia", "catalogo-sintetico"),
                          confianca=it.get("confianca"), tlp=it.get("tlp", "AMBER"),
                          descricao=it.get("descricao"))
        resumo["indicadores"] += 1

    svc_atores = AtorServico(sessao)
    mapa_atores = {a["nome"]: a["id"] for a in svc_atores.listar()}
    for a in catalogo.get("atores", []):
        if a["nome"] in mapa_atores:
            continue
        novo = svc_atores.criar(nome=a["nome"], aliases=a.get("aliases"), descricao=a.get("descricao", ""),
                                sofisticacao=a.get("sofisticacao", "media"),
                                motivacao=a.get("motivacao", ""), paises=a.get("paises"),
                                setores=a.get("setores"))
        mapa_atores[a["nome"]] = novo["id"]
        resumo["atores"] += 1

    svc_camp = CampanhaServico(sessao)
    mapa_camp = {c["nome"]: c["id"] for c in svc_camp.listar()}
    for c in catalogo.get("campanhas", []):
        if c["nome"] in mapa_camp:
            continue
        nova = svc_camp.criar(nome=c["nome"], aliases=c.get("aliases"), descricao=c.get("descricao", ""),
                              ator_id=mapa_atores.get(c.get("ator")), inicio=c.get("inicio"),
                              fim=c.get("fim"))
        mapa_camp[c["nome"]] = nova["id"]
        resumo["campanhas"] += 1

    svc_ttp = TtpServico(sessao)
    existentes_ttp = {(t["technique_id"], t["ator_id"], t["campaign_id"]) for t in svc_ttp.listar()}
    for t in catalogo.get("ttps", []):
        ator_id = mapa_atores.get(t.get("ator"))
        camp_id = mapa_camp.get(t.get("campanha"))
        chave = (t["technique_id"], ator_id, camp_id)
        if chave in existentes_ttp:
            continue
        svc_ttp.registrar(t["technique_id"], ator_id=ator_id, campaign_id=camp_id,
                          fonte=t.get("fonte", "catalogo-sintetico"))
        resumo["ttps"] += 1

    for v in catalogo.get("vinculos", []):
        ind = next((i for i in svc_ind.listar({"texto": v["valor"]}, limite=50)["itens"]
                    if i["valor_norm"] == v["valor"].lower()), None)
        if not ind:
            continue
        if v.get("ator") and mapa_atores.get(v["ator"]):
            svc_atores.vincular(ind["id"], "ator", mapa_atores[v["ator"]], v.get("papel", "indica"))
            resumo["vinculos"] += 1
        if v.get("campanha") and mapa_camp.get(v["campanha"]):
            svc_atores.vincular(ind["id"], "campanha", mapa_camp[v["campanha"]], v.get("papel", "indica"))
            resumo["vinculos"] += 1

    svc_caca = CacaServico(sessao)
    for c in catalogo.get("cacas", []):
        svc_caca.criar(nome=c["nome"], hipotese=c.get("hipotese", ""),
                       technique_id=c.get("technique_id"), filtros=c.get("filtros"),
                       escopo=c.get("escopo"))
        resumo["cacas"] += 1

    svc_corr = CorrelacaoServico(sessao)
    for e in catalogo.get("eventos", []):
        svc_corr.ingerir_evento(e)
        resumo["eventos"] += 1
    return resumo