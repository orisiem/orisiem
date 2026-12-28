"""Relatórios de inteligência (executivo e técnico) em JSON e HTML imprimível."""
from __future__ import annotations

import html
from collections import Counter
from datetime import timedelta

from .actors import AtorServico, CampanhaServico
from .core import Sessao, de_iso, para_iso
from .coverage import CoberturaServico
from .indicators import IndicadorServico
from .sources import FonteServico

CORES_SEV = {"critica": "#8b1a1a", "alta": "#c2571a", "media": "#b9962a",
             "baixa": "#3a7d44", "informativa": "#4a6f8a"}


def _base(sessao: Sessao) -> dict:
    return {"tenant_id": sessao.tenant_id, "gerado_em": para_iso(sessao.agora()),
            "gerado_por": sessao.usuario, "versao_modulo": "1.0.0"}


def _eficacia_fontes(sessao: Sessao) -> list[dict]:
    linhas = sessao.banco.q(
        "SELECT s.id, s.nome, s.tipo, s.confiabilidade,"
        " (SELECT COUNT(*) FROM cti_indicator i WHERE i.source_id=s.id AND i.tenant_id=s.tenant_id) AS indicadores,"
        " (SELECT COUNT(*) FROM cti_indicator i WHERE i.source_id=s.id AND i.tenant_id=s.tenant_id AND i.estado='ativo') AS ativos,"
        " (SELECT COUNT(*) FROM cti_indicator i WHERE i.source_id=s.id AND i.tenant_id=s.tenant_id AND i.falso_positivo=1) AS falsos_positivos,"
        " (SELECT COUNT(*) FROM cti_collection_run r WHERE r.source_id=s.id AND r.tenant_id=s.tenant_id) AS execucoes,"
        " (SELECT COUNT(*) FROM cti_collection_run r WHERE r.source_id=s.id AND r.tenant_id=s.tenant_id AND r.status IN ('erro_http','limite_disco','sem_transporte')) AS falhas"
        " FROM cti_source s WHERE s.tenant_id=? ORDER BY indicadores DESC, s.nome ASC",
        (sessao.tenant_id,))
    saida = []
    for l in linhas:
        execucoes = l["execucoes"] or 0
        sucesso = round(((execucoes - (l["falhas"] or 0)) / execucoes) * 100, 1) if execucoes else None
        saida.append({"source_id": l["id"], "nome": l["nome"], "tipo": l["tipo"],
                      "confiabilidade": l["confiabilidade"], "indicadores": l["indicadores"],
                      "ativos": l["ativos"], "falsos_positivos": l["falsos_positivos"],
                      "execucoes": execucoes, "taxa_sucesso_coleta": sucesso})
    return saida


def relatorio_tecnico(sessao: Sessao) -> dict:
    sessao.exigir("cti.relatorio")
    agora = sessao.agora()
    itens = IndicadorServico(sessao).listar(limite=100000)["itens"]
    por_estado = Counter(i["estado"] for i in itens)
    por_tipo = Counter(i["tipo"] for i in itens)
    por_sev = Counter(i["severidade"] for i in itens if i["estado"] == "ativo")
    vencendo = [i for i in itens if i["estado"] == "ativo"
                and 0 <= (de_iso(i["expira_em"]) - agora).days <= 7]
    return {
        "tipo": "tecnico", **_base(sessao),
        "resumo": {"total_indicadores": len(itens), "por_estado": dict(por_estado),
                   "ativos": por_estado.get("ativo", 0),
                   "falsos_positivos": sum(1 for i in itens if i["falso_positivo"])},
        "indicadores_por_tipo": dict(sorted(por_tipo.items())),
        "indicadores_por_severidade": dict(por_sev),
        "top_atores": AtorServico(sessao).listar_com_contagem(10),
        "top_campanhas": CampanhaServico(sessao).listar_com_contagem(10),
        "cobertura_attack": CoberturaServico(sessao).mapa_calor(),
        "indicadores_vencendo": [{"id": i["id"], "tipo": i["tipo"], "valor_norm": i["valor_norm"],
                                  "expira_em": i["expira_em"]} for i in vencendo],
        "eficacia_fontes": _eficacia_fontes(sessao),
    }


def relatorio_executivo(sessao: Sessao) -> dict:
    sessao.exigir("cti.relatorio")
    tec = relatorio_tecnico(sessao)
    calor = [t for t in tec["cobertura_attack"] if t["total_tecnicas"]]
    cobertas = sum(t["cobertas"] for t in calor)
    total = sum(t["total_tecnicas"] for t in calor)
    return {
        "tipo": "executivo", **_base(sessao),
        "indicadores": {"total": tec["resumo"]["total_indicadores"],
                        "ativos": tec["resumo"]["ativos"],
                        "falsos_positivos": tec["resumo"]["falsos_positivos"],
                        "por_tipo": tec["indicadores_por_tipo"]},
        "ameacas": {"top_atores": tec["top_atores"][:5],
                    "top_campanhas": tec["top_campanhas"][:5]},
        "cobertura": {"tecnicas_avaliadas": total, "tecnicas_cobertas": cobertas,
                      "percentual": round((cobertas / total * 100), 1) if total else 0.0,
                      "piores_taticas": sorted(
                          [{"tatica": t["tatica"], "percentual": t["percentual"]}
                           for t in calor], key=lambda x: x["percentual"])[:3]},
        "riscos": {"indicadores_vencendo_7d": len(tec["indicadores_vencendo"])},
        "eficacia_fontes": [{"nome": f["nome"], "indicadores": f["indicadores"],
                             "taxa_sucesso_coleta": f["taxa_sucesso_coleta"]}
                            for f in tec["eficacia_fontes"]],
    }


def _tabela(colunas: list[tuple[str, str]], linhas: list[dict]) -> str:
    if not linhas:
        return "<p class='vazio'>sem registros</p>"
    th = "".join(f"<th>{html.escape(rot)}</th>" for _, rot in colunas)
    corpo = []
    for ln in linhas:
        tds = "".join(f"<td>{html.escape(str(ln.get(c, '')))}</td>" for c, _ in colunas)
        corpo.append(f"<tr>{tds}</tr>")
    return f"<table><thead><tr>{th}</tr></thead><tbody>{''.join(corpo)}</tbody></table>"


def render_html(relatorio: dict, classificacao_tlp: str = "AMBER") -> str:
    """Gera HTML imprimível autocontido (sem recursos externos)."""
    esc = html.escape
    partes = [f"""<!DOCTYPE html><html lang="pt-BR"><head><meta charset="utf-8">
<title>Relatório de Inteligência — {esc(str(relatorio.get('tenant_id')))}</title>
<style>
 body{{font-family:system-ui,Arial,sans-serif;color:#111;margin:24px;line-height:1.45}}
 h1{{font-size:22px;margin:0 0 4px}} h2{{font-size:16px;margin:22px 0 8px;border-bottom:1px solid #ccc;padding-bottom:4px}}
 table{{border-collapse:collapse;width:100%;font-size:12.5px;margin-bottom:10px}}
 th,td{{border:1px solid #ddd;padding:5px 7px;text-align:left}} th{{background:#f4f4f4}}
 .tlp{{display:inline-block;padding:2px 8px;border:1px solid #333;border-radius:3px;font-weight:700;font-size:12px}}
 .meta{{color:#555;font-size:12px;margin-bottom:12px}}
 .vazio{{color:#777;font-style:italic}}
 .calor{{display:inline-block;padding:4px 8px;border-radius:3px;color:#fff;font-size:12px}}
 @media print{{body{{margin:12mm}}}}
</style></head><body>"""]
    partes.append(f"<h1>Relatório de Inteligência — {esc(str(relatorio.get('tipo', ''))).upper()}</h1>")
    partes.append(f"<div class='meta'>Tenant: <b>{esc(str(relatorio.get('tenant_id')))}</b> · "
                  f"Gerado em {esc(str(relatorio.get('gerado_em')))} por {esc(str(relatorio.get('gerado_por')))}"
                  f" · <span class='tlp'>TLP:{esc(classificacao_tlp)}</span></div>")

    resumo = relatorio.get("resumo") or relatorio.get("indicadores") or {}
    if resumo:
        partes.append("<h2>Resumo</h2>")
        partes.append(_tabela([("campo", "Indicador"), ("valor", "Valor")],
                              [{"campo": k, "valor": (v if not isinstance(v, dict) else str(v))}
                               for k, v in resumo.items()]))

    por_tipo = relatorio.get("indicadores_por_tipo") or (relatorio.get("indicadores") or {}).get("por_tipo")
    if por_tipo:
        partes.append("<h2>Indicadores por tipo</h2>")
        partes.append(_tabela([("tipo", "Tipo"), ("qtd", "Quantidade")],
                              [{"tipo": k, "qtd": v} for k, v in por_tipo.items()]))

    if relatorio.get("indicadores_por_severidade"):
        partes.append("<h2>Indicadores ativos por severidade</h2>")
        linhas = [{"severidade": k, "qtd": v} for k, v in relatorio["indicadores_por_severidade"].items()]
        partes.append(_tabela([("severidade", "Severidade"), ("qtd", "Quantidade")], linhas))

    if relatorio.get("top_atores"):
        partes.append("<h2>Principais atores</h2>")
        partes.append(_tabela([("nome", "Ator"), ("indicadores", "Indicadores")], relatorio["top_atores"]))
    if relatorio.get("top_campanhas"):
        partes.append("<h2>Principais campanhas</h2>")
        partes.append(_tabela([("nome", "Campanha"), ("indicadores", "Indicadores")], relatorio["top_campanhas"]))

    if relatorio.get("cobertura_attack"):
        partes.append("<h2>Cobertura de detecção por tática (mapa de calor)</h2>")
        linhas = []
        for t in relatorio["cobertura_attack"]:
            pct = t.get("percentual", 0.0)
            cor = "#8b1a1a" if pct < 25 else ("#c2571a" if pct < 50 else ("#b9962a" if pct < 75 else "#3a7d44"))
            linhas.append({"tatica": f"{t['tactic_id']} {t['tatica']}", "total": t["total_tecnicas"],
                           "cobertas": t["cobertas"], "lacunas": t["lacunas"],
                           "calor": f"<span class='calor' style='background:{cor}'>{pct}%</span>"})
        tr = "".join(
            f"<tr><td>{esc(l['tatica'])}</td><td>{l['total']}</td><td>{l['cobertas']}</td>"
            f"<td>{l['lacunas']}</td><td>{l['calor']}</td></tr>" for l in linhas)
        partes.append("<table><thead><tr><th>Tática</th><th>Técnicas</th><th>Cobertas</th>"
                      f"<th>Lacunas</th><th>Cobertura</th></tr></thead><tbody>{tr}</tbody></table>")

    if relatorio.get("indicadores_vencendo"):
        partes.append("<h2>Indicadores vencendo nos próximos 7 dias</h2>")
        partes.append(_tabela([("tipo", "Tipo"), ("valor_norm", "Valor"),
                               ("expira_em", "Expira em")], relatorio["indicadores_vencendo"]))

    if relatorio.get("eficacia_fontes"):
        partes.append("<h2>Eficácia das fontes</h2>")
        partes.append(_tabela([("nome", "Fonte"), ("indicadores", "Indicadores"),
                               ("taxa_sucesso_coleta", "Sucesso de coleta (%)")],
                              relatorio["eficacia_fontes"]))
    partes.append("</body></html>")
    return "".join(partes)