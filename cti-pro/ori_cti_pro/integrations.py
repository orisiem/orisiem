"""Contratos de integração com os módulos existentes do ORI SIEM."""
from __future__ import annotations

import json

from .canonical import normalizar
from .collect import Resposta, TransporteBase, TransporteNulo
from .core import NaoEncontrado, RedeDesabilitada, Sessao, ValidacaoError, para_iso
from .indicators import IndicadorServico
from .sources import FonteServico

# ---------------------------------------------------------------- Feeds
def para_feeds(sessao: Sessao, source_id: int | None = None) -> list[dict]:
    """Entrega os indicadores no formato de item de ingestão do módulo Feeds."""
    filtros = {"estado": "ativo"}
    if source_id:
        filtros["source_id"] = source_id
    itens = IndicadorServico(sessao).listar(filtros, limite=100000)["itens"]
    return [{"origem": "ori-cti", "chave": f"cti:{i['tenant_id']}:{i['id']}",
             "tipo": i["tipo"], "valor": i["valor_norm"], "confianca": i["confianca_efetiva"],
             "severidade": i["severidade"], "tlp": i["tlp"], "visto_em": i["ultima_vez_visto"]}
            for i in itens]


# ----------------------------------------------------- Regras de detecção
def indicadores_para_regras(sessao: Sessao, filtros: dict | None = None) -> list[dict]:
    """Converte indicadores em regras de detecção DESABILITADAS para revisão do analista."""
    itens = IndicadorServico(sessao).listar(filtros or {"estado": "ativo", "min_confianca": 60},
                                            limite=100000)["itens"]
    regras = []
    for i in itens:
        regras.append({
            "rule_id": f"ori-cti-{i['id']}",
            "nome": f"CTI {i['tipo']} suspeito: {i['valor_norm'][:48]}",
            "descricao": i["descricao"] or f"Indicador de {i['tipo']} originado no módulo CTI.",
            "severidade": i["severidade"],
            "tipo": i["tipo"],
            "tecnica_mitre": None,
            "fonte": "ORI SIEM — módulo CTI",
            "licenca": "autoral ORI SIEM",
            "status": "desabilitado",
            "revisao_obrigatoria": True,
            "logica": {"operador": "igual", "campo_tipo": i["tipo"], "valor": i["valor_norm"]},
        })
    return regras


# --------------------------------------------------- Discover / ORIQL
def consulta_oriql(filtros: dict | None = None) -> str:
    """Monta a expressão ORIQL equivalente aos filtros informados."""
    filtros = dict(filtros or {})
    partes = ["cti.indicador"]
    condicoes = []
    if filtros.get("tipo"):
        condicoes.append(f'tipo == "{filtros["tipo"]}"')
    if filtros.get("estado"):
        condicoes.append(f'estado == "{filtros["estado"]}"')
    if filtros.get("min_confianca") is not None:
        condicoes.append(f'confianca_efetiva >= {int(filtros["min_confianca"])}')
    if filtros.get("tlp"):
        condicoes.append(f'tlp == "{str(filtros["tlp"]).upper()}"')
    if filtros.get("texto"):
        condicoes.append(f'valor_norm contem "{filtros["texto"]}"')
    if condicoes:
        partes.append("onde " + " e ".join(condicoes))
    partes.append("ordenar por confianca_efetiva desc")
    partes.append(f"limite {int(filtros.get('limite', 50))}")
    return " | ".join(partes)


def executar_consulta(sessao: Sessao, filtros: dict | None = None) -> dict:
    """Executa a consulta de indicadores como o Discover/ORIQL consumiria."""
    filtros = dict(filtros or {})
    limite = int(filtros.pop("limite", 100))
    resultado = IndicadorServico(sessao).listar(filtros, limite=limite)
    return {"oriql": consulta_oriql({**filtros, "limite": limite}), "total": resultado["total"],
            "linhas": resultado["itens"]}


# ------------------------------------------------------- Vuln Scanner
def cve_para_indicador(sessao: Sessao, cve: str, source_id: int | None = None) -> dict:
    """Registra um CVE achado pelo scanner de vulnerabilidades como indicador."""
    fonte_id = source_id or _fonte_interna(sessao, "vuln-scanner", "scanner de vulnerabilidades")["id"]
    return IndicadorServico(sessao).registrar(
        tipo="cve", valor=cve, source_id=fonte_id, referencia="modulo:scanner-vulnerabilidades",
        descricao="CVE reportado pelo scanner de vulnerabilidades")


def indicadores_cve(sessao: Sessao) -> list[dict]:
    """Lista indicadores do tipo CVE para correlação reversa com achados do scanner."""
    return IndicadorServico(sessao).listar({"tipo": "cve", "estado": "ativo"}, limite=100000)["itens"]


# --------------------------------------------------------------- DFIR
def ioc_de_caso_dfir(sessao: Sessao, caso_id: str, tipo: str, valor: str,
                     source_id: int | None = None) -> dict:
    """Converte um IOC de caso do módulo DFIR em indicador do CTI."""
    fonte_id = source_id or _fonte_interna(sessao, "dfir-casos", "módulo de resposta a incidentes")["id"]
    res = IndicadorServico(sessao).registrar(
        tipo=tipo, valor=valor, source_id=fonte_id,
        referencia=f"dfir:{caso_id}", descricao=f"IOC extraído do caso DFIR {caso_id}")
    sessao.banco.x(
        "INSERT OR IGNORE INTO cti_dfir_case_ioc (tenant_id, caso_id, ioc_tipo, ioc_valor,"
        " indicador_id, criado_em) VALUES (?,?,?,?,?,?)",
        (sessao.tenant_id, str(caso_id), tipo, normalizar(tipo, valor),
         res["indicador_id"], para_iso(sessao.agora())))
    sessao.auditar("dfir.ioc_importado", "cti_indicator", res["indicador_id"],
                   {"caso_id": caso_id, "tipo": tipo})
    return res


# ------------------------------------------------------------- Webhooks
def criar_webhook(sessao: Sessao, nome: str, url: str, evento: str = "indicador.critico",
                  limiar_confianca: int = 80) -> dict:
    sessao.exigir("cti.administrar")
    cur = sessao.banco.x(
        "INSERT INTO cti_webhook (tenant_id, nome, url, evento, limiar_confianca, ativo, criado_em)"
        " VALUES (?,?,?,?,?,1,?)",
        (sessao.tenant_id, nome, url, evento, int(limiar_confianca), para_iso(sessao.agora())))
    sessao.auditar("webhook.criado", "cti_webhook", cur.lastrowid, {"evento": evento})
    return dict(sessao.banco.um("SELECT * FROM cti_webhook WHERE id=?", (cur.lastrowid,)))


def despachar_webhooks(sessao: Sessao, transporte: TransporteBase | None = None) -> list[dict]:
    """Dispara webhooks de novo indicador crítico usando transporte injetável."""
    sessao.exigir("cti.administrar")
    transporte = transporte or TransporteNulo()
    webhooks = sessao.banco.q(
        "SELECT * FROM cti_webhook WHERE tenant_id=? AND ativo=1 AND evento='indicador.critico'",
        (sessao.tenant_id,))
    if not webhooks:
        return []
    indicadores = IndicadorServico(sessao).listar({"estado": "ativo"}, limite=100000)["itens"]
    saida = []
    for w in webhooks:
        for ind in indicadores:
            if ind["confianca_efetiva"] < int(w["limiar_confianca"]):
                continue
            chave = f"indicador.critico:{ind['id']}"
            if sessao.banco.um(
                    "SELECT 1 FROM cti_webhook_dispatch WHERE tenant_id=? AND webhook_id=? AND evento=?",
                    (sessao.tenant_id, w["id"], chave)):
                continue
            payload = {"evento": "indicador.critico", "tenant_id": sessao.tenant_id,
                       "indicador": {"id": ind["id"], "tipo": ind["tipo"],
                                     "valor": ind["valor_norm"],
                                     "confianca": ind["confianca_efetiva"],
                                     "severidade": ind["severidade"], "tlp": ind["tlp"]},
                       "gerado_em": para_iso(sessao.agora())}
            status = "entregue"
            try:
                transporte.postar(w["url"], payload)
            except RedeDesabilitada:
                status = "sem_transporte"
            sessao.banco.x(
                "INSERT INTO cti_webhook_dispatch (tenant_id, webhook_id, evento, payload, status,"
                " criado_em) VALUES (?,?,?,?,?,?)",
                (sessao.tenant_id, w["id"], chave, json.dumps(payload, ensure_ascii=False),
                 status, para_iso(sessao.agora())))
            saida.append({"webhook_id": w["id"], "indicador_id": ind["id"], "status": status})
    return saida


def _fonte_interna(sessao: Sessao, nome: str, descricao: str) -> dict:
    svc = FonteServico(sessao)
    for f in svc.listar():
        if f["nome"] == nome:
            return f
    return svc.criar(nome=nome, tipo="manual", confiabilidade="C", cadencia_min=1440,
                     teto_disco_mb=8, url_hint=None)