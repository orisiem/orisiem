"""Correlação automática de indicadores com eventos do SIEM e fila de revisão."""
from __future__ import annotations

import ipaddress
import json

from .core import Sessao, ValidacaoError, para_iso
from .indicators import IndicadorServico
from .lifecycle import faixa_severidade

CAMPOS_POR_TIPO = {
    "ip": ("src_ip", "dst_ip"),
    "dominio": ("dominio",),
    "url": ("url",),
    "email": ("email",),
    "hash_md5": ("hash_md5",),
    "hash_sha1": ("hash_sha1",),
    "hash_sha256": ("hash_sha256",),
    "cve": ("cve",),
    "processo": ("processo",),
    "arquivo": ("arquivo",),
    "asn": (),
    "carteira": (),
    "chave_registro": (),
}


def _ip_em_rede(valor: str, rede_txt: str) -> bool:
    try:
        rede = ipaddress.ip_network(rede_txt, strict=False)
        addr = ipaddress.ip_address(valor.split("/")[0])
        return addr.version == rede.version and addr in rede
    except ValueError:
        return False


def casar_indicador_evento(ind: dict, evt: dict):
    """Retorna (casa: bool, motivo: str|None) — exato, cidr ou dominio_pai."""
    tipo = ind.get("tipo")
    valor = ind.get("valor_norm")
    if not tipo or not valor:
        return False, None
    for campo in CAMPOS_POR_TIPO.get(tipo, ()):
        bruto = evt.get(campo)
        if not bruto:
            continue
        v = str(bruto).strip().lower() if tipo not in ("ip",) else str(bruto).strip()
        if tipo == "ip":
            if "/" in valor:
                if _ip_em_rede(v, valor):
                    return True, "cidr"
            elif v == valor:
                return True, "exato"
        elif tipo == "dominio":
            if v == valor:
                return True, "exato"
            if v.endswith("." + valor):
                return True, "dominio_pai"
        elif tipo == "url":
            if v == valor or v.startswith(valor.rstrip("/") + "/"):
                return True, "exato"
        else:
            if v == valor:
                return True, "exato"
    return False, None


class CorrelacaoServico:
    def __init__(self, sessao: Sessao):
        self.s = sessao
        self.b = sessao.banco
        self.indicadores = IndicadorServico(sessao)

    # ------------------------------------------------------------- eventos
    def ingerir_evento(self, evento: dict) -> dict:
        self.s.exigir("cti.escrever")
        uid = str(evento.get("event_uid") or "").strip()
        if not uid:
            raise ValidacaoError("event_uid é obrigatório")
        existente = self.b.um("SELECT * FROM cti_event WHERE tenant_id=? AND event_uid=?",
                              (self.s.tenant_id, uid))
        if existente:
            return dict(existente)
        ts = evento.get("ts") or para_iso(self.s.agora())
        campos = ("host", "ativo", "src_ip", "dst_ip", "dominio", "url", "email", "hash_md5",
                  "hash_sha1", "hash_sha256", "cve", "processo", "arquivo", "usuario", "acao")
        valores = {}
        for c in campos:
            v = evento.get(c)
            if c in ("dominio", "url", "email", "processo", "arquivo") and v:
                v = str(v).strip().lower()
            valores[c] = v
        cur = self.b.x(
            "INSERT INTO cti_event (tenant_id, event_uid, ts, host, ativo, ativo_criticidade,"
            " src_ip, dst_ip, dominio, url, email, hash_md5, hash_sha1, hash_sha256, cve,"
            " processo, arquivo, usuario, acao, extra, criado_em)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (self.s.tenant_id, uid, ts, valores["host"], valores["ativo"],
             int(evento.get("ativo_criticidade") or 3), valores["src_ip"], valores["dst_ip"],
             valores["dominio"], valores["url"], valores["email"], valores["hash_md5"],
             valores["hash_sha1"], valores["hash_sha256"], valores["cve"], valores["processo"],
             valores["arquivo"], valores["usuario"], valores["acao"],
             json.dumps(evento.get("extra") or {}, ensure_ascii=False), para_iso(self.s.agora())))
        self.s.auditar("evento.ingerido", "cti_event", cur.lastrowid, {"event_uid": uid})
        return dict(self.b.um("SELECT * FROM cti_event WHERE id=?", (cur.lastrowid,)))

    def eventos(self, limite: int = 5000) -> list[dict]:
        self.s.exigir("cti.ler")
        linhas = self.b.q("SELECT * FROM cti_event WHERE tenant_id=? ORDER BY ts ASC LIMIT ?",
                          (self.s.tenant_id, int(limite)))
        return [dict(l) for l in linhas]

    def indicadores_ativos(self, min_confianca: int = 0) -> list[dict]:
        self.s.exigir("cti.ler")
        agora = self.s.agora()
        linhas = self.b.q("SELECT * FROM cti_indicator WHERE tenant_id=? AND estado='ativo'",
                          (self.s.tenant_id,))
        saida = []
        for l in linhas:
            d = self.indicadores.serializar(l, agora)
            if d["confianca_efetiva"] >= int(min_confianca):
                saida.append(d)
        return saida

    # --------------------------------------------------------- correlação
    def correlacionar_evento(self, evento: dict, min_confianca: int = 20) -> list[dict]:
        self.s.exigir("cti.escrever")
        agora = self.s.agora()
        criticidade = int(evento.get("ativo_criticidade") or 3)
        alertas = []
        for ind in self.indicadores_ativos(min_confianca):
            casa, motivo = casar_indicador_evento(ind, evento)
            if not casa:
                continue
            score = round((ind["confianca_efetiva"] / 100.0) * (criticidade / 5.0) * 100.0, 1)
            severidade = faixa_severidade(score)
            existente = self.b.um(
                "SELECT 1 FROM cti_alert WHERE tenant_id=? AND indicator_id=? AND event_uid=?",
                (self.s.tenant_id, ind["id"], evento["event_uid"]))
            if existente:
                continue
            cur = self.b.x(
                "INSERT INTO cti_alert (tenant_id, indicator_id, event_uid, severidade, score,"
                " motivo, estado, criado_em) VALUES (?,?,?,?,?,?,'nova',?)",
                (self.s.tenant_id, ind["id"], evento["event_uid"], severidade, score, motivo,
                 para_iso(agora)))
            self.s.auditar("alerta.gerado", "cti_alert", cur.lastrowid,
                           {"indicador_id": ind["id"], "event_uid": evento["event_uid"],
                            "severidade": severidade})
            alertas.append({"id": cur.lastrowid, "indicador_id": ind["id"],
                            "valor_norm": ind["valor_norm"], "tipo": ind["tipo"],
                            "event_uid": evento["event_uid"], "severidade": severidade,
                            "score": score, "motivo": motivo, "estado": "nova",
                            "confianca_efetiva": ind["confianca_efetiva"]})
        return alertas

    def varrer(self, min_confianca: int = 20) -> list[dict]:
        self.s.exigir("cti.escrever")
        todos = []
        for evt in self.eventos():
            todos.extend(self.correlacionar_evento(evt, min_confianca))
        return todos

    def alertas(self, estado: str | None = None) -> list[dict]:
        self.s.exigir("cti.ler")
        sql = "SELECT * FROM cti_alert WHERE tenant_id=?"
        params: list = [self.s.tenant_id]
        if estado:
            sql += " AND estado=?"
            params.append(estado)
        linhas = self.b.q(sql + " ORDER BY score DESC, id DESC", params)
        return [dict(l) for l in linhas]

    def triar_alerta(self, alerta_id: int, decisao: str, motivo: str = "") -> dict:
        self.s.exigir("cti.revisar")
        linha = self.b.um("SELECT * FROM cti_alert WHERE id=? AND tenant_id=?",
                          (int(alerta_id), self.s.tenant_id))
        if linha is None:
            raise ValidacaoError("alerta não encontrado neste tenant")
        dec = (decisao or "").lower()
        mapa = {"aceitar": "aceita", "descartar": "descartada", "em_revisao": "em_revisao"}
        if dec == "falso_positivo":
            novo_estado = "descartada"
            self.indicadores.marcar_falso_positivo(linha["indicator_id"],
                                                   motivo or "falso positivo a partir de alerta")
        elif dec in mapa:
            novo_estado = mapa[dec]
        else:
            raise ValidacaoError(f"decisão inválida: {decisao}")
        agora = para_iso(self.s.agora())
        self.b.x(
            "UPDATE cti_alert SET estado=?, revisado_em=?, revisado_por=?, decisao_motivo=?"
            " WHERE id=? AND tenant_id=?",
            (novo_estado, agora, self.s.usuario, motivo, int(alerta_id), self.s.tenant_id))
        self.s.auditar("alerta.triado", "cti_alert", alerta_id,
                       {"decisao": decisao, "estado": novo_estado})
        return dict(self.b.um("SELECT * FROM cti_alert WHERE id=?", (int(alerta_id),)))

    def fila_revisao(self) -> dict:
        self.s.exigir("cti.ler")
        alertas = self.b.q(
            "SELECT * FROM cti_alert WHERE tenant_id=? AND estado IN ('nova','em_revisao')"
            " ORDER BY score DESC, id ASC", (self.s.tenant_id,))
        pendentes = self.b.q(
            "SELECT * FROM cti_indicator WHERE tenant_id=? AND estado='em_revisao'"
            " ORDER BY confianca_base DESC, id ASC", (self.s.tenant_id,))
        agora = self.s.agora()
        return {"alertas": [dict(a) for a in alertas],
                "indicadores_em_revisao": [self.indicadores.serializar(l, agora) for l in pendentes]}