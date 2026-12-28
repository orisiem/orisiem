"""Coleta agendada com ETag/If-Modified-Since e transportes falsos."""
from __future__ import annotations

import csv
import io
import json
from dataclasses import dataclass, field
from datetime import timedelta

from .canonical import inferir_tipo
from .core import (RedeDesabilitada, Sessao, ValidacaoError, de_iso, para_iso)
from .indicators import IndicadorServico
from .sources import FonteServico

ALIASES = {
    "tipo": ("tipo", "type", "indicator_type"),
    "valor": ("valor", "value", "indicator", "observable"),
    "referencia": ("referencia", "reference", "source_ref", "ref"),
    "confianca": ("confianca", "confidence"),
    "descricao": ("descricao", "description", "desc"),
    "tlp": ("tlp", "marking"),
}


@dataclass
class Resposta:
    status: int
    corpo: bytes = b""
    cabecalhos: dict = field(default_factory=dict)
    etag: str | None = None
    last_modified: str | None = None


class TransporteBase:
    def obter(self, url: str, etag: str | None = None, last_modified: str | None = None) -> Resposta:
        raise NotImplementedError

    def postar(self, url: str, payload: dict) -> Resposta:
        raise NotImplementedError


class TransporteNulo(TransporteBase):
    """Transporte padrão: recusa qualquer acesso. Zero rede real por construção."""

    def obter(self, url, etag=None, last_modified=None) -> Resposta:
        raise RedeDesabilitada("transporte de rede desabilitado neste ambiente")

    def postar(self, url, payload) -> Resposta:
        raise RedeDesabilitada("transporte de rede desabilitado neste ambiente")


def _normalizar_item(bruto: dict) -> dict:
    saida = {}
    for destino, chaves in ALIASES.items():
        for chave in chaves:
            if chave in bruto and bruto[chave] not in (None, ""):
                saida[destino] = bruto[chave]
                break
    return saida


def interpretar_corpo(corpo: bytes) -> list[dict]:
    """Interpreta JSON (lista/objeto), JSON por linha ou CSV simples."""
    texto = (corpo or b"").decode("utf-8", errors="replace").strip()
    if not texto:
        return []
    try:
        dado = json.loads(texto)
        if isinstance(dado, dict):
            dado = dado.get("itens") or dado.get("items") or [dado]
        if isinstance(dado, list):
            return [_normalizar_item(i) for i in dado if isinstance(i, dict)]
    except json.JSONDecodeError:
        pass
    linhas = [l for l in texto.splitlines() if l.strip()]
    try:
        obj = [json.loads(l) for l in linhas]
        if obj and all(isinstance(o, dict) for o in obj):
            return [_normalizar_item(o) for o in obj]
    except json.JSONDecodeError:
        pass
    delimitador = ";" if ";" in linhas[0] else ","
    leitor = csv.DictReader(io.StringIO("\n".join(linhas)), delimiter=delimitador)
    return [_normalizar_item(l) for l in leitor]


class Coletor:
    def __init__(self, sessao: Sessao, transporte: TransporteBase | None = None):
        self.s = sessao
        self.b = sessao.banco
        self.t = transporte or TransporteNulo()
        self.fontes = FonteServico(sessao)
        self.indicadores = IndicadorServico(sessao)

    def fontes_vencidas(self, agora=None) -> list[dict]:
        self.s.exigir("cti.ler")
        agora = agora or self.s.agora()
        linhas = self.b.q("SELECT * FROM cti_source WHERE tenant_id=? AND ativo=1", (self.s.tenant_id,))
        saida = []
        for l in linhas:
            if not l["ultima_coleta_em"]:
                saida.append(dict(l))
            else:
                proximo = de_iso(l["ultima_coleta_em"]) + timedelta(minutes=int(l["cadencia_min"]))
                if proximo <= agora:
                    saida.append(dict(l))
        return saida

    def _registrar_execucao(self, source_id: int, inicio: str, status: str, http_status,
                            contagem: dict | None, etag_ant, etag_novo, mensagem: str = "",
                            bytes_lidos: int = 0) -> dict:
        contagem = contagem or {}
        agora_iso = para_iso(self.s.agora())
        cur = self.b.x(
            "INSERT INTO cti_collection_run (tenant_id, source_id, iniciado_em, finalizado_em,"
            " status, http_status, itens_lidos, itens_novos, itens_atualizados, itens_suprimidos,"
            " itens_invalidos, bytes, etag_anterior, etag_novo, mensagem)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (self.s.tenant_id, int(source_id), inicio, agora_iso, status, http_status,
             contagem.get("lidos", 0), contagem.get("novos", 0), contagem.get("atualizados", 0),
             contagem.get("suprimidos", 0), contagem.get("invalidos", 0), int(bytes_lidos),
             etag_ant, etag_novo, mensagem))
        return {"id": cur.lastrowid, "status": status, **contagem}

    def executar(self, source_id: int) -> dict:
        self.s.exigir("cti.coletar")
        fonte = self.fontes.obter(source_id)  # exige cti.ler (coletor possui)
        agora = self.s.agora()
        inicio = para_iso(agora)
        url = fonte["url_hint"] or f"local://{fonte['nome']}"
        etag_ant, lm_ant = fonte["etag"], fonte["last_modified"]

        try:
            resp = self.t.obter(url, etag=etag_ant, last_modified=lm_ant)
        except RedeDesabilitada as exc:
            self._registrar_execucao(source_id, inicio, "sem_transporte", None, {}, etag_ant, etag_ant, str(exc))
            self.s.auditar("coleta.sem_transporte", "cti_source", source_id, {"url": url})
            return {"source_id": source_id, "status": "sem_transporte", "lidos": 0, "novos": 0}

        if resp.status == 304:
            self.b.x("UPDATE cti_source SET ultima_coleta_em=?, atualizado_em=? WHERE id=? AND tenant_id=?",
                     (inicio, inicio, int(source_id), self.s.tenant_id))
            self._registrar_execucao(source_id, inicio, "sem_alteracao", 304, {}, etag_ant,
                                     resp.etag or etag_ant, "conteúdo não modificado")
            self.s.auditar("coleta.sem_alteracao", "cti_source", source_id, {})
            return {"source_id": source_id, "status": "sem_alteracao", "lidos": 0, "novos": 0}

        if resp.status not in (200, 206):
            self._registrar_execucao(source_id, inicio, "erro_http", resp.status, {}, etag_ant, etag_ant,
                                     f"status {resp.status}")
            self.s.auditar("coleta.erro_http", "cti_source", source_id, {"status": resp.status})
            return {"source_id": source_id, "status": "erro_http", "http_status": resp.status}

        teto_bytes = int(fonte["teto_disco_mb"]) * 1024 * 1024
        if int(fonte["bytes_usados"]) + len(resp.corpo) > teto_bytes:
            self._registrar_execucao(source_id, inicio, "limite_disco", resp.status, {},
                                     etag_ant, etag_ant, "teto de disco excedido")
            self.s.auditar("coleta.limite_disco", "cti_source", source_id,
                           {"bytes": len(resp.corpo), "teto": teto_bytes})
            return {"source_id": source_id, "status": "limite_disco", "lidos": 0, "novos": 0}

        itens = interpretar_corpo(resp.corpo)
        contagem = {"lidos": len(itens), "novos": 0, "atualizados": 0, "suprimidos": 0, "invalidos": 0}
        for item in itens:
            valor = item.get("valor")
            tipo = item.get("tipo") or inferir_tipo(valor)
            if not valor or not tipo:
                contagem["invalidos"] += 1
                continue
            confianca = item.get("confianca")
            try:
                confianca = int(confianca) if confianca not in (None, "") else None
            except (TypeError, ValueError):
                contagem["invalidos"] += 1
                continue
            try:
                res = self.indicadores.registrar(
                    tipo=str(tipo), valor=valor, source_id=int(source_id),
                    referencia=str(item.get("referencia") or fonte["nome"]),
                    confianca=confianca, tlp=str(item.get("tlp") or "AMBER"),
                    descricao=item.get("descricao"))
            except ValidacaoError:
                contagem["invalidos"] += 1
                continue
            if res["acao"] == "criado":
                contagem["novos"] += 1
            elif res["acao"] == "atualizado":
                contagem["atualizados"] += 1
            else:
                contagem["suprimidos"] += 1

        self.b.x(
            "UPDATE cti_source SET etag=?, last_modified=?, ultima_coleta_em=?,"
            " bytes_usados=bytes_usados+?, atualizado_em=? WHERE id=? AND tenant_id=?",
            (resp.etag, resp.last_modified, inicio, len(resp.corpo), inicio,
             int(source_id), self.s.tenant_id))
        execucao = self._registrar_execucao(source_id, inicio, "ok", resp.status, contagem,
                                            etag_ant, resp.etag, "", len(resp.corpo))
        self.s.auditar("coleta.ok", "cti_source", source_id, {"lidos": contagem["lidos"],
                                                              "novos": contagem["novos"]})
        return {"source_id": source_id, "status": "ok", **contagem, "execucao_id": execucao["id"]}

    def executar_vencidas(self) -> list[dict]:
        saida = []
        for fonte in self.fontes_vencidas():
            saida.append(self.executar(fonte["id"]))
        return saida