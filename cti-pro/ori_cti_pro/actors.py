"""Atores de ameaça, campanhas e vínculos (grafo indicador ↔ campanha ↔ ator)."""
from __future__ import annotations

import json

from .core import NaoEncontrado, Sessao, ValidacaoError, para_iso


class AtorServico:
    def __init__(self, sessao: Sessao):
        self.s = sessao
        self.b = sessao.banco

    def criar(self, *, nome: str, aliases=None, descricao: str = "", sofisticacao: str = "media",
              motivacao: str = "", paises=None, setores=None) -> dict:
        self.s.exigir("cti.escrever")
        nome = (nome or "").strip()
        if not nome:
            raise ValidacaoError("nome do ator é obrigatório")
        if self.b.um("SELECT 1 FROM cti_actor WHERE tenant_id=? AND nome=?",
                     (self.s.tenant_id, nome)):
            raise ValidacaoError(f"ator já cadastrado: {nome}")
        cur = self.b.x(
            "INSERT INTO cti_actor (tenant_id, nome, aliases, descricao, sofisticacao,"
            " motivacao, paises, setores, criado_em) VALUES (?,?,?,?,?,?,?,?,?)",
            (self.s.tenant_id, nome, json.dumps(aliases or [], ensure_ascii=False), descricao,
             sofisticacao, motivacao, json.dumps(paises or [], ensure_ascii=False),
             json.dumps(setores or [], ensure_ascii=False), para_iso(self.s.agora())))
        self.s.auditar("ator.criado", "cti_actor", cur.lastrowid, {"nome": nome})
        return self.obter(cur.lastrowid)

    def obter(self, ator_id: int) -> dict:
        self.s.exigir("cti.ler")
        linha = self.b.um("SELECT * FROM cti_actor WHERE id=? AND tenant_id=?",
                          (int(ator_id), self.s.tenant_id))
        if linha is None:
            raise NaoEncontrado("ator não encontrado neste tenant")
        return self._serializar(linha)

    def listar(self) -> list[dict]:
        self.s.exigir("cti.ler")
        linhas = self.b.q("SELECT * FROM cti_actor WHERE tenant_id=? ORDER BY nome ASC",
                          (self.s.tenant_id,))
        return [self._serializar(l) for l in linhas]

    def listar_com_contagem(self, limite: int = 10) -> list[dict]:
        self.s.exigir("cti.ler")
        linhas = self.b.q(
            "SELECT e.id, e.nome, COUNT(l.id) AS indicadores FROM cti_actor e"
            " LEFT JOIN cti_indicator_link l ON l.tenant_id=e.tenant_id"
            "   AND l.entidade_id=e.id AND l.entidade_tipo='ator'"
            " WHERE e.tenant_id=? GROUP BY e.id ORDER BY indicadores DESC, e.nome ASC LIMIT ?",
            (self.s.tenant_id, int(limite)))
        return [{"id": l["id"], "nome": l["nome"], "indicadores": l["indicadores"]} for l in linhas]

    def vincular(self, indicador_id: int, entidade_tipo: str, entidade_id: int,
                 papel: str = "indica") -> dict:
        self.s.exigir("cti.escrever")
        if entidade_tipo not in ("ator", "campanha"):
            raise ValidacaoError("entidade_tipo deve ser 'ator' ou 'campanha'")
        tabela = "cti_actor" if entidade_tipo == "ator" else "cti_campaign"
        if self.b.um(f"SELECT 1 FROM {tabela} WHERE id=? AND tenant_id=?",
                     (int(entidade_id), self.s.tenant_id)) is None:
            raise NaoEncontrado("entidade não encontrada neste tenant")
        if self.b.um("SELECT 1 FROM cti_indicator WHERE id=? AND tenant_id=?",
                     (int(indicador_id), self.s.tenant_id)) is None:
            raise NaoEncontrado("indicador não encontrado neste tenant")
        existente = self.b.um(
            "SELECT * FROM cti_indicator_link WHERE tenant_id=? AND indicator_id=?"
            " AND entidade_tipo=? AND entidade_id=?",
            (self.s.tenant_id, int(indicador_id), entidade_tipo, int(entidade_id)))
        if existente:
            return dict(existente)
        cur = self.b.x(
            "INSERT INTO cti_indicator_link (tenant_id, indicator_id, entidade_tipo, entidade_id,"
            " papel, criado_em) VALUES (?,?,?,?,?,?)",
            (self.s.tenant_id, int(indicador_id), entidade_tipo, int(entidade_id), papel,
             para_iso(self.s.agora())))
        self.s.auditar("grafo.vinculo", "cti_indicator_link", cur.lastrowid,
                       {"indicador_id": indicador_id, "entidade_tipo": entidade_tipo,
                        "entidade_id": entidade_id})
        return dict(self.b.um("SELECT * FROM cti_indicator_link WHERE id=?", (cur.lastrowid,)))

    def grafo(self) -> dict:
        """Retorna nós e arestas do grafo indicador ↔ campanha ↔ ator do tenant."""
        self.s.exigir("cti.ler")
        nos, arestas = [], []
        for l in self.b.q("SELECT id, nome FROM cti_actor WHERE tenant_id=?", (self.s.tenant_id,)):
            nos.append({"tipo": "ator", "id": l["id"], "rotulo": l["nome"]})
        for l in self.b.q("SELECT id, nome, ator_id FROM cti_campaign WHERE tenant_id=?",
                          (self.s.tenant_id,)):
            nos.append({"tipo": "campanha", "id": l["id"], "rotulo": l["nome"]})
            if l["ator_id"]:
                arestas.append({"origem": f"ator:{l['ator_id']}", "destino": f"campanha:{l['id']}",
                                "papel": "opera"})
        for l in self.b.q("SELECT * FROM cti_indicator_link WHERE tenant_id=?", (self.s.tenant_id,)):
            arestas.append({"origem": f"indicador:{l['indicator_id']}",
                            "destino": f"{l['entidade_tipo']}:{l['entidade_id']}",
                            "papel": l["papel"]})
        return {"nos": nos, "arestas": arestas}

    @staticmethod
    def _serializar(linha) -> dict:
        return {"id": linha["id"], "tenant_id": linha["tenant_id"], "nome": linha["nome"],
                "aliases": json.loads(linha["aliases"] or "[]"),
                "descricao": linha["descricao"], "sofisticacao": linha["sofisticacao"],
                "motivacao": linha["motivacao"], "paises": json.loads(linha["paises"] or "[]"),
                "setores": json.loads(linha["setores"] or "[]"), "criado_em": linha["criado_em"]}


class CampanhaServico:
    def __init__(self, sessao: Sessao):
        self.s = sessao
        self.b = sessao.banco

    def criar(self, *, nome: str, aliases=None, descricao: str = "", ator_id: int | None = None,
              inicio: str | None = None, fim: str | None = None) -> dict:
        self.s.exigir("cti.escrever")
        nome = (nome or "").strip()
        if not nome:
            raise ValidacaoError("nome da campanha é obrigatório")
        if ator_id is not None and self.b.um(
                "SELECT 1 FROM cti_actor WHERE id=? AND tenant_id=?",
                (int(ator_id), self.s.tenant_id)) is None:
            raise NaoEncontrado("ator não encontrado neste tenant")
        if self.b.um("SELECT 1 FROM cti_campaign WHERE tenant_id=? AND nome=?",
                     (self.s.tenant_id, nome)):
            raise ValidacaoError(f"campanha já cadastrada: {nome}")
        cur = self.b.x(
            "INSERT INTO cti_campaign (tenant_id, nome, aliases, descricao, ator_id, inicio, fim,"
            " criado_em) VALUES (?,?,?,?,?,?,?,?)",
            (self.s.tenant_id, nome, json.dumps(aliases or [], ensure_ascii=False), descricao,
             ator_id, inicio, fim, para_iso(self.s.agora())))
        self.s.auditar("campanha.criada", "cti_campaign", cur.lastrowid, {"nome": nome})
        return self.obter(cur.lastrowid)

    def obter(self, campaign_id: int) -> dict:
        self.s.exigir("cti.ler")
        linha = self.b.um("SELECT * FROM cti_campaign WHERE id=? AND tenant_id=?",
                          (int(campaign_id), self.s.tenant_id))
        if linha is None:
            raise NaoEncontrado("campanha não encontrada neste tenant")
        return self._serializar(linha)

    def listar(self) -> list[dict]:
        self.s.exigir("cti.ler")
        linhas = self.b.q("SELECT * FROM cti_campaign WHERE tenant_id=? ORDER BY nome ASC",
                          (self.s.tenant_id,))
        return [self._serializar(l) for l in linhas]

    def listar_com_contagem(self, limite: int = 10) -> list[dict]:
        self.s.exigir("cti.ler")
        linhas = self.b.q(
            "SELECT e.id, e.nome, COUNT(l.id) AS indicadores FROM cti_campaign e"
            " LEFT JOIN cti_indicator_link l ON l.tenant_id=e.tenant_id"
            "   AND l.entidade_id=e.id AND l.entidade_tipo='campanha'"
            " WHERE e.tenant_id=? GROUP BY e.id ORDER BY indicadores DESC, e.nome ASC LIMIT ?",
            (self.s.tenant_id, int(limite)))
        return [{"id": l["id"], "nome": l["nome"], "indicadores": l["indicadores"]} for l in linhas]

    @staticmethod
    def _serializar(linha) -> dict:
        return {"id": linha["id"], "tenant_id": linha["tenant_id"], "nome": linha["nome"],
                "aliases": json.loads(linha["aliases"] or "[]"),
                "descricao": linha["descricao"], "ator_id": linha["ator_id"],
                "inicio": linha["inicio"], "fim": linha["fim"], "criado_em": linha["criado_em"]}