"""Caça (hunting): hipóteses vinculadas a técnicas, execução e feedback de confiança."""
from __future__ import annotations

import json
from datetime import timedelta

from .correlate import CorrelacaoServico, casar_indicador_evento
from .core import NaoEncontrado, Sessao, ValidacaoError, de_iso, para_iso


class Caca(dict):
    """Handle de uma caça: dicionário com acesso por atributo e método executar().

    Mantém o contrato de dicionário (indexação por chave, JSON) e adiciona
    `caca.executar()` / `caca.executar(id)` para o fluxo de execução.
    """

    def __init__(self, servico: "CacaServico", dados: dict):
        super().__init__(dados)
        object.__setattr__(self, "_servico", servico)

    def __getattr__(self, nome: str):
        try:
            return self[nome]
        except KeyError as exc:
            raise AttributeError(nome) from exc

    def executar(self, hunt_id: int | None = None) -> dict:
        alvo = int(hunt_id) if hunt_id is not None else int(self["id"])
        return self._servico.executar(alvo)


class CacaServico:
    def __init__(self, sessao: Sessao):
        self.s = sessao
        self.b = sessao.banco
        self.correlacao = CorrelacaoServico(sessao)
        self.indicadores = self.correlacao.indicadores

    def criar(self, *, nome: str, hipotese: str = "", technique_id: str | None = None,
              filtros: dict | None = None, escopo: dict | None = None) -> Caca:
        self.s.exigir("cti.escrever")
        if not (nome or "").strip():
            raise ValidacaoError("nome da caça é obrigatório")
        cur = self.b.x(
            "INSERT INTO cti_hunt (tenant_id, nome, hipotese, technique_id, filtros, escopo,"
            " criado_por, criado_em, ativo) VALUES (?,?,?,?,?,?,?,?,1)",
            (self.s.tenant_id, nome.strip(), hipotese, technique_id,
             json.dumps(filtros or {}, ensure_ascii=False),
             json.dumps(escopo or {}, ensure_ascii=False),
             self.s.usuario, para_iso(self.s.agora())))
        self.s.auditar("caca.criada", "cti_hunt", cur.lastrowid, {"nome": nome})
        linha = self.b.um("SELECT * FROM cti_hunt WHERE id=?", (cur.lastrowid,))
        return Caca(self, self._serializar(linha))

    def listar(self) -> list[Caca]:
        self.s.exigir("cti.ler")
        linhas = self.b.q("SELECT * FROM cti_hunt WHERE tenant_id=? ORDER BY id DESC",
                          (self.s.tenant_id,))
        return [Caca(self, self._serializar(l)) for l in linhas]

    def _selecionar_indicadores(self, technique_id: str | None, filtros: dict) -> list[dict]:
        agora = self.s.agora()
        if technique_id:
            linhas = self.b.q(
                "SELECT DISTINCT i.* FROM cti_indicator i WHERE i.tenant_id=? AND i.estado='ativo'"
                " AND EXISTS (SELECT 1 FROM cti_indicator_link l JOIN cti_ttp t"
                "   ON t.tenant_id = l.tenant_id"
                "  AND ((l.entidade_tipo='ator' AND t.ator_id = l.entidade_id)"
                "    OR (l.entidade_tipo='campanha' AND t.campaign_id = l.entidade_id))"
                "  WHERE l.tenant_id=i.tenant_id AND l.indicator_id=i.id AND t.technique_id=?)",
                (self.s.tenant_id, str(technique_id).upper()))
        else:
            linhas = self.b.q(
                "SELECT * FROM cti_indicator WHERE tenant_id=? AND estado='ativo'",
                (self.s.tenant_id,))
        tipos = {t.lower() for t in (filtros.get("tipos") or [])}
        minimo = int(filtros.get("min_confianca", 0))
        saida = []
        for l in linhas:
            d = self.indicadores.serializar(l, agora)
            if tipos and d["tipo"] not in tipos:
                continue
            if d["confianca_efetiva"] < minimo:
                continue
            saida.append(d)
        return saida

    def _eventos_no_escopo(self, escopo: dict) -> list[dict]:
        eventos = self.correlacao.eventos()
        dias = escopo.get("ultimos_dias")
        if dias:
            corte = self.s.agora() - timedelta(days=int(dias))
            eventos = [e for e in eventos if de_iso(e["ts"]) >= corte]
        return eventos

    def executar(self, hunt_id: int) -> dict:
        self.s.exigir("cti.escrever")
        hunt = self.b.um("SELECT * FROM cti_hunt WHERE id=? AND tenant_id=?",
                         (int(hunt_id), self.s.tenant_id))
        if hunt is None:
            raise NaoEncontrado("caça não encontrada neste tenant")
        filtros = json.loads(hunt["filtros"] or "{}")
        escopo = json.loads(hunt["escopo"] or "{}")
        indicadores = self._selecionar_indicadores(hunt["technique_id"], filtros)
        eventos = self._eventos_no_escopo(escopo)

        achados = []
        for evt in eventos:
            for ind in indicadores:
                casa, motivo = casar_indicador_evento(ind, evt)
                if casa:
                    achados.append({"indicador_id": ind["id"], "valor_norm": ind["valor_norm"],
                                    "tipo": ind["tipo"], "event_uid": evt["event_uid"],
                                    "motivo": motivo,
                                    "confianca_efetiva": ind["confianca_efetiva"]})

        resultado = "achado" if achados else "sem_achado"
        ids_achados = {a["indicador_id"] for a in achados}
        reforcados = 0
        for ind in indicadores:
            if ind["id"] in ids_achados:
                self.indicadores.confirmar(ind["id"], motivo=f"caca:{hunt_id}")
                reforcados += 1
            else:
                self.indicadores.penalizar(ind["id"], 2, motivo=f"caca_sem_achado:{hunt_id}")

        cur = self.b.x(
            "INSERT INTO cti_hunt_result (tenant_id, hunt_id, executado_em, executado_por,"
            " resultado, achados, indicadores_avaliados, indicadores_reforcados, observacao)"
            " VALUES (?,?,?,?,?,?,?,?,?)",
            (self.s.tenant_id, int(hunt_id), para_iso(self.s.agora()), self.s.usuario,
             resultado, len(achados), len(indicadores), reforcados, ""))
        self.s.auditar("caca.executada", "cti_hunt", hunt_id,
                       {"resultado": resultado, "achados": len(achados)})
        return {"hunt_id": int(hunt_id), "resultado": resultado, "achados": achados,
                "indicadores_avaliados": len(indicadores),
                "indicadores_reforcados": reforcados, "resultado_id": cur.lastrowid}

    def resultados(self, hunt_id: int | None = None) -> list[dict]:
        self.s.exigir("cti.ler")
        sql = "SELECT * FROM cti_hunt_result WHERE tenant_id=?"
        params: list = [self.s.tenant_id]
        if hunt_id is not None:
            sql += " AND hunt_id=?"
            params.append(int(hunt_id))
        return [dict(l) for l in self.b.q(sql + " ORDER BY id DESC", params)]

    @staticmethod
    def _serializar(linha) -> dict:
        return {"id": linha["id"], "tenant_id": linha["tenant_id"], "nome": linha["nome"],
                "hipotese": linha["hipotese"], "technique_id": linha["technique_id"],
                "filtros": json.loads(linha["filtros"] or "{}"),
                "escopo": json.loads(linha["escopo"] or "{}"),
                "criado_por": linha["criado_por"], "criado_em": linha["criado_em"],
                "ativo": bool(linha["ativo"])}