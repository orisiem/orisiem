"""Enriquecimento de indicadores: reputação, contexto e first/last seen cruzado."""
from __future__ import annotations

from .core import NaoEncontrado, Sessao, ValidacaoError, de_iso, para_iso


class EnriquecimentoServico:
    def __init__(self, sessao: Sessao):
        self.s = sessao
        self.b = sessao.banco

    def enriquecer(self, indicador_id: int, *, fonte: str = "interno", reputacao: int | None = None,
                   contexto: str = "", first_seen: str | None = None, last_seen: str | None = None) -> dict:
        self.s.exigir("cti.escrever")
        if self.b.um("SELECT 1 FROM cti_indicator WHERE id=? AND tenant_id=?",
                     (int(indicador_id), self.s.tenant_id)) is None:
            raise NaoEncontrado("indicador não encontrado neste tenant")
        if reputacao is not None and not 0 <= int(reputacao) <= 100:
            raise ValidacaoError("reputação deve ficar entre 0 e 100")
        cur = self.b.x(
            "INSERT INTO cti_enrichment (tenant_id, indicator_id, fonte, reputacao, contexto,"
            " first_seen, last_seen, criado_em) VALUES (?,?,?,?,?,?,?,?)",
            (self.s.tenant_id, int(indicador_id), fonte,
             None if reputacao is None else int(reputacao), contexto, first_seen, last_seen,
             para_iso(self.s.agora())))
        self.s.auditar("indicador.enriquecido", "cti_enrichment", cur.lastrowid,
                       {"indicador_id": indicador_id, "fonte": fonte})
        return dict(self.b.um("SELECT * FROM cti_enrichment WHERE id=?", (cur.lastrowid,)))

    def resumo(self, indicador_id: int) -> dict:
        """Cruza proveniência e enriquecimentos: first/last seen, reputação média, contexto."""
        self.s.exigir("cti.ler")
        ind = self.b.um("SELECT * FROM cti_indicator WHERE id=? AND tenant_id=?",
                        (int(indicador_id), self.s.tenant_id))
        if ind is None:
            raise NaoEncontrado("indicador não encontrado neste tenant")
        prov = self.b.q("SELECT visto_em FROM cti_provenance WHERE tenant_id=? AND indicator_id=?",
                        (self.s.tenant_id, int(indicador_id)))
        enr = self.b.q("SELECT * FROM cti_enrichment WHERE tenant_id=? AND indicator_id=?",
                       (self.s.tenant_id, int(indicador_id)))
        vistos = [de_iso(p["visto_em"]) for p in prov] + [de_iso(ind["primeira_vez_visto"]),
                                                          de_iso(ind["ultima_vez_visto"])]
        for e in enr:
            for campo in ("first_seen", "last_seen"):
                if e[campo]:
                    vistos.append(de_iso(e[campo]))
        reputacoes = [e["reputacao"] for e in enr if e["reputacao"] is not None]
        return {
            "indicador_id": indicador_id,
            "tipo": ind["tipo"], "valor_norm": ind["valor_norm"],
            "first_seen": para_iso(min(vistos)) if vistos else ind["primeira_vez_visto"],
            "last_seen": para_iso(max(vistos)) if vistos else ind["ultima_vez_visto"],
            "reputacao_media": round(sum(reputacoes) / len(reputacoes), 1) if reputacoes else None,
            "contexto": [e["contexto"] for e in enr if e["contexto"]],
            "fontes_enriquecimento": sorted({e["fonte"] for e in enr if e["fonte"]}),
        }