"""Cobertura de detecção por técnica ATT&CK e lacunas por tenant."""
from __future__ import annotations

from .attack_matrix import TATICAS, TECNICAS, Tecnicas
from .core import Sessao, ValidacaoError, para_iso


class CoberturaServico:
    def __init__(self, sessao: Sessao):
        self.s = sessao
        self.b = sessao.banco

    def registrar_regra(self, technique_id: str, rule_id: str, rule_name: str = "",
                        estado: str = "ativa") -> dict:
        self.s.exigir("cti.escrever")
        tec = Tecnicas.obter(technique_id)
        rule_id = (rule_id or "").strip()
        if not rule_id:
            raise ValidacaoError("rule_id é obrigatório")
        existente = self.b.um(
            "SELECT * FROM cti_rule_coverage WHERE tenant_id=? AND technique_id=? AND rule_id=?",
            (self.s.tenant_id, tec["id"], rule_id))
        if existente:
            self.b.x("UPDATE cti_rule_coverage SET rule_name=?, estado=? WHERE id=? AND tenant_id=?",
                     (rule_name, estado, existente["id"], self.s.tenant_id))
            rid = existente["id"]
        else:
            cur = self.b.x(
                "INSERT INTO cti_rule_coverage (tenant_id, technique_id, rule_id, rule_name,"
                " estado, criado_em) VALUES (?,?,?,?,?,?)",
                (self.s.tenant_id, tec["id"], rule_id, rule_name, estado,
                 para_iso(self.s.agora())))
            rid = cur.lastrowid
        self.s.auditar("cobertura.regra", "cti_rule_coverage", rid, {"technique_id": tec["id"],
                                                                     "rule_id": rule_id})
        return dict(self.b.um("SELECT * FROM cti_rule_coverage WHERE id=?", (rid,)))

    def remover_regra(self, rule_id: str) -> int:
        self.s.exigir("cti.escrever")
        cur = self.b.x("DELETE FROM cti_rule_coverage WHERE tenant_id=? AND rule_id=?",
                       (self.s.tenant_id, str(rule_id)))
        self.s.auditar("cobertura.regra_removida", "cti_rule_coverage", None, {"rule_id": rule_id})
        return cur.rowcount

    def _referencias(self) -> dict:
        refs = {t: {"technique_id": t, "nome": TECNICAS[t]["nome"],
                    "taticas": TECNICAS[t]["taticas"], "regras": [], "ttps": 0}
                for t in TECNICAS}
        for r in self.b.q("SELECT * FROM cti_rule_coverage WHERE tenant_id=? AND estado='ativa'",
                          (self.s.tenant_id,)):
            ref = refs.get(r["technique_id"])
            if ref is not None:
                ref["regras"].append({"rule_id": r["rule_id"], "rule_name": r["rule_name"]})
        for t in self.b.q("SELECT technique_id, COUNT(*) AS n FROM cti_ttp WHERE tenant_id=?"
                          " GROUP BY technique_id", (self.s.tenant_id,)):
            if t["technique_id"] in refs:
                refs[t["technique_id"]]["ttps"] = t["n"]
        return refs

    def cobertura(self) -> list[dict]:
        """Técnicas relevantes (com regra ou TTP) e se estão cobertas."""
        self.s.exigir("cti.ler")
        refs = self._referencias()
        saida = []
        for ref in refs.values():
            if not ref["regras"] and not ref["ttps"]:
                continue
            saida.append({**ref, "coberto": bool(ref["regras"])})
        return saida

    def lacunas(self) -> list[dict]:
        """Técnicas usadas por atores/campanhas do tenant sem regra de detecção."""
        self.s.exigir("cti.ler")
        return [r for r in self.cobertura() if not r["coberto"]]

    def mapa_calor(self) -> list[dict]:
        """Mapa de calor por tática sobre o catálogo público."""
        self.s.exigir("cti.ler")
        refs = self._referencias()
        taticas = []
        for tid, nome in TATICAS.items():
            tecnicas = [r for r in refs.values() if tid in r["taticas"]]
            cobertas = [t for t in tecnicas if t["regras"]]
            taxa = round((len(cobertas) / len(tecnicas) * 100), 1) if tecnicas else 0.0
            taticas.append({"tactic_id": tid, "tatica": nome, "total_tecnicas": len(tecnicas),
                            "cobertas": len(cobertas),
                            "lacunas": len(tecnicas) - len(cobertas),
                            "percentual": taxa,
                            "tecnicas": [{"technique_id": t["technique_id"], "nome": t["nome"],
                                          "coberto": bool(t["regras"])} for t in tecnicas]})
        return taticas