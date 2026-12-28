"""Serviço de indicadores: registro, dedupe, proveniência e ciclo de vida."""
from __future__ import annotations

from datetime import timedelta

from .allowlist import AllowlistServico
from .canonical import ORDEM_TLP, PESO_CONFIABILIDADE, TIPOS, chave_dedupe, normalizar
from .core import NaoEncontrado, Sessao, ValidacaoError, de_iso, para_iso
from .lifecycle import confianca_efetiva, severidade_por_confianca


class IndicadorServico:
    def __init__(self, sessao: Sessao):
        self.s = sessao
        self.b = sessao.banco
        self.allowlist = AllowlistServico(sessao)

    # ------------------------------------------------------------ internos
    def _obter_linha(self, indicador_id: int):
        linha = self.b.um("SELECT * FROM cti_indicator WHERE id=? AND tenant_id=?",
                          (int(indicador_id), self.s.tenant_id))
        if linha is None:
            raise NaoEncontrado("indicador não encontrado neste tenant")
        return linha

    def serializar(self, linha, agora=None) -> dict:
        agora = agora or self.s.agora()
        conf = confianca_efetiva(linha["confianca_base"], de_iso(linha["ultima_vez_visto"]),
                                 linha["tipo"], agora)
        return {
            "id": linha["id"], "tenant_id": linha["tenant_id"], "tipo": linha["tipo"],
            "valor": linha["valor"], "valor_norm": linha["valor_norm"],
            "source_id": linha["source_id"], "chave_dedupe": linha["chave_dedupe"],
            "confianca_base": linha["confianca_base"],
            "confianca_efetiva": conf, "confirmacoes": linha["confirmacoes"],
            "estado": linha["estado"], "severidade": severidade_por_confianca(conf, 3),
            "tlp": linha["tlp"], "ttl_dias": linha["ttl_dias"],
            "primeira_vez_visto": linha["primeira_vez_visto"],
            "ultima_vez_visto": linha["ultima_vez_visto"],
            "expira_em": linha["expira_em"], "referencia": linha["referencia"],
            "descricao": linha["descricao"], "falso_positivo": bool(linha["falso_positivo"]),
            "revisao_motivo": linha["revisao_motivo"],
        }

    def _inserir(self, tipo, valor, valor_norm, source_id, chave, base, estado, tlp,
                 agora, visto, referencia, descricao, revisao_motivo) -> int:
        ttl = TIPOS[tipo]["ttl_dias"]
        expira = para_iso(visto + timedelta(days=ttl))
        sev = severidade_por_confianca(base)
        # ID explícito e único por processo: impede colisão de IDs entre tenants
        # que operam em bancos separados (isolamento real na consulta).
        novo_id = self.b.alocar_id("cti_indicator")
        self.b.x(
            "INSERT INTO cti_indicator (id, tenant_id, tipo, valor, valor_norm, source_id,"
            " chave_dedupe, confianca_base, confirmacoes, estado, severidade, tlp, ttl_dias,"
            " primeira_vez_visto, ultima_vez_visto, expira_em, referencia, descricao,"
            " revisao_motivo, criado_em, atualizado_em)"
            " VALUES (?,?,?,?,?,?,?,?,0,?,?,?,?,?,?,?,?,?,?,?,?)",
            (novo_id, self.s.tenant_id, tipo, str(valor), valor_norm, int(source_id), chave,
             int(base), estado, sev, tlp, ttl, para_iso(visto), para_iso(visto), expira,
             referencia or None, descricao, revisao_motivo, para_iso(agora), para_iso(agora)))
        return novo_id

    def _proveniencia(self, indicador_id, source_id, referencia, visto, confiabilidade, evidencia):
        self.b.x(
            "INSERT INTO cti_provenance (tenant_id, indicator_id, source_id, referencia, visto_em,"
            " confiabilidade, evidencia, criado_em) VALUES (?,?,?,?,?,?,?,?)",
            (self.s.tenant_id, int(indicador_id), int(source_id), referencia or "",
             para_iso(visto), confiabilidade, evidencia, para_iso(self.s.agora())))

    def proveniencia(self, indicador_id: int) -> list[dict]:
        self.s.exigir("cti.ler")
        self._obter_linha(indicador_id)
        linhas = self.b.q(
            "SELECT * FROM cti_provenance WHERE tenant_id=? AND indicator_id=? ORDER BY id ASC",
            (self.s.tenant_id, int(indicador_id)))
        return [dict(l) for l in linhas]

    # ------------------------------------------------------------- registro
    def registrar(self, *, tipo: str, valor, source_id: int, referencia: str = "",
                  confianca: int | None = None, tlp: str = "AMBER", descricao: str | None = None,
                  visto_em: str | None = None, evidencia: str | None = None) -> dict:
        """Registra/atualiza um indicador aplicando normalização, dedupe, allowlist e TTL."""
        self.s.exigir("cti.escrever")
        if tipo not in TIPOS:
            raise ValidacaoError(f"tipo de indicador desconhecido: {tipo}")
        valor_norm = normalizar(tipo, valor)
        fonte = self.b.um("SELECT * FROM cti_source WHERE id=? AND tenant_id=?",
                          (int(source_id), self.s.tenant_id))
        if fonte is None:
            raise NaoEncontrado("fonte de coleta não encontrada neste tenant")
        agora = self.s.agora()
        visto = de_iso(visto_em) if visto_em else agora
        if visto > agora:
            visto = agora
        base = int(confianca) if confianca is not None else PESO_CONFIABILIDADE[fonte["confiabilidade"]]
        if not 0 <= base <= 100:
            raise ValidacaoError("confiança deve ficar entre 0 e 100")
        tlp = str(tlp or "AMBER").upper()
        if tlp not in ORDEM_TLP:
            raise ValidacaoError("classificação TLP inválida")

        chave = chave_dedupe(source_id, tipo, valor_norm)
        bloqueio = self.allowlist.verificar(tipo, valor_norm)
        existente = self.b.um("SELECT * FROM cti_indicator WHERE tenant_id=? AND chave_dedupe=?",
                              (self.s.tenant_id, chave))

        if bloqueio is not None:
            motivo = f"allowlist:{bloqueio['motivo'] or bloqueio['valor_norm']}"
            if existente is None:
                ind_id = self._inserir(tipo, valor, valor_norm, source_id, chave, base, "revogado",
                                       tlp, agora, visto, referencia, descricao, motivo)
            else:
                ind_id = existente["id"]
                self.b.x(
                    "UPDATE cti_indicator SET estado='revogado', revisao_motivo=?, atualizado_em=?"
                    " WHERE id=? AND tenant_id=?",
                    (motivo, para_iso(agora), ind_id, self.s.tenant_id))
            self.b.x(
                "INSERT INTO cti_allowlist_suppression (tenant_id, allowlist_id, indicator_id,"
                " tipo, valor_norm, detalhe, suprimido_em) VALUES (?,?,?,?,?,?,?)",
                (self.s.tenant_id, bloqueio["id"], ind_id, tipo, valor_norm,
                 referencia or "", para_iso(agora)))
            self.s.auditar("indicador.suprimido", "cti_indicator", ind_id,
                           {"allowlist_id": bloqueio["id"], "tipo": tipo})
            return {"acao": "suprimido", "indicador_id": ind_id, "chave": chave,
                    "allowlist_id": bloqueio["id"], "estado": "revogado"}

        if existente is not None:
            ind_id = existente["id"]
            nova_base = min(100, existente["confianca_base"] + 5)
            ultima = max(de_iso(existente["ultima_vez_visto"]), visto)
            expira = para_iso(ultima + timedelta(days=existente["ttl_dias"]))
            estado = existente["estado"]
            if estado == "expirado" and de_iso(expira) > agora:
                estado = "ativo"
            self.b.x(
                "UPDATE cti_indicator SET confianca_base=?, confirmacoes=confirmacoes+1,"
                " ultima_vez_visto=?, expira_em=?, estado=?, atualizado_em=?,"
                " referencia=COALESCE(?, referencia), descricao=COALESCE(?, descricao)"
                " WHERE id=? AND tenant_id=?",
                (nova_base, para_iso(ultima), expira, estado, para_iso(agora),
                 referencia or None, descricao, ind_id, self.s.tenant_id))
            self._proveniencia(ind_id, source_id, referencia, visto, fonte["confiabilidade"], evidencia)
            self.s.auditar("indicador.atualizado", "cti_indicator", ind_id,
                           {"tipo": tipo, "confianca_base": nova_base})
            acao = "atualizado"
        else:
            ind_id = self._inserir(tipo, valor, valor_norm, source_id, chave, base, "ativo",
                                   tlp, agora, visto, referencia, descricao, None)
            self._proveniencia(ind_id, source_id, referencia, visto, fonte["confiabilidade"], evidencia)
            self.s.auditar("indicador.criado", "cti_indicator", ind_id,
                           {"tipo": tipo, "confianca_base": base})
            acao = "criado"

        dados = self.serializar(self._obter_linha(ind_id), agora)
        return {"acao": acao, "indicador_id": ind_id, "chave": chave,
                "confianca_efetiva": dados["confianca_efetiva"], "estado": dados["estado"]}

    # ------------------------------------------------------------ consultas
    def obter(self, indicador_id: int) -> dict:
        self.s.exigir("cti.ler")
        return self.serializar(self._obter_linha(indicador_id))

    def listar(self, filtros: dict | None = None, limite: int = 200, deslocamento: int = 0) -> dict:
        self.s.exigir("cti.ler")
        filtros = dict(filtros or {})
        where = ["i.tenant_id = ?"]
        params: list = [self.s.tenant_id]
        if filtros.get("tipo"):
            where.append("i.tipo = ?"); params.append(filtros["tipo"])
        if filtros.get("estado"):
            where.append("i.estado = ?"); params.append(filtros["estado"])
        if filtros.get("source_id"):
            where.append("i.source_id = ?"); params.append(int(filtros["source_id"]))
        if filtros.get("tlp"):
            where.append("i.tlp = ?"); params.append(str(filtros["tlp"]).upper())
        if filtros.get("entidade_tipo") and filtros.get("entidade_id"):
            where.append("EXISTS (SELECT 1 FROM cti_indicator_link l WHERE l.tenant_id=i.tenant_id"
                         " AND l.indicator_id=i.id AND l.entidade_tipo=? AND l.entidade_id=?)")
            params += [filtros["entidade_tipo"], int(filtros["entidade_id"])]
        if filtros.get("texto"):
            t = f"%{filtros['texto']}%"
            where.append("(i.valor_norm LIKE ? OR i.descricao LIKE ? OR i.referencia LIKE ?)")
            params += [t, t, t]
        sql = ("SELECT i.* FROM cti_indicator i WHERE " + " AND ".join(where)
               + " ORDER BY i.confianca_base DESC, i.id DESC")
        linhas = self.b.q(sql, params)
        agora = self.s.agora()
        itens = [self.serializar(l, agora) for l in linhas]
        if filtros.get("severidade"):
            itens = [i for i in itens if i["severidade"] == filtros["severidade"]]
        if filtros.get("min_confianca") is not None:
            minimo = int(filtros["min_confianca"])
            itens = [i for i in itens if i["confianca_efetiva"] >= minimo]
        total = len(itens)
        return {"total": total, "itens": itens[deslocamento: deslocamento + int(limite)]}

    # -------------------------------------------------------- ciclo de vida
    def confirmar(self, indicador_id: int, motivo: str = "confirmacao", delta: int = 5) -> dict:
        self.s.exigir_alguma("cti.escrever", "cti.revisar")
        linha = self._obter_linha(indicador_id)
        agora = self.s.agora()
        nova_base = min(100, linha["confianca_base"] + int(delta))
        expira = para_iso(agora + timedelta(days=linha["ttl_dias"]))
        estado = "ativo" if linha["estado"] == "expirado" else linha["estado"]
        self.b.x(
            "UPDATE cti_indicator SET confianca_base=?, confirmacoes=confirmacoes+1,"
            " ultima_vez_visto=?, expira_em=?, estado=?, atualizado_em=?"
            " WHERE id=? AND tenant_id=?",
            (nova_base, para_iso(agora), expira, estado, para_iso(agora),
             int(indicador_id), self.s.tenant_id))
        self.s.auditar("indicador.confirmado", "cti_indicator", indicador_id,
                       {"motivo": motivo, "confianca_base": nova_base})
        return self.serializar(self._obter_linha(indicador_id), agora)

    def penalizar(self, indicador_id: int, delta: int = 2, motivo: str = "penalidade") -> dict:
        self.s.exigir_alguma("cti.escrever", "cti.revisar")
        linha = self._obter_linha(indicador_id)
        nova_base = max(0, linha["confianca_base"] - int(delta))
        self.b.x("UPDATE cti_indicator SET confianca_base=?, atualizado_em=? WHERE id=? AND tenant_id=?",
                 (nova_base, para_iso(self.s.agora()), int(indicador_id), self.s.tenant_id))
        self.s.auditar("indicador.penalizado", "cti_indicator", indicador_id,
                       {"motivo": motivo, "confianca_base": nova_base})
        return self.obter(indicador_id)

    def _mudar_estado(self, indicador_id: int, estado: str, motivo: str) -> dict:
        self._obter_linha(indicador_id)
        self.b.x(
            "UPDATE cti_indicator SET estado=?, revisao_motivo=?, atualizado_em=?"
            " WHERE id=? AND tenant_id=?",
            (estado, motivo, para_iso(self.s.agora()), int(indicador_id), self.s.tenant_id))
        self.s.auditar("indicador.estado", "cti_indicator", indicador_id,
                       {"estado": estado, "motivo": motivo})
        return self.obter(indicador_id)

    def revogar(self, indicador_id: int, motivo: str = "revogado") -> dict:
        self.s.exigir_alguma("cti.escrever", "cti.revisar")
        return self._mudar_estado(indicador_id, "revogado", motivo)

    def marcar_falso_positivo(self, indicador_id: int, justificativa: str) -> dict:
        self.s.exigir_alguma("cti.escrever", "cti.revisar")
        if not (justificativa or "").strip():
            raise ValidacaoError("justificativa de falso positivo é obrigatória")
        linha = self._obter_linha(indicador_id)
        self.b.x(
            "UPDATE cti_indicator SET falso_positivo=1, estado='em_revisao', revisao_motivo=?,"
            " atualizado_em=? WHERE id=? AND tenant_id=?",
            (justificativa.strip(), para_iso(self.s.agora()), int(indicador_id), self.s.tenant_id))
        self.s.auditar("indicador.falso_positivo", "cti_indicator", indicador_id,
                       {"justificativa": justificativa.strip(), "estado_anterior": linha["estado"]})
        return self.obter(indicador_id)

    def reabrir(self, indicador_id: int, motivo: str = "reabertura") -> dict:
        """Reabre o indicador: volta a `ativo` e limpa a marcação de falso positivo."""
        self.s.exigir_alguma("cti.escrever", "cti.revisar")
        self._obter_linha(indicador_id)
        self.b.x(
            "UPDATE cti_indicator SET estado='ativo', falso_positivo=0, revisao_motivo=?,"
            " atualizado_em=? WHERE id=? AND tenant_id=?",
            (motivo, para_iso(self.s.agora()), int(indicador_id), self.s.tenant_id))
        self.s.auditar("indicador.reaberto", "cti_indicator", indicador_id,
                       {"motivo": motivo, "estado": "ativo"})
        return self.obter(indicador_id)

    def revisar(self, indicador_id: int, decisao: str, motivo: str = "") -> dict:
        self.s.exigir("cti.revisar")
        dec = (decisao or "").lower()
        if dec in ("confirmar", "manter"):
            return self.confirmar(indicador_id, motivo=motivo or "revisao")
        if dec == "revogar":
            return self.revogar(indicador_id, motivo or "revisao")
        if dec in ("falso_positivo", "fp"):
            return self.marcar_falso_positivo(indicador_id, motivo or "falso positivo confirmado")
        if dec in ("em_revisao", "revisao"):
            return self._mudar_estado(indicador_id, "em_revisao", motivo or "revisao")
        if dec in ("reabrir", "reativar", "ativo"):
            return self.reabrir(indicador_id, motivo or "reabertura")
        raise ValidacaoError(f"decisão inválida: {decisao}")

    def sweep_expiracao(self) -> int:
        """Marca como expirados os indicadores ativos cujo TTL venceu."""
        self.s.exigir_alguma("cti.escrever", "cti.coletar", "cti.administrar")
        agora_iso = para_iso(self.s.agora())
        cur = self.b.x(
            "UPDATE cti_indicator SET estado='expirado', atualizado_em=?"
            " WHERE tenant_id=? AND estado='ativo' AND expira_em <= ?",
            (agora_iso, self.s.tenant_id, agora_iso))
        n = cur.rowcount
        if n:
            self.s.auditar("indicador.expirado_lote", "cti_indicator", None, {"quantidade": n})
        return n