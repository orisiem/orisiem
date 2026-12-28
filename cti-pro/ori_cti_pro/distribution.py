"""Servidor de distribuição interno simulado: coleções por tenant com TLP."""
from __future__ import annotations

import json

from .canonical import ORDEM_TLP
from .core import NaoEncontrado, Sessao, TlpNegado, ValidacaoError, para_iso
from .sharing import CompartilhamentoServico


class DistribuicaoServico:
    """Coleções internas de pacotes por tenant; respeita TLP na consulta."""

    def __init__(self, sessao: Sessao):
        self.s = sessao
        self.b = sessao.banco
        self.compartilhamento = CompartilhamentoServico(sessao)

    def criar_colecao(self, *, nome: str, descricao: str = "", classificacao_tlp: str = "AMBER") -> dict:
        self.s.exigir("cti.administrar")
        classificacao_tlp = str(classificacao_tlp or "AMBER").upper()
        if classificacao_tlp not in ORDEM_TLP:
            raise ValidacaoError("classificação TLP inválida")
        if self.b.um("SELECT 1 FROM cti_distribution_collection WHERE tenant_id=? AND nome=?",
                     (self.s.tenant_id, nome)):
            raise ValidacaoError(f"coleção já existe: {nome}")
        cur = self.b.x(
            "INSERT INTO cti_distribution_collection (tenant_id, nome, descricao,"
            " classificacao_tlp, criado_em) VALUES (?,?,?,?,?)",
            (self.s.tenant_id, nome, descricao, classificacao_tlp, para_iso(self.s.agora())))
        self.s.auditar("colecao.criada", "cti_distribution_collection", cur.lastrowid,
                       {"nome": nome, "tlp": classificacao_tlp})
        return self.obter_colecao(cur.lastrowid)

    def obter_colecao(self, colecao_id: int) -> dict:
        self.s.exigir("cti.ler")
        linha = self.b.um("SELECT * FROM cti_distribution_collection WHERE id=? AND tenant_id=?",
                          (int(colecao_id), self.s.tenant_id))
        if linha is None:
            raise NaoEncontrado("coleção não encontrada neste tenant")
        return dict(linha)

    def listar_colecoes(self) -> list[dict]:
        self.s.exigir("cti.ler")
        linhas = self.b.q(
            "SELECT * FROM cti_distribution_collection WHERE tenant_id=? ORDER BY nome ASC",
            (self.s.tenant_id,))
        return [dict(l) for l in linhas]

    def publicar(self, colecao_id: int, bundle_id: int) -> dict:
        self.s.exigir("cti.administrar")
        colecao = self.obter_colecao(colecao_id)
        bundle = self.compartilhamento.obter_bundle(bundle_id)
        tlp_bundle = bundle["x_ori"]["classificacao_tlp"]
        if ORDEM_TLP[tlp_bundle] > ORDEM_TLP[colecao["classificacao_tlp"]]:
            raise TlpNegado("bundle tem classificação acima da permitida pela coleção")
        if self.b.um("SELECT 1 FROM cti_distribution_item WHERE tenant_id=? AND collection_id=?"
                     " AND bundle_id=?", (self.s.tenant_id, int(colecao_id), int(bundle_id))):
            return {"collection_id": colecao_id, "bundle_id": bundle_id, "novo": False}
        self.b.x(
            "INSERT INTO cti_distribution_item (tenant_id, collection_id, bundle_id, publicado_em)"
            " VALUES (?,?,?,?)",
            (self.s.tenant_id, int(colecao_id), int(bundle_id), para_iso(self.s.agora())))
        self.s.auditar("bundle.publicado", "cti_distribution_item", colecao_id,
                       {"bundle_id": bundle_id})
        return {"collection_id": colecao_id, "bundle_id": bundle_id, "novo": True}

    def consultar(self, colecao_id: int, tlp_solicitante: str = "GREEN") -> dict:
        """Distribuição simulada: devolve objetos do pacote até o TLP do solicitante."""
        self.s.exigir("cti.ler")
        tlp_solicitante = str(tlp_solicitante or "GREEN").upper()
        if tlp_solicitante not in ORDEM_TLP:
            raise ValidacaoError("classificação TLP do solicitante inválida")
        colecao = self.obter_colecao(colecao_id)
        itens = self.b.q(
            "SELECT bundle_id FROM cti_distribution_item WHERE tenant_id=? AND collection_id=?"
            " ORDER BY id ASC", (self.s.tenant_id, int(colecao_id)))
        objetos, bundles = [], []
        for item in itens:
            bundle = self.compartilhamento.obter_bundle(item["bundle_id"])
            bundles.append(bundle["id"])
            for obj in bundle.get("objects", []):
                tlp_obj = (obj.get("x_ori") or {}).get("tlp") or bundle["x_ori"]["classificacao_tlp"]
                if ORDEM_TLP[tlp_obj] <= ORDEM_TLP[tlp_solicitante]:
                    objetos.append(obj)
        return {"colecao": colecao["nome"], "tlp_solicitante": tlp_solicitante,
                "bundles": bundles, "objects": objetos}

    def exportar_colecao(self, colecao_id: int) -> str:
        self.s.exigir("cti.compartilhar")
        dados = self.consultar(colecao_id, tlp_solicitante=self.obter_colecao(colecao_id)["classificacao_tlp"])
        return json.dumps(dados, ensure_ascii=False, indent=2, sort_keys=True)