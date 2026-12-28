"""Exportação/importação em modelo STIX-like próprio, com controle de classificação TLP."""
from __future__ import annotations

import hashlib
import json
import uuid

from .actors import AtorServico, CampanhaServico
from .canonical import ORDEM_TLP
from .core import (NaoEncontrado, Sessao, TlpNegado, TLP_PERMITIDO_POR_PAPEL,
                   ValidacaoError, json_canonico, para_iso)
from .indicators import IndicadorServico

NS_ORI = uuid.UUID("6f1b0c1e-2f5a-5c47-9d6e-0a1b2c3d4e5f")  # namespace estável do ORI SIEM


def _id_estavel(tipo: str, chave: str) -> str:
    return f"{tipo}--{uuid.uuid5(NS_ORI, chave)}"


class CompartilhamentoServico:
    def __init__(self, sessao: Sessao):
        self.s = sessao
        self.b = sessao.banco
        self.indicadores = IndicadorServico(sessao)
        self.atores = AtorServico(sessao)
        self.campanhas = CampanhaServico(sessao)

    # ------------------------------------------------------------ papel do ator
    def _papel_do_ator(self) -> str:
        """Resolve o papel do ator na sessão sem assumir um único nome de atributo.

        Prefere o atributo do contexto (`papel`, `role`, `perfil`); se o objeto de
        sessão não o expuser, deriva das permissões efetivas do próprio contexto.
        """
        for attr in ("papel", "role", "perfil", "role_name", "perfil_acesso"):
            valor = getattr(self.s, attr, None)
            if isinstance(valor, str) and valor in TLP_PERMITIDO_POR_PAPEL:
                return valor
        if self.s.pode("cti.exportar_restrito"):
            return "admin_tenant"
        if self.s.pode("cti.compartilhar"):
            return "analista_cti"
        return "leitor_cti"

    def _tlp_maximo_do_ator(self) -> str:
        papel_ator = self._papel_do_ator()
        permitido = TLP_PERMITIDO_POR_PAPEL.get(papel_ator, "WHITE")
        if self.s.pode("cti.exportar_restrito"):
            return permitido
        return permitido

    # ------------------------------------------------------------ exportação
    def exportar(self, nome: str, tlp_max: str = "AMBER", filtros: dict | None = None) -> dict:
        self.s.exigir("cti.compartilhar")
        tlp_max = str(tlp_max or "AMBER").upper()
        if tlp_max not in ORDEM_TLP:
            raise ValidacaoError("classificação TLP inválida")
        permitido = self._tlp_maximo_do_ator()
        if ORDEM_TLP[tlp_max] > ORDEM_TLP[permitido]:
            raise TlpNegado(
                f"papel '{self._papel_do_ator()}' não pode exportar classificação {tlp_max}")

        agora_iso = para_iso(self.s.agora())
        usuario = getattr(self.s, "usuario", None) or "sistema"
        objetos, excluidos = [], 0
        for ind in self.indicadores.listar(filtros, limite=100000)["itens"]:
            if ORDEM_TLP[ind["tlp"]] > ORDEM_TLP[tlp_max]:
                excluidos += 1
                continue
            oid = _id_estavel("indicator", f"{ind['tenant_id']}|{ind['chave_dedupe']}")
            objetos.append({
                "type": "indicator",
                "id": oid,
                "created": ind["primeira_vez_visto"],
                "modified": ind["ultima_vez_visto"],
                "name": f"{ind['tipo']}:{ind['valor_norm']}",
                "pattern": f"[ori-indicador:{ind['tipo']} = '{ind['valor_norm']}']",
                "pattern_type": "ori-canonico",
                "valid_from": ind["primeira_vez_visto"],
                "valid_until": ind["expira_em"],
                "confidence": ind["confianca_efetiva"],
                "labels": [ind["tipo"], ind["severidade"]],
                "object_marking_refs": [f"marking-ori-tlp--{ind['tlp']}"],
                "x_ori": {"tenant_id": ind["tenant_id"], "tipo": ind["tipo"],
                          "valor": ind["valor_norm"], "confianca": ind["confianca_efetiva"],
                          "tlp": ind["tlp"], "estado": ind["estado"],
                          "referencia": ind["referencia"], "descricao": ind["descricao"]},
            })

        mapa_atores = {}
        for ator in self.atores.listar():
            mapa_atores[ator["id"]] = ator["nome"]
            objetos.append({
                "type": "threat-actor",
                "id": _id_estavel("threat-actor", f"{ator['tenant_id']}|{ator['nome']}"),
                "created": ator["criado_em"], "modified": ator["criado_em"], "name": ator["nome"],
                "aliases": ator["aliases"], "description": ator["descricao"],
                "object_marking_refs": [f"marking-ori-tlp--{tlp_max}"],
                "x_ori": {"tenant_id": ator["tenant_id"], "tlp": tlp_max,
                          "sofisticacao": ator["sofisticacao"], "motivacao": ator["motivacao"],
                          "paises": ator["paises"], "setores": ator["setores"]},
            })

        mapa_campanhas = {}
        for camp in self.campanhas.listar():
            mapa_campanhas[camp["id"]] = camp["nome"]
            objetos.append({
                "type": "campaign",
                "id": _id_estavel("campaign", f"{camp['tenant_id']}|{camp['nome']}"),
                "created": camp["criado_em"], "modified": camp["criado_em"], "name": camp["nome"],
                "aliases": camp["aliases"], "description": camp["descricao"],
                "first_seen": camp["inicio"], "last_seen": camp["fim"],
                "object_marking_refs": [f"marking-ori-tlp--{tlp_max}"],
                "x_ori": {"tenant_id": camp["tenant_id"], "tlp": tlp_max},
            })

        for l in self.b.q(
                "SELECT l.*, i.chave_dedupe FROM cti_indicator_link l JOIN cti_indicator i"
                " ON i.id=l.indicator_id AND i.tenant_id=l.tenant_id WHERE l.tenant_id=?",
                (self.s.tenant_id,)):
            origem = _id_estavel("indicator", f"{self.s.tenant_id}|{l['chave_dedupe']}")
            if l["entidade_tipo"] == "ator":
                nome_entidade = mapa_atores.get(l["entidade_id"])
                tipo_obj = "threat-actor"
            else:
                nome_entidade = mapa_campanhas.get(l["entidade_id"])
                tipo_obj = "campaign"
            if not nome_entidade:
                continue
            alvo = _id_estavel(tipo_obj, f"{self.s.tenant_id}|{nome_entidade}")
            objetos.append({"type": "relationship",
                            "id": _id_estavel("relationship", f"{self.s.tenant_id}|{l['id']}"),
                            "created": l["criado_em"], "modified": l["criado_em"],
                            "relationship_type": l["papel"], "source_ref": origem,
                            "target_ref": alvo,
                            "object_marking_refs": [f"marking-ori-tlp--{tlp_max}"],
                            "x_ori": {"tenant_id": self.s.tenant_id, "tlp": tlp_max}})

        bundle = {
            "type": "bundle", "id": _id_estavel("bundle", f"{self.s.tenant_id}|{nome}|{agora_iso}"),
            "spec_version": "2.1",
            "x_ori": {"tenant_id": self.s.tenant_id, "nome": nome, "gerado_em": agora_iso,
                      "classificacao_tlp": tlp_max, "versao_modulo": "1.0.0",
                      "excluidos_por_tlp": excluidos},
            "objects": objetos,
        }
        conteudo = json_canonico(bundle)
        cur = self.b.x(
            "INSERT INTO cti_bundle (tenant_id, nome, classificacao_tlp, origem, conteudo,"
            " conteudo_hash, criado_em, criado_por) VALUES (?,?,?,?,?,?,?,?)",
            (self.s.tenant_id, nome, tlp_max, "interno", conteudo,
             hashlib.sha256(conteudo.encode("utf-8")).hexdigest(), agora_iso, usuario))
        self.s.auditar("bundle.exportado", "cti_bundle", cur.lastrowid,
                       {"nome": nome, "tlp": tlp_max, "objetos": len(objetos),
                        "excluidos": excluidos})
        return {"bundle_id": cur.lastrowid, "bundle": bundle, "excluidos_por_tlp": excluidos}

    # ------------------------------------------------------------ importação
    def importar(self, bundle: dict, source_id: int) -> dict:
        self.s.exigir("cti.compartilhar")
        if not isinstance(bundle, dict) or bundle.get("type") != "bundle":
            raise ValidacaoError("objeto não é um bundle STIX-like válido")
        objetos = bundle.get("objects") or []
        resumo = {"indicadores_novos": 0, "indicadores_atualizados": 0, "suprimidos": 0,
                  "atores": 0, "campanhas": 0, "relacoes": 0, "ignorados": 0}
        mapa_ator, mapa_campanha = {}, {}
        for obj in objetos:
            tipo = obj.get("type")
            if tipo == "indicator":
                x = obj.get("x_ori") or {}
                if not x.get("tipo") or not x.get("valor"):
                    resumo["ignorados"] += 1
                    continue
                r = self.indicadores.registrar(
                    tipo=x["tipo"], valor=x["valor"], source_id=int(source_id),
                    referencia=x.get("referencia") or f"importado:{bundle.get('id')}",
                    confianca=x.get("confianca"), tlp=x.get("tlp") or "AMBER",
                    descricao=x.get("descricao"))
                if r["acao"] == "criado":
                    resumo["indicadores_novos"] += 1
                elif r["acao"] == "atualizado":
                    resumo["indicadores_atualizados"] += 1
                else:
                    resumo["suprimidos"] += 1
            elif tipo == "threat-actor":
                x = obj.get("x_ori") or {}
                try:
                    ator = self.atores.criar(
                        nome=obj.get("name"), aliases=obj.get("aliases"),
                        descricao=obj.get("description", ""),
                        sofisticacao=x.get("sofisticacao", "media"),
                        motivacao=x.get("motivacao", ""), paises=x.get("paises"),
                        setores=x.get("setores"))
                    resumo["atores"] += 1
                except ValidacaoError:
                    ator = next((a for a in self.atores.listar() if a["nome"] == obj.get("name")), None)
                if ator:
                    mapa_ator[obj.get("id")] = ator["id"]
            elif tipo == "campaign":
                try:
                    camp = self.campanhas.criar(nome=obj.get("name"), aliases=obj.get("aliases"),
                                                descricao=obj.get("description", ""),
                                                inicio=obj.get("first_seen"), fim=obj.get("last_seen"))
                    resumo["campanhas"] += 1
                except ValidacaoError:
                    camp = next((c for c in self.campanhas.listar() if c["nome"] == obj.get("name")), None)
                if camp:
                    mapa_campanha[obj.get("id")] = camp["id"]
        # relações (segunda passada: indicadores já existem)
        for obj in objetos:
            if obj.get("type") != "relationship":
                continue
            origem = obj.get("source_ref") or ""
            alvo = obj.get("target_ref") or ""
            if not origem.startswith("indicator--"):
                continue
            entidade_id = mapa_ator.get(alvo) or mapa_campanha.get(alvo)
            entidade_tipo = ("ator" if alvo in mapa_ator
                             else ("campanha" if alvo in mapa_campanha else None))
            if not entidade_id or not entidade_tipo:
                resumo["ignorados"] += 1
                continue
            indicador_id = self._resolver_indicador_por_id_estavel(origem)
            if indicador_id is None:
                resumo["ignorados"] += 1
                continue
            self.atores.vincular(indicador_id, entidade_tipo, entidade_id,
                                 obj.get("relationship_type", "indica"))
            resumo["relacoes"] += 1
        self.s.auditar("bundle.importado", "cti_bundle", bundle.get("id"), resumo)
        return resumo

    def _resolver_indicador_por_id_estavel(self, object_id: str):
        for ind in self.indicadores.listar(limite=100000)["itens"]:
            if _id_estavel("indicator", f"{ind['tenant_id']}|{ind['chave_dedupe']}") == object_id:
                return ind["id"]
        return None

    def listar_bundles(self) -> list[dict]:
        self.s.exigir("cti.ler")
        linhas = self.b.q(
            "SELECT id, nome, classificacao_tlp, conteudo_hash, criado_em, criado_por"
            " FROM cti_bundle WHERE tenant_id=? ORDER BY id DESC", (self.s.tenant_id,))
        return [dict(l) for l in linhas]

    def obter_bundle(self, bundle_id: int) -> dict:
        self.s.exigir("cti.compartilhar")
        linha = self.b.um("SELECT * FROM cti_bundle WHERE id=? AND tenant_id=?",
                          (int(bundle_id), self.s.tenant_id))
        if linha is None:
            raise NaoEncontrado("bundle não encontrado neste tenant")
        return json.loads(linha["conteudo"])