"""Auditoria encadeada por hash de toda operacao entre modulos."""
import hashlib
import json

from .armazenamento import agora

GENESIS = "0" * 64


class Auditoria:
    def __init__(self, banco):
        self.banco = banco

    def _corpo(self, ts, tenant_id, ator, acao, alvo, resultado, detalhe_json):
        return "|".join([
            ts,
            str(tenant_id or ""),
            str(ator or ""),
            acao,
            "" if alvo is None else str(alvo),
            resultado,
            detalhe_json,
        ])

    def registrar(self, tenant_id, ator, acao, alvo=None, resultado="ok", detalhe=None):
        anterior = self.banco.um("SELECT hash FROM auditoria ORDER BY seq DESC LIMIT 1")
        hash_anterior = anterior["hash"] if anterior else GENESIS
        ts = agora()
        detalhe_json = json.dumps(detalhe or {}, sort_keys=True, ensure_ascii=False, default=str)
        corpo = self._corpo(ts, tenant_id, ator, acao, alvo, resultado, detalhe_json)
        assinatura = hashlib.sha256((hash_anterior + "|" + corpo).encode("utf-8")).hexdigest()
        cur = self.banco.executar(
            "INSERT INTO auditoria (ts, tenant_id, ator, acao, alvo, resultado, detalhe, hash_anterior, hash) "
            "VALUES (?,?,?,?,?,?,?,?,?)",
            (ts, tenant_id, ator, acao, None if alvo is None else str(alvo), resultado,
             detalhe_json, hash_anterior, assinatura),
        )
        return cur.lastrowid

    def verificar_cadeia(self):
        anterior = GENESIS
        for linha in self.banco.consultar("SELECT * FROM auditoria ORDER BY seq ASC"):
            corpo = self._corpo(linha["ts"], linha["tenant_id"], linha["ator"], linha["acao"],
                                linha["alvo"], linha["resultado"], linha["detalhe"])
            esperado = hashlib.sha256((anterior + "|" + corpo).encode("utf-8")).hexdigest()
            if linha["hash_anterior"] != anterior or linha["hash"] != esperado:
                return False, linha["seq"]
            anterior = linha["hash"]
        return True, None

    def listar(self, tenant_id=None, acao=None, resultado=None, limite=200):
        conds, params = [], []
        if tenant_id is not None:
            conds.append("tenant_id=?")
            params.append(tenant_id)
        if acao is not None:
            conds.append("acao=?")
            params.append(acao)
        if resultado is not None:
            conds.append("resultado=?")
            params.append(resultado)
        sql = "SELECT * FROM auditoria"
        if conds:
            sql += " WHERE " + " AND ".join(conds)
        sql += " ORDER BY seq DESC LIMIT ?"
        params.append(limite)
        return self.banco.consultar(sql, tuple(params))