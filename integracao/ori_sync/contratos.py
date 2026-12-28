"""Contratos de dados versionados por objeto compartilhado + quarentena."""
import json
from pathlib import Path

from .armazenamento import agora
from .erros import EsquemaInvalido


def _c(tipo, obrigatorio=False):
    return {"tipo": tipo, "obrigatorio": obrigatorio}


ESQUEMAS = {
    "indicador": {"versao": 1, "campos": {
        "id": _c("str", True), "tenant_id": _c("str", True), "tipo": _c("str", True),
        "valor": _c("str", True), "fonte": _c("str", True), "severidade": _c("str"),
        "confianca": _c("float"), "tags": _c("list"), "mitre": _c("str")}},
    "achado": {"versao": 1, "campos": {
        "id": _c("str", True), "tenant_id": _c("str", True), "ativo_id": _c("str", True),
        "titulo": _c("str", True), "severidade": _c("str", True), "origem": _c("str", True),
        "cve": _c("str"), "pontuacao": _c("float"), "status": _c("str")}},
    "alerta": {"versao": 1, "campos": {
        "id": _c("str", True), "tenant_id": _c("str", True), "titulo": _c("str", True),
        "severidade": _c("str", True), "entidade_tipo": _c("str"), "entidade_id": _c("str"),
        "risco": _c("float"), "regra": _c("str"), "indicadores": _c("list"),
        "risco_entidade": _c("float"), "vinculos": _c("list"), "enriquecido_por": _c("str")}},
    "caso": {"versao": 1, "campos": {
        "id": _c("str", True), "tenant_id": _c("str", True), "titulo": _c("str", True),
        "estado": _c("str", True), "prioridade": _c("str"), "alertas": _c("list")}},
    "ativo": {"versao": 1, "campos": {
        "id": _c("str", True), "tenant_id": _c("str", True), "nome": _c("str", True),
        "classe": _c("str", True), "criticidade": _c("str"), "ip": _c("str"), "tags": _c("list")}},
    "identidade": {"versao": 1, "campos": {
        "id": _c("str", True), "tenant_id": _c("str", True), "nome": _c("str", True),
        "login": _c("str"), "perfil": _c("str"), "risco": _c("float"), "tags": _c("list")}},
    "evidencia": {"versao": 1, "campos": {
        "id": _c("str", True), "tenant_id": _c("str", True), "caso_id": _c("str", True),
        "tipo": _c("str", True), "hash": _c("str", True), "descricao": _c("str")}},
}


def _tipo_ok(valor, tipo):
    if tipo == "str":
        return isinstance(valor, str)
    if tipo == "int":
        return isinstance(valor, int) and not isinstance(valor, bool)
    if tipo == "float":
        return isinstance(valor, (int, float)) and not isinstance(valor, bool)
    if tipo == "bool":
        return isinstance(valor, bool)
    if tipo == "list":
        return isinstance(valor, list)
    if tipo == "dict":
        return isinstance(valor, dict)
    return False


def esquemas_para_json(esquemas=None):
    esquemas = esquemas or ESQUEMAS
    pacote = {"contrato": "ori_sync.dados", "versao_arquivo": 1, "esquemas": {}}
    for nome, esp in esquemas.items():
        pacote["esquemas"][nome] = {
            "versao": esp["versao"],
            "campos": [
                {"nome": campo, "tipo": defi["tipo"], "obrigatorio": bool(defi["obrigatorio"])}
                for campo, defi in sorted(esp["campos"].items())
            ],
        }
    return json.dumps(pacote, indent=2, ensure_ascii=False)


def carregar_esquemas_de_disco(caminho):
    """Le o arquivo publicado em esquemas/ e devolve o dicionario interno."""
    caminho = Path(caminho)
    carregados = {}
    if not caminho.is_dir():
        return carregados
    for arquivo in sorted(caminho.glob("*.json")):
        dados = json.loads(arquivo.read_text(encoding="utf-8"))
        itens = dados.get("esquemas", dados)
        for nome, esp in itens.items():
            carregados[nome] = {
                "versao": int(esp["versao"]),
                "campos": {
                    c["nome"]: {"tipo": c["tipo"], "obrigatorio": bool(c.get("obrigatorio", False))}
                    for c in esp["campos"]
                },
            }
    return carregados


class Validador:
    """Valida na borda de cada modulo; rejeitados vao para quarentena."""

    def __init__(self, banco, auditoria, esquemas=None):
        self.banco = banco
        self.auditoria = auditoria
        self.esquemas = esquemas or ESQUEMAS

    def quarentenar(self, ctx, esquema, dados, motivo, origem):
        payload = json.dumps(dados, sort_keys=True, ensure_ascii=False, default=str)
        self.banco.executar(
            "INSERT INTO quarentena (tenant_id, esquema, motivo, payload, criado_em) VALUES (?,?,?,?,?)",
            (ctx.tenant_id, esquema, motivo, payload, agora()),
        )
        self.auditoria.registrar(
            ctx.tenant_id, ctx.ator, "contrato.rejeitado", esquema, resultado="negado",
            detalhe={"motivo": motivo, "origem": origem},
        )

    def validar(self, ctx, esquema, dados, versao=1, origem="desconhecido"):
        problemas = []
        esp = self.esquemas.get(esquema)
        if esp is None:
            problemas.append(f"esquema desconhecido: {esquema}")
        else:
            if int(versao) != esp["versao"]:
                problemas.append(f"versao nao suportada: {versao} (esperada {esp['versao']})")
            if not isinstance(dados, dict):
                problemas.append("payload nao e objeto")
            else:
                for campo, defi in sorted(esp["campos"].items()):
                    presente = campo in dados and dados[campo] is not None
                    if defi["obrigatorio"] and not presente:
                        problemas.append(f"campo obrigatorio ausente: {campo}")
                    elif presente and not _tipo_ok(dados[campo], defi["tipo"]):
                        problemas.append(f"tipo invalido em {campo}: esperado {defi['tipo']}")
                for campo in sorted(dados):
                    if campo not in esp["campos"]:
                        problemas.append(f"campo nao previsto: {campo}")
                if dados.get("tenant_id") != ctx.tenant_id:
                    problemas.append("tenant_id divergente do contexto")
        if problemas:
            motivo = "; ".join(problemas)
            self.quarentenar(ctx, esquema, dados, motivo, origem)
            raise EsquemaInvalido(motivo, {"esquema": esquema, "origem": origem})
        return dados

    def listar_quarentena(self, ctx, limite=100):
        return self.banco.consultar(
            "SELECT id, esquema, motivo, criado_em FROM quarentena WHERE tenant_id=? ORDER BY id DESC LIMIT ?",
            (ctx.tenant_id, limite),
        )