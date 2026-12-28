"""Cadastro de fontes de coleta (feed, api, arquivo, manual) por tenant."""
from __future__ import annotations

from .core import NaoEncontrado, Sessao, ValidacaoError, para_iso

TIPOS_FONTE = ("feed", "api", "arquivo", "manual")
NOTAS_CONFIABILIDADE = ("A", "B", "C", "D", "E", "F")


class FonteServico:
    def __init__(self, sessao: Sessao):
        self.s = sessao
        self.b = sessao.banco

    def criar(self, *, nome: str, tipo: str, confiabilidade: str, cadencia_min: int = 1440,
              teto_disco_mb: int = 64, url_hint: str | None = None, ativo: bool = True) -> dict:
        self.s.exigir("cti.administrar")
        nome = (nome or "").strip()
        if not nome:
            raise ValidacaoError("nome da fonte é obrigatório")
        tipo = (tipo or "").lower()
        if tipo not in TIPOS_FONTE:
            raise ValidacaoError(f"tipo de fonte inválido: {tipo}")
        confiabilidade = (confiabilidade or "").upper()
        if confiabilidade not in NOTAS_CONFIABILIDADE:
            raise ValidacaoError("confiabilidade deve ser A, B, C, D, E ou F")
        if int(cadencia_min) < 5:
            raise ValidacaoError("cadência mínima é de 5 minutos")
        if int(teto_disco_mb) < 1:
            raise ValidacaoError("teto de disco deve ser de pelo menos 1 MB")
        if self.b.um("SELECT 1 FROM cti_source WHERE tenant_id=? AND nome=?",
                     (self.s.tenant_id, nome)):
            raise ValidacaoError(f"fonte já cadastrada neste tenant: {nome}")
        agora = para_iso(self.s.agora())
        # ID explícito e único por processo: evita reciclagem entre bancos de tenants
        # distintos e mantém o filtro por tenant_id como barreira definitiva.
        novo_id = self.b.alocar_id("cti_source")
        self.b.x(
            "INSERT INTO cti_source (id, tenant_id, nome, tipo, confiabilidade, cadencia_min,"
            " teto_disco_mb, url_hint, ativo, criado_em, atualizado_em)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (novo_id, self.s.tenant_id, nome, tipo, confiabilidade, int(cadencia_min),
             int(teto_disco_mb), url_hint, 1 if ativo else 0, agora, agora))
        self.s.auditar("fonte.criada", "cti_source", novo_id,
                       {"nome": nome, "tipo": tipo, "confiabilidade": confiabilidade})
        return self.obter(novo_id)

    def obter(self, source_id: int) -> dict:
        self.s.exigir("cti.ler")
        linha = self.b.um("SELECT * FROM cti_source WHERE id=? AND tenant_id=?",
                          (int(source_id), self.s.tenant_id))
        if linha is None:
            raise NaoEncontrado("fonte não encontrada neste tenant")
        return self._serializar(linha)

    def listar(self) -> list[dict]:
        self.s.exigir("cti.ler")
        linhas = self.b.q("SELECT * FROM cti_source WHERE tenant_id=? ORDER BY nome ASC",
                          (self.s.tenant_id,))
        return [self._serializar(l) for l in linhas]

    def atualizar(self, source_id: int, **campos) -> dict:
        self.s.exigir("cti.administrar")
        self.obter(source_id)
        permitidos = {"nome": str, "tipo": str, "confiabilidade": str, "cadencia_min": int,
                      "teto_disco_mb": int, "url_hint": str, "ativo": bool}
        sets, params = [], []
        for campo, valor in campos.items():
            if campo not in permitidos:
                raise ValidacaoError(f"campo não editável: {campo}")
            if campo == "confiabilidade":
                valor = str(valor).upper()
                if valor not in NOTAS_CONFIABILIDADE:
                    raise ValidacaoError("confiabilidade inválida")
            if campo == "tipo":
                valor = str(valor).lower()
                if valor not in TIPOS_FONTE:
                    raise ValidacaoError("tipo de fonte inválido")
            if campo == "ativo":
                valor = 1 if valor else 0
            sets.append(f"{campo}=?")
            params.append(valor)
        if not sets:
            return self.obter(source_id)
        sets.append("atualizado_em=?")
        params.append(para_iso(self.s.agora()))
        params += [int(source_id), self.s.tenant_id]
        self.b.x(f"UPDATE cti_source SET {', '.join(sets)} WHERE id=? AND tenant_id=?", params)
        self.s.auditar("fonte.atualizada", "cti_source", source_id, {"campos": list(campos)})
        return self.obter(source_id)

    @staticmethod
    def _serializar(linha) -> dict:
        return {"id": linha["id"], "tenant_id": linha["tenant_id"], "nome": linha["nome"],
                "tipo": linha["tipo"], "confiabilidade": linha["confiabilidade"],
                "cadencia_min": linha["cadencia_min"], "teto_disco_mb": linha["teto_disco_mb"],
                "url_hint": linha["url_hint"], "ativo": bool(linha["ativo"]),
                "etag": linha["etag"], "last_modified": linha["last_modified"],
                "ultima_coleta_em": linha["ultima_coleta_em"],
                "bytes_usados": linha["bytes_usados"]}