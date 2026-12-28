"""Excecoes e codigos do pacote ori_sync."""


class ErroSync(Exception):
    codigo = "ERRO_SYNC"

    def __init__(self, mensagem, detalhe=None):
        super().__init__(mensagem)
        self.mensagem = mensagem
        self.detalhe = detalhe or {}

    def __str__(self):
        return f"[{self.codigo}] {self.mensagem}"


class ContextoAusente(ErroSync):
    codigo = "CTX_AUSENTE"


class ContextoInvalido(ErroSync):
    codigo = "CTX_INVALIDO"


class ViolacaoIsolamento(ErroSync):
    codigo = "ISOLAMENTO"


class EsquemaInvalido(ErroSync):
    codigo = "ESQUEMA"


class ModuloIndisponivel(ErroSync):
    codigo = "MODULO_INDISPONIVEL"


class ErroChaveSemTenant(ErroSync):
    codigo = "CACHE_SEM_TENANT"