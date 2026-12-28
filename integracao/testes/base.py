"""Base comum dos testes: dois tenants sinteticos, contexto e auditoria."""
import pathlib
import sys
import unittest

RAIZ = pathlib.Path(__file__).resolve().parents[1]
if str(RAIZ) not in sys.path:
    sys.path.insert(0, str(RAIZ))

from ori_sync.api import OriSync  # noqa: E402
from ori_sync.exemplos import LOTE_A, LOTE_B, TENANT_A, TENANT_B, semear  # noqa: E402


class CasoBase(unittest.TestCase):
    def setUp(self):
        self.ori = OriSync()
        self.ctx_a = self.ori.emitir_contexto(TENANT_A, ator="analista.a")
        self.ctx_b = self.ori.emitir_contexto(TENANT_B, ator="analista.b")
        self.ctx_plat = self.ori.emitir_contexto("plataforma", ator="servico.metricas",
                                                 escopo="plataforma")
        semear(self.ori, self.ctx_a, LOTE_A)
        semear(self.ori, self.ctx_b, LOTE_B)

    def auditorias(self, acao=None, resultado=None, limite=800):
        return self.ori.auditoria.listar(acao=acao, resultado=resultado, limite=limite)

    def houve(self, acao, resultado="negado"):
        return len(self.auditorias(acao=acao, resultado=resultado)) > 0