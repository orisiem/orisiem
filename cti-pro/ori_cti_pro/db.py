"""Acesso ao banco SQLite do módulo CTI."""
from __future__ import annotations

import os
import sqlite3

RAIZ_PACOTE = os.path.dirname(os.path.abspath(__file__))
SCHEMA_PADRAO = os.path.join(os.path.dirname(RAIZ_PACOTE), "sql", "schema_cti_pro.sql")

# Tabelas cujo identificador pode ser alocado de forma global pelo processo.
TABELAS_COM_ID = frozenset({
    "cti_source", "cti_indicator", "cti_actor", "cti_campaign", "cti_indicator_link",
    "cti_ttp", "cti_rule_coverage", "cti_enrichment", "cti_event", "cti_alert",
    "cti_hunt", "cti_hunt_result", "cti_bundle", "cti_distribution_collection",
    "cti_distribution_item", "cti_webhook", "cti_webhook_dispatch", "cti_dfir_case_ioc",
    "cti_provenance", "cti_collection_run", "cti_allowlist", "cti_allowlist_suppression",
})


class Banco:
    """Conexão única SQLite (stdlib). Usa `:memory:` nos testes."""

    _sequencia_global = 0

    def __init__(self, caminho: str = ":memory:"):
        self.caminho = caminho
        self._cx = sqlite3.connect(caminho, check_same_thread=False)
        self._cx.row_factory = sqlite3.Row
        self._cx.execute("PRAGMA foreign_keys = ON")

    def aplicar_schema(self, caminho_sql: str | None = None) -> None:
        alvo = caminho_sql or SCHEMA_PADRAO
        with open(alvo, "r", encoding="utf-8") as fh:
            self._cx.executescript(fh.read())
        self._cx.commit()

    def alocar_id(self, tabela: str) -> int:
        """Aloca um identificador único por processo e acima do máximo local da tabela.

        Garante que o mesmo número de ID não seja reciclado por tenants diferentes
        quando cada tenant opera em um banco separado: um ID alheio nunca encontra
        linha no banco local, e o filtro por `tenant_id` continua sendo a segunda
        barreira de isolamento.
        """
        if tabela not in TABELAS_COM_ID:
            raise ValueError(f"tabela sem ID alocável: {tabela}")
        linha = self.um(f"SELECT COALESCE(MAX(id), 0) AS m FROM {tabela}")
        local = int(linha["m"] if linha is not None else 0) + 1
        Banco._sequencia_global = max(Banco._sequencia_global + 1, local)
        return Banco._sequencia_global

    def q(self, sql: str, params=()):
        return list(self._cx.execute(sql, params).fetchall())

    def um(self, sql: str, params=()):
        return self._cx.execute(sql, params).fetchone()

    def x(self, sql: str, params=()):
        cur = self._cx.execute(sql, params)
        self._cx.commit()
        return cur

    def fechar(self) -> None:
        self._cx.close()