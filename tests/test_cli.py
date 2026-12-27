"""Testes da CLI (offline)."""
from __future__ import annotations

import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from orisiem.cli import main

RULES = Path(__file__).resolve().parents[1] / "rules"


class TestCli(unittest.TestCase):
    """Comandos demo, rules e ingest."""

    def test_demo(self):
        """demo roda com os eventos sinteticos e imprime JSON valido."""
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(["demo", "--rules", str(RULES)])
        self.assertEqual(code, 0)
        data = json.loads(buf.getvalue())
        self.assertEqual(data["received"], 3)
        self.assertEqual(data["parsed"], 3)

    def test_rules(self):
        """rules valida o diretorio e informa a contagem."""
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            code = main(["rules", str(RULES)])
        self.assertEqual(code, 0)
        self.assertIn("regra(s) valida(s)", buf.getvalue())

    def test_ingest(self):
        """ingest le o arquivo e imprime o resumo."""
        with tempfile.TemporaryDirectory() as td:
            path = Path(td) / "eventos.jsonl"
            path.write_text('{"event":{"action":"logon","outcome":"failure"},'
                            '"user":{"name":"joao"}}\n', encoding="utf-8")
            buf = io.StringIO()
            with contextlib.redirect_stdout(buf):
                code = main(["ingest", str(path), "--tenant", "t1",
                             "--rules", str(RULES)])
        self.assertEqual(code, 0)
        self.assertIn("alertas:", buf.getvalue())


if __name__ == "__main__":
    unittest.main()
