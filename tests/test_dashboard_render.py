"""Render tests do dashboard ORI SIEM (frontend/dashboard/dashboard.test.js).

Executa a suíte Node pura (node:test + stub de DOM, sem CDN/rede/dependências)
que exercita as 16 telas, contadores/badges, dry-run de escalação, seleção em
massa, busca, drawer, modal, filtros e troca de tenant. Sem Node no ambiente,
o teste é pulado (o dashboard continua estático e sem build).
"""
from __future__ import annotations

import shutil
import subprocess
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DASHBOARD_TEST = ROOT / "frontend" / "dashboard" / "dashboard.test.js"


class TestDashboardRender(unittest.TestCase):
    def test_render_tests_node(self):
        node = shutil.which("node")
        if node is None:
            self.skipTest("node não disponível neste ambiente")
        self.assertTrue(DASHBOARD_TEST.is_file(), "dashboard.test.js ausente")
        proc = subprocess.run(
            [node, "--test", str(DASHBOARD_TEST)],
            capture_output=True, text=True, timeout=180, cwd=ROOT,
        )
        self.assertEqual(
            proc.returncode, 0,
            "render tests do dashboard falharam:\n" + proc.stdout + proc.stderr,
        )
        self.assertIn("fail 0", proc.stdout)


if __name__ == "__main__":
    unittest.main()
