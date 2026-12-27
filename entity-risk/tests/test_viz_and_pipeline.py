import json
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

from ori_siem.pipeline import run_analysis

DATA = Path(__file__).resolve().parents[1] / "data"


class VizAndPipelineTests(unittest.TestCase):
    def test_svg_outputs_are_well_formed(self):
        with tempfile.TemporaryDirectory() as tmp:
            run_analysis(DATA, tmp)
            for name in ("risk.svg", "timeline.svg", "graph.svg", "hunt.svg"):
                path = Path(tmp) / name
                self.assertTrue(path.exists(), name)
                root = ET.fromstring(path.read_text(encoding="utf-8"))
                self.assertTrue(root.tag.endswith("svg"))
                self.assertIsNotNone(root.find("{http://www.w3.org/2000/svg}title"))

    def test_pipeline_writes_expected_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            outcome = run_analysis(DATA, tmp)
            for name in ("risk.json", "timeline.json", "hunt.json", "enrichment.json",
                         "timeline.txt", "relatorio.md"):
                self.assertTrue((Path(tmp) / name).exists(), name)
            risk = json.loads((Path(tmp) / "risk.json").read_text(encoding="utf-8"))
            self.assertEqual(risk[0]["entity"], "host:H-0142")
            self.assertEqual(outcome["hunt"].verdict, "confirmado")
            self.assertTrue(outcome["records"])

    def test_escape_in_svg_title(self):
        from ori_siem.risk_engine import RiskAssessment
        from ori_siem.models import EntityRef
        from ori_siem.viz_svg import risk_bars
        item = RiskAssessment(EntityRef("host", "H<1>&x"), 50.0, "high", 1.0, 0.0, 1, None, None)
        svg = risk_bars([item])
        ET.fromstring(svg)
        self.assertIn("H&lt;1&gt;&amp;x", svg)


if __name__ == "__main__":
    unittest.main()