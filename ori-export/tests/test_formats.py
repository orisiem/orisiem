"""Testes de ida e volta dos formatos do ori_export."""
from __future__ import annotations

import io
import json
import struct
import unittest
import xml.etree.ElementTree as ET
import zipfile
import zlib

from ori_export.audit import MemoryAuditSink
from ori_export.config import ExportPolicy
from ori_export.formats.csv_json import read_csv, read_jsonl
from ori_export.models import ExportRequest
from ori_export.service import ExportService

from tests.fixtures import actor, dataset_for

MAIN_NS = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"


def png_chunks(data: bytes):
    assert data[:8] == b"\x89PNG\r\n\x1a\n"
    position = 8
    chunks = []
    while position < len(data):
        length = struct.unpack(">I", data[position:position + 4])[0]
        tag = data[position + 4:position + 8]
        payload = data[position + 8:position + 8 + length]
        crc = struct.unpack(">I", data[position + 8 + length:position + 12 + length])[0]
        assert crc == (zlib.crc32(tag + payload) & 0xFFFFFFFF)
        chunks.append((tag, payload))
        position += 12 + length
    return chunks


class FormatRoundTripTests(unittest.TestCase):
    def setUp(self):
        policy = ExportPolicy(async_threshold_rows=100000, max_export_rows=100000)
        self.service = ExportService(policy=policy, audit_sink=MemoryAuditSink())

    def _export(self, context, fmt, rows=20, **options):
        request = ExportRequest(
            actor=actor(), context=context, dataset=dataset_for(context, rows),
            fmt=fmt, filters={"severidade": "alta", "periodo": "7d"}, options=options,
        )
        return self.service.export(request)

    # ---------------- CSV ----------------
    def test_csv_round_trip(self):
        result = self._export("search", "csv")
        self.assertEqual(result.mode, "sync")
        text = result.content.decode("utf-8")
        self.assertTrue(text.startswith("# "))
        parsed = read_csv(result.content)
        self.assertEqual(len(parsed), 20)
        self.assertIn("Host", parsed[0])
        self.assertIn("Severidade", parsed[0])
        self.assertTrue(any("10.20." in row["IP de origem"] for row in parsed))

    def test_csv_header_por_nome(self):
        result = self._export("alerts", "csv", csv_header="name")
        parsed = read_csv(result.content)
        self.assertIn("alert_id", parsed[0])

    # ---------------- JSON / JSONL ----------------
    def test_json_round_trip(self):
        result = self._export("search", "json")
        payload = json.loads(result.content.decode("utf-8"))
        self.assertEqual(payload["provenance"]["tenant_id"], "t-001")
        self.assertEqual(payload["provenance"]["actor_role"], "lead")
        self.assertEqual(payload["provenance"]["context"], "search")
        self.assertEqual(payload["dataset"]["row_count"], 20)
        self.assertEqual(len(payload["rows"]), 20)
        self.assertEqual(len(payload["provenance"]["signature"]), 64)

    def test_jsonl_round_trip(self):
        result = self._export("alerts", "jsonl")
        records = read_jsonl(result.content)
        self.assertEqual(len(records), 21)
        self.assertIn("_provenance", records[0])
        self.assertEqual(records[0]["_provenance"]["rows_exported"], 20)
        self.assertIn("alert_id", records[1])

    # ---------------- TXT ----------------
    def test_txt_content(self):
        result = self._export("assets", "txt")
        text = result.content.decode("utf-8")
        self.assertIn("ORI SIEM", text)
        self.assertIn("20 linha(s) exportada(s)", text)
        self.assertIn("Hostname", text)

    # ---------------- HTML ----------------
    def test_html_print_ready(self):
        result = self._export("cases", "html")
        html = result.content.decode("utf-8")
        self.assertTrue(html.startswith("<!DOCTYPE html>"))
        self.assertIn("@media print", html)
        self.assertGreaterEqual(html.count("<tr>"), 21)
        self.assertIn("t-001", html)

    def test_html_com_grafico(self):
        result = self._export("report", "html")
        html = result.content.decode("utf-8")
        self.assertIn("<svg", html)
        self.assertIn("</svg>", html)

    # ---------------- XLSX ----------------
    def test_xlsx_abre_e_contem_dados(self):
        result = self._export("dashboard", "xlsx")
        with zipfile.ZipFile(io.BytesIO(result.content)) as archive:
            names = set(archive.namelist())
            for expected in ("[Content_Types].xml", "xl/workbook.xml", "xl/styles.xml",
                             "xl/worksheets/sheet1.xml", "xl/worksheets/sheet2.xml"):
                self.assertIn(expected, names)
            sheet = ET.fromstring(archive.read("xl/worksheets/sheet1.xml"))
            provenance_sheet = ET.fromstring(archive.read("xl/worksheets/sheet2.xml"))

        namespaces = {"m": MAIN_NS}
        rows = sheet.findall(".//m:sheetData/m:row", namespaces)
        self.assertEqual(len(rows), 21)
        header_text = "".join(
            node.text or "" for node in rows[0].iter(f"{{{MAIN_NS}}}t")
        )
        self.assertIn("Painel", header_text)
        prov_rows = provenance_sheet.findall(".//m:sheetData/m:row", namespaces)
        prov_text = "".join(
            node.text or "" for node in provenance_sheet.iter(f"{{{MAIN_NS}}}t")
        )
        self.assertIn("t-001", prov_text)
        self.assertGreaterEqual(len(prov_rows), 5)

    # ---------------- SVG ----------------
    def test_svg_valido_com_metadados(self):
        result = self._export("widget", "svg")
        root = ET.fromstring(result.content)
        self.assertTrue(root.tag.endswith("svg"))
        metadata = root.find("{http://www.w3.org/2000/svg}metadata")
        self.assertIsNotNone(metadata)
        self.assertIn("t-001", metadata.text)
        self.assertIn("<text", result.content.decode("utf-8"))

    def test_svg_tabela_sem_grafico(self):
        result = self._export("search", "svg")
        root = ET.fromstring(result.content)
        self.assertTrue(root.tag.endswith("svg"))
        self.assertGreater(len(result.content), 2000)

    # ---------------- PNG ----------------
    def test_png_valido(self):
        result = self._export("widget", "png")
        chunks = png_chunks(result.content)
        tags = [tag for tag, _ in chunks]
        self.assertEqual(tags[0], b"IHDR")
        self.assertEqual(tags[-1], b"IEND")
        self.assertIn(b"IDAT", tags)
        self.assertIn(b"tEXt", tags)

        width, height, depth, color_type = struct.unpack(">IIBB", dict(chunks)[b"IHDR"][:10])
        self.assertGreater(width, 50)
        self.assertGreater(height, 50)
        self.assertEqual((depth, color_type), (8, 2))

        compressed = b"".join(payload for tag, payload in chunks if tag == b"IDAT")
        raw = zlib.decompress(compressed)
        self.assertEqual(len(raw), height * (1 + width * 3))

        comment = b"".join(payload for tag, payload in chunks if tag == b"tEXt")
        self.assertIn(b"t-001", comment)

    def test_png_tabela_sem_grafico(self):
        result = self._export("assets", "png")
        chunks = png_chunks(result.content)
        self.assertEqual(chunks[-1][0], b"IEND")


if __name__ == "__main__":
    unittest.main()