"""Testes das regras de governança do ori_export."""
from __future__ import annotations

import hashlib
import json
import os
import tempfile
import unittest

from ori_export.audit import MemoryAuditSink, SqliteAuditSink
from ori_export.config import ExportPolicy
from ori_export.models import ExportDenied, ExportError, ExportRequest
from ori_export.service import ExportService

from tests.fixtures import actor, dataset_for


def make_service(**policy_overrides):
    policy = ExportPolicy(**policy_overrides)
    sink = MemoryAuditSink()
    return ExportService(policy=policy, audit_sink=sink), policy, sink


class GovernanceTests(unittest.TestCase):
    def test_cross_tenant_bloqueado(self):
        service, _, _ = make_service()
        request = ExportRequest(
            actor=actor(tenant="t-002"), context="search",
            dataset=dataset_for("search", 5), fmt="csv", tenant_id="t-001",
        )
        with self.assertRaises(ExportDenied) as ctx:
            service.export(request)
        self.assertEqual(ctx.exception.code, "cross_tenant_denied")

    def test_papel_insuficiente_no_contexto_auditoria(self):
        service, _, _ = make_service()
        request = ExportRequest(actor=actor(role="viewer"), context="audit",
                                dataset=dataset_for("audit", 5), fmt="jsonl")
        with self.assertRaises(ExportDenied) as ctx:
            service.export(request)
        self.assertEqual(ctx.exception.code, "role_not_allowed")

    def test_formato_nao_permitido_no_contexto(self):
        service, _, _ = make_service()
        request = ExportRequest(actor=actor(role="admin"), context="audit",
                                dataset=dataset_for("audit", 5), fmt="png")
        with self.assertRaises(ExportDenied) as ctx:
            service.export(request)
        self.assertEqual(ctx.exception.code, "unsupported_format_for_context")

    def test_mascaramento_aplicado_por_padrao(self):
        service, _, _ = make_service()
        result = service.export(ExportRequest(
            actor=actor(), context="search", dataset=dataset_for("search", 6), fmt="json",
        ))
        payload = json.loads(result.content.decode("utf-8"))
        self.assertIn("src_ip", result.masked_fields)
        self.assertIn("user", result.masked_fields)
        first = payload["rows"][0]
        self.assertIn("***", first["src_ip"])
        self.assertNotIn("10.20.0.0", first["src_ip"])
        self.assertTrue(first["user"].endswith(".local"))

    def test_desmascarar_exige_papel_minimo(self):
        service, _, _ = make_service()
        denied = ExportRequest(actor=actor(role="analyst"), context="search",
                               dataset=dataset_for("search", 4), fmt="json",
                               options={"masking": "none"})
        with self.assertRaises(ExportDenied) as ctx:
            service.export(denied)
        self.assertEqual(ctx.exception.code, "masking_not_allowed")

        allowed = service.export(ExportRequest(
            actor=actor(role="lead"), context="search", dataset=dataset_for("search", 4),
            fmt="json", options={"masking": "none"},
        ))
        self.assertEqual(allowed.masked_fields, [])
        payload = json.loads(allowed.content.decode("utf-8"))
        self.assertTrue(payload["rows"][0]["src_ip"].startswith("10.20."))

    def test_projecao_descarta_colunas_fora_do_perfil(self):
        service, _, _ = make_service()
        result = service.export(ExportRequest(
            actor=actor(), context="search", dataset=dataset_for("search", 3, extra_column=True),
            fmt="json",
        ))
        payload = json.loads(result.content.decode("utf-8"))
        self.assertNotIn("campo_extra_secreto", payload["rows"][0])
        self.assertNotIn("campo_extra_secreto", [c["name"] for c in payload["dataset"]["columns"]])

    def test_teto_duro_de_linhas(self):
        service, _, _ = make_service(max_export_rows=50)
        request = ExportRequest(actor=actor(), context="search",
                                dataset=dataset_for("search", 80), fmt="csv")
        with self.assertRaises(ExportDenied) as ctx:
            service.export(request)
        self.assertEqual(ctx.exception.code, "row_limit_exceeded")

    def test_job_assincrono_com_download_e_token(self):
        service, _, _ = make_service(async_threshold_rows=40, job_ttl_seconds=600)
        result = service.export(ExportRequest(
            actor=actor(), context="search", dataset=dataset_for("search", 120), fmt="csv",
        ))
        self.assertEqual(result.mode, "async")
        self.assertIsNone(result.content)
        self.assertIsNotNone(result.job_id)
        self.assertIsNotNone(result.download_token)

        job = service.jobs.wait(result.job_id, timeout=10)
        self.assertEqual(job.status, "done")
        self.assertEqual(job.rows_done, 120)

        download = service.download(result.job_id, result.download_token, actor())
        self.assertEqual(download.size_bytes, len(download.content))
        self.assertEqual(download.sha256, hashlib.sha256(download.content).hexdigest())
        self.assertTrue(download.content.startswith(b"# "))

        with self.assertRaises(ExportDenied) as ctx:
            service.download(result.job_id, "token-errado", actor())
        self.assertEqual(ctx.exception.code, "invalid_token")

        with self.assertRaises(ExportDenied) as ctx:
            service.download(result.job_id, result.download_token, actor(tenant="t-002"))
        self.assertEqual(ctx.exception.code, "cross_tenant_denied")

    def test_job_expirado(self):
        service, _, _ = make_service(async_threshold_rows=10, job_ttl_seconds=0)
        result = service.export(ExportRequest(
            actor=actor(), context="alerts", dataset=dataset_for("alerts", 30), fmt="csv",
        ))
        service.jobs.wait(result.job_id, timeout=10)
        with self.assertRaises(ExportError) as ctx:
            service.download(result.job_id, result.download_token, actor())
        self.assertEqual(ctx.exception.code, "job_expired")

    def test_auditoria_registra_exportacao_sincrona(self):
        service, _, sink = make_service()
        result = service.export(ExportRequest(
            actor=actor(), context="assets", dataset=dataset_for("assets", 7), fmt="csv",
        ))
        self.assertEqual(len(sink.events), 1)
        event = sink.events[0]
        self.assertEqual(event["status"], "completed")
        self.assertEqual(event["tenant_id"], "t-001")
        self.assertEqual(event["rows_exported"], 7)
        self.assertEqual(event["content_sha256"], hashlib.sha256(result.content).hexdigest())
        self.assertEqual(event["audit_id"], result.audit_id)

    def test_auditoria_registra_job_e_download(self):
        service, _, sink = make_service(async_threshold_rows=5)
        result = service.export(ExportRequest(
            actor=actor(), context="alerts", dataset=dataset_for("alerts", 20), fmt="json",
        ))
        service.jobs.wait(result.job_id, timeout=10)
        service.download(result.job_id, result.download_token, actor())
        statuses = [event["status"] for event in sink.events]
        self.assertEqual(statuses[0], "queued")
        self.assertIn("completed", statuses)
        self.assertIn("downloaded", statuses)

    def test_promocao_para_job_por_tamanho(self):
        service, _, _ = make_service(max_sync_bytes=1000)
        result = service.export(ExportRequest(
            actor=actor(), context="search", dataset=dataset_for("search", 30), fmt="html",
        ))
        self.assertEqual(result.mode, "async")
        self.assertEqual(result.status, "completed")
        download = service.download(result.job_id, result.download_token, actor())
        self.assertGreater(download.size_bytes, 1000)

    def test_trilha_sqlite_persistente(self):
        handle, path = tempfile.mkstemp(suffix=".sqlite3")
        os.close(handle)
        try:
            sink = SqliteAuditSink(path)
            service = ExportService(policy=ExportPolicy(), audit_sink=sink)
            service.export(ExportRequest(actor=actor(), context="cases",
                                         dataset=dataset_for("cases", 5), fmt="json"))
            records = sink.tail(10, tenant_id="t-001")
            self.assertEqual(len(records), 1)
            self.assertEqual(records[0]["context"], "cases")
            self.assertEqual(records[0]["filters"], {"severidade": "alta"} if False else {})
            sink.close()
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()