# tests/test_audit.py
import json
import os
import tempfile
import unittest

from ori_discover.audit import AuditLogger, verify_audit_file


class AuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.path = os.path.join(self.tmp.name, "audit.jsonl")

    def tearDown(self):
        self.tmp.cleanup()

    def test_cadeia_valida(self):
        logger = AuditLogger(self.path, tenant_id="t", actor="teste")
        for index in range(3):
            logger.event("teste.evento", target=f"10.0.0.{index}", payload={"i": index})
        result = verify_audit_file(self.path)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["records"], 3)

    def test_detecta_adulteracao(self):
        logger = AuditLogger(self.path, tenant_id="t", actor="teste")
        for index in range(3):
            logger.event("teste.evento", target=f"10.0.0.{index}", payload={"i": index})
        with open(self.path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
        tampered = json.loads(lines[1])
        tampered["payload"]["i"] = 99
        lines[1] = json.dumps(tampered, sort_keys=True)
        with open(self.path, "w", encoding="utf-8") as fh:
            fh.write("\n".join(lines) + "\n")
        result = verify_audit_file(self.path)
        self.assertFalse(result["ok"])
        self.assertEqual(result["broken_at"], 2)

    def test_retomada_apos_reabertura(self):
        AuditLogger(self.path, tenant_id="t", actor="teste").event("primeiro")
        AuditLogger(self.path, tenant_id="t", actor="teste").event("segundo")
        result = verify_audit_file(self.path)
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["records"], 2)

    def test_arquivo_inexistente(self):
        result = verify_audit_file(os.path.join(self.tmp.name, "nao_existe.jsonl"))
        self.assertFalse(result["ok"])


if __name__ == "__main__":
    unittest.main()