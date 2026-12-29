"""Testes da blindagem de dados do dono (data_protection)."""

import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from siem_soar.data_protection import (  # noqa: E402
    DataProtectionError,
    authorize,
    guard,
    is_owner,
)

OWNER = "jcl.teixeira@gmail.com"
OTHER = "analista@empresa-cliente.com"


class TestOwnerOnly(unittest.TestCase):
    def test_owner_can_delete_and_export(self):
        for action in ("delete", "export", "bulk_copy", "purge"):
            self.assertTrue(authorize(action, OWNER).allowed, action)

    def test_other_cannot_delete_or_export(self):
        for action in ("delete", "export", "bulk_copy", "purge"):
            self.assertFalse(authorize(action, OTHER).allowed, action)

    def test_other_can_operate_normally(self):
        for action in ("insert", "update", "read", "execute", "approve"):
            self.assertTrue(authorize(action, OTHER).allowed, action)

    def test_no_email_is_not_owner(self):
        self.assertFalse(is_owner(None))
        self.assertFalse(is_owner(""))
        self.assertFalse(authorize("delete", None).allowed)

    def test_unknown_action_fail_closed(self):
        self.assertFalse(authorize("teleport", OWNER).allowed)

    def test_email_case_insensitive(self):
        self.assertTrue(is_owner("JCL.TEIXEIRA@GMAIL.COM"))

    def test_guard_raises_and_audits_denial(self):
        events = []
        with self.assertRaises(DataProtectionError):
            guard("delete", OTHER, audit=events.append)
        self.assertEqual(events[0]["result"], "negado")
        self.assertEqual(events[0]["action"], "delete")

    def test_env_override(self):
        old = os.environ.get("ORI_OWNER_EMAILS")
        os.environ["ORI_OWNER_EMAILS"] = "dono@exemplo.com"
        try:
            self.assertTrue(is_owner("dono@exemplo.com"))
            self.assertFalse(is_owner(OWNER))
        finally:
            if old is None:
                del os.environ["ORI_OWNER_EMAILS"]
            else:
                os.environ["ORI_OWNER_EMAILS"] = old


if __name__ == "__main__":
    unittest.main()
