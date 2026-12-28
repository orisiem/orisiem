"""Testes de criptografia (HMAC-SHA256), esquema e precedência de política."""

from __future__ import annotations

import json
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from ori_agent.crypto import (
    canonical_bytes,
    new_id,
    sha256_file,
    sha256_hex,
    sign_bytes,
    sign_object,
    verify_bytes,
    verify_object,
)
from ori_agent.policy import (
    PolicyError,
    PolicyManager,
    merge_bodies,
    validate_policy,
    verify_policy,
)
from tests.helpers import KEY, make_policy


class CryptoTests(unittest.TestCase):
    def test_canonical_bytes_is_stable(self) -> None:
        a = canonical_bytes({"b": 1, "a": {"y": 2, "x": 3}})
        b = canonical_bytes({"a": {"x": 3, "y": 2}, "b": 1})
        self.assertEqual(a, b)
        self.assertEqual(a, b'{"a":{"x":3,"y":2},"b":1}')

    def test_sign_and_verify_roundtrip(self) -> None:
        signature = sign_bytes(KEY, b"payload")
        self.assertTrue(verify_bytes(KEY, b"payload", signature))
        self.assertFalse(verify_bytes(KEY, b"payload!", signature))
        self.assertFalse(verify_bytes(b"outra-chave", b"payload", signature))

    def test_sign_object_ignores_signature_field(self) -> None:
        doc = {"a": 1, "signature": {"value": "x"}}
        signature = sign_object(KEY, doc)
        doc["signature"] = {"alg": "HMAC-SHA256", "key_id": "k1", "value": signature}
        self.assertTrue(verify_object(KEY, doc))
        doc["a"] = 2
        self.assertFalse(verify_object(KEY, doc))

    def test_new_id_is_unique(self) -> None:
        ids = {new_id() for _ in range(500)}
        self.assertEqual(len(ids), 500)
        self.assertTrue(all(len(item) == 26 for item in ids))

    def test_sha256_file_handles_missing_and_limit(self) -> None:
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "a.bin"
            path.write_bytes(b"abc")
            self.assertEqual(sha256_file(path), sha256_hex(b"abc"))
            self.assertEqual(sha256_file(path, max_bytes=2), sha256_hex(b"ab"))
            self.assertIsNone(sha256_file(Path(tmp) / "missing"))


class PolicySchemaTests(unittest.TestCase):
    def test_valid_policy_verifies(self) -> None:
        doc = make_policy(
            body={"modules": {"files": {"enabled": True, "paths": ["/var/log/x.log"]}}}
        )
        validate_policy(doc, tenant_id="tnt_test")
        verify_policy(doc, {"k1": KEY}, tenant_id="tnt_test")

    def test_tampered_body_rejected(self) -> None:
        doc = make_policy()
        doc["body"]["quiet_mode"] = True
        with self.assertRaises(PolicyError):
            verify_policy(doc, {"k1": KEY}, tenant_id="tnt_test")

    def test_unknown_top_level_field_rejected(self) -> None:
        doc = make_policy()
        doc["extra"] = 1
        with self.assertRaises(PolicyError):
            validate_policy(doc)

    def test_unknown_module_rejected(self) -> None:
        with self.assertRaises(PolicyError):
            validate_policy(make_policy(body={"modules": {"telnet": {"enabled": True}}}))

    def test_forbidden_action_rejected(self) -> None:
        with self.assertRaises(PolicyError):
            validate_policy(make_policy(body={"actions": {"allow": ["run_command"]}}))

    def test_numeric_limits_enforced(self) -> None:
        with self.assertRaises(PolicyError):
            validate_policy(make_policy(body={"queue": {"batch_bytes": 10}}))
        with self.assertRaises(PolicyError):
            validate_policy(make_policy(body={"transport": {"heartbeat_seconds": 1}}))

    def test_expired_policy_rejected(self) -> None:
        doc = make_policy(issued_delta=-7200, expires_delta=-3600)
        with self.assertRaises(PolicyError):
            validate_policy(doc)

    def test_wrong_tenant_rejected(self) -> None:
        with self.assertRaises(PolicyError):
            validate_policy(make_policy(), tenant_id="tnt_outro")

    def test_unknown_key_id_rejected(self) -> None:
        with self.assertRaises(PolicyError):
            verify_policy(make_policy(), {"k9": KEY}, tenant_id="tnt_test")

    def test_bad_scope_rejected(self) -> None:
        doc = make_policy()
        doc["scope"] = {"type": "galaxy", "id": "x"}
        with self.assertRaises(PolicyError):
            validate_policy(doc)

    def test_rule_missing_name_rejected(self) -> None:
        rule = {"id": "R1", "match": {"field": "a", "op": "eq", "value": 1}}
        body = {"correlation": {"enabled": True, "rules": [rule]}}
        with self.assertRaises(PolicyError):
            validate_policy(make_policy(body=body))

    def test_rule_bad_operator_rejected(self) -> None:
        rule = {"id": "R1", "name": "x", "match": {"field": "a", "op": "shell"}}
        body = {"correlation": {"enabled": True, "rules": [rule]}}
        with self.assertRaises(PolicyError):
            validate_policy(make_policy(body=body))

    def test_rule_regex_too_long_rejected(self) -> None:
        rule = {"id": "R1", "name": "x", "match": {"field": "a", "op": "regex", "value": "a" * 257}}
        body = {"correlation": {"enabled": True, "rules": [rule]}}
        with self.assertRaises(PolicyError):
            validate_policy(make_policy(body=body))

    def test_rule_severity_out_of_range_rejected(self) -> None:
        rule = {
            "id": "R1", "name": "x", "severity": 11,
            "match": {"field": "a", "op": "eq", "value": 1},
        }
        body = {"correlation": {"enabled": True, "rules": [rule]}}
        with self.assertRaises(PolicyError):
            validate_policy(make_policy(body=body))


class PolicyMergeTests(unittest.TestCase):
    def test_precedence_tenant_group_host(self) -> None:
        tenant = make_policy(
            version=1, scope_type="tenant", scope_id="tnt_test",
            body={"queue": {"max_queue_mb": 100},
                  "modules": {"files": {"enabled": True, "paths": ["/a"]}}},
        )
        group = make_policy(
            version=2, scope_type="group", scope_id="grp_servidores",
            body={"queue": {"max_queue_mb": 200}},
        )
        host = make_policy(
            version=3, scope_type="host", scope_id="host_test",
            body={"queue": {"max_queue_mb": 300}},
        )
        merged = merge_bodies([host, tenant, group])
        self.assertEqual(merged["queue"]["max_queue_mb"], 300)
        self.assertTrue(merged["modules"]["files"]["enabled"])

    def test_deep_merge_keeps_unrelated_fields(self) -> None:
        tenant = make_policy(
            scope_type="tenant", scope_id="tnt_test",
            body={"modules": {"files": {"enabled": True, "paths": ["/a", "/b"]}}},
        )
        host = make_policy(
            scope_type="host", scope_id="host_test",
            body={"modules": {"files": {"paths": ["/c"]}}},
        )
        merged = merge_bodies([tenant, host])
        self.assertTrue(merged["modules"]["files"]["enabled"])
        self.assertEqual(merged["modules"]["files"]["paths"], ["/c"])


class PolicyManagerTests(unittest.TestCase):
    def _manager(self, tmp: str, docs: dict[str, dict]) -> PolicyManager:
        policy_dir = Path(tmp) / "policy"
        policy_dir.mkdir()
        for scope_type, doc in docs.items():
            (policy_dir / f"{scope_type}.json").write_text(
                json.dumps(doc, ensure_ascii=False), encoding="utf-8"
            )
        return PolicyManager(policy_dir, "tnt_test", {"k1": KEY})

    def test_resolve_merges_three_scopes(self) -> None:
        with TemporaryDirectory() as tmp:
            tenant = make_policy(
                scope_type="tenant", scope_id="tnt_test",
                body={"queue": {"max_queue_mb": 100}},
            )
            host = make_policy(
                version=2, scope_type="host", scope_id="host_test",
                body={"queue": {"max_queue_mb": 250}},
            )
            manager = self._manager(tmp, {"tenant": tenant, "host": host})
            version, body, docs = manager.resolve()
            self.assertEqual(version, 2)
            self.assertEqual(body["queue"]["max_queue_mb"], 250)
            self.assertEqual([d["scope"]["type"] for d in docs], ["tenant", "host"])

    def test_apply_and_rollback(self) -> None:
        with TemporaryDirectory() as tmp:
            host = make_policy(version=4, scope_type="host", scope_id="host_test")
            manager = self._manager(tmp, {"host": host})
            version, body, previous = manager.load_and_apply()
            self.assertEqual(version, 4)
            self.assertEqual(previous[0], 0)
            applied = json.loads(
                (manager.policy_dir / "policy.applied.json").read_text(encoding="utf-8")
            )
            self.assertEqual(applied["version"], 4)
            manager.rollback(previous)
            self.assertEqual(manager.version, 0)
            applied = json.loads(
                (manager.policy_dir / "policy.applied.json").read_text(encoding="utf-8")
            )
            self.assertEqual(applied["version"], 0)

    def test_expired_scope_is_skipped(self) -> None:
        with TemporaryDirectory() as tmp:
            expired = make_policy(
                scope_type="tenant", scope_id="tnt_test",
                issued_delta=-7200, expires_delta=-60,
            )
            host = make_policy(version=2, scope_type="host", scope_id="host_test")
            manager = self._manager(tmp, {"tenant": expired, "host": host})
            version, _, docs = manager.resolve()
            self.assertEqual(version, 2)
            self.assertEqual([d["scope"]["type"] for d in docs], ["host"])

    def test_tampered_scope_file_is_rejected(self) -> None:
        with TemporaryDirectory() as tmp:
            doc = make_policy(scope_type="host", scope_id="host_test")
            doc["signature"]["value"] = "AAAA"
            manager = self._manager(tmp, {"host": doc})
            with self.assertRaises(PolicyError):
                manager.resolve()

    def test_scope_type_mismatch_with_filename_rejected(self) -> None:
        with TemporaryDirectory() as tmp:
            doc = make_policy(scope_type="group", scope_id="grp_x")
            manager = self._manager(tmp, {"host": doc})
            with self.assertRaises(PolicyError):
                manager.resolve()

    def test_module_enabled_helper(self) -> None:
        with TemporaryDirectory() as tmp:
            host = make_policy(
                scope_type="host", scope_id="host_test",
                body={"modules": {"edr": {"enabled": True, "signals": ["process"]}}},
            )
            manager = self._manager(tmp, {"host": host})
            manager.load_and_apply()
            self.assertTrue(manager.module_enabled("edr"))
            self.assertFalse(manager.module_enabled("files"))


if __name__ == "__main__":
    unittest.main()