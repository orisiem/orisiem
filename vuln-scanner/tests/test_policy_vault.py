# tests/test_policy_vault.py
import datetime as dt
import os
import stat
import tempfile
import unittest

from ori_vulnscan import vault
from ori_vulnscan import policy as P
from ori_vulnscan.models import Policy, Target


def make_target(value="10.0.0.5", authorized=True, ref="CHG-1"):
    return Target(id="t1", tenant_id="ten_1", value=value,
                  authorized=authorized, authorization_ref=ref)


def make_policy(**kw):
    base = dict(id="p1", tenant_id="ten_1", name="p",
                authorized_networks=["10.0.0.0/24"], exclusions=[],
                intensity={"max_hosts": 8, "port_rate": 10, "burst": 2, "timeout_s": 0.2})
    base.update(kw)
    return Policy(**base)


class VaultTests(unittest.TestCase):
    def test_env_reference(self):
        os.environ["ORI_TEST_SECRET"] = "s3nh4"
        self.assertEqual(vault.resolve("env:ORI_TEST_SECRET"), "s3nh4")
        del os.environ["ORI_TEST_SECRET"]

    def test_inline_refused(self):
        with self.assertRaises(vault.VaultError):
            vault.validate_ref("inline:senha123")

    def test_file_refused_when_world_readable(self):
        with tempfile.NamedTemporaryFile("w", delete=False) as fh:
            fh.write("segredo")
            path = fh.name
        os.chmod(path, 0o644)
        try:
            with self.assertRaises(vault.VaultError):
                vault.resolve(f"file:{path}")
            os.chmod(path, 0o600)
            self.assertEqual(vault.resolve(f"file:{path}"), "segredo")
        finally:
            os.unlink(path)


class PolicyTests(unittest.TestCase):
    def test_target_outside_scope_blocked(self):
        policy = make_policy()
        with self.assertRaises(P.PolicyViolation):
            P.expand_target(make_target("192.168.9.9"), policy)

    def test_target_without_authorization_blocked(self):
        policy = make_policy()
        with self.assertRaises(P.PolicyViolation):
            P.expand_target(make_target("10.0.0.5", authorized=False), policy)
        with self.assertRaises(P.PolicyViolation):
            P.expand_target(make_target("10.0.0.5", ref=""), policy)

    def test_exclusion_removed(self):
        policy = make_policy(exclusions=["10.0.0.9", "10.0.0.10:443"])
        hosts = P.expand_target(make_target("10.0.0.8/29"), policy)
        self.assertNotIn("10.0.0.9", hosts)
        self.assertIn("10.0.0.10", hosts)
        self.assertTrue(P.is_excluded("10.0.0.10", 443, policy.exclusions))
        self.assertFalse(P.is_excluded("10.0.0.10", 22, policy.exclusions))

    def test_max_hosts_limit(self):
        policy = make_policy(intensity={"max_hosts": 3, "port_rate": 10, "timeout_s": 0.2})
        with self.assertRaises(P.PolicyViolation):
            P.expand_target(make_target("10.0.0.0/24"), policy)

    def test_window_crossing_midnight(self):
        window = {"start": "22:00", "end": "05:00", "weekdays": [0, 1, 2, 3, 4, 5, 6],
                  "tz": "-03:00"}
        inside = dt.datetime(2026, 12, 27, 1, 0, tzinfo=dt.timezone.utc)  # 22:00 em -03
        outside = dt.datetime(2026, 12, 27, 15, 0, tzinfo=dt.timezone.utc)  # 12:00 em -03
        self.assertTrue(P.in_window(window, inside))
        self.assertFalse(P.in_window(window, outside))

    def test_window_weekday(self):
        window = {"start": "00:00", "end": "23:59", "weekdays": [0], "tz": "UTC"}
        monday = dt.datetime(2026, 12, 28, 12, 0, tzinfo=dt.timezone.utc)
        tuesday = dt.datetime(2026, 12, 29, 12, 0, tzinfo=dt.timezone.utc)
        self.assertTrue(P.in_window(window, monday))
        self.assertFalse(P.in_window(window, tuesday))


if __name__ == "__main__":
    unittest.main()