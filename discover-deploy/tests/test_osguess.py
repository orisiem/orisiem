# tests/test_osguess.py
import unittest

from ori_discover.models import Service
from ori_discover.osguess import guess_os


class OsGuessTests(unittest.TestCase):
    def test_linux_por_ssh(self):
        family, confidence, evidence = guess_os([Service(port=22, banner="SSH-2.0-OpenSSH_9.6")])
        self.assertEqual(family, "linux")
        self.assertGreaterEqual(confidence, 0.5)
        self.assertTrue(evidence)

    def test_windows_por_portas(self):
        family, confidence, _ = guess_os([Service(port=445), Service(port=3389), Service(port=5985)])
        self.assertEqual(family, "windows")
        self.assertGreaterEqual(confidence, 0.5)

    def test_rede_por_snmp(self):
        family, _, _ = guess_os([Service(port=161), Service(port=23)])
        self.assertEqual(family, "network")

    def test_sem_sinais(self):
        family, confidence, evidence = guess_os([Service(port=8080)])
        self.assertEqual(family, "unknown")
        self.assertLess(confidence, 0.25)
        self.assertTrue(evidence)

    def test_sinais_conflitantes_reduzem_confianca(self):
        family, confidence, _ = guess_os([
            Service(port=22, banner="SSH-2.0-OpenSSH"),
            Service(port=445), Service(port=3389), Service(port=135),
        ])
        self.assertEqual(family, "windows")
        self.assertLess(confidence, 0.95)
        self.assertGreater(confidence, 0.0)


if __name__ == "__main__":
    unittest.main()