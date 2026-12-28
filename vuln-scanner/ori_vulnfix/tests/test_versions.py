"""Testes de normalizacao e comparacao de versoes."""
import unittest

from ori_vulnfix.versions import (VersionError, compare, in_ranges,
                                  is_fixed_after, is_prerelease, is_vulnerable,
                                  version_key)


class VersionNormalizationTests(unittest.TestCase):
    def test_numeric_ordering(self):
        self.assertEqual(compare("2.4.49", "2.4.51"), -1)
        self.assertEqual(compare("2.4.51", "2.4.49"), 1)
        self.assertEqual(compare("2.4.49", "2.4.49"), 0)
        self.assertEqual(compare("10.0", "9.9"), 1)

    def test_trailing_zeros_equal(self):
        self.assertEqual(compare("1.0", "1.0.0"), 0)
        self.assertEqual(compare("2.4", "2.4.0.0"), 0)

    def test_patch_letter(self):
        self.assertEqual(compare("1.0.1f", "1.0.1"), 1)
        self.assertEqual(compare("1.0.1a", "1.0.1f"), -1)
        self.assertEqual(version_key("1.0.1f")[2], (1, 0, 1, 6))

    def test_p_level(self):
        self.assertEqual(version_key("8.9p1")[2], (8, 9, 0, 1))
        self.assertEqual(compare("8.9p1", "8.9"), 1)
        self.assertEqual(compare("8.5p1", "8.9p1"), -1)

    def test_prerelease_before_final(self):
        self.assertEqual(compare("2.4.49-beta1", "2.4.49"), -1)
        self.assertEqual(compare("2.4.49-rc1", "2.4.49"), -1)
        self.assertEqual(compare("1.0-alpha1", "1.0-beta1"), -1)
        self.assertTrue(is_prerelease("1.0-alpha1"))
        self.assertFalse(is_prerelease("1.0"))

    def test_tilde_is_earlier(self):
        self.assertEqual(compare("1.0~rc1", "1.0"), -1)
        self.assertEqual(compare("1.0~rc1", "1.0~rc2"), -1)

    def test_epoch_dominates(self):
        self.assertEqual(compare("1:1.0", "2.0"), 1)
        self.assertEqual(compare("1:1.0", "1:1.0"), 0)

    def test_build_metadata_ignored(self):
        self.assertEqual(compare("1.0+build5", "1.0"), 0)

    def test_distro_revision(self):
        self.assertEqual(compare("7.4.33-1ubuntu1", "7.4.33"), 1)
        self.assertEqual(compare("7.4.33-1ubuntu1", "7.4.33-2ubuntu1"), -1)

    def test_invalid_version_raises(self):
        with self.assertRaises(VersionError):
            version_key("")
        with self.assertRaises(VersionError):
            version_key(None)


class VulnerabilityDecisionTests(unittest.TestCase):
    def test_is_vulnerable(self):
        self.assertTrue(is_vulnerable("8.9p1", "9.8"))
        self.assertTrue(is_vulnerable("2.4.49", "2.4.51"))
        self.assertFalse(is_vulnerable("9.8", "9.8"))
        self.assertFalse(is_vulnerable("9.9", "9.8"))
        self.assertFalse(is_vulnerable("", "9.8"))

    def test_is_fixed_after(self):
        self.assertTrue(is_fixed_after("2.4.51", "2.4.51"))
        self.assertTrue(is_fixed_after("2.4.52", "2.4.51"))
        self.assertFalse(is_fixed_after("2.4.50", "2.4.51"))

    def test_in_ranges(self):
        self.assertTrue(in_ranges("8.9p1", [["8.5", "9.8"]]))
        self.assertFalse(in_ranges("9.8", [["8.5", "9.8"]]))
        self.assertTrue(in_ranges("4.6.3", [["3.5.0", "4.5.10"], ["4.6.0", "4.6.4"]]))
        self.assertFalse(in_ranges("4.6.4", [["3.5.0", "4.5.10"], ["4.6.0", "4.6.4"]]))
        self.assertFalse(in_ranges("", [["1.0", "2.0"]]))
        self.assertTrue(in_ranges("1.0", [[None, "2.0"]]))
        self.assertFalse(in_ranges("2.0", [[None, "2.0"]]))

    def test_in_ranges_skips_malformed_interval(self):
        self.assertFalse(in_ranges("1.0", [["", "x"]]))
        self.assertTrue(in_ranges("1.0", [["", "x"], ["0.9", "1.1"]]))


if __name__ == "__main__":
    unittest.main()