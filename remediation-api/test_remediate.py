import unittest
from unittest.mock import patch

import remediate


def report(*vulnerabilities, kind="ubuntu", category="os-pkgs"):
    return {"SchemaVersion": 2, "Results": [{
        "Class": category, "Type": kind, "Vulnerabilities": list(vulnerabilities)
    }]}


class RemediationTests(unittest.TestCase):
    def setUp(self):
        self.dockerfile = "FROM example\n" + remediate.START + remediate.END + "\n"

    def test_patch_only_fixable_os_packages_and_preserve_existing(self):
        patched = remediate.patch_packages(self.dockerfile, report(
            {"Severity": "HIGH", "PkgName": "openssl", "FixedVersion": "1"},
            {"Severity": "CRITICAL", "PkgName": "libc6", "FixedVersion": ""},
            {"Severity": "LOW", "PkgName": "other", "FixedVersion": "1"},
        ))
        self.assertIn("--only-upgrade openssl &&", patched)
        patched = remediate.patch_packages(patched, report(
            {"Severity": "CRITICAL", "PkgName": "libc6", "FixedVersion": "2"}
        ))
        self.assertIn("--only-upgrade libc6 openssl &&", patched)
        self.assertEqual(patched, remediate.patch_packages(patched, report()))

    def test_non_os_findings_are_not_patched_but_still_gate(self):
        data = report({"Severity": "HIGH", "PkgName": "library", "FixedVersion": "2"},
                      category="lang-pkgs", kind="nuget")
        self.assertEqual(self.dockerfile, remediate.patch_packages(self.dockerfile, data))
        self.assertEqual(1, len(list(remediate.findings(data))))

    def test_reject_unsafe_names_and_modified_block(self):
        data = report({"Severity": "HIGH", "PkgName": "foo;touch", "FixedVersion": "1"})
        with self.assertRaises(ValueError):
            remediate.patch_packages(self.dockerfile, data)
        with self.assertRaises(ValueError):
            remediate.patch_packages(self.dockerfile.replace(remediate.START, ""), report())

    def test_invalid_report_is_rejected(self):
        with self.assertRaises(ValueError):
            list(remediate.findings({}))

    def test_base_update_rejects_missing_or_duplicate_stages(self):
        with patch("remediate.urlopen") as mock:
            mock.side_effect = AssertionError("unexpected network")
            with self.assertRaises(ValueError):
                remediate.update_bases("FROM example")


if __name__ == "__main__":
    unittest.main()
