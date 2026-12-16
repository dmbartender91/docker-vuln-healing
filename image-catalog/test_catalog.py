import json
import tempfile
import unittest
from pathlib import Path

import catalog


def scan(name, sevs):
    return {"ArtifactName": name, "Results": [{"Vulnerabilities": [
        {"VulnerabilityID": f"CVE-{i}", "PkgName": "p", "InstalledVersion": "1", "Severity": s}
        for i, s in enumerate(sevs)]}]}


class CatalogTests(unittest.TestCase):
    def test_select_tags(self):
        tags = ["8.0", "9.0-alpine", "10.0-noble-chiseled", "7.0", "9.0.1", "10.0-preview",
                "8.0-nanoserver-ltsc2022", "8.0-bookworm-slim-amd64", "latest"]
        self.assertEqual(catalog.select_tags(tags, 10), ["10.0-noble-chiseled"])

    def test_build_ranks_by_severity(self):
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            (d / "a.json").write_text(json.dumps(scan("a", ["HIGH", "LOW", "LOW"])))
            (d / "b.json").write_text(json.dumps(scan("b", ["LOW"] * 9)))
            (d / "c.json").write_text(json.dumps(scan("c", ["CRITICAL"])))
            r = catalog.build(d, d / "o.json", d / "o.md")
            self.assertEqual([e["image"] for e in r], ["b", "a", "c"])
            self.assertIn("`b`", (d / "o.md").read_text())

    def test_clean_images(self):
        entries = [{"image": "a", "counts": {"CRITICAL": 0, "HIGH": 0, "LOW": 5}},
                   {"image": "b", "counts": {"CRITICAL": 0, "HIGH": 1}}]
        self.assertEqual(catalog.clean_images(entries, ["CRITICAL", "HIGH"]), ["a"])


if __name__ == "__main__":
    unittest.main()
