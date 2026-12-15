import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from urllib.request import Request, urlopen


DOCKERFILE = Path(__file__).with_name("Dockerfile")
BASE = re.compile(
    r"(?m)^(FROM mcr\.microsoft\.com/dotnet/(sdk|aspnet):10\.0-noble@)"
    r"sha256:[0-9a-f]{64}( AS build)?$"
)
START = "# BEGIN SECURITY UPDATES\n"
END = "# END SECURITY UPDATES"
PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]*(?::[a-z0-9]+)?\Z")


def update_bases(text):
    seen = set()

    def replace(match):
        image = match.group(2)
        if image in seen:
            raise ValueError(f"duplicate {image} base")
        seen.add(image)
        request = Request(
            f"https://mcr.microsoft.com/v2/dotnet/{image}/manifests/10.0-noble",
            headers={"Accept": "application/vnd.docker.distribution.manifest.list.v2+json, "
                               "application/vnd.oci.image.index.v1+json"},
        )
        with urlopen(request, timeout=30) as response:
            manifest = response.read()
            digest = response.headers.get("Docker-Content-Digest", "")
        if digest != "sha256:" + hashlib.sha256(manifest).hexdigest():
            raise ValueError(f"invalid manifest digest for {image}")
        return match.group(1) + digest + (match.group(3) or "")

    updated = BASE.sub(replace, text)
    if seen != {"sdk", "aspnet"}:
        raise ValueError("expected exactly one pinned SDK and runtime base")
    return updated


def findings(report):
    if report.get("SchemaVersion") != 2 or not isinstance(report.get("Results", []), list):
        raise ValueError("invalid Trivy report")
    for result in report.get("Results", []):
        for vulnerability in result.get("Vulnerabilities") or []:
            if vulnerability.get("Severity") in {"HIGH", "CRITICAL"}:
                yield result, vulnerability


def patch_packages(text, report):
    if text.count(START) != 1 or text.count(END) != 1:
        raise ValueError("expected exactly one security update block")
    before, remainder = text.split(START)
    old, after = remainder.split(END)
    prefix = "RUN apt-get update && apt-get install -y --only-upgrade "
    suffix = " && rm -rf /var/lib/apt/lists/*\n"
    packages = set()
    if old:
        if not old.startswith(prefix) or not old.endswith(suffix):
            raise ValueError("unexpected security update block")
        packages.update(old[len(prefix):-len(suffix)].split())
    for result, vulnerability in findings(report):
        if result.get("Class") == "os-pkgs" and result.get("Type") in {"ubuntu", "debian"}:
            if vulnerability.get("FixedVersion"):
                packages.add(vulnerability.get("PkgName", ""))
    if any(not PACKAGE.fullmatch(package) for package in packages):
        raise ValueError("unsafe or missing package name in scan report")
    block = prefix + " ".join(sorted(packages)) + suffix if packages else ""
    return before + START + block + END + after


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("command", choices=["bases", "patch", "gate"])
    parser.add_argument("report", nargs="?")
    args = parser.parse_args()
    if args.command == "bases":
        DOCKERFILE.write_text(update_bases(DOCKERFILE.read_text()))
        return
    if not args.report:
        parser.error("report is required")
    report = json.loads(Path(args.report).read_text())
    if args.command == "patch":
        DOCKERFILE.write_text(patch_packages(DOCKERFILE.read_text(), report))
        return
    found = list(findings(report))
    for result, vulnerability in found:
        print(f"{vulnerability.get('Severity')} {vulnerability.get('VulnerabilityID')} "
              f"{vulnerability.get('PkgName')} {vulnerability.get('InstalledVersion')} "
              f"fix: {vulnerability.get('FixedVersion') or 'not available'} "
              f"({result.get('Target')})")
    print(f"{len(found)} high/critical findings")
    if found:
        sys.exit(1)


if __name__ == "__main__":
    main()
