#!/usr/bin/env python3
"""Scan official .NET runtime/aspnet images and rank them by vulnerability count.

Usage:
  catalog.py tags  [--major N]                  print candidate image references
  catalog.py build SCAN_DIR OUT_JSON OUT_MD     rank Trivy JSON scans (<scan_dir>/*.json)
  catalog.py clean [JSON] [--severity CRITICAL,HIGH]
                                                list images from a built catalog with none
                                                of the given severities (exit 1 if none)
  catalog.py evaluate [--major N] [--severity CRITICAL,HIGH]
                                                scan each candidate locally with Trivy and
                                                print CLEAN/DIRTY (exit 1 if none clean)
"""
import argparse
import json
import re
import subprocess
import sys
import urllib.request
from datetime import datetime, timezone
from pathlib import Path

REGISTRY = "mcr.microsoft.com"
REPOS = ["dotnet/aspnet", "dotnet/runtime"]
# Floating stable tags only: 8.0, 9.0-alpine, 10.0-noble-chiseled, ...
TAG_RE = re.compile(r"^(\d+)\.0(-[a-z0-9]+(?:\.[0-9]+)?)*$")
EXCLUDE = re.compile(r"preview|rc|amd64|arm|windows|nanoserver|servercore|extra|composite|aot")
SEVERITIES = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "UNKNOWN"]


def select_tags(tags, major):
    out = []
    for t in tags:
        m = TAG_RE.match(t)
        if m and int(m.group(1)) == major and not EXCLUDE.search(t):
            out.append(t)
    return sorted(set(out))


def fetch_tags(repo):
    url = f"https://{REGISTRY}/v2/{repo}/tags/list"
    with urllib.request.urlopen(url, timeout=60) as r:
        return json.load(r)["tags"]


def count_vulns(scan):
    counts = dict.fromkeys(SEVERITIES, 0)
    seen = set()
    for res in scan.get("Results") or []:
        for v in res.get("Vulnerabilities") or []:
            key = (v.get("VulnerabilityID"), v.get("PkgName"), v.get("InstalledVersion"))
            if key in seen:
                continue
            seen.add(key)
            sev = v.get("Severity", "UNKNOWN")
            counts[sev if sev in counts else "UNKNOWN"] += 1
    return counts


def rank_key(entry):
    c = entry["counts"]
    return tuple(c[s] for s in SEVERITIES) + (entry["image"],)


def build(scan_dir, out_json, out_md, now=None):
    entries = []
    for f in sorted(Path(scan_dir).glob("*.json")):
        scan = json.loads(f.read_text())
        image = scan.get("ArtifactName")
        if not image:
            continue
        counts = count_vulns(scan)
        entries.append({"image": image, "counts": counts, "total": sum(counts.values())})
    entries.sort(key=rank_key)
    for i, e in enumerate(entries, 1):
        e["rank"] = i
    stamp = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%SZ")
    Path(out_json).write_text(json.dumps({"generated": stamp, "images": entries}, indent=2) + "\n")
    lines = [
        "# Lowest-vulnerability official .NET images",
        "",
        f"Last updated: {stamp}. Sorted by critical, then high, medium, low.",
        "",
        "| Rank | Image | Critical | High | Medium | Low | Unknown |",
        "|-----:|-------|---------:|-----:|-------:|----:|--------:|",
    ]
    for e in entries:
        c = e["counts"]
        lines.append(f"| {e['rank']} | `{e['image']}` | " + " | ".join(str(c[s]) for s in SEVERITIES) + " |")
    Path(out_md).write_text("\n".join(lines) + "\n")
    return entries


def clean_images(entries, severities):
    return [e["image"] for e in entries if all(e["counts"].get(s, 0) == 0 for s in severities)]


def is_clean(image, severities):
    r = subprocess.run(
        ["trivy", "image", "--quiet", "--scanners", "vuln", "--severity", ",".join(severities),
         "--exit-code", "1", image], capture_output=True)
    if r.returncode not in (0, 1):
        sys.exit(f"trivy failed for {image}: {r.stderr.decode()[-300:]}")
    return r.returncode == 0


def sev_list(value):
    return [v.strip().upper() for v in value.split(",") if v.strip()]


def main(argv=None):
    p = argparse.ArgumentParser()
    sub = p.add_subparsers(dest="cmd", required=True)
    t = sub.add_parser("tags")
    t.add_argument("--major", type=int, default=10)
    b = sub.add_parser("build")
    b.add_argument("scan_dir")
    b.add_argument("out_json")
    b.add_argument("out_md")
    c = sub.add_parser("clean")
    c.add_argument("json", nargs="?", default=str(Path(__file__).with_name("images.json")))
    c.add_argument("--severity", default="CRITICAL,HIGH")
    e = sub.add_parser("evaluate")
    e.add_argument("--major", type=int, default=10)
    e.add_argument("--severity", default="CRITICAL,HIGH")
    a = p.parse_args(argv)
    if a.cmd == "clean":
        images = clean_images(json.loads(Path(a.json).read_text())["images"], sev_list(a.severity))
        print("\n".join(images))
        sys.exit(0 if images else 1)
    elif a.cmd == "evaluate":
        sevs = sev_list(a.severity)
        found = False
        for repo in REPOS:
            for tag in select_tags(fetch_tags(repo), a.major):
                image = f"{REGISTRY}/{repo}:{tag}"
                ok = is_clean(image, sevs)
                found = found or ok
                print(("CLEAN " if ok else "DIRTY ") + image, flush=True)
        sys.exit(0 if found else 1)
    elif a.cmd == "tags":
        for repo in REPOS:
            for tag in select_tags(fetch_tags(repo), a.major):
                print(f"{REGISTRY}/{repo}:{tag}")
    else:
        if not build(a.scan_dir, a.out_json, a.out_md):
            sys.exit("no scan results found")


if __name__ == "__main__":
    main()
