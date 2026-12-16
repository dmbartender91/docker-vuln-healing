# docker-vuln-healing

## Container remediation prototype

`remediation-api/` is a standalone .NET 10 sample API used to demonstrate
reviewed container vulnerability remediation. Build and test it locally with
Docker:

```sh
docker build -t remediation-api:test remediation-api
bash remediation-api/smoke-test.sh
python3 -m unittest discover -s remediation-api -p 'test_*.py' -v
```

The **Container vulnerability remediation** workflow runs daily and can also
be started manually on the default branch. It resolves the official SDK and
runtime `10.0-noble` manifest digests, builds the candidate, and scans the
runtime image with Trivy. For high/critical Ubuntu OS findings with a reported
fix, it adds targeted `apt-get --only-upgrade` packages to the Dockerfile,
rebuilds without cache, rescans, and smoke-tests both API endpoints. A pull
request is opened or updated only if the final scan has **no** high/critical
findings, including findings without an available fix. Pull requests changing
the prototype also run the build, smoke tests and scan.

Enable Actions permission to create pull requests in repository settings, and
ensure Actions can write issues. Failures create or update an issue with a
workflow link; the diagnostic artifact contains the proposed Dockerfile and
any completed scans, including package, CVE and fix information. A failed run
does not invalidate an older open PR: review the latest scheduled run and
rerun checks before merging. PRs created using `GITHUB_TOKEN` do not trigger
other workflows automatically; configure a GitHub App token if independent PR
checks are required. The job itself performs its gates before opening the PR.

This is a best-effort prototype, not autonomous deployment. Package repositories
are mutable, so a later build may differ even with pinned base digests; rerun
the scan before use. Some findings are in .NET or other non-OS components, have
no available fix, or cannot be fixed by the configured repositories. They
require manual review. Only the final runtime image is scanned, not the SDK
build stage; smoke tests are limited and do not establish full compatibility.
No change is merged or deployed automatically.
## .NET image vulnerability catalog

The **.NET image vulnerability catalog** workflow runs weekly (and manually on
the default branch). It lists the stable `dotnet/aspnet` and `dotnet/runtime`
tags (.NET 10 only) from the official registry, scans each with Trivy, and commits a
ranked list to `image-catalog/IMAGES.md` and `image-catalog/images.json`
(fewest critical, then high, medium, low). The images are published on
`mcr.microsoft.com`; Docker Hub's `microsoft/dotnet` repos are deprecated.
List images with no critical/high findings from the committed catalog with
`python3 image-catalog/catalog.py clean`, or scan locally (needs Trivy) with
`python3 image-catalog/catalog.py evaluate`; both accept `--severity`.
Test locally with `python3 -m unittest discover -s image-catalog -p 'test_*.py'`.
