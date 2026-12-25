# Security Scan Report — bulletproof-governance-plugin

> **Scan date.** The Code Hardener results below come from scan `ae9709d8-2f4f-454e-913b-69e96ae5d3e9`,
> run on 2026-07-24 against the 0.1.x `main` branch. They have not been re-run for 0.2.0, so the
> "0 critical / 0 high" figure describes 0.1.x on that date only.

## Dependency scan for 0.3.5 (2026-11-10)

0.3.5 changes the lock (`pyyaml` 6.0.3, `qdrant-client` 1.20.0; `setuptools` 84.2.1 in
`requirements.in`). Both lock files were scanned again on 2026-11-10 with the loop at the end
of the next section (trivy 0.69.1, vulnerability DB updated 2026-11-09):
`requirements.txt` 0 critical / 0 high, `requirements-dev.txt` 0 critical / 0 high.

## Earlier dependency scan (0.2.0, 2026-10-29; the locks are unchanged through 0.3.4)

| Item | Value |
|------|-------|
| Command | `trivy fs --scanners vuln --severity HIGH,CRITICAL --quiet --skip-dirs .venv .` |
| Tool | trivy 0.69.1 |
| Target | `requirements.txt` (runtime dependencies) |
| **Critical / High** | **0 / 0** |

Before this result, the 0.2.0 lock pinned two vulnerable transitive dependencies. Both are bumped in
`requirements.txt`:

- `certifi` 2026.7.22 → 2026.10.18 (CRITICAL GHSA-6q48-6c7w-9gw2)
- `urllib3` 2.7.0 → 2.8.0 (HIGH CVE-2026-97687 and CVE-2026-97689)

**Not covered.** trivy's pip analyzer only reads files named `requirements.txt`, so it does not scan
`requirements-dev.txt` (the optional dashboard/HITL API dependencies and the test runner). Scanned as a
`requirements.txt` copy on the same date, that file reported `pyjwt` 2.13.0 with 1 CRITICAL (CVE-2026-102268)
and 6 HIGH advisories, fixed in 2.14.0. **Closed:** `requirements-dev.txt` now pins `pyjwt` 2.15.1, and the
same copy-scan reports 0 HIGH / 0 CRITICAL. To scan every lock file:

```bash
for f in requirements*.txt; do
  d=$(mktemp -d); cp "$f" "$d/requirements.txt"
  echo "== $f"; trivy fs --scanners vuln --severity HIGH,CRITICAL "$d"
done
```

## Code Hardener scan (0.1.x, 2026-07-24)

Automated security scan performed with **Code Hardener** (`standard` profile —
12 code-appropriate scanners: trivy, gitleaks, opengrep, checkov, grype, syft,
oxlint, ruff, bandit, dockle, hadolint, and typos).

### Result

| Metric | Value |
|--------|-------|
| **Score** | **847 / 1000** |
| Scan ID | `ae9709d8-2f4f-454e-913b-69e96ae5d3e9` |
| Branch | `main` |
| **Critical** | **0** |
| **High** | **0** |
| Medium | 61 |
| Low | 8 |
| Info | 2 |
| Secrets (gitleaks) | **PASS — 0 findings** |

The attestation certificate (page 1 of the PDF) is Ed25519 in-toto signed with
score 847/1000.

### Findings fixed to reach 0 critical / 0 high (0.1.x)

The initial scan reported **2 HIGH** findings (both the same CVE, flagged by two
scanners). All were remediated and confirmed cleared on re-scan.

| # | Severity | Scanner(s) | Finding | Fix |
|---|----------|-----------|---------|-----|
| 1 | HIGH | grype, trivy | **CVE-2025-47273** (GHSA-5rjg-fvgr-3xxf) — path traversal in `setuptools` `PackageIndex.download` (arbitrary file write), affecting `setuptools@75.8.0`. | Bumped `setuptools` to **83.0.0** in `requirements.txt`. First patched version 78.1.1 (verified via GitHub security advisory, `vulnerableVersionRange < 78.1.1`). |
| 2 | MEDIUM (bundled) | grype, trivy | **CVE-2026-59890** (GHSA-h35f-9h28-mq5c) — moderate `setuptools` advisory, `< 83.0.0`. | Same bump to **83.0.0** clears it (`firstPatchedVersion 83.0.0`). Fixed proactively alongside the HIGH so no known dependency CVE remains. |
| 3 | MEDIUM (5×) | opengrep | **github-actions-mutable-action-tag** — CI/scorecard workflows referenced GitHub Actions by mutable tag. | Pinned `actions/checkout`, `actions/setup-python`, `ossf/scorecard-action`, and `github/codeql-action/upload-sarif` to immutable commit SHAs, retaining `# vN` comments. |

Re-scan after these fixes: **0 critical, 0 high, gitleaks PASS**, score
755 → **847**.

### What remains (low-risk, documented — not blocking)

The residual 61 medium / 8 low / 2 info findings are cosmetic or defensible; none
are exploitable in this codebase:

- **ruff (59 medium)** — code-style lint: 46× `F401` (unused imports), 5× `F841`
  (unused local vars), 3× `E402`, and a few `F541`/`F821`/`F823`. These are
  cosmetic; auto-stripping them risks removing defensive/late imports, so they
  are left in place per policy.
- **opengrep `wildcard-cors` (1 medium)** — `governance/lib/security/dashboard_api.py`
  configures permissive CORS. This is the **optional** monitoring dashboard
  (not installed by default, not in core `requirements.txt`); operators binding
  it beyond localhost should tighten `allow_origins`.
- **opengrep `python-logger-credential-disclosure` (1 medium)** —
  `governance/lib/security/identity_lifecycle.py` logs an identifier the linter
  flags as credential-shaped. Reviewed: it is a session/identity id, not a
  secret. No sensitive value is logged.
- **syft/trivy (low/info)** — inventory/SBOM notes, not vulnerabilities.
- **hpack 4.1.0, CVE-2026-59980 (moderate), accepted for the Python 3.9 hook-venv set only**
  (`scripts/governance-venv-requirements.txt`, re-locked after this scan). The fix, hpack
  4.2.0, needs Python 3.10+. hpack is reached only through h2 for HTTP/2, and the
  governance Qdrant client never enables `http2`, so it is not on a hook path.
  `requirements.txt` and the 3.12 set carry 4.2.0; building the hook venv from a 3.12 base
  removes it.

## Artifacts

- **Rich attestation PDF** — [`bulletproof-governance-plugin-scan-report.pdf`](bulletproof-governance-plugin-scan-report.pdf) (15 pages, Ed25519 in-toto signed; page 1 = attestation certificate + score).
- **Full markdown report** — [`scan-report-full.md`](scan-report-full.md)
- **SARIF** — [`scan-report.sarif.json`](scan-report.sarif.json)
- **Attestation** — [`attestation.json`](attestation.json)

Scanner paths in the SARIF and full markdown were normalized (the scanner's
`/scan-target/` prefix removed); no host filesystem paths are present.

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../../LICENSE) and [NOTICE](../../NOTICE).
