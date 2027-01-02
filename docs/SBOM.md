# SBOM — bulletproof-governance-plugin

Software Bill of Materials for the `governance` package. This is a pure-Python
project with no compiled code. It vendors a few Python files from sibling projects:
`guards/_vendor/stop_chain.py`, `guards/_vendor/bulletproof_core/` (a pinned subset of
bulletproof-core, Apache-2.0, standard library only; `guards/_vendor/VENDORED.json` records
the source commit and every file's sha256), and `scripts/vendor/` (`completion_claim_gate.py`,
`notify_shim.py`, `harness/emit.py`, `harness/gates.py`), the files the hardened installers
pin (docs/HARDENED-MODE.md); guards/README.md says where `stop_chain.py` comes from. The direct dependencies are declared in `pyproject.toml` (core) and
`requirements.in` (core + runtime-security), and `requirements.txt` locks them.

A machine-readable CycloneDX 1.7 document is committed alongside this file:
[`governance.cyclonedx.json`](governance.cyclonedx.json). It is a dated snapshot,
generated on 2026-11-10 for release 0.3.5 by trivy 0.74.0
(`trivy fs --format cyclonedx --skip-dirs .venv --offline-scan .` from the repository
root). It lists the **full lock**: all 21 packages pinned in `requirements.txt`, direct and
transitive, with versions and purls. It carries no artifact hashes (`requirements.txt`
holds the sha256 of every accepted artifact, and CI installs with `--require-hashes`).
Every package carries the license its installed metadata declares: trivy reads licenses
from the `site-packages` of the Python it finds, so the document is generated in the image
the lock is compiled in, with the lock installed (the 2026-11-05 snapshot was made where
only 6 of the packages could be resolved, and had 6 licenses). One transitive package is
not MIT, BSD, Apache or PSF licensed: `certifi` is MPL-2.0. trivy reads only
`requirements.txt` here, so `requirements-dev.txt` and the build-only `setuptools` are not
in it. Regenerate it after any change to the lock; until then it describes the lock as of
its `metadata.timestamp`. One later lock change was applied by hand on 2026-11-28:
`portalocker` 3.2.0 → 4.4.2 (commit 16eed13, 2026-11-23; still BSD-3-Clause), one on
2026-12-19: `httpx` 0.28.1 → 0.29.0 (still BSD-3-Clause), and three on 2027-01-01:
`pyyaml` 6.0.3 → 6.0.5 (still MIT), `qdrant-client` 1.20.0 → 1.20.1 (still
Apache-2.0) and `protobuf` 7.35.1 → 7.37.1 (still BSD-3-Clause), so the document matches the
current `requirements.txt`:

```bash
# ./trivy is the trivy 0.74.0 Linux binary (for example copied out of aquasec/trivy:0.74.0)
docker run --rm -v "$PWD":/w -v "$PWD/trivy":/usr/local/bin/trivy:ro -w /w python:3.11-slim sh -c \
  'pip install --require-hashes -r requirements.txt && \
   trivy fs --format cyclonedx --skip-dirs .venv --offline-scan \
     --output docs/governance.cyclonedx.json .'
```

## Direct dependencies

| Component | Version | Scope | License | Declared in | Notes |
|-----------|---------|-------|---------|-------------|-------|
| `pyyaml` | 6.0.5 | optional (`yaml` extra) | MIT | `pyproject.toml` (`[project.optional-dependencies] yaml`, `>=6.0.5`), `requirements.txt` (`==6.0.5`) | YAML parsing for manifests and config when installed; without it `governance/lib/yamlcompat.py` (standard library) reads the policy files. |
| `setuptools` | 84.2.1 | required (build) | MIT | `requirements.in` (`==84.2.1`), `pyproject.toml` build-system (`>=84.2.1`) | Build backend. Not in `requirements.txt`: pip-compile leaves it out of the lock as an unsafe package. Bumped from 75.8.0 to remediate **CVE-2025-47273** (HIGH) and **CVE-2026-59890** (MODERATE). |
| `httpx` | >=0.29.0 (locked 0.29.0) | optional | BSD-3-Clause | `requirements.in`, `requirements.txt` | HTTP client used by the runtime-security modules (Ollama/embedding calls). |
| `numpy` | >=1.26.0 (locked 2.4.6) | optional | BSD-3-Clause | `requirements.in`, `requirements.txt` | Vector math for memory-integrity anomaly scoring. |
| `qdrant-client` | >=1.20.1 (locked 1.20.1) | optional | Apache-2.0 | `requirements.in`, `requirements.txt` | Client for the security Qdrant collections. |

### Component count

- **5** direct dependencies (2 required, 3 optional).

### License distribution (direct dependencies)

| License | Count | Components |
|---------|-------|-----------|
| MIT | 2 | `pyyaml`, `setuptools` |
| BSD-3-Clause | 2 | `httpx`, `numpy` |
| Apache-2.0 | 1 | `qdrant-client` |

All direct-dependency licenses are OSI-approved and compatible with this
project's Apache-2.0 license.

## Optional / not in `requirements.txt`

The optional security dashboard (`governance/lib/security/dashboard_api.py`)
additionally imports **`fastapi`** (MIT) and **`PyJWT`** (`jwt`, MIT). These are
*not* declared in the core `requirements.txt`; install them separately only if
you run the dashboard API, with `PyJWT>=2.14.0` (2.13.0 has a CRITICAL advisory).
The development lock `requirements-dev.txt` pins `pyjwt` 2.15.1.

## Transitive dependencies

`requirements.txt` is a full lock: `pip-compile --generate-hashes` pins every
transitive dependency with its hashes (for example `certifi`, `grpcio`, `urllib3`), and
CI installs it with `--require-hashes`. The CycloneDX document above lists every one of
those locked packages. It does not cover the optional dashboard packages below or an
installed environment; for that, generate one against the environment with a tool such as
`cyclonedx-py`.

## Base images

This project ships **no Dockerfile** and no container image. It runs as a Python
package inside the Claude Code host process; there is no base image to report.

## Standard library

The core governance layer (audit bus, manifest resolver, trust broker, policy
engine, HITL API) relies heavily on the Python standard library only —
`sqlite3`, `hashlib`, `hmac`, `secrets`, `fcntl`, `http.server`, `json`,
`pathlib` — which is why the required third-party footprint is minimal.

---

Apache-2.0 © 2026 bulletproofsoftware-ai. See [LICENSE](../LICENSE) and [NOTICE](../NOTICE).
