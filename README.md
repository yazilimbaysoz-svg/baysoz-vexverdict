# baysoz-vexverdict

**Offline cross-format VEX trust and exploitability-contradiction oracle.**

[![CI](https://github.com/yazilimbaysoz-svg/baysoz-vexverdict/actions/workflows/ci.yml/badge.svg)](https://github.com/yazilimbaysoz-svg/baysoz-vexverdict/actions/workflows/ci.yml)
[![Python 3.13+](https://img.shields.io/badge/python-3.13%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![License: MIT](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![SARIF 2.1.0](https://img.shields.io/badge/SARIF-2.1.0-blueviolet)](https://docs.oasis-open.org/sarif/sarif/v2.1.0/sarif-v2.1.0.html)
[![Security: Semgrep](https://img.shields.io/badge/security-semgrep%20p%2Fdefault-1f6feb)](https://semgrep.dev/)
[![Baysöz Labs](https://img.shields.io/badge/maintained%20by-Bays%C3%B6z%20Labs-0b7285)](mailto:baysozlabs@proton.me)

Maintained by **Baysöz Labs** <baysozlabs@proton.me>.

`baysoz-vexverdict` is a deterministic, zero-runtime-dependency CLI and Python
library that audits Vulnerability Exploitability eXchange (VEX) artifacts before
they are trusted by a release gate. It understands **OpenVEX 0.2**,
**CycloneDX VEX 1.5/1.6**, and **CSAF 2.0** in one normalized model, reconciles
product identity through canonical Package URLs (purls) and CPE 2.3, and emits
bounded witnesses for contradictory exploitability claims.

No network. No services. No LLM. Just reproducible verdicts and SARIF.

## Why this exists

The 2026-2027 regulatory wave (EU CRA reporting duties, CISA VEX guidance,
OpenSSF supply-chain baselines) made VEX a first-class release artifact. The
ecosystem can already *generate* VEX, but almost nothing *audits* it. A vendor
can publish a `not_affected` claim for the same product and CVE that another
document marks `affected`, and CI will happily consume both. `baysoz-vexverdict`
turns that ambiguity into a failing, attributable check.

See [docs/MARKET_RESEARCH.md](docs/MARKET_RESEARCH.md) for the ecosystem study
and [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md) for the design.

## Install

```bash
# From GitHub (until the first PyPI release)
uv pip install "git+https://github.com/yazilimbaysoz-svg/baysoz-vexverdict.git"

# From a checkout
uv venv
uv pip install -e .
```

Python 3.13+ is required. There are **no runtime dependencies**.

## Quick start

```bash
# Human-readable audit
baysoz-vexverdict audit vex/openvex.json vex/cyclonedx.json vex/csaf.json

# Enforce every warning, write SARIF for GitHub code scanning
baysoz-vexverdict audit vex/*.json --sbom sbom.cdx.json \
  --format sarif --output vexverdict.sarif --fail-on warning

# Library use
python - <<'PY'
from baysoz_vexverdict import parse_document, audit
doc = parse_document(open("vex/openvex.json").read(), "vex/openvex.json")
for finding in audit([doc]).findings:
    print(finding.rule_id, finding.message)
PY
```

Exit codes: `0` gate passed, `1` gate failed or findings above `--fail-on`,
`2` I/O or explicit SBOM usage error.

## What it checks

| Area | Examples |
| --- | --- |
| Conformance | required metadata, unknown status, invalid or missing justification, over-broad negative scopes |
| Identity | malformed purls/CPEs, non-canonical identifiers, products and subcomponents missing from the supplied SBOM |
| Contradiction | `affected` vs `not_affected`, `affected` vs `fixed`, `fixed` vs `not_affected`, divergent justifications, alias-bridged conflicts |
| Temporal | unparseable timestamps, future timestamps, version regressions against a baseline |
| Release gate | unresolved `under_investigation` claims, severity thresholds, SARIF 2.1.0 |

Run `baysoz-vexverdict rules` for the full, stable rule catalog.

## Architecture

```text
                 +-------------------+     +-------------------+
  OpenVEX 0.2 -->|                   |     |                   |
  CycloneDX  -->|    parsers.py     |---->|  normalized model |
  CSAF 2.0   -->|  (format detect)  |     |  (model.py)       |
                 +-------------------+     +---------+---------+
                                                     |
                 +-------------------+               v
  CycloneDX  -->| purl.py identity  |---->+-------------------+
  SBOM           | purl + CPE 2.3    |     |    rules.py       |
                 +-------------------+                                                | 19 deterministic  |
                                           | rules + witnesses |
                                           +---------+---------+
                                                     |
                                           +---------v---------+
                                           |    report.py      |
                                           | text/JSON/SARIF   |
                                           +-------------------+
```

* **Parser layer** normalizes each dialect into `Document`/`Statement` records
  while retaining the raw status token for auditability.
* **Identity layer** canonicalizes purls, parses CPE 2.3, and produces a
  version-aware component key so `pkg:PyPI/Django@v4.2` cannot dodge a
  `pkg:pypi/Django@4.2` claim.
* **Rule engine** is pure and side-effect free; it runs on an injected clock
  for reproducible timestamps and sorts findings deterministically.
* **Renderers** emit human text, stable JSON, or SARIF 2.1.0 with rule metadata
  and `security-severity` properties.

## Live CLI output

```console
$ baysoz-vexverdict --version
baysoz-vexverdict 0.1.0 (Baysöz Labs <baysozlabs@proton.me>)

$ baysoz-vexverdict audit tests/fixtures/openvex_contradiction.json
baysoz-vexverdict 0.1.0 - Baysöz Labs <baysozlabs@proton.me>
Documents: 1 | Statements: 2 | Components: 0

ERROR   VEX101  tests/fixtures/openvex_contradiction.json:12  Affected and not_affected contradiction for pkg:pypi/django@4.2.0 and CVE-2024-9999
        product: pkg:pypi/django@4.2.0
        witness: tests/fixtures/openvex_contradiction.json:12 status=affected
        witness: tests/fixtures/openvex_contradiction.json:17 status=not_affected

Summary: 1 error, 0 warning, 0 note
Gate: FAILED (fail-on=error)
```

The exact output above is produced by the checked-in fixtures; regenerate it
with the command shown.

## Development

```bash
uv venv
uv pip install -e .
uv pip install pytest ruff semgrep
uv run pytest -q
uv run ruff check --select E,F,W,S,B .
uv run semgrep --config p/default --error .
```

CI runs the same gates on Python 3.13, builds a wheel, and smoke-tests the CLI.

## Security

Please report vulnerabilities privately to <baysozlabs@proton.me>. See
[SECURITY.md](SECURITY.md) for the threat model and supported versions.

## License

MIT. Copyright (c) 2026 **Baysöz Labs** <baysozlabs@proton.me>. See
[LICENSE](LICENSE).
