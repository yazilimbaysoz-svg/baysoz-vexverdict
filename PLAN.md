# Plan

**Baysöz Labs** <baysozlabs@proton.me>

## Vision

Make VEX a release-gateable artefact. A VEX claim should be as auditable as a
unit test: deterministic, attributable, and capable of failing CI with a witness.

## Principles

1. **Offline by default.** No network, services, or models in the decision path.
2. **Deterministic.** Same inputs, same bytes, same exit code.
3. **Narrow.** Cross-format VEX trust and contradictions, nothing else.
4. **Witnessed.** Every negative verdict cites the conflicting statements.
5. **Portable.** Python 3.13+, zero runtime dependencies, SARIF 2.1.0.

## Current release: 0.1.0 (2026-12-06)

- [x] OpenVEX 0.2, CycloneDX 1.5/1.6, CSAF 2.0 parsers
- [x] purl canonicalization and CPE 2.3 identity
- [x] 19-rule conformance, identity, temporal, and contradiction engine
- [x] Alias-bridged contradictions (CVE/GHSA/OSV)
- [x] CycloneDX SBOM coverage checks
- [x] Text, JSON, and SARIF 2.1.0 output
- [x] `--fail-on`, `--baseline-version`, `--allow-under-investigation`
- [x] Test suite, Ruff, Semgrep, CI workflow

## 0.2.0 — Evidence depth

- [ ] Signed VEX envelope verification (DSSE / `in-toto` attestations)
- [ ] SPDX 3.0 input profile for product inventory
- [ ] Configurable alias map file (`--alias-map`) for offline CVE/GHSA joins
- [ ] Version-range overlap analysis for `first_affected` / `last_affected`
- [ ] GitHub code-scanning upload example and SARIF fingerprint stability tests

## 0.3.0 — Policy and workflow

- [ ] Named policy profiles (`strict`, `cra`, `internal`)
- [ ] Time-bounded waivers with expiry and owner metadata
- [ ] Machine-readable remediation suggestions per rule
- [ ] `audit --diff baseline.json` for VEX drift between releases
- [ ] Optional Markdown report for pull-request comments

## 1.0.0 — Hardening

- [ ] Fuzzed parsers (coverage-guided) and property-based identity tests
- [ ] Reproducible builds and signed release artefacts
- [ ] Stable rule-id compatibility promise
- [ ] Performance budget enforcement in CI
- [ ] External security review

## Backlog

* Filter expressions (`--rule`, `--ignore`) with allow-listed expiry.
* Support for VEX embedded in OCI image attestations (read from local layout).
* Cross-document version monotonicity using document lineage.
* Importable JSON Schema for the stable JSON report.
* Editor/LSP diagnostics mode.

## Non-goals

* Vulnerability discovery or scanning.
* Advisory database replication.
* VEX authoring or mutation.
* Online enrichment or LLM judgement.

## Success metrics

* Zero findings on the conformance-clean corpus.
* Every seeded contradiction detected by the adversarial suite.
* Byte-identical repeated runs in CI.
* `semgrep p/default`, `ruff E,F,W,S,B`, and `pytest` all clean.
* SARIF accepted by GitHub code scanning without schema warnings.

## Release checklist

1. `uv run pytest -q`
2. `uv run ruff check --select E,F,W,S,B .`
3. `uv run semgrep --config p/default --error .`
4. `uv build`
5. Run the CLI against the adversarial fixtures and capture output.
6. Update `CHANGELOG.md` and version constants.
7. Tag and publish.

Maintained by **Baysöz Labs** <baysozlabs@proton.me>.
