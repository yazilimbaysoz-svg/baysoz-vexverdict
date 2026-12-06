# Changelog

All notable changes to `baysoz-vexverdict` are documented here. The format
follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Maintained by **Baysöz Labs** <baysozlabs@proton.me>.

## [Unreleased]

## [0.1.0] - 2026-12-06

### Added

* OpenVEX 0.2.x, CycloneDX VEX 1.5/1.6, and CSAF 2.0 VEX parsing into one
  normalized model.
* Package URL canonicalization, CPE 2.3 parsing, version normalization, and
  cross-format component identity keys.
* 19 deterministic rules across conformance, identity, temporal, contradiction,
  and release-gate categories.
* Alias-bridged contradiction detection across CVE, GHSA, OSV, PYSEC, RUSTSEC,
  and BDU identifiers.
* CycloneDX SBOM product and subcomponent coverage checks.
* Text, stable JSON, and SARIF 2.1.0 output with `security-severity` metadata.
* CLI commands: `audit`/`check`, `rules`, `formats`, `version`, plus `--version`
  and `--help`.
* Flags: `--sbom`, `--format`, `--output`, `--fail-on`, `--baseline-version`,
  `--allow-under-investigation`.
* Adversarial fixture suite covering contradictions, malformed identifiers,
  non-canonical purls, dangling SBOM references, invalid timestamps, and
  under-investigation gates.
* CI workflow with pytest, Ruff, Semgrep, build, and CLI smoke tests.
* MIT license and Baysöz Labs attribution across public artifacts.

### Security

* Input size cap (64 MiB), no network, no dynamic execution, and pinned CI
  action SHAs.
