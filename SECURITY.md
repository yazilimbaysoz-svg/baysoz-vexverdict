# Security policy

**Baysöz Labs** <baysozlabs@proton.me>

## Supported versions

| Version | Supported |
| --- | --- |
| 0.1.x | yes |

## Reporting a vulnerability

Email <baysozlabs@proton.me> with a description, reproduction steps, affected
version, and any suggested fix. Please do not open a public issue for an
unfixed vulnerability. If you need encrypted transport, say so in a first
message and a key exchange will be arranged.

Target response windows (best effort):

* Acknowledgement within 3 business days.
* Triage and severity assessment within 7 business days.
* Fix or mitigation plan for confirmed high-severity issues within 30 days.

## Threat model

`baysoz-vexverdict` consumes untrusted JSON from vendors, scanners, and build
systems. It is designed to be safe when those inputs are malicious.

Defended properties:

* **No code execution from input.** JSON only; no `eval`, `exec`, `pickle`,
  YAML loaders, template rendering, or subprocess.
* **No network access.** The tool never resolves names or fetches advisories.
* **Bounded memory.** Each artifact is capped at 64 MiB before parsing.
* **Total parsing.** Wrong types and unknown keys become findings, not crashes.
* **Deterministic decisions.** No hidden clocks or randomness affect verdicts.
* **Explicit exit codes.** `2` for I/O and explicit SBOM errors, `1` for gate
  failures, `0` for pass.

Out of scope:

* Compromise of the host, Python runtime, or CI runner.
* Cryptographic verification of VEX signatures (planned for 0.2.0).
* Trustworthiness of the vulnerability data itself; the tool audits internal
  consistency, not ground truth.

## Supply-chain posture

* Zero runtime dependencies.
* Build backend pinned by minimum version; lockfile-free installation from a
  single source distribution.
* CI actions pinned to full commit SHAs.
* `ruff` (E, F, W, S, B) and `semgrep --config p/default --error` must pass.
* Releases are built in CI and intended to be reproducible.

## Hardening recommendations

* Run in a container or ephemeral CI job with a read-only checkout.
* Treat VEX and SBOM inputs as untrusted; do not mount secrets into the job.
* Fail closed: use `--fail-on warning` in release pipelines.
* Keep `under_investigation` blocking unless a time-bounded waiver exists.
* Archive the JSON or SARIF report as release evidence.

## Disclosure

We credit reporters by name unless anonymity is requested. There is no bug
bounty at this time.

Maintained by **Baysöz Labs** <baysozlabs@proton.me>.
