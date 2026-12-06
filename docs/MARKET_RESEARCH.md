# Market research: why a VEX verdict oracle is needed now

**Baysöz Labs** <baysozlabs@proton.me> · Research date: 2026-12-06

## Executive summary

VEX (Vulnerability Exploitability eXchange) has moved from a niche SBOM
companion to a regulatory and procurement expectation. Teams can now generate
VEX with `vexy`, `cve-bin-tool`, `vex-updater`, Grype, CycloneDX tooling, and
commercial scanners. What they cannot do reliably is **audit the resulting
claims against each other**. The same CVE can be `affected` in one file and
`not_affected` in another; product identity drifts between purl, CPE, and
vendor product IDs; and `under_investigation` is frequently treated as a pass.
`baysoz-vexverdict` fills that gap with a deterministic, offline, cross-format
oracle that emits bounded witnesses and SARIF 2.1.0.

## Research methodology

1. **Portfolio scan.** We read the 85+ repositories in the shared registry
   (`existing-repos.json`) to avoid duplicating prior Baysöz Labs work. The
   portfolio already covers reachability (`baysoz-reachoracle`), provenance
   (`baysoz-provenancegate`), post-quantum CBOM (`baysoz-pqgate`), SLSA,
   OpenAPI breakage, and dozens of protocol conformance oracles. None audit VEX
   documents.
2. **Live GitHub mining.** On 2026-12-06 we searched repositories and issues for
   `VEX vulnerability exploitability`, `openvex validate`, `sd-jwt`,
   `http message signatures`, `csaf`, `cyclonedx vex`, and related queries.
   Representative results:

   | Repository | Stars (observed) | What it does | What it does not do |
   | --- | ---: | --- | --- |
   | `anchore/grype` | 13,412 | Container/filesystem vulnerability scanning | Cross-format VEX contradiction audit |
   | `CycloneDX/cyclonedx-python` | 411 | SBOM generation | VEX trust auditing |
   | `waltid/waltid-identity` | 332 | Digital identity stack | VEX |
   | `oasis-tcs/csaf` | 231 | CSAF work products | VEX document consistency oracle |
   | `openvex/spec` | 202 | OpenVEX specification | Verification tooling |
   | `madpah/vexy` | 26 | Generate CycloneDX VEX | Audit existing VEX |
   | `JigyasuRajput/vex-updater` | 5 | Update VEX documents | Contradiction detection |
   | `SecPod-OpenSource/vex-studio` | 28 | Guided VEX authoring | CI trust gate |

3. **Pain-point mining.** Issue searches surfaced format-level drift (for
   example, OpenVEX export version typing in `ossf/cve-bin-tool`), VEX format
   spikes in SBOM tooling, and repeated discussion of vendor VEX quality. No
   dedicated verifier or contradiction oracle appeared in the results.

The market is therefore **generation-heavy and verification-light**. That is the
same asymmetry that made container scanning, IaC linting, and SBOM diffing
successful categories.

## Regulatory and standards tailwinds (2026-2027)

* **EU Cyber Resilience Act (CRA).** In force since December 2023; vulnerability
  reporting duties apply from 11 September 2026 and the main obligations from
  11 December 2027. Manufacturers must handle vulnerabilities and document
  exploitability. VEX is the natural machine-readable evidence.
* **CISA VEX guidance and OpenSSF supply-chain baselines** normalised
  `affected` / `not_affected` / `fixed` / `under_investigation` as the shared
  vocabulary.
* **OASIS CSAF 2.0** gives vendors a standard advisory envelope with
  `product_status` and `flags`; it is increasingly used for VEX profiles.
* **CycloneDX 1.5/1.6** embeds `vulnerabilities[].analysis` and `affects[]`
  directly in SBOMs, so VEX now arrives inside the SBOM rather than beside it.
* **Package URL (purl)** is the de facto cross-ecosystem identity, but its
  case, encoding, qualifier ordering, and version normalisation rules are
  frequently violated in real documents.

The practical result: a release gate must consume **three dialects and at least
two identity systems** in one pass. Most tooling does not.

## Who feels the pain

| Persona | Current failure | Cost |
| --- | --- | --- |
| AppSec red team | A `not_affected` claim is trusted without an exploitability witness | False assurance, missed attack paths |
| Release engineering | CI treats `under_investigation` as green | Shipping with unresolved risk |
| Vulnerability management | Duplicate CVE/GHSA ids produce conflicting dashboards | Analyst toil and alert fatigue |
| Compliance / CRA readiness | No auditable, deterministic evidence trail | Manual evidence gathering |
| Platform teams | SBOM and VEX product names do not match | Broken automation and false positives |

## Competitive gap

Existing tools cluster into three groups:

1. **Generators** (`vexy`, `vex-studio`, scanner exporters) create VEX.
2. **Consumers** (scanners, SBOM platforms) read VEX to suppress alerts.
3. **Specifications** (`openvex/spec`, CSAF, CycloneDX) define formats.

None provide a **dialect-neutral, deterministic contradiction and identity
oracle** with CI-native output. `baysoz-vexverdict` is deliberately narrow:

* no scanner, no database, no network, no LLM;
* three VEX dialects and one SBOM inventory in one normalized model;
* identity reconciliation through canonical purl + CPE 2.3;
* explicit contradictory-verdict witnesses;
* stable rule ids and SARIF 2.1.0 for GitHub code scanning.

### Differentiation inside the Baysöz Labs portfolio

| Neighbour | Overlap | Difference |
| --- | --- | --- |
| `baysoz-reachoracle` | SBOM + advisories | Reachability evidence from Python AST; no VEX semantics |
| `baysoz-provenancegate` | Supply-chain trust | DSSE/SLSA provenance, not exploitability claims |
| `baysoz-pqgate` | CycloneDX CBOM | Post-quantum cryptography inventory |
| `baysoz-contractlattice` | OpenAPI change gates | API contracts, not vulnerability verdicts |
| `baysoz-vexverdict` | — | Cross-format VEX contradiction and identity oracle |

## Product thesis

> If two VEX documents disagree about the same product and the same
> vulnerability, the release gate must fail and show both witnesses.

This is a small, testable promise. It is valuable precisely because it is
narrow, deterministic, and attributable.

## Adoption path

1. **Single repo, one SBOM.** Start with `audit manifests/*.json --sbom sbom.json`.
2. **CI gate.** Add `--format sarif --fail-on warning` and upload to code
   scanning.
3. **Portfolio scale.** Aggregate vendor VEX feeds and use `VEX101`/`VEX102`
   witnesses as triage artefacts.
4. **Compliance evidence.** Store text/JSON reports next to release artefacts.

## Risks and mitigations

| Risk | Mitigation |
| --- | --- |
| False positives from partial SBOMs | SBOM coverage findings are warnings and only run when `--sbom` is explicit |
| Vendor uses non-canonical purls | `VEX301` reports normalisation opportunities instead of failing outright |
| Alias graph is incomplete | The engine bridges only identifiers present in the documents; no invented mappings |
| VEX dialects evolve | Parser layer is isolated; rules consume a normalized model |
| Security scanners flag the tool | Zero runtime dependencies, no eval/exec/network, pinned CI actions, Semgrep clean |

## Success metrics

* Zero findings on a conformance-clean corpus.
* One-command detection of every seeded contradiction in the adversarial suite.
* Deterministic output across runs and platforms.
* SARIF accepted by GitHub code scanning with correct rule metadata.
* Median audit under 100 ms for typical 1,000-statement corpora.

## Conclusion

VEX is becoming mandatory evidence. Evidence that cannot be checked is not
evidence. `baysoz-vexverdict` turns VEX from a pile of JSON assertions into a
release-gateable, witness-backed verdict, maintained by **Baysöz Labs**
<baysozlabs@proton.me>.
