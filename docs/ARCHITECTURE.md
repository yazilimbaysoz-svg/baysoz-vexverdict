# Architecture

**Baysöz Labs** <baysozlabs@proton.me>

`baysoz-vexverdict` is a pure-Python, offline pipeline with four layers:
parsing, identity, rules, and rendering. Each layer has one job and no runtime
dependencies. The package is importable as a library and exposed as the
`baysoz-vexverdict` / `vexverdict` console scripts.

## Goals

* Accept OpenVEX 0.2, CycloneDX VEX 1.5/1.6, and CSAF 2.0 VEX in one run.
* Normalize product identity across purl and CPE 2.3.
* Detect conformance, identity, temporal, and contradiction defects.
* Produce deterministic text, JSON, and SARIF 2.1.0 output.
* Fail a release gate at a configurable severity.
* Never execute input, never touch the network, never require a service.

## Non-goals

* Vulnerability scanning or advisory database lookups.
* Generating or editing VEX documents.
* Cryptographic signature verification of VEX envelopes.
* Semantic version range solving against external advisories.

## Data flow

```text
 input files
     |
     v
+-------------+   detect_format()    +----------------------+
| parsing.py  |---------------------->| model.Document       |
|             |  OpenVEX / CDX / CSAF | model.Statement[]    |
+-------------+                       | model.Product        |
     ^                                +----------+-----------+
     |                                           |
 SBOM files                                     |
     |                                           |
     +--> parse_sbom() --> component inventory   |
                                                v
                                   +-----------------------+
                                   | purl.py                |
                                   | canonicalize + CPE 2.3 |
                                   +-----------+-----------+
                                               |
                                               v
                                   +-----------------------+
                                   | rules.py               |
                                   | 19 deterministic rules |
                                   +-----------+-----------+
                                               |
                                               v
                                   +-----------------------+
                                   | report.py              |
                                   | text / JSON / SARIF    |
                                   +-----------------------+
```

## Module responsibilities

| Module | Responsibility |
| --- | --- |
| `version.py` | Version constant and Baysöz Labs attribution used by every renderer |
| `model.py` | Frozen dataclasses for `Product`, `Statement`, `Document`, `Finding`, `Rule`, `AuditResult` |
| `purl.py` | purl parser/canonicalizer, CPE 2.3 parser, product identity keys, version normalisation, normalisation diagnostics |
| `parsing.py` | Dialect detection and parsing into the normalized model; SBOM component inventory; input size guard |
| `rules.py` | Rule catalog and pure audit engine; contradiction pairing; SBOM coverage; deterministic ordering |
| `report.py` | Text, JSON, and SARIF 2.1.0 renderers; severity-to-`security-severity` mapping |
| `cli.py` | Argument parsing, file I/O, exit codes, `rules` and `formats` introspection |
| `__main__.py` | `python -m baysoz_vexverdict` entry point |

## Normalized model

Every input statement becomes one `Statement` record:

```text
Statement
  source           file path used in findings and SARIF locations
  fmt              openvex | cyclonedx | csaf
  document_id      @id / serialNumber / tracking.id
  vulnerability    primary id, upper-cased
  aliases          additional vulnerability ids (CVE/GHSA/OSV/...)
  product          normalized Product (purl, cpe, name, version, raw id)
  status           affected | not_affected | fixed | under_investigation | unknown
  justification    raw token, validated later
  impact_statement human reason or mitigation detail
  timestamp        statement or inherited document timestamp
  raw_status       original dialect token (for example false_positive)
  subcomponents    referenced subcomponents for coverage checks
  line             best-effort source line for SARIF
```

`Document` additionally carries document metadata, the SBOM component inventory,
the raw text, and a `parse_error` slot so malformed input is a first-class
finding (`VEX000`) rather than a crash.

## Identity resolution

* purl parsing follows the structural Package URL rules: lower-case type,
  decoded namespace/name/version, sorted lower-case qualifier keys, optional
  subpath.
* Comparison uses a **version-independent component key**
  `(type, namespace, name)` plus a separately normalized version. This prevents
  `pkg:PyPI/Django@v4.2` from dodging `pkg:pypi/Django@4.2`.
* CPE 2.3 identifiers are split with escape awareness and reduced to
  `(vendor, product, version)`.
* Opaque identifiers (for example CSAF product ids) remain raw and only match
  identical raw ids, which is sufficient inside one CSAF document.
* Non-canonical purls are reported as `VEX301` notes with concrete reasons,
  not as hard failures.

## Rule catalog

| ID | Severity | Category | Meaning |
| --- | --- | --- | --- |
| `VEX000` | error | input | Artifact could not be parsed |
| `VEX001` | error | conformance | Required metadata missing |
| `VEX002` | warning | conformance | Unknown status token |
| `VEX003` | error | conformance | `not_affected` without justification/impact |
| `VEX004` | warning | conformance | Invalid or inapplicable justification |
| `VEX005` | warning | identity | Malformed purl/CPE |
| `VEX006` | error | release-gate | Unresolved `under_investigation` |
| `VEX007` | warning | scope | Negative verdict without a version |
| `VEX101` | error | contradiction | `affected` and `not_affected` for same product |
| `VEX102` | error | contradiction | `affected` and `fixed` for same product |
| `VEX103` | warning | contradiction | `fixed` and `not_affected` inconsistency |
| `VEX104` | warning | contradiction | `under_investigation` conflicts with a verdict |
| `VEX105` | warning | contradiction | Verdicts give divergent justifications |
| `VEX201` | warning | temporal | Invalid timestamp |
| `VEX202` | warning | temporal | Future timestamp |
| `VEX203` | error | temporal | Document version older than baseline |
| `VEX301` | note | identity | Non-canonical product identifier |
| `VEX302` | warning | identity | Product absent from supplied SBOM |
| `VEX303` | warning | identity | Subcomponent absent from supplied SBOM |

## Contradiction algorithm

1. Build an inverted index from every vulnerability id and alias to statement
   positions.
2. Enumerate unique candidate pairs that share at least one vulnerability id.
3. Require equal component keys and compatible versions (equal, or one side
   omits a version so it applies broadly).
4. Classify the status pair into `VEX101`, `VEX102`, `VEX103`, or `VEX104`.
5. Emit both witnesses (`source:line status=...`) in the finding evidence.
6. Separately flag same-status pairs whose justification tokens disagree
   (`VEX105`).

Alias bridging is intentional: a GHSA advisory that lists a CVE alias can
reveal a contradiction with a document that uses only the CVE. No external
alias graph is invented; only identifiers present in the inputs are used.

## Determinism

* The rule engine takes an injectable `now` clock (default UTC) and performs no
  I/O.
* Findings are deduplicated with insertion order then sorted by
  `(severity desc, rule_id, source, line, message)`.
* JSON and SARIF are serialized with `sort_keys=False` and fixed key order.
* SARIF `artifactLocation.uri` values are percent-encoded with a fixed safe set.
* No timestamps are generated by the tool itself; only input timestamps are
  echoed in messages.

## SARIF mapping

* `tool.driver.organization` is `Baysöz Labs`.
* Every rule is emitted once with `id`, short/full description, default level,
  category, and `security-severity` (error `8.0`, warning `5.0`, note `2.0`).
* Each finding becomes a `result` with `ruleId`, `ruleIndex`, `level`,
  `message.text`, a physical location, and properties for product,
  vulnerability, and witnesses.
* The run carries an `automationDetails.id` of `baysoz-vexverdict/audit`.

## Input limits and safety

* Reads are capped at 64 MiB per artifact.
* JSON is parsed with the standard library; no `eval`, `exec`, `pickle`, YAML,
  or subprocess.
* No network access and no environment-variable reads affect results.
* Parsers are total over malformed fields: unknown keys are ignored, wrong types
  yield findings instead of exceptions.
* The CLI returns `2` for I/O and explicit SBOM errors and `1` for gate
  failures, so infrastructure errors are distinguishable from policy failures.

## Performance

The engine is linear in statements except for contradiction candidate pairs,
which are bounded by the inverted vulnerability index. A typical corpus of
hundreds of statements audits in milliseconds. The 64 MiB cap prevents
memory-exhaustion inputs.

## Extension points

* Add a dialect by writing a `_parse_*` function that returns `Document` and
  wiring it into `detect_format`.
* Add a rule by registering a `Rule` in `RULES`, emitting findings in
  `_check_statement`/`_check_contradictions`, and adding fixtures and tests.
* Add a renderer in `report.py` and expose it through `render`.

All extensions must keep the engine pure and deterministic.

## Threat model

The tool treats every input as untrusted adversarial data. It defends against
malformed JSON, oversized files, identifier confusion, contradictory vendor
claims, and accidental release of unresolved investigations. It does not defend
against a compromised host or a malicious Python runtime; deploy it in a normal
CI sandbox with least privilege.

Maintained by **Baysöz Labs** <baysozlabs@proton.me>.
