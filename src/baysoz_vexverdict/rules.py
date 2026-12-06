"""Deterministic rule engine for VEX conformance, identity, and contradiction.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from itertools import combinations
from typing import Iterable

from .model import (
    AuditResult,
    Document,
    Finding,
    Product,
    Rule,
    Statement,
)
from .parsing import KNOWN_JUSTIFICATIONS, ParseError
from .purl import (
    product_component_key,
    product_identity,
    normalize_version,
    normalization_reasons,
)

RULES: dict[str, Rule] = {
    "VEX000": Rule(
        "VEX000",
        "Unreadable document",
        "error",
        "input",
        "The artifact could not be parsed, so its claims cannot be trusted.",
    ),
    "VEX001": Rule(
        "VEX001",
        "Missing required document metadata",
        "error",
        "conformance",
        "Required authoring, timestamp, or version metadata is absent.",
    ),
    "VEX002": Rule(
        "VEX002",
        "Unknown or unsupported status",
        "warning",
        "conformance",
        "The status token is not part of the normalized VEX vocabulary.",
    ),
    "VEX003": Rule(
        "VEX003",
        "not_affected without justification",
        "error",
        "conformance",
        "A not_affected verdict must carry a justification or impact statement.",
    ),
    "VEX004": Rule(
        "VEX004",
        "Invalid justification for status",
        "warning",
        "conformance",
        "The justification token is unknown or not applicable to the verdict.",
    ),
    "VEX005": Rule(
        "VEX005",
        "Malformed product identifier",
        "warning",
        "identity",
        "A purl or CPE identifier could not be parsed for identity matching.",
    ),
    "VEX006": Rule(
        "VEX006",
        "Unresolved under_investigation statement",
        "error",
        "release-gate",
        "under_investigation is not a release verdict unless explicitly allowed.",
    ),
    "VEX007": Rule(
        "VEX007",
        "Over-broad not_affected or fixed scope",
        "warning",
        "scope",
        "A negative verdict without a version applies to every version blindly.",
    ),
    "VEX101": Rule(
        "VEX101",
        "Affected and not_affected contradiction",
        "error",
        "contradiction",
        "The same vulnerability and product are both exploitable and safe.",
    ),
    "VEX102": Rule(
        "VEX102",
        "Affected and fixed contradiction",
        "error",
        "contradiction",
        "The same vulnerability and product are both exploited and remediated.",
    ),
    "VEX103": Rule(
        "VEX103",
        "Fixed and not_affected inconsistency",
        "warning",
        "contradiction",
        "A product cannot be both remediated and inherently unaffected.",
    ),
    "VEX104": Rule(
        "VEX104",
        "Unresolved under_investigation conflict",
        "warning",
        "contradiction",
        "An open investigation conflicts with a definitive verdict.",
    ),
    "VEX105": Rule(
        "VEX105",
        "Divergent justification",
        "warning",
        "contradiction",
        "Equivalent verdicts give different reasons for the same product.",
    ),
    "VEX201": Rule(
        "VEX201",
        "Invalid timestamp",
        "warning",
        "temporal",
        "A timestamp is not valid ISO 8601 and cannot be ordered.",
    ),
    "VEX202": Rule(
        "VEX202",
        "Future timestamp",
        "warning",
        "temporal",
        "A statement is dated in the future relative to the audit clock.",
    ),
    "VEX203": Rule(
        "VEX203",
        "Document version regression",
        "error",
        "temporal",
        "The document version is older than the supplied baseline.",
    ),
    "VEX301": Rule(
        "VEX301",
        "Non-canonical product identifier",
        "note",
        "identity",
        "The identifier normalizes differently and can dodge string matching.",
    ),
    "VEX302": Rule(
        "VEX302",
        "Product missing from supplied SBOM",
        "warning",
        "identity",
        "A VEX product has no counterpart in the supplied SBOM inventory.",
    ),
    "VEX303": Rule(
        "VEX303",
        "Subcomponent missing from supplied SBOM",
        "warning",
        "identity",
        "A referenced subcomponent is absent from the supplied SBOM.",
    ),
}

_CONFLICTS: tuple[tuple[frozenset[str], str, str], ...] = (
    (frozenset({"affected", "not_affected"}), "VEX101", "error"),
    (frozenset({"affected", "fixed"}), "VEX102", "error"),
    (frozenset({"fixed", "not_affected"}), "VEX103", "warning"),
)

_FUTURE_SKEW = timedelta(days=1)


def _finding(
    rule_id: str,
    message: str,
    statement: Statement | None = None,
    *,
    source: str = "",
    line: int = 1,
    product: str | None = None,
    vulnerability: str | None = None,
    evidence: Iterable[str] = (),
) -> Finding:
    if statement is not None:
        source = statement.source
        line = statement.line
        product = product_identity(statement.product)
        vulnerability = statement.vulnerability or None
    return Finding(
        rule_id=rule_id,
        severity=RULES[rule_id].severity,
        message=message,
        source=source,
        line=line,
        product=product,
        vulnerability=vulnerability,
        evidence=tuple(evidence),
    )


def _parse_timestamp(value: str) -> datetime | None:
    text = value.strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=timezone.utc)
    return parsed


def _check_document_metadata(document: Document) -> list[Finding]:
    if document.parse_error is not None:
        return [
            _finding(
                "VEX000",
                f"document could not be parsed: {document.parse_error}",
                source=document.source,
            )
        ]
    if not document.is_vex:
        return []
    missing: list[str] = []
    if document.fmt == "openvex":
        if not document.document_id or document.document_id == document.source:
            missing.append("@id")
        if not document.author:
            missing.append("author")
        if not document.timestamp:
            missing.append("timestamp")
        if document.version is None:
            missing.append("version")
        if not document.statements:
            missing.append("statements")
    elif document.fmt == "csaf":
        if not document.document_id or document.document_id == document.source:
            missing.append("document.tracking.id")
        if not document.timestamp:
            missing.append("document.tracking.current_release_date")
        if document.version is None:
            missing.append("document.tracking.version")
        if not document.components:
            missing.append("product_tree")
        if not document.statements:
            missing.append("vulnerabilities")
    findings: list[Finding] = []
    if missing:
        findings.append(
            _finding(
                "VEX001",
                "missing required VEX metadata: " + ", ".join(missing),
                source=document.source,
                evidence=tuple(missing),
            )
        )
    return findings


def _check_statement(
    statement: Statement,
    document: Document,
    *,
    allow_under_investigation: bool,
    now: datetime,
) -> list[Finding]:
    findings: list[Finding] = []
    status = statement.status
    if status not in {"affected", "not_affected", "fixed", "under_investigation"}:
        findings.append(
            _finding(
                "VEX002",
                f"unknown status {status!r}",
                statement,
                evidence=(statement.raw_status or status,),
            )
        )
    if status == "under_investigation" and not allow_under_investigation:
        findings.append(
            _finding(
                "VEX006",
                "under_investigation blocks release gating",
                statement,
            )
        )
    if status == "not_affected":
        implied = statement.fmt == "cyclonedx" and statement.raw_status == "false_positive"
        has_reason = bool(
            statement.justification or statement.impact_statement or implied
        )
        if not has_reason:
            findings.append(
                _finding(
                    "VEX003",
                    "not_affected verdict has no justification or impact statement",
                    statement,
                )
            )
    if statement.justification:
        if statement.justification not in KNOWN_JUSTIFICATIONS:
            findings.append(
                _finding(
                    "VEX004",
                    f"unknown justification {statement.justification!r}",
                    statement,
                    evidence=(statement.justification,),
                )
            )
        elif status == "affected":
            findings.append(
                _finding(
                    "VEX004",
                    "justification is not applicable to an affected verdict",
                    statement,
                    evidence=(statement.justification,),
                )
            )
    lowered = statement.product.raw_id.lower()
    if lowered.startswith("pkg:") and statement.product.purl is None:
        findings.append(
            _finding(
                "VEX005",
                f"malformed purl {statement.product.raw_id!r}",
                statement,
            )
        )
    elif lowered.startswith("cpe:2.3:") and statement.product.cpe is None:
        findings.append(
            _finding(
                "VEX005",
                f"malformed CPE {statement.product.raw_id!r}",
                statement,
            )
        )
    if (
        status in {"not_affected", "fixed"}
        and statement.product.version is None
        and (statement.product.purl or statement.product.cpe)
    ):
        findings.append(
            _finding(
                "VEX007",
                f"{status} verdict omits a version for "
                f"{product_identity(statement.product)}",
                statement,
            )
        )
    if statement.product.purl is not None:
        reasons = normalization_reasons(statement.product.raw_id)
        if reasons:
            findings.append(
                _finding(
                    "VEX301",
                    f"purl normalizes to {statement.product.purl}",
                    statement,
                    evidence=tuple(reasons),
                )
            )
    if statement.timestamp and statement.timestamp != document.timestamp:
        parsed = _parse_timestamp(statement.timestamp)
        if parsed is None:
            findings.append(
                _finding(
                    "VEX201",
                    f"invalid statement timestamp {statement.timestamp!r}",
                    statement,
                    evidence=(statement.timestamp,),
                )
            )
        elif parsed > now + _FUTURE_SKEW:
            findings.append(
                _finding(
                    "VEX202",
                    f"statement timestamp is in the future: {statement.timestamp}",
                    statement,
                    evidence=(statement.timestamp,),
                )
            )
    return findings


def _check_document_timestamp(document: Document, now: datetime) -> list[Finding]:
    if not document.is_vex or not document.timestamp:
        return []
    parsed = _parse_timestamp(document.timestamp)
    if parsed is None:
        return [
            _finding(
                "VEX201",
                f"invalid document timestamp {document.timestamp!r}",
                source=document.source,
                evidence=(document.timestamp,),
            )
        ]
    if parsed > now + _FUTURE_SKEW:
        return [
            _finding(
                "VEX202",
                f"document timestamp is in the future: {document.timestamp}",
                source=document.source,
                evidence=(document.timestamp,),
            )
        ]
    return []


def _check_version_regression(document: Document, baseline: int | None) -> list[Finding]:
    if baseline is None or not document.is_vex or document.fmt == "cyclonedx":
        return []
    try:
        version = int(str(document.version).strip())
    except (TypeError, ValueError):
        return []
    if version < baseline:
        return [
            _finding(
                "VEX203",
                f"document version {version} is older than baseline {baseline}",
                source=document.source,
                evidence=(str(version), str(baseline)),
            )
        ]
    return []


def _versions_compatible(left: Statement, right: Statement) -> bool:
    left_version = normalize_version(left.product.version)
    right_version = normalize_version(right.product.version)
    if left_version is None or right_version is None:
        return True
    return left_version == right_version


def _conflict(rule_id: str, left: Statement, right: Statement) -> Finding:
    first = f"{left.source}:{left.line} status={left.status}"
    second = f"{right.source}:{right.line} status={right.status}"
    product = product_identity(left.product)
    return _finding(
        rule_id,
        f"{RULES[rule_id].title} for {product} and {left.vulnerability}",
        left,
        evidence=(first, second),
    )


def _check_contradictions(statements: list[Statement]) -> list[Finding]:
    findings: list[Finding] = []
    index: dict[str, list[int]] = {}
    for position, statement in enumerate(statements):
        for vuln in statement.vuln_ids():
            index.setdefault(vuln, []).append(position)
    pairs: set[tuple[int, int]] = set()
    for positions in index.values():
        for left, right in combinations(positions, 2):
            pairs.add((min(left, right), max(left, right)))
    for left_pos, right_pos in sorted(pairs):
        left = statements[left_pos]
        right = statements[right_pos]
        if product_component_key(left.product) != product_component_key(right.product):
            continue
        if not _versions_compatible(left, right):
            continue
        statuses = frozenset({left.status, right.status})
        if left.status != right.status:
            for pair, rule_id, _severity in _CONFLICTS:
                if statuses == pair:
                    findings.append(_conflict(rule_id, left, right))
                    break
            else:
                if "under_investigation" in statuses and statuses & {
                    "affected",
                    "not_affected",
                    "fixed",
                }:
                    findings.append(_conflict("VEX104", left, right))
        if (
            left.status == right.status
            and left.justification
            and right.justification
            and left.justification != right.justification
        ):
            findings.append(
                _finding(
                    "VEX105",
                    f"divergent justifications for {product_identity(left.product)}"
                    f" and {left.vulnerability}",
                    left,
                    evidence=(
                        f"{left.source}:{left.line} {left.justification}",
                        f"{right.source}:{right.line} {right.justification}",
                    ),
                )
            )
    return findings


def _check_sbom_coverage(
    statements: list[Statement],
    sbom_components: dict[str, Product],
) -> list[Finding]:
    findings: list[Finding] = []
    keys = set(sbom_components)
    component_keys = {product_component_key(product) for product in sbom_components.values()}
    for statement in statements:
        product = statement.product
        if product.purl or product.cpe:
            present = (
                product.raw_id in keys
                or (product.purl is not None and product.purl in keys)
                or product_component_key(product) in component_keys
            )
            if not present:
                findings.append(
                    _finding(
                        "VEX302",
                        f"product {product_identity(product)} is absent from the SBOM",
                        statement,
                    )
                )
        for subcomponent in statement.subcomponents:
            sub_present = (
                subcomponent.raw_id in keys
                or (subcomponent.purl is not None and subcomponent.purl in keys)
                or product_component_key(subcomponent) in component_keys
            )
            if not sub_present:
                findings.append(
                    _finding(
                        "VEX303",
                        f"subcomponent {product_identity(subcomponent)} is absent from the SBOM",
                        statement,
                    )
                )
    return findings


def _dedupe(findings: Iterable[Finding]) -> list[Finding]:
    return list(dict.fromkeys(findings))


def audit(
    documents: list[Document],
    *,
    sbom_components: dict[str, Product] | None = None,
    baseline_version: int | None = None,
    allow_under_investigation: bool = False,
    now: datetime | None = None,
) -> AuditResult:
    """Run every rule over the parsed corpus and return a deterministic result."""
    clock = now or datetime.now(timezone.utc)
    findings: list[Finding] = []
    statements: list[Statement] = []
    for document in documents:
        findings.extend(_check_document_metadata(document))
        findings.extend(_check_document_timestamp(document, clock))
        findings.extend(_check_version_regression(document, baseline_version))
        for statement in document.vex_statements():
            statements.append(statement)
            findings.extend(
                _check_statement(
                    statement,
                    document,
                    allow_under_investigation=allow_under_investigation,
                    now=clock,
                )
            )
    if sbom_components is not None:
        findings.extend(_check_sbom_coverage(statements, sbom_components))
    findings.extend(_check_contradictions(statements))
    components = {
        product_identity(product)
        for document in documents
        for product in document.components.values()
    }
    ordered = _dedupe(findings)
    ordered.sort(
        key=lambda item: (
            -_severity_rank(item.severity),
            item.rule_id,
            item.source,
            item.line,
            item.message,
        )
    )
    return AuditResult(
        findings=ordered,
        documents=len(documents),
        statements=len(statements),
        components=len(components),
    )


def _severity_rank(severity: str) -> int:
    return {"note": 0, "warning": 1, "error": 2}.get(severity, 0)


__all__ = ["RULES", "ParseError", "audit"]
