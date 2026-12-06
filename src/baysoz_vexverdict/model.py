"""Normalized data model shared by every VEX dialect.

The model deliberately keeps format-specific detail (``raw_status``) while
exposing one comparable view of exploitability statements. Baysöz Labs
<baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass, field

STATUSES: tuple[str, ...] = (
    "affected",
    "not_affected",
    "fixed",
    "under_investigation",
    "unknown",
)

VERDICT_STATUSES = frozenset({"affected", "not_affected", "fixed"})

SEVERITY_RANK: dict[str, int] = {"note": 0, "warning": 1, "error": 2}


@dataclass(frozen=True)
class Product:
    """A component reference normalized from a purl, CPE, or opaque id."""

    raw_id: str
    purl: str | None = None
    cpe: str | None = None
    name: str | None = None
    version: str | None = None
    source: str = ""


@dataclass(frozen=True)
class Statement:
    """One product-scoped exploitability statement."""

    source: str
    fmt: str
    document_id: str
    vulnerability: str
    aliases: frozenset[str]
    product: Product
    status: str
    justification: str | None = None
    impact_statement: str | None = None
    timestamp: str | None = None
    raw_status: str = ""
    subcomponents: tuple[Product, ...] = field(default_factory=tuple)
    line: int = 1

    def vuln_ids(self) -> frozenset[str]:
        """Return all vulnerability identifiers that can bridge this claim."""
        ids = set(self.aliases)
        if self.vulnerability:
            ids.add(self.vulnerability)
        return frozenset(ids)


@dataclass
class Document:
    """A parsed OpenVEX, CycloneDX, or CSAF artifact."""

    source: str
    fmt: str
    document_id: str = ""
    author: str | None = None
    timestamp: str | None = None
    version: int | str | None = None
    statements: list[Statement] = field(default_factory=list)
    components: dict[str, Product] = field(default_factory=dict)
    raw_text: str = ""
    is_vex: bool = True
    parse_error: str | None = None

    def vex_statements(self) -> list[Statement]:
        return self.statements if self.is_vex else []


@dataclass(frozen=True)
class Finding:
    """A deterministic, machine-renderable audit finding."""

    rule_id: str
    severity: str
    message: str
    source: str
    line: int = 1
    product: str | None = None
    vulnerability: str | None = None
    evidence: tuple[str, ...] = field(default_factory=tuple)


@dataclass(frozen=True)
class Rule:
    """Static rule metadata rendered to text, JSON, and SARIF."""

    rule_id: str
    title: str
    severity: str
    category: str
    description: str


@dataclass
class AuditResult:
    """Aggregate output of the rule engine."""

    findings: list[Finding]
    documents: int
    statements: int
    components: int

    def count(self, severity: str) -> int:
        return sum(1 for finding in self.findings if finding.severity == severity)

    def gate_failed(self, fail_on: str) -> bool:
        if fail_on == "none":
            return False
        threshold = SEVERITY_RANK[fail_on]
        return any(SEVERITY_RANK[finding.severity] >= threshold for finding in self.findings)
