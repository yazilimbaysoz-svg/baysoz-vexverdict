"""Rule-engine tests for conformance, contradictions, and SBOM identity.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from datetime import datetime, timezone

from baysoz_vexverdict.model import Document
from baysoz_vexverdict.parsing import parse_document, parse_sbom
from baysoz_vexverdict.rules import RULES, audit

NOW = datetime(2025, 6, 2, tzinfo=timezone.utc)


def _openvex(statements: list[dict], **overrides) -> str:
    data = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.invalid/vex/1",
        "author": "Baysöz Labs <baysozlabs@proton.me>",
        "timestamp": "2025-01-01T00:00:00Z",
        "version": 1,
        "statements": statements,
    }
    data.update(overrides)
    return json.dumps(data)


def _audit_text(text: str, **kwargs) -> object:
    document = parse_document(text, "inline.json")
    return audit([document], now=NOW, **kwargs)


def _rule_ids(result) -> list[str]:
    return [finding.rule_id for finding in result.findings]


def test_clean_corpus_has_no_findings(load_fixture) -> None:
    document = parse_document(load_fixture("clean_openvex.json"), "clean.json")
    result = audit([document], now=NOW)
    assert result.findings == []
    assert result.statements == 3


def test_openvex_contradiction(load_fixture) -> None:
    result = _audit_text(load_fixture("openvex_contradiction.json"))
    assert _rule_ids(result) == ["VEX101"]
    assert result.findings[0].severity == "error"


def test_cyclonedx_missing_and_invalid_justification(load_fixture) -> None:
    document = parse_document(load_fixture("cdx_vex_invalid.json"), "cdx.json")
    result = audit([document], now=NOW)
    assert set(_rule_ids(result)) == {"VEX003", "VEX004"}


def test_csaf_contradiction(load_fixture) -> None:
    document = parse_document(load_fixture("csaf_vex.json"), "csaf.json")
    result = audit([document], now=NOW)
    assert _rule_ids(result) == ["VEX101"]


def test_sbom_coverage_flags_dangling_product(load_fixture) -> None:
    vex = parse_document(load_fixture("openvex_dangling.json"), "dangling.json")
    sbom = parse_sbom(load_fixture("sbom.json"), "sbom.json")
    result = audit([vex], sbom_components=sbom, now=NOW)
    assert _rule_ids(result) == ["VEX302"]
    assert result.findings[0].product == "pkg:pypi/ghost@9.9.9"


def test_sbom_coverage_flags_missing_subcomponent(load_fixture) -> None:
    text = _openvex(
        [
            {
                "vulnerability": "CVE-2024-0001",
                "products": [
                    {
                        "@id": "pkg:pypi/requests@2.31.0",
                        "subcomponents": [{"@id": "pkg:pypi/ghost@9.9.9"}],
                    }
                ],
                "status": "affected",
            }
        ]
    )
    sbom = parse_sbom(load_fixture("sbom.json"), "sbom.json")
    result = _audit_text(text, sbom_components=sbom)
    assert _rule_ids(result) == ["VEX303"]


def test_noncanonical_product_identifier(load_fixture) -> None:
    result = _audit_text(load_fixture("noncanonical.json"))
    assert _rule_ids(result) == ["VEX301"]
    assert result.findings[0].severity == "note"


def test_malformed_product_identifier(load_fixture) -> None:
    result = _audit_text(load_fixture("malformed_product.json"))
    assert _rule_ids(result) == ["VEX005"]


def test_under_investigation_blocks_by_default() -> None:
    text = _openvex(
        [
            {
                "vulnerability": "CVE-2024-0001",
                "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                "status": "under_investigation",
            }
        ]
    )
    assert _rule_ids(_audit_text(text)) == ["VEX006"]
    assert _audit_text(text, allow_under_investigation=True).findings == []


def test_missing_document_metadata() -> None:
    text = _openvex(
        [
            {
                "vulnerability": "CVE-2024-0001",
                "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                "status": "affected",
            }
        ],
        **{"@id": "", "author": "", "timestamp": "", "version": None},
    )
    result = _audit_text(text)
    assert _rule_ids(result) == ["VEX001"]
    evidence = result.findings[0].evidence
    assert set(evidence) == {"@id", "author", "timestamp", "version"}


def test_unknown_status() -> None:
    text = _openvex(
        [
            {
                "vulnerability": "CVE-2024-0001",
                "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                "status": "mystery",
            }
        ]
    )
    assert _rule_ids(_audit_text(text)) == ["VEX002"]


def test_over_broad_negative_verdict() -> None:
    text = _openvex(
        [
            {
                "vulnerability": "CVE-2024-0001",
                "products": [{"@id": "pkg:pypi/a"}],
                "status": "not_affected",
                "justification": "component_not_present",
            }
        ]
    )
    assert _rule_ids(_audit_text(text)) == ["VEX007"]


def test_version_regression(load_fixture) -> None:
    document = parse_document(load_fixture("clean_openvex.json"), "clean.json")
    result = audit([document], baseline_version=2, now=NOW)
    assert _rule_ids(result) == ["VEX203"]


def test_invalid_document_timestamp() -> None:
    text = _openvex(
        [
            {
                "vulnerability": "CVE-2024-0001",
                "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                "status": "affected",
            }
        ],
        timestamp="not-a-date",
    )
    assert _rule_ids(_audit_text(text)) == ["VEX201"]


def test_future_document_timestamp() -> None:
    text = _openvex(
        [
            {
                "vulnerability": "CVE-2024-0001",
                "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                "status": "affected",
            }
        ],
        timestamp="2999-01-01T00:00:00Z",
    )
    assert _rule_ids(_audit_text(text)) == ["VEX202"]


def test_alias_bridging_reveals_contradiction() -> None:
    text = _openvex(
        [
            {
                "vulnerability": {
                    "@id": "GHSA-aaaa-bbbb-cccc",
                    "aliases": ["CVE-2024-1234"],
                },
                "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                "status": "affected",
            },
            {
                "vulnerability": "CVE-2024-1234",
                "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                "status": "not_affected",
                "justification": "component_not_present",
            },
        ]
    )
    assert _rule_ids(_audit_text(text)) == ["VEX101"]


def test_different_versions_are_not_a_contradiction() -> None:
    text = _openvex(
        [
            {
                "vulnerability": "CVE-2024-0001",
                "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                "status": "affected",
            },
            {
                "vulnerability": "CVE-2024-0001",
                "products": [{"@id": "pkg:pypi/a@2.0.0"}],
                "status": "not_affected",
                "justification": "component_not_present",
            },
        ]
    )
    assert _audit_text(text).findings == []


def test_affected_and_fixed_contradiction() -> None:
    text = _openvex(
        [
            {
                "vulnerability": "CVE-2024-0001",
                "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                "status": "affected",
            },
            {
                "vulnerability": "CVE-2024-0001",
                "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                "status": "fixed",
            },
        ]
    )
    assert _rule_ids(_audit_text(text)) == ["VEX102"]


def test_fixed_and_not_affected_inconsistency() -> None:
    text = _openvex(
        [
            {
                "vulnerability": "CVE-2024-0001",
                "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                "status": "fixed",
            },
            {
                "vulnerability": "CVE-2024-0001",
                "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                "status": "not_affected",
                "justification": "component_not_present",
            },
        ]
    )
    assert _rule_ids(_audit_text(text)) == ["VEX103"]


def test_under_investigation_conflict() -> None:
    text = _openvex(
        [
            {
                "vulnerability": "CVE-2024-0001",
                "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                "status": "affected",
            },
            {
                "vulnerability": "CVE-2024-0001",
                "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                "status": "under_investigation",
            },
        ]
    )
    result = _audit_text(text, allow_under_investigation=True)
    assert _rule_ids(result) == ["VEX104"]


def test_divergent_justification() -> None:
    text = _openvex(
        [
            {
                "vulnerability": "CVE-2024-0001",
                "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                "status": "not_affected",
                "justification": "component_not_present",
            },
            {
                "vulnerability": "CVE-2024-0001",
                "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                "status": "not_affected",
                "justification": "vulnerable_code_not_present",
            },
        ]
    )
    assert _rule_ids(_audit_text(text)) == ["VEX105"]


def test_unreadable_document_rule() -> None:
    result = audit([Document(source="bad.json", fmt="unknown", parse_error="boom")], now=NOW)
    assert _rule_ids(result) == ["VEX000"]


def test_results_are_deterministic_and_sorted() -> None:
    document = parse_document(
        _openvex(
            [
                {
                    "vulnerability": "CVE-2024-0001",
                    "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                    "status": "mystery",
                },
                {
                    "vulnerability": "CVE-2024-0002",
                    "products": [{"@id": "pkg:pypi/b@1.0.0"}],
                    "status": "under_investigation",
                },
            ]
        ),
        "inline.json",
    )
    first = audit([document], now=NOW)
    second = audit([document], now=NOW)
    assert first.findings == second.findings
    assert _rule_ids(first) == ["VEX006", "VEX002"]


def test_gate_thresholds(load_fixture) -> None:
    contradiction = parse_document(load_fixture("openvex_contradiction.json"), "v.json")
    failed = audit([contradiction], now=NOW)
    assert failed.gate_failed("error") is True
    assert failed.gate_failed("warning") is True
    assert failed.gate_failed("none") is False
    clean = audit([parse_document(load_fixture("clean_openvex.json"), "c.json")], now=NOW)
    assert clean.gate_failed("warning") is False


def test_rule_catalog_is_complete() -> None:
    assert len(RULES) >= 18
    for rule_id, rule in RULES.items():
        assert rule.rule_id == rule_id
        assert rule.severity in {"error", "warning", "note"}
        assert rule.category
        assert rule.title
        assert rule.description
