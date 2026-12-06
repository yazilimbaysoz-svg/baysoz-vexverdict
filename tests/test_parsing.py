"""Parser tests for OpenVEX, CycloneDX, and CSAF artifacts.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json

import pytest

from baysoz_vexverdict.parsing import ParseError, parse_document, parse_sbom


def _openvex(statements: list[dict]) -> str:
    return json.dumps(
        {
            "@context": "https://openvex.dev/ns/v0.2.0",
            "@id": "https://example.invalid/vex/1",
            "author": "Baysöz Labs <baysozlabs@proton.me>",
            "timestamp": "2025-01-01T00:00:00Z",
            "version": 1,
            "statements": statements,
        }
    )


def _cdx(vulnerabilities: list[dict], components: list[dict] | None = None) -> str:
    return json.dumps(
        {
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": "urn:uuid:00000000-0000-0000-0000-000000000000",
            "version": 1,
            "metadata": {"timestamp": "2025-01-01T00:00:00Z"},
            "components": components or [],
            "vulnerabilities": vulnerabilities,
        }
    )


def _csaf(vulnerability: dict, product_id: str = "CSAFPID-1") -> str:
    return json.dumps(
        {
            "document": {
                "category": "csaf_vex",
                "csaf_version": "2.0",
                "publisher": {"category": "vendor", "name": "Baysöz Labs"},
                "tracking": {
                    "id": "BAYSOZ-1",
                    "version": "1",
                    "current_release_date": "2025-01-01T00:00:00Z",
                },
            },
            "product_tree": {
                "branches": [
                    {
                        "category": "product_name",
                        "name": "widget",
                        "product": {
                            "name": "widget 1.0",
                            "product_id": product_id,
                            "product_identification_helper": {
                                "purl": "pkg:pypi/widget@1.0.0"
                            },
                        },
                    }
                ]
            },
            "vulnerabilities": [vulnerability],
        }
    )


def test_parse_openvex_metadata(load_fixture) -> None:
    document = parse_document(load_fixture("clean_openvex.json"), "clean.json")
    assert document.fmt == "openvex"
    assert document.author == "Baysöz Labs <baysozlabs@proton.me>"
    assert document.version == 1
    assert len(document.statements) == 3
    assert {statement.status for statement in document.statements} == {
        "affected",
        "not_affected",
        "fixed",
    }


def test_parse_openvex_vulnerability_object_aliases() -> None:
    text = _openvex(
        [
            {
                "vulnerability": {
                    "@id": "GHSA-aaaa-bbbb-cccc",
                    "aliases": ["CVE-2024-1234"],
                },
                "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                "status": "affected",
            }
        ]
    )
    document = parse_document(text, "inline.json")
    statement = document.statements[0]
    assert statement.vulnerability == "GHSA-AAAA-BBBB-CCCC"
    assert statement.vuln_ids() == frozenset(
        {"GHSA-AAAA-BBBB-CCCC", "CVE-2024-1234"}
    )


def test_parse_openvex_subcomponents() -> None:
    text = _openvex(
        [
            {
                "vulnerability": "CVE-2024-0001",
                "products": [
                    {
                        "@id": "pkg:pypi/a@1.0.0",
                        "subcomponents": [{"@id": "pkg:pypi/b@2.0.0"}, {"@id": ""}],
                    }
                ],
                "status": "affected",
            }
        ]
    )
    document = parse_document(text, "inline.json")
    subcomponents = document.statements[0].subcomponents
    assert [sub.raw_id for sub in subcomponents] == ["pkg:pypi/b@2.0.0"]


@pytest.mark.parametrize(
    ("state", "expected"),
    [
        ("not_affected", "not_affected"),
        ("false_positive", "not_affected"),
        ("resolved", "fixed"),
        ("resolved_with_pedigree", "fixed"),
        ("exploitable", "affected"),
        ("in_triage", "under_investigation"),
        ("unknown", "unknown"),
        ("nonsense", "unknown"),
    ],
)
def test_cyclonedx_state_mapping(state: str, expected: str) -> None:
    text = _cdx(
        [
            {
                "id": "CVE-2024-0001",
                "affects": [{"ref": "pkg:pypi/a@1.0.0"}],
                "analysis": {"state": state},
            }
        ]
    )
    document = parse_document(text, "inline.json")
    assert document.statements[0].status == expected


def test_cyclonedx_per_version_status_overrides_state() -> None:
    text = _cdx(
        [
            {
                "id": "CVE-2024-0001",
                "affects": [
                    {
                        "ref": "pkg:pypi/a@1.0.0",
                        "versions": [
                            {"version": "1.0.0", "status": "affected"},
                            {"version": "2.0.0", "status": "unaffected"},
                        ],
                    }
                ],
                "analysis": {"state": "not_affected"},
            }
        ]
    )
    document = parse_document(text, "inline.json")
    by_version = {statement.product.version: statement.status for statement in document.statements}
    assert by_version == {"1.0.0": "affected", "2.0.0": "not_affected"}


def test_cyclonedx_nested_components_are_flattened() -> None:
    text = _cdx(
        [
            {
                "id": "CVE-2024-0001",
                "affects": [{"ref": "nested"}],
                "analysis": {"state": "exploitable"},
            }
        ],
        components=[
            {
                "type": "library",
                "bom-ref": "parent",
                "name": "parent",
                "components": [
                    {
                        "type": "library",
                        "bom-ref": "nested",
                        "name": "nested",
                        "version": "9.9.9",
                        "purl": "pkg:pypi/nested@9.9.9",
                    }
                ],
            }
        ],
    )
    document = parse_document(text, "inline.json")
    assert "nested" in document.components
    assert document.components["nested"].purl == "pkg:pypi/nested@9.9.9"


def test_cyclonedx_documented_justification_is_preserved() -> None:
    text = _cdx(
        [
            {
                "id": "CVE-2024-0001",
                "affects": [{"ref": "pkg:pypi/a@1.0.0"}],
                "analysis": {
                    "state": "not_affected",
                    "justification": "code_not_reachable",
                    "detail": "symbol not linked",
                },
            }
        ]
    )
    statement = parse_document(text, "inline.json").statements[0]
    assert statement.justification == "code_not_reachable"
    assert statement.impact_statement == "symbol not linked"


def test_parse_csaf_product_tree_and_flags() -> None:
    text = _csaf(
        {
            "cve": "CVE-2024-5555",
            "product_status": {
                "known_affected": ["CSAFPID-1"],
                "known_not_affected": ["CSAFPID-1"],
                "fixed": ["CSAFPID-1"],
            },
            "flags": [
                {
                    "label": "vulnerable_code_not_in_execute_path",
                    "product_ids": ["CSAFPID-1"],
                }
            ],
        }
    )
    document = parse_document(text, "inline.json")
    assert document.fmt == "csaf"
    assert document.components["CSAFPID-1"].purl == "pkg:pypi/widget@1.0.0"
    statuses = [statement.status for statement in document.statements]
    assert statuses == ["affected", "not_affected", "fixed"]
    assert document.statements[1].justification == "vulnerable_code_not_in_execute_path"


def test_parse_csaf_aliases_only_vulnerability_ids() -> None:
    text = _csaf(
        {
            "cve": "CVE-2024-5555",
            "ids": [
                {"system_name": "Baysöz Labs", "text": "BAYSOZ-2025-1"},
                {"system_name": "GitHub", "text": "GHSA-aaaa-bbbb-cccc"},
            ],
            "product_status": {"known_affected": ["CSAFPID-1"]},
        }
    )
    document = parse_document(text, "inline.json")
    statement = document.statements[0]
    assert statement.vulnerability == "CVE-2024-5555"
    assert statement.aliases == frozenset({"GHSA-AAAA-BBBB-CCCC"})


def test_detect_format_rejects_unknown_document() -> None:
    with pytest.raises(ParseError):
        parse_document(json.dumps({"hello": "world"}), "inline.json")


def test_parse_document_rejects_invalid_json() -> None:
    with pytest.raises(ParseError):
        parse_document("{not json", "inline.json")


def test_parse_sbom_reads_metadata_and_components(load_fixture) -> None:
    components = parse_sbom(load_fixture("sbom.json"), "sbom.json")
    assert "pkg:pypi/requests@2.31.0" in components
    assert "pkg:pypi/demo@1.0.0" in components


def test_parse_sbom_rejects_non_cyclonedx(load_fixture) -> None:
    with pytest.raises(ParseError):
        parse_sbom(load_fixture("clean_openvex.json"), "vex.json")
