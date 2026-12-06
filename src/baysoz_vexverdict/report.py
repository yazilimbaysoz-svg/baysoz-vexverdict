"""Text, JSON, and SARIF 2.1.0 renderers for audit results.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from urllib.parse import quote

from .model import AuditResult, Finding
from .rules import RULES
from .version import (
    AUTHOR,
    AUTHOR_EMAIL,
    PROJECT_URL,
    SARIF_SCHEMA,
    TOOL_NAME,
    __version__,
)

_SECURITY_SEVERITY = {"error": "8.0", "warning": "5.0", "note": "2.0"}
_ARTIFACT_SAFE = "/:._-~"


def _uri(source: str) -> str:
    return quote(source.replace("\\", "/"), safe=_ARTIFACT_SAFE)


def _finding_payload(finding: Finding) -> dict[str, object]:
    return {
        "ruleId": finding.rule_id,
        "severity": finding.severity,
        "message": finding.message,
        "source": finding.source,
        "line": finding.line,
        "product": finding.product,
        "vulnerability": finding.vulnerability,
        "evidence": list(finding.evidence),
    }


def _summary(result: AuditResult, fail_on: str) -> dict[str, object]:
    return {
        "documents": result.documents,
        "statements": result.statements,
        "components": result.components,
        "errors": result.count("error"),
        "warnings": result.count("warning"),
        "notes": result.count("note"),
        "gate": {"failOn": fail_on, "passed": not result.gate_failed(fail_on)},
    }


def to_text(result: AuditResult, fail_on: str) -> str:
    """Render a compact human-readable report with attribution."""
    lines = [
        f"{TOOL_NAME} {__version__} - {AUTHOR} <{AUTHOR_EMAIL}>",
        (
            f"Documents: {result.documents} | Statements: {result.statements} | "
            f"Components: {result.components}"
        ),
        "",
    ]
    for finding in result.findings:
        lines.append(
            f"{finding.severity.upper():<7} {finding.rule_id}  "
            f"{finding.source}:{finding.line}  {finding.message}"
        )
        if finding.product:
            lines.append(f"        product: {finding.product}")
        for witness in finding.evidence:
            lines.append(f"        witness: {witness}")
    if not result.findings:
        lines.append("No findings.")
    failed = result.gate_failed(fail_on)
    lines.extend(
        [
            "",
            (
                f"Summary: {result.count('error')} error, "
                f"{result.count('warning')} warning, {result.count('note')} note"
            ),
            f"Gate: {'FAILED' if failed else 'PASSED'} (fail-on={fail_on})",
        ]
    )
    return "\n".join(lines) + "\n"


def to_json(result: AuditResult, fail_on: str) -> str:
    """Render a stable machine-readable report."""
    payload = {
        "tool": {
            "name": TOOL_NAME,
            "version": __version__,
            "vendor": AUTHOR,
            "contact": AUTHOR_EMAIL,
            "homepage": PROJECT_URL,
        },
        "summary": _summary(result, fail_on),
        "findings": [_finding_payload(finding) for finding in result.findings],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def to_sarif(result: AuditResult, fail_on: str) -> str:
    """Render a SARIF 2.1.0 log suitable for GitHub code scanning."""
    rules = [RULES[rule_id] for rule_id in sorted(RULES)]
    rule_index = {rule.rule_id: index for index, rule in enumerate(rules)}
    sarif_rules = [
        {
            "id": rule.rule_id,
            "name": rule.rule_id,
            "shortDescription": {"text": rule.title},
            "fullDescription": {"text": rule.description},
            "helpUri": PROJECT_URL,
            "defaultConfiguration": {"level": rule.severity},
            "properties": {
                "category": rule.category,
                "security-severity": _SECURITY_SEVERITY[rule.severity],
            },
        }
        for rule in rules
    ]
    results = []
    for finding in result.findings:
        results.append(
            {
                "ruleId": finding.rule_id,
                "ruleIndex": rule_index[finding.rule_id],
                "level": finding.severity,
                "message": {"text": finding.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": _uri(finding.source)},
                            "region": {"startLine": max(1, finding.line)},
                        }
                    }
                ],
                "properties": {
                    "product": finding.product,
                    "vulnerability": finding.vulnerability,
                    "evidence": list(finding.evidence),
                },
            }
        )
    payload = {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": __version__,
                        "informationUri": PROJECT_URL,
                        "organization": AUTHOR,
                        "properties": {
                            "vendor": AUTHOR,
                            "contact": AUTHOR_EMAIL,
                        },
                        "rules": sarif_rules,
                    }
                },
                "automationDetails": {"id": f"{TOOL_NAME}/audit"},
                "invocations": [{"executionSuccessful": True}],
                "results": results,
                "properties": {"summary": _summary(result, fail_on)},
            }
        ],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False) + "\n"


def render(result: AuditResult, output_format: str, fail_on: str) -> str:
    if output_format == "json":
        return to_json(result, fail_on)
    if output_format == "sarif":
        return to_sarif(result, fail_on)
    return to_text(result, fail_on)
