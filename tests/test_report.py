"""Renderer tests for text, JSON, and SARIF output.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json

from baysoz_vexverdict.model import Document
from baysoz_vexverdict.parsing import parse_document
from baysoz_vexverdict.report import render, to_json, to_sarif, to_text
from baysoz_vexverdict.rules import RULES, audit
from baysoz_vexverdict.version import AUTHOR, AUTHOR_EMAIL


def _result(load_fixture):
    document = parse_document(load_fixture("openvex_contradiction.json"), "vex.json")
    return audit([document])


def _clean(load_fixture):
    document = parse_document(load_fixture("clean_openvex.json"), "clean.json")
    return audit([document])


def test_text_report_has_attribution_and_witness(load_fixture) -> None:
    text = to_text(_result(load_fixture), "error")
    assert AUTHOR in text
    assert AUTHOR_EMAIL in text
    assert "VEX101" in text
    assert "witness:" in text
    assert "Gate: FAILED" in text


def test_text_report_clean(load_fixture) -> None:
    text = to_text(_clean(load_fixture), "error")
    assert "No findings." in text
    assert "Gate: PASSED" in text


def test_json_report(load_fixture) -> None:
    payload = json.loads(to_json(_result(load_fixture), "error"))
    assert payload["tool"]["name"] == "baysoz-vexverdict"
    assert payload["tool"]["vendor"] == AUTHOR
    assert payload["tool"]["contact"] == AUTHOR_EMAIL
    assert payload["summary"]["errors"] == 1
    assert payload["summary"]["gate"]["passed"] is False
    assert payload["findings"][0]["ruleId"] == "VEX101"
    assert isinstance(payload["findings"][0]["evidence"], list)


def test_sarif_report_is_consistent(load_fixture) -> None:
    payload = json.loads(to_sarif(_result(load_fixture), "error"))
    assert payload["version"] == "2.1.0"
    run = payload["runs"][0]
    assert run["tool"]["driver"]["name"] == "baysoz-vexverdict"
    assert run["tool"]["driver"]["organization"] == AUTHOR
    assert run["tool"]["driver"]["properties"]["contact"] == AUTHOR_EMAIL
    assert len(run["tool"]["driver"]["rules"]) == len(RULES)
    result = run["results"][0]
    assert result["ruleId"] == "VEX101"
    assert result["level"] == "error"
    index = result["ruleIndex"]
    assert run["tool"]["driver"]["rules"][index]["id"] == "VEX101"
    assert result["locations"][0]["physicalLocation"]["region"]["startLine"] >= 1


def test_sarif_marks_unreadable_document() -> None:
    result = audit([Document(source="bad file.json", fmt="unknown", parse_error="boom")])
    payload = json.loads(to_sarif(result, "error"))
    location = payload["runs"][0]["results"][0]["locations"][0]["physicalLocation"]
    assert location["artifactLocation"]["uri"] == "bad%20file.json"


def test_render_dispatch(load_fixture) -> None:
    result = _clean(load_fixture)
    assert json.loads(render(result, "json", "error"))["tool"]["name"]
    assert json.loads(render(result, "sarif", "error"))["version"] == "2.1.0"
    assert "Gate:" in render(result, "text", "error")


def test_render_is_deterministic(load_fixture) -> None:
    result = _result(load_fixture)
    assert to_json(result, "error") == to_json(result, "error")
    assert to_sarif(result, "error") == to_sarif(result, "error")
