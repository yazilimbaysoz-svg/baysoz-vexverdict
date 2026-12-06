"""End-to-end CLI tests including exit codes and machine formats.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from baysoz_vexverdict.cli import main
from baysoz_vexverdict.rules import RULES
from baysoz_vexverdict.version import AUTHOR, AUTHOR_EMAIL

FIXTURES = Path(__file__).parent / "fixtures"


def _path(name: str) -> str:
    return str(FIXTURES / name)


def _under_investigation(tmp_path: Path) -> str:
    payload = {
        "@context": "https://openvex.dev/ns/v0.2.0",
        "@id": "https://example.invalid/vex/ui",
        "author": "Baysöz Labs <baysozlabs@proton.me>",
        "timestamp": "2025-01-01T00:00:00Z",
        "version": 1,
        "statements": [
            {
                "vulnerability": "CVE-2024-0001",
                "products": [{"@id": "pkg:pypi/a@1.0.0"}],
                "status": "under_investigation",
            }
        ],
    }
    target = tmp_path / "ui.json"
    target.write_text(json.dumps(payload), encoding="utf-8")
    return str(target)


def test_version_flag(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--version"])
    assert excinfo.value.code == 0
    output = capsys.readouterr().out
    assert "baysoz-vexverdict 0.1.0" in output
    assert AUTHOR in output
    assert AUTHOR_EMAIL in output


def test_help_has_attribution_and_commands(capsys) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main(["--help"])
    assert excinfo.value.code == 0
    output = capsys.readouterr().out
    assert AUTHOR in output
    assert AUTHOR_EMAIL in output
    assert "audit" in output
    assert "rules" in output
    assert "formats" in output


def test_version_subcommand(capsys) -> None:
    assert main(["version"]) == 0
    assert "baysoz-vexverdict 0.1.0" in capsys.readouterr().out


def test_rules_text(capsys) -> None:
    assert main(["rules"]) == 0
    output = capsys.readouterr().out
    assert "VEX101" in output
    assert AUTHOR in output


def test_rules_json(capsys) -> None:
    assert main(["rules", "--format", "json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload["vendor"] == AUTHOR
    assert payload["contact"] == AUTHOR_EMAIL
    assert len(payload["rules"]) == len(RULES)


def test_formats(capsys) -> None:
    assert main(["formats"]) == 0
    output = capsys.readouterr().out
    assert "OpenVEX" in output
    assert "CycloneDX" in output
    assert "CSAF" in output


def test_audit_clean_passes(capsys) -> None:
    assert main(["audit", _path("clean_openvex.json")]) == 0
    output = capsys.readouterr().out
    assert "No findings." in output
    assert "Gate: PASSED" in output


def test_audit_contradiction_fails(capsys) -> None:
    assert main(["audit", _path("openvex_contradiction.json")]) == 1
    output = capsys.readouterr().out
    assert "VEX101" in output
    assert "Gate: FAILED" in output


def test_audit_fail_on_none(capsys) -> None:
    assert main(["audit", _path("openvex_contradiction.json"), "--fail-on", "none"]) == 0
    assert "Gate: PASSED" in capsys.readouterr().out


def test_audit_json_format(capsys) -> None:
    assert main(["audit", _path("openvex_contradiction.json"), "--format", "json"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["summary"]["errors"] == 1
    assert payload["findings"][0]["ruleId"] == "VEX101"


def test_audit_sarif_format(capsys) -> None:
    assert main(["audit", _path("openvex_contradiction.json"), "--format", "sarif"]) == 1
    payload = json.loads(capsys.readouterr().out)
    assert payload["version"] == "2.1.0"
    assert payload["runs"][0]["results"][0]["ruleId"] == "VEX101"


def test_audit_writes_output_file(tmp_path: Path) -> None:
    target = tmp_path / "report.sarif"
    code = main(
        [
            "audit",
            _path("clean_openvex.json"),
            "--format",
            "sarif",
            "--output",
            str(target),
        ]
    )
    assert code == 0
    payload = json.loads(target.read_text(encoding="utf-8"))
    assert payload["version"] == "2.1.0"


def test_audit_invalid_json_becomes_finding(tmp_path: Path, capsys) -> None:
    target = tmp_path / "bad.json"
    target.write_text("{not json", encoding="utf-8")
    assert main(["audit", str(target)]) == 1
    output = capsys.readouterr().out
    assert "VEX000" in output


def test_audit_missing_file_returns_usage_error(tmp_path: Path, capsys) -> None:
    assert main(["audit", str(tmp_path / "missing.json")]) == 2
    assert "cannot read" in capsys.readouterr().err


def test_audit_sbom_coverage(capsys) -> None:
    code = main(
        [
            "audit",
            _path("openvex_dangling.json"),
            "--sbom",
            _path("sbom.json"),
            "--fail-on",
            "warning",
        ]
    )
    assert code == 1
    assert "VEX302" in capsys.readouterr().out


def test_audit_baseline_version(capsys) -> None:
    code = main(["audit", _path("clean_openvex.json"), "--baseline-version", "5"])
    assert code == 1
    assert "VEX203" in capsys.readouterr().out


def test_audit_allow_under_investigation(tmp_path: Path, capsys) -> None:
    document = _under_investigation(tmp_path)
    assert main(["audit", document]) == 1
    capsys.readouterr()
    assert main(["audit", document, "--allow-under-investigation"]) == 0
    assert "No findings." in capsys.readouterr().out


def test_check_alias(capsys) -> None:
    assert main(["check", _path("clean_openvex.json")]) == 0
    assert "Gate: PASSED" in capsys.readouterr().out


def test_no_command_prints_help(capsys) -> None:
    assert main([]) == 0
    output = capsys.readouterr().out
    assert "usage:" in output
    assert AUTHOR in output
