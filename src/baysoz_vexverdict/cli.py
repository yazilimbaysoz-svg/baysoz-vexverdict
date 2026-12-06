"""Command-line interface for baysoz-vexverdict.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .model import Document
from .parsing import ParseError, parse_document, parse_sbom
from .report import render, to_text
from .rules import RULES, audit
from .version import AUTHOR, AUTHOR_EMAIL, PROJECT_URL, TOOL_NAME, version_string

_EPILOG = (
    f"{AUTHOR} <{AUTHOR_EMAIL}>\n"
    f"Project: {PROJECT_URL}\n"
    "Licensed under the MIT License."
)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=TOOL_NAME,
        description=(
            "Offline cross-format VEX trust and contradiction oracle. "
            f"Maintained by {AUTHOR} <{AUTHOR_EMAIL}>."
        ),
        epilog=_EPILOG,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument("--version", action="version", version=version_string())
    subparsers = parser.add_subparsers(dest="command", metavar="COMMAND")

    audit_parser = subparsers.add_parser(
        "audit",
        aliases=["check"],
        help="Audit VEX documents and emit text, JSON, or SARIF.",
        description=(
            "Audit OpenVEX, CycloneDX VEX, and CSAF 2.0 documents for conformance, "
            "identity, and exploitability contradictions."
        ),
    )
    audit_parser.add_argument("documents", nargs="+", metavar="DOCUMENT")
    audit_parser.add_argument(
        "--sbom",
        action="append",
        default=[],
        metavar="PATH",
        help="CycloneDX SBOM used to verify VEX product coverage (repeatable).",
    )
    audit_parser.add_argument(
        "--format",
        choices=["text", "json", "sarif"],
        default="text",
        help="Output format (default: text).",
    )
    audit_parser.add_argument("--output", metavar="PATH", help="Write the report to a file.")
    audit_parser.add_argument(
        "--fail-on",
        choices=["none", "note", "warning", "error"],
        default="error",
        help="Lowest severity that fails the gate (default: error).",
    )
    audit_parser.add_argument(
        "--baseline-version",
        type=int,
        metavar="N",
        help="Fail when a document version is older than N.",
    )
    audit_parser.add_argument(
        "--allow-under-investigation",
        action="store_true",
        help="Do not raise VEX006 for unresolved under_investigation claims.",
    )

    rules_parser = subparsers.add_parser(
        "rules",
        help="List the rule catalog.",
        description="List every rule with its identifier, severity, and category.",
    )
    rules_parser.add_argument("--format", choices=["text", "json"], default="text")

    subparsers.add_parser(
        "formats",
        help="List supported VEX dialects.",
        description="List the VEX dialects and SBOM formats understood by this build.",
    )
    subparsers.add_parser(
        "version",
        help="Print version and attribution.",
        description="Print version and Baysöz Labs attribution.",
    )
    return parser


def _read(path: str) -> str:
    data = Path(path).read_bytes()
    return data.decode("utf-8")


def _load_documents(paths: list[str]) -> list[Document] | int:
    documents: list[Document] = []
    for path in paths:
        try:
            text = _read(path)
        except OSError as exc:
            print(f"{TOOL_NAME}: cannot read {path}: {exc}", file=sys.stderr)
            return 2
        except UnicodeDecodeError as exc:
            print(f"{TOOL_NAME}: {path} is not UTF-8: {exc}", file=sys.stderr)
            return 2
        try:
            documents.append(parse_document(text, path))
        except ParseError as exc:
            documents.append(Document(source=path, fmt="unknown", parse_error=str(exc)))
    return documents


def _load_sboms(paths: list[str]) -> dict | int:
    merged: dict = {}
    for path in paths:
        try:
            text = _read(path)
            merged.update(parse_sbom(text, path))
        except (OSError, UnicodeDecodeError, ParseError) as exc:
            print(f"{TOOL_NAME}: invalid SBOM {path}: {exc}", file=sys.stderr)
            return 2
    return merged


def _run_audit(args: argparse.Namespace) -> int:
    documents = _load_documents(args.documents)
    if isinstance(documents, int):
        return documents
    sbom_components = None
    if args.sbom:
        loaded = _load_sboms(args.sbom)
        if isinstance(loaded, int):
            return loaded
        sbom_components = loaded
    result = audit(
        documents,
        sbom_components=sbom_components,
        baseline_version=args.baseline_version,
        allow_under_investigation=args.allow_under_investigation,
    )
    output = render(result, args.format, args.fail_on)
    if args.output:
        try:
            Path(args.output).write_text(output, encoding="utf-8")
        except OSError as exc:
            print(f"{TOOL_NAME}: cannot write {args.output}: {exc}", file=sys.stderr)
            return 2
    else:
        sys.stdout.write(output)
    return 1 if result.gate_failed(args.fail_on) else 0


def _run_rules(output_format: str) -> int:
    ordered = [RULES[rule_id] for rule_id in sorted(RULES)]
    if output_format == "json":
        payload = {
            "tool": TOOL_NAME,
            "vendor": AUTHOR,
            "contact": AUTHOR_EMAIL,
            "rules": [
                {
                    "id": rule.rule_id,
                    "title": rule.title,
                    "severity": rule.severity,
                    "category": rule.category,
                    "description": rule.description,
                }
                for rule in ordered
            ],
        }
        sys.stdout.write(json.dumps(payload, indent=2, ensure_ascii=False) + "\n")
        return 0
    lines = [f"{TOOL_NAME} - {AUTHOR} <{AUTHOR_EMAIL}>", ""]
    for rule in ordered:
        lines.append(
            f"{rule.rule_id}  {rule.severity.upper():<7} {rule.category:<14} {rule.title}"
        )
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def _run_formats() -> int:
    lines = [
        f"{TOOL_NAME} - {AUTHOR} <{AUTHOR_EMAIL}>",
        "",
        "VEX dialects:",
        "  OpenVEX 0.2.x        JSON-LD statements",
        "  CycloneDX 1.5/1.6    vulnerabilities[].analysis/affects",
        "  CSAF 2.0             document.category=csaf_vex product_status",
        "",
        "SBOM inventory:",
        "  CycloneDX 1.5/1.6    components[] with purl identity",
    ]
    sys.stdout.write("\n".join(lines) + "\n")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command is None:
        parser.print_help()
        return 0
    if args.command == "audit" or args.command == "check":
        return _run_audit(args)
    if args.command == "rules":
        return _run_rules(args.format)
    if args.command == "formats":
        return _run_formats()
    if args.command == "version":
        print(version_string())
        return 0
    parser.print_help()
    return 0


__all__ = ["build_parser", "main", "to_text"]
