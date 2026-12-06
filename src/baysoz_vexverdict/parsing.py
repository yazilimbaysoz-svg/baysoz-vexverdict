"""Parsers for OpenVEX 0.2, CycloneDX VEX 1.5/1.6, and CSAF 2.0 VEX.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import json
from dataclasses import replace
from typing import Any

from .model import Document, Product, Statement
from .purl import PurlError, canonical_purl, product_from_identifier

MAX_BYTES = 64 * 1024 * 1024

OPENVEX_JUSTIFICATIONS = frozenset(
    {
        "component_not_present",
        "vulnerable_code_not_present",
        "vulnerable_code_not_in_execute_path",
        "vulnerable_code_cannot_be_controlled_by_adversary",
        "inline_mitigations_already_exist",
    }
)

CYCLONEDX_JUSTIFICATIONS = frozenset(
    {
        "code_not_present",
        "code_not_reachable",
        "requires_configuration",
        "requires_dependency",
        "requires_environment",
        "protected_by_compiler",
        "protected_at_runtime",
        "protected_at_perimeter",
        "protected_by_mitigating_control",
    }
)

KNOWN_JUSTIFICATIONS = OPENVEX_JUSTIFICATIONS | CYCLONEDX_JUSTIFICATIONS

_CDX_STATE = {
    "not_affected": "not_affected",
    "false_positive": "not_affected",
    "resolved": "fixed",
    "resolved_with_pedigree": "fixed",
    "exploitable": "affected",
    "in_triage": "under_investigation",
    "unknown": "unknown",
}

_CDX_VERSION_STATUS = {
    "affected": "affected",
    "unaffected": "not_affected",
    "unknown": "unknown",
}

_CSAF_STATUS = {
    "known_affected": "affected",
    "known_not_affected": "not_affected",
    "fixed": "fixed",
    "under_investigation": "under_investigation",
}


class ParseError(ValueError):
    """Raised when an input artifact cannot be parsed."""


def find_line(
    text: str,
    needle: str,
    default: int = 1,
    occurrence: int = 1,
) -> int:
    """Return the 1-based line of the Nth ``needle`` occurrence."""
    if not needle:
        return default
    start = 0
    index = -1
    for _ in range(max(1, occurrence)):
        index = text.find(needle, start)
        if index < 0:
            return default
        start = index + len(needle)
    return text.count("\n", 0, index) + 1


def _as_str(value: Any) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    if isinstance(value, list):
        return value
    return [value]


def _vuln_id(value: Any) -> str:
    return _as_str(value).upper()


def _collect_text(items: Any) -> str | None:
    for item in _as_list(items):
        if isinstance(item, dict):
            text = item.get("text") or item.get("details") or item.get("summary")
            if text:
                return _as_str(text)
        elif isinstance(item, str) and item.strip():
            return item.strip()
    return None


def detect_format(data: Any) -> str:
    """Detect which supported dialect a JSON document uses."""
    if not isinstance(data, dict):
        raise ParseError("top-level JSON value must be an object")
    if data.get("bomFormat") == "CycloneDX":
        return "cyclonedx"
    document = data.get("document")
    if isinstance(document, dict) and (
        "csaf_version" in document or "tracking" in document or "category" in document
    ):
        return "csaf"
    if isinstance(data.get("statements"), list):
        return "openvex"
    context = data.get("@context")
    if isinstance(context, str) and "openvex" in context.lower():
        return "openvex"
    raise ParseError("unrecognized document dialect (expected OpenVEX, CycloneDX, or CSAF)")


def _parse_openvex(data: dict[str, Any], source: str, text: str) -> Document:
    document_id = _as_str(data.get("@id") or data.get("id")) or source
    author = _as_str(data.get("author")) or None
    timestamp = _as_str(data.get("timestamp")) or None
    version = data.get("version")
    statements: list[Statement] = []
    counters: dict[str, int] = {}

    def next_line(needle: str) -> int:
        key = needle or ""
        counters[key] = counters.get(key, 0) + 1
        return find_line(text, key, occurrence=counters[key])

    for raw_statement in _as_list(data.get("statements")):
        if not isinstance(raw_statement, dict):
            continue
        vuln = raw_statement.get("vulnerability")
        aliases: set[str] = set()
        if isinstance(vuln, dict):
            vulnerability = _vuln_id(vuln.get("@id") or vuln.get("name"))
            for alias in _as_list(vuln.get("aliases")):
                alias_id = _vuln_id(alias)
                if alias_id:
                    aliases.add(alias_id)
        else:
            vulnerability = _vuln_id(vuln)
        status = _as_str(raw_statement.get("status")) or "unknown"
        justification = _as_str(raw_statement.get("justification")) or None
        impact = _as_str(raw_statement.get("impact_statement")) or None
        statement_ts = _as_str(raw_statement.get("timestamp")) or timestamp
        for raw_product in _as_list(raw_statement.get("products")):
            if isinstance(raw_product, str):
                product = product_from_identifier(raw_product, source)
                subcomponents: tuple[Product, ...] = ()
                line = next_line(raw_product or vulnerability)
            elif isinstance(raw_product, dict):
                identifier = raw_product.get("@id") or raw_product.get("purl")
                if not identifier and isinstance(raw_product.get("identifiers"), dict):
                    identifiers = raw_product["identifiers"]
                    identifier = (
                        identifiers.get("purl")
                        or identifiers.get("cpe23")
                        or identifiers.get("cpe")
                    )
                raw_id = _as_str(identifier)
                product = product_from_identifier(raw_id, source)
                subcomponents = tuple(
                    product_from_identifier(
                        _as_str(
                            sub.get("@id") or sub.get("purl")
                            if isinstance(sub, dict)
                            else sub
                        ),
                        source,
                    )
                    for sub in _as_list(raw_product.get("subcomponents"))
                )
                subcomponents = tuple(sub for sub in subcomponents if sub.raw_id)
                line = next_line(raw_id or vulnerability)
            else:
                continue
            statements.append(
                Statement(
                    source=source,
                    fmt="openvex",
                    document_id=document_id,
                    vulnerability=vulnerability,
                    aliases=frozenset(aliases),
                    product=product,
                    status=status,
                    justification=justification,
                    impact_statement=impact,
                    timestamp=statement_ts,
                    raw_status=status,
                    subcomponents=subcomponents,
                    line=line,
                )
            )
    return Document(
        source=source,
        fmt="openvex",
        document_id=document_id,
        author=author,
        timestamp=timestamp,
        version=version,
        statements=statements,
        raw_text=text,
        is_vex=True,
    )


def _flatten_components(
    components: Any,
    output: dict[str, Product],
    source: str,
) -> None:
    for component in _as_list(components):
        if not isinstance(component, dict):
            continue
        reference = _as_str(
            component.get("bom-ref") or component.get("purl") or component.get("name")
        )
        purl_raw = _as_str(component.get("purl"))
        product = product_from_identifier(purl_raw or reference, source)
        if product.name is None and component.get("name"):
            product = replace(product, name=_as_str(component.get("name")))
        if product.version is None and component.get("version"):
            product = replace(product, version=_as_str(component.get("version")))
        if reference:
            output[reference] = product
        if purl_raw:
            try:
                output[canonical_purl(purl_raw)] = product
            except PurlError:
                pass
        _flatten_components(component.get("components"), output, source)


def _parse_cyclonedx(data: dict[str, Any], source: str, text: str) -> Document:
    metadata = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    components: dict[str, Product] = {}
    if isinstance(metadata.get("component"), dict):
        _flatten_components([metadata["component"]], components, source)
    _flatten_components(data.get("components"), components, source)
    vulnerabilities = _as_list(data.get("vulnerabilities"))
    is_vex = bool(vulnerabilities)
    document_id = _as_str(data.get("serialNumber") or metadata.get("bom-ref")) or source
    timestamp = _as_str(metadata.get("timestamp")) or None
    statements: list[Statement] = []
    for vulnerability in vulnerabilities:
        if not isinstance(vulnerability, dict):
            continue
        vuln_id = _vuln_id(vulnerability.get("id"))
        aliases: set[str] = set()
        for reference in _as_list(vulnerability.get("references")):
            if isinstance(reference, dict):
                alias = _vuln_id(reference.get("id"))
                if alias:
                    aliases.add(alias)
        analysis = (
            vulnerability.get("analysis") if isinstance(vulnerability.get("analysis"), dict) else {}
        )
        state = _as_str(analysis.get("state"))
        justification = _as_str(analysis.get("justification")) or None
        detail = _as_str(analysis.get("detail")) or None
        analysis_ts = _as_str(analysis.get("lastUpdated")) or timestamp
        affects = _as_list(vulnerability.get("affects"))
        for affect in affects:
            if not isinstance(affect, dict):
                continue
            reference = _as_str(affect.get("ref"))
            product = components.get(reference) or product_from_identifier(reference, source)
            versions = _as_list(affect.get("versions"))
            if not versions:
                statements.append(
                    Statement(
                        source=source,
                        fmt="cyclonedx",
                        document_id=document_id,
                        vulnerability=vuln_id,
                        aliases=frozenset(aliases),
                        product=product,
                        status=_CDX_STATE.get(state, "unknown"),
                        justification=justification,
                        impact_statement=detail,
                        timestamp=analysis_ts or None,
                        raw_status=state,
                        line=find_line(text, vuln_id or reference),
                    )
                )
                continue
            for version_entry in versions:
                if not isinstance(version_entry, dict):
                    continue
                version_status = _as_str(version_entry.get("status"))
                status = _CDX_VERSION_STATUS.get(
                    version_status, _CDX_STATE.get(state, "unknown")
                )
                version_value = _as_str(version_entry.get("version") or version_entry.get("range"))
                scoped = (
                    replace(product, version=version_value)
                    if version_value
                    else product
                )
                statements.append(
                    Statement(
                        source=source,
                        fmt="cyclonedx",
                        document_id=document_id,
                        vulnerability=vuln_id,
                        aliases=frozenset(aliases),
                        product=scoped,
                        status=status,
                        justification=justification,
                        impact_statement=detail,
                        timestamp=analysis_ts or None,
                        raw_status=state or version_status,
                        line=find_line(text, vuln_id or reference),
                    )
                )
    return Document(
        source=source,
        fmt="cyclonedx",
        document_id=document_id,
        author=_as_str((metadata.get("supplier") or {}).get("name")) or None,
        timestamp=timestamp,
        version=data.get("version"),
        statements=statements,
        components=components,
        raw_text=text,
        is_vex=is_vex,
    )


def _walk_csaf_branches(
    branches: Any,
    output: dict[str, Product],
    source: str,
) -> None:
    for branch in _as_list(branches):
        if not isinstance(branch, dict):
            continue
        product = branch.get("product")
        if isinstance(product, dict):
            product_id = _as_str(product.get("product_id"))
            helper = (
                product.get("product_identification_helper")
                if isinstance(product.get("product_identification_helper"), dict)
                else {}
            )
            identifier = (
                _as_str(helper.get("purl") or helper.get("cpe"))
                or _as_str(product.get("name"))
                or product_id
            )
            if product_id:
                output[product_id] = product_from_identifier(identifier, source)
        _walk_csaf_branches(branch.get("branches"), output, source)


def _parse_csaf(data: dict[str, Any], source: str, text: str) -> Document:
    document = data.get("document") if isinstance(data.get("document"), dict) else {}
    tracking = document.get("tracking") if isinstance(document.get("tracking"), dict) else {}
    publisher = document.get("publisher") if isinstance(document.get("publisher"), dict) else {}
    document_id = _as_str(tracking.get("id")) or source
    timestamp = _as_str(tracking.get("current_release_date")) or None
    version = tracking.get("version")
    product_tree = data.get("product_tree") if isinstance(data.get("product_tree"), dict) else {}
    components: dict[str, Product] = {}
    _walk_csaf_branches(product_tree.get("branches"), components, source)
    for full_name in _as_list(product_tree.get("full_product_names")):
        if not isinstance(full_name, dict):
            continue
        product_id = _as_str(full_name.get("product_id"))
        helper = (
            full_name.get("product_identification_helper")
            if isinstance(full_name.get("product_identification_helper"), dict)
            else {}
        )
        identifier = (
            _as_str(helper.get("purl") or helper.get("cpe"))
            or _as_str(full_name.get("name"))
            or product_id
        )
        if product_id:
            components[product_id] = product_from_identifier(identifier, source)
    vulnerabilities = _as_list(data.get("vulnerabilities"))
    statements: list[Statement] = []
    for vulnerability in vulnerabilities:
        if not isinstance(vulnerability, dict):
            continue
        vulnerability_id = _vuln_id(vulnerability.get("cve"))
        aliases: set[str] = set()
        for identifier in _as_list(vulnerability.get("ids")):
            if isinstance(identifier, dict):
                alias = _vuln_id(identifier.get("text"))
                if not vulnerability_id and alias:
                    vulnerability_id = alias
                elif alias.startswith(
                    ("CVE-", "GHSA-", "OSV-", "PYSEC-", "RUSTSEC-", "GO-", "BDU:")
                ):
                    aliases.add(alias)
        flags: dict[str, list[str]] = {}
        for flag in _as_list(vulnerability.get("flags")):
            if not isinstance(flag, dict):
                continue
            label = _as_str(flag.get("label"))
            for product_id in _as_list(flag.get("product_ids")):
                key = _as_str(product_id)
                if key and label:
                    flags.setdefault(key, []).append(label)
        impact = _collect_text(vulnerability.get("notes")) or _collect_text(
            vulnerability.get("threats")
        )
        product_status = (
            vulnerability.get("product_status")
            if isinstance(vulnerability.get("product_status"), dict)
            else {}
        )
        for csaf_key, status in _CSAF_STATUS.items():
            for product_id in _as_list(product_status.get(csaf_key)):
                key = _as_str(product_id)
                if not key:
                    continue
                product = components.get(key) or Product(raw_id=key, source=source)
                labels = flags.get(key, [])
                statements.append(
                    Statement(
                        source=source,
                        fmt="csaf",
                        document_id=document_id,
                        vulnerability=vulnerability_id,
                        aliases=frozenset(aliases),
                        product=product,
                        status=status,
                        justification=(
                            labels[0] if labels and status == "not_affected" else None
                        ),
                        impact_statement=impact,
                        timestamp=timestamp,
                        raw_status=csaf_key,
                        line=find_line(text, vulnerability_id or key),
                    )
                )
    return Document(
        source=source,
        fmt="csaf",
        document_id=document_id,
        author=_as_str(publisher.get("name")) or None,
        timestamp=timestamp,
        version=version,
        statements=statements,
        components=components,
        raw_text=text,
        is_vex=True,
    )


def parse_document(text: str, source: str) -> Document:
    """Parse any supported artifact. Raises ParseError on unusable input."""
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ParseError(f"input exceeds {MAX_BYTES} bytes")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError(f"invalid JSON at line {exc.lineno}: {exc.msg}") from exc
    fmt = detect_format(data)
    if fmt == "openvex":
        return _parse_openvex(data, source, text)
    if fmt == "cyclonedx":
        return _parse_cyclonedx(data, source, text)
    if fmt == "csaf":
        return _parse_csaf(data, source, text)
    raise ParseError(f"unsupported dialect: {fmt}")


def parse_sbom(text: str, source: str) -> dict[str, Product]:
    """Parse a CycloneDX SBOM into a component inventory."""
    if len(text.encode("utf-8")) > MAX_BYTES:
        raise ParseError(f"input exceeds {MAX_BYTES} bytes")
    try:
        data = json.loads(text)
    except json.JSONDecodeError as exc:
        raise ParseError(f"invalid JSON at line {exc.lineno}: {exc.msg}") from exc
    if not isinstance(data, dict) or data.get("bomFormat") != "CycloneDX":
        raise ParseError("SBOM must be a CycloneDX document")
    metadata = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    components: dict[str, Product] = {}
    if isinstance(metadata.get("component"), dict):
        _flatten_components([metadata["component"]], components, source)
    _flatten_components(data.get("components"), components, source)
    return components
