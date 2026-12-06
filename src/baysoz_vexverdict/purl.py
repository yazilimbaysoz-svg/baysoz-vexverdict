"""Package the Implementation of Package URL (purl) parsing and product identity.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import quote, unquote

from .model import Product

_SAFE_SEGMENT = "-._~"


class PurlError(ValueError):
    """Raised when a Package URL cannot be parsed."""


@dataclass(frozen=True)
class Purl:
    type: str
    namespace: str
    name: str
    version: str | None
    qualifiers: tuple[tuple[str, str], ...]
    subpath: str | None


def _decode(value: str) -> str:
    return unquote(value)


def _encode_segment(value: str) -> str:
    return quote(value, safe=_SAFE_SEGMENT)


def _encode_path(value: str) -> str:
    return "/".join(_encode_segment(part) for part in value.split("/"))


def parse_purl(raw: str) -> Purl:
    """Parse a purl into its canonical components.

    Only the structural rules needed for identity comparison are enforced.
    Baysöz Labs <baysozlabs@proton.me>
    """
    text = raw.strip()
    if not text.lower().startswith("pkg:"):
        raise PurlError("missing pkg: scheme")
    body = text[4:]
    if not body:
        raise PurlError("empty purl")
    subpath: str | None = None
    if "#" in body:
        body, subpath = body.split("#", 1)
        subpath = _decode(subpath) or None
    qualifiers: list[tuple[str, str]] = []
    if "?" in body:
        body, query = body.split("?", 1)
        for pair in query.split("&"):
            if not pair:
                continue
            key, sep, value = pair.partition("=")
            if not sep or not key:
                raise PurlError("malformed qualifier")
            qualifiers.append((_decode(key).lower(), _decode(value)))
    version: str | None = None
    if "@" in body:
        body, version = body.rsplit("@", 1)
        version = _decode(version)
        if not version:
            raise PurlError("empty version")
    parts = body.split("/")
    if len(parts) < 2:
        raise PurlError("purl requires a type and a name")
    ptype = _decode(parts[0]).lower()
    if not ptype:
        raise PurlError("empty type")
    name = _decode(parts[-1])
    if not name:
        raise PurlError("empty name")
    namespace = "/".join(_decode(part) for part in parts[1:-1])
    return Purl(
        type=ptype,
        namespace=namespace,
        name=name,
        version=version,
        qualifiers=tuple(sorted(qualifiers)),
        subpath=subpath,
    )


def canonical_purl(raw: str) -> str:
    """Return the canonical purl string used for identity comparisons."""
    parsed = parse_purl(raw)
    output = f"pkg:{parsed.type}/"
    if parsed.namespace:
        output += _encode_path(parsed.namespace) + "/"
    output += _encode_segment(parsed.name)
    if parsed.version is not None:
        output += "@" + _encode_segment(parsed.version)
    if parsed.qualifiers:
        rendered = "&".join(
            f"{_encode_segment(key)}={_encode_segment(value)}"
            for key, value in parsed.qualifiers
        )
        output += "?" + rendered
    if parsed.subpath is not None:
        output += "#" + _encode_path(parsed.subpath)
    return output


def component_key(canonical: str) -> tuple[str, str, str]:
    """Return the version-independent identity tuple of a canonical purl."""
    parsed = parse_purl(canonical)
    return parsed.type, parsed.namespace, parsed.name


def normalize_version(version: str | None) -> str | None:
    """Normalize a version for comparison without inventing semantics."""
    if version is None:
        return None
    text = version.strip()
    if not text:
        return None
    if len(text) > 1 and text[0] in ("v", "V") and text[1].isdigit():
        return text[1:]
    return text


def _split_cpe(raw: str) -> list[str]:
    parts: list[str] = []
    buffer: list[str] = []
    escaped = False
    for char in raw:
        if escaped:
            buffer.append(char)
            escaped = False
        elif char == "\\":
            escaped = True
        elif char == ":":
            parts.append("".join(buffer))
            buffer = []
        else:
            buffer.append(char)
    parts.append("".join(buffer))
    return parts


def parse_cpe23(raw: str) -> tuple[str, str, str | None] | None:
    """Extract vendor, product, and version from a CPE 2.3 binding."""
    text = raw.strip()
    if not text.lower().startswith("cpe:2.3:"):
        return None
    parts = _split_cpe(text)
    if len(parts) < 6:
        return None
    vendor = parts[3]
    product = parts[4]
    version = parts[5]
    if version in ("", "*", "-"):
        version = None
    return vendor, product, version


def product_from_identifier(raw: str, source: str = "") -> Product:
    """Build a Product from any identifier a VEX dialect may supply."""
    identifier = (raw or "").strip()
    purl: str | None = None
    cpe: str | None = None
    name: str | None = None
    version: str | None = None
    lowered = identifier.lower()
    if lowered.startswith("pkg:"):
        try:
            purl = canonical_purl(identifier)
            parsed = parse_purl(purl)
            name = parsed.name
            version = parsed.version
        except PurlError:
            purl = None
    elif lowered.startswith("cpe:2.3:"):
        parsed_cpe = parse_cpe23(identifier)
        if parsed_cpe is not None:
            cpe = identifier
            name = parsed_cpe[1]
            version = parsed_cpe[2]
    return Product(
        raw_id=identifier,
        purl=purl,
        cpe=cpe,
        name=name,
        version=version,
        source=source,
    )


def product_component_key(product: Product) -> tuple[str, ...]:
    """Return a format-agnostic component key for contradiction matching."""
    if product.purl:
        try:
            ptype, namespace, name = component_key(product.purl)
            return ("purl", ptype, namespace, name)
        except PurlError:
            pass
    if product.cpe:
        parsed = parse_cpe23(product.cpe)
        if parsed is not None:
            return ("cpe", parsed[0].lower(), parsed[1].lower())
    return ("raw", product.raw_id.strip().lower())


def product_identity(product: Product) -> str:
    """Return a stable human-readable identity for deduplication and counts."""
    if product.purl:
        return product.purl
    if product.cpe:
        return product.cpe
    return product.raw_id.strip().lower()


def normalization_reasons(raw: str) -> list[str]:
    """List reasons why a purl is not canonical, for VEX301 witnesses."""
    text = raw.strip()
    reasons: list[str] = []
    if text != raw:
        reasons.append("surrounding whitespace")
    if not text.lower().startswith("pkg:"):
        return reasons
    body = text[4:]
    head = body.split("/", 1)[0]
    if head != head.lower():
        reasons.append("type must be lowercase")
    if "%" in body:
        reasons.append("percent-encoded characters")
    if "?" in body:
        query = body.split("?", 1)[1].split("#", 1)[0]
        pairs = [pair for pair in query.split("&") if pair]
        keys = [pair.split("=", 1)[0].lower() for pair in pairs]
        if keys != sorted(keys):
            reasons.append("qualifiers must be sorted")
        if any(key != key.lower() for key in keys):
            reasons.append("qualifier keys must be lowercase")
    try:
        parsed = parse_purl(text)
    except PurlError:
        return reasons
    if parsed.version is not None:
        normalized = normalize_version(parsed.version)
        if normalized != parsed.version:
            reasons.append("leading v in version")
    return reasons
