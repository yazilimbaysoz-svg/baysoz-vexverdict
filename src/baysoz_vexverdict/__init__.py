"""baysoz-vexverdict: offline cross-format VEX trust and contradiction oracle.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

from .model import AuditResult, Document, Finding, Product, Rule, Statement
from .parsing import ParseError, parse_document, parse_sbom
from .purl import PurlError, canonical_purl, product_component_key, product_from_identifier
from .rules import RULES, audit
from .version import AUTHOR, AUTHOR_EMAIL, PROJECT_URL, __version__, version_string

__all__ = [
    "AUTHOR",
    "AUTHOR_EMAIL",
    "PROJECT_URL",
    "RULES",
    "AuditResult",
    "Document",
    "Finding",
    "ParseError",
    "Product",
    "PurlError",
    "Rule",
    "Statement",
    "__version__",
    "audit",
    "canonical_purl",
    "parse_document",
    "parse_sbom",
    "product_component_key",
    "product_from_identifier",
    "version_string",
]
