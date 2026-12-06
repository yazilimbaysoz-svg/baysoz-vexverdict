"""Tests for purl canonicalization and product identity.

Baysöz Labs <baysozlabs@proton.me>
"""

from __future__ import annotations

import pytest

from baysoz_vexverdict.purl import (
    PurlError,
    canonical_purl,
    component_key,
    normalization_reasons,
    normalize_version,
    parse_cpe23,
    parse_purl,
    product_component_key,
    product_from_identifier,
    product_identity,
)


def test_purl_lowercases_type_and_sorts_qualifiers() -> None:
    canonical = canonical_purl("pkg:PyPI/Django@4.2?os=linux&arch=any")
    assert canonical == "pkg:pypi/Django@4.2?arch=any&os=linux"


def test_purl_decodes_and_reencodes_safely() -> None:
    assert canonical_purl("pkg:pypi/foo%2Dbar@1.0.0") == "pkg:pypi/foo-bar@1.0.0"


def test_purl_preserves_namespace_and_subpath() -> None:
    parsed = parse_purl("pkg:golang/github.com/acme/tool@v1.2.3#cmd/tool")
    assert parsed.type == "golang"
    assert parsed.namespace == "github.com/acme"
    assert parsed.name == "tool"
    assert parsed.version == "v1.2.3"
    assert parsed.subpath == "cmd/tool"


def test_purl_rejects_missing_name() -> None:
    with pytest.raises(PurlError):
        parse_purl("pkg:pypi")


def test_purl_rejects_missing_scheme() -> None:
    with pytest.raises(PurlError):
        parse_purl("pypi/django@4.2")


def test_component_key_is_version_independent() -> None:
    assert component_key(canonical_purl("pkg:pypi/a@1")) == component_key(
        canonical_purl("pkg:pypi/a@2")
    )


def test_normalize_version_strips_leading_v() -> None:
    assert normalize_version("v1.2.3") == "1.2.3"
    assert normalize_version("V2") == "2"
    assert normalize_version("1.2.3") == "1.2.3"
    assert normalize_version(None) is None


def test_parse_cpe23() -> None:
    parsed = parse_cpe23("cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*")
    assert parsed == ("acme", "widget", "1.0")


def test_parse_cpe23_wildcard_version() -> None:
    assert parse_cpe23("cpe:2.3:a:acme:widget:*:*:*:*:*:*:*:*") == (
        "acme",
        "widget",
        None,
    )


def test_product_from_purl() -> None:
    product = product_from_identifier("pkg:pypi/django@4.2.0")
    assert product.purl == "pkg:pypi/django@4.2.0"
    assert product.name == "django"
    assert product.version == "4.2.0"


def test_product_from_cpe() -> None:
    product = product_from_identifier("cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*")
    assert product.cpe is not None
    assert product.name == "widget"
    assert product.version == "1.0"


def test_product_from_opaque_identifier() -> None:
    product = product_from_identifier("CSAFPID-0001")
    assert product.purl is None
    assert product.cpe is None
    assert product.raw_id == "CSAFPID-0001"


def test_product_component_key_matches_purl_and_cpe_forms() -> None:
    purl_product = product_from_identifier("pkg:pypi/django@4.2.0")
    cpe_product = product_from_identifier("cpe:2.3:a:acme:widget:1.0:*:*:*:*:*:*:*")
    assert product_component_key(purl_product) == ("purl", "pypi", "", "django")
    assert product_component_key(cpe_product) == ("cpe", "acme", "widget")


def test_product_identity_prefers_purl() -> None:
    assert (
        product_identity(product_from_identifier("pkg:pypi/django@4.2.0"))
        == "pkg:pypi/django@4.2.0"
    )


def test_normalization_reasons_detects_type_case() -> None:
    reasons = normalization_reasons("pkg:PyPI/Requests@v1.0?os=linux&arch=any")
    assert "type must be lowercase" in reasons
    assert "leading v in version" in reasons
    assert "qualifiers must be sorted" in reasons


def test_normalization_reasons_clean_purl() -> None:
    assert normalization_reasons("pkg:pypi/requests@2.31.0") == []
