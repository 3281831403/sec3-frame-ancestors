"""Public tests for the framing policy checks."""

from frameguard import (
    check_consistency,
    check_scheme,
    check_sources,
    enforce,
    frame_batch,
    parse_csp,
    validate_policy,
)


def test_parse_csp_reads_frame_ancestors():
    parsed = parse_csp(
        "default-src 'self'; "
        "Frame-Ancestors https://a.example.com https://b.example.com"
    )
    assert parsed["frame_ancestors"] == [
        "https://a.example.com",
        "https://b.example.com",
    ]
    assert parsed["directives"]["default-src"] == ["'self'"]


def test_sources_reject_wildcards():
    assert "wildcard" in check_sources(["*"], {})
    assert "wildcard" in check_sources(["https://*.example.com"], {})
    assert check_sources(["https://a.example.com"], {}) == []


def test_new_and_old_headers_must_match():
    assert check_consistency(parse_csp("frame-ancestors 'none'"), "DENY") is True
    assert (
        check_consistency(
            parse_csp("frame-ancestors https://a.example.com"), "DENY"
        )
        is False
    )


def test_source_scheme_must_be_explicit():
    assert check_scheme("https://a.example.com") is True
    assert check_scheme("a.example.com") is False


def test_batch_pages_do_not_share_policy():
    pages = {
        "alpha": "frame-ancestors 'none'",
        "beta": "frame-ancestors https://a.example.com",
    }
    result = frame_batch(pages, {"legacy": "DENY"})
    assert result["alpha"]["sources"] == ["'none'"]
    assert result["beta"]["sources"] == ["https://a.example.com"]
    assert result["alpha"]["ok"] is True
    assert result["beta"]["ok"] is False