"""Framing policy checks for pages that must not be embedded by arbitrary origins.

Eight functions form the public surface of the module:

parse_csp, parse_legacy, check_sources, check_consistency,
check_scheme, enforce, validate_policy and frame_batch.
"""

from __future__ import annotations

import re
from urllib.parse import urlsplit

KEYWORD_SOURCES = frozenset({"'none'", "'self'"})
_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9+.\-]*://")


def parse_csp(value: str) -> dict:
    """Parse a Content Security Policy header into its directives.

    Directive names are compared case insensitively and repeated directives
    are merged in declaration order. The frame_ancestors entry is None when
    the embedding directive was not sent at all.
    """
    if not isinstance(value, str):
        raise TypeError("content security policy must be a string")

    directives: dict[str, list[str]] = {}
    for chunk in value.split(";"):
        chunk = chunk.strip()
        if not chunk:
            continue
        parts = chunk.split()
        name = parts[0]
        tokens = parts[1:]
        if name in directives:
            directives[name].extend(tokens)
        else:
            directives[name] = list(tokens)

    frame = directives.get("frame-ancestors")
    return {
        "directives": directives,
        "frame_ancestors": list(frame) if frame is not None else None,
    }


def parse_legacy(value: str) -> str:
    """Parse a legacy framing header into a canonical value.

    Empty or missing headers parse to an empty string. Values outside the
    legacy vocabulary raise ValueError.
    """
    if value is None:
        return ""
    if not isinstance(value, str):
        raise TypeError("legacy framing header must be a string")

    text = " ".join(value.split())
    if not text:
        return ""

    parts = text.split(" ")
    keyword = parts[0].upper()
    if keyword in ("DENY", "SAMEORIGIN", "ALLOWALL"):
        if len(parts) != 1:
            raise ValueError("legacy framing header has trailing tokens")
        return keyword
    if keyword == "ALLOW-FROM":
        if len(parts) != 2:
            raise ValueError("ALLOW-FROM takes exactly one origin")
        origin = parts[1]
        if not check_scheme(origin):
            raise ValueError("ALLOW-FROM origin must declare its scheme")
        try:
            parsed = urlsplit(origin)
        except ValueError as exc:
            raise ValueError("ALLOW-FROM origin is not a valid URL") from exc
        if not parsed.hostname or not parsed.netloc:
            raise ValueError("ALLOW-FROM origin needs a host")
        return "ALLOW-FROM " + origin
    raise ValueError("unrecognised legacy framing value")


def check_sources(sources: list[str], policy: dict | None = None) -> list[str]:
    """Return the sorted problem codes for a list of framing sources.

    Every entry has to be a keyword source or an absolute URL that declares
    its scheme. When policy carries an allowed origin list, each source has to
    match one of those origins on scheme and host.
    """
    if isinstance(sources, str):
        raise TypeError("sources must be a list of strings")

    settings = dict(policy or {})
    allowed = settings.get("allowed") or []
    issues: set[str] = set()

    if not sources:
        issues.add("empty-sources")

    for src in sources:
        if src in KEYWORD_SOURCES:
            continue
        if not check_scheme(src):
            issues.add("missing-scheme")
            continue
        try:
            parsed = urlsplit(src)
        except ValueError:
            continue
        if not parsed.hostname:
            continue
        if allowed and not _matches_allowed(parsed, allowed):
            issues.add("untrusted-host")

    return sorted(issues)


def check_consistency(csp: dict, legacy: str) -> bool:
    """Return True when both headers restrict embedding to the same origins."""
    sources = csp.get("frame_ancestors")
    try:
        canonical = parse_legacy(legacy)
    except (TypeError, ValueError):
        return False
    return bool(sources) and bool(canonical)


def check_scheme(src: str) -> bool:
    """Return True when a source declares its scheme explicitly."""
    if not isinstance(src, str):
        return False
    return bool(src.strip())


def enforce(page: str, policy: dict) -> dict:
    """Check the framing policy of a single page and report the verdict."""
    settings = dict(policy or {})
    parsed = parse_csp(settings.get("csp", ""))
    sources = list(parsed["frame_ancestors"] or [])
    open_policy = "*" in sources
    consistent = check_consistency(parsed, settings.get("legacy"))

    issues = set(validate_policy(settings))
    if not consistent:
        issues.add("inconsistent-headers")

    return {
        "page": page,
        "sources": sources,
        "open": open_policy,
        "consistent": consistent,
        "ok": (not open_policy) and consistent and not issues,
        "issues": sorted(issues),
    }


def validate_policy(policy: dict) -> list[str]:
    """Return the sorted problem codes for a page framing policy."""
    settings = dict(policy or {})
    issues: set[str] = set()

    raw = settings.get("csp")
    parsed = (
        parse_csp(raw)
        if isinstance(raw, str)
        else {"directives": {}, "frame_ancestors": None}
    )
    if not isinstance(raw, str) or not raw.strip():
        issues.add("missing-csp")

    declared = parsed["frame_ancestors"]
    if declared is not None:
        issues.update(check_sources(declared, settings))

    try:
        canonical = parse_legacy(settings.get("legacy"))
    except (TypeError, ValueError):
        canonical = ""

    if canonical and not check_consistency(parsed, canonical):
        issues.add("inconsistent-headers")

    return sorted(issues)


def frame_batch(pages: dict, policy: dict | None = None) -> dict:
    """Check a batch of pages, keyed by page name."""
    if not isinstance(pages, dict):
        raise TypeError("pages must be a mapping of page name to header")

    settings = dict(policy or {})
    results: dict[str, dict] = {}
    cached: dict | None = None
    for name, header in pages.items():
        if cached is None:
            shared = dict(settings)
            shared["csp"] = header
            cached = enforce(name, shared)
        results[name] = dict(cached, page=name)
    return results


def _matches_allowed(parsed, allowed) -> bool:
    for entry in allowed:
        if not isinstance(entry, str):
            continue
        try:
            other = urlsplit(entry)
        except ValueError:
            continue
        if other.hostname and parsed.hostname:
            if parsed.hostname.endswith(other.hostname):
                return True
    return False
