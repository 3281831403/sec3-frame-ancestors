"""Framing policy checks for pages that must not be embedded by arbitrary origins.

Eight functions form the public surface of the module:

parse_csp, parse_legacy, check_sources, check_consistency,
check_scheme, enforce, validate_policy and frame_batch.

The security rules enforced here are:

* a page may only be embedded by origins that are listed explicitly, one by
  one -- wildcard sources of any shape are forbidden;
* the modern directive (CSP ``frame-ancestors``) and the legacy header
  (``X-Frame-Options``) must both be sent and must express the same set of
  allowed origins;
* every source must declare its scheme explicitly; scheme and host are both
  compared exactly, never with suffix matching;
* when several pages are checked, every page is judged on its own headers and
  no verdict is ever reused across pages.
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
        name = parts[0].lower()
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

    Every entry has to be a keyword source (``'none'``/``'self'``) or an
    absolute URL that declares its scheme. Wildcards are forbidden in any
    shape. When policy carries an allowed origin list, each URL source has to
    match one of those origins on scheme and host, both compared exactly.
    """
    if isinstance(sources, str):
        raise TypeError("sources must be a list of strings")

    settings = dict(policy or {})
    allowed = settings.get("allowed") or []
    issues: set[str] = set()

    if not sources:
        issues.add("empty-sources")

    for raw in sources:
        if not isinstance(raw, str) or not raw.strip():
            issues.add("invalid-source")
            continue
        src = raw.strip()
        if src in KEYWORD_SOURCES:
            continue
        if "*" in src:
            # A bare "*" opens embedding to every origin; any other "*"
            # is still a wildcard and therefore forbidden.
            issues.add("wildcard")
            if src == "*":
                issues.add("open-policy")
            continue
        if not check_scheme(src):
            issues.add("missing-scheme")
            continue
        try:
            parsed = urlsplit(src)
        except ValueError:
            issues.add("invalid-source")
            continue
        if not parsed.hostname or not parsed.netloc:
            issues.add("invalid-source")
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
    if not canonical:
        return False

    if canonical == "ALLOWALL":
        # ALLOWALL opens embedding to every origin; the matching CSP is an
        # absent frame-ancestors directive or a bare wildcard.
        return not sources or any(
            isinstance(s, str) and s.strip() == "*" for s in sources
        )

    if not sources:
        return False
    if canonical == "DENY":
        return list(sources) == ["'none'"]
    if canonical == "SAMEORIGIN":
        return list(sources) == ["'self'"]
    if canonical.startswith("ALLOW-FROM "):
        origin = canonical[len("ALLOW-FROM "):]
        return len(sources) == 1 and _same_origin(sources[0], origin)
    return False


def check_scheme(src: str) -> bool:
    """Return True when a source declares its scheme explicitly."""
    if not isinstance(src, str):
        return False
    return bool(_SCHEME_RE.match(src.strip()))


def enforce(page: str, policy: dict) -> dict:
    """Check the framing policy of a single page and report the verdict."""
    settings = dict(policy or {})
    raw = settings.get("csp")
    parsed = parse_csp(raw) if isinstance(raw, str) else parse_csp("")
    sources = list(parsed["frame_ancestors"] or [])
    open_policy = any(
        isinstance(s, str) and s.strip() == "*" for s in sources
    )
    consistent = check_consistency(parsed, settings.get("legacy"))
    issues = set(validate_policy(settings))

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
    if not isinstance(raw, str) or not raw.strip():
        issues.add("missing-csp")
        parsed = {"directives": {}, "frame_ancestors": None}
    else:
        parsed = parse_csp(raw)

    declared = parsed["frame_ancestors"]
    if declared is None:
        issues.add("missing-frame-ancestors")
    else:
        issues.update(check_sources(declared, settings))

    legacy_raw = settings.get("legacy")
    canonical = ""
    if legacy_raw is None or (
        isinstance(legacy_raw, str) and not legacy_raw.strip()
    ):
        issues.add("missing-legacy")
    else:
        try:
            canonical = parse_legacy(legacy_raw)
        except (TypeError, ValueError):
            issues.add("invalid-legacy")

    # Consistency is only meaningful when both headers carry a parseable
    # embedding policy.
    if declared is not None and canonical:
        if not check_consistency(parsed, canonical):
            issues.add("inconsistent-headers")

    return sorted(issues)


def frame_batch(pages: dict, policy: dict | None = None) -> dict:
    """Check a batch of pages, keyed by page name.

    Every page is judged independently on its own CSP header; verdicts are
    never cached or reused across pages.
    """
    if not isinstance(pages, dict):
        raise TypeError("pages must be a mapping of page name to header")

    settings = dict(policy or {})
    results: dict[str, dict] = {}
    for name, header in pages.items():
        page_policy = dict(settings)
        page_policy["csp"] = header
        results[name] = enforce(name, page_policy)
    return results


def _matches_allowed(parsed, allowed) -> bool:
    """Exact scheme-and-host match against the configured allowed origins."""
    for entry in allowed:
        if not isinstance(entry, str):
            continue
        try:
            other = urlsplit(entry)
        except ValueError:
            continue
        if not other.hostname or not parsed.hostname:
            continue
        if (
            parsed.scheme.lower() == other.scheme.lower()
            and parsed.hostname.lower() == other.hostname.lower()
        ):
            return True
    return False


def _same_origin(a: str, b: str) -> bool:
    """Compare two origins on scheme and host, both exactly."""
    if not isinstance(a, str) or not isinstance(b, str):
        return a == b
    try:
        pa = urlsplit(a.strip())
        pb = urlsplit(b.strip())
    except ValueError:
        return a.strip() == b.strip()
    if not pa.hostname or not pb.hostname:
        return a.strip() == b.strip()
    return (
        pa.scheme.lower() == pb.scheme.lower()
        and pa.hostname.lower() == pb.hostname.lower()
    )
