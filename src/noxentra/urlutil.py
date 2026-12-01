"""URL parsing that never raises.

Targets reach these helpers from scanner output, AI plans, and hand-edited
engagement files, so a malformed value must degrade instead of aborting a run.
`urllib.parse` raises ``ValueError`` for invalid IPv6 literals ("http://[bad"),
bad ports, and other malformed authorities.
"""
from __future__ import annotations

from urllib.parse import SplitResult, urlsplit


def safe_urlsplit(value: str) -> SplitResult | None:
    """`urlsplit` that returns ``None`` for malformed URLs instead of raising."""
    try:
        return urlsplit(str(value).strip())
    except ValueError:
        return None


def url_host(value: str) -> str:
    """Lowercased hostname of ``value``, or ``""`` when it cannot be parsed."""
    parsed = safe_urlsplit(value)
    if parsed is None or not parsed.hostname:
        return ""
    return parsed.hostname.lower()
