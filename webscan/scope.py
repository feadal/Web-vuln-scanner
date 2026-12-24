"""Origin-scope rules shared by crawlers and request helpers."""

from __future__ import annotations

from urllib.parse import urlparse


def same_origin(url: str, base_url: str) -> bool:
    """Return True when *url* has the same HTTP(S) origin as *base_url*."""
    try:
        candidate, base = urlparse(url), urlparse(base_url)
        if candidate.scheme not in ("http", "https") or base.scheme not in ("http", "https"):
            return False
        candidate_port = candidate.port or (443 if candidate.scheme == "https" else 80)
        base_port = base.port or (443 if base.scheme == "https" else 80)
        return (
            candidate.scheme == base.scheme
            and candidate.hostname == base.hostname
            and candidate_port == base_port
        )
    except ValueError:
        return False
