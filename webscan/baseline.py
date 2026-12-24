"""Baseline response snapshots used to suppress pre-existing findings."""

from __future__ import annotations

import base64
import binascii
import re
from collections.abc import Iterable
from dataclasses import dataclass

import requests

from webscan.http_client import BudgetExceeded, HttpClient
from webscan.models import Finding, InjectionPoint
from webscan.payloads import (
    LFI_PHP_MARKER,
    match_nosql_error,
    match_passwd,
    match_sql_error,
    match_ssrf_canary,
    match_ssrf_metadata,
    match_traversal,
)


@dataclass(frozen=True)
class Baseline:
    status: int
    text: str
    headers: tuple[tuple[str, str], ...] = ()
    url: str = ""


def snapshot(response: requests.Response) -> Baseline:
    return Baseline(
        status=response.status_code,
        text=response.text or "",
        headers=tuple(response.headers.items()),
        url=response.url or "",
    )


def fetch(client: HttpClient, point: InjectionPoint) -> Baseline | None:
    """Fetch the unmodified point; budget exhaustion is left to the active pass."""
    values = dict(point.params)
    try:
        if point.method == "POST":
            response = client.request("POST", point.url, data=values, allow_redirects=False)
        else:
            response = client.request("GET", point.url, params=values, allow_redirects=False)
    except BudgetExceeded:
        return None
    except requests.RequestException:
        return None
    return snapshot(response)


def _lfi_visible(body: str) -> bool:
    if LFI_PHP_MARKER not in body:
        return False
    for candidate in re.findall(r"[A-Za-z0-9+/=]{16,}", body):
        try:
            decoded = base64.b64decode(candidate, validate=True)
        except (ValueError, binascii.Error):
            continue
        if b"<?php" in decoded or b"<?=" in decoded:
            return True
    return False


def is_baseline_finding(finding: Finding, baseline: Baseline) -> bool:
    """Return True when the finding's signature is already present before probing."""
    check = finding.check.lower()
    body = baseline.text
    headers = dict(baseline.headers)
    if check == "sqli" and match_sql_error(body):
        return True
    if check == "nosqli" and match_nosql_error(body):
        return True
    if check == "lfi" and _lfi_visible(body):
        return True
    if check == "path-traversal" and (match_traversal(body) or match_passwd(body)):
        return True
    if check == "ssrf" and (match_ssrf_metadata(body) or match_ssrf_canary(body)):
        return True
    if check == "crlf":
        match = re.search(r"Injected header\s+([^:]+):(\S+)", finding.evidence or "")
        if match and headers.get(match.group(1).strip()) == match.group(2):
            return True
    return check == "xxe" and bool(match_passwd(body))


def filter_findings(
    findings: Iterable[Finding], baseline: Baseline | None
) -> list[Finding]:
    if baseline is None:
        return list(findings)
    return [finding for finding in findings if not is_baseline_finding(finding, baseline)]
