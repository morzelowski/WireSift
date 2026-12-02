"""Versioned observations from a bounded sample of saved response headers."""

import json
import re
from contextlib import closing
from ipaddress import ip_address

from .model import RecordedResponseHead
from .project import Project
from .resource_map import resource_observation

REVIEW_VERSION = 1
RESPONSE_SAMPLE_LIMIT = 200
_COOKIE_SECURE_MISSING = "cookie_secure_missing"
_COOKIE_SAMESITE_NONE_INSECURE = "cookie_samesite_none_insecure"
_HSTS_MISSING = "hsts_missing"
_NOSNIFF_MISSING = "nosniff_missing"
REVIEW_RULES = frozenset({_COOKIE_SECURE_MISSING, _COOKIE_SAMESITE_NONE_INSECURE, _HSTS_MISSING, _NOSNIFF_MISSING})

_TOKEN = re.compile(r"[!#$%&'*+\-.^_`|~0-9A-Za-z]+")
_INVALID_FIELD_VALUE = re.compile(r"[\x00-\x08\x0a-\x1f\x7f\ud800-\udfff]")
_COOKIE_OCTETS = r"[\x21\x23-\x2b\x2d-\x3a\x3c-\x5b\x5d-\x7e]*"
_COOKIE_VALUE = re.compile(rf'(?:{_COOKIE_OCTETS}|"{_COOKIE_OCTETS}")')
# A comma in Expires is valid. A second cookie pair signals an ambiguous folded field.
_FOLDED_COOKIE = re.compile(rf",[ \t]*{_TOKEN.pattern}[ \t]*=")
_NO_BODY_STATUSES = frozenset({204, 205, 304})
_NOSNIFF_MEDIA_TYPES = frozenset({
    "text/html", "application/xhtml+xml", "text/css",
    "application/ecmascript", "application/javascript", "application/x-ecmascript", "application/x-javascript",
    "text/ecmascript", "text/javascript", "text/javascript1.0", "text/javascript1.1", "text/javascript1.2",
    "text/javascript1.3", "text/javascript1.4", "text/javascript1.5", "text/jscript", "text/livescript",
    "text/x-ecmascript", "text/x-javascript",
})


def _cookie_flags(field: str) -> tuple[bool, bool] | None:
    """Return Secure and effective SameSite=None for a recognizable Set-Cookie field."""
    if _FOLDED_COOKIE.search(field):
        return None
    pair, *attributes = field.split(";")
    name, separator, value = pair.partition("=")
    if not separator or not _TOKEN.fullmatch(name.strip(" \t")) or not _COOKIE_VALUE.fullmatch(value.strip(" \t")):
        return None
    secure = same_site_none = False
    for attribute in attributes:
        name, _, value = attribute.partition("=")
        name = name.strip(" \t").lower()
        if name == "secure":
            secure = True
        elif name == "samesite":
            same_site_none = value.strip(" \t").lower() == "none"
    return secure, same_site_none


def _dns_host(host: str) -> bool:
    try:
        ip_address(host.removesuffix("."))
    except ValueError:
        return True
    return False


def _observations(response: RecordedResponseHead) -> dict[str, int] | None:
    resource = resource_observation(response.exchange_id, response.url, response.method, response.status)
    if resource is None:
        return None
    fields: dict[str, list[str]] = {}
    for name, value in response.headers:
        if not _TOKEN.fullmatch(name) or _INVALID_FIELD_VALUE.search(value):
            return None
        fields.setdefault(name.lower(), []).append(value)

    https = resource.origin.scheme == "https"
    secure_missing = same_site_insecure = 0
    if response.status >= 200:
        for value in fields.get("set-cookie", ()):
            flags = _cookie_flags(value)
            if flags is None:
                continue
            secure, same_site_none = flags
            if not secure and same_site_none:
                same_site_insecure += 1
            elif not secure and https:
                secure_missing += 1

    representation = response.status not in _NO_BODY_STATUSES
    hsts_missing = (https and 200 <= response.status < 400 and representation
                    and _dns_host(resource.origin.host) and "strict-transport-security" not in fields)
    content_types = fields.get("content-type", ())
    nosniff_missing = (200 <= response.status < 300 and representation and response.method not in {"HEAD", "CONNECT"}
                       and len(content_types) == 1 and "x-content-type-options" not in fields
                       and content_types[0].partition(";")[0].strip(" \t").lower() in _NOSNIFF_MEDIA_TYPES)
    return {
        _COOKIE_SECURE_MISSING: secure_missing,
        _COOKIE_SAMESITE_NONE_INSECURE: same_site_insecure,
        _HSTS_MISSING: int(hsts_missing),
        _NOSNIFF_MISSING: int(nosniff_missing),
    }


def review_responses(project: Project, *, scope_only: bool) -> dict:
    """Analyze newest eligible response headers and return only stable references and counts."""
    findings = []
    scanned = skipped = 0
    limited = False
    with closing(project.recorded_response_heads(limit=RESPONSE_SAMPLE_LIMIT + 1, scope_only=scope_only)) as sample:
        for index, response in enumerate(sample):
            if index == RESPONSE_SAMPLE_LIMIT:
                limited = True
                break
            observations = _observations(response) if response is not None else None
            if observations is None:
                skipped += 1
                continue
            scanned += 1
            findings.extend({
                "exchangeId": str(response.exchange_id), "rule": rule, "occurrences": count,
                "source": "har" if response.imported else "recorded",
            } for rule, count in observations.items() if count)
    return {
        "ok": True, "version": REVIEW_VERSION, "scanned": scanned, "skipped": skipped,
        "limited": limited, "findings": findings,
    }


def review_report_document(project: Project, *, scope_only: bool, rule: str | None,
                           exchange_id: str | None) -> tuple[str, int] | None:
    """Render a bounded review selection or report that an explicit finding is stale."""
    review = review_responses(project, scope_only=scope_only)
    findings = [finding for finding in review["findings"]
                if (rule is None or finding["rule"] == rule)
                and (exchange_id is None or finding["exchangeId"] == exchange_id)]
    if exchange_id is not None and not findings:
        return None
    document = {
        "format": "wiresift-passive-review", "version": REVIEW_VERSION, "scopeOnly": scope_only,
        "coverage": {key: review[key] for key in ("scanned", "skipped", "limited")}, "findings": findings,
    }
    return json.dumps(document, indent=2) + "\n", len(findings)
