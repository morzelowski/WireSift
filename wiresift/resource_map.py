"""Metadata for the recorded HTTP resources in a project page."""

import re
from dataclasses import dataclass
from ipaddress import IPv6Address
from urllib.parse import urlsplit

from .message_preview import visible_text

HTTP_RESOURCE_PAGE_SIZE = 200
_DEFAULT_PORTS = {"http": 80, "https": 443}
_AUTHORITY_LIMIT = 512
_URL_CONTROLS = re.compile(r"[\x00-\x20\x7f-\x9f]")
_AUTHORITY = re.compile(r"(\[[^\[\]]+\]|[^:\[\]]+)(?::([0-9]+))?")
_USERINFO = re.compile(r"(?:[a-zA-Z0-9._~!$&'()*+,;=:-]|%[0-9a-fA-F]{2})*")
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_METHOD_TOKEN = re.compile(r"[a-zA-Z0-9!#$%&'*+\-.^_`|~]+")


@dataclass(frozen=True, slots=True)
class ResourceOrigin:
    scheme: str
    host: str
    port: int

    @property
    def label(self) -> str:
        host = f"[{self.host}]" if ":" in self.host else self.host
        port = "" if self.port == _DEFAULT_PORTS[self.scheme] else f":{self.port}"
        return f"{self.scheme}://{host}{port}"


@dataclass(frozen=True, slots=True)
class ResourceObservation:
    exchange_id: int
    origin: ResourceOrigin
    path: str
    method: str
    status: int


@dataclass(frozen=True, slots=True)
class HttpResourcePage:
    observations: tuple[ResourceObservation, ...]
    omitted_count: int
    next_before_id: int | None


def resource_observation(exchange_id: int, url: str, method: str, status: int) -> ResourceObservation | None:
    if _URL_CONTROLS.search(url) or _METHOD_TOKEN.fullmatch(method) is None:
        return None
    try:
        parts = urlsplit(url)
        if parts.scheme not in _DEFAULT_PORTS or not 1 <= len(parts.netloc) <= _AUTHORITY_LIMIT:
            return None
        userinfo, has_userinfo, authority = parts.netloc.rpartition("@")
        if has_userinfo and _USERINFO.fullmatch(userinfo) is None:
            return None
        match = _AUTHORITY.fullmatch(authority)
        if match is None:
            return None
        host, port_digits = match.groups()
        port = int(port_digits) if port_digits is not None else _DEFAULT_PORTS[parts.scheme]
        if not 1 <= port <= 65535:
            return None
        if host.startswith("["):
            if "%" in host:
                return None
            host = IPv6Address(host[1:-1]).compressed
        else:
            # Keep wire-format DNS labels, including punycode, without lossy Unicode conversion.
            if not host.isascii():
                return None
            host = host.lower()
            domain = host.removesuffix(".")
            if len(domain) > 253 or not all(_DNS_LABEL.fullmatch(label) for label in domain.split(".")):
                return None
    except ValueError:
        return None
    return ResourceObservation(exchange_id, ResourceOrigin(parts.scheme, host, port), parts.path or "/", method, status)


def history_address(url: object, *, limit: int = 8192) -> tuple[str, str, str]:
    if not isinstance(url, str):
        return "", "—", ""
    bounded = url[:limit]
    ellipsis = "…" if len(url) > len(bounded) else ""
    display_url = visible_text(bounded, multiline=False) + ellipsis
    try:
        address = urlsplit(bounded)
    except ValueError:
        return "", display_url, display_url
    if not address.netloc:
        return "", display_url, display_url
    host = address.netloc.rsplit("@", 1)[-1]
    target = address.path or "/"
    if "?" in bounded.partition("#")[0]:
        target += "?" + address.query
    return visible_text(host, multiline=False), visible_text(target, multiline=False) + ellipsis, display_url
