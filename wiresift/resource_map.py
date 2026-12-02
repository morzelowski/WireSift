"""Metadata for the recorded HTTP resources in a project page."""

import re
from dataclasses import dataclass
from ipaddress import IPv6Address, ip_address
from urllib.parse import urlsplit

from .message_preview import visible_text

HTTP_RESOURCE_PAGE_SIZE = 200
SCOPE_RULE_LIMIT = 64
SCOPE_PREFIX_BYTES = 1024
SCOPE_DOCUMENT_BYTES = 96 * 1024
_DEFAULT_PORTS = {"http": 80, "https": 443}
_AUTHORITY_LIMIT = 512
_URL_CONTROLS = re.compile(r"[\x00-\x20\x7f-\x9f]")
_AUTHORITY = re.compile(r"(\[[^\[\]]+\]|[^:\[\]]+)(?::([0-9]+))?")
_USERINFO = re.compile(r"(?:[a-zA-Z0-9._~!$&'()*+,;=:-]|%[0-9a-fA-F]{2})*")
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_METHOD_TOKEN = re.compile(r"[a-zA-Z0-9!#$%&'*+\-.^_`|~]+")
_URL_SCHEME = re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://")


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


@dataclass(frozen=True, slots=True)
class _ScopePrefix:
    scheme: str
    host: str
    port: int | None
    path: str
    subdomains: bool

    def matches(self, scheme: str, host: str, port: int, path: str) -> bool:
        return ((not self.scheme or self.scheme == scheme)
                and (self.port is None or self.port == port)
                and (self.host == host or self.subdomains and host.endswith("." + self.host))
                and path.startswith(self.path))


@dataclass(frozen=True, slots=True)
class ProjectScope:
    includes: tuple[_ScopePrefix, ...] = ()
    excludes: tuple[_ScopePrefix, ...] = ()

    def contains(self, url: str) -> bool:
        if not self.includes:
            return False
        address = _http_address(url.partition("?")[0].partition("#")[0])
        if address is None:
            return False
        scheme, host, port, path = address
        target = (scheme, host.removesuffix("."), _DEFAULT_PORTS[scheme] if port is None else port, path)
        return any(rule.matches(*target) for rule in self.includes) and not any(rule.matches(*target) for rule in self.excludes)


class InvalidProjectScope(ValueError):
    """The versioned scope document or one of its stored URL prefixes is invalid."""


def compile_project_scope(document: object) -> ProjectScope:
    if (not isinstance(document, dict) or document.keys() != {"version", "rules"}
            or type(document["version"]) is not int or document["version"] != 1
            or not isinstance(rules := document["rules"], list) or len(rules) > SCOPE_RULE_LIMIT):
        raise InvalidProjectScope("Invalid project scope document")
    includes, excludes = [], []
    for rule in rules:
        if (not isinstance(rule, dict) or rule.keys() != {"kind", "prefix", "subdomains", "enabled"}
                or rule["kind"] not in ("include", "exclude") or type(rule["subdomains"]) is not bool
                or type(rule["enabled"]) is not bool):
            raise InvalidProjectScope("Invalid project scope rule")
        prefix = rule["prefix"]
        try:
            if (not isinstance(prefix, str) or not 1 <= len(prefix) <= SCOPE_PREFIX_BYTES
                    or len(prefix.encode("utf-8")) > SCOPE_PREFIX_BYTES or any(char in prefix for char in "?#*\\")):
                raise InvalidProjectScope("Invalid project scope prefix")
        except UnicodeEncodeError:
            raise InvalidProjectScope("Invalid project scope text") from None
        address = _http_address(prefix, scope_prefix=True)
        if address is None:
            raise InvalidProjectScope("Invalid HTTP address for project scope")
        scheme, host, port, path = address
        host = host.removesuffix(".")
        if not rule["enabled"]:
            continue
        subdomains = rule["subdomains"] and not _is_ip_address(host)
        (includes if rule["kind"] == "include" else excludes).append(_ScopePrefix(scheme, host, port, path, subdomains))
    return ProjectScope(tuple(includes), tuple(excludes))


def _is_ip_address(host: str) -> bool:
    try:
        ip_address(host)
    except ValueError:
        return False
    return True


def _http_address(url: str, *, scope_prefix: bool = False) -> tuple[str, str, int | None, str] | None:
    if _URL_CONTROLS.search(url):
        return None
    try:
        if scope_prefix and _URL_SCHEME.match(url) is None:
            url = "//" + url
        parts = urlsplit(url)
        if not 1 <= len(parts.netloc) <= _AUTHORITY_LIMIT:
            return None
        if parts.scheme not in _DEFAULT_PORTS and (parts.scheme or not scope_prefix):
            return None
        userinfo, has_userinfo, authority = parts.netloc.rpartition("@")
        if has_userinfo and (scope_prefix or _USERINFO.fullmatch(userinfo) is None):
            return None
        match = _AUTHORITY.fullmatch(authority)
        if match is None:
            return None
        host, port_digits = match.groups()
        port = int(port_digits) if port_digits is not None else None
        if port is not None and not 1 <= port <= 65535:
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
    return parts.scheme, host, port, parts.path or "/"


def resource_observation(exchange_id: int, url: str, method: str, status: int) -> ResourceObservation | None:
    if _METHOD_TOKEN.fullmatch(method) is None or (address := _http_address(url)) is None:
        return None
    scheme, host, port, path = address
    origin = ResourceOrigin(scheme, host, _DEFAULT_PORTS[scheme] if port is None else port)
    return ResourceObservation(exchange_id, origin, path, method, status)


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
