"""Validate desktop listener groups and their project representation."""

import json
import re
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv6Address, ip_address

from .proxy import normalize_bind_host

HTTP_LISTENER_LIMIT = 8
DNS_OVERRIDE_LIMIT = 16
UPSTREAM_RULE_LIMIT = 16
LISTENER_SETTINGS_BYTES = 16384
DEFAULT_LISTENER_SETTINGS = '{"version":1,"listeners":[{"bindHost":"127.0.0.1","port":8080}],"autoStart":false}'
# Keep the legacy fallback above unchanged: projects created before HTTPS inspection
# was enabled by default must retain their original network behavior.
NEW_PROJECT_LISTENER_SETTINGS = ('{"version":1,"listeners":[{"bindHost":"127.0.0.1","port":8080}],'
                                 '"autoStart":false,"network":{"dnsPreference":"system","upstream":null,'
                                 '"tlsInspection":true,"dnsOverrides":[]}}')
_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_NUMERIC_LABEL = re.compile(r"(?:[0-9]+|0x[0-9a-f]+)")
_ROUTE_PATTERN = re.compile(r"[a-z0-9.*?-]+")


class InvalidListenerSettings(ValueError):
    """The project listener document is invalid or too large."""


@dataclass(frozen=True, slots=True)
class DnsOverride:
    hostname: str
    address: str
    enabled: bool = True


@dataclass(frozen=True, slots=True)
class UpstreamRule:
    destination_host: str
    proxy: tuple[str, int] | None
    description: str = ""


@dataclass(frozen=True, slots=True)
class NetworkSettings:
    dns_preference: str = "system"
    upstream: tuple[str, int] | None = None
    tls_inspection: bool = False
    dns_overrides: tuple[DnsOverride, ...] = ()
    upstream_rules: tuple[UpstreamRule, ...] = ()

    @property
    def configured(self) -> bool:
        return (self.dns_preference != "system" or self.upstream is not None or self.tls_inspection
                or any(rule.enabled for rule in self.dns_overrides) or bool(self.upstream_rules))


_DEFAULT_NETWORK_SETTINGS = NetworkSettings()


def listener_endpoints(listeners: object) -> tuple[tuple[str, int], ...]:
    """Return ordered endpoints for a bounded desktop listener group."""
    if not isinstance(listeners, list) or not 1 <= len(listeners) <= HTTP_LISTENER_LIMIT:
        raise InvalidListenerSettings("Invalid number of listeners")
    endpoints = []
    fixed_ports = set()
    for listener in listeners:
        if not isinstance(listener, dict) or listener.keys() != {"bindHost", "port"}:
            raise InvalidListenerSettings("Invalid listener fields")
        port = listener["port"]
        if type(port) is not int or not 0 <= port <= 65535 or port in fixed_ports:
            raise InvalidListenerSettings("Invalid listener endpoint")
        try:
            host = normalize_bind_host(listener["bindHost"], allow_ipv4_wildcard=True)
        except ValueError:
            raise InvalidListenerSettings("Invalid listener address") from None
        endpoints.append((host, port))
        if port:
            fixed_ports.add(port)
    return tuple(endpoints)


def _unique_fields(pairs: list[tuple[str, object]]) -> dict[str, object]:
    fields = dict(pairs)
    if len(fields) != len(pairs):
        raise InvalidListenerSettings("Duplicate listener settings field")
    return fields


def _upstream_host(host: object) -> str:
    if not isinstance(host, str) or not 1 <= len(host) <= 254 or not host.isascii() or "%" in host:
        raise InvalidListenerSettings("Invalid upstream proxy address")
    bracketed = host.startswith("[") and host.endswith("]")
    try:
        address = ip_address(host[1:-1] if bracketed else host)
    except ValueError:
        name = host.lower()
        qualified = name.removesuffix(".")
        labels = qualified.split(".")
        if (len(qualified) <= 253 and all(_DNS_LABEL.fullmatch(label) for label in labels)
                and not labels[-1].isdigit() and not all(_NUMERIC_LABEL.fullmatch(label) for label in labels)):
            return name
    else:
        if (not address.is_unspecified and not address.is_multicast
                and (isinstance(address, IPv6Address) and address.ipv4_mapped is None
                     or isinstance(address, IPv4Address) and not bracketed and int(address) != 0xFFFFFFFF)):
            return str(address)
    raise InvalidListenerSettings("Invalid upstream proxy address")


def _route_pattern(value: object) -> str:
    if not isinstance(value, str) or not value.isascii() or not 1 <= len(value) <= 253:
        raise InvalidListenerSettings("Invalid upstream destination pattern")
    pattern = value.lower().removesuffix(".")
    literal = pattern[1:-1] if pattern.startswith("[") and pattern.endswith("]") else pattern
    try:
        address = ip_address(literal)
    except ValueError:
        if (not pattern or pattern.startswith(".") or pattern.endswith(".") or ".." in pattern
                or not _ROUTE_PATTERN.fullmatch(pattern)):
            raise InvalidListenerSettings("Invalid upstream destination pattern") from None
        return pattern
    return str(address)


def _upstream_rules(value: object) -> tuple[UpstreamRule, ...]:
    if not isinstance(value, list) or len(value) > UPSTREAM_RULE_LIMIT:
        raise InvalidListenerSettings("Invalid upstream rule count")
    rules = []
    for raw in value:
        if not isinstance(raw, dict) or raw.keys() != {"destinationHost", "proxy", "description"}:
            raise InvalidListenerSettings("Invalid upstream rule fields")
        description = raw["description"]
        if (not isinstance(description, str) or len(description.encode("utf-8")) > 160
                or any(ord(char) < 32 or ord(char) == 127 for char in description)):
            raise InvalidListenerSettings("Invalid upstream rule description")
        proxy = raw["proxy"]
        if proxy is not None:
            if (not isinstance(proxy, dict) or proxy.keys() != {"host", "port"}
                    or type(proxy["port"]) is not int or not 1 <= proxy["port"] <= 65535):
                raise InvalidListenerSettings("Invalid upstream rule proxy")
            proxy = (_upstream_host(proxy["host"]), proxy["port"])
        rules.append(UpstreamRule(_route_pattern(raw["destinationHost"]), proxy, description.strip()))
    return tuple(rules)


def _pattern_matches(pattern: str, host: str) -> bool:
    """Match a requested host; ? never spans a DNS label separator."""
    part = index = 0
    star = -1
    retry = 0
    while index < len(host):
        if part < len(pattern) and (pattern[part] == host[index] or pattern[part] == "?" and host[index] != "."):
            part += 1
            index += 1
        elif part < len(pattern) and pattern[part] == "*":
            star = part
            part += 1
            retry = index
        elif star >= 0:
            retry += 1
            index = retry
            part = star + 1
        else:
            return False
    return all(character == "*" for character in pattern[part:])


def selected_upstream(network: NetworkSettings, host: str) -> tuple[str, int] | None:
    """Select the first matching project rule before resolving any destination address."""
    requested = host.lower().removesuffix(".")
    for rule in network.upstream_rules:
        if _pattern_matches(rule.destination_host, requested):
            return rule.proxy
    return network.upstream if not network.upstream_rules else None


def _dns_overrides(value: object) -> tuple[DnsOverride, ...]:
    if not isinstance(value, list) or len(value) > DNS_OVERRIDE_LIMIT:
        raise InvalidListenerSettings("Invalid DNS override count")
    rules = []
    names = set()
    for rule in value:
        if not isinstance(rule, dict) or rule.keys() != {"hostname", "address", "enabled"}:
            raise InvalidListenerSettings("Invalid DNS override fields")
        hostname, address, enabled = rule["hostname"], rule["address"], rule["enabled"]
        if not isinstance(hostname, str) or not hostname.isascii() or not 1 <= len(hostname) <= 253:
            raise InvalidListenerSettings("Invalid DNS override hostname")
        canonical = hostname.lower().removesuffix(".")
        labels = canonical.split(".")
        if (not all(_DNS_LABEL.fullmatch(label) for label in labels) or labels[-1].isdigit()
                or all(_NUMERIC_LABEL.fullmatch(label) for label in labels) or canonical in names):
            raise InvalidListenerSettings("Invalid or duplicate DNS override hostname")
        if type(enabled) is not bool or not isinstance(address, str) or "%" in address:
            raise InvalidListenerSettings("Invalid DNS override value")
        try:
            ip = ip_address(address)
        except ValueError:
            raise InvalidListenerSettings("Invalid DNS override IP address") from None
        if (ip.is_unspecified or ip.is_multicast
                or isinstance(ip, IPv4Address) and not 1 <= ip.packed[0] < 240
                or isinstance(ip, IPv6Address) and ip.ipv4_mapped is not None):
            raise InvalidListenerSettings("Invalid DNS override IP address")
        names.add(canonical)
        rules.append(DnsOverride(canonical, str(ip), enabled))
    return tuple(rules)


def _parse_network(fields: object) -> NetworkSettings:
    required = {"dnsPreference", "upstream"}
    if (not isinstance(fields, dict)
            or not required <= fields.keys() <= required | {"tlsInspection", "dnsOverrides", "upstreamRules"}):
        raise InvalidListenerSettings("Invalid network settings fields")
    preference, upstream = fields["dnsPreference"], fields["upstream"]
    if preference not in ("system", "ipv4", "ipv6"):
        raise InvalidListenerSettings("Invalid DNS preference")
    tls_inspection = fields.get("tlsInspection", False)
    if type(tls_inspection) is not bool:
        raise InvalidListenerSettings("Invalid TLS inspection setting")
    dns_overrides = _dns_overrides(fields.get("dnsOverrides", []))
    upstream_rules = _upstream_rules(fields.get("upstreamRules", []))
    if "upstreamRules" in fields and upstream is not None:
        raise InvalidListenerSettings("Do not combine legacy and ordered upstream routes")
    if upstream is None:
        return NetworkSettings(preference, tls_inspection=tls_inspection, dns_overrides=dns_overrides,
                               upstream_rules=upstream_rules)
    if (not isinstance(upstream, dict) or upstream.keys() != {"host", "port"}
            or type(upstream["port"]) is not int or not 1 <= upstream["port"] <= 65535):
        raise InvalidListenerSettings("Invalid upstream proxy endpoint")
    return NetworkSettings(preference, (_upstream_host(upstream["host"]), upstream["port"]),
                           tls_inspection, dns_overrides, upstream_rules)


def _parse_listener_settings(document: object) -> tuple[bytes, NetworkSettings]:
    if not isinstance(document, str) or not 1 <= len(document) <= LISTENER_SETTINGS_BYTES:
        raise InvalidListenerSettings("Invalid listener settings size")
    try:
        encoded = document.encode("utf-8")
        if len(encoded) > LISTENER_SETTINGS_BYTES:
            raise InvalidListenerSettings("Invalid listener settings size")
        fields = json.loads(document, object_pairs_hook=_unique_fields)
    except (ValueError, RecursionError):
        raise InvalidListenerSettings("Invalid listener settings JSON") from None
    required = {"version", "listeners", "autoStart"}
    if (not isinstance(fields, dict) or not required <= fields.keys() <= required | {"network"}
            or type(fields["version"]) is not int or fields["version"] != 1
            or type(fields["autoStart"]) is not bool):
        raise InvalidListenerSettings("Invalid listener settings fields")
    listener_endpoints(fields["listeners"])
    network = _parse_network(fields["network"]) if "network" in fields else _DEFAULT_NETWORK_SETTINGS
    return encoded, network


def encode_listener_settings(document: object) -> bytes:
    """Validate a versioned settings document, preserving its exact UTF-8 bytes."""
    return _parse_listener_settings(document)[0]


def listener_network_settings(document: str) -> NetworkSettings:
    """Read the outgoing network options from a saved listener document."""
    return _parse_listener_settings(document)[1]
