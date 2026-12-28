#!/usr/bin/env python3
"""Managed Xray DoH server DNS catalog, validation, compilation, and live DoH probing.

Keeps domain classification bound strictly to ``SERVER_ROUTING_PRESETS`` in
``modules.api_client`` without duplicating suffix lists or using preset IP lists.
"""
from __future__ import annotations

import copy
from datetime import datetime, timezone
import http.client
import ipaddress
import json
import os
from pathlib import Path
import random
import socket
import ssl
import struct
from typing import Any, Iterable
from urllib.parse import urlsplit

SERVER_DNS_STATE_VERSION = 1
SERVER_DNS_CATALOG_ENV = "GOWAVE_SERVER_DNS_CATALOG_FILE"

MANAGED_DOH_INBOUND_PREFIX = "gowave-doh-"
MANAGED_DOH_OUTBOUND_PREFIX = "gowave-doh-out-"

SERVER_DNS_MODES = frozenset({"auto", "regional", "international", "custom", "system"})
SERVER_DNS_STATUSES = frozenset({"active", "inactive", "rejected"})
SERVER_DNS_SOURCES = frozenset({"install-confirmed", "stored-country", "unconfirmed", "operator"})
SERVER_DNS_REGIONS = frozenset({"RU", "CN", "IR"})
SERVER_DNS_PROFILE_KINDS = frozenset({
    "combined",
    "international",
    "custom-single",
    "custom-split",
    "system",
})
SERVER_DNS_STATE_FIELDS = frozenset({
    "version",
    "mode",
    "status",
    "reason",
    "source",
    "confirmedCountry",
    "region",
    "profileKind",
    "localServers",
    "internationalServers",
    "profileUuid",
    "updatedAt",
})

# Explicit prohibited ranges for operator-supplied or resolved DoH endpoints.
# RFC 5737 TEST-NET blocks (192.0.2.0/24, 198.51.100.0/24, 203.0.113.0/24) are
# intentionally NOT blocked here because the isolated Podman data-plane network
# allocates public-stand-in fixture addresses from RFC 5737 ranges, whereas every
# loopback, RFC 1918 private, CGNAT, link-local, NAT64, multicast, unspecified,
# and reserved address is rejected unconditionally.
_PROHIBITED_IPV4_NETS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("255.255.255.255/32"),
)
_PROHIBITED_IPV6_NETS = (
    ipaddress.ip_network("::/128"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("64:ff9b::/96"),
    ipaddress.ip_network("64:ff9b:1::/48"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)

# Shipped default provider catalog.
# - `international` (Cloudflare + Google raw-IP DoH) has been verified on NL VPS.
# - `RU` (Yandex Basic via domain-cert https://common.dot.dns.yandex.net/dns-query
#   pinned to 77.88.8.8 / 77.88.8.1) and `CN` (AliDNS 223.5.5.5 / 223.6.6.6) remain
#   unverified from target RU/CN VPS hosts and therefore fail closed in production
#   until confirmed from target regional VPS hosts.
# - `IR` has no confirmed unfiltered local DoH resolver and always refuses activation.
DEFAULT_SERVER_DNS_CATALOG: dict[str, dict[str, Any]] = {
    "international": {
        "verified": True,
        "provider": "Cloudflare + Google",
        "probeDomain": "example.com",
        "unverifiedReason": "",
        "servers": [
            {"url": "https://1.1.1.1/dns-query", "ips": ["1.1.1.1"], "ipMode": "local"},
            {"url": "https://8.8.8.8/dns-query", "ips": ["8.8.8.8"], "ipMode": "local"},
            {"url": "https://1.0.0.1/dns-query", "ips": ["1.0.0.1"], "ipMode": "local"},
            {"url": "https://8.8.4.4/dns-query", "ips": ["8.8.4.4"], "ipMode": "local"},
        ],
    },
    "RU": {
        "verified": False,
        "provider": "Yandex Basic",
        "probeDomain": "ya.ru",
        "unverifiedReason": (
            "RU local DoH group (Yandex Basic) has not been verified from a target RU VPS yet; "
            "refusing automatic or regional RU activation until regional VPS proof is recorded."
        ),
        "servers": [
            {
                "url": "https://common.dot.dns.yandex.net/dns-query",
                "ips": ["77.88.8.8"],
                "ipMode": "pinned",
            },
            {
                "url": "https://common.dot.dns.yandex.net/dns-query",
                "ips": ["77.88.8.1"],
                "ipMode": "pinned",
            },
        ],
    },
    "CN": {
        "verified": False,
        "provider": "AliDNS",
        "probeDomain": "baidu.com",
        "unverifiedReason": (
            "CN local DoH group (AliDNS) has not been verified from a target CN VPS yet; "
            "refusing automatic or regional CN activation until regional VPS proof is recorded."
        ),
        "servers": [
            {"url": "https://223.5.5.5/dns-query", "ips": ["223.5.5.5"], "ipMode": "local"},
            {"url": "https://223.6.6.6/dns-query", "ips": ["223.6.6.6"], "ipMode": "local"},
        ],
    },
    "IR": {
        "verified": False,
        "provider": "",
        "probeDomain": "irnic.ir",
        "unverifiedReason": (
            "IR has no verified unfiltered local DoH resolver; "
            "refusing automatic and manual IR activation."
        ),
        "servers": [],
    },
}


class ServerDnsError(ValueError):
    """Base error for server DNS validation, catalog, and compilation."""


class ServerDnsValidationError(ServerDnsError):
    """Raised when a DoH URL, DNS mode, region, or group definition is invalid."""


class ServerDnsStateError(ServerDnsError):
    """Raised when `state.json.serverDns` is malformed."""


class ServerDnsUnavailableError(ServerDnsError):
    """Raised when a region or group is unverified or missing required prerequisites."""


def is_managed_doh_outbound_tag(tag: Any) -> bool:
    return isinstance(tag, str) and tag.startswith(MANAGED_DOH_OUTBOUND_PREFIX)


def is_managed_doh_inbound_tag(tag: Any) -> bool:
    return isinstance(tag, str) and tag.startswith(MANAGED_DOH_INBOUND_PREFIX)


def is_managed_doh_rule(rule: Any) -> bool:
    """Return True iff `rule` is an internal DoH bootstrap rule created by server_dns."""
    if not isinstance(rule, dict):
        return False
    inbounds = rule.get("inboundTag")
    if not isinstance(inbounds, list) or not inbounds:
        return False
    if not all(is_managed_doh_inbound_tag(t) for t in inbounds):
        return False
    outbound = rule.get("outboundTag")
    if outbound == "BLOCK":
        return True
    return is_managed_doh_outbound_tag(outbound)


def is_prohibited_doh_ip(raw_ip: str | ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    """Return True when an IP falls in loopback, private, link-local, CGNAT, NAT64, or reserved space."""
    addr = ipaddress.ip_address(str(raw_ip).strip()) if not isinstance(
        raw_ip, (ipaddress.IPv4Address, ipaddress.IPv6Address)
    ) else raw_ip
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return is_prohibited_doh_ip(addr.ipv4_mapped)
        return any(addr in net for net in _PROHIBITED_IPV6_NETS)
    return any(addr in net for net in _PROHIBITED_IPV4_NETS)


def _format_host_port(host: str, port: int) -> str:
    try:
        addr = ipaddress.ip_address(host)
        if isinstance(addr, ipaddress.IPv6Address):
            return f"[{addr}]:{port}"
        return f"{addr}:{port}"
    except ValueError:
        return f"{host}:{port}"


def _format_url_authority(host: str, port: int) -> str:
    try:
        addr = ipaddress.ip_address(host)
        host_part = f"[{addr}]" if isinstance(addr, ipaddress.IPv6Address) else str(addr)
    except ValueError:
        host_part = host.lower()
    return f"{host_part}:{port}" if port != 443 else host_part


def _to_https_local_url(https_url: str) -> str:
    if https_url.startswith("https+local://"):
        return https_url
    if not https_url.startswith("https://"):
        raise ServerDnsValidationError("DoH endpoint must use https:// scheme")
    return "https+local://" + https_url[len("https://"):]


def normalize_country_code(raw: Any) -> str:
    """Return canonical uppercase ISO-3166 alpha-2 code, or empty string if unknown/XX."""
    text = str(raw or "").strip().upper()
    if len(text) == 2 and text.isalpha() and text != "XX":
        return text
    return ""


def region_domains(region: str) -> list[str]:
    """Return the authoritative regional domain list from `SERVER_ROUTING_PRESETS`."""
    from modules.api_client import SERVER_ROUTING_PRESETS

    code = str(region or "").strip().upper()
    if code not in SERVER_DNS_REGIONS or code not in SERVER_ROUTING_PRESETS:
        raise ServerDnsValidationError(
            f"Unsupported DNS split region {region!r}; expected one of: {', '.join(sorted(SERVER_DNS_REGIONS))}"
        )
    domains = list(SERVER_ROUTING_PRESETS[code]["domains"])
    if not domains:
        raise ServerDnsValidationError(f"Region {code!r} defines no domains in SERVER_ROUTING_PRESETS")
    return domains


def region_required_geosite(region: str) -> list[str]:
    """Return required GeoSite category names (without `geosite:` prefix) for `region`."""
    from modules.api_client import SERVER_ROUTING_PRESETS

    code = str(region or "").strip().upper()
    if code not in SERVER_DNS_REGIONS or code not in SERVER_ROUTING_PRESETS:
        raise ServerDnsValidationError(f"Unsupported DNS split region {region!r}")
    return list(SERVER_ROUTING_PRESETS[code]["geosite"])


def _parse_doh_url_parts(raw_url: str, *, allow_https_local: bool = False) -> tuple[str, str, int, str]:
    """Parse and validate a DoH URL without leaking credentials in error messages."""
    if not isinstance(raw_url, str) or not raw_url.strip():
        raise ServerDnsValidationError("DoH URL must be a non-empty string")
    text = raw_url.strip()
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in text):
        raise ServerDnsValidationError("DoH URL must not contain whitespace or control characters")

    scheme_sep = text.find("://")
    if scheme_sep <= 0:
        raise ServerDnsValidationError("DoH URL must use the https:// scheme")
    scheme = text[:scheme_sep].lower()
    if scheme == "https+local":
        if not allow_https_local:
            raise ServerDnsValidationError("Operator DoH URL must use https:// (not https+local://)")
        parse_input = "https://" + text[scheme_sep + 3:]
    elif scheme == "https":
        parse_input = text
    else:
        raise ServerDnsValidationError(
            f"Unsupported DNS scheme {scheme!r}; only HTTPS DoH (https://) is allowed"
        )

    parts = urlsplit(parse_input)
    # Reject any embedded credentials strictly without echoing the secret value.
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise ServerDnsValidationError("DoH URL must not contain credentials or userinfo")
    if parts.query or parts.fragment:
        raise ServerDnsValidationError("DoH URL must not contain query parameters or fragments")

    host = parts.hostname
    if not host:
        raise ServerDnsValidationError("DoH URL must include a valid host")
    try:
        port = parts.port if parts.port is not None else 443
    except ValueError as exc:
        raise ServerDnsValidationError("DoH URL contains an invalid port") from exc
    if not (1 <= port <= 65535):
        raise ServerDnsValidationError(f"DoH URL port {port} is out of range 1..65535")

    path = parts.path or "/dns-query"
    if not path.startswith("/"):
        raise ServerDnsValidationError("DoH URL path must start with '/'")

    canonical_url = f"https://{_format_url_authority(host, port)}{path}"
    return canonical_url, host, port, path


def resolve_host_ips_strict(host: str, port: int = 443) -> list[str]:
    """Resolve a DoH hostname to public/permitted IPs before connecting or mutating profiles."""
    try:
        infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise ServerDnsValidationError(f"Could not resolve DoH hostname {host!r}: {exc}") from exc
    ips: list[str] = []
    for _family, _socktype, _proto, _canon, sockaddr in infos:
        raw_ip = str(sockaddr[0]).split("%", 1)[0]
        try:
            addr = ipaddress.ip_address(raw_ip)
        except ValueError:
            continue
        if is_prohibited_doh_ip(addr):
            raise ServerDnsValidationError(
                f"DoH hostname {host!r} resolved to prohibited/private address {addr}"
            )
        canonical = str(addr)
        if canonical not in ips:
            ips.append(canonical)
    if not ips:
        raise ServerDnsValidationError(f"DoH hostname {host!r} resolved to no usable IP addresses")
    return ips


def validate_custom_doh_url(
    raw_url: str,
    *,
    resolver=None,
) -> dict[str, Any]:
    """Validate one operator-supplied DoH URL and pin validated IPs for domain hosts."""
    canonical_url, host, port, _path = _parse_doh_url_parts(raw_url, allow_https_local=False)
    try:
        addr = ipaddress.ip_address(host)
    except ValueError:
        addr = None

    if addr is not None:
        if is_prohibited_doh_ip(addr):
            raise ServerDnsValidationError(
                f"DoH address {addr} is loopback, private, link-local, CGNAT, NAT64, or reserved"
            )
        return {
            "url": canonical_url,
            "ips": [str(addr)],
            "ipMode": "local",
        }

    # Domain-based DoH URL: validate hostname syntax and resolve before any connection.
    clean_host = host.rstrip(".").lower()
    if not clean_host or "." not in clean_host:
        raise ServerDnsValidationError(f"DoH hostname {host!r} must be a fully qualified domain name")
    resolved = (resolver or resolve_host_ips_strict)(clean_host, port)
    checked_ips: list[str] = []
    for item in resolved:
        ip_obj = ipaddress.ip_address(str(item).strip())
        if is_prohibited_doh_ip(ip_obj):
            raise ServerDnsValidationError(
                f"DoH hostname {clean_host!r} resolved to prohibited/private address {ip_obj}"
            )
        s_ip = str(ip_obj)
        if s_ip not in checked_ips:
            checked_ips.append(s_ip)
    if not checked_ips:
        raise ServerDnsValidationError(f"DoH hostname {clean_host!r} resolved to no usable IP addresses")
    return {
        "url": canonical_url,
        "ips": checked_ips,
        "ipMode": "pinned",
    }


def validate_custom_doh_servers(raw_urls: Iterable[str], *, resolver=None) -> list[dict[str, Any]]:
    """Validate and deduplicate a non-empty list of operator-supplied DoH URLs."""
    if isinstance(raw_urls, str):
        items = [part.strip() for part in raw_urls.split(",") if part.strip()]
    else:
        items = [str(item).strip() for item in (raw_urls or []) if str(item).strip()]
    if not items:
        raise ServerDnsValidationError("At least one HTTPS DoH URL is required")
    result: list[dict[str, Any]] = []
    seen: set[tuple[str, tuple[str, ...], str]] = set()
    for raw in items:
        entry = validate_custom_doh_url(raw, resolver=resolver)
        key = (entry["url"], tuple(entry["ips"]), entry["ipMode"])
        if key not in seen:
            seen.add(key)
            result.append(entry)
    return result


def normalize_server_descriptor(raw: Any, *, allow_https_local: bool = True) -> dict[str, Any]:
    """Validate a stored or catalog server descriptor `{url, ips, ipMode}`."""
    if not isinstance(raw, dict):
        raise ServerDnsValidationError("DoH server descriptor must be a JSON object")
    canonical_url, host, _port, _path = _parse_doh_url_parts(
        str(raw.get("url") or ""), allow_https_local=allow_https_local
    )
    ip_mode = str(raw.get("ipMode") or "").strip().lower()
    if ip_mode not in ("local", "pinned"):
        raise ServerDnsValidationError(f"Unsupported DoH ipMode {ip_mode!r}")

    raw_ips = raw.get("ips")
    if not isinstance(raw_ips, list) or not raw_ips:
        raise ServerDnsValidationError("DoH server descriptor requires a non-empty 'ips' list")
    ips: list[str] = []
    for item in raw_ips:
        try:
            addr = ipaddress.ip_address(str(item).strip())
        except ValueError as exc:
            raise ServerDnsValidationError(f"Invalid IP {item!r} in DoH server descriptor") from exc
        if is_prohibited_doh_ip(addr):
            raise ServerDnsValidationError(f"Prohibited/private IP {addr} in DoH server descriptor")
        s_ip = str(addr)
        if s_ip not in ips:
            ips.append(s_ip)

    if ip_mode == "local":
        try:
            host_ip = ipaddress.ip_address(host)
        except ValueError as exc:
            raise ServerDnsValidationError(
                f"DoH server with ipMode='local' must use a literal IP host, got {host!r}"
            ) from exc
        if is_prohibited_doh_ip(host_ip):
            raise ServerDnsValidationError(f"Prohibited/private literal IP {host_ip} in DoH URL")
        ips = [str(host_ip)]

    return {
        "url": canonical_url,
        "ips": ips,
        "ipMode": ip_mode,
    }


def load_server_dns_catalog(catalog_path: str | Path | None = None) -> dict[str, dict[str, Any]]:
    """Load the shipped default catalog or an explicit controlled-environment catalog file."""
    path_str = str(catalog_path or os.environ.get(SERVER_DNS_CATALOG_ENV) or "").strip()
    if not path_str:
        return copy.deepcopy(DEFAULT_SERVER_DNS_CATALOG)

    path = Path(path_str)
    if path.is_symlink() or not path.is_file():
        raise ServerDnsValidationError(f"Server DNS catalog file is missing or unsafe: {path}")
    try:
        raw = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise ServerDnsValidationError(f"Cannot read server DNS catalog {path}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ServerDnsValidationError("Server DNS catalog root must be a JSON object")

    catalog = copy.deepcopy(DEFAULT_SERVER_DNS_CATALOG)
    for key in ("international", "RU", "CN", "IR"):
        if key not in raw:
            continue
        item = raw[key]
        if not isinstance(item, dict):
            raise ServerDnsValidationError(f"Catalog entry {key!r} must be a JSON object")
        verified = bool(item.get("verified", False))
        servers = [
            normalize_server_descriptor(s, allow_https_local=True)
            for s in (item.get("servers") or [])
        ]
        if verified and not servers:
            raise ServerDnsValidationError(f"Verified catalog entry {key!r} must include at least one server")
        catalog[key] = {
            "verified": verified,
            "provider": str(item.get("provider") or catalog[key].get("provider") or ""),
            "probeDomain": str(item.get("probeDomain") or catalog[key].get("probeDomain") or "example.com"),
            "unverifiedReason": str(item.get("unverifiedReason") or ""),
            "servers": servers,
        }
        if item.get("caFile"):
            catalog[key]["caFile"] = str(item["caFile"])
    return catalog


def validate_server_dns_entry(entry: Any) -> dict[str, Any]:
    """Validate one node's `state.json.serverDns` entry."""
    if not isinstance(entry, dict):
        raise ServerDnsStateError("serverDns entry must be a JSON object")
    unknown = set(entry) - SERVER_DNS_STATE_FIELDS
    if unknown:
        raise ServerDnsStateError(
            f"Unexpected field(s) in serverDns entry: {', '.join(sorted(unknown))}"
        )
    missing = SERVER_DNS_STATE_FIELDS - set(entry)
    if missing:
        raise ServerDnsStateError(
            f"Missing required field(s) in serverDns entry: {', '.join(sorted(missing))}"
        )
    version = entry.get("version")
    if type(version) is not int or version != SERVER_DNS_STATE_VERSION:
        raise ServerDnsStateError(
            f"Unsupported serverDns version {version!r}; expected {SERVER_DNS_STATE_VERSION}"
        )
    mode = entry["mode"]
    if mode not in SERVER_DNS_MODES:
        raise ServerDnsStateError(f"Invalid serverDns mode {mode!r}")
    status = entry["status"]
    if status not in SERVER_DNS_STATUSES:
        raise ServerDnsStateError(f"Invalid serverDns status {status!r}")
    source = entry["source"]
    if source not in SERVER_DNS_SOURCES:
        raise ServerDnsStateError(f"Invalid serverDns source {source!r}")
    profile_kind = entry["profileKind"]
    if profile_kind not in SERVER_DNS_PROFILE_KINDS:
        raise ServerDnsStateError(f"Invalid serverDns profileKind {profile_kind!r}")

    reason = entry["reason"]
    if not isinstance(reason, str):
        raise ServerDnsStateError("serverDns reason must be a string")
    confirmed_country = str(entry["confirmedCountry"] or "").strip().upper()
    if confirmed_country and not normalize_country_code(confirmed_country):
        raise ServerDnsStateError(f"Invalid confirmedCountry {confirmed_country!r}")
    region = str(entry["region"] or "").strip().upper()
    if region and region not in SERVER_DNS_REGIONS:
        raise ServerDnsStateError(f"Invalid serverDns region {region!r}")
    profile_uuid = entry["profileUuid"]
    if not isinstance(profile_uuid, str):
        raise ServerDnsStateError("serverDns profileUuid must be a string")
    updated_at = entry["updatedAt"]
    if not isinstance(updated_at, str):
        raise ServerDnsStateError("serverDns updatedAt must be a string")

    try:
        local_servers = [normalize_server_descriptor(s) for s in (entry["localServers"] or [])]
        intl_servers = [normalize_server_descriptor(s) for s in (entry["internationalServers"] or [])]
    except ServerDnsValidationError as exc:
        raise ServerDnsStateError(str(exc)) from exc

    if status == "active":
        if profile_kind in ("combined", "custom-split"):
            if not region:
                raise ServerDnsStateError(f"Active {profile_kind} serverDns requires a region")
            if not local_servers:
                raise ServerDnsStateError(f"Active {profile_kind} serverDns requires non-empty localServers")
            if not intl_servers:
                raise ServerDnsStateError(
                    f"Active {profile_kind} serverDns requires non-empty internationalServers"
                )
        elif profile_kind in ("international", "custom-single"):
            if local_servers:
                raise ServerDnsStateError(f"Active {profile_kind} serverDns must not define localServers")
            if not intl_servers:
                raise ServerDnsStateError(
                    f"Active {profile_kind} serverDns requires non-empty internationalServers"
                )
        elif profile_kind == "system":
            if local_servers or intl_servers:
                raise ServerDnsStateError("System serverDns must not define managed servers")

    return {
        "version": SERVER_DNS_STATE_VERSION,
        "mode": mode,
        "status": status,
        "reason": reason,
        "source": source,
        "confirmedCountry": confirmed_country,
        "region": region,
        "profileKind": profile_kind,
        "localServers": local_servers,
        "internationalServers": intl_servers,
        "profileUuid": profile_uuid,
        "updatedAt": updated_at,
    }


def build_server_dns_state_entry(
    *,
    mode: str,
    status: str,
    source: str,
    confirmed_country: str = "",
    region: str = "",
    profile_kind: str = "system",
    local_servers: list[dict[str, Any]] | None = None,
    international_servers: list[dict[str, Any]] | None = None,
    reason: str = "",
    profile_uuid: str = "",
    updated_at: str | None = None,
) -> dict[str, Any]:
    """Construct and validate a `state.json.serverDns[node_uuid]` record."""
    stamp = updated_at if updated_at is not None else datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return validate_server_dns_entry({
        "version": SERVER_DNS_STATE_VERSION,
        "mode": mode,
        "status": status,
        "reason": reason,
        "source": source,
        "confirmedCountry": normalize_country_code(confirmed_country),
        "region": str(region or "").strip().upper(),
        "profileKind": profile_kind,
        "localServers": list(local_servers or []),
        "internationalServers": list(international_servers or []),
        "profileUuid": str(profile_uuid or ""),
        "updatedAt": stamp,
    })


def get_server_dns_map(state_data: Any) -> dict[str, dict[str, Any]]:
    """Return validated `{node_uuid: entry}` from `state.json`, or `{}` on legacy state."""
    if not isinstance(state_data, dict):
        raise ServerDnsStateError("state.json root must be a JSON object")
    raw_map = state_data.get("serverDns")
    if raw_map is None:
        return {}
    if not isinstance(raw_map, dict):
        raise ServerDnsStateError("state.json serverDns must be a JSON object")
    validated: dict[str, dict[str, Any]] = {}
    for uid, entry in raw_map.items():
        if not isinstance(uid, str) or not uid.strip():
            raise ServerDnsStateError(f"Invalid node UUID key in serverDns: {uid!r}")
        validated[uid] = validate_server_dns_entry(entry)
    return validated


def get_node_server_dns(state_data: Any, node_uuid: str) -> dict[str, Any] | None:
    """Return the stored `serverDns` entry for `node_uuid`, or `None` for legacy unmanaged nodes."""
    if not isinstance(state_data, dict) or "serverDns" not in state_data:
        return None
    dns_map = get_server_dns_map(state_data)
    return dns_map.get(str(node_uuid or "").strip())


def set_node_server_dns(state_data: dict[str, Any], node_uuid: str, entry: dict[str, Any]) -> dict[str, Any]:
    """Validate and assign `state_data['serverDns'][node_uuid]`."""
    uid = str(node_uuid or "").strip()
    if not uid:
        raise ServerDnsStateError("node_uuid is required for serverDns state entry")
    validated = validate_server_dns_entry(entry)
    dns_map = get_server_dns_map(state_data)
    dns_map[uid] = validated
    state_data["serverDns"] = dns_map
    return validated


def plan_auto_server_dns(
    confirmed_country: str,
    *,
    source: str,
    profile_uuid: str = "",
    catalog: dict[str, dict[str, Any]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Compute the automatic server DNS plan for a node's confirmed exit country.

    Returns `(entry, meta)` where `entry` is a valid `serverDns` state record and
    `meta` carries probe domains and verification context.
    """
    cat = catalog if catalog is not None else load_server_dns_catalog()
    cc = normalize_country_code(confirmed_country)
    if not cc:
        entry = build_server_dns_state_entry(
            mode="auto",
            status="inactive",
            source="unconfirmed",
            confirmed_country="",
            region="",
            profile_kind="system",
            reason="unconfirmed_country: node exit country was not confirmed; keeping system DNS",
            profile_uuid=profile_uuid,
        )
        return entry, {"probeDomains": {}, "requiresGeosite": []}

    intl_cat = cat.get("international") or {}
    if not intl_cat.get("verified") or not intl_cat.get("servers"):
        reason = intl_cat.get("unverifiedReason") or "International DoH group is not verified"
        entry = build_server_dns_state_entry(
            mode="auto",
            status="rejected",
            source=source,
            confirmed_country=cc,
            region=cc if cc in SERVER_DNS_REGIONS else "",
            profile_kind="system",
            reason=f"unverified_international: {reason}",
            profile_uuid=profile_uuid,
        )
        return entry, {"probeDomains": {}, "requiresGeosite": []}

    if cc in SERVER_DNS_REGIONS:
        reg_cat = cat.get(cc) or {}
        if not reg_cat.get("verified") or not reg_cat.get("servers"):
            reason = reg_cat.get("unverifiedReason") or f"Regional DoH group for {cc} is not verified"
            entry = build_server_dns_state_entry(
                mode="auto",
                status="rejected",
                source=source,
                confirmed_country=cc,
                region=cc,
                profile_kind="system",
                reason=f"unverified_region:{cc}: {reason}",
                profile_uuid=profile_uuid,
            )
            return entry, {"probeDomains": {}, "requiresGeosite": region_required_geosite(cc)}

        entry = build_server_dns_state_entry(
            mode="auto",
            status="active",
            source=source,
            confirmed_country=cc,
            region=cc,
            profile_kind="combined",
            local_servers=copy.deepcopy(reg_cat["servers"]),
            international_servers=copy.deepcopy(intl_cat["servers"]),
            reason="",
            profile_uuid=profile_uuid,
        )
        return entry, {
            "probeDomains": {
                "local": str(reg_cat.get("probeDomain") or "example.com"),
                "international": str(intl_cat.get("probeDomain") or "example.com"),
            },
            "requiresGeosite": region_required_geosite(cc),
            "caFile": reg_cat.get("caFile") or intl_cat.get("caFile") or "",
        }

    entry = build_server_dns_state_entry(
        mode="auto",
        status="active",
        source=source,
        confirmed_country=cc,
        region="",
        profile_kind="international",
        local_servers=[],
        international_servers=copy.deepcopy(intl_cat["servers"]),
        reason="",
        profile_uuid=profile_uuid,
    )
    return entry, {
        "probeDomains": {
            "international": str(intl_cat.get("probeDomain") or "example.com"),
        },
        "requiresGeosite": [],
        "caFile": intl_cat.get("caFile") or "",
    }


def plan_operator_server_dns(
    mode: str,
    *,
    confirmed_country: str = "",
    region: str = "",
    servers: Iterable[str] | None = None,
    local_servers: Iterable[str] | None = None,
    profile_uuid: str = "",
    catalog: dict[str, dict[str, Any]] | None = None,
    resolver=None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Build a validated candidate `serverDns` entry for an explicit operator mode."""
    cat = catalog if catalog is not None else load_server_dns_catalog()
    cc = normalize_country_code(confirmed_country)

    if mode == "auto":
        if not cc:
            raise ServerDnsUnavailableError(
                "Node has no confirmed or stored exit countryCode; choose international, regional, custom, or system mode."
            )
        entry, meta = plan_auto_server_dns(cc, source="stored-country", profile_uuid=profile_uuid, catalog=cat)
        if entry["status"] != "active":
            raise ServerDnsUnavailableError(entry["reason"] or f"Automatic DNS profile is unavailable for {cc}")
        return entry, meta

    if mode == "system":
        entry = build_server_dns_state_entry(
            mode="system",
            status="active",
            source="operator",
            confirmed_country=cc,
            region="",
            profile_kind="system",
            local_servers=[],
            international_servers=[],
            reason="operator_system",
            profile_uuid=profile_uuid,
        )
        return entry, {"probeDomains": {}, "requiresGeosite": []}

    intl_cat = cat.get("international") or {}

    if mode == "international":
        if not intl_cat.get("verified") or not intl_cat.get("servers"):
            raise ServerDnsUnavailableError(
                intl_cat.get("unverifiedReason") or "International DoH group is not verified"
            )
        entry = build_server_dns_state_entry(
            mode="international",
            status="active",
            source="operator",
            confirmed_country=cc,
            region="",
            profile_kind="international",
            local_servers=[],
            international_servers=copy.deepcopy(intl_cat["servers"]),
            reason="",
            profile_uuid=profile_uuid,
        )
        return entry, {
            "probeDomains": {"international": str(intl_cat.get("probeDomain") or "example.com")},
            "requiresGeosite": [],
            "caFile": intl_cat.get("caFile") or "",
        }

    if mode == "regional":
        reg = str(region or "").strip().upper()
        if reg not in SERVER_DNS_REGIONS:
            raise ServerDnsValidationError(
                f"Regional mode requires one of: {', '.join(sorted(SERVER_DNS_REGIONS))}"
            )
        if not intl_cat.get("verified") or not intl_cat.get("servers"):
            raise ServerDnsUnavailableError(
                intl_cat.get("unverifiedReason") or "International DoH group is not verified"
            )
        reg_cat = cat.get(reg) or {}
        if not reg_cat.get("verified") or not reg_cat.get("servers"):
            reason = reg_cat.get("unverifiedReason") or f"Regional DoH group for {reg} is not verified"
            raise ServerDnsUnavailableError(f"unverified_region:{reg}: {reason}")
        entry = build_server_dns_state_entry(
            mode="regional",
            status="active",
            source="operator",
            confirmed_country=cc,
            region=reg,
            profile_kind="combined",
            local_servers=copy.deepcopy(reg_cat["servers"]),
            international_servers=copy.deepcopy(intl_cat["servers"]),
            reason="",
            profile_uuid=profile_uuid,
        )
        return entry, {
            "probeDomains": {
                "local": str(reg_cat.get("probeDomain") or "example.com"),
                "international": str(intl_cat.get("probeDomain") or "example.com"),
            },
            "requiresGeosite": region_required_geosite(reg),
            "caFile": reg_cat.get("caFile") or intl_cat.get("caFile") or "",
        }

    if mode == "custom":
        validated_general = validate_custom_doh_servers(servers or [], resolver=resolver)
        reg = str(region or "").strip().upper()
        has_local = bool(local_servers)
        if reg and not has_local:
            raise ServerDnsValidationError(
                "Custom split mode with --region requires a non-empty --local-servers group"
            )
        if has_local and not reg:
            raise ServerDnsValidationError(
                "Custom split mode with --local-servers requires --region (RU, CN, or IR)"
            )
        if reg:
            if reg not in SERVER_DNS_REGIONS:
                raise ServerDnsValidationError(
                    f"Custom split region must be one of: {', '.join(sorted(SERVER_DNS_REGIONS))}"
                )
            validated_local = validate_custom_doh_servers(local_servers or [], resolver=resolver)
            reg_cat = cat.get(reg) or {}
            entry = build_server_dns_state_entry(
                mode="custom",
                status="active",
                source="operator",
                confirmed_country=cc,
                region=reg,
                profile_kind="custom-split",
                local_servers=validated_local,
                international_servers=validated_general,
                reason="",
                profile_uuid=profile_uuid,
            )
            return entry, {
                "probeDomains": {
                    "local": str(reg_cat.get("probeDomain") or "example.com"),
                    "international": str(intl_cat.get("probeDomain") or "example.com"),
                },
                "requiresGeosite": region_required_geosite(reg),
                "caFile": reg_cat.get("caFile") or intl_cat.get("caFile") or "",
            }

        entry = build_server_dns_state_entry(
            mode="custom",
            status="active",
            source="operator",
            confirmed_country=cc,
            region="",
            profile_kind="custom-single",
            local_servers=[],
            international_servers=validated_general,
            reason="",
            profile_uuid=profile_uuid,
        )
        return entry, {
            "probeDomains": {"international": str(intl_cat.get("probeDomain") or "example.com")},
            "requiresGeosite": [],
            "caFile": intl_cat.get("caFile") or "",
        }

    raise ServerDnsValidationError(
        f"Unsupported DNS mode {mode!r}; expected one of: {', '.join(sorted(SERVER_DNS_MODES))}"
    )


def _strip_managed_doh_artifacts(config: dict[str, Any]) -> None:
    """Remove previously compiled internal DoH bootstrap outbounds and routing rules."""
    outbounds = config.get("outbounds")
    if isinstance(outbounds, list):
        config["outbounds"] = [
            ob for ob in outbounds
            if not (isinstance(ob, dict) and is_managed_doh_outbound_tag(ob.get("tag")))
        ]
    routing = config.get("routing")
    if isinstance(routing, dict) and isinstance(routing.get("rules"), list):
        routing["rules"] = [
            rule for rule in routing["rules"]
            if not is_managed_doh_rule(rule)
        ]


def _set_direct_force_ip(config: dict[str, Any], *, force_ip: bool) -> None:
    """Set or remove `streamSettings.sockopt.domainStrategy = 'ForceIP'` on DIRECT Freedom."""
    for ob in config.get("outbounds") or []:
        if not isinstance(ob, dict) or ob.get("tag") != "DIRECT":
            continue
        if force_ip:
            stream = ob.get("streamSettings")
            stream = copy.deepcopy(stream) if isinstance(stream, dict) else {}
            sockopt = stream.get("sockopt")
            sockopt = copy.deepcopy(sockopt) if isinstance(sockopt, dict) else {}
            sockopt["domainStrategy"] = "ForceIP"
            stream["sockopt"] = sockopt
            ob["streamSettings"] = stream
        else:
            stream = ob.get("streamSettings")
            if isinstance(stream, dict):
                sockopt = stream.get("sockopt")
                if isinstance(sockopt, dict):
                    sockopt.pop("domainStrategy", None)
                    if not sockopt:
                        stream.pop("sockopt", None)
                if not stream:
                    ob.pop("streamSettings", None)


def is_managed_dns_active(dns_entry: dict[str, Any] | None) -> bool:
    """Return True when `dns_entry` activates Xray built-in DoH resolution."""
    if not isinstance(dns_entry, dict):
        return False
    return (
        dns_entry.get("status") == "active"
        and dns_entry.get("profileKind") in ("combined", "international", "custom-single", "custom-split")
    )


def apply_server_dns_to_config(
    raw_config: dict[str, Any] | str,
    dns_entry: dict[str, Any] | None,
) -> dict[str, Any] | str:
    """Apply or clear managed Xray DoH DNS and DIRECT Freedom ForceIP on a compiled config.

    - When `dns_entry` is `None` (legacy node without a managed DNS decision),
      any existing unmanaged `dns` block is preserved verbatim and DIRECT keeps
      its previous resolution strategy without `ForceIP`.
    - When `dns_entry` is explicit `system` mode, managed `dns`, internal DoH
      bootstrap outbounds/rules, and DIRECT `ForceIP` are removed cleanly.
    - When `dns_entry` is `inactive` or `rejected`, managed DoH artifacts are
      removed and DIRECT `ForceIP` is cleared, while any pre-existing unmanaged
      `dns` block on a legacy profile is not overwritten.
    - When `dns_entry` is `active` with DoH groups, `dns`, `DIRECT` `ForceIP`,
      and any pinned domain-cert DoH bootstrap outbounds/rules are compiled
      deterministically without altering client routing rules, permissions,
      trunks, or `routing.domainStrategy`.
    """
    was_string = isinstance(raw_config, str)
    config = json.loads(raw_config) if was_string else copy.deepcopy(raw_config)
    if not isinstance(config, dict):
        raise ServerDnsValidationError("Xray config root must be a JSON object")

    if dns_entry is None:
        # Legacy unmanaged node: never invent or overwrite an unmanaged `dns` block.
        return json.dumps(config, indent=2) if was_string else config

    norm = validate_server_dns_entry(dns_entry)
    _strip_managed_doh_artifacts(config)

    if norm["mode"] == "system" or (norm["status"] == "active" and norm["profileKind"] == "system"):
        config.pop("dns", None)
        _set_direct_force_ip(config, force_ip=False)
        return json.dumps(config, indent=2) if was_string else config

    if norm["status"] != "active":
        # Rejected / inactive automatic selection: do not force built-in DNS,
        # and do not clobber a pre-existing unmanaged `dns` block if one exists.
        _set_direct_force_ip(config, force_ip=False)
        return json.dumps(config, indent=2) if was_string else config

    split_mode = norm["profileKind"] in ("combined", "custom-split")
    local_domains = region_domains(norm["region"]) if split_mode else []
    if split_mode and (not norm["localServers"] or not norm["internationalServers"]):
        raise ServerDnsValidationError(
            "Combined/split DoH profile requires non-empty local and international server groups"
        )
    if not norm["internationalServers"]:
        raise ServerDnsValidationError("Active DoH profile requires a non-empty general/international server group")

    dns_servers: list[dict[str, Any]] = []
    doh_outbounds: list[dict[str, Any]] = []
    doh_rules: list[dict[str, Any]] = []
    doh_inbound_tags: list[str] = []

    def _emit_group(group_name: str, group_servers: list[dict[str, Any]], *, domains: list[str], skip_fallback: bool):
        counter = 0
        for srv in group_servers:
            canonical_url, host, port, _path = _parse_doh_url_parts(srv["url"], allow_https_local=True)
            if srv["ipMode"] == "local":
                item: dict[str, Any] = {
                    "address": _to_https_local_url(canonical_url),
                    "skipFallback": skip_fallback,
                }
                if domains:
                    item["domains"] = list(domains)
                dns_servers.append(item)
            else:
                for pinned_ip in srv["ips"]:
                    in_tag = f"{MANAGED_DOH_INBOUND_PREFIX}{group_name}-{counter}"
                    out_tag = f"{MANAGED_DOH_OUTBOUND_PREFIX}{group_name}-{counter}"
                    counter += 1
                    item = {
                        "address": canonical_url,
                        "skipFallback": skip_fallback,
                        "tag": in_tag,
                    }
                    if domains:
                        item["domains"] = list(domains)
                    dns_servers.append(item)
                    doh_inbound_tags.append(in_tag)
                    doh_outbounds.append({
                        "tag": out_tag,
                        "protocol": "freedom",
                        "settings": {
                            "redirect": _format_host_port(pinned_ip, port),
                        },
                    })
                    doh_rules.append({
                        "type": "field",
                        "inboundTag": [in_tag],
                        "domain": [f"full:{host.lower()}"],
                        "port": str(port),
                        "network": "tcp",
                        "outboundTag": out_tag,
                    })

    if split_mode:
        _emit_group("local", norm["localServers"], domains=local_domains, skip_fallback=True)
    _emit_group("intl", norm["internationalServers"], domains=[], skip_fallback=False)

    existing_dns = config.get("dns") if isinstance(config.get("dns"), dict) else {}
    strategy = str(os.environ.get("GOWAVE_DNS_QUERY_STRATEGY") or "").strip()
    if strategy not in ("UseIP", "UseIPv4", "UseIPv6"):
        previous_strategy = str(existing_dns.get("queryStrategy") or "").strip()
        strategy = previous_strategy if previous_strategy in ("UseIP", "UseIPv4", "UseIPv6") else "UseIPv4"
    config["dns"] = {
        "queryStrategy": strategy,
        "disableCache": False,
        "disableFallback": False,
        "disableFallbackIfMatch": True,
        "enableParallelQuery": False,
        "servers": dns_servers,
    }
    _set_direct_force_ip(config, force_ip=True)

    if doh_outbounds:
        outbounds = list(config.get("outbounds") or [])
        # Place internal DoH bootstrap outbounds after BLOCK/DIRECT/trunks so
        # outbounds[0] (BLOCK in protected mode, DIRECT in normal mode) never moves.
        outbounds.extend(doh_outbounds)
        config["outbounds"] = outbounds

    if doh_rules:
        from modules.api_client import _is_api_rule

        routing = dict(config.get("routing") or {})
        existing_rules = list(routing.get("rules") or [])
        api_rules = [r for r in existing_rules if _is_api_rule(r)]
        rest_rules = [r for r in existing_rules if not _is_api_rule(r)]
        catch_all_block = {
            "type": "field",
            "inboundTag": list(doh_inbound_tags),
            "outboundTag": "BLOCK",
        }
        routing["rules"] = [*api_rules, *doh_rules, catch_all_block, *rest_rules]
        config["routing"] = routing

    return json.dumps(config, indent=2) if was_string else config


def extract_dns_geosite_refs(config: dict[str, Any] | str) -> list[str]:
    """Return `geosite:*` tags referenced inside `config['dns']['servers'][*]['domains']`."""
    try:
        doc = json.loads(config) if isinstance(config, str) else config
    except ValueError:
        return []
    if not isinstance(doc, dict):
        return []
    dns_cfg = doc.get("dns")
    if not isinstance(dns_cfg, dict):
        return []
    found: list[str] = []
    for srv in dns_cfg.get("servers") or []:
        if not isinstance(srv, dict):
            continue
        for dom in srv.get("domains") or []:
            if isinstance(dom, str) and dom.startswith("geosite:") and dom not in found:
                found.append(dom)
    return found


# ---------------------------------------------------------------------------
# Live RFC 8484 DoH probing (executes real TLS + wire DNS query from the node)
# ---------------------------------------------------------------------------

def _encode_dns_query(domain: str, qtype: int = 1) -> tuple[int, bytes]:
    txid = random.randint(1, 65534)
    labels = [part.encode("idna") for part in domain.strip(".").split(".") if part]
    if not labels:
        raise ServerDnsValidationError(f"Invalid probe domain {domain!r}")
    qname = b"".join(bytes([len(lbl)]) + lbl for lbl in labels) + b"\x00"
    header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
    question = qname + struct.pack("!HH", qtype, 1)
    return txid, header + question


def _parse_dns_response_header(payload: bytes, expected_txid: int) -> dict[str, int]:
    if len(payload) < 12:
        raise ServerDnsError(f"Short DNS wire response ({len(payload)} bytes)")
    txid, flags, _qdcount, ancount, nscount, arcount = struct.unpack("!HHHHHH", payload[:12])
    if txid != expected_txid:
        raise ServerDnsError(f"DNS response txid mismatch ({txid} != {expected_txid})")
    qr = (flags >> 15) & 1
    if qr != 1:
        raise ServerDnsError("DNS response does not have QR=1")
    rcode = flags & 0x0F
    return {
        "txid": txid,
        "rcode": rcode,
        "ancount": ancount,
        "nscount": nscount,
        "arcount": arcount,
    }


def probe_doh_server(
    server: dict[str, Any],
    domain: str = "example.com",
    *,
    timeout_s: float = 5.0,
    ca_file: str | None = None,
) -> dict[str, Any]:
    """Perform a real RFC 8484 HTTPS POST DoH probe with strict TLS verification."""
    norm = normalize_server_descriptor(server, allow_https_local=True)
    canonical_url, host, port, path = _parse_doh_url_parts(norm["url"], allow_https_local=True)
    txid, wire_query = _encode_dns_query(domain, qtype=1)

    ctx = ssl.create_default_context(cafile=ca_file if ca_file else None)
    ctx.check_hostname = True
    ctx.verify_mode = ssl.CERT_REQUIRED

    connect_ips = list(norm["ips"])
    attempts: list[dict[str, Any]] = []
    last_error = ""

    for target_ip in connect_ips:
        raw_sock = None
        tls_sock = None
        try:
            raw_sock = socket.create_connection((target_ip, port), timeout=timeout_s)
            tls_sock = ctx.wrap_socket(raw_sock, server_hostname=host)
            host_header = _format_url_authority(host, port)
            conn = http.client.HTTPSConnection(host_header, timeout=timeout_s, context=ctx)
            conn.sock = tls_sock
            conn.request(
                "POST",
                path,
                body=wire_query,
                headers={
                    "Host": host_header,
                    "Content-Type": "application/dns-message",
                    "Accept": "application/dns-message",
                    "Connection": "close",
                },
            )
            resp = conn.getresponse()
            body = resp.read(65536)
            conn.close()
            if resp.status != 200:
                last_error = f"HTTP {resp.status}"
                attempts.append({"ip": target_ip, "ok": False, "error": last_error})
                continue
            parsed = _parse_dns_response_header(body, txid)
            if parsed["rcode"] != 0:
                last_error = f"DNS rcode={parsed['rcode']}"
                attempts.append({"ip": target_ip, "ok": False, "error": last_error, "rcode": parsed["rcode"]})
                continue
            attempts.append({
                "ip": target_ip,
                "ok": True,
                "rcode": parsed["rcode"],
                "ancount": parsed["ancount"],
            })
            return {
                "url": canonical_url,
                "ip": target_ip,
                "ipMode": norm["ipMode"],
                "domain": domain,
                "ok": True,
                "rcode": parsed["rcode"],
                "ancount": parsed["ancount"],
                "attempts": attempts,
            }
        except Exception as exc:
            last_error = f"{type(exc).__name__}: {exc}"
            attempts.append({"ip": target_ip, "ok": False, "error": last_error})
        finally:
            for sock in (tls_sock, raw_sock):
                if sock is not None:
                    try:
                        sock.close()
                    except OSError:
                        pass

    return {
        "url": canonical_url,
        "ip": connect_ips[0] if connect_ips else "",
        "ipMode": norm["ipMode"],
        "domain": domain,
        "ok": False,
        "error": last_error or "DoH probe failed",
        "attempts": attempts,
    }


def probe_server_dns_groups(
    dns_entry: dict[str, Any] | None,
    *,
    probe_domains: dict[str, str] | None = None,
    timeout_s: float = 5.0,
    ca_file: str | None = None,
) -> dict[str, Any]:
    """Probe every active DoH group defined by `dns_entry` from the current host."""
    if not is_managed_dns_active(dns_entry):
        return {
            "active": False,
            "ok": True,
            "groups": {},
        }
    assert dns_entry is not None
    domains = dict(probe_domains or {})
    groups_report: dict[str, Any] = {}
    all_ok = True

    if dns_entry.get("profileKind") in ("combined", "custom-split"):
        reg = str(dns_entry.get("region") or "")
        default_local_domain = {"RU": "ya.ru", "CN": "baidu.com", "IR": "irnic.ir"}.get(reg, "example.com")
        local_domain = str(domains.get("local") or default_local_domain)
        local_results = [
            probe_doh_server(srv, local_domain, timeout_s=timeout_s, ca_file=ca_file)
            for srv in (dns_entry.get("localServers") or [])
        ]
        local_ok = any(r["ok"] for r in local_results)
        groups_report["local"] = {
            "region": reg,
            "domain": local_domain,
            "ok": local_ok,
            "servers": local_results,
        }
        if not local_ok:
            all_ok = False

    intl_domain = str(domains.get("international") or "example.com")
    intl_results = [
        probe_doh_server(srv, intl_domain, timeout_s=timeout_s, ca_file=ca_file)
        for srv in (dns_entry.get("internationalServers") or [])
    ]
    intl_ok = any(r["ok"] for r in intl_results)
    groups_report["international"] = {
        "domain": intl_domain,
        "ok": intl_ok,
        "servers": intl_results,
    }
    if not intl_ok:
        all_ok = False

    return {
        "active": True,
        "ok": all_ok,
        "groups": groups_report,
    }
