#!/usr/bin/env python3
"""GoWave REST API provisioning client, state reconciliation, and profile manager.
Adheres strictly to API_CONTRACTS.md and Section 2 of design.md.
"""
import base64
import copy
import hashlib
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import ssl
import stat
import string
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

REPO_ROOT = Path(__file__).resolve().parent.parent
XRAY_ASSETS_DIR = REPO_ROOT / "assets" / "xray"

# Xray REALITY servers reject ClientHellos without an X25519MLKEM768 key share
# since Xray v26.9.9 (github.com/xtls/reality 20260908062103). Mihomo clients
# only send the hybrid share when the proxy carries support-x25519mlkem768,
# which GoWave emits from the Host record flag mihomoX25519.
REALITY_MLKEM_MIN_XRAY_VERSION = (26, 9, 9)

DEFAULT_GEODATA_SOURCE = "XTLS/Xray-rules-dat"
PINNED_GEODATA_RELEASE = "20261227220010"
GEOIP_SOURCE = "XTLS/Xray-rules-dat"
GEOIP_RELEASE = "20261227220010"
GEOIP_LITE_URL = (
    "https://github.com/XTLS/Xray-rules-dat/releases/download/20261227220010/geoip-lite.dat.gz"
)
GEOIP_LITE_SHA256 = "4e6688f260ff41606b85921c243ed579d0e5cc9c6194b0ff876fc0c9e2ae80ec"
GEOIP_SHA256 = "1020cc2400c0091965a77df19440779a5a24210177addab8018ff9d2138529e7"
GEOSITE_SOURCE = "Loyalsoldier/v2ray-rules-dat"
GEOSITE_RELEASE = "202612290344"
GEOSITE_URL = (
    "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/202612290344/geosite.dat"
)
GEOSITE_SHA256 = "ec84273c9e8512618f0d0afd3b582034b35748b64d903990ba48eb7e9af694dd"
#: Legacy aliases kept for state/diagnostics readers; both providers carry their own pin.
PINNED_GEOSITE_SHA256 = GEOSITE_SHA256
PINNED_GEOIP_SHA256 = GEOIP_SHA256
ADS_BLOCK_DOMAIN_RULE = "geosite:category-ads-all"
GEOIP_PRIVATE_RULE = "geoip:private"
DEFAULT_GEODATA_CRON = "@every 15m"
GEODATA_ASSETS = (
    {"url": GEOIP_LITE_URL, "file": "geoip.dat"},
    {"url": GEOSITE_URL, "file": "geosite.dat"},
)
XRAY_GEODATA_PREFIX = b"\x12\x01\x00"
PROTOCOL_PACKS = (1, 2, 3, 4)
MANDATORY_BLOCK_IPS = ()
LEGACY_MANDATORY_BLOCK_IPS = (
    "127.0.0.0/8",
    "10.0.0.0/8",
    "172.16.0.0/12",
    "192.168.0.0/16",
    "169.254.0.0/16",
    "100.64.0.0/10",
    "::1/128",
    "fc00::/7",
    "fe80::/10",
)

SERVER_ROUTING_LIST_KEYS = (
    "directDomains",
    "directIps",
    "blockDomains",
    "blockIps",
)
MAX_SERVER_ROUTING_RULES_FILE_BYTES = 1024 * 1024
MAX_SERVER_ROUTING_RULES = 10000

SERVER_ROUTING_PRESETS = {
    "off": {
        "domains": (),
        "ips": (),
        "geosite": (),
        "geoip": (),
    },
    "RU": {
        "domains": (
            "domain:ru",
            "domain:su",
            "domain:xn--p1ai",
            "domain:xn--p1acf",
            "domain:xn--80asehdb",
            "domain:xn--c1avg",
            "domain:xn--80aswg",
            "domain:xn--80adxhks",
            "domain:moscow",
            "domain:xn--d1acj3b",
            "geosite:category-ru",
        ),
        "ips": ("geoip:ru",),
        "geosite": ("category-ru",),
        "geoip": ("ru",),
    },
    "CN": {
        "domains": ("geosite:cn",),
        "ips": ("geoip:cn",),
        "geosite": ("cn",),
        "geoip": ("cn",),
    },
    "IR": {
        "domains": ("domain:ir", "geosite:category-ir"),
        "ips": ("geoip:ir",),
        "geosite": ("category-ir",),
        "geoip": ("ir",),
    },
}

_DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_API_INBOUND_TAGS = frozenset({"api", "GOWAVE_NODE_API_INBOUND"})
_API_OUTBOUND_TAGS = frozenset({"api", "GOWAVE_NODE_API"})

SERVER_ROUTING_STATE_VERSION = 1
SERVER_ROUTING_STATE_FIELDS = frozenset({
    "version",
    "preset",
    "directDomains",
    "directIps",
    "blockDomains",
    "blockIps",
    "profileUuid",
    "geodataSource",
    "geodataRelease",
    "geodataPublishedAt",
    "geositeSha256",
    "geoipSha256",
})


class ServerRoutingValidationError(ValueError):
    """Raised when server routing preset, rule, or rules-file input fails validation."""


def _dedup_preserve_order(items):
    """Return a list of unique items preserving their first-seen order."""
    seen = set()
    result = []
    for item in items:
        if item not in seen:
            seen.add(item)
            result.append(item)
    return result


def validate_server_routing_preset(preset):
    """Validate an exact geographic whitelist preset name."""
    if not isinstance(preset, str) or preset not in SERVER_ROUTING_PRESETS:
        supported = ", ".join(SERVER_ROUTING_PRESETS)
        raise ServerRoutingValidationError(
            f"Unsupported server routing preset {preset!r}; expected one of: {supported}"
        )
    return preset


def validate_custom_domain_rule(raw):
    """Validate and canonicalize a custom domain rule (`domain:<name>` or `full:<name>`)."""
    if not isinstance(raw, str) or not raw:
        raise ServerRoutingValidationError("Domain rule must be a non-empty string")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw):
        raise ServerRoutingValidationError(f"Domain rule contains whitespace or control characters: {raw!r}")
    prefix, sep, rest = raw.partition(":")
    if sep != ":" or prefix not in ("domain", "full") or not rest:
        raise ServerRoutingValidationError(
            f"Domain rule {raw!r} must begin with 'domain:' or 'full:'"
        )
    if any(ch in rest for ch in (":", "/", "?", "#", "@", "*", "\\")):
        raise ServerRoutingValidationError(f"Domain rule {raw!r} contains disallowed URL, port, or wildcard syntax")
    if rest.endswith("."):
        rest = rest[:-1]
    if not rest or rest.startswith(".") or rest.endswith(".") or ".." in rest:
        raise ServerRoutingValidationError(f"Domain rule {raw!r} has an empty or invalid label")

    ascii_labels = []
    for label in rest.split("."):
        lowered = label.lower()
        if not lowered:
            raise ServerRoutingValidationError(f"Domain rule {raw!r} contains an empty label")
        if not lowered.isascii():
            try:
                lowered = lowered.encode("idna").decode("ascii").lower()
            except UnicodeError as exc:
                raise ServerRoutingValidationError(f"Domain rule {raw!r} has invalid IDN syntax") from exc
        if not _DOMAIN_LABEL_RE.fullmatch(lowered):
            raise ServerRoutingValidationError(f"Domain rule {raw!r} contains invalid DNS label {lowered!r}")
        ascii_labels.append(lowered)

    canonical_name = ".".join(ascii_labels)
    if len(canonical_name) > 253:
        raise ServerRoutingValidationError(f"Domain rule {raw!r} exceeds 253 ASCII characters")
    try:
        ipaddress.ip_address(canonical_name)
    except ValueError:
        pass
    else:
        raise ServerRoutingValidationError(f"Domain rule {raw!r} must not be an IP address")
    return f"{prefix}:{canonical_name}"


def validate_custom_ip_rule(raw):
    """Validate and canonicalize an IPv4/IPv6 literal or CIDR block."""
    if not isinstance(raw, str) or not raw:
        raise ServerRoutingValidationError("IP rule must be a non-empty string")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in raw) or "%" in raw:
        raise ServerRoutingValidationError(f"IP rule contains invalid whitespace, control, or zone characters: {raw!r}")
    try:
        if "/" in raw:
            return str(ipaddress.ip_network(raw, strict=True))
        addr = ipaddress.ip_address(raw)
        return str(ipaddress.ip_network(f"{addr}/{addr.max_prefixlen}", strict=True))
    except ValueError as exc:
        raise ServerRoutingValidationError(f"Invalid IP or CIDR rule {raw!r}: {exc}") from exc


def normalize_server_routing_policy(policy=None):
    """Validate, canonicalize, and deduplicate a node server routing policy."""
    if policy is None:
        policy = {}
    if not isinstance(policy, dict):
        raise ServerRoutingValidationError("Server routing policy must be a JSON object")
    preset = validate_server_routing_preset(policy.get("preset", "off"))

    normalized = {"preset": preset}
    total_count = 0
    for key in SERVER_ROUTING_LIST_KEYS:
        raw_list = policy.get(key, [])
        if not isinstance(raw_list, list):
            raise ServerRoutingValidationError(f"Policy field {key!r} must be a list of strings")
        validator = validate_custom_domain_rule if key.endswith("Domains") else validate_custom_ip_rule
        validated_items = []
        for item in raw_list:
            total_count += 1
            if total_count > MAX_SERVER_ROUTING_RULES:
                raise ServerRoutingValidationError(
                    f"Server routing policy exceeds {MAX_SERVER_ROUTING_RULES} custom rule entries"
                )
            validated_items.append(validator(item))
        normalized[key] = _dedup_preserve_order(validated_items)
    return normalized


def load_server_routing_rules_file(path, existing=None):
    """Safely load, validate, and merge a `--rules-file` JSON document."""
    base = normalize_server_routing_policy(existing) if existing is not None else {
        "preset": "off",
        **{key: [] for key in SERVER_ROUTING_LIST_KEYS},
    }
    try:
        fd = os.open(str(path), os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError as exc:
        raise ServerRoutingValidationError(f"Cannot open rules file {path!r}: {exc}") from exc

    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ServerRoutingValidationError(f"Rules file {path!r} must be a regular file")
        if st.st_size > MAX_SERVER_ROUTING_RULES_FILE_BYTES:
            raise ServerRoutingValidationError(
                f"Rules file {path!r} exceeds {MAX_SERVER_ROUTING_RULES_FILE_BYTES} bytes"
            )
        stream = os.fdopen(fd, "rb")
        fd = -1
        with stream as handle:
            raw_bytes = handle.read(MAX_SERVER_ROUTING_RULES_FILE_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)

    if len(raw_bytes) > MAX_SERVER_ROUTING_RULES_FILE_BYTES:
        raise ServerRoutingValidationError(
            f"Rules file {path!r} exceeds {MAX_SERVER_ROUTING_RULES_FILE_BYTES} bytes"
        )
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ServerRoutingValidationError(f"Rules file {path!r} is not valid UTF-8") from exc

    def _reject_duplicate_keys(pairs):
        obj = {}
        for key, value in pairs:
            if key in obj:
                raise ServerRoutingValidationError(f"Duplicate JSON key {key!r} in rules file")
            obj[key] = value
        return obj

    try:
        document = json.loads(raw_text, object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise ServerRoutingValidationError(f"Invalid JSON in rules file {path!r}: {exc}") from exc

    if not isinstance(document, dict):
        raise ServerRoutingValidationError("Rules file root must be a JSON object")
    unknown_keys = set(document) - set(SERVER_ROUTING_LIST_KEYS)
    if unknown_keys:
        raise ServerRoutingValidationError(
            f"Unsupported key(s) in rules file: {', '.join(sorted(unknown_keys))}"
        )

    raw_total = 0
    for key, value in document.items():
        if not isinstance(value, list):
            raise ServerRoutingValidationError(f"Rules file field {key!r} must be an array of strings")
        for item in value:
            if not isinstance(item, str):
                raise ServerRoutingValidationError(f"Rules file field {key!r} must contain only strings")
        raw_total += len(value)
    if raw_total > MAX_SERVER_ROUTING_RULES:
        raise ServerRoutingValidationError(
            f"Rules file exceeds {MAX_SERVER_ROUTING_RULES} rule entries"
        )

    merged = {"preset": base["preset"]}
    for key in SERVER_ROUTING_LIST_KEYS:
        merged[key] = list(document[key]) if key in document else list(base[key])
    return normalize_server_routing_policy(merged)


def server_routing_is_active(policy):
    """Return True when a policy enables a geographic preset or any custom rule list."""
    norm = normalize_server_routing_policy(policy)
    if norm["preset"] != "off":
        return True
    return any(norm[key] for key in SERVER_ROUTING_LIST_KEYS)


def server_routing_required_categories(policy, *, include_ads_block=False):
    """Return the deduplicated geosite and geoip category names required by a policy."""
    norm = normalize_server_routing_policy(policy)
    preset_meta = SERVER_ROUTING_PRESETS[norm["preset"]]
    geosite = []
    if include_ads_block:
        geosite.append("category-ads-all")
    geosite.extend(preset_meta["geosite"])
    geoip = ["private", *preset_meta["geoip"]]
    return {
        "geosite": _dedup_preserve_order(geosite),
        "geoip": _dedup_preserve_order(geoip),
    }


STANDARD_SNIFFING = {
    "enabled": True,
    "destOverride": ["http", "tls", "quic"],
    "metadataOnly": False,
    "routeOnly": True,
}


def geodata_cron_for_node(node_uuid, *, depends_on_trunk=False):
    """Daily UTC cron slot derived from the canonical node UUID.

    The slot lands in 01:00-03:59 UTC for nodes without an outgoing trunk and
    04:00-06:59 UTC for nodes that depend on a trunk, so both data providers have
    published the next day's release before the node fetches it.
    """
    import uuid as _uuid

    try:
        canonical = str(_uuid.UUID(str(node_uuid)))
    except (ValueError, AttributeError, TypeError) as exc:
        raise ValueError(f"Invalid node UUID for geodata schedule: {node_uuid!r}") from exc
    digest = hashlib.sha256(canonical.encode("ascii")).digest()
    slot = int.from_bytes(digest[:8], "big") % 180
    base_hour = 4 if depends_on_trunk else 1
    return f"CRON_TZ=UTC {slot % 60} {base_hour + slot // 60} * * *"


def _outbound_proxy_tag(outbound):
    if not isinstance(outbound, dict):
        return ""
    stream = outbound.get("streamSettings")
    if isinstance(stream, dict):
        sockopt = stream.get("sockopt")
        if isinstance(sockopt, dict) and isinstance(sockopt.get("dialerProxy"), str):
            return sockopt["dialerProxy"]
    proxy = outbound.get("proxySettings")
    if isinstance(proxy, dict) and isinstance(proxy.get("tag"), str):
        return proxy["tag"]
    return ""


def _outbound_cycle_by_tag(by_tag, tag):
    seen = set()
    current = tag
    while current:
        if current in seen:
            return True
        seen.add(current)
        current = _outbound_proxy_tag(by_tag.get(current))
    return False


def select_geodata_outbound(outbounds, previous=None, *, trunk_tags=()):
    """Select the `geodata.outbound` tag from the node's own outbounds.

    A previously selected tag that is still permitted is kept; otherwise the
    lexicographically first permitted trunk is chosen regardless of the order the
    API returned outbounds in. Without a trunk the node's own DIRECT is used.
    A configured trunk that is absent or unusable is refused instead of silently
    falling back to DIRECT.
    """
    from modules.server_dns import is_managed_doh_outbound_tag

    ob_list = [ob for ob in (outbounds or []) if isinstance(ob, dict)]
    by_tag = {str(ob.get("tag") or ""): ob for ob in ob_list if str(ob.get("tag") or "")}
    special = {"BLOCK", *_API_OUTBOUND_TAGS}
    permitted = {
        tag for tag in by_tag
        if tag not in special
        and tag != "DIRECT"
        and not is_managed_doh_outbound_tag(tag)
        and by_tag[tag].get("protocol") != "blackhole"
    }
    configured_trunks = {str(t) for t in (trunk_tags or ()) if str(t)}
    named_trunks = {tag for tag in by_tag if tag.startswith("cascade-trunk-")}
    invalid_configured = sorted(configured_trunks - permitted)
    if invalid_configured:
        raise ValueError(
            "Configured Cascade trunks are not permitted geodata outbounds: "
            + ", ".join(invalid_configured)
        )
    trunk_candidates = sorted(
        tag for tag in permitted
        if tag in configured_trunks or tag in named_trunks
    )
    if trunk_candidates:
        chosen = previous if isinstance(previous, str) and previous in trunk_candidates else trunk_candidates[0]
    elif configured_trunks or named_trunks:
        raise ValueError("Configured Cascade trunks are not permitted geodata outbounds")
    elif "DIRECT" in by_tag and by_tag["DIRECT"].get("protocol") == "freedom":
        chosen = "DIRECT"
    else:
        raise ValueError("No permitted geodata outbound exists on this node")
    if chosen in special or chosen not in by_tag:
        raise ValueError(f"Invalid geodata.outbound tag {chosen!r}")
    if _outbound_cycle_by_tag(by_tag, chosen):
        raise ValueError(f"geodata.outbound {chosen!r} participates in an outbound cycle")
    return chosen


def build_direct_outbound(block_ips=(), *, force_ip=False):
    """Build the DIRECT freedom outbound; only operator blockIps become finalRules."""
    normalized_block_ips = [validate_custom_ip_rule(ip) for ip in block_ips]
    outbound = {"tag": "DIRECT", "protocol": "freedom"}
    if normalized_block_ips:
        outbound["settings"] = {
            "finalRules": [
                {
                    "action": "block",
                    "ip": _dedup_preserve_order(normalized_block_ips),
                }
            ]
        }
    if force_ip:
        outbound["streamSettings"] = {
            "sockopt": {
                "domainStrategy": "ForceIP",
            }
        }
    return outbound


def _is_api_inbound(inbound):
    if not isinstance(inbound, dict):
        return False
    tag = str(inbound.get("tag") or "")
    protocol = str(inbound.get("protocol") or "")
    if tag in _API_INBOUND_TAGS:
        return True
    return protocol in {"dokodemo-door", "tunnel"} and "api" in tag.lower()


def _is_api_rule(rule):
    if not isinstance(rule, dict):
        return False
    if rule.get("outboundTag") in _API_OUTBOUND_TAGS:
        return True
    inbound_tags = rule.get("inboundTag") or []
    if isinstance(inbound_tags, list):
        return any(tag in _API_INBOUND_TAGS for tag in inbound_tags)
    return False


def extract_managed_inbound_tags(config, *, trunk_inbound_tags=()):
    """Read real inbound tags from a config document, excluding internal API listeners."""
    trunk_set = {
        str(tag) for tag in (trunk_inbound_tags or ())
        if isinstance(tag, str) and tag and tag not in _API_INBOUND_TAGS
    }
    client_tags = []
    seen_tags = []
    for inbound in config.get("inbounds") or []:
        if not isinstance(inbound, dict) or _is_api_inbound(inbound):
            continue
        tag = inbound.get("tag")
        if not isinstance(tag, str) or not tag:
            continue
        seen_tags.append(tag)
        if tag not in trunk_set:
            client_tags.append(tag)

    client_tags = _dedup_preserve_order(client_tags)
    managed_block_tags = _dedup_preserve_order([*client_tags, *sorted(trunk_set)])
    return client_tags, managed_block_tags


def _apply_inbound_transport_hygiene(inbound) -> None:
    """Make XHTTP/WS/Trojan-gRPC inbounds trust only NGINX-provided X-Forwarded-For."""
    if not isinstance(inbound, dict):
        return
    stream = inbound.get("streamSettings")
    if not isinstance(stream, dict):
        return
    network = str(stream.get("network") or "").lower()
    if network not in {"xhttp", "splithttp", "ws", "websocket", "grpc"}:
        return
    sockopt = stream.get("sockopt") if isinstance(stream.get("sockopt"), dict) else {}
    sockopt = copy.deepcopy(sockopt)
    sockopt["trustedXForwardedFor"] = ["X-Forwarded-For"]
    stream["sockopt"] = sockopt


def _managed_inbound_uses_nonstandard_fakedns(inbound, *, has_fakedns_pool):
    """Return True when replacing sniffing would silently drop server-side FakeDNS."""
    if not isinstance(inbound, dict):
        return False
    sniffing = inbound.get("sniffing")
    if not isinstance(sniffing, dict):
        return False
    dest_override = sniffing.get("destOverride")
    if not isinstance(dest_override, list):
        return False
    overrides = [str(item) for item in dest_override if isinstance(item, str)]
    if not any(item.lower().startswith("fakedns") for item in overrides):
        return False
    legacy_standard = (
        sniffing.get("enabled") is True
        and sniffing.get("metadataOnly") is False
        and len(dest_override) == 4
        and sorted(overrides) == ["fakedns", "http", "quic", "tls"]
    )
    return bool(has_fakedns_pool or not legacy_standard)


def _nonempty_str_list(values):
    if not isinstance(values, (list, tuple)):
        return []
    return _dedup_preserve_order([v for v in values if isinstance(v, str) and v])


def _validate_user_list_strict(raw_users, *, field_name="user"):
    """Validate an Xray routing `user` list: non-bool strings only, no ints, no missing field."""
    if raw_users is None:
        raise ValueError(f"{field_name} must be a list of non-empty strings, got None")
    if not isinstance(raw_users, (list, tuple)):
        raise ValueError(f"{field_name} must be a list of non-empty strings, got {type(raw_users).__name__}")
    cleaned = []
    for item in raw_users:
        if isinstance(item, bool) or not isinstance(item, str) or not item.strip():
            raise ValueError(
                f"{field_name} entries must be non-empty strings (never integers or empty), got {item!r}"
            )
        cleaned.append(item)
    return _dedup_preserve_order(cleaned)


def _parse_vless_route_ranges(spec):
    """Parse an Xray vlessRoute string ('1002,1003' or '16384-20479') into (lo, hi) pairs."""
    if isinstance(spec, bool) or not isinstance(spec, str) or not spec.strip():
        return []
    ranges = []
    for token in spec.split(","):
        part = token.strip()
        if not part:
            return []
        if "-" in part:
            bounds = part.split("-", 1)
            if len(bounds) != 2 or not bounds[0].strip().isdigit() or not bounds[1].strip().isdigit():
                return []
            lo, hi = int(bounds[0].strip()), int(bounds[1].strip())
            if lo > hi:
                return []
            ranges.append((lo, hi))
        elif part.isdigit():
            val = int(part)
            ranges.append((val, val))
        else:
            return []
    return ranges


def _vless_route_covers(spec, mark):
    return any(lo <= mark <= hi for lo, hi in _parse_vless_route_ranges(spec))


def _parse_retired_routes(raw_routes):
    if raw_routes is None:
        return []
    if not isinstance(raw_routes, (list, tuple, set)):
        raise ValueError(f"retired_routes must be a sequence of positive integers, got {type(raw_routes).__name__}")
    cleaned = set()
    for item in raw_routes:
        if isinstance(item, bool) or not isinstance(item, int) or item < 1 or item > 65535:
            raise ValueError(f"retired_routes entries must be integers in 1..65535, got {item!r}")
        cleaned.add(item)
    return sorted(cleaned)


def _normalize_vless_pair(pair):
    if isinstance(pair, dict):
        p_inbounds = [t for t in _nonempty_str_list(pair.get("inbound_tags")) if t not in _API_INBOUND_TAGS]
        p_user = pair.get("user")
        p_route = pair.get("vless_route")
    elif isinstance(pair, (list, tuple)) and len(pair) == 3:
        p_inbounds = [t for t in _nonempty_str_list(pair[0]) if t not in _API_INBOUND_TAGS]
        p_user = pair[1]
        p_route = pair[2]
    else:
        return None
    if isinstance(p_user, bool) or not isinstance(p_user, str) or not p_user.strip():
        raise ValueError(f"direct_vless_pairs user must be a non-empty string, got {p_user!r}")
    if isinstance(p_route, bool) or not isinstance(p_route, str) or not p_route.strip():
        raise ValueError(f"direct_vless_pairs vless_route must be a non-empty string, got {p_route!r}")
    return p_inbounds, p_user, p_route


def validate_compiled_protected_routing(
    config,
    *,
    require_user_allow_lists=True,
    expected_retired_routes=(),
):
    """Fail-closed verifier for compiled Cascade / protected-mode Entry Xray configs."""
    if not isinstance(config, dict):
        raise ValueError("Compiled Xray config must be a JSON object")
    outbounds = config.get("outbounds") or []
    if not outbounds or not isinstance(outbounds[0], dict):
        raise ValueError("Protected routing config must define BLOCK as outbounds[0]")
    if outbounds[0].get("tag") != "BLOCK" or outbounds[0].get("protocol") != "blackhole":
        raise ValueError(f"Protected routing outbounds[0] must be BLOCK blackhole, got {outbounds[0]!r}")
    routing = config.get("routing") or {}
    if routing.get("domainStrategy") != "AsIs":
        raise ValueError(f"Protected routing domainStrategy must be 'AsIs', got {routing.get('domainStrategy')!r}")
    for inbound in config.get("inbounds") or []:
        if not isinstance(inbound, dict) or _is_api_inbound(inbound):
            continue
        sniffing = inbound.get("sniffing")
        if not isinstance(sniffing, dict) or sniffing.get("routeOnly") is not True:
            raise ValueError(
                f"Protected routing inbound {inbound.get('tag')!r} must have sniffing.routeOnly=True"
            )

    from modules.server_dns import is_managed_doh_inbound_tag, is_managed_doh_outbound_tag, is_managed_doh_rule

    trojan_tags = {
        inbound.get("tag") for inbound in config.get("inbounds") or []
        if isinstance(inbound, dict) and inbound.get("protocol") == "trojan" and inbound.get("tag")
    }
    client_inbound_tags = {
        inbound.get("tag") for inbound in config.get("inbounds") or []
        if isinstance(inbound, dict) and not _is_api_inbound(inbound) and inbound.get("tag")
    }
    retired_checks = sorted({int(r) for r in expected_retired_routes or ()})
    seen_allow_rule = False
    early_blocked_specs = []
    for rule in routing.get("rules") or []:
        if not isinstance(rule, dict) or _is_api_rule(rule):
            continue
        if is_managed_doh_rule(rule):
            doh_inbounds = rule.get("inboundTag") or []
            if any(tag in client_inbound_tags or not is_managed_doh_inbound_tag(tag) for tag in doh_inbounds):
                raise ValueError(f"Managed DoH rule overlaps non-DoH inbound tag: {rule!r}")
            if rule.get("outboundTag") != "BLOCK":
                if (
                    not is_managed_doh_outbound_tag(rule.get("outboundTag"))
                    or rule.get("network") != "tcp"
                    or not rule.get("port")
                    or not isinstance(rule.get("domain"), list)
                    or not rule["domain"]
                    or not all(isinstance(d, str) and d.startswith("full:") for d in rule["domain"])
                ):
                    raise ValueError(f"Managed DoH bootstrap rule must pin exact domain, port, and tcp: {rule!r}")
            continue
        if rule.get("outboundTag") == "BLOCK":
            if not seen_allow_rule and isinstance(rule.get("vlessRoute"), str):
                early_blocked_specs.append(rule["vlessRoute"])
            continue
        seen_allow_rule = True
        if require_user_allow_lists:
            users = rule.get("user")
            if not isinstance(users, list) or not users or any(
                isinstance(u, bool) or not isinstance(u, str) or not u.strip() for u in users
            ):
                raise ValueError(
                    f"Protected routing allow rule must carry a non-empty list of string 'user' IDs: {rule!r}"
                )
        inbounds_list = rule.get("inboundTag") or []
        is_trojan_only = bool(inbounds_list) and all(tag in trojan_tags for tag in inbounds_list)
        if not is_trojan_only:
            route = rule.get("vlessRoute")
            if isinstance(route, bool) or not isinstance(route, str) or not route.strip():
                raise ValueError(
                    f"Non-Trojan protected allow rule must carry non-empty string 'vlessRoute': {rule!r}"
                )
            for mark in retired_checks:
                if _vless_route_covers(route, mark):
                    raise ValueError(
                        f"Retired-only allow rule overlaps retired vlessRoute {mark}: {rule!r}"
                    )

    if not require_user_allow_lists and retired_checks:
        uncovered = [
            mark for mark in retired_checks
            if not any(_vless_route_covers(spec, mark) for spec in early_blocked_specs)
        ]
        if uncovered:
            raise ValueError(
                f"Retired-only protected routing must BLOCK retired vlessRoute marks {uncovered} before allow rules"
            )
    return config


def apply_server_routing_to_config(
    raw_config,
    policy=None,
    *,
    include_ads_block=False,
    geodata=None,
    geodata_cron=None,
    cascade_state=None,
    trunk_inbound_tags=(),
    node_uuid=None,
    server_dns=None,
):
    """Compile first-match-wins server routing rules, sniffing, and outbounds into an Xray config."""
    was_string = isinstance(raw_config, str)
    config = copy.deepcopy(json.loads(raw_config) if was_string else raw_config)
    if not isinstance(config, dict):
        raise ValueError("Xray config must be a JSON object")

    norm_policy = normalize_server_routing_policy(policy)
    preset_meta = SERVER_ROUTING_PRESETS[norm_policy["preset"]]
    active = server_routing_is_active(norm_policy)

    cstate = cascade_state if isinstance(cascade_state, dict) else {}
    cascades = list(cstate.get("cascades") or [])
    direct_trojan_users = _nonempty_str_list(cstate.get("direct_trojan_users"))
    direct_vless_pairs = list(cstate.get("direct_vless_pairs") or [])
    exit_trunk_pairs = list(cstate.get("exit_trunk_pairs") or [])
    retired_routes = _parse_retired_routes(cstate.get("retired_routes"))
    retained_derived_marks = bool(cstate.get("retained_derived_marks"))
    protected_mode = bool(
        cstate.get("protected_mode")
        or cascades
        or direct_trojan_users
        or direct_vless_pairs
        or exit_trunk_pairs
        or retained_derived_marks
        or retired_routes
    )
    retired_only_mode = bool(protected_mode and not cascades and retired_routes)
    shared = cstate.get("access_mode") == "shared"
    if shared and (not cascades or direct_vless_pairs or direct_trojan_users or exit_trunk_pairs):
        raise ValueError("Shared routing requires active Cascades without personal permissions")

    client_tags, managed_block_tags = extract_managed_inbound_tags(
        config, trunk_inbound_tags=trunk_inbound_tags
    )
    client_tag_set = set(client_tags)
    managed_tag_set = set(managed_block_tags)
    has_fakedns_pool = bool(config.get("fakedns"))

    for inbound in config.get("inbounds") or []:
        if not isinstance(inbound, dict) or _is_api_inbound(inbound):
            continue
        if inbound.get("tag") not in managed_tag_set:
            continue
        if _managed_inbound_uses_nonstandard_fakedns(inbound, has_fakedns_pool=has_fakedns_pool):
            raise ValueError(
                f"Managed inbound {inbound.get('tag')!r} uses non-standard server FakeDNS; "
                "refusing to remove it silently"
            )
        inbound["sniffing"] = copy.deepcopy(STANDARD_SNIFFING)
        _apply_inbound_transport_hygiene(inbound)

    existing_rules = ((config.get("routing") or {}).get("rules") or [])
    rules = [copy.deepcopy(rule) for rule in existing_rules if _is_api_rule(rule)]
    if shared:
        for rule in rules:
            tags = rule.get("inboundTag")
            if not isinstance(tags, list) or not tags or not set(tags).issubset(_API_INBOUND_TAGS):
                raise ValueError("API rules must be isolated from shared client inbounds")

    # 1. Mandatory private-network & BitTorrent protections (geoip:private covers
    # local, link-local, CGNAT and NAT64 ranges in the pinned GeoIP Lite dataset)
    rules.append({
        "type": "field",
        "outboundTag": "BLOCK",
        "ip": [GEOIP_PRIVATE_RULE],
    })
    rules.append({
        "type": "field",
        "outboundTag": "BLOCK",
        "protocol": ["bittorrent"],
    })

    # 2. Standard ads block and custom domain/IP blocks on managed client + trunk payload inbounds
    if managed_block_tags:
        if include_ads_block:
            rules.append({
                "type": "field",
                "inboundTag": list(managed_block_tags),
                "domain": [ADS_BLOCK_DOMAIN_RULE],
                "outboundTag": "BLOCK",
            })
        if norm_policy["blockDomains"]:
            rules.append({
                "type": "field",
                "inboundTag": list(managed_block_tags),
                "domain": list(norm_policy["blockDomains"]),
                "outboundTag": "BLOCK",
            })
        if norm_policy["blockIps"]:
            rules.append({
                "type": "field",
                "inboundTag": list(managed_block_tags),
                "ip": list(norm_policy["blockIps"]),
                "outboundTag": "BLOCK",
            })

    # 3 & 4. Separate local DIRECT domain and IP rules
    direct_domains = _dedup_preserve_order([*preset_meta["domains"], *norm_policy["directDomains"]])
    direct_ips = _dedup_preserve_order([*preset_meta["ips"], *norm_policy["directIps"]])

    def _resolve_trojan_tags():
        tags = _nonempty_str_list(cstate.get("trojan_inbound_tags"))
        if tags:
            return tags
        return [
            str(inb["tag"])
            for inb in (config.get("inbounds") or [])
            if isinstance(inb, dict)
            and not _is_api_inbound(inb)
            and inb.get("protocol") == "trojan"
            and inb.get("tag") in client_tag_set
        ]

    if retired_only_mode or shared:
        trojan_tags = _resolve_trojan_tags()
        trojan_tag_set = set(trojan_tags)
        non_trojan_tags = [
            t for t in _nonempty_str_list(cstate.get("non_trojan_inbound_tags"))
            if t not in _API_INBOUND_TAGS and t not in trojan_tag_set
        ]
        if shared:
            if not non_trojan_tags or not set(non_trojan_tags).issubset(client_tag_set):
                raise ValueError("Shared Cascade routing requires known client inbounds")
        elif not non_trojan_tags:
            non_trojan_tags = [t for t in client_tags if t not in trojan_tag_set]
        if non_trojan_tags and retired_routes:
            rules.append({
                "type": "field",
                "inboundTag": list(non_trojan_tags),
                "vlessRoute": ",".join(str(r) for r in retired_routes),
                "outboundTag": "BLOCK",
            })

    if cascades:
        trunk_tags = [ob.get("tag") for ob in cstate.get("trunk_outbounds") or [] if isinstance(ob, dict)]
        trunk_rules = []
        for entry in cascades:
            if not isinstance(entry, dict):
                raise ValueError("Invalid Cascade routing record")
            c_inbounds = [t for t in _nonempty_str_list(entry.get("inbound_tags")) if t not in _API_INBOUND_TAGS]
            c_route = entry.get("vless_route")
            c_trunk = entry.get("trunk_tag")
            if not isinstance(c_route, str) or not re.fullmatch(r"[1-9][0-9]{0,4}", c_route):
                raise ValueError("Cascade routing requires one exact decimal marker")
            marker = int(c_route)
            if marker > 65535 or UUIDV4_ROUTE_MIN <= marker <= UUIDV4_ROUTE_MAX or marker in retired_routes:
                raise ValueError(f"Invalid or reserved Cascade marker {marker}")
            if (not c_inbounds or not isinstance(c_trunk, str) or not c_trunk.strip()
                    or c_trunk in {"DIRECT", "BLOCK", *_API_OUTBOUND_TAGS} or trunk_tags.count(c_trunk) != 1):
                raise ValueError("Missing or ambiguous Cascade inbounds or Trunk")
            match = {"type": "field", "inboundTag": c_inbounds, "vlessRoute": c_route}
            if shared:
                if "users" in entry or c_inbounds != cstate.get("non_trojan_inbound_tags"):
                    raise ValueError("Shared Cascade must match its client inbounds without a user list")
            else:
                users = _validate_user_list_strict(entry.get("users"), field_name="cascade.users")
                if not users:
                    continue
                match["user"] = users
            if direct_domains:
                rules.append({**match, "domain": direct_domains, "outboundTag": "DIRECT"})
            if direct_ips:
                rules.append({**match, "ip": direct_ips, "outboundTag": "DIRECT"})
            trunk_rules.append({**match, "outboundTag": c_trunk})
        rules.extend(trunk_rules)

    if not protected_mode:
        if client_tags and direct_domains:
            rules.append({
                "type": "field",
                "inboundTag": list(client_tags),
                "domain": direct_domains,
                "outboundTag": "DIRECT",
            })
        if client_tags and direct_ips:
            rules.append({
                "type": "field",
                "inboundTag": list(client_tags),
                "ip": direct_ips,
                "outboundTag": "DIRECT",
            })
    elif retired_only_mode or shared:
        retired_set = set(retired_routes)
        emitted_pairs = set()
        for pair in exit_trunk_pairs:
            norm = _normalize_vless_pair(pair)
            if norm is None:
                continue
            p_inbounds, p_user, p_route = norm
            if p_inbounds and not any(_vless_route_covers(p_route, m) for m in retired_set):
                key = (tuple(p_inbounds), p_user, p_route)
                emitted_pairs.add(key)
                rules.append({
                    "type": "field",
                    "inboundTag": p_inbounds,
                    "user": [p_user],
                    "vlessRoute": p_route,
                    "outboundTag": "DIRECT",
                })

        for pair in direct_vless_pairs:
            norm = _normalize_vless_pair(pair)
            if norm is None:
                continue
            p_inbounds, p_user, p_route = norm
            ranges = _parse_vless_route_ranges(p_route)
            in_uuidv4_range = bool(ranges) and all(
                UUIDV4_ROUTE_MIN <= lo and hi <= UUIDV4_ROUTE_MAX for lo, hi in ranges
            )
            if in_uuidv4_range or any(_vless_route_covers(p_route, m) for m in retired_set):
                continue
            key = (tuple(p_inbounds), p_user, p_route)
            if p_inbounds and key not in emitted_pairs:
                emitted_pairs.add(key)
                rules.append({
                    "type": "field",
                    "inboundTag": p_inbounds,
                    "user": [p_user],
                    "vlessRoute": p_route,
                    "outboundTag": "DIRECT",
                })

        uuidv4_route_range = f"{UUIDV4_ROUTE_MIN}-{UUIDV4_ROUTE_MAX}"
        if non_trojan_tags and direct_domains:
            rules.append({
                "type": "field",
                "inboundTag": list(non_trojan_tags),
                "vlessRoute": uuidv4_route_range,
                "domain": direct_domains,
                "outboundTag": "DIRECT",
            })
        if non_trojan_tags and direct_ips:
            rules.append({
                "type": "field",
                "inboundTag": list(non_trojan_tags),
                "vlessRoute": uuidv4_route_range,
                "ip": direct_ips,
                "outboundTag": "DIRECT",
            })
        if trojan_tags and direct_domains:
            rules.append({
                "type": "field",
                "inboundTag": trojan_tags,
                "domain": direct_domains,
                "outboundTag": "DIRECT",
            })
        if trojan_tags and direct_ips:
            rules.append({
                "type": "field",
                "inboundTag": trojan_tags,
                "ip": direct_ips,
                "outboundTag": "DIRECT",
            })

        if non_trojan_tags:
            rules.append({
                "type": "field",
                "inboundTag": list(non_trojan_tags),
                "vlessRoute": uuidv4_route_range,
                "outboundTag": "DIRECT",
            })
        if trojan_tags:
            rules.append({
                "type": "field",
                "inboundTag": trojan_tags,
                "outboundTag": "DIRECT",
            })
    else:
        if cstate.get("direct_trojan_users") is not None:
            direct_trojan_users = _validate_user_list_strict(
                cstate.get("direct_trojan_users"), field_name="direct_trojan_users"
            )
        trojan_tags = _resolve_trojan_tags()
        if trojan_tags and direct_trojan_users:
            rules.append({
                "type": "field",
                "inboundTag": trojan_tags,
                "user": direct_trojan_users,
                "outboundTag": "DIRECT",
            })

        for pair in direct_vless_pairs:
            norm = _normalize_vless_pair(pair)
            if norm is None:
                continue
            p_inbounds, p_user, p_route = norm
            if p_inbounds:
                rules.append({
                    "type": "field",
                    "inboundTag": p_inbounds,
                    "user": [p_user],
                    "vlessRoute": p_route,
                    "outboundTag": "DIRECT",
                })

    config["routing"] = {
        "domainStrategy": "AsIs" if (active or protected_mode) else "IPIfNonMatch",
        "rules": rules,
    }

    direct_outbound = build_direct_outbound(norm_policy["blockIps"] if active else ())
    block_outbound = {"tag": "BLOCK", "protocol": "blackhole"}
    api_outbounds = [ob for ob in config.get("outbounds") or []
                     if isinstance(ob, dict) and ob.get("tag") in _API_OUTBOUND_TAGS]
    if protected_mode:
        trunk_outbounds = [
            copy.deepcopy(ob) for ob in (cstate.get("trunk_outbounds") or [])
            if isinstance(ob, dict) and ob.get("tag") not in {"DIRECT", "BLOCK", *_API_OUTBOUND_TAGS}
        ]
        config["outbounds"] = [block_outbound, *trunk_outbounds, direct_outbound, *api_outbounds]
    else:
        config["outbounds"] = [direct_outbound, block_outbound, *api_outbounds]

    from modules.server_dns import apply_server_dns_to_config, is_managed_doh_outbound_tag

    if isinstance(geodata, dict) or (isinstance(geodata_cron, str) and geodata_cron):
        geo = dict(geodata) if isinstance(geodata, dict) else {}
        prior_geo = config.get("geodata") if isinstance(config.get("geodata"), dict) else {}
        prior_outbound = prior_geo.get("outbound")
        configured_trunks = [
            str(ob.get("tag") or "")
            for ob in (config.get("outbounds") or [])
            if isinstance(ob, dict) and str(ob.get("tag") or "")
            and str(ob.get("tag")) not in {"DIRECT", "BLOCK", *_API_OUTBOUND_TAGS}
            and not is_managed_doh_outbound_tag(ob.get("tag"))
        ]
        outbound = select_geodata_outbound(
            config.get("outbounds"), prior_outbound, trunk_tags=configured_trunks
        )
        assets = geo.get("assets") or [dict(item) for item in GEODATA_ASSETS]
        if not isinstance(assets, list) or not assets:
            raise ValueError("geodata.assets must be a non-empty list of url/file entries")
        normalized_assets = []
        for item in assets:
            if not isinstance(item, dict):
                raise ValueError("geodata.assets entries must be objects with url and file")
            url = item.get("url")
            filename = item.get("file")
            if not isinstance(url, str) or not url.startswith("https://"):
                raise ValueError("geodata.assets url must be an https URL")
            if (not isinstance(filename, str) or not filename or "/" in filename or "\\" in filename
                    or not filename.endswith(".dat")):
                raise ValueError("geodata.assets file must be a plain .dat filename")
            normalized_assets.append({"url": url, "file": filename})
        cron_value = geo.get("cron")
        if not isinstance(cron_value, str) or not cron_value.strip():
            if isinstance(geodata_cron, str) and geodata_cron.strip():
                cron_value = geodata_cron
            elif node_uuid:
                cron_value = geodata_cron_for_node(node_uuid, depends_on_trunk=outbound != "DIRECT")
            else:
                raise ValueError("A node UUID or explicit cron is required for geodata scheduling")
        config["geodata"] = {
            "cron": cron_value,
            "assets": normalized_assets,
            "outbound": outbound,
        }
        log_cfg = dict(config.get("log") or {})
        log_cfg["access"] = "none"
        if str(log_cfg.get("loglevel") or "").lower() != "debug":
            log_cfg["loglevel"] = "info"
        config["log"] = log_cfg

    if server_dns is not None:
        config = apply_server_dns_to_config(config, server_dns)

    if protected_mode:
        validate_compiled_protected_routing(
            config,
            require_user_allow_lists=not (retired_only_mode or shared),
            expected_retired_routes=retired_routes if retired_only_mode or shared else (),
        )

    return json.dumps(config, indent=2) if was_string else config


def _load_xray_config_dict(raw_config):
    if isinstance(raw_config, str):
        try:
            parsed = json.loads(raw_config)
        except json.JSONDecodeError:
            return None
        return parsed if isinstance(parsed, dict) else None
    return raw_config if isinstance(raw_config, dict) else None


def profile_has_ads_block(raw_config):
    """Return True iff `geosite:category-ads-all` -> BLOCK precedes any user route rule."""
    config = _load_xray_config_dict(raw_config)
    if config is None:
        return False
    from modules.server_dns import is_managed_doh_outbound_tag
    rules = (config.get("routing") or {}).get("rules") or []
    for rule in rules:
        if not isinstance(rule, dict):
            continue
        if _is_api_rule(rule) or is_managed_doh_outbound_tag(rule.get("outboundTag")):
            continue
        if rule.get("outboundTag") == "BLOCK":
            domains = rule.get("domain") or []
            if isinstance(domains, list) and ADS_BLOCK_DOMAIN_RULE in domains:
                return True
        elif rule.get("outboundTag"):
            return False
    return False


def profile_geodata_cron(raw_config):
    """Return the configured `geodata.cron` string, or `''`."""
    config = _load_xray_config_dict(raw_config)
    if config is None:
        return ""
    geodata = config.get("geodata")
    if not isinstance(geodata, dict):
        return ""
    cron = geodata.get("cron")
    return cron if isinstance(cron, str) else ""


def profile_geodata(raw_config):
    """Return the effective `geodata` object, or `{}`."""
    config = _load_xray_config_dict(raw_config)
    if config is None:
        return {}
    geodata = config.get("geodata")
    return dict(geodata) if isinstance(geodata, dict) else {}


def profile_geodata_outbound(raw_config):
    """Return the configured `geodata.outbound` tag, or `''`."""
    outbound = profile_geodata(raw_config).get("outbound")
    return outbound if isinstance(outbound, str) else ""


def profile_geodata_assets(raw_config):
    """Return the list of configured `geodata.assets` url/file entries."""
    assets = profile_geodata(raw_config).get("assets")
    return [dict(item) for item in assets if isinstance(item, dict)] if isinstance(assets, list) else []


def profile_has_complete_geodata_assets(raw_config):
    """Return True iff `geodata.assets` names exactly the pinned pair."""
    assets = profile_geodata(raw_config).get("assets")
    return isinstance(assets, list) and len(assets) == len(GEODATA_ASSETS) and all(
        item in assets for item in GEODATA_ASSETS
    )


def profile_has_legacy_geodata_assets(raw_config):
    """Recognize only complete pairs shipped by the previous two installers."""
    assets = profile_geodata(raw_config).get("assets")
    if not isinstance(assets, list) or len(assets) != 2:
        return False
    previous_site = {
        "file": "geosite.dat",
        "url": "https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/202612202206/geosite.dat",
    }
    return previous_site in assets and any(
        {"file": "geoip.dat", "url": f"https://github.com/XTLS/Xray-rules-dat/releases/download/{release}/geoip-lite.dat.gz"} in assets
        for release in ("20261219210220", "20261227220010")
    )


def profile_has_external_geodata_assets(raw_config):
    """Refuse operator-defined assets while permitting known managed upgrades."""
    assets = profile_geodata(raw_config).get("assets")
    return assets not in (None, []) and not (
        profile_has_complete_geodata_assets(raw_config) or profile_has_legacy_geodata_assets(raw_config)
    )


def profile_protocol_composition(raw_config):
    """Return the composition an existing managed profile actually carries.

    The compiled profile is the source of truth for a repeated install or a
    re-added Node: the inbound tags decide the protocol pack and whether the
    Hysteria2 inbound exists, while the Vision inbound's served TLS name keeps
    its domain. A profile written before protocol packs existed is reported as
    pack 3 or 4, because the compatibility transports were always provisioned
    then; Hysteria2 follows the profile itself, so a legacy Node without it is
    never extended by an update.
    """
    config = _load_xray_config_dict(raw_config)
    if not isinstance(config, dict):
        raise ValueError("profile config is not a JSON object")
    inbounds = [item for item in config.get("inbounds") or [] if isinstance(item, dict)]
    tags = [str(item.get("tag") or "") for item in inbounds]
    has_vision = any(tag.startswith("vless-vision") for tag in tags)
    has_compat = any(tag.startswith("vless-ws") or tag.startswith("trojan-grpc") for tag in tags)
    has_hysteria2 = any(
        str(item.get("protocol") or "") in ("hysteria", "hysteria2")
        or str(item.get("tag") or "").startswith("hysteria2")
        for item in inbounds
    )
    vision_domain = ""
    if has_vision:
        for inbound in inbounds:
            if not str(inbound.get("tag") or "").startswith("vless-vision"):
                continue
            stream = inbound.get("streamSettings") if isinstance(inbound.get("streamSettings"), dict) else {}
            tls = stream.get("tlsSettings") if isinstance(stream.get("tlsSettings"), dict) else {}
            candidate = tls.get("serverName")
            if isinstance(candidate, str) and candidate.strip():
                vision_domain = candidate.strip()
                break
            for fallback in ((inbound.get("settings") or {}).get("fallbacks") or []):
                if isinstance(fallback, dict) and isinstance(fallback.get("name"), str) and fallback["name"].strip():
                    vision_domain = fallback["name"].strip()
                    break
            if vision_domain:
                break
    pack = 4 if (has_vision and has_compat) else 3 if has_compat else 2 if has_vision else 1
    return {
        "protocolPack": pack,
        "hysteria2": has_hysteria2,
        "visionDomain": vision_domain or None,
    }


def existing_node_composition(client, state_data, *, node_uuid="", node_name="", node_address=""):
    """Return the composition of an existing node and its active profile, or None.

    The Panel's registered node association and its active profile answer first.
    Only when the Panel no longer lists the node does the recorded state supply
    the composition: a state entry without a recorded pack predates protocol
    packs and keeps the compatibility transports, while Hysteria2 stays only
    when the state recorded it enabled. A Node absent from both is new and has
    no existing composition to preserve.
    """
    state = state_data if isinstance(state_data, dict) else {}
    entries = [item for item in state.get("nodes") or [] if isinstance(item, dict)]
    entry = None
    if node_uuid:
        entry = next(
            (item for item in entries if str(item.get("uuid") or "") == str(node_uuid)),
            None,
        )
    if entry is None and node_name:
        for item in entries:
            if str(item.get("name") or "") != node_name:
                continue
            if node_address and str(item.get("address") or "") and str(item.get("address") or "") != node_address:
                continue
            entry = item
            break
    target_uuid = str(node_uuid or (entry or {}).get("uuid") or "")
    panel_node = None
    panel_nodes = []
    if client is not None:
        try:
            panel_nodes = client.list_nodes()
        except Exception:
            panel_nodes = []
    if target_uuid:
        panel_node = next(
            (item for item in panel_nodes if str(item.get("uuid") or "") == target_uuid),
            None,
        )
    if panel_node is None and node_name:
        for item in panel_nodes:
            if str(item.get("name") or "") != node_name:
                continue
            if node_address and str(item.get("address") or "") and str(item.get("address") or "") != node_address:
                continue
            panel_node = item
            break
    if panel_node is not None:
        config_profile = panel_node.get("configProfile") if isinstance(panel_node.get("configProfile"), dict) else {}
        profile_uuid = str(
            config_profile.get("activeConfigProfileUuid")
            or (entry or {}).get("profileUuid")
            or ""
        )
        if profile_uuid and client is not None:
            try:
                profile = client.get_config_profile(profile_uuid)
                composition = profile_protocol_composition(profile.get("config"))
            except Exception:
                composition = None
            if composition is not None:
                if composition["protocolPack"] in (2, 4) and not composition["visionDomain"]:
                    recorded_vision = str(
                        (entry or {}).get("visionDomain") or state.get("visionDomain") or ""
                    ).strip()
                    if recorded_vision:
                        composition["visionDomain"] = recorded_vision
                composition["profileUuid"] = profile_uuid
                composition["nodeUuid"] = str(panel_node.get("uuid") or target_uuid or "")
                return composition
    if entry is None:
        return None
    recorded_pack = entry.get("protocolPack")
    vision_domain = str(entry.get("visionDomain") or state.get("visionDomain") or "").strip()
    if type(recorded_pack) is int and recorded_pack in PROTOCOL_PACKS:
        pack = recorded_pack
    else:
        pack = 4 if vision_domain else 3
    node_hysteria2 = entry.get("hysteria2") if isinstance(entry.get("hysteria2"), dict) else {}
    top_hysteria2 = state.get("hysteria2") if isinstance(state.get("hysteria2"), dict) else {}
    has_hysteria2 = node_hysteria2.get("enabled") is True or top_hysteria2.get("enabled") is True
    return {
        "protocolPack": pack,
        "hysteria2": has_hysteria2,
        "visionDomain": vision_domain or None,
        "profileUuid": str(entry.get("profileUuid") or state.get("profileUuid") or ""),
        "nodeUuid": str(entry.get("uuid") or target_uuid or ""),
    }


def server_routing_ads_status(raw_config):
    """Return the separate advertising-block status for operator diagnostics."""
    return "enabled" if profile_has_ads_block(raw_config) else "legacy-missing"


def parse_core_version(value):
    parts = []
    for token in str(value or "").strip().lstrip("vV").split("."):
        if not token.isdigit():
            break
        parts.append(int(token))
    return tuple(parts)


def mihomo_x25519_enabled():
    override = os.environ.get("GOWAVE_MIHOMO_X25519", "").strip().lower()
    if override in ("1", "true", "yes", "on"):
        return True
    if override in ("0", "false", "no", "off"):
        return False
    pinned = parse_core_version(os.environ.get("XRAY_SERVER_VERSION", ""))
    if not pinned:
        return True
    return pinned >= REALITY_MLKEM_MIN_XRAY_VERSION


# uTLS presets that can be requested from GoWave Host records. REALITY hosts
# default to firefox: metacubex/utls maps HelloFirefox_Auto to Firefox 148 and
# sends the hybrid X25519MLKEM768 key share, which both Xray and mihomo accept.
REALITY_FINGERPRINTS = (
    "chrome", "firefox", "safari", "ios", "android", "edge", "360", "qq",
    "random", "randomized",
)
REALITY_DEFAULT_FINGERPRINT = "firefox"


def reality_fingerprint():
    value = (os.environ.get("GOWAVE_REALITY_FINGERPRINT", "").strip().lower()
             or REALITY_DEFAULT_FINGERPRINT)
    if value not in REALITY_FINGERPRINTS:
        raise ValueError(
            f"Invalid GOWAVE_REALITY_FINGERPRINT: '{value}'. "
            f"Supported values: {', '.join(REALITY_FINGERPRINTS)}"
        )
    return value


#: The transport a profile runs, as one token a client can recognise at a glance.
#: The label is `<flag> <node name> <token>`, so the token carries the transport
#: and nothing else: the node name says which server, the token says how it
#: connects.
PROFILE_LABELS = {
    "vless-reality": "VLESS-REALITY",
    "vless-vision": "VLESS-VISION",
    "vless-xhttp": "VLESS-XHTTP",
    "vless-ws": "VLESS-WS",
    "trojan-grpc": "TROJAN-GRPC",
    "hysteria2": "HYSTERIA2",
}


def country_flag(code):
    """The regional-indicator pair a two-letter code renders as, or nothing.

    The Panel stores the code the wizard confirmed, where the set of assigned
    ISO 3166-1 alpha-2 codes lives (`modules/geoip.sh`). This reader only
    renders, so an entry that is not two letters produces no flag at all rather
    than a label carrying a broken glyph.
    """
    letters = str(code or "").strip().upper()
    if not re.fullmatch(r"[A-Z]{2}", letters):
        return ""
    return "".join(chr(0x1F1E6 + ord(letter) - ord("A")) for letter in letters)


def host_label(profile_key, node_name, country=""):
    """The label a client sees for one enabled profile of one node.

    ``🇳🇱 ams-01 VLESS-REALITY``: the flag a client sorts by, the node the client
    picked, then the transport token. A node whose exit country was never
    confirmed renders without the flag rather than with a guess.
    """
    flag = country_flag(country)
    prefix = f"{flag} " if flag else ""
    return f"{prefix}{node_name} {PROFILE_LABELS[profile_key]}"


def host_projection(panel_domain, reality_domain, node_name="local-node", vision_domain=None,
                    country=""):
    """The Host record one provisioned inbound is posted with, keyed by profile tag.

    ``provision_hosts`` posts exactly this mapping to ``POST /api/hosts``. It is
    a module function rather than a local so ``tests/cases/matrix.yaml`` can be
    compared with the record the install really writes instead of with a second
    hand-maintained copy: the matrix names the address role, SNI role, path,
    ALPN and ``securityLayer`` of every tuple it declares.

    ``remark`` is the only field that is a label: the Panel derives the proxy
    name in both the Xray JSON and the Mihomo YAML from it, and group references
    follow that name. Everything else here is what a client dials.
    """
    v_domain = vision_domain or (f"vision.{panel_domain}" if panel_domain else panel_domain)
    return {
        "vless-reality": {
            "remark": host_label("vless-reality", node_name, country),
            "address": panel_domain,
            "port": 443,
            "sni": reality_domain,
            "path": None,
            "securityLayer": "DEFAULT",
            "alpn": "h2,http/1.1",
            "fingerprint": reality_fingerprint(),
            "mihomoX25519": mihomo_x25519_enabled(),
        },
        "vless-vision": {
            "remark": host_label("vless-vision", node_name, country),
            "address": v_domain,
            "port": 443,
            "sni": v_domain,
            "path": None,
            "securityLayer": "TLS",
            "alpn": "http/1.1",
            "fingerprint": "firefox",
        },
        "vless-xhttp": {
            "remark": host_label("vless-xhttp", node_name, country),
            "address": panel_domain,
            "port": 443,
            "sni": panel_domain,
            "path": "/xhttp-down/",
            "securityLayer": "TLS",
            "alpn": "h2,http/1.1",
            "fingerprint": "firefox",
        },
        "vless-ws": {
            "remark": host_label("vless-ws", node_name, country),
            "address": panel_domain,
            "port": 443,
            "sni": panel_domain,
            "path": "/ws",
            "securityLayer": "TLS",
            "alpn": "http/1.1",
            "fingerprint": "firefox",
        },
        "trojan-grpc": {
            "remark": host_label("trojan-grpc", node_name, country),
            "address": panel_domain,
            "port": 443,
            "sni": panel_domain,
            "path": "trojan-grpc",
            "securityLayer": "TLS",
            "alpn": "h2",
            "fingerprint": "firefox",
        },
        "hysteria2": {
            "remark": host_label("hysteria2", node_name, country),
            "address": panel_domain,
            "port": 443,
            "sni": panel_domain,
            "path": None,
            "securityLayer": "TLS",
            "alpn": "h3",
            "fingerprint": None,
        },
    }


class GoWaveAPIError(Exception):
    def __init__(self, message, status_code=None, response_body=None):
        super().__init__(message)
        self.status_code = status_code
        self.response_body = response_body


class GoWaveNodeNameTaken(GoWaveAPIError):
    """Another server already registered under the name this run asked for.

    Kept apart from the general API error because it is not a failure of the
    Panel: a repeated install of the same node meets its own name and must be
    reconciled, while a different server meeting it must not be adopted — the
    registration would rewrite that node's address and silently move another
    deployment's traffic endpoint.
    """


class GoWaveHostConflict(GoWaveAPIError):
    """A Host record this run would have to relabel cannot be proven its own.

    A remark is a label: the wizard writes a country flag and a node name into
    it, so it changes between runs, and an operator can type one by hand. A
    record that no recorded UUID and no unique inbound/node pairing claims is
    therefore left alone, and the run stops before it writes a duplicate or
    adopts a stranger's Host.
    """


class ServerRoutingStateError(GoWaveAPIError):
    """Raised when `state.json.serverRouting` has an invalid schema, version, or secret field."""


class CascadeStateError(GoWaveAPIError):
    """Raised when `state.json.cascades` or `cascadeRetiredRoutes` violates schema, graph, or secret rules."""


UUIDV4_ROUTE_MIN = 16384
UUIDV4_ROUTE_MAX = 20479
CASCADE_COMPOSITIONS = ("cascade-only", "cascade+direct-exit", "custom")
_CASCADE_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_CASCADE_DECIMAL_ID_RE = re.compile(r"^[0-9]+$")
CASCADE_SECRET_KEY_NAMES = frozenset({
    "vlessuuid",
    "vless_uuid",
    "privatekey",
    "private_key",
    "password",
    "trojanpassword",
    "trojan_password",
    "sspassword",
    "ss_password",
    "token",
    "secret",
    "secret_key",
    "app_secret",
})
_CASCADE_TRUNK_REQUIRED_FIELDS = (
    "service_user_uuid",
    "service_user_name",
    "service_squad_uuid",
    "exit_dial_address",
    "exit_reality_inbound_tag",
    "exit_reality_inbound_uuid",
    "exit_reality_sni",
    "exit_reality_public_key",
    "exit_reality_short_id",
)


def _check_no_cascade_secrets(value, path="cascades"):
    """Reject secret-bearing keys anywhere inside persisted Cascade metadata."""
    if isinstance(value, dict):
        for key, item in value.items():
            key_norm = str(key).strip().lower()
            if key_norm in CASCADE_SECRET_KEY_NAMES:
                raise CascadeStateError(
                    f"{path}.{key} is a forbidden secret field in state.json"
                )
            _check_no_cascade_secrets(item, f"{path}.{key}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _check_no_cascade_secrets(item, f"{path}[{idx}]")


def _is_loopback_dial_address(address):
    raw = str(address or "").strip().lower().strip("[]").rstrip(".")
    if not raw or raw in {"localhost", "::1", "::", "0.0.0.0"}:
        return True
    try:
        ip_obj = ipaddress.ip_address(raw)
        return ip_obj.is_loopback or ip_obj.is_unspecified
    except ValueError:
        return False


def _validate_node_ref(node_ref, role_name):
    if not isinstance(node_ref, dict):
        raise CascadeStateError(f"Cascade {role_name} must be an object")
    out = {}
    for field in ("uuid", "name", "profile_uuid"):
        val = node_ref.get(field)
        if not isinstance(val, str) or not val.strip():
            raise CascadeStateError(f"Cascade {role_name}.{field} must be a non-empty string")
        out[field] = val.strip()
    country = node_ref.get("country")
    if country is not None:
        if not isinstance(country, str):
            raise CascadeStateError(f"Cascade {role_name}.country must be a string when present")
        out["country"] = country.strip().upper()
    return out


def validate_cascade_entry(cascade_id, entry):
    """Validate one `state.json.cascades[cascade_id]` record without persisting secrets."""
    if not isinstance(cascade_id, str) or not _CASCADE_ID_RE.fullmatch(cascade_id):
        raise CascadeStateError(f"Invalid cascade identifier {cascade_id!r}")
    if not isinstance(entry, dict):
        raise CascadeStateError(f"Cascade {cascade_id!r} entry must be an object")
    _check_no_cascade_secrets(entry, path=f"cascades.{cascade_id}")

    entry_id = entry.get("id")
    if entry_id != cascade_id:
        raise CascadeStateError(f"Cascade {cascade_id!r} id field mismatch: {entry_id!r}")

    entry_node = _validate_node_ref(entry.get("entry_node"), "entry_node")
    exit_node = _validate_node_ref(entry.get("exit_node"), "exit_node")
    if entry_node["uuid"] == exit_node["uuid"]:
        raise CascadeStateError(f"Cascade {cascade_id!r} cannot use the same node as both Entry and Exit")

    composition = entry.get("composition")
    if composition not in CASCADE_COMPOSITIONS:
        raise CascadeStateError(
            f"Cascade {cascade_id!r} composition must be one of {CASCADE_COMPOSITIONS}, got {composition!r}"
        )
    direct_entry = entry.get("direct_entry")
    direct_exit = entry.get("direct_exit")
    if not isinstance(direct_entry, bool) or not isinstance(direct_exit, bool):
        raise CascadeStateError(f"Cascade {cascade_id!r} direct_entry and direct_exit must be booleans")
    if composition == "cascade-only" and (direct_entry or direct_exit):
        raise CascadeStateError(f"Cascade {cascade_id!r} cascade-only cannot enable direct_entry or direct_exit")
    if composition == "cascade+direct-exit" and (direct_entry or not direct_exit):
        raise CascadeStateError(f"Cascade {cascade_id!r} cascade+direct-exit requires direct_entry=False, direct_exit=True")

    route_id = entry.get("vless_route_id")
    if isinstance(route_id, bool) or not isinstance(route_id, int) or not (1 <= route_id <= 65535):
        raise CascadeStateError(f"Cascade {cascade_id!r} vless_route_id must be an integer in 1..65535")
    if UUIDV4_ROUTE_MIN <= route_id <= UUIDV4_ROUTE_MAX:
        raise CascadeStateError(
            f"Cascade {cascade_id!r} vless_route_id {route_id} collides with reserved UUIDv4 range 16384..20479"
        )

    trunk = entry.get("trunk")
    if not isinstance(trunk, dict):
        raise CascadeStateError(f"Cascade {cascade_id!r} trunk must be an object")
    norm_trunk = {}
    for field in _CASCADE_TRUNK_REQUIRED_FIELDS:
        val = trunk.get(field)
        if not isinstance(val, str) or not val.strip():
            raise CascadeStateError(f"Cascade {cascade_id!r} trunk.{field} must be a non-empty string")
        norm_trunk[field] = val.strip()
    if _is_loopback_dial_address(norm_trunk["exit_dial_address"]):
        raise CascadeStateError(
            f"Cascade {cascade_id!r} trunk.exit_dial_address cannot be loopback: {norm_trunk['exit_dial_address']!r}"
        )

    client_squad_uuid = entry.get("client_squad_uuid")
    if not isinstance(client_squad_uuid, str) or not client_squad_uuid.strip():
        raise CascadeStateError(f"Cascade {cascade_id!r} client_squad_uuid must be a non-empty string")

    managed_hosts = entry.get("managed_host_uuids")
    if (
        not isinstance(managed_hosts, list)
        or not managed_hosts
        or any(not isinstance(h, str) or not h.strip() for h in managed_hosts)
        or len(set(managed_hosts)) != len(managed_hosts)
    ):
        raise CascadeStateError(f"Cascade {cascade_id!r} managed_host_uuids must be a non-empty unique list of strings")

    norm = {
        "id": cascade_id,
        "entry_node": entry_node,
        "exit_node": exit_node,
        "composition": composition,
        "direct_entry": direct_entry,
        "direct_exit": direct_exit,
        "vless_route_id": route_id,
        "trunk": norm_trunk,
        "client_squad_uuid": client_squad_uuid.strip(),
        "managed_host_uuids": [h.strip() for h in managed_hosts],
    }

    if "routing_sha256" in entry:
        digest = entry["routing_sha256"]
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            raise CascadeStateError(f"Cascade {cascade_id!r} has an invalid routing fingerprint")
        norm["routing_sha256"] = digest

    if "access_mode" in entry:
        mode = entry["access_mode"]
        if mode not in ("protected", "shared"):
            raise CascadeStateError(f"Cascade {cascade_id!r} has an invalid access_mode")
        if mode == "shared" and "compiled_member_ids" in entry:
            raise CascadeStateError(f"Shared Cascade {cascade_id!r} cannot store compiled_member_ids")
        norm["access_mode"] = mode

    if "direct_host_refs" in entry and entry["direct_host_refs"] is not None:
        refs = entry["direct_host_refs"]
        if not isinstance(refs, dict):
            raise CascadeStateError(f"Cascade {cascade_id!r} direct_host_refs must be an object")
        norm_refs = {}
        for side in ("entry", "exit"):
            side_vals = refs.get(side, [])
            if not isinstance(side_vals, list) or any(not isinstance(v, str) or not v.strip() for v in side_vals):
                raise CascadeStateError(f"Cascade {cascade_id!r} direct_host_refs.{side} must be a list of strings")
            norm_refs[side] = _dedup_preserve_order([v.strip() for v in side_vals])
        norm["direct_host_refs"] = norm_refs

    if "profile_compiled_at" in entry and entry["profile_compiled_at"] is not None:
        if not isinstance(entry["profile_compiled_at"], str):
            raise CascadeStateError(f"Cascade {cascade_id!r} profile_compiled_at must be a string")
        norm["profile_compiled_at"] = entry["profile_compiled_at"].strip()

    if "compiled_member_ids" in entry and entry["compiled_member_ids"] is not None:
        members = entry["compiled_member_ids"]
        if not isinstance(members, list) or any(
            not isinstance(m, str) or not _CASCADE_DECIMAL_ID_RE.fullmatch(m) for m in members
        ):
            raise CascadeStateError(
                f"Cascade {cascade_id!r} compiled_member_ids must be a list of decimal ID strings"
            )
        norm["compiled_member_ids"] = _dedup_preserve_order(members)

    return norm


def validate_cascade_retired_routes(retired_map):
    """Validate `state.json.cascadeRetiredRoutes` mapping Entry UUIDs to retired `vlessRouteId` ints."""
    if not isinstance(retired_map, dict):
        raise CascadeStateError("state.json.cascadeRetiredRoutes must be an object")
    _check_no_cascade_secrets(retired_map, path="cascadeRetiredRoutes")
    normalized = {}
    for entry_uuid, routes in retired_map.items():
        if not isinstance(entry_uuid, str) or not entry_uuid.strip():
            raise CascadeStateError("cascadeRetiredRoutes keys must be non-empty Entry node UUID strings")
        if not isinstance(routes, list):
            raise CascadeStateError(f"cascadeRetiredRoutes[{entry_uuid!r}] must be a list of integers")
        seen = set()
        for rid in routes:
            if isinstance(rid, bool) or not isinstance(rid, int) or not (1 <= rid <= 65535):
                raise CascadeStateError(
                    f"cascadeRetiredRoutes[{entry_uuid!r}] contains invalid route {rid!r} (expected 1..65535)"
                )
            if UUIDV4_ROUTE_MIN <= rid <= UUIDV4_ROUTE_MAX:
                raise CascadeStateError(f"Retired route {rid} on Entry {entry_uuid} overlaps UUIDv4 markers")
            seen.add(rid)
        if seen:
            normalized.setdefault(entry_uuid.strip(), set()).update(seen)
    normalized = {key: sorted(routes) for key, routes in normalized.items()}
    return normalized


def validate_cascades_state(state_data):
    """Validate additive `cascades` and `cascadeRetiredRoutes` invariants in `state.json`."""
    if not isinstance(state_data, dict):
        raise CascadeStateError("state.json root must be an object")
    raw_cascades = state_data.get("cascades", {})
    if not isinstance(raw_cascades, dict):
        raise CascadeStateError("state.json.cascades must be an object")
    normalized_cascades = {
        cid: validate_cascade_entry(cid, entry)
        for cid, entry in raw_cascades.items()
    }
    retired = validate_cascade_retired_routes(state_data.get("cascadeRetiredRoutes", {}))

    entry_nodes = {c["entry_node"]["uuid"] for c in normalized_cascades.values()}
    exit_nodes = {c["exit_node"]["uuid"] for c in normalized_cascades.values()}
    overlap = sorted(entry_nodes & exit_nodes)
    if overlap:
        raise CascadeStateError(
            f"Cascade graph violates Entry/Exit bipartiteness on node(s): {', '.join(overlap)}"
        )

    pairs = {}
    routes_by_entry = {}
    modes_by_entry = {}
    for cid, cdata in normalized_cascades.items():
        e_uuid = cdata["entry_node"]["uuid"]
        mode = cdata.get("access_mode", "protected")
        if modes_by_entry.setdefault(e_uuid, mode) != mode:
            raise CascadeStateError(f"Entry {e_uuid} mixes protected and shared Cascade access")
        x_uuid = cdata["exit_node"]["uuid"]
        pair = (e_uuid, x_uuid)
        if pair in pairs:
            raise CascadeStateError(
                f"Duplicate Cascade pair ({e_uuid}, {x_uuid}) in {pairs[pair]!r} and {cid!r}"
            )
        pairs[pair] = cid

        rid = cdata["vless_route_id"]
        entry_routes = routes_by_entry.setdefault(e_uuid, {})
        if rid in entry_routes:
            raise CascadeStateError(
                f"Duplicate vless_route_id {rid} on Entry {e_uuid} in {entry_routes[rid]!r} and {cid!r}"
            )
        if rid in retired.get(e_uuid, ()):
            raise CascadeStateError(
                f"Active Cascade {cid!r} reuses retired vless_route_id {rid} on Entry {e_uuid}"
            )
        entry_routes[rid] = cid

    return normalized_cascades, retired


def get_cascades_map(state_data):
    """Return validated `cascades` mapping from loaded `state_data`."""
    if not isinstance(state_data, dict) or "cascades" not in state_data:
        return {}
    cascades, _ = validate_cascades_state(state_data)
    return cascades


def get_cascade_retired_routes_map(state_data):
    """Return validated `cascadeRetiredRoutes` mapping from loaded `state_data`."""
    if not isinstance(state_data, dict) or "cascadeRetiredRoutes" not in state_data:
        return {}
    _, retired = validate_cascades_state(state_data)
    return retired


def validate_server_routing_entry(entry):
    """Validate one node's `state.json.serverRouting` entry without secrets."""
    if not isinstance(entry, dict):
        raise ServerRoutingStateError("serverRouting entry must be a JSON object")
    unknown = set(entry) - SERVER_ROUTING_STATE_FIELDS
    if unknown:
        raise ServerRoutingStateError(
            f"Unexpected field(s) in serverRouting entry: {', '.join(sorted(unknown))}"
        )
    missing = SERVER_ROUTING_STATE_FIELDS - set(entry)
    if missing:
        raise ServerRoutingStateError(
            f"Missing required field(s) in serverRouting entry: {', '.join(sorted(missing))}"
        )
    version = entry.get("version")
    if type(version) is not int or version != SERVER_ROUTING_STATE_VERSION:
        raise ServerRoutingStateError(
            f"Unsupported serverRouting entry version {version!r}; expected {SERVER_ROUTING_STATE_VERSION}"
        )
    try:
        normalized_policy = normalize_server_routing_policy({
            "preset": entry["preset"],
            **{key: entry[key] for key in SERVER_ROUTING_LIST_KEYS},
        })
    except ServerRoutingValidationError as exc:
        raise ServerRoutingStateError(str(exc)) from exc

    profile_uuid = entry["profileUuid"]
    if not isinstance(profile_uuid, str) or not profile_uuid.strip():
        raise ServerRoutingStateError("serverRouting entry profileUuid must be a non-empty string")
    for text_key in ("geodataSource", "geodataRelease", "geodataPublishedAt"):
        if not isinstance(entry[text_key], str):
            raise ServerRoutingStateError(f"serverRouting field {text_key!r} must be a string")
    for hash_key in ("geositeSha256", "geoipSha256"):
        digest = entry[hash_key]
        if not isinstance(digest, str) or (digest and not _SHA256_HEX_RE.fullmatch(digest)):
            raise ServerRoutingStateError(
                f"serverRouting field {hash_key!r} must be empty or a 64-character lowercase hex SHA-256"
            )

    return {
        "version": SERVER_ROUTING_STATE_VERSION,
        **normalized_policy,
        "profileUuid": profile_uuid,
        "geodataSource": entry["geodataSource"],
        "geodataRelease": entry["geodataRelease"],
        "geodataPublishedAt": entry["geodataPublishedAt"],
        "geositeSha256": entry["geositeSha256"],
        "geoipSha256": entry["geoipSha256"],
    }


def build_server_routing_state_entry(
    policy,
    profile_uuid,
    *,
    geodata_source=DEFAULT_GEODATA_SOURCE,
    geodata_release="",
    geodata_published_at="",
    geosite_sha256="",
    geoip_sha256="",
):
    """Build and validate a `state.json.serverRouting` entry for one node."""
    norm = normalize_server_routing_policy(policy)
    return validate_server_routing_entry({
        "version": SERVER_ROUTING_STATE_VERSION,
        **norm,
        "profileUuid": profile_uuid,
        "geodataSource": geodata_source,
        "geodataRelease": geodata_release,
        "geodataPublishedAt": geodata_published_at,
        "geositeSha256": geosite_sha256,
        "geoipSha256": geoip_sha256,
    })


def get_server_routing_map(state_data):
    """Return validated `{node_uuid: entry}` from `state.json`, or `{}` on legacy state."""
    if not isinstance(state_data, dict):
        raise ServerRoutingStateError("state.json root must be a JSON object")
    raw_map = state_data.get("serverRouting")
    if raw_map is None:
        return {}
    if not isinstance(raw_map, dict):
        raise ServerRoutingStateError("state.json serverRouting must be an object keyed by node UUID")
    validated = {}
    for node_uuid, entry in raw_map.items():
        if not isinstance(node_uuid, str) or not node_uuid.strip():
            raise ServerRoutingStateError("serverRouting keys must be non-empty node UUID strings")
        validated[node_uuid] = validate_server_routing_entry(entry)
    return validated


def get_node_server_routing(state_data, node_uuid):
    """Return the validated serverRouting entry for `node_uuid`, or None."""
    return get_server_routing_map(state_data).get(str(node_uuid or ""))


def cascade_routing_digest(config):
    rules = json.dumps(config["routing"], sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(rules.encode()).hexdigest()


def record_cascade_routing(state, node_uuid, config):
    for link in (state.get("cascades") or {}).values():
        if link["entry_node"]["uuid"] == node_uuid:
            link["routing_sha256"] = cascade_routing_digest(config)


def set_node_server_routing(state_data, node_uuid, entry):
    """Validate and store `entry` under `state_data['serverRouting'][node_uuid]`."""
    if not isinstance(node_uuid, str) or not node_uuid.strip():
        raise ServerRoutingStateError("node_uuid must be a non-empty string")
    current = get_server_routing_map(state_data)
    current[node_uuid] = validate_server_routing_entry(entry)
    state_data["serverRouting"] = current
    return state_data


def remove_node_server_routing(state_data, node_uuid):
    """Remove only `node_uuid` from `state_data['serverRouting']`."""
    if not isinstance(state_data, dict) or "serverRouting" not in state_data:
        return state_data
    current = get_server_routing_map(state_data)
    current.pop(str(node_uuid or ""), None)
    state_data["serverRouting"] = current
    return state_data


def resolve_node_profile_uuid(state_data, node_uuid):
    """Resolve `profileUuid` for `node_uuid`; root `profileUuid` applies only to `localNodeUuid`."""
    if not isinstance(state_data, dict) or not isinstance(node_uuid, str) or not node_uuid:
        return ""
    for entry in state_data.get("nodes") or []:
        if isinstance(entry, dict) and entry.get("uuid") == node_uuid:
            prof = entry.get("profileUuid")
            if isinstance(prof, str) and prof:
                return prof
    if node_uuid == state_data.get("localNodeUuid"):
        root_prof = state_data.get("profileUuid")
        if isinstance(root_prof, str) and root_prof:
            return root_prof
    return ""


def find_orphaned_server_routing_entries(state_data):
    """Return sorted node UUIDs in `serverRouting` not matching any known local or remote node."""
    sr_map = get_server_routing_map(state_data)
    known = set()
    local_uuid = state_data.get("localNodeUuid")
    if isinstance(local_uuid, str) and local_uuid:
        known.add(local_uuid)
    for entry in state_data.get("nodes") or []:
        if isinstance(entry, dict) and isinstance(entry.get("uuid"), str) and entry["uuid"]:
            known.add(entry["uuid"])
    return sorted(uuid for uuid in sr_map if uuid not in known)


def host_ownership(record):
    """The 4-tuple proving a Host belongs to one inbound/node set and optional route ID.

    Returns ``(profile_uuid, inbound_uuid, node_ids, vless_route_id)`` where
    ``vless_route_id`` is an integer ``1..65535`` or ``None``. Returns ``None``
    when required ownership fields are missing or ``vlessRouteId`` is malformed.
    """
    if not isinstance(record, dict):
        return None
    inbound = record.get("inbound")
    inbound = inbound if isinstance(inbound, dict) else {}
    profile = str(inbound.get("configProfileUuid") or "")
    inbound_uuid = str(inbound.get("configProfileInboundUuid") or "")
    node_ids = []
    for item in record.get("nodes") or []:
        if isinstance(item, dict):
            node_ids.append(str(item.get("uuid") or item.get("id") or ""))
        else:
            node_ids.append(str(item))
    node_ids = tuple(sorted(node_id for node_id in node_ids if node_id))
    if not (profile and inbound_uuid and node_ids):
        return None

    raw_route = record.get("vlessRouteId")
    if raw_route is None or raw_route == "":
        route_id = None
    elif isinstance(raw_route, bool):
        return None
    else:
        try:
            route_id = int(raw_route)
        except (TypeError, ValueError):
            return None
        if not (1 <= route_id <= 65535):
            return None
    return (profile, inbound_uuid, node_ids, route_id)


def _extract_list(res, key):
    data = res.get("response", res) if isinstance(res, dict) else res
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        if key in data and isinstance(data[key], list):
            return data[key]
        for v in data.values():
            if isinstance(v, list):
                return v
    return []


def _same_config(stored, candidate):
    """Whether a profile already holds the configuration this install compiles.

    The Panel restarts every node that uses a profile whenever the profile is
    written, so an install that re-sends an identical configuration interrupts a
    live traffic plane for nothing.
    """
    def _load(value):
        if isinstance(value, str):
            try:
                return json.loads(value)
            except json.JSONDecodeError:
                return None
        return value

    left = _load(stored)
    right = _load(candidate)
    if left is None or right is None:
        return False
    return left == right


def _same_node_configuration(node, payload):
    """Whether a node already carries the name, address, port and profile asked for."""
    if not isinstance(node, dict):
        return False
    if (node.get("name"), node.get("address"), node.get("port")) != (
        payload["name"], payload["address"], payload["port"],
    ):
        return False
    stored_profile = node.get("configProfile") or {}
    wanted_profile = payload["configProfile"]
    if stored_profile.get("activeConfigProfileUuid") != wanted_profile["activeConfigProfileUuid"]:
        return False
    stored_inbounds = sorted(
        str(item.get("uuid")) for item in stored_profile.get("activeInbounds") or []
        if isinstance(item, dict)
    )
    wanted_inbounds = sorted(str(uuid) for uuid in wanted_profile["activeInbounds"])
    return stored_inbounds == wanted_inbounds


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class GoWaveClient:
    @classmethod
    def management(cls, state_path, base_url="http://127.0.0.1:3000"):
        from modules.panel_credentials import local_origin, read_service

        try:
            origin = local_origin(state_path, base_url)
            data, _ = read_service(origin, management_only=True)
        except (OSError, ValueError):
            raise GoWaveAPIError("Check local Panel domain, loopback and service file; use recover --panel-access") from None
        return cls(base_url, token=data["MANAGEMENT_API_TOKEN"])

    def __init__(self, base_url="http://127.0.0.1:3000", token=None, ssl_context=None, timeout=15):
        self.base_url = base_url.rstrip("/")
        self.service_access = token is not None
        if self.service_access and (not token or base_url != 'http://127.0.0.1:3000'):
            raise GoWaveAPIError('Invalid local Panel service destination or token')
        self.opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect(),
                                                 urllib.request.HTTPSHandler(context=ssl_context))
        self.token = token
        self.token_expiry = 0
        self.username = None
        self.password = None
        self.ssl_context = ssl_context
        self.timeout = timeout
        # Transaction journal entries are appended before each API call is
        # considered complete, and are serialized by the orchestration layer.
        self.transaction_entities = []
        self.transaction_callback = None

    def _record_transaction_entity(self, resource_type, uuid, action, before=None):
        if not uuid:
            raise GoWaveAPIError(f"Cannot journal {resource_type}: API response has no UUID")
        entry = {"type": resource_type, "uuid": str(uuid), "action": action}
        if action == "updated":
            if not isinstance(before, dict) or not before:
                raise GoWaveAPIError(f"Refusing to update {resource_type} without a rollback snapshot")
            entry["before"] = before
        self.transaction_entities.append(entry)
        if self.transaction_callback is not None:
            self.transaction_callback(self.transaction_entities)

    def _record_pending_create(self, resource_type):
        """Persist an unresolved create intent before sending a mutating API request."""
        entry = {"type": resource_type, "action": "pending_create"}
        self.transaction_entities.append(entry)
        if self.transaction_callback is not None:
            self.transaction_callback(self.transaction_entities)
        return entry

    def _complete_pending_create(self, entry, uuid):
        if not uuid:
            raise GoWaveAPIError(
                f"Cannot complete journaled create for {entry.get('type')}: API response has no UUID"
            )
        entry["uuid"] = str(uuid)
        entry["action"] = "created"
        if self.transaction_callback is not None:
            self.transaction_callback(self.transaction_entities)

    def request(self, method, endpoint, data=None, headers=None, authenticate=True):
        if self.service_access and (not endpoint.startswith('/api/') or endpoint.startswith('/api/auth/')):
            raise GoWaveAPIError('Administrative login is not available in service mode')
        # Forward changes and journal replays share the collection-only scope keys.
        match = re.fullmatch(r'/api/(nodes|config-profiles|users)/([^/]+)', endpoint)
        if method == 'PATCH' and match:
            resource, identifier = match.groups()
            endpoint = '/api/' + resource
            data = dict(data)
            if resource == 'users':
                if not identifier.isdecimal():
                    raise GoWaveAPIError('Panel user update requires a numeric ID')
                data['id'] = int(identifier)
            else:
                data['uuid'] = identifier
            if resource == 'nodes' and isinstance(data.get('configProfile'), dict):
                profile = data['configProfile'].copy()
                if 'activeInbounds' in profile:
                    profile['activeInbounds'] = [item['uuid'] if isinstance(item, dict) else item
                                                 for item in profile['activeInbounds']]
                data['configProfile'] = profile
        url = f"{self.base_url}{endpoint}"
        req_headers = {
            "Accept": "application/json",
            "Content-Type": "application/json",
            "User-Agent": "gowave-auto-nginx/1.0",
        }
        if headers:
            req_headers.update(headers)

        if authenticate and self.token:
            req_headers["Authorization"] = f"Bearer {self.token}"

        encoded_data = None
        if data is not None:
            if isinstance(data, (dict, list)):
                encoded_data = json.dumps(data).encode("utf-8")
            elif isinstance(data, str):
                encoded_data = data.encode("utf-8")
            else:
                encoded_data = data

        req = urllib.request.Request(url, data=encoded_data, headers=req_headers, method=method)

        # Persist an APPLYING checkpoint before non-idempotent creates. If the
        # API commits a POST but the subsequent UUID journal write fails, the
        # on-disk journal must not still look like a side-effect-free PREPARED
        # transaction.
        if method.upper() == "POST" and endpoint not in ("/api/auth/login", "/api/auth/register") and self.transaction_callback is not None:
            self.transaction_callback(self.transaction_entities)

        # Retrying a mutation after a timeout or 5xx can duplicate a request
        # that the server already committed but whose response was lost.
        # Restrict automatic retries to methods with safe/idempotent semantics.
        retryable_method = method.upper() in {"GET", "HEAD", "OPTIONS", "PUT", "DELETE"}
        # Non-idempotent requests still get one retry after an explicit 401:
        # authentication rejection guarantees the mutation was not accepted.
        max_retries = 3 if retryable_method else 2
        for attempt in range(max_retries):
            try:
                with self.opener.open(req, timeout=self.timeout) as resp:
                    resp_body = resp.read().decode("utf-8")
                    content_type = resp.headers.get("Content-Type", "")
                    if "application/json" in content_type:
                        try:
                            return json.loads(resp_body)
                        except json.JSONDecodeError:
                            return resp_body
                    return resp_body
            except urllib.error.HTTPError as e:
                err_body = e.read().decode("utf-8", errors="replace")
                # Handle 401 re-login (never re-login if the failing endpoint is login itself)
                if not self.service_access and e.code == 401 and self.username and self.password and attempt == 0 and endpoint != "/api/auth/login":
                    self.login(self.username, self.password)
                    req_headers["Authorization"] = f"Bearer {self.token}"
                    req = urllib.request.Request(url, data=encoded_data, headers=req_headers, method=method)
                    continue

                # Handle HTTP 429 Rate Limiting with exponential backoff 2, 4, 8s (or Retry-After header)
                if retryable_method and e.code == 429 and attempt < max_retries - 1:
                    retry_after = e.headers.get("Retry-After")
                    delay = int(retry_after) if retry_after and retry_after.isdigit() else 2 ** (attempt + 1)
                    time.sleep(delay)
                    continue

                # Handle HTTP 5xx Server Errors (500, 502, 503, 504) with backoff 1, 2, 4s
                if retryable_method and e.code in (500, 502, 503, 504) and attempt < max_retries - 1:
                    delay = 2 ** attempt
                    time.sleep(delay)
                    continue

                # Keep the raw response available to programmatic callers, but never
                # include an untrusted response body in an exception string/traceback.
                error_msg = f"HTTP {e.code} on {method} {endpoint}"
                raise GoWaveAPIError(error_msg, status_code=e.code, response_body=err_body) from e
            except (urllib.error.URLError, TimeoutError, ConnectionResetError) as e:
                if not retryable_method or attempt == max_retries - 1:
                    reason = getattr(e, "reason", None)
                    if isinstance(reason, ssl.SSLCertVerificationError):
                        category = "TLS verification error"
                    elif isinstance(reason, ssl.SSLError):
                        category = "TLS error"
                    else:
                        category = type(e).__name__
                    raise GoWaveAPIError(
                        f"Network error on {method} {endpoint} ({category})"
                    ) from None
                time.sleep(1)

    def register_initial_admin(self, username, password):
        self.username = username
        self.password = password
        try:
            res = self.request("POST", "/api/auth/register", {"username": username, "password": password}, authenticate=False)
            return res
        except GoWaveAPIError as e:
            if e.status_code in (400, 403, 409):
                # 403 is what the Panel answers once an admin already exists, so a
                # repeated install has to fall back to the credentials it holds.
                return self.login(username, password)
            raise

    def login(self, username, password):
        self.username = username
        self.password = password
        res = self.request("POST", "/api/auth/login", {"username": username, "password": password}, authenticate=False)
        token = None
        if isinstance(res, dict):
            token = res.get("response", {}).get("accessToken") or res.get("accessToken")
        if not token:
            raise GoWaveAPIError("Failed to obtain accessToken from login response")
        self.token = token
        self.token_expiry = time.time() + (12 * 3600) - 300
        return token

    def generate_x25519(self):
        res = self.request("GET", "/api/system/tools/x25519/generate")
        data = res.get("response", res) if isinstance(res, dict) else res
        private_key = None
        public_key = None

        if isinstance(data, dict):
            keypairs = data.get("keypairs")
            if isinstance(keypairs, list) and len(keypairs) > 0 and isinstance(keypairs[0], dict):
                private_key = keypairs[0].get("privateKey")
                public_key = keypairs[0].get("publicKey")
            else:
                private_key = data.get("privateKey")
                public_key = data.get("publicKey")
        elif isinstance(data, list) and len(data) > 0 and isinstance(data[0], dict):
            private_key = data[0].get("privateKey")
            public_key = data[0].get("publicKey")

        if not private_key or not public_key:
            raise GoWaveAPIError("Invalid x25519 response: required key material is missing")
        return {"privateKey": private_key, "publicKey": public_key}

    def existing_reality_material(self, profile_name, reality_domain):
        """The REALITY key material the installed profile already publishes.

        Installation is documented as repeatable, and every subscription the Panel
        has served carries this public key plus one of these short ids. Generating
        a new pair on a repeated install would silently invalidate every client
        that already imported the subscription, so the installed material is
        reused until the profile itself is gone.
        """
        res = self.request("GET", "/api/config-profiles")
        for profile in _extract_list(res, "configProfiles"):
            if not isinstance(profile, dict) or profile.get("name") != profile_name:
                continue
            config = profile.get("config")
            try:
                parsed = json.loads(config) if isinstance(config, str) else config
            except json.JSONDecodeError:
                return None
            for inbound in (parsed or {}).get("inbounds") or []:
                if not isinstance(inbound, dict):
                    continue
                reality = ((inbound.get("streamSettings") or {}).get("realitySettings") or {})
                server_names = reality.get("serverNames") or []
                private_key = reality.get("privateKey")
                short_ids = reality.get("shortIds") or []
                if not private_key or not short_ids or reality_domain not in server_names:
                    continue
                public_key = (reality.get("settings") or {}).get("publicKey") or ""
                return {
                    "privateKey": private_key,
                    "publicKey": public_key,
                    "shortIds": [str(value) for value in short_ids],
                }
        return None

    def compile_config_profile(self, node_name, reality_domain, private_key, short_ids=None,
                               public_key=None, vision_domain=None, panel_domain=None,
                               vision_cert_dir=None, primary_cert_dir=None, include_hysteria2=None,
                               server_routing=None, include_ads_block=True, geodata_cron=None,
                               cascade_state=None, trunk_inbound_tags=(), protocol_pack=None,
                               node_uuid=None, geodata=None, server_dns=None):
        if short_ids is None:
            short_ids = [secrets.token_hex(8) for _ in range(8)]

        if protocol_pack is None:
            # The new base composition, not an inference from Vision: a caller
            # carrying a Vision domain must name pack 2 or 4 explicitly, while a
            # saved old plan carries its own compatibility pack (3 or 4).
            protocol_pack = 1
        if isinstance(protocol_pack, bool) or protocol_pack not in PROTOCOL_PACKS:
            raise ValueError(f"Invalid protocol pack {protocol_pack!r}; expected 1, 2, 3 or 4")
        wants_vision = protocol_pack in (2, 4)
        if wants_vision and not vision_domain:
            raise ValueError(f"Protocol pack {protocol_pack} requires a dedicated Vision domain")
        if not wants_vision and vision_domain:
            raise ValueError(f"Protocol pack {protocol_pack} excludes the Vision inbound")
        include_compat = protocol_pack in (3, 4)

        if include_hysteria2 is None:
            enable_hysteria2 = bool(panel_domain)
        else:
            enable_hysteria2 = bool(include_hysteria2)
        if enable_hysteria2 and not panel_domain:
            raise ValueError("Hysteria2 requires the node's primary domain (panel_domain)")

        # 1. Inbound REALITY
        reality_template = json.loads((XRAY_ASSETS_DIR / "vless-reality.json").read_text())
        reality_template["tag"] = f"vless-reality-{node_name}"
        reality_template["streamSettings"]["realitySettings"]["serverNames"] = [reality_domain]
        reality_template["streamSettings"]["realitySettings"]["privateKey"] = private_key
        reality_template["streamSettings"]["realitySettings"]["shortIds"] = short_ids
        if public_key:
            reality_template["streamSettings"]["realitySettings"].setdefault("settings", {})["publicKey"] = public_key

        inbounds = [reality_template]

        # 2. Optional Inbound Vision (VLESS + XTLS Vision) - only compiled when a dedicated 3rd domain is provided
        if vision_domain:
            v_domain = vision_domain
            # The certificate can live in a lineage whose name is not the served
            # name (certbot keeps `example.com-0001` when the name was re-issued),
            # so the directory the caller adopted is used when it names one.
            cert_dir = (vision_cert_dir or f"/etc/letsencrypt/live/{v_domain}").rstrip("/")
            cert_file = f"{cert_dir}/fullchain.pem"
            key_file = f"{cert_dir}/privkey.pem"

            vision_template = json.loads((XRAY_ASSETS_DIR / "vless-vision.json").read_text())
            vision_template["tag"] = f"vless-vision-{node_name}"
            if "fallbacks" in vision_template.get("settings", {}):
                for fb in vision_template["settings"]["fallbacks"]:
                    if fb.get("name") == "DOMAIN_PLACEHOLDER":
                        fb["name"] = v_domain
            tls_settings = vision_template["streamSettings"]["tlsSettings"]
            tls_settings["serverName"] = v_domain
            for cert in tls_settings.get("certificates", []):
                if cert.get("certificateFile") == "CERT_FILE_PLACEHOLDER":
                    cert["certificateFile"] = cert_file
                if cert.get("keyFile") == "KEY_FILE_PLACEHOLDER":
                    cert["keyFile"] = key_file
            inbounds.append(vision_template)

        # 3. Inbound XHTTP
        xhttp_template = json.loads((XRAY_ASSETS_DIR / "vless-xhttp.json").read_text())
        xhttp_template["tag"] = f"vless-xhttp-{node_name}"
        inbounds.append(xhttp_template)

        # 4. Inbound WS and 5. Inbound Trojan gRPC are compatibility transports,
        # present only in packs 3 and 4.
        if include_compat:
            ws_template = json.loads((XRAY_ASSETS_DIR / "vless-ws.json").read_text())
            ws_template["tag"] = f"vless-ws-{node_name}"
            inbounds.append(ws_template)

            trojan_template = json.loads((XRAY_ASSETS_DIR / "trojan-grpc.json").read_text())
            trojan_template["tag"] = f"trojan-grpc-{node_name}"
            inbounds.append(trojan_template)

        # 6. Native Hysteria2 on UDP/443 using the node's own primary identity and
        # selected primary certificate lineage (never Vision).
        if enable_hysteria2:
            p_dir = (primary_cert_dir or f"/etc/letsencrypt/live/{panel_domain}").rstrip("/")
            p_cert = f"{p_dir}/fullchain.pem"
            p_key = f"{p_dir}/privkey.pem"
            hy2_template = json.loads((XRAY_ASSETS_DIR / "hysteria2.json").read_text())
            hy2_template["tag"] = f"hysteria2-{node_name}"
            hy2_tls = hy2_template["streamSettings"]["tlsSettings"]
            hy2_tls["serverName"] = panel_domain
            for cert in hy2_tls.get("certificates", []):
                if cert.get("certificateFile") == "CERT_FILE_PLACEHOLDER":
                    cert["certificateFile"] = p_cert
                if cert.get("keyFile") == "KEY_FILE_PLACEHOLDER":
                    cert["keyFile"] = p_key
            inbounds.append(hy2_template)

        # Authoritative routing block (replaced by apply_server_routing_to_config below)
        routing_block = {
            "domainStrategy": "IPIfNonMatch",
            "rules": [
                {
                    "type": "field",
                    "outboundTag": "BLOCK",
                    "ip": [GEOIP_PRIVATE_RULE],
                },
                {
                    "type": "field",
                    "outboundTag": "BLOCK",
                    "protocol": ["bittorrent"],
                },
            ],
        }

        raw_xray = {
            "inbounds": inbounds,
            "outbounds": [
                {
                    "tag": "DIRECT",
                    "protocol": "freedom",
                },
                {
                    "tag": "BLOCK",
                    "protocol": "blackhole",
                },
            ],
            "routing": routing_block,
        }
        if geodata is None and (node_uuid is not None or geodata_cron):
            geodata = {"assets": [dict(item) for item in GEODATA_ASSETS]}
            if geodata_cron:
                geodata["cron"] = geodata_cron
        compiled = apply_server_routing_to_config(
            raw_xray,
            policy=server_routing,
            include_ads_block=include_ads_block,
            geodata=geodata,
            cascade_state=cascade_state,
            trunk_inbound_tags=trunk_inbound_tags,
            node_uuid=node_uuid,
            server_dns=server_dns,
        )
        return json.dumps(compiled, indent=2)

    def finalize_profile_geodata(self, profile_uuid, node_uuid, *, policy=None,
                                 include_ads_block=True, cascade_state=None,
                                 server_dns=None):
        """Attach the node-specific daily geodata schedule once the node UUID exists."""
        profile = self.get_config_profile(profile_uuid)
        raw_config = profile.get("config")
        doc = json.loads(raw_config) if isinstance(raw_config, str) else copy.deepcopy(raw_config)
        compiled = apply_server_routing_to_config(
            doc,
            policy=policy,
            include_ads_block=include_ads_block,
            geodata={"assets": [dict(item) for item in GEODATA_ASSETS]},
            cascade_state=cascade_state,
            node_uuid=node_uuid,
            server_dns=server_dns,
        )
        return self.provision_config_profile(profile["name"], compiled)

    def get_subscription_templates(self):
        """Every subscription-template row the Panel holds.

        A subscription without an external-squad override reads the row named
        `Default` for its type, so the caller addresses a row by name and type
        rather than by position.
        """
        answer = self.request("GET", "/api/subscription-templates")
        return _extract_list(answer, "templates")

    def update_subscription_template(self, uuid, template_type, template_json=None,
                                     template_yaml=None, before=None):
        """Replace one subscription-template row, journaling its before-image.

        The Panel stores an Xray or sing-box template as a JSON string in
        `templateJson` and a Mihomo or Stash template as base64 YAML in
        `encodedTemplateYaml`; a PATCH carries the one the row's type uses.
        """
        if not uuid:
            raise GoWaveAPIError("Cannot update a subscription template without its UUID")
        if template_json is None and template_yaml is None:
            raise GoWaveAPIError(f"Refusing to update template {uuid} with no content")
        payload = {"uuid": uuid, "templateType": template_type}
        if template_json is not None:
            if isinstance(template_json, str):
                stripped = template_json.lstrip()
                if stripped[:1] in ("{", "["):
                    # The endpoint takes the document itself. A JSON string is
                    # stored quoted and then dropped by the template map, which
                    # empties every subscription of that family.
                    template_json = json.loads(template_json)
            payload["templateJson"] = template_json
        if template_yaml is not None:
            if isinstance(template_yaml, str):
                template_yaml = template_yaml.encode("utf-8")
            payload["encodedTemplateYaml"] = base64.b64encode(template_yaml).decode("ascii")
        self._record_transaction_entity("template", uuid, "updated", before)
        return self.request("PATCH", "/api/subscription-templates", payload)

    def provision_config_profile(self, profile_name, raw_config_json):
        # Check existing profiles
        existing_profiles = self.request("GET", "/api/config-profiles")
        profiles_list = _extract_list(existing_profiles, "configProfiles")
        target_uuid = None
        if isinstance(profiles_list, list):
            for p in profiles_list:
                if p.get("name") == profile_name:
                    target_uuid = p.get("uuid")
                    break

        if target_uuid:
            existing = next((p for p in profiles_list if p.get("uuid") == target_uuid), None)
            if not isinstance(existing, dict) or not all(k in existing for k in ("name", "config")):
                raise GoWaveAPIError(f"Cannot safely update profile {target_uuid}: profile list has no complete rollback configuration snapshot")
            if _same_config(existing["config"], raw_config_json) and existing["name"] == profile_name:
                profile_uuid = target_uuid
            else:
                before = {"name": existing["name"], "config": existing["config"]}
                self._record_transaction_entity("profile", target_uuid, "updated", before)
                self.request("PATCH", f"/api/config-profiles/{target_uuid}", {"name": profile_name, "config": raw_config_json})
                profile_uuid = target_uuid
        else:
            pending = self._record_pending_create("profile")
            res = self.request("POST", "/api/config-profiles", {"name": profile_name, "config": raw_config_json})
            data = res.get("response", res)
            profile_uuid = data.get("uuid")
            self._complete_pending_create(pending, profile_uuid)

        # 5-point verification checklist on computed-config
        computed = self.request("GET", f"/api/config-profiles/{profile_uuid}/computed-config")
        computed_data = computed.get("response", computed) if isinstance(computed, dict) else computed
        if isinstance(computed_data, dict) and "config" in computed_data:
            config_val = computed_data["config"]
            computed_json = json.loads(config_val) if isinstance(config_val, str) else config_val
        elif isinstance(computed_data, str):
            computed_json = json.loads(computed_data)
        else:
            computed_json = computed_data

        inbounds = computed_json.get("inbounds", []) if isinstance(computed_json, dict) else []
        expected_raw = json.loads(raw_config_json) if isinstance(raw_config_json, str) else raw_config_json
        expected_inbounds = expected_raw.get("inbounds", []) if isinstance(expected_raw, dict) else []
        expected_count = len(expected_inbounds)
        if len(inbounds) != expected_count:
            raise GoWaveAPIError(f"5-point checklist failure: expected {expected_count} inbounds, got {len(inbounds)}")
        expected_shape = sorted(
            (str(item.get("tag") or ""), str(item.get("protocol") or ""), item.get("port"))
            for item in expected_inbounds if isinstance(item, dict)
        )
        actual_shape = sorted(
            (str(item.get("tag") or ""), str(item.get("protocol") or ""), item.get("port"))
            for item in inbounds if isinstance(item, dict)
        )
        if expected_shape != actual_shape:
            raise GoWaveAPIError(
                "5-point checklist failure: computed inbounds do not match the compiled composition: "
                f"expected {expected_shape}, got {actual_shape}"
            )

        # Retrieve inbounds list
        inbounds_list = self.list_profile_inbounds(profile_uuid)
        return {"profile_uuid": profile_uuid, "inbounds": inbounds_list}

    def list_profile_inbounds(self, profile_uuid):
        """The inbounds one profile holds, as the Panel answers them.

        The provisioning checklist and the resume re-apply both read the same
        answer: a profile is the authority on which inbound UUIDs exist, so a
        recorded association is only re-appliable when its inbounds are here.
        """
        inbounds_res = self.request("GET", f"/api/config-profiles/{profile_uuid}/inbounds")
        inbounds_data = inbounds_res.get("response", inbounds_res) if isinstance(inbounds_res, dict) else inbounds_res
        if isinstance(inbounds_data, dict) and "inbounds" in inbounds_data:
            inbounds_list = inbounds_data["inbounds"]
        elif isinstance(inbounds_data, list):
            inbounds_list = inbounds_data
        else:
            inbounds_list = []
        return [item for item in inbounds_list if isinstance(item, dict)]

    def list_config_profiles(self):
        """Return all config profiles currently held by the Panel."""
        return _extract_list(self.request("GET", "/api/config-profiles"), "configProfiles")

    def get_config_profile(self, profile_uuid):
        """Fetch one config profile by UUID and validate it carries a complete config snapshot."""
        if not profile_uuid:
            raise GoWaveAPIError("Cannot fetch a config profile without its UUID")
        for profile in self.list_config_profiles():
            if isinstance(profile, dict) and str(profile.get("uuid") or "") == str(profile_uuid):
                if not isinstance(profile.get("name"), str) or "config" not in profile:
                    raise GoWaveAPIError(
                        f"Cannot safely read profile {profile_uuid}: the Panel returned no complete profile"
                    )
                return profile
        raise GoWaveAPIError(f"Config profile {profile_uuid} was not found on the Panel")

    def get_computed_config(self, profile_uuid):
        """Fetch and parse `/api/config-profiles/{uuid}/computed-config`."""
        computed = self.request("GET", f"/api/config-profiles/{profile_uuid}/computed-config")
        computed_data = computed.get("response", computed) if isinstance(computed, dict) else computed
        if isinstance(computed_data, dict) and "config" in computed_data:
            config_val = computed_data["config"]
            parsed = json.loads(config_val) if isinstance(config_val, str) else config_val
        elif isinstance(computed_data, str):
            parsed = json.loads(computed_data)
        else:
            parsed = computed_data
        if not isinstance(parsed, dict):
            raise GoWaveAPIError(
                f"Panel computed-config for profile {profile_uuid} did not return a JSON object"
            )
        return parsed

    def patch_config_profile(self, profile_uuid, name, raw_config, *, before=None):
        """Update one config profile via PATCH and return its Panel-computed Xray config."""
        if not profile_uuid:
            raise GoWaveAPIError("Cannot update a config profile without its UUID")
        if before is not None:
            self._record_transaction_entity("profile", profile_uuid, "updated", before)
        raw_str = json.dumps(raw_config, indent=2) if isinstance(raw_config, dict) else str(raw_config)
        self.request(
            "PATCH",
            f"/api/config-profiles/{profile_uuid}",
            {"name": name, "config": raw_str},
        )
        return self.get_computed_config(profile_uuid)

    def list_hosts(self):
        """Return all Host records currently held by the Panel."""
        return _extract_list(self.request("GET", "/api/hosts"), "hosts")

    def list_internal_squads(self):
        """Return all internal squads currently held by the Panel."""
        return _extract_list(self.request("GET", "/api/internal-squads"), "internalSquads")

    def list_users(self):
        """Return all users currently held by the Panel across every page."""
        users = []
        seen_ids = set()
        start = 0
        size = 1000
        total = None
        while True:
            res = self.request("GET", f"/api/users?start={start}&size={size}")
            data = res.get("response", res) if isinstance(res, dict) else res
            if isinstance(data, dict):
                page = data.get("users")
                page_total = data.get("total")
                if page_total is not None:
                    if type(page_total) is not int or page_total < 0:
                        raise GoWaveAPIError(f"Panel returned invalid user total: {page_total!r}")
                    total = page_total
            elif isinstance(data, list):
                page = data
            else:
                raise GoWaveAPIError("Panel returned a malformed user list")
            if not isinstance(page, list) or len(page) > size:
                raise GoWaveAPIError("Panel returned a malformed user page")
            for user in page:
                if not isinstance(user, dict) or "id" not in user:
                    raise GoWaveAPIError("Panel returned a malformed user record")
                uid = user["id"]
                if uid in seen_ids:
                    raise GoWaveAPIError(f"Panel returned duplicate user id {uid!r}")
                seen_ids.add(uid)
                users.append(user)
            if total is not None:
                if len(users) > total:
                    raise GoWaveAPIError("Panel returned more users than its reported total")
                if len(users) == total:
                    break
            if not page or (total is None and len(page) < size):
                break
            start += len(page)
        if total is not None and len(users) != total:
            raise GoWaveAPIError(f"Panel user list is incomplete: got {len(users)} of {total}")
        return users

    def get_user_by_username(self, username):
        """Fetch one user by username, returning ``None`` on 404."""
        try:
            res = self.request("GET", f"/api/users/by-username/{username}")
        except GoWaveAPIError as exc:
            if exc.status_code == 404:
                return None
            raise
        data = res.get("response", res) if isinstance(res, dict) else res
        return data if isinstance(data, dict) else None

    def list_nodes(self):
        """The nodes the Panel already holds.

        The wizard reads this before it asks for a name and the registration
        reads it before it writes anything, so a name that is already taken is
        refused instead of adopted.
        """
        result = self.request('GET', '/api/nodes')
        data = result.get('response', result) if isinstance(result, dict) else result
        nodes = data.get('nodes') if isinstance(data, dict) else data
        if not isinstance(nodes, list) or not all(
            isinstance(node, dict) and isinstance(node.get('name'), str) and node['name']
            and isinstance(node.get('uuid'), str) and node['uuid'] for node in nodes
        ):
            raise GoWaveAPIError('The Panel returned an unreadable node inventory')
        return nodes

    def wait_for_user_resync_window(self, node_uuids, *, timeout=120):
        """Wait for fresh Panel metrics outside the post-start user resync window."""
        targets = set(node_uuids)
        deadline = time.monotonic() + timeout
        previous = {}
        settled = set()
        while time.monotonic() < deadline:
            nodes = {node['uuid']: node for node in self.list_nodes()}
            for uuid in targets:
                node = nodes.get(uuid)
                if not node or node.get('isDisabled'):
                    raise GoWaveAPIError('Cannot verify traffic: target node missing or disabled')
                uptime = node.get('xrayUptime') if node.get('isConnected') else None
                # Panel 1.5.1 polls health and stats independently. The last
                # user batch can race the first stats sample at or above 35s.
                if type(uptime) is not int or uptime <= 0:
                    previous.pop(uuid, None)
                    settled.discard(uuid)
                    continue
                if uptime < 35 or uptime < previous.get(uuid, uptime):
                    settled.discard(uuid)
                elif 35 <= previous.get(uuid, 0) < uptime:
                    settled.add(uuid)
                previous[uuid] = uptime
            if settled == targets:
                return
            time.sleep(min(2.0, max(0.0, deadline - time.monotonic())))
        raise GoWaveAPIError('Timed out waiting for fresh Xray uptime outside the user resync window')

    def verify_node_associations(self, node_uuid, profile_uuid, host_uuids, cascade_host_uuids=None):
        if not node_uuid or not isinstance(profile_uuid, str) or not profile_uuid:
            return False
        if not isinstance(host_uuids, list) or not host_uuids or any(
            not isinstance(uuid, str) or not uuid for uuid in host_uuids
        ) or len(set(host_uuids)) != len(host_uuids):
            return False
        nodes = [node for node in self.list_nodes() if isinstance(node, dict) and node.get("uuid") == node_uuid]
        if len(nodes) != 1:
            return False
        profile = nodes[0].get("configProfile")
        if not isinstance(profile, dict) or profile.get("activeConfigProfileUuid") != profile_uuid:
            return False
        active = profile.get("activeInbounds")
        if not isinstance(active, list):
            return False
        active_ids = [item.get("uuid") if isinstance(item, dict) else item for item in active]
        if any(not isinstance(item, str) or not item for item in active_ids):
            return False

        all_hosts = _extract_list(self.request("GET", "/api/hosts"), "hosts")
        by_uuid = {
            host["uuid"]: host
            for host in all_hosts
            if isinstance(host, dict) and isinstance(host.get("uuid"), str) and host["uuid"]
        }

        recorded = set(host_uuids)
        found = set()
        matched_inbounds = set()
        for host_uuid in recorded:
            host = by_uuid.get(host_uuid)
            ownership = host_ownership(host) if host is not None else None
            if ownership is None:
                return False
            owner_profile, inbound_uuid, owner_nodes, owner_route = ownership
            if (
                owner_profile != profile_uuid
                or owner_nodes != (node_uuid,)
                or owner_route is not None
                or inbound_uuid in matched_inbounds
            ):
                return False
            found.add(host_uuid)
            matched_inbounds.add(inbound_uuid)
        if not (found == recorded and matched_inbounds == set(active_ids)):
            return False

        if cascade_host_uuids is not None:
            expected_routes = {}
            if isinstance(cascade_host_uuids, dict):
                for h_uuid, exp_route in cascade_host_uuids.items():
                    if not isinstance(h_uuid, str) or not h_uuid or isinstance(exp_route, bool) or not isinstance(exp_route, int):
                        return False
                    expected_routes[h_uuid] = exp_route
            elif isinstance(cascade_host_uuids, (list, tuple, set)):
                for h_uuid in cascade_host_uuids:
                    if not isinstance(h_uuid, str) or not h_uuid or h_uuid in expected_routes:
                        return False
                    expected_routes[h_uuid] = None
            else:
                return False

            seen_pairs = set()
            active_set = set(active_ids)
            for h_uuid, exp_route in expected_routes.items():
                if h_uuid in recorded:
                    return False
                host = by_uuid.get(h_uuid)
                ownership = host_ownership(host) if host is not None else None
                if ownership is None:
                    return False
                owner_profile, inbound_uuid, owner_nodes, owner_route = ownership
                if (
                    owner_profile != profile_uuid
                    or owner_nodes != (node_uuid,)
                    or inbound_uuid not in active_set
                    or not isinstance(owner_route, int)
                    or not (1 <= owner_route <= 65535)
                ):
                    return False
                if exp_route is not None and owner_route != exp_route:
                    return False
                pair = (inbound_uuid, owner_route)
                if pair in seen_pairs:
                    return False
                seen_pairs.add(pair)

        return True

    def associate_node(self, node_name, node_address, node_port, profile_uuid, inbound_uuids,
                       existing_node_uuid=None, country_code=""):
        payload = {
            "name": node_name,
            "address": node_address,
            "port": node_port,
            "configProfile": {
                "activeConfigProfileUuid": profile_uuid,
                "activeInbounds": inbound_uuids,
            },
        }
        # The country is a field of the record, not a part of the name: the Panel
        # draws the flag from `countryCode` in its own cards and the subscription
        # label renders the same code. An unconfirmed or malformed answer writes
        # nothing, so the record keeps the Panel's own unset value instead of a
        # guess.
        code = confirmed_country(country_code)
        if code:
            payload["countryCode"] = code

        if existing_node_uuid:
            nodes_res = self.request("GET", "/api/nodes")
            nodes_list = _extract_list(nodes_res, "nodes")
            existing_node = next((n for n in nodes_list if n.get("uuid") == existing_node_uuid), None)
            required_before = ("name", "address", "port", "configProfile")
            if not isinstance(existing_node, dict) or not all(k in existing_node for k in required_before):
                raise GoWaveAPIError(f"Cannot safely update node {existing_node_uuid}: rollback snapshot is incomplete")
            before = {k: existing_node[k] for k in required_before}
            if "countryCode" in payload and "countryCode" in existing_node:
                before["countryCode"] = existing_node["countryCode"]
            self._record_transaction_entity("node", existing_node_uuid, "updated", before)
            self.request("PATCH", f"/api/nodes/{existing_node_uuid}", payload)
            node_uuid = existing_node_uuid
        else:
            # Check if node exists by name
            nodes_res = self.request("GET", "/api/nodes")
            nodes_list = _extract_list(nodes_res, "nodes")
            found_uuid = None
            existing_node = None
            if isinstance(nodes_list, list):
                for n in nodes_list:
                    if n.get("name") == node_name:
                        existing_node = n
                        found_uuid = n.get("uuid")
                        break

            if found_uuid:
                # The Panel starts Xray on a node whenever its configuration is
                # written, so an unchanged node is left alone rather than
                # restarted on every repeated install. Its country is the one
                # field this run may still be adding, and only that field is
                # written.
                if _same_node_configuration(existing_node, payload):
                    self._fill_node_country(existing_node, payload, found_uuid)
                    return found_uuid
                # Same name, different address or port: this is another server,
                # and updating it would move its traffic endpoint. The retry of
                # one node is the caller that passes its address and port again,
                # or names the uuid it already knows.
                if (
                    str(existing_node.get("address") or "") != str(node_address)
                    or str(existing_node.get("port")) != str(node_port)
                ):
                    raise GoWaveNodeNameTaken(
                        f"the Panel already has a node named {existing_node.get('name')} at "
                        f"{existing_node.get('address')}:{existing_node.get('port')}, "
                        f"not {node_address}:{node_port}"
                    )
                required_before = ("name", "address", "port", "configProfile")
                if not all(k in existing_node for k in required_before):
                    raise GoWaveAPIError(f"Cannot safely update node {found_uuid}: rollback snapshot is incomplete")
                before = {k: existing_node[k] for k in required_before}
                if "countryCode" in payload and "countryCode" in existing_node:
                    before["countryCode"] = existing_node["countryCode"]
                self._record_transaction_entity("node", found_uuid, "updated", before)
                res = self.request("PATCH", f"/api/nodes/{found_uuid}", payload)
                node_uuid = found_uuid
            else:
                pending = self._record_pending_create("node")
                res = self.request("POST", "/api/nodes", payload)
                data = res.get("response", res)
                node_uuid = data.get("uuid")
                self._complete_pending_create(pending, node_uuid)

        return node_uuid

    def _fill_node_country(self, existing_node, payload, node_uuid):
        """Write the confirmed country onto a node whose configuration is unchanged.

        A repeated install meets its own node and must not re-send its name,
        address, port or profile: the Panel answers a node write by restarting
        Xray on it, and the label is not an identity. The country is the one field
        such a run can still be adding, so the write carries that field alone.
        """
        code = payload.get("countryCode")
        if not code:
            return
        stored = existing_node.get("countryCode")
        if str(stored or "").strip().upper() == code:
            return
        self._record_transaction_entity("node", node_uuid, "updated", {"countryCode": stored})
        self.request("PATCH", f"/api/nodes/{node_uuid}", {"countryCode": code})

    def provision_internal_squad(self, squad_name, inbound_uuids, *, create_only=False):
        if not isinstance(inbound_uuids, (list, tuple)) or any(
            not isinstance(item, str) or not item for item in inbound_uuids
        ):
            raise GoWaveAPIError("provision_internal_squad requires a sequence of inbound UUID strings")
        # Check existing squad
        squads_res = self.request("GET", "/api/internal-squads")
        squads_list = _extract_list(squads_res, "internalSquads")
        squad_uuid = None
        existing_inbounds = []
        if isinstance(squads_list, list):
            for s in squads_list:
                if s.get("name") == squad_name:
                    if create_only:
                        raise GoWaveAPIError(f"Squad {squad_name!r} already exists; refusing adoption")
                    squad_uuid = s.get("uuid")
                    existing_inbounds = [inb.get("uuid") if isinstance(inb, dict) else inb for inb in s.get("inbounds", [])]
                    break

        all_inbounds = list(dict.fromkeys(existing_inbounds + inbound_uuids))

        if squad_uuid:
            before = {"name": squad_name, "inbounds": existing_inbounds}
            self._record_transaction_entity("squad", squad_uuid, "updated", before)
            self.request("PATCH", "/api/internal-squads", {"uuid": squad_uuid, "name": squad_name, "inbounds": all_inbounds})
        else:
            pending = self._record_pending_create("squad")
            res = self.request("POST", "/api/internal-squads", {"name": squad_name, "inbounds": all_inbounds})
            data = res.get("response", res)
            squad_uuid = data.get("uuid")
            self._complete_pending_create(pending, squad_uuid)

        return squad_uuid

    def provision_hosts(self, profile_uuid, inbounds_list, node_uuid, squad_uuid, panel_domain, reality_domain, node_name="local-node", vision_domain=None, known_host_uuids=None, country="", extra_squad_uuids=None):
        proto_map = host_projection(panel_domain, reality_domain, node_name, vision_domain, country)
        host_squads = list(dict.fromkeys([
            squad_uuid,
            *(str(extra) for extra in (extra_squad_uuids or []) if extra),
        ]))

        # Every Host the Panel holds is considered, because the remark is a label
        # and not an identity: it carries the country flag and the node name the
        # wizard confirmed, so a relabelled node arrives here with remarks that no
        # existing record holds, and a hand-typed remark can equal ours.
        hosts_res = self.request("GET", "/api/hosts")
        existing_hosts = _extract_list(hosts_res, "hosts")
        if not isinstance(existing_hosts, list):
            existing_hosts = []
        recorded = {str(u) for u in (known_host_uuids or []) if u}

        created_host_uuids = []
        for inb in inbounds_list:
            tag = inb.get("tag", "")
            inb_uuid = inb.get("uuid")
            # Determine profile protocol match
            matched_key = None
            for key in proto_map:
                if key in tag:
                    matched_key = key
                    break

            if not matched_key:
                continue

            cfg = proto_map[matched_key]
            remark = cfg["remark"]
            payload = {
                "inbound": {
                    "configProfileUuid": profile_uuid,
                    "configProfileInboundUuid": inb_uuid,
                },
                "nodes": [node_uuid],
                "remark": remark,
                "address": cfg["address"],
                "port": cfg["port"],
                "sni": cfg["sni"],
                "path": cfg["path"],
                "host": None,
                "alpn": cfg["alpn"],
                "fingerprint": cfg["fingerprint"],
                "securityLayer": cfg["securityLayer"],
                "internalSquads": {
                    "mode": "ALLOW_ONLY",
                    "squads": host_squads,
                },
                "isDisabled": False,
            }
            if "mihomoX25519" in cfg:
                payload["mihomoX25519"] = cfg["mihomoX25519"]

            existing = self._owned_host(existing_hosts, payload, recorded)
            if existing is not None:
                host_uuid = existing.get("uuid")
                before_fields = [
                    "inbound", "nodes", "remark", "address", "port", "sni",
                    "path", "host", "alpn", "fingerprint", "securityLayer",
                    "internalSquads", "isDisabled",
                ]
                if "mihomoX25519" in payload:
                    before_fields.append("mihomoX25519")
                before_fields = tuple(before_fields)
                if not all(k in existing for k in before_fields):
                    raise GoWaveAPIError(f"Cannot safely update host {host_uuid}: rollback snapshot is incomplete")
                before = {k: existing[k] for k in before_fields}
                self._record_transaction_entity("host", host_uuid, "updated", before)
                existing_squads = []
                internal = existing.get("internalSquads")
                if isinstance(internal, dict):
                    existing_squads = [
                        str(value) for value in (internal.get("squads") or [])
                        if isinstance(value, str) and value
                    ]
                desired_squads = list(payload["internalSquads"]["squads"])
                payload["internalSquads"]["squads"] = list(
                    dict.fromkeys([*desired_squads, *existing_squads])
                )
                payload["uuid"] = host_uuid
                self.request("PATCH", "/api/hosts", payload)
            else:
                pending = self._record_pending_create("host")
                res = self.request("POST", "/api/hosts", payload)
                data = res.get("response", res)
                host_uuid = data.get("uuid")
                self._complete_pending_create(pending, host_uuid)

            created_host_uuids.append(host_uuid)

        return created_host_uuids

    def _owned_host(self, existing_hosts, payload, recorded):
        """The existing Host this payload relabels, or ``None`` to create one.

        A recorded UUID settles the question even when two records claim the same
        inbound: the operator's own identity outranks a pairing. Without one, the
        pairing must be unique. Anything else is a conflict this run refuses to
        resolve by guessing, and a remark that already exists on a record it
        cannot claim is a conflict too — writing a second Host with the same label
        would leave two entries nothing can tell apart afterwards.
        """
        wanted = host_ownership(payload)
        matches = [h for h in existing_hosts if wanted is not None and host_ownership(h) == wanted]
        chosen = next((h for h in matches if str(h.get("uuid")) in recorded), None)
        if chosen is None and len(matches) > 1:
            listed = ", ".join(sorted(str(h.get("uuid")) for h in matches))
            raise GoWaveHostConflict(
                f"{len(matches)} Host records claim inbound "
                f"{payload['inbound']['configProfileInboundUuid']} on node "
                f"{', '.join(payload['nodes'])}; refusing to relabel any of them "
                f"({listed}) until the duplicates are resolved."
            )
        if chosen is None and matches:
            chosen = matches[0]
        # The guard runs on both paths: a PATCH over the Host this run claims can
        # just as easily carry a remark another unmanaged Host already holds, and
        # two entries with one label are the state the docstring calls
        # unrecoverable. A Host that is the chosen one may hold its own remark.
        taken = [
            h for h in existing_hosts
            if h.get("remark") == payload["remark"]
            and (chosen is None or str(h.get("uuid")) != str(chosen.get("uuid")))
        ]
        if taken:
            held_by = sorted(str(h.get("uuid")) for h in taken)
            raise GoWaveHostConflict(
                f"The remark {payload['remark']!r} is held by Host "
                f"{', '.join(held_by)}, which this run cannot prove it manages; "
                "rename or remove that Host before retrying."
            )
        return chosen

    def provision_user(self, username, squad_uuid, expire_at="2099-01-01T00:00:00.000Z"):
        # Check existing user
        try:
            users_res = self.request("GET", f"/api/users/by-username/{username}")
            user_data = users_res.get("response", users_res)
            if user_data and user_data.get("shortUuid"):
                existing_uuid = user_data.get("uuid") or user_data.get("id")
                if existing_uuid:
                    self._record_transaction_entity("user", existing_uuid, "adopted")
                return user_data.get("shortUuid")
        except GoWaveAPIError as e:
            if e.status_code != 404:
                raise

        payload = {
            "username": username,
            "status": "ACTIVE",
            "trafficLimitStrategy": "NO_RESET",
            "expireAt": expire_at,
            # A Panel-only install has no squad to attach yet; an empty list is
            # a real answer, while a null entry is the defect this change fixes.
            "activeInternalSquads": [squad_uuid] if squad_uuid else [],
        }
        pending = self._record_pending_create("user")
        res = self.request("POST", "/api/users", payload)
        data = res.get("response", res)
        short_uuid = data.get("shortUuid")
        self._complete_pending_create(pending, data.get("uuid") or data.get("id"))
        return short_uuid

    def attach_squad_to_user(self, username, squad_uuid):
        """Put a user that holds no squad into the squad just provisioned.

        A Panel-only install creates ``default-user`` before any inbound exists, so
        that user holds no squad; the first ``node add`` creates the squad, and
        without this call the Panel answers the user's subscription with its own
        "No Hosts Available" placeholder instead of the node's endpoints. A user the
        Panel has never seen, or one that already holds a squad, is left alone —
        assigning squads to *other* users stays the operator's decision.

        Returns ``True`` when the squad was attached, ``False`` when the user was
        already assigned, and ``None`` when there is no such user.
        """
        try:
            res = self.request("GET", f"/api/users/by-username/{username}")
        except GoWaveAPIError as e:
            if e.status_code == 404:
                return None
            raise
        user = res.get("response", res) or {}
        squads = user.get("activeInternalSquads") or []
        if squads:
            return False
        user_id = user.get("uuid") or user.get("id")
        if user_id is None:
            raise GoWaveAPIError(f"The Panel returned user {username} without an identifier")
        # The read answers squad objects, the write takes identifiers.
        before = {
            "activeInternalSquads": [
                item.get("uuid") if isinstance(item, dict) else item for item in squads
            ]
        }
        self._record_transaction_entity("user", user_id, "updated", before)
        self.request("PATCH", f"/api/users/{user_id}", {"activeInternalSquads": [squad_uuid]})
        return True

    def set_user_active_squads(self, user_identifier, squads):
        """Replace a user's active internal squads, accepting objects or identifiers."""
        groups = []
        for item in squads or []:
            value = item.get("uuid") if isinstance(item, dict) else item
            if value:
                groups.append(str(value))
        self.request("PATCH", f"/api/users/{user_identifier}", {"activeInternalSquads": groups})

    def issue_api_token(self, token_name="gowave-auto-sub-token"):
        scopes = [
            "subscription-page-configs:list",
            "subscription-page-configs:get",
            "subscriptions:subpage-config",
            "system:metadata",
            "users:by-username",
        ]
        payload = {
            "name": token_name,
            "description": "Generated by gowave-auto-nginx for external web subscription interfaces and integrations",
            "scopes": scopes,
            "expiresInDays": 365,
        }
        pending = self._record_pending_create("token")
        res = self.request("POST", "/api/tokens", payload)
        data = res.get("response", res)
        token_str = data.get("token")
        token_id = data.get("id") or data.get("uuid")
        self._complete_pending_create(pending, token_id)
        return {"token": token_str, "id": token_id}

    def delete_token(self, token_id):
        try:
            return self.request("DELETE", f"/api/tokens/{token_id}")
        except GoWaveAPIError as e:
            if e.status_code == 404:
                return None
            raise

    def ensure_api_token(self, token_name="gowave-auto-sub-token", existing_token=""):
        """Return the token this operator already issued under that name.

        The Panel reveals a token value exactly once, so the only copy is the one
        the credentials file saved. Reusing it keeps a repeated install from
        leaving a second token with the same name behind; the stored value is
        dropped only when the Panel no longer lists a token under that name.
        """
        if existing_token:
            res = self.request("GET", "/api/tokens")
            names = {
                str(item.get("name") or "")
                for item in _extract_list(res, "tokens")
                if isinstance(item, dict)
            }
            if token_name in names:
                return {"token": existing_token, "id": "", "reused": True}
        info = self.issue_api_token(token_name)
        info["reused"] = False
        return info

    def delete_user(self, user_uuid):
        try:
            return self.request("DELETE", f"/api/users/{user_uuid}")
        except GoWaveAPIError as e:
            if e.status_code == 404:
                return None
            raise

    def delete_host(self, host_uuid):
        try:
            return self.request("DELETE", f"/api/hosts/{host_uuid}")
        except GoWaveAPIError as e:
            if e.status_code == 404:
                return None
            raise

    def delete_internal_squad(self, squad_uuid):
        try:
            return self.request("DELETE", f"/api/internal-squads/{squad_uuid}")
        except GoWaveAPIError as e:
            if e.status_code == 404:
                return None
            raise

    def delete_node(self, node_uuid):
        try:
            return self.request("DELETE", f"/api/nodes/{node_uuid}")
        except GoWaveAPIError as e:
            if e.status_code == 404:
                return None
            raise

    def delete_config_profile(self, profile_uuid):
        try:
            return self.request("DELETE", f"/api/config-profiles/{profile_uuid}")
        except GoWaveAPIError as e:
            if e.status_code == 404:
                return None
            raise


def _read_state_document(state_path):
    """state.json as the resume reads it: a regular file this product wrote."""
    path = Path(state_path)
    if not os.path.lexists(path):
        raise GoWaveAPIError("state.json is absent")
    if os.path.islink(path) or not os.path.isfile(path):
        raise GoWaveAPIError("state.json is not a regular file")
    try:
        with open(path, encoding="utf-8") as handle:
            state = json.load(handle)
    except (OSError, ValueError) as exc:
        raise GoWaveAPIError(f"state.json cannot be read ({type(exc).__name__})") from exc
    if not isinstance(state, dict):
        raise GoWaveAPIError("state.json does not hold an object")
    return state


def resume_live_inventory(credentials_path, state_path=None, base_url="http://127.0.0.1:3000",
                          profile_uuids=()):
    """The Panel answer a resume reconciles before it trusts its draft.

    ``nodes`` and ``hosts`` are what the Panel holds now; ``schema_version`` is
    the schema of the state file on the Panel host, which is the version claim
    the installer can check. ``profiles`` carries the inbound UUIDs of every
    profile the draft recorded, so a recorded association can be compared with
    what the profile still offers instead of being assumed.

    Raises ``GoWaveAPIError``, ``OSError`` or ``ValueError`` when the Panel or
    its state cannot be read: the caller reports that as `unreachable`, never
    as a missing component.
    """
    client = GoWaveClient.management(state_path or '/var/lib/gowave-auto-nginx/state.json', base_url)
    inventory = {
        "reachable": True,
        "nodes": client.list_nodes(),
        "hosts": _extract_list(client.request("GET", "/api/hosts"), "hosts"),
        "profiles": [],
    }
    if state_path:
        state = _read_state_document(state_path)
        inventory["schema_version"] = state.get("schemaVersion")
    for profile_uuid in sorted({str(uuid) for uuid in profile_uuids if uuid}):
        inbounds = client.list_profile_inbounds(profile_uuid)
        inventory["profiles"].append({
            "uuid": profile_uuid,
            "inbounds": [item.get("uuid") for item in inbounds if item.get("uuid")],
        })
    return inventory


def reapply_node_identity(credentials_path, state_path, node_uuid, profile_uuid=None,
                          journal_path=None, base_url="http://127.0.0.1:3000"):
    """Re-apply a drifted node's recorded profile, inbounds and Host records.

    This is the repair a `drift` verdict names. It writes through the UUIDs the
    state file recorded — the node is updated in place and every Host is
    adopted by its recorded UUID — so it cannot register a second node and
    cannot adopt a record this deployment did not create. When the write is
    journaled and then fails, the recorded actions are rolled back before the
    error leaves the function.

    Returns ``{"node_uuid", "profile_uuid", "inbound_uuids", "host_uuids"}``.
    """
    state = _read_state_document(state_path)
    nodes = state.get("nodes") if isinstance(state.get("nodes"), list) else []
    entry = next(
        (node for node in nodes
         if isinstance(node, dict) and str(node.get("uuid") or "") == str(node_uuid)),
        None,
    )
    if entry is None:
        raise GoWaveAPIError(f"state.json records no node with UUID {node_uuid}")
    name = str(entry.get("name") or "")
    address = str(entry.get("address") or "")
    port = entry.get("port")
    profile_uuid = profile_uuid or entry.get("profileUuid") or state.get("profileUuid")
    if not name or not address or type(port) is not int:
        raise GoWaveAPIError(f"state.json has no complete registration for node {node_uuid}")
    if not isinstance(profile_uuid, str) or not profile_uuid:
        raise GoWaveAPIError(f"state.json records no profile for node {node_uuid}")
    squad_uuid = str(state.get("squadUuid") or "")

    client = GoWaveClient.management(state_path or '/var/lib/gowave-auto-nginx/state.json', base_url)
    inbounds = client.list_profile_inbounds(profile_uuid)
    inbound_uuids = [str(item.get("uuid")) for item in inbounds if item.get("uuid")]
    if not inbound_uuids:
        raise GoWaveAPIError(f"profile {profile_uuid} holds no inbounds to re-apply")

    journal = None
    if journal_path:
        from modules.recovery import write_journal_atomically
        journal = {
            "transaction_id": f"resume_reapply_{node_uuid}",
            "op": "provision",
            "state": "PROVISION_PREPARED",
            "node_uuid": node_uuid,
            "entities": {},
            "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        }
        write_journal_atomically(str(journal_path), journal)

        def persist(entities):
            journal["state"] = "PROVISION_APPLYING"
            journal["entities"] = list(entities)
            journal["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            write_journal_atomically(str(journal_path), journal)

        client.transaction_callback = persist

    try:
        client.associate_node(
            name, address, port, profile_uuid, inbound_uuids,
            existing_node_uuid=node_uuid,
            country_code=str(entry.get("country") or ""),
        )
        host_uuids = []
        if entry.get("hostUuids"):
            if not squad_uuid:
                raise GoWaveAPIError(
                    f"state.json records Host records for node {node_uuid} but no squad to keep them in")
            front_domain = str(entry.get("nodeDomain") or state.get("panelDomain") or "")
            reality_domain = str(entry.get("realityDomain") or state.get("realityDomain") or "")
            host_uuids = client.provision_hosts(
                profile_uuid, inbounds, node_uuid, squad_uuid,
                front_domain, reality_domain, name,
                vision_domain=entry.get("visionDomain"),
                known_host_uuids=[str(uuid) for uuid in entry.get("hostUuids") if uuid],
                country=str(entry.get("country") or ""),
            )
    except Exception:
        if journal is not None:
            try:
                rollback_provisioning(str(journal_path), state_path, credentials_path, base_url=base_url)
            except Exception:  # the original error is the one the caller needs
                pass
        raise

    if journal is not None:
        from modules.recovery import write_journal_atomically
        journal["entities"] = list(client.transaction_entities)
        journal["state"] = "PROVISION_COMMITTED"
        journal["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        write_journal_atomically(str(journal_path), journal)

    return {
        "node_uuid": str(node_uuid),
        "profile_uuid": profile_uuid,
        "inbound_uuids": inbound_uuids,
        "host_uuids": [str(uuid) for uuid in host_uuids],
    }


def confirmed_country(value, previous=""):
    """The exit country to store for a node entry.

    The value is a code the operator confirmed in the wizard, where the set of
    assigned ISO 3166-1 alpha-2 codes lives. This function is the second reader,
    not a second catalog: it accepts the shape and keeps whatever the entry
    already held, so a run that was never asked cannot erase the label of a node
    whose country the operator has already confirmed.
    """
    code = str(value or "").strip().upper()
    if re.fullmatch(r"[A-Z]{2}", code):
        return code
    kept = str(previous or "").strip().upper()
    if re.fullmatch(r"[A-Z]{2}", kept):
        return kept
    return ""


def atomic_write_state(state_data, state_path="/var/lib/gowave-auto-nginx/state.json"):
    if isinstance(state_data, dict) and "serverRouting" in state_data:
        get_server_routing_map(state_data)
    if isinstance(state_data, dict) and ("cascades" in state_data or "cascadeRetiredRoutes" in state_data):
        validate_cascades_state(state_data)
    path = Path(state_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.parent / f"{path.name}.tmp"

    state_data["schemaVersion"] = 2
    state_data["lastUpdated"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())

    # State may be written with elevated privileges; never follow a pre-planted
    # temporary symlink and apply private permissions before serializing data.
    fd = os.open(
        str(tmp_path),
        os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
        0o600,
    )
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        os.fchmod(f.fileno(), 0o600)
        json.dump(state_data, f, indent=2)
        f.flush()
        os.fsync(f.fileno())

    os.replace(tmp_path, path)

    # Sync parent directory
    dir_fd = os.open(str(path.parent), os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def rollback_provisioning(journal_path="/var/lib/gowave-auto-nginx/recovery/journal.json",
                          state_path="/var/lib/gowave-auto-nginx/state.json",
                          credentials_path="/root/gowave-credentials.txt",
                          base_url="http://127.0.0.1:3000"):
    """Rolls back partial API entities created during uncommitted provisioning or node additions.
    Implements reverse-order deletion per API_CONTRACTS.md §5.3.
    """
    try:
        from modules.recovery import write_journal_atomically
    except ImportError:
        try:
            from recovery import write_journal_atomically
        except ImportError:
            def write_journal_atomically(p, d):
                tmp = f"{p}.tmp"
                fd = os.open(
                    tmp,
                    os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW,
                    0o600,
                )
                with os.fdopen(fd, "w", encoding="utf-8") as f:
                    os.fchmod(f.fileno(), 0o600)
                    json.dump(d, f, indent=2)
                    f.flush()
                    os.fsync(f.fileno())
                os.replace(tmp, p)
                dir_fd = os.open(str(Path(p).parent), os.O_DIRECTORY)
                try:
                    os.fsync(dir_fd)
                finally:
                    os.close(dir_fd)

    journal_file = Path(journal_path)
    if not journal_file.exists() and not journal_file.is_symlink():
        return True

    try:
        journal_fd = os.open(
            str(journal_file),
            os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK,
        )
        with os.fdopen(journal_fd, "r", encoding="utf-8") as stream:
            if not stat.S_ISREG(os.fstat(stream.fileno()).st_mode):
                raise OSError("recovery journal is not a regular file")
            journal_data = json.load(stream)
    except FileNotFoundError:
        return True
    except Exception as e:
        print(f"Warning: Failed to load recovery journal ({type(e).__name__}).", file=sys.stderr)
        return False

    try:
        from modules.recovery import validate_journal
        validate_journal(journal_data)
    except Exception as e:
        print(f"Refusing API rollback because journal validation failed ({type(e).__name__}).", file=sys.stderr)
        return False

    op = journal_data.get("op", "")
    state = journal_data.get("state", "")

    # If already committed or rolled back, skip.
    if state in ("PROVISION_COMMITTED", "NODE_ADD_COMMITTED", "PROVISION_ROLLED_BACK", "NODE_ADD_ROLLED_BACK"):
        return True

    if op == "server_routing":
        return rollback_server_routing(
            journal_path,
            state_path,
            credentials_path,
            base_url=base_url,
        )

    if op not in ("provision", "node_add"):
        print(f"Refusing provisioning rollback for unsupported operation: {op}", file=sys.stderr)
        return False

    entities = journal_data.get("entities")
    if entities == {} or entities == []:
        prepared_states = {"PROVISION_PREPARED", "NODE_ADD_PREPARED"}
        if state not in prepared_states:
            required_state = "PROVISION_ROLLBACK_REQUIRED" if op == "provision" else "NODE_ADD_ROLLBACK_REQUIRED"
            journal_data["state"] = required_state
            journal_data["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            journal_data["rollback_error"] = (
                "Transaction entered APPLYING/VERIFYING without a durable action ledger; "
                "API side effects may exist and automatic rollback is unsafe."
            )
            write_journal_atomically(str(journal_file), journal_data)
            print(journal_data["rollback_error"], file=sys.stderr)
            return False
        journal_data["state"] = "PROVISION_ROLLED_BACK" if op == "provision" else "NODE_ADD_ROLLED_BACK"
        journal_data["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        write_journal_atomically(str(journal_file), journal_data)
        return True
    if not isinstance(entities, list):
        required_state = "PROVISION_ROLLBACK_REQUIRED" if op == "provision" else "NODE_ADD_ROLLBACK_REQUIRED"
        journal_data["state"] = required_state
        journal_data["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        journal_data["rollback_error"] = "Legacy UUID-only journal has no action snapshots; automatic deletion refused."
        write_journal_atomically(str(journal_file), journal_data)
        print(journal_data["rollback_error"], file=sys.stderr)
        return False

    # Continue with API authentication only when there are recorded side effects.
    if op == "server_routing":
        return rollback_server_routing(
            journal_path,
            state_path,
            credentials_path,
            base_url=base_url,
        )

    if op not in ("provision", "node_add"):
        print(f"Refusing provisioning rollback for unsupported operation: {op}", file=sys.stderr)
        return False

    pending_create_errors = [
        f"Unresolved {item.get('type')} create request: API outcome is unknown and no UUID was durably recorded."
        for item in entities
        if isinstance(item, dict) and item.get("action") == "pending_create"
    ]
    known_mutations = [
        item for item in entities
        if isinstance(item, dict) and item.get("action") in ("created", "updated")
    ]
    if pending_create_errors and not known_mutations:
        journal_data["state"] = "PROVISION_ROLLBACK_REQUIRED" if op == "provision" else "NODE_ADD_ROLLBACK_REQUIRED"
        journal_data["rollback_errors"] = pending_create_errors
        journal_data["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        write_journal_atomically(str(journal_file), journal_data)
        for message in pending_create_errors:
            print(message, file=sys.stderr)
        return False

    try:
        client = GoWaveClient.management(state_path, base_url)
        client.list_nodes()
    except (GoWaveAPIError, OSError, ValueError) as exc:
        status = getattr(exc, 'status_code', None)
        reason = f'HTTP {status}' if status else type(exc).__name__
        message = f'Cannot verify Panel access for rollback ({reason}).'
        journal_data['state'] = 'PROVISION_ROLLBACK_REQUIRED' if op == 'provision' else 'NODE_ADD_ROLLBACK_REQUIRED'
        journal_data['rollback_errors'] = pending_create_errors + [message]
        journal_data['timestamp'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
        write_journal_atomically(str(journal_file), journal_data)
        print(message, file=sys.stderr)
        return False

    # Node-add rollback must also reconcile the local state file. Prefer the
    # committed state.json, but recover from a valid atomic-write temp file if
    # the process crashed between writing and replacing it.
    state_file = Path(state_path)
    state_data = None
    state_source = None
    state_errors = []
    node_name = ""
    if op == "node_add":
        node_name = journal_data.get("node_name", "")
        if not node_name:
            tid = journal_data.get("transaction_id", "")
            if isinstance(tid, str) and tid.startswith("node_add_"):
                node_name = tid[len("node_add_"):]
        if not isinstance(node_name, str) or not node_name:
            state_errors.append("Node-add journal is missing a valid node name; local state cannot be reconciled.")
        tmp_state = state_file.parent / f"{state_file.name}.tmp"
        candidate_errors = []
        for candidate in (state_file, tmp_state):
            if not candidate.exists():
                continue
            try:
                with open(candidate, "r", encoding="utf-8") as stream:
                    candidate_data = json.load(stream)
                if not isinstance(candidate_data, dict):
                    raise ValueError("state root must be a JSON object")
                nodes = candidate_data.get("nodes")
                if not isinstance(nodes, list) or any(not isinstance(node, dict) for node in nodes):
                    raise ValueError("state nodes must be an array of objects")
                state_data = candidate_data
                state_source = candidate
                break
            except Exception as exc:
                candidate_errors.append(f"Cannot load valid node-add state from {candidate.name}: {type(exc).__name__}.")
        if state_data is None:
            state_errors.extend(candidate_errors)
            if not candidate_errors:
                state_errors.append("Node-add state.json and its temporary file are both missing; local state cannot be reconciled.")
            else:
                state_errors.append("No valid node-add state file is available; local state cannot be reconciled.")

    # Both initial provisioning and node addition use the same action-aware
    # transaction ledger. Legacy UUID-only journals are deliberately non-destructive.
    if op in ("provision", "node_add"):
        entities = journal_data.get("entities")
        # An empty initial dictionary means the transaction crashed before its
        # first API mutation; it is safe to treat this as an empty action ledger.
        if entities == {}:
            entities = []
        if not isinstance(entities, list):
            required_state = "PROVISION_ROLLBACK_REQUIRED" if op == "provision" else "NODE_ADD_ROLLBACK_REQUIRED"
            journal_data["state"] = required_state
            journal_data["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            journal_data["rollback_error"] = "Legacy journal has no created/updated/adopted action snapshots; automatic deletion refused."
            write_journal_atomically(str(journal_file), journal_data)
            print(journal_data["rollback_error"], file=sys.stderr)
            return False

        rollback_errors = list(state_errors)
        for item in reversed(entities):
            if not isinstance(item, dict):
                rollback_errors.append("Invalid entity entry in transaction journal")
                continue
            action = item.get("action")
            etype = item.get("type")
            uuid = item.get("uuid")
            if action == "pending_create":
                rollback_errors.append(
                    f"Unresolved {etype} create request: API outcome is unknown and no UUID was durably recorded."
                )
                continue
            if action not in ("created", "updated", "adopted"):
                rollback_errors.append(f"Invalid action for entity {etype}: {action}")
                continue
            if action == "adopted":
                continue
            if not isinstance(uuid, str) or not uuid:
                rollback_errors.append(f"Missing UUID for {etype} action {action}")
                continue

            try:
                if action == "updated":
                    before = item.get("before")
                    if not isinstance(before, dict) or not before:
                        raise GoWaveAPIError(f"Missing rollback snapshot for updated {etype} {uuid}")
                    if etype == "profile":
                        client.request("PATCH", f"/api/config-profiles/{uuid}", before)
                    elif etype == "node":
                        client.request("PATCH", f"/api/nodes/{uuid}", before)
                    elif etype == "squad":
                        client.request("PATCH", "/api/internal-squads", {"uuid": uuid, **before})
                    elif etype == "host":
                        client.request("PATCH", "/api/hosts", {"uuid": uuid, **before})
                    elif etype == "user":
                        client.request("PATCH", f"/api/users/{uuid}", before)
                    elif etype == "template":
                        client.request("PATCH", "/api/subscription-templates",
                                       {"uuid": uuid, **before})
                    else:
                        raise GoWaveAPIError(f"Unsupported updated entity type: {etype}")
                elif action == "created":
                    if etype == "token":
                        client.delete_token(uuid)
                    elif etype == "user":
                        client.delete_user(uuid)
                    elif etype == "host":
                        client.delete_host(uuid)
                    elif etype == "squad":
                        client.delete_internal_squad(uuid)
                    elif etype == "node":
                        client.delete_node(uuid)
                    elif etype == "profile":
                        client.delete_config_profile(uuid)
                    else:
                        raise GoWaveAPIError(f"Unsupported created entity type: {etype}")
            except Exception as e:
                status = getattr(e, "status_code", None)
                suffix = f" (HTTP {status})" if isinstance(status, int) and not isinstance(status, bool) else ""
                message = f"Rollback failed for {action} {etype} {uuid}: {type(e).__name__}{suffix}"
                rollback_errors.append(message)
                print(message, file=sys.stderr)

        if not rollback_errors and op == "node_add":
            original_nodes = state_data["nodes"]
            removed_uuids = {
                str(node.get("uuid"))
                for node in original_nodes
                if isinstance(node, dict) and node.get("name") == node_name and node.get("uuid")
            }
            remaining_nodes = [node for node in original_nodes if node.get("name") != node_name]
            sr_map = state_data.get("serverRouting")
            sr_changed = False
            if isinstance(sr_map, dict) and removed_uuids:
                for removed_uuid in removed_uuids:
                    if removed_uuid in sr_map:
                        sr_map.pop(removed_uuid, None)
                        sr_changed = True
                if not sr_map:
                    state_data.pop("serverRouting", None)
            if remaining_nodes != original_nodes or sr_changed or state_source != state_file:
                state_data["nodes"] = remaining_nodes
                try:
                    atomic_write_state(state_data, str(state_file))
                except Exception as exc:
                    rollback_errors.append(
                        f"Failed to persist reconciled node-add state: {type(exc).__name__}"
                    )

        if rollback_errors:
            journal_data["state"] = "PROVISION_ROLLBACK_REQUIRED" if op == "provision" else "NODE_ADD_ROLLBACK_REQUIRED"
            journal_data["rollback_errors"] = rollback_errors
            journal_data["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
            write_journal_atomically(str(journal_file), journal_data)
            return False

        journal_data["state"] = "PROVISION_ROLLED_BACK" if op == "provision" else "NODE_ADD_ROLLED_BACK"
        journal_data["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        journal_data.pop("rollback_errors", None)
        write_journal_atomically(str(journal_file), journal_data)
        return True

    return True


def rollback_server_routing(
    journal_path="/var/lib/gowave-auto-nginx/recovery/journal.json",
    state_path="/var/lib/gowave-auto-nginx/state.json",
    credentials_path="/root/gowave-credentials.txt",
    *,
    base_url="http://127.0.0.1:3000",
    remote_verifier=None,
    local_verifier=None,
    local_node_dir="/opt/gowave-node",
):
    """Restore pre-change Panel profile, state.json, and verify target Node readback for `server_routing`."""
    try:
        from modules.recovery import load_journal_file, record_rollback_sides, validate_journal, write_journal_atomically
    except ImportError:
        from recovery import load_journal_file, record_rollback_sides, validate_journal, write_journal_atomically

    jpath = Path(journal_path)
    if not os.path.lexists(jpath) or os.path.islink(jpath):
        print("Refusing server_routing rollback: journal file is missing or symlinked.", file=sys.stderr)
        return False
    try:
        journal_data = load_journal_file(str(jpath))
        validate_journal(journal_data)
    except Exception as exc:
        print(f"Refusing server_routing rollback because journal validation failed ({type(exc).__name__}).", file=sys.stderr)
        return False

    if journal_data.get("op") != "server_routing":
        print(f"Refusing server_routing rollback for operation {journal_data.get('op')!r}.", file=sys.stderr)
        return False

    state = journal_data.get("state", "")
    if state in ("SERVER_ROUTING_COMMITTED", "SERVER_ROUTING_ROLLED_BACK"):
        return True

    raw_snap = journal_data.get("snapshot_dir", "")
    recovery_root = jpath.resolve().parent
    if not raw_snap or os.path.islink(raw_snap):
        journal_data["state"] = "SERVER_ROUTING_ROLLBACK_REQUIRED"
        journal_data["rollback_error"] = "Server routing snapshot path is missing or symlinked."
        write_journal_atomically(str(jpath), journal_data)
        return False
    snap_dir = Path(raw_snap).resolve()
    if snap_dir == recovery_root or recovery_root not in snap_dir.parents or not snap_dir.is_dir():
        journal_data["state"] = "SERVER_ROUTING_ROLLBACK_REQUIRED"
        journal_data["rollback_error"] = f"Snapshot directory {snap_dir} is outside recovery root {recovery_root}."
        write_journal_atomically(str(jpath), journal_data)
        return False

    before_profile_file = snap_dir / "before-profile.json"
    before_state_file = snap_dir / "before-state.json"
    if not before_profile_file.is_file() or os.path.islink(before_profile_file):
        journal_data["state"] = "SERVER_ROUTING_ROLLBACK_REQUIRED"
        journal_data["rollback_error"] = "Pre-change profile snapshot is missing."
        write_journal_atomically(str(jpath), journal_data)
        return False

    before_profile = json.loads(before_profile_file.read_text(encoding="utf-8"))
    prof_uuid = str(before_profile.get("uuid") or journal_data.get("profile_uuid") or "")
    prof_name = str(before_profile.get("name") or "")
    before_raw = before_profile.get("config")
    before_doc = json.loads(before_raw) if isinstance(before_raw, str) else before_raw
    if not prof_uuid or not isinstance(before_doc, dict):
        journal_data["state"] = "SERVER_ROUTING_ROLLBACK_REQUIRED"
        journal_data["rollback_error"] = "Incomplete before-profile snapshot."
        write_journal_atomically(str(jpath), journal_data)
        return False

    try:
        client = GoWaveClient.management(state_path, base_url)
        client.patch_config_profile(prof_uuid, prof_name, before_raw)
        if before_state_file.is_file() and not os.path.islink(before_state_file):
            before_state = json.loads(before_state_file.read_text(encoding="utf-8"))
            atomic_write_state(before_state, str(state_path))
    except Exception as exc:
        journal_data["state"] = "SERVER_ROUTING_ROLLBACK_REQUIRED"
        journal_data["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
        journal_data["rollback_error"] = f"Panel API or state rollback failed: {type(exc).__name__}: {exc}"
        write_journal_atomically(str(jpath), journal_data)
        print(journal_data["rollback_error"], file=sys.stderr)
        return False

    is_local = bool(journal_data.get("is_local", False))
    node_status = "INCOMPLETE"
    if is_local:
        geodata_snap = snap_dir / "before-geodata"
        if geodata_snap.is_dir():
            from modules.geodata_refresh import atomic_write_bytes
            node_dir_path = Path(local_node_dir)
            for fname, fmode in (("geosite.dat", 0o644), ("geoip.dat", 0o644), ("geodata-manifest.json", 0o644)):
                src_f = geodata_snap / fname
                if src_f.is_file() and not os.path.islink(src_f):
                    atomic_write_bytes(node_dir_path / fname, src_f.read_bytes(), mode=fmode)
        if local_verifier is None:
            from modules.server_routing_runtime import verify_runtime_readback_local
            local_verifier = lambda doc: verify_runtime_readback_local(doc, rollback=True)
        try:
            local_verifier(before_doc)
            node_status = "ROLLED_BACK"
        except Exception as exc:
            print(f"Local Node readback after rollback failed: {exc}", file=sys.stderr)
            node_status = "INCOMPLETE"
    else:
        if remote_verifier is None:
            node_status = "PENDING"
        else:
            try:
                remote_verifier(before_doc)
                node_status = "ROLLED_BACK"
            except Exception as exc:
                print(f"Remote Node readback after rollback failed: {exc}", file=sys.stderr)
                node_status = "INCOMPLETE"

    return record_rollback_sides(str(jpath), node_status, "ROLLED_BACK")


# ---------------------------------------------------------------------------
# Domain rename: the persisted identity of one deployment
#
# `gowave-auto.sh domain-change` repoints the Panel and REALITY names. The
# served configuration is only half of that identity: state.json, the Panel's
# Host records and the compiled profile name the same domains, and a rename that
# leaves one of them behind hands out a subscription for an address the Panel no
# longer answers. The helpers below rewrite those records, read them back, and
# let the transaction journal carry the identity a rollback restores.
# ---------------------------------------------------------------------------

_LOOPBACK_NODE_ADDRESSES = {"127.0.0.1", "::1", "localhost", ""}
_HOST_RECORD_FIELDS = (
    "inbound", "nodes", "remark", "address", "port", "sni", "path", "host",
    "alpn", "fingerprint", "securityLayer", "internalSquads", "isDisabled",
)


def _domain_key(value):
    """A domain as the rename compares it: lower case, without a trailing dot."""
    return str(value or "").strip().lower().rstrip(".")


def _host_record_fields(record):
    fields = list(_HOST_RECORD_FIELDS)
    if isinstance(record, dict) and "mihomoX25519" in record:
        fields.append("mihomoX25519")
    if isinstance(record, dict) and "vlessRouteId" in record:
        fields.append("vlessRouteId")
    return fields


def _write_private_json(document, path):
    """Write one private JSON document through a synchronised sibling rename."""
    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    temporary = target.parent / f"{target.name}.tmp"
    fd = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        os.fchmod(stream.fileno(), 0o600)
        json.dump(document, stream, indent=2, sort_keys=True)
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(temporary, target)
    directory = os.open(str(target.parent), os.O_DIRECTORY)
    try:
        os.fsync(directory)
    finally:
        os.close(directory)


def node_follows_domain_change(entry, previous_panel, previous_reality):
    """Whether one state.json node entry is bound to this host's domains.

    A remote edge owns its own ``nodeDomain`` and ``realityDomain``; renaming
    the Panel host must not repoint it. An entry that names neither is the local
    node of this host — the all-in-one install records no domain on it — and
    follows the rename, as does an entry whose recorded domains are exactly the
    ones being replaced. A partial match is neither: an entry that names one of
    the old domains and a different second one is drift the rename does not
    guess about.
    """
    if not isinstance(entry, dict):
        return False
    panel = _domain_key(entry.get("nodeDomain"))
    reality = _domain_key(entry.get("realityDomain"))
    if panel or reality:
        return (
            panel in {"", _domain_key(previous_panel)}
            and reality in {"", _domain_key(previous_reality)}
        )
    return str(entry.get("address") or "").strip() in _LOOPBACK_NODE_ADDRESSES


def domain_change_bound_entries(state_data, previous_panel, previous_reality):
    """The node entries of one state document that follow this host's rename."""
    entries = state_data.get("nodes") if isinstance(state_data, dict) else None
    if not isinstance(entries, list):
        return []
    return [
        entry for entry in entries
        if node_follows_domain_change(entry, previous_panel, previous_reality)
    ]


def domain_change_identity(state_data):
    """The persisted identity a rename replaces, as the snapshot records it.

    The previous domains come from the same document the rest of the install
    reads, and the bound entries are kept whole so a rollback restores the
    record it found instead of merging fields back into a record a later step
    replaced. The Host and profile identities are the ones the rename is allowed
    to rewrite; a remote edge's records are not in them.
    """
    state = state_data if isinstance(state_data, dict) else {}
    previous_panel = str(state.get("panelDomain") or "")
    previous_reality = str(state.get("realityDomain") or "")
    bound = domain_change_bound_entries(state, previous_panel, previous_reality)

    host_uuids = []
    profile_uuids = []
    for entry in bound:
        for uuid in entry.get("hostUuids") or []:
            if isinstance(uuid, str) and uuid and uuid not in host_uuids:
                host_uuids.append(uuid)
    if bound:
        for uuid in [state.get("profileUuid")] + [entry.get("profileUuid") for entry in bound]:
            if isinstance(uuid, str) and uuid and uuid not in profile_uuids:
                profile_uuids.append(uuid)
    previous = {"panelDomain": previous_panel, "realityDomain": previous_reality}
    if isinstance(state.get("hysteria2"), dict):
        previous["hysteria2"] = json.loads(json.dumps(state["hysteria2"]))

    local_uuid = str(state.get("localNodeUuid") or "")
    dep_cascades = {}
    dep_entry_profiles = []
    if local_uuid and isinstance(state.get("cascades"), dict):
        for cid, cdata in sorted(state["cascades"].items()):
            if not isinstance(cdata, dict):
                continue
            if (cdata.get("exit_node") or {}).get("uuid") == local_uuid:
                dep_cascades[cid] = json.loads(json.dumps(cdata))
                ep = str((cdata.get("entry_node") or {}).get("profile_uuid") or "")
                if ep and ep not in profile_uuids and ep not in dep_entry_profiles:
                    dep_entry_profiles.append(ep)

    result = {
        "previous": previous,
        "nodes": bound,
        "hostUuids": host_uuids,
        "profileUuids": profile_uuids,
    }
    if dep_cascades:
        result["dependentCascades"] = dep_cascades
        result["dependentEntryProfileUuids"] = dep_entry_profiles
    return result


def write_domain_change_identity(state_data, path):
    """Record the identity a domain-change snapshot preserves, before it writes."""
    identity = domain_change_identity(state_data)
    _write_private_json(identity, path)
    return identity


def rewrite_state_identity(state_data, previous_panel, previous_reality, new_panel, new_reality,
                           new_primary_cert_dir=""):
    """Repoint the persisted identity in place and report which entries followed.

    Only the top-level domains and the entries bound to this host change. A
    remote edge keeps its own names and is returned in ``untouched`` so the
    command can name what the rename deliberately left alone. Managed Hysteria2
    primary domain/certificate metadata follows the rename only when already
    enabled; legacy deployments without Hysteria2 are not altered to add one.
    """
    if not isinstance(state_data, dict):
        raise GoWaveAPIError("state.json is not an object; refusing to record a domain change")
    entries = state_data.get("nodes")
    entries = entries if isinstance(entries, list) else []
    bound = domain_change_bound_entries(state_data, previous_panel, previous_reality)
    followed = []
    untouched = []
    resolved_cert_dir = (new_primary_cert_dir or f"/etc/letsencrypt/live/{new_panel}").rstrip("/") if new_panel else ""
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "")
        if any(entry is item for item in bound):
            followed.append(name)
            if _domain_key(entry.get("realityDomain")):
                entry["realityDomain"] = new_reality
            if _domain_key(entry.get("nodeDomain")):
                entry["nodeDomain"] = new_panel
            if isinstance(entry.get("hysteria2"), dict) and entry["hysteria2"].get("enabled") is True:
                entry["hysteria2"]["primaryDomain"] = new_panel
                if resolved_cert_dir:
                    entry["hysteria2"]["primaryCertDir"] = resolved_cert_dir
        else:
            untouched.append(name)
    state_data["panelDomain"] = new_panel
    state_data["realityDomain"] = new_reality
    if isinstance(state_data.get("hysteria2"), dict) and state_data["hysteria2"].get("enabled") is True:
        state_data["hysteria2"]["primaryDomain"] = new_panel
        if resolved_cert_dir:
            state_data["hysteria2"]["primaryCertDir"] = resolved_cert_dir

    local_uuid = str(state_data.get("localNodeUuid") or "")
    old_reality_key = _domain_key(previous_reality)
    dep_updated = []
    if local_uuid and isinstance(state_data.get("cascades"), dict):
        for cid, cdata in state_data["cascades"].items():
            if not isinstance(cdata, dict) or (cdata.get("exit_node") or {}).get("uuid") != local_uuid:
                continue
            trunk = cdata.get("trunk")
            if isinstance(trunk, dict):
                trunk["exit_reality_sni"] = new_reality
                if _domain_key(trunk.get("exit_dial_address")) == old_reality_key and new_reality:
                    trunk["exit_dial_address"] = new_reality
                dep_updated.append(cid)
    report = {"followed": followed, "untouched": untouched}
    if dep_updated:
        report["dependentCascades"] = dep_updated
    return report


def _repoint_reality_server_names(document, old_name, new_name):
    """Replace one REALITY serverName in place; returns how many names changed."""
    changed = 0
    inbounds = document.get("inbounds")
    for inbound in inbounds if isinstance(inbounds, list) else []:
        if not isinstance(inbound, dict):
            continue
        stream = inbound.get("streamSettings")
        reality = stream.get("realitySettings") if isinstance(stream, dict) else None
        names = reality.get("serverNames") if isinstance(reality, dict) else None
        if not isinstance(names, list):
            continue
        replaced = []
        for name in names:
            if _domain_key(name) == old_name:
                replaced.append(new_name)
                changed += 1
            else:
                replaced.append(name)
        reality["serverNames"] = replaced
    return changed


def _reality_server_names(document):
    names = []
    inbounds = document.get("inbounds")
    for inbound in inbounds if isinstance(inbounds, list) else []:
        if not isinstance(inbound, dict):
            continue
        stream = inbound.get("streamSettings")
        reality = stream.get("realitySettings") if isinstance(stream, dict) else None
        if not isinstance(reality, dict):
            continue
        for name in reality.get("serverNames") or []:
            names.append(str(name))
    return names


def _repoint_hysteria2_identity(document, old_panel, new_panel, new_primary_cert_dir=""):
    """Repoint a Hysteria2 inbound's serverName and primary certificate paths in place.

    Leaves deployments without Hysteria2 untouched (never creates one) and never
    touches Vision inbounds.
    """
    if not new_panel:
        return 0
    changed = 0
    old_key = _domain_key(old_panel)
    target_dir = (new_primary_cert_dir or f"/etc/letsencrypt/live/{new_panel}").rstrip("/")
    target_cert = f"{target_dir}/fullchain.pem"
    target_key = f"{target_dir}/privkey.pem"
    inbounds = document.get("inbounds")
    for inbound in inbounds if isinstance(inbounds, list) else []:
        if not isinstance(inbound, dict) or inbound.get("protocol") != "hysteria":
            continue
        stream = inbound.get("streamSettings")
        tls = stream.get("tlsSettings") if isinstance(stream, dict) else None
        if not isinstance(tls, dict):
            continue
        current_sni = _domain_key(tls.get("serverName"))
        if not old_key or current_sni == old_key:
            if tls.get("serverName") != new_panel:
                tls["serverName"] = new_panel
                changed += 1
            for cert in tls.get("certificates") or []:
                if not isinstance(cert, dict):
                    continue
                if cert.get("certificateFile") != target_cert:
                    cert["certificateFile"] = target_cert
                    changed += 1
                if cert.get("keyFile") != target_key:
                    cert["keyFile"] = target_key
                    changed += 1
    return changed


def _hysteria2_identities(document):
    identities = []
    inbounds = document.get("inbounds")
    for inbound in inbounds if isinstance(inbounds, list) else []:
        if not isinstance(inbound, dict) or inbound.get("protocol") != "hysteria":
            continue
        stream = inbound.get("streamSettings")
        tls = stream.get("tlsSettings") if isinstance(stream, dict) else None
        if not isinstance(tls, dict):
            continue
        certs = tls.get("certificates") or []
        cert_file = certs[0].get("certificateFile") if certs and isinstance(certs[0], dict) else ""
        identities.append({
            "serverName": str(tls.get("serverName") or ""),
            "certificateFile": str(cert_file or ""),
        })
    return identities


def capture_domain_change_records(client, identity, path):
    """Record the Host and profile payloads this rename may rewrite.

    Called before the rename writes anything: the API rollback restores these
    payloads when the file rollback is not the whole answer, and the file makes
    "every owned record" a list instead of an assumption.
    """
    recorded_hosts = [str(uuid) for uuid in identity.get("hostUuids") or [] if uuid]
    recorded_profiles = _dedup_preserve_order([
        *[str(uuid) for uuid in identity.get("profileUuids") or [] if uuid],
        *[str(uuid) for uuid in identity.get("dependentEntryProfileUuids") or [] if uuid],
    ])

    hosts = _extract_list(client.request("GET", "/api/hosts"), "hosts")
    hosts_by_uuid = {str(record.get("uuid")): record for record in hosts if isinstance(record, dict)}
    missing_hosts = [uuid for uuid in recorded_hosts if uuid not in hosts_by_uuid]
    if missing_hosts:
        raise GoWaveHostConflict(
            "state.json records Host " + ", ".join(missing_hosts) + " but the Panel does "
            "not hold it; refusing a rename whose Host records cannot be captured."
        )

    profiles = _extract_list(client.request("GET", "/api/config-profiles"), "configProfiles")
    profiles_by_uuid = {str(record.get("uuid")): record for record in profiles if isinstance(record, dict)}
    captured_profiles = []
    for uuid in recorded_profiles:
        profile = profiles_by_uuid.get(uuid)
        if profile is None:
            raise GoWaveAPIError(
                f"state.json records profile {uuid} but the Panel does not hold it; "
                "refusing a rename whose compiled profile cannot be captured."
            )
        if not isinstance(profile.get("name"), str) or "config" not in profile:
            raise GoWaveAPIError(
                f"Cannot safely update profile {uuid}: the Panel returned no complete profile"
            )
        captured_profiles.append({"uuid": uuid, "name": profile["name"], "config": profile["config"]})

    _write_private_json(
        {"hosts": [hosts_by_uuid[uuid] for uuid in recorded_hosts], "profiles": captured_profiles},
        path,
    )
    return {"hosts": len(recorded_hosts), "profiles": len(captured_profiles)}


def rename_host_domains(client, identity, previous_panel, previous_reality,
                        new_panel, new_reality):
    """PATCH every Host this deployment owns so its address and SNI name the new domains.

    Only records the state and the Panel's own ownership pairing both claim are
    written: the pairing names the profile and the node, the state names the
    UUID. A record that still names an old domain without that proof is a
    conflict the rename refuses, because rewriting another deployment's Host
    would move its traffic endpoint. Nothing is created, so a rename cannot leave
    a duplicate remark behind.
    """
    replacement = {
        _domain_key(previous_panel): new_panel,
        _domain_key(previous_reality): new_reality,
    }
    previous_domains = {key for key in replacement if key}
    profiles = {str(uuid) for uuid in identity.get("profileUuids") or [] if uuid}
    nodes = {
        str(entry.get("uuid")) for entry in identity.get("nodes") or []
        if isinstance(entry, dict) and entry.get("uuid")
    }
    recorded = {str(uuid) for uuid in identity.get("hostUuids") or [] if uuid}

    records = _extract_list(client.request("GET", "/api/hosts"), "hosts")
    by_uuid = {str(record.get("uuid")): record for record in records if isinstance(record, dict)}
    missing = sorted(recorded - set(by_uuid))
    if missing:
        raise GoWaveHostConflict(
            "state.json records Host " + ", ".join(missing) + " but the Panel does not hold "
            "it; refusing to report a rename whose Host records cannot be proven."
        )

    changed = []
    for uuid in sorted(by_uuid):
        record = by_uuid[uuid]
        ownership = host_ownership(record)
        owned = (
            ownership is not None
            and ownership[0] in profiles
            and bool(ownership[2])
            and set(ownership[2]).issubset(nodes)
        )
        names_old = any(
            _domain_key(record.get(field)) in previous_domains for field in ("address", "sni")
        )
        if not owned:
            if uuid in recorded or names_old:
                raise GoWaveHostConflict(
                    f"Host {uuid} cannot be proven to belong to this deployment "
                    f"(profile {ownership[0] if ownership else 'none'}, nodes "
                    f"{', '.join(ownership[2]) if ownership else 'none'}), but it "
                    f"still names {previous_panel}/{previous_reality}; resolve that record "
                    "before retrying the rename."
                )
            continue

        updates = {}
        for field in ("address", "sni"):
            current = _domain_key(record.get(field))
            if current in replacement and replacement[current] != record.get(field):
                updates[field] = replacement[current]
        if not updates:
            continue
        fields = _host_record_fields(record)
        if not all(field in record for field in fields):
            raise GoWaveAPIError(
                f"Cannot safely update host {uuid}: rollback snapshot is incomplete"
            )
        before = {field: record[field] for field in fields}
        client._record_transaction_entity("host", uuid, "updated", before)
        client.request("PATCH", "/api/hosts", {"uuid": uuid, **updates})
        changed.append(uuid)
    return changed


def rename_profile_domains(client, identity, previous_reality, new_reality,
                           previous_panel="", new_panel="", new_primary_cert_dir=""):
    """Repoint REALITY ``serverNames`` and any managed Hysteria2 primary identity.

    The profile carries the REALITY name and (when provisioned) the Hysteria2
    primary serverName/certificate path inside its stream settings. Vision keeps
    its own domain, which this command does not re-issue a certificate for.
    """
    profiles = _extract_list(client.request("GET", "/api/config-profiles"), "configProfiles")
    by_uuid = {str(item.get("uuid")): item for item in profiles if isinstance(item, dict)}
    old_name = _domain_key(previous_reality)
    changed = []
    for uuid in [str(uuid) for uuid in identity.get("profileUuids") or [] if uuid]:
        profile = by_uuid.get(uuid)
        if profile is None:
            raise GoWaveAPIError(
                f"state.json records profile {uuid} but the Panel does not hold it; "
                "refusing to report a rename whose compiled profile cannot be read."
            )
        if not isinstance(profile.get("name"), str) or "config" not in profile:
            raise GoWaveAPIError(
                f"Cannot safely update profile {uuid}: the Panel returned no complete profile"
            )
        config = profile["config"]
        document = json.loads(config) if isinstance(config, str) else json.loads(json.dumps(config))
        if not isinstance(document, dict):
            raise GoWaveAPIError(f"profile {uuid} does not hold a configuration object")
        reality_changed = _repoint_reality_server_names(document, old_name, new_reality)
        hy2_changed = _repoint_hysteria2_identity(
            document, previous_panel, new_panel, new_primary_cert_dir=new_primary_cert_dir,
        )
        if not (reality_changed or hy2_changed):
            continue
        before = {"name": profile["name"], "config": profile["config"]}
        client._record_transaction_entity("profile", uuid, "updated", before)
        client.request(
            "PATCH", f"/api/config-profiles/{uuid}",
            {"name": profile["name"], "config": json.dumps(document, indent=2)},
        )
        changed.append(uuid)

    dep_cascades = identity.get("dependentCascades") or {}
    dep_cids_by_prof = {}
    for cid, cdata in dep_cascades.items():
        if not isinstance(cdata, dict):
            continue
        ep = str((cdata.get("entry_node") or {}).get("profile_uuid") or "")
        if ep:
            dep_cids_by_prof.setdefault(ep, set()).add(f"cascade-trunk-{cid}")

    for uuid in [str(u) for u in identity.get("dependentEntryProfileUuids") or [] if u]:
        profile = by_uuid.get(uuid)
        if profile is None or not isinstance(profile.get("name"), str) or "config" not in profile:
            raise GoWaveAPIError(f"Dependent Entry profile {uuid} is missing or incomplete on the Panel")
        config = profile["config"]
        document = json.loads(config) if isinstance(config, str) else json.loads(json.dumps(config))
        if not isinstance(document, dict):
            raise GoWaveAPIError(f"Dependent Entry profile {uuid} does not hold a configuration object")
        expected_tags = dep_cids_by_prof.get(uuid, set())
        trunk_changed = 0
        for outbound in document.get("outbounds") or []:
            if not isinstance(outbound, dict):
                continue
            tag = str(outbound.get("tag") or "")
            if expected_tags and tag not in expected_tags:
                continue
            if not tag.startswith("cascade-trunk-"):
                continue
            stream = outbound.get("streamSettings")
            reality = stream.get("realitySettings") if isinstance(stream, dict) else None
            if isinstance(reality, dict):
                if _domain_key(reality.get("serverName")) == old_name or not reality.get("serverName"):
                    if reality.get("serverName") != new_reality:
                        reality["serverName"] = new_reality
                        trunk_changed += 1
            ob_settings = outbound.get("settings")
            if isinstance(ob_settings, dict):
                has_vnext = "vnext" in ob_settings
                has_flat_addr = "address" in ob_settings and ob_settings.get("address") is not None
                if has_vnext and has_flat_addr:
                    raise GoWaveAPIError(
                        f"Dependent Entry profile {uuid} outbound {tag!r} mixes legacy 'vnext' and flat 'address'"
                    )
                if has_vnext:
                    vnext = ob_settings.get("vnext") or []
                    if not isinstance(vnext, list) or len(vnext) != 1 or not isinstance(vnext[0], dict):
                        raise GoWaveAPIError(
                            f"Dependent Entry profile {uuid} outbound {tag!r} has ambiguous vnext entries"
                        )
                    if _domain_key(vnext[0].get("address")) == old_name and vnext[0].get("address") != new_reality:
                        vnext[0]["address"] = new_reality
                        trunk_changed += 1
                elif _domain_key(ob_settings.get("address")) == old_name and ob_settings.get("address") != new_reality:
                    ob_settings["address"] = new_reality
                    trunk_changed += 1
        if not trunk_changed:
            continue
        before = {"name": profile["name"], "config": profile["config"]}
        client._record_transaction_entity("profile", uuid, "updated", before)
        client.request(
            "PATCH", f"/api/config-profiles/{uuid}",
            {"name": profile["name"], "config": json.dumps(document, indent=2)},
        )
        changed.append(uuid)
    return changed


def check_host_mux_compatibility(host: dict) -> tuple[bool, str]:
    """Refuse silent migration when a Host carries manual `mux` settings.

    On Xray 26.12.22 top-level `mux` on flat VLESS/Trojan outbounds is ignored,
    so JSON parsing alone cannot prove multiplexing behavior is preserved.
    """
    if not isinstance(host, dict):
        return True, ""
    remark = str(host.get("remark") or host.get("uuid") or "<unnamed-host>")
    candidates = [host.get("mux"), host.get("muxParams"), host.get("xrayMux")]
    extra_raw = host.get("extra")
    extra = {}
    if isinstance(extra_raw, dict):
        extra = extra_raw
    elif isinstance(extra_raw, str) and extra_raw.strip():
        try:
            parsed_extra = json.loads(extra_raw)
        except ValueError:
            return (
                False,
                f"Host {remark!r} has unparseable 'extra' metadata; cannot verify manual mux compatibility",
            )
        if not isinstance(parsed_extra, dict):
            return (
                False,
                f"Host {remark!r} has non-object 'extra' metadata; cannot verify manual mux compatibility",
            )
        extra = parsed_extra
    elif extra_raw is not None and extra_raw != "":
        return (
            False,
            f"Host {remark!r} has unsupported 'extra' metadata type; cannot verify manual mux compatibility",
        )
    if extra:
        candidates.extend([extra.get("mux"), extra.get("muxParams"), extra.get("xrayMux")])
    disabled_tokens = {"off", "false", "0", "none", "disabled", "null"}
    for raw in candidates:
        if isinstance(raw, str):
            stripped = raw.strip()
            if not stripped or stripped.lower() in disabled_tokens:
                continue
            try:
                raw = json.loads(stripped)
            except ValueError:
                return (
                    False,
                    f"Host {remark!r} enables manual mux, whose behavior is not verified across Xray 26.11.9 and 26.12.22",
                )
        if raw is None or raw is False or raw == "" or raw == {}:
            continue
        if isinstance(raw, dict):
            enabled = raw.get("enabled")
            if enabled is False:
                continue
        return (
            False,
            f"Host {remark!r} enables manual mux, whose behavior is not verified across Xray 26.11.9 and 26.12.22",
        )
    return True, ""


def verify_domain_change(client, identity, state_data, new_panel, new_reality,
                         credentials_path=""):
    """Re-read every persisted reference a rename claims; raise on the first disagreement.

    The answer is what the command prints and gates on: the domains state.json
    holds, the node entries that follow them, the Host records the Panel answers
    with, the profile it compiled, the subscription base derived from that state
    and the saved login URL. Serving the new SNI proves none of them.
    """
    expected_panel = _domain_key(new_panel)
    expected_reality = _domain_key(new_reality)
    state = state_data if isinstance(state_data, dict) else {}
    if _domain_key(state.get("panelDomain")) != expected_panel:
        raise GoWaveAPIError(
            f"state.json records panelDomain {state.get('panelDomain')!r}, not {new_panel}"
        )
    if _domain_key(state.get("realityDomain")) != expected_reality:
        raise GoWaveAPIError(
            f"state.json records realityDomain {state.get('realityDomain')!r}, not {new_reality}"
        )

    previous = identity.get("previous") or {}
    previous_domains = {
        _domain_key(previous.get("panelDomain")),
        _domain_key(previous.get("realityDomain")),
    }
    previous_domains.discard("")
    expected_domains = {expected_panel, expected_reality}
    stale_previous_domains = previous_domains - expected_domains
    rename_is_real = (
        _domain_key(previous.get("panelDomain")) != expected_panel
        or _domain_key(previous.get("realityDomain")) != expected_reality
    )

    entries = {
        str(entry.get("uuid")): entry for entry in state.get("nodes") or []
        if isinstance(entry, dict)
    }
    followed_names = []
    for recorded in identity.get("nodes") or []:
        if not isinstance(recorded, dict) or not recorded.get("uuid"):
            continue
        entry = entries.get(str(recorded["uuid"]))
        if entry is None:
            raise GoWaveAPIError(
                f"state.json no longer records node {recorded.get('name') or recorded['uuid']}"
            )
        followed_names.append(str(entry.get("name") or ""))
        for field, expected in (("realityDomain", new_reality), ("nodeDomain", new_panel)):
            if _domain_key(recorded.get(field)) and _domain_key(entry.get(field)) != _domain_key(expected):
                raise GoWaveAPIError(
                    f"node {entry.get('name')} records {field} {entry.get(field)!r}, not {expected}"
                )
        if rename_is_real:
            for field in ("realityDomain", "nodeDomain"):
                if _domain_key(entry.get(field)) in stale_previous_domains:
                    raise GoWaveAPIError(
                        f"node {entry.get('name')} still records the previous {field} "
                        f"{entry.get(field)!r}"
                    )

    profiles = _extract_list(client.request("GET", "/api/config-profiles"), "configProfiles")
    by_uuid = {str(item.get("uuid")): item for item in profiles if isinstance(item, dict)}
    compiled_names = []
    profile_uuids = [str(uuid) for uuid in identity.get("profileUuids") or [] if uuid]
    for uuid in profile_uuids:
        if uuid not in by_uuid:
            raise GoWaveAPIError(f"the Panel no longer holds profile {uuid}")
        computed = client.request("GET", f"/api/config-profiles/{uuid}/computed-config")
        data = computed.get("response", computed) if isinstance(computed, dict) else computed
        raw = data.get("config") if isinstance(data, dict) else data
        document = json.loads(raw) if isinstance(raw, str) else raw
        if not isinstance(document, dict):
            raise GoWaveAPIError(f"profile {uuid} compiled no configuration object")
        names = _reality_server_names(document)
        compiled_names.extend(names)
        if rename_is_real and any(_domain_key(name) in stale_previous_domains for name in names):
            raise GoWaveAPIError(
                f"profile {uuid} still compiles the previous REALITY name: {names}"
            )
        if expected_reality not in {_domain_key(name) for name in names}:
            raise GoWaveAPIError(
                f"profile {uuid} does not compile the new REALITY name {new_reality}: {names}"
            )
        hy2_identities = _hysteria2_identities(document)
        for ident in hy2_identities:
            hy2_name = _domain_key(ident.get("serverName"))
            if rename_is_real and hy2_name in previous_domains and hy2_name != expected_panel:
                raise GoWaveAPIError(
                    f"profile {uuid} still compiles the previous Hysteria2 primary name: {ident}"
                )
            if hy2_name != expected_panel:
                raise GoWaveAPIError(
                    f"profile {uuid} does not compile the new Hysteria2 primary name {new_panel}: {ident}"
                )

    dep_cascades = identity.get("dependentCascades") or {}
    dep_tags_by_prof = {}
    for cid, cdata in dep_cascades.items():
        if isinstance(cdata, dict):
            ep = str((cdata.get("entry_node") or {}).get("profile_uuid") or "")
            if ep:
                dep_tags_by_prof.setdefault(ep, []).append(f"cascade-trunk-{cid}")
    for ep_uuid in [str(u) for u in identity.get("dependentEntryProfileUuids") or [] if u]:
        if ep_uuid not in by_uuid:
            raise GoWaveAPIError(f"Dependent Entry profile {ep_uuid} is absent from the Panel")
        computed = client.request("GET", f"/api/config-profiles/{ep_uuid}/computed-config")
        data = computed.get("response", computed) if isinstance(computed, dict) else computed
        raw = data.get("config") if isinstance(data, dict) else data
        document = json.loads(raw) if isinstance(raw, str) else raw
        if not isinstance(document, dict):
            raise GoWaveAPIError(f"Dependent Entry profile {ep_uuid} compiled no configuration object")
        by_tag = {
            str(o.get("tag") or ""): o
            for o in (document.get("outbounds") or [])
            if isinstance(o, dict) and o.get("tag")
        }
        for ttag in dep_tags_by_prof.get(ep_uuid, []):
            ob = by_tag.get(ttag)
            if ob is None:
                raise GoWaveAPIError(f"Dependent Entry profile {ep_uuid} is missing trunk outbound {ttag}")
            sni = _domain_key((((ob.get("streamSettings") or {}).get("realitySettings") or {}).get("serverName")))
            if sni != expected_reality:
                raise GoWaveAPIError(
                    f"Dependent Entry profile {ep_uuid} trunk {ttag} compiles SNI {sni!r}, not {new_reality}"
                )
            ob_settings = ob.get("settings")
            if isinstance(ob_settings, dict):
                has_vnext = "vnext" in ob_settings
                has_flat_addr = "address" in ob_settings and ob_settings.get("address") is not None
                if has_vnext and has_flat_addr:
                    raise GoWaveAPIError(
                        f"Dependent Entry profile {ep_uuid} trunk {ttag} mixes legacy 'vnext' and flat 'address'"
                    )
                if has_vnext:
                    vnext = ob_settings.get("vnext")
                    if not isinstance(vnext, list) or len(vnext) != 1 or not isinstance(vnext[0], dict):
                        raise GoWaveAPIError(
                            f"Dependent Entry profile {ep_uuid} trunk {ttag} has ambiguous vnext entries"
                        )
                    trunk_addr = _domain_key(vnext[0].get("address"))
                else:
                    trunk_addr = _domain_key(ob_settings.get("address"))
                if stale_previous_domains and trunk_addr and trunk_addr in stale_previous_domains:
                    raise GoWaveAPIError(
                        f"Dependent Entry profile {ep_uuid} trunk {ttag} still dials stale domain {trunk_addr!r}"
                    )
    if dep_cascades and isinstance(state.get("cascades"), dict):
        for cid in dep_cascades:
            live_c = state["cascades"].get(cid)
            if not isinstance(live_c, dict) or _domain_key((live_c.get("trunk") or {}).get("exit_reality_sni")) != expected_reality:
                raise GoWaveAPIError(
                    f"state.json dependent Cascade {cid!r} does not record updated exit_reality_sni {new_reality}"
                )

    hosts = {
        str(record.get("uuid")): record
        for record in _extract_list(client.request("GET", "/api/hosts"), "hosts")
        if isinstance(record, dict)
    }
    host_uuids = [str(uuid) for uuid in identity.get("hostUuids") or [] if uuid]
    pairs = set()
    for uuid in host_uuids:
        record = hosts.get(uuid)
        if record is None:
            raise GoWaveAPIError(f"the Panel no longer holds Host {uuid}")
        for field in ("address", "sni"):
            if _domain_key(record.get(field)) in stale_previous_domains:
                raise GoWaveAPIError(
                    f"Host {uuid} still records the previous {field} {record.get(field)!r}"
                )
        pairs.add((_domain_key(record.get("address")), _domain_key(record.get("sni"))))
    if host_uuids and rename_is_real and (expected_panel, expected_reality) not in pairs:
        raise GoWaveAPIError(
            "no Host record names the new Panel address and REALITY SNI "
            f"({new_panel} / {new_reality})"
        )

    short_uuid = str(state.get("defaultUserShortUuid") or "")
    subscription = f"https://{new_panel}/api/sub/{short_uuid}" if short_uuid else ""

    if credentials_path:
        from modules.panel_credentials import read_service
        read_service('https://' + new_panel)

    return {
        "panelDomain": new_panel,
        "realityDomain": new_reality,
        "nodes": followed_names,
        "hosts": host_uuids,
        "profiles": profile_uuids,
        "realityServerNames": compiled_names,
        "subscriptionBase": subscription,
    }


def restore_domain_change_identity(identity_path, state_path):
    """Put the identity a rename replaced back into state.json.

    The snapshot's whole-file restore runs first; this is the narrow restore that
    still works when only the identity record survived, and it is what makes the
    restored domains and node entries explicit rather than inferred.
    """
    try:
        with open(identity_path, encoding="utf-8") as handle:
            identity = json.load(handle)
    except FileNotFoundError:
        return False
    previous = identity.get("previous") if isinstance(identity, dict) else None
    if not isinstance(previous, dict) or not previous.get("panelDomain"):
        raise GoWaveAPIError(f"{identity_path} carries no previous identity")

    state = {}
    if os.path.exists(state_path):
        with open(state_path, encoding="utf-8") as handle:
            state = json.load(handle)
    if not isinstance(state, dict):
        raise GoWaveAPIError("state.json is not an object; refusing to restore a domain identity")

    state["panelDomain"] = previous["panelDomain"]
    state["realityDomain"] = previous.get("realityDomain") or state.get("realityDomain") or ""
    if "hysteria2" in previous:
        state["hysteria2"] = previous["hysteria2"]
    recorded = {
        str(entry.get("uuid")): entry
        for entry in identity.get("nodes") or [] if isinstance(entry, dict)
    }
    nodes = state.get("nodes")
    nodes = nodes if isinstance(nodes, list) else []
    for index, entry in enumerate(nodes):
        if isinstance(entry, dict) and str(entry.get("uuid")) in recorded:
            nodes[index] = recorded[str(entry.get("uuid"))]
    state["nodes"] = nodes
    dep_cascades = identity.get("dependentCascades") if isinstance(identity, dict) else None
    if isinstance(dep_cascades, dict) and isinstance(state.get("cascades"), dict):
        for cid, prev_c in dep_cascades.items():
            state["cascades"][cid] = json.loads(json.dumps(prev_c))
    atomic_write_state(state, state_path)
    return True


def restore_domain_change_records(path, state_path="/var/lib/gowave-auto-nginx/state.json",
                                  base_url="http://127.0.0.1:3000"):
    """PATCH the Host and profile payloads a failed rename captured.

    Returns how many records were sent back. A missing snapshot file is not a
    failure: a rename that never captured anything has nothing to restore.
    """
    try:
        with open(path, encoding="utf-8") as handle:
            captured = json.load(handle)
    except FileNotFoundError:
        return 0
    if not isinstance(captured, dict):
        raise GoWaveAPIError(f"{path} does not hold a captured record document")
    hosts = captured.get("hosts") or []
    profiles = captured.get("profiles") or []
    if not hosts and not profiles:
        return 0

    client = GoWaveClient.management(state_path, base_url)

    for profile in profiles:
        if not isinstance(profile, dict) or not profile.get("uuid"):
            raise GoWaveAPIError(f"{path} holds a profile record without a UUID")
        client.request(
            "PATCH", f"/api/config-profiles/{profile['uuid']}",
            {"name": profile.get("name"), "config": profile.get("config")},
        )
    for record in hosts:
        if not isinstance(record, dict) or not record.get("uuid"):
            raise GoWaveAPIError(f"{path} holds a Host record without a UUID")
        payload = {
            field: record[field]
            for field in _host_record_fields(record) if field in record
        }
        payload["uuid"] = record["uuid"]
        client.request("PATCH", "/api/hosts", payload)
    return len(hosts) + len(profiles)


if __name__ == "__main__":
    print("GoWave API client module loaded successfully.")


def record_node_in_state(state_data, node_entry, existing_index=None):
    """Insert or merge one node record in a state document.

    A retry of a node this file already registers updates that record: a second
    entry for one identity would make every later read of ``nodes`` ambiguous
    about which record is the node, and would lose whatever the retry did not
    restate. ``existing_index`` is the index of the record that identity owns.
    """
    nodes = state_data.get("nodes")
    nodes = nodes if isinstance(nodes, list) else []
    if existing_index is not None:
        merged = {**nodes[existing_index], **node_entry}
        if "visionDomain" not in node_entry:
            merged.pop("visionDomain", None)
        nodes[existing_index] = merged
    else:
        nodes.append(node_entry)
    state_data["nodes"] = nodes
    return state_data
