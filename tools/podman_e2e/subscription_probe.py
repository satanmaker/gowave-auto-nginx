"""Consume the Panel-issued subscriptions with the pinned client engines.

This runs inside the Control Machine's engine container, which holds the real
``xray`` and ``mihomo`` binaries and nothing from the product. The payloads were
fetched by the host-side probe and mounted read-only, because the Panel's
subscription routes are loopback-only.

Two rules shape the code:

* the Panel-issued outbound is never replaced. A subscription config is anchored
  with the fixture CA and, if the Panel served a bare object instead of a
  complete profile, given the minimal local inbound it needs to be a runnable
  core config — nothing else is rewritten;
* nothing secret is printed. Share links carry client identifiers and Trojan
  passwords, so only counts, families, and non-secret endpoint names appear in
  the facts. Engine diagnostics are redacted before they are reported.

    python3 /repo/tools/podman_e2e/subscription_probe.py \
        --scope representations --payload-dir /secrets --ca /fixtures/ca/issued-root.pem
"""
from __future__ import annotations

import argparse
import base64
import binascii
import copy
import json
import re
import string
import subprocess
import sys
import tempfile
import urllib.parse
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.podman_e2e import client_trust  # noqa: E402

XRAY_BINARY = "xray"
MIHOMO_BINARY = "mihomo"
SINGBOX_BINARY = "sing-box"
COMMAND_TIMEOUT_SECONDS = 180
SOCKS_PORT = 10808
SHARE_LINK_SCHEMES = ("vless", "trojan", "hysteria2")
BASE64_ALPHABET = set(string.ascii_letters + string.digits + "+/=")

# The minimal runtime listener a bare outbound object needs to become a config.
SOCKS_INBOUND: Dict[str, Any] = {
    "tag": "socks",
    "listen": "127.0.0.1",
    "port": SOCKS_PORT,
    "protocol": "socks",
    "settings": {"udp": True, "auth": "noauth"},
}

UUID_RE = re.compile(
    r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}", re.IGNORECASE
)

#: Words that name a credential in the keys the Panel and the engines use. A key
#: that contains one of them is masked by its name, so a field this probe has
#: never seen (`client-secret`, `api-key`, `pass`) is covered without a registry
#: entry. Over-masking a harmless name is the safe direction: the field can be
#: renamed when its value is genuinely useful evidence.
CREDENTIAL_KEY_WORDS = (
    "password", "passwd", "pass", "uuid", "token", "secret", "auth", "key",
    "credential", "shortid", "short_id",
)

#: The proxy fields evidence may show: a label, a transport and an endpoint.
#: Everything else the YAML carries — `uuid`, `password`, `reality-opts`' nested
#: key material — is dropped here rather than filtered later.
NON_SECRET_PROXY_FIELDS = (
    "name", "type", "server", "port", "network", "servername", "sni", "tls",
    "reality-opts", "alpn", "flow", "udp", "client-fingerprint", "skip-cert-verify",
)


def _names_credential(key: str) -> bool:
    lowered = key.lower()
    return any(word in lowered for word in CREDENTIAL_KEY_WORDS)


def mask_credential_values(document: Any) -> Any:
    """Mask every text value under a credential-named key, however it is spelled.

    Counts and booleans are left alone: a count of key *fields* is what the
    private-key assertion reads, and turning it into a string would replace an
    evidence value with a placeholder. Text and text lists are the shapes a
    client identifier arrives in, so those are what the mask replaces.
    """
    if isinstance(document, dict):
        return {key: _mask_under_key(key, value) for key, value in document.items()}
    if isinstance(document, list):
        return [mask_credential_values(item) for item in document]
    return document


def _mask_under_key(key: str, value: Any) -> Any:
    if isinstance(value, dict):
        return {inner: _mask_under_key(inner, item) for inner, item in value.items()}
    if isinstance(value, list):
        masked = [mask_credential_values(item) for item in value]
        if _names_credential(key):
            return ["<masked>" if isinstance(item, str) and item else item for item in masked]
        return masked
    if _names_credential(key) and isinstance(value, str) and value:
        return "<masked>"
    return value


def render_facts(facts: Dict[str, Any]) -> str:
    """The one serializer the probe prints through, with the credential mask on."""
    return json.dumps(mask_credential_values(facts), sort_keys=True)


def sanitize(text: str, limit: int = 800) -> str:
    """Redact client identifiers from engine diagnostics before they are reported."""
    return UUID_RE.sub("<id>", (text or "").strip())[-limit:]


def read_payload(directory: str, name: str) -> str:
    path = Path(directory) / f"{name}.payload"
    if not path.is_file():
        raise SystemExit(f"the {name} payload is missing from {directory}")
    return path.read_text(encoding="utf-8", errors="replace")


# ------------------------------------------------------------------ share links
def decode_share_list(text: str) -> Optional[str]:
    """Decode a share-link subscription, or report that the body is not one.

    A JSON config is not base64: its braces and quotes are outside the alphabet,
    so an importer that expects a share-link list decodes nothing at all. That is
    the property asserted when a JSON body is offered to an Xray-family client.
    """
    compact = "".join(text.split())
    if not compact:
        return None
    candidate = compact.replace("-", "+").replace("_", "/")
    if set(candidate) - BASE64_ALPHABET:
        return None
    padded = candidate + "=" * (-len(candidate) % 4)
    try:
        return base64.b64decode(padded, validate=True).decode("utf-8", "replace")
    except (binascii.Error, ValueError):
        return None


def share_links(decoded: Optional[str]) -> List[str]:
    if not decoded:
        return []
    return [line.strip() for line in decoded.splitlines() if "://" in line]


def parse_link(link: str) -> Dict[str, str]:
    parsed = urllib.parse.urlsplit(link)
    query = {
        key: values[-1]
        for key, values in urllib.parse.parse_qs(parsed.query, keep_blank_values=True).items()
    }
    scheme = parsed.scheme.lower()
    default_security = "tls" if scheme == "hysteria2" else ""
    default_network = "hysteria" if scheme == "hysteria2" else ""
    return {
        "protocol": scheme,
        "host": parsed.hostname or "",
        "port": str(parsed.port or ""),
        "sni": query.get("sni", ""),
        "fingerprint": query.get("fp", ""),
        "security": query.get("security", default_security),
        "network": query.get("type", default_network),
        "path": query.get("path", ""),
        "flow": query.get("flow", ""),
        "service_name": query.get("serviceName", ""),
        "mode": query.get("mode", ""),
        "alpn": query.get("alpn", "h3" if scheme == "hysteria2" else ""),
        "reality_public_key": query.get("pbk", ""),
        "reality_short_id": query.get("sid", ""),
        "credential": parsed.username or "",
        "tag": urllib.parse.unquote(parsed.fragment or ""),
    }


def _alpn(value: str) -> List[str]:
    if not value:
        return []
    return [entry for entry in urllib.parse.unquote(value).split(",") if entry]


def outbound_from_link(link: Dict[str, str], tag: str) -> Dict[str, Any]:
    """Translate one share link into the outbound the Panel's own JSON would carry."""
    protocol = link["protocol"]
    if protocol not in SHARE_LINK_SCHEMES:
        raise SystemExit(f"share link protocol {protocol!r} is not one this suite can import")
    port = int(link["port"] or 0)
    network = link["network"] or "tcp"
    security = link["security"] or "none"

    if protocol == "vless":
        settings: Dict[str, Any] = {
            "address": link["host"],
            "port": port,
            "id": link["credential"],
            "encryption": "none",
            "flow": link["flow"] or "",
        }
        xray_protocol = "vless"
    elif protocol == "hysteria2":
        settings = {
            "address": link["host"],
            "port": port,
            "version": 2,
        }
        xray_protocol = "hysteria"
    else:
        settings = {
            "address": link["host"],
            "port": port,
            "password": link["credential"],
        }
        xray_protocol = protocol

    stream: Dict[str, Any] = {"network": network}
    if network == "tcp":
        stream["tcpSettings"] = {"header": {"type": "none"}}
    elif network == "ws":
        stream["wsSettings"] = {"path": link["path"] or "/", "host": "", "headers": {}}
    elif network == "xhttp":
        stream["xhttpSettings"] = {"mode": link["mode"] or "auto", "host": "", "path": link["path"] or "/"}
    elif network == "grpc":
        stream["grpcSettings"] = {
            "serviceName": link["service_name"],
            "authority": "",
            "multiMode": link["mode"] == "multi",
        }
    elif network == "hysteria":
        stream["hysteriaSettings"] = {
            "version": 2,
            "auth": link["credential"],
        }
    else:
        raise SystemExit(f"share link network {network!r} is not one this suite can import")

    if security == "reality":
        stream["security"] = "reality"
        stream["realitySettings"] = {
            "serverName": link["sni"],
            "publicKey": link["reality_public_key"],
            "shortId": link["reality_short_id"],
            "fingerprint": link["fingerprint"],
        }
    elif security == "tls":
        stream["security"] = "tls"
        tls_settings: Dict[str, Any] = {
            "serverName": link["sni"] or link["host"],
            "enableSessionResumption": False,
        }
        if link["fingerprint"]:
            tls_settings["fingerprint"] = link["fingerprint"]
        alpn = _alpn(link["alpn"])
        if alpn:
            tls_settings["alpn"] = alpn
        stream["tlsSettings"] = tls_settings
    elif security != "none":
        raise SystemExit(f"share link security {security!r} is not one this suite can import")

    return {"tag": tag, "protocol": xray_protocol, "settings": settings, "streamSettings": stream}


def link_identity(link: Dict[str, str]) -> Tuple[str, ...]:
    return (
        link["protocol"], link["host"], link["port"], link["sni"], link["fingerprint"],
        link["security"], link["network"], link["path"], link["service_name"],
    )


def outbound_identity(outbound: Dict[str, Any]) -> Optional[Tuple[str, ...]]:
    """The same tuple, read back from a Panel-issued Xray outbound."""
    protocol = str(outbound.get("protocol") or "")
    if protocol not in (*SHARE_LINK_SCHEMES, "hysteria"):
        return None
    settings = outbound.get("settings") or {}
    stream = outbound.get("streamSettings") or {}
    if protocol == "vless":
        if "vnext" in settings:
            servers = settings.get("vnext") or [{}]
            host = str(servers[0].get("address") or "")
            port = str(servers[0].get("port") or "")
        else:
            host = str(settings.get("address") or "")
            port = str(settings.get("port") or "")
        normalized_protocol = "vless"
    elif protocol == "hysteria":
        host = str(settings.get("address") or "")
        port = str(settings.get("port") or "")
        normalized_protocol = "hysteria2"
    else:
        if "servers" in settings:
            servers = settings.get("servers") or [{}]
            host = str(servers[0].get("address") or "")
            port = str(servers[0].get("port") or "")
        else:
            host = str(settings.get("address") or "")
            port = str(settings.get("port") or "")
        normalized_protocol = protocol
    tls_settings = stream.get("tlsSettings") or {}
    reality_settings = stream.get("realitySettings") or {}
    sni = str(tls_settings.get("serverName") or reality_settings.get("serverName") or "")
    # Native Hysteria2 uses QUIC/TLS without uTLS; GoWave's v2ray-json builder
    # fills "chrome" when Host.fingerprint is null, whereas the base64 link and
    # Mihomo omit any fingerprint. Normalize Hysteria2 fingerprint to "" so
    # cross-representation matching and fingerprint audits stay exact.
    fingerprint = (
        "" if protocol == "hysteria"
        else str(tls_settings.get("fingerprint") or reality_settings.get("fingerprint") or "")
    )
    network = str(stream.get("network") or ("hysteria" if protocol == "hysteria" else ""))
    path = ""
    service_name = ""
    if network == "ws":
        path = str((stream.get("wsSettings") or {}).get("path") or "")
    elif network == "xhttp":
        path = str((stream.get("xhttpSettings") or {}).get("path") or "")
    elif network == "grpc":
        service_name = str((stream.get("grpcSettings") or {}).get("serviceName") or "")
    return (
        normalized_protocol, host, port, sni, fingerprint,
        str(stream.get("security") or ("tls" if protocol == "hysteria" else "")),
        network, path, service_name,
    )


# ---------------------------------------------------------------------- engines
def run_engine(argv: Sequence[str], timeout: int = COMMAND_TIMEOUT_SECONDS) -> int:
    try:
        proc = subprocess.run(argv, capture_output=True, text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise SystemExit(f"{argv[0]} did not finish within {timeout}s")
    except OSError as exc:
        raise SystemExit(f"cannot run {argv[0]}: {exc}")
    if proc.returncode != 0:
        detail = sanitize(proc.stderr or proc.stdout)
        raise SystemExit(f"{argv[0]} rejected the Panel-issued configuration: {detail}")
    return proc.returncode


def engine_banner(binary: str) -> str:
    """The first line a pinned engine prints for `version`.

    The banner is read from the binary that actually ran, not from the manifest:
    a label cannot notice that the client the case used is the wrong build.
    """
    proc = subprocess.run(
        [binary, "version"], capture_output=True, text=True, timeout=COMMAND_TIMEOUT_SECONDS,
    )
    lines = (proc.stdout or proc.stderr or "").strip().splitlines()
    return lines[0] if lines else ""


def prepare_config(config: Dict[str, Any], ca_file: str) -> Tuple[Dict[str, Any], bool]:
    """Make a Panel-issued config runnable without replacing what the Panel issued.

    Returns the prepared config and whether the minimal runtime wrapper was
    needed: a bare outbound object is not a core config, a complete profile is.
    """
    result = copy.deepcopy(config)
    outbounds = result.get("outbounds")
    if not isinstance(outbounds, list) or not outbounds:
        raise SystemExit("the Panel-issued Xray config has no outbounds list")
    if client_trust.tls_outbounds(result):
        result = client_trust.apply_xray_trust_anchors(result, ca_file)
    wrapped = False
    if not result.get("inbounds"):
        # A bare object is not a core config; the wrapper adds only the local
        # listener, exactly as the documented runtime shape requires.
        result["inbounds"] = [copy.deepcopy(SOCKS_INBOUND)]
        wrapped = True
    return result, wrapped


def xray_test(config: Dict[str, Any], ca_file: str, workdir: Path, label: str) -> bool:
    """Validate one config with the pinned Xray binary; report whether it was wrapped."""
    prepared, wrapped = prepare_config(config, ca_file)
    path = workdir / f"{label}.json"
    path.write_text(json.dumps(prepared), encoding="utf-8")
    path.chmod(0o600)
    run_engine([XRAY_BINARY, "run", "-test", "-c", str(path)])
    path.unlink()
    return wrapped


def mihomo_test(text: str, workdir: Path, label: str) -> int:
    """Run `mihomo -t` and report its own exit code without raising.

    The Mihomo representation is required to load (the caller checks exit 0),
    while the Clash representation carries only the Trojan subset and is empty
    on a protocol pack without Trojan gRPC; Mihomo rejects an empty select
    group, so the caller decides whether a refusal is the expected shape or a
    broken document from the scan and the exit code together.
    """
    path = workdir / f"{label}.yaml"
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    home = workdir / f"{label}-home"
    home.mkdir(exist_ok=True, mode=0o700)
    try:
        proc = subprocess.run(
            [MIHOMO_BINARY, "-t", "-f", str(path), "-d", str(home)],
            capture_output=True, text=True, timeout=COMMAND_TIMEOUT_SECONDS,
        )
    except subprocess.TimeoutExpired:
        raise SystemExit(f"{MIHOMO_BINARY} did not finish within {COMMAND_TIMEOUT_SECONDS}s")
    except OSError as exc:
        raise SystemExit(f"cannot run {MIHOMO_BINARY}: {exc}")
    finally:
        path.unlink()
    return proc.returncode


def singbox_test(text: str, workdir: Path, label: str) -> Dict[str, Any]:
    """Check the served sing-box body with the pinned binary and record what ran.

    `sing-box check` parses and validates a whole configuration without binding a
    listener, so it is the consumer of the `/singbox` representation: the body is
    one configuration for every profile rather than a subscription a client
    imports. The version is read back from the binary instead of asserted from
    the manifest, because 1.10.0 rejects the legiz template's
    `dns.servers[0].type` object and a label would not have noticed.
    """
    path = workdir / f"{label}.json"
    path.write_text(text, encoding="utf-8")
    path.chmod(0o600)
    version = engine_banner(SINGBOX_BINARY)
    try:
        code = run_engine([SINGBOX_BINARY, "check", "-c", str(path)])
    finally:
        path.unlink()
    return {"check_exit": code, "binary": SINGBOX_BINARY, "version": version}


def scan_mihomo(text: str) -> Dict[str, Any]:
    """Structural facts from the served YAML; Mihomo itself is the validity authority.

    Items are counted only at the indentation their own top-level section uses. A
    proxy carries nested lists of its own (``alpn``, ``reality-opts`` …) and a
    proxy-group repeats the names of the proxies it selects, so treating every
    ``- `` line as an item would count the same proxy twice and report a YAML
    Mihomo happily loads as the wrong size.
    """
    proxies: List[Dict[str, str]] = []
    members: List[str] = []
    groups = 0
    rules = 0
    rule_providers = 0
    match_rule = False
    rule_names: set = set()
    section = ""
    item_prefix: Optional[str] = None
    key_prefix: Optional[str] = None
    for raw in text.splitlines():
        line = raw.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        prefix = line[: len(line) - len(line.lstrip())]
        stripped = line.strip()
        if not prefix:
            section = line.partition(":")[0].strip()
            item_prefix = None
            key_prefix = None
            continue
        if section == "rule-providers":
            # A preset ships its own remote rule sets; the Panel's seed template
            # carries none, so their absence is how a reader sees "unchanged".
            rule_providers += 1
            continue
        if section not in ("proxies", "proxy-groups", "rules"):
            continue
        if stripped.startswith("- "):
            if item_prefix is None:
                item_prefix = prefix
            if prefix != item_prefix:
                # A group lists the names it selects one level deeper. The Panel
                # writes no member that is not a proxy, so a member a proxy does
                # not define is a reference the client cannot resolve.
                if section == "proxy-groups":
                    members.append(stripped[2:].strip().strip("'\""))
                continue
            header = stripped[2:].strip()
            if section == "proxies":
                key, _, value = header.partition(":")
                proxies.append({key.strip(): value.strip().strip("'\"")})
            elif section == "proxy-groups":
                if header.partition(":")[0].strip() == "name":
                    groups += 1
            else:
                rules += 1
                head = header.partition(",")[0].strip().upper()
                rule_names.add(head)
                match_rule = match_rule or head == "MATCH"
            continue
        if section != "proxies" or not proxies:
            continue
        if key_prefix is None:
            key_prefix = prefix
        if prefix != key_prefix:
            continue
        key, _, value = stripped.partition(":")
        proxies[-1][key.strip()] = value.strip().strip("'\"")
    names = [entry.get("name", "") for entry in proxies if entry.get("name")]
    missing = sorted({member for member in members if member not in set(names)})
    return {
        "proxies": len(proxies),
        "proxy_types": sorted({entry.get("type", "") for entry in proxies if entry.get("type")}),
        "proxy_endpoints": [_proxy_endpoint(entry) for entry in proxies],
        "proxy_transports": sorted(
            {
                "hysteria" if entry.get("type") == "hysteria2" else (entry.get("network", "") or "tcp")
                for entry in proxies
            }
        ),
        "proxy_servers": sorted({entry.get("server", "") for entry in proxies if entry.get("server")}),
        "duplicate_names": len(names) - len(set(names)),
        "group_members": len(members),
        "missing_group_references": missing,
        "client_fingerprints": sorted(
            {
                entry.get("client-fingerprint", "")
                for entry in proxies
                if entry.get("type") != "hysteria2" and entry.get("client-fingerprint")
            }
        ),
        "groups": groups,
        "rules": rules,
        "rule_providers": rule_providers,
        "rule_names": sorted(rule_names),
        "match_rule": match_rule,
    }


def _proxy_endpoint(entry: Dict[str, str]) -> Dict[str, str]:
    """One proxy as evidence may show it: its label, its transport, its endpoint.

    The allow-list is the first line and the key mask is the second: a proxy
    field this module has never seen does not reach `facts` at all, and a field
    whose name states a credential would be masked if it did.
    """
    return {key: entry[key] for key in NON_SECRET_PROXY_FIELDS if key in entry}



# ----------------------------------------------------------------------- scopes
def representations(payload_dir: str, ca_file: str, workdir: Path) -> Dict[str, Any]:
    """Load every representation into the client that consumes it."""
    facts: Dict[str, Any] = {}

    link_text = read_payload(payload_dir, "base64")
    decoded = decode_share_list(link_text)
    links = share_links(decoded)
    parsed = [parse_link(link) for link in links]
    facts["base64"] = {
        "decoded": decoded is not None,
        "decoded_bytes": len(decoded or ""),
        "link_count": len(links),
        "schemes": sorted({entry["protocol"] for entry in parsed if entry["protocol"]}),
        "private_keys": private_key_markers(decoded or ""),
    }

    raw = read_payload(payload_dir, "xray-json")
    shape, entries = load_profiles(raw)

    protocols = set()
    wrapped = 0
    for index, entry in enumerate(entries):
        if not isinstance(entry.get("outbounds"), list):
            raise SystemExit(f"Xray profile {index} has no outbounds list")
        for outbound in entry["outbounds"]:
            protocol = str((outbound or {}).get("protocol") or "")
            if protocol not in ("freedom", "blackhole", ""):
                protocols.add(protocol)
        if xray_test(entry, ca_file, workdir, f"xray-json-{index}"):
            wrapped += 1

    # The transport a client must dial is the tuple the matrix declares per
    # inbound, so it is read back from the served outbound rather than trusted
    # from the protocol name alone.
    identities = [
        identity for identity in (outbound_identity(outbound) for outbound in proxy_outbounds(entries))
        if identity is not None
    ]
    facts["xray_json"] = {
        "shape": shape,
        "entries": len(entries),
        "wrapped": wrapped,
        "protocols": sorted(protocols),
        "transports": sorted({f"{i[0]}/{i[6]}/{i[5]}" for i in identities}),
        "fingerprints": sorted({i[4] for i in identities if i[4]}),
        "sni_missing": sum(1 for i in identities if not i[3]),
        # What the client dials, and whether the document also carries the
        # server's half of REALITY. The second is a count of key names, not a
        # guess about values, because a Trojan password is legitimate here.
        "routing_rules": sorted({
            len(((entry.get("routing") or {}).get("rules")) or [])
            for entry in entries if isinstance(entry, dict)
        }),
        "dials": [dial for dial in (outbound_dials(o) for o in proxy_outbounds(entries)) if dial],
        "private_keys": private_key_markers(raw),
    }

    for name in ("mihomo", "clash"):
        text = read_payload(payload_dir, name)
        scan = scan_mihomo(text)
        scan["exit"] = mihomo_test(text, workdir, name)
        scan["private_keys"] = private_key_markers(text)
        facts[name] = scan

    singbox = read_payload(payload_dir, "singbox")
    try:
        parsed_singbox = json.loads(singbox)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"the Panel's sing-box JSON is not JSON: {exc}")
    outbounds = parsed_singbox.get("outbounds") if isinstance(parsed_singbox, dict) else None
    route = parsed_singbox.get("route") if isinstance(parsed_singbox, dict) else None
    facts["singbox"] = {
        "parsed": outbounds is not None,
        "outbounds": len(outbounds or []),
        "route_rules": len((route or {}).get("rules") or []),
        "rule_sets": len((route or {}).get("rule_set") or []),
        "private_keys": private_key_markers(singbox),
    }
    facts["singbox"].update(singbox_test(singbox, workdir, "singbox"))
    return facts


def load_profiles(raw: str) -> Tuple[str, List[Dict[str, Any]]]:
    """The Panel serves `/v2ray-json` as one config object or as a profile list."""
    try:
        data = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SystemExit(f"the Panel's Xray JSON is not JSON: {exc}")
    if isinstance(data, list):
        entries = [entry for entry in data if isinstance(entry, dict)]
        if not entries:
            raise SystemExit("the Panel's Xray JSON is an empty profile list")
        return "list", entries
    if isinstance(data, dict) and isinstance(data.get("outbounds"), list):
        return "object", [data]
    raise SystemExit("the Panel's Xray JSON is neither a config object nor a profile list")


def proxy_outbounds(profiles: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The Panel-issued proxy outbounds, without the runtime freedom/blackhole entries."""
    result: List[Dict[str, Any]] = []
    for profile in profiles:
        for outbound in profile.get("outbounds") or []:
            protocol = str((outbound or {}).get("protocol") or "")
            if protocol and protocol not in ("freedom", "blackhole"):
                result.append(outbound)
    return result


def outbound_dials(outbound: Dict[str, Any]) -> Optional[Dict[str, str]]:
    """The address tuple a client dials, kept apart from the transport it rides.

    ``outbound_identity`` reduces an outbound to the tuple the matrix declares;
    this keeps the fields a Host record also states, so the two can be compared
    field by field instead of through a digest neither side explains.
    """
    identity = outbound_identity(outbound)
    if identity is None:
        return None
    protocol, host, port, sni, _fingerprint, _security, network, path, service_name = identity
    return {
        "tag": str(outbound.get("tag") or ""),
        "protocol": protocol,
        "address": host,
        "port": port,
        "sni": sni,
        "path": path,
        "service_name": service_name,
        "network": network,
    }


# A REALITY client is issued ``publicKey``; the private half is the server's and
# has no reader on the client side. The markers are key names, so the same test
# reads a served JSON and a served YAML.
PRIVATE_KEY_MARKERS = ('"privateKey"', '"private_key"', "private-key", "private_key:")


def private_key_markers(text: str) -> int:
    """How many server-side key fields a served document carries."""
    return sum(text.count(marker) for marker in PRIVATE_KEY_MARKERS)


def json_shapes(payload_dir: str, ca_file: str, workdir: Path) -> Dict[str, Any]:
    """Validate the served shape and the other documented shape of `/v2ray-json`.

    The Panel emits one config document per host and tags the host outbound
    ``proxy`` in every one of them, so a single object carrying all profiles'
    outbounds would collide on that tag — and no client is ever handed such an
    object. A config object is per-host by construction, so the alternate shape
    carries one Panel-issued outbound, taken exactly as it was served, and the
    wrapper count proves how the two shapes differ: a bare object needs the local
    inbound added, a complete profile does not.
    """
    shape, entries = load_profiles(read_payload(payload_dir, "xray-json"))
    served_wrapped = 0
    for index, entry in enumerate(entries):
        if not isinstance(entry.get("outbounds"), list):
            raise SystemExit(f"Xray profile {index} has no outbounds list")
        if xray_test(entry, ca_file, workdir, f"served-{index}"):
            served_wrapped += 1

    outbounds = proxy_outbounds(entries)
    if not outbounds:
        raise SystemExit("the Panel's Xray JSON carries no proxy outbound")
    alternate: Dict[str, Any] = {"outbounds": [copy.deepcopy(outbounds[0])]}
    alternate_shape = "object" if shape == "list" else "list"
    if alternate_shape == "list":
        alternate["inbounds"] = [copy.deepcopy(SOCKS_INBOUND)]
    alternate_wrapped = 1 if xray_test(alternate, ca_file, workdir, "alternate") else 0

    return {
        "served_shape": shape,
        "served_entries": len(entries),
        "served_wrapped": served_wrapped,
        "alternate_shape": alternate_shape,
        "alternate_outbounds": len(alternate["outbounds"]),
        "alternate_wrapped": alternate_wrapped,
    }


def share_link_facts(payload_dir: str, ca_file: str, workdir: Path) -> Dict[str, Any]:
    """Import the base64 list with Xray and cross-check it against the JSON profiles."""
    link_text = read_payload(payload_dir, "base64")
    decoded = decode_share_list(link_text)
    if decoded is None:
        raise SystemExit("the base64 subscription is not base64")
    links = share_links(decoded)
    if not links:
        raise SystemExit("the decoded base64 subscription carries no share links")

    parsed = [parse_link(link) for link in links]
    credentials_present = all(entry["credential"] for entry in parsed)
    outbounds = [
        outbound_from_link(entry, f"link-{index}-{entry['protocol']}")
        for index, entry in enumerate(parsed)
    ]
    xray_test({"outbounds": outbounds}, ca_file, workdir, "share-links")

    raw = read_payload(payload_dir, "xray-json")
    json_links = share_links(decode_share_list(raw))
    _shape, profiles = load_profiles(raw)
    issued = set()
    for outbound in proxy_outbounds(profiles):
        identity = outbound_identity(outbound)
        if identity is not None:
            issued.add(identity)
    imported = {link_identity(entry) for entry in parsed}

    counts: Dict[str, int] = {}
    for entry in parsed:
        counts[entry["protocol"]] = counts.get(entry["protocol"], 0) + 1

    return {
        "link_count": len(links),
        "protocols": counts,
        "hosts": sorted({entry["host"] for entry in parsed}),
        "snis": sorted({entry["sni"] for entry in parsed if entry["sni"]}),
        "sni_missing": sum(1 for entry in parsed if not entry["sni"]),
        "fingerprints": sorted({entry["fingerprint"] for entry in parsed if entry["fingerprint"]}),
        # Native Hysteria2 uses QUIC/TLS without a uTLS fingerprint; only
        # REALITY and TLS-over-TCP links are required to carry one.
        "fingerprint_missing": sum(
            1 for entry in parsed if entry["protocol"] != "hysteria2" and not entry["fingerprint"]
        ),
        "ports": sorted({entry["port"] for entry in parsed}),
        "networks": sorted({entry["network"] for entry in parsed}),
        "credential_present": credentials_present,
        "xray_outbounds": len(outbounds),
        "cross_representation_matches": len(imported & issued),
        "cross_representation_issued": len(issued),
        "json_body_links": len(json_links),
    }


def credential_values(payload_dir: str) -> List[str]:
    """Every credential value the served payloads carry, read only to scan output."""
    values: List[str] = []

    def add(candidate: str) -> None:
        candidate = (candidate or "").strip().strip("'\"")
        if candidate and candidate not in values:
            values.append(candidate)

    for name in ("base64", "xray-json", "mihomo", "clash", "singbox"):
        try:
            text = read_payload(payload_dir, name)
        except SystemExit:
            continue
        if name == "base64":
            decoded = decode_share_list(text) or ""
            for link in share_links(decoded):
                query = urllib.parse.urlsplit(link).query
                for key, entries in urllib.parse.parse_qs(query).items():
                    if _names_credential(key):
                        for entry in entries:
                            add(entry)
                add(link.split("@", 1)[0].split("://", 1)[-1])
        for match in UUID_RE.finditer(text):
            add(match.group(0))
        for match in re.finditer(
            r'["\']?([A-Za-z0-9_-]+)["\']?\s*[:=]\s*["\']?([^\s"\',}]+)', text,
        ):
            if _names_credential(match.group(1)):
                add(match.group(2))
    return values


def redaction(payload_dir: str, ca_file: str, workdir: Path) -> Dict[str, Any]:
    """The probe's own facts output carries no credential value, and masks by key."""
    facts = representations(payload_dir, ca_file, workdir)
    rendered = render_facts(facts)
    values = credential_values(payload_dir)
    hits = sum(1 for value in values if value in rendered)
    sentinel = "unknown-credential-sentinel-7f2c"
    masked = render_facts({"mihomo": {"api-token": sentinel}})
    return {
        "credential_values_checked": len(values),
        "credential_hits": hits,
        "unknown_credential_field_masked": sentinel not in masked and "<masked>" in masked,
        "probe_output_clean": hits == 0,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Consume Panel-issued subscriptions with the real engines")
    parser.add_argument(
        "--scope",
        choices=("representations", "json-shapes", "share-links", "redaction"),
        default="representations",
    )
    parser.add_argument("--payload-dir", default="/secrets")
    parser.add_argument("--ca", required=True, help="Fixture CA the Xray outbounds are anchored to")
    args = parser.parse_args(argv)

    with tempfile.TemporaryDirectory(prefix="subscription-") as tmp:
        workdir = Path(tmp)
        if args.scope == "representations":
            facts = representations(args.payload_dir, args.ca, workdir)
        elif args.scope == "json-shapes":
            facts = json_shapes(args.payload_dir, args.ca, workdir)
        elif args.scope == "redaction":
            facts = redaction(args.payload_dir, args.ca, workdir)
        else:
            facts = share_link_facts(args.payload_dir, args.ca, workdir)
    print(render_facts(facts))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
