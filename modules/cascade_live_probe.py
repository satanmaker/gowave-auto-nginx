#!/usr/bin/env python3
"""Mandatory production probe for a freshly installed Cascade's selected user."""
from __future__ import annotations

import copy
import hashlib
import ipaddress
import json
import os
import platform
import shutil
import signal
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile
from pathlib import Path

try:
    from . import egress as _egress
except ImportError:  # pragma: no cover - direct script execution
    import egress as _egress

egress = _egress

PINNED_XRAY_VERSION = "26.12.22"
PINNED_MIHOMO_VERSION = "1.19.36"
PINNED_CLIENT_SHA256 = {
    "x86_64": {
        "xray": "1c5640ac2686869b34620ced0677c46482279bd371fb290dc4bade4a5fec7fcd",
        "mihomo": "63e07c9ba9de49c6f5433bfeb4690a4b79e7542f1c8f50f14d708b3399fbeff9",
    },
    "aarch64": {
        "xray": "8c93d7893cbd54510232fa30c3e0a53282b1b531bc949f077976f86ee473bd42",
        "mihomo": "12cbf5bb870769a50ca876c75220569ccb415e2aac1c2a0c23c289a1a5c778f5",
    },
}
PINNED_XRAY_ARCHIVE = {
    "x86_64": (
        "Xray-linux-64.zip",
        "70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e",
    ),
    "aarch64": (
        "Xray-linux-arm64-v8a.zip",
        "8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6",
    ),
}
XRAY_RELEASE_BASE_URL = "https://github.com/XTLS/Xray-core/releases/download/v26.12.22"
LOCAL_XRAY_CORE_CANDIDATES = (
    "/usr/local/bin/rw-core",
    "/opt/gowave-node/rw-core",
)
DEFAULT_CLIENT_DIR = "/opt/gowave-auto-nginx-probe"
DEFAULT_REQUEST_TIMEOUT = 5.0
DEFAULT_DOWNLOAD_TIMEOUT = 60.0
DEFAULT_OVERALL_BUDGET = 300.0
DEFAULT_READY_WAIT = 45.0
DEFAULT_RECEIVER_PORT = 443
DEFAULT_UDP_PROBE_ENDPOINTS = (
    "stun.cloudflare.com:443",
    "stun.nextcloud.com:443",
    "stun.sipgate.net:443",
)
STUN_MAGIC_COOKIE = 0x2112A442
STUN_BINDING_REQUEST = 0x0001
STUN_BINDING_SUCCESS = 0x0101
STUN_ATTR_XOR_MAPPED_ADDRESS = 0x0020


class CascadeLiveProbeError(RuntimeError):
    """Base error for the production Cascade probe."""


class ProbeUnavailable(CascadeLiveProbeError):
    """The probe could not establish its own prerequisites or attribution evidence."""


class ProbeRouteFailure(CascadeLiveProbeError):
    """The published Cascade route failed a positive check or allowed a negative."""


def _env(env):
    return os.environ if env is None else env


def _int_port(raw: str, name: str) -> int:
    try:
        port = int(str(raw).strip())
    except (TypeError, ValueError) as exc:
        raise ProbeUnavailable(f"{name} must be an integer TCP/UDP port") from exc
    if not 1 <= port <= 65535:
        raise ProbeUnavailable(f"{name} must be in 1..65535")
    return port


def _sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _verify_binary(path: Path, sha256: str, version_args: list[str], version_needle: str, label: str) -> None:
    if not path.is_file() or not os.access(path, os.X_OK):
        raise ProbeUnavailable(f"{label} client binary is missing or not executable: {path}")
    if _sha256_file(path) != sha256:
        raise ProbeUnavailable(f"{label} client binary checksum does not match pinned {label} release")
    try:
        proc = subprocess.run(
            [str(path), *version_args],
            capture_output=True,
            text=True,
            timeout=DEFAULT_REQUEST_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise ProbeUnavailable(f"{label} client binary could not report its version: {exc}") from exc
    if version_needle not in (proc.stdout or "") + (proc.stderr or ""):
        raise ProbeUnavailable(f"{label} client binary does not report pinned version {version_needle}")


def _fsync_directory(path: Path) -> None:
    dir_fd = os.open(str(path), os.O_DIRECTORY)
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _atomic_install_binary(
    source: Path,
    target: Path,
    sha256: str,
    version_args: list[str],
    version_needle: str,
    label: str,
) -> None:
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, tmp_name = tempfile.mkstemp(prefix=f".{target.name}.", dir=str(target.parent))
    os.close(fd)
    tmp = Path(tmp_name)
    try:
        shutil.copyfile(source, tmp)
        os.chmod(tmp, 0o755)
        if _sha256_file(tmp) != sha256:
            raise ProbeUnavailable(f"{label} client binary checksum does not match pinned {label} release")
        _verify_binary(tmp, sha256, version_args, version_needle, label)
        with tmp.open("rb") as handle:
            os.fsync(handle.fileno())
        os.replace(tmp, target)
        _fsync_directory(target.parent)
    except Exception:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise


def _ssl_context(ca_file: str | None) -> ssl.SSLContext:
    """System roots plus the explicit CA file (additive trust)."""
    context = ssl.create_default_context()
    if ca_file:
        path = Path(ca_file)
        if path.is_symlink() or not path.is_file():
            raise ProbeUnavailable(
                f"CA file must be a regular file, not a symlink: {ca_file}"
            )
        try:
            context.load_verify_locations(cafile=ca_file)
        except (OSError, ssl.SSLError) as exc:
            raise ProbeUnavailable(f"CA file could not be loaded: {ca_file}: {exc}") from exc
    return context


def _ca_file_from_env(environ) -> str | None:
    raw = (
        (environ.get("GOWAVE_PROBE_CA_FILE") or "").strip()
        or (environ.get("GOWAVE_TLS_CA_FILE") or "").strip()
    )
    if not raw:
        return None
    path = Path(raw)
    if path.is_symlink():
        raise ProbeUnavailable(f"CA file must be a regular file, not a symlink: {raw}")
    if not path.is_file():
        raise ProbeUnavailable(f"CA file does not exist: {raw}")
    return raw


def _download_file(url: str, destination: Path, ca_file: str | None, timeout: float) -> None:
    context = _ssl_context(ca_file)
    request = urllib.request.Request(url, headers={"User-Agent": "gowave-auto-nginx-probe/1"})
    try:
        with urllib.request.urlopen(request, context=context, timeout=timeout) as response:
            with destination.open("wb") as handle:
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    handle.write(chunk)
    except (OSError, urllib.error.URLError, TimeoutError) as exc:
        raise ProbeUnavailable(f"could not download pinned Xray archive from {url}: {exc}") from exc


def _stage_xray_from_archive(arch: str, environ, ca_file: str | None, target: Path) -> None:
    archive_name, archive_sha = PINNED_XRAY_ARCHIVE[arch]
    mirror = (environ.get("GOWAVE_PROBE_RELEASE_MIRROR") or "").strip().rstrip("/")
    if mirror:
        parsed_mirror = urllib.parse.urlsplit(mirror)
        if (
            parsed_mirror.scheme != "https"
            or not parsed_mirror.netloc
            or parsed_mirror.username is not None
            or parsed_mirror.password is not None
        ):
            raise ProbeUnavailable(
                "GOWAVE_PROBE_RELEASE_MIRROR must be an https URL without credentials"
            )
    base_url = mirror or XRAY_RELEASE_BASE_URL
    url = f"{base_url}/{archive_name}"
    workdir = Path(tempfile.mkdtemp(prefix="gowave-xray-stage-"))
    workdir.chmod(0o700)
    try:
        archive_path = workdir / archive_name
        _download_file(url, archive_path, ca_file, DEFAULT_DOWNLOAD_TIMEOUT)
        actual_sha = _sha256_file(archive_path)
        if actual_sha != archive_sha:
            raise ProbeUnavailable(
                f"pinned Xray archive checksum mismatch for {archive_name}: "
                f"expected {archive_sha}, got {actual_sha}"
            )
        try:
            with zipfile.ZipFile(archive_path) as archive:
                member = next(
                    (name for name in archive.namelist() if name.rsplit("/", 1)[-1] == "xray"),
                    None,
                )
                if member is None:
                    raise ProbeUnavailable(
                        f"pinned Xray archive {archive_name} does not contain the xray binary"
                    )
                extracted = workdir / "xray"
                with archive.open(member) as source, extracted.open("wb") as destination:
                    shutil.copyfileobj(source, destination)
                os.chmod(extracted, 0o755)
        except zipfile.BadZipFile as exc:
            raise ProbeUnavailable(f"pinned Xray archive {archive_name} is not a valid zip file") from exc
        _atomic_install_binary(
            extracted,
            target,
            PINNED_CLIENT_SHA256[arch]["xray"],
            ["version"],
            f"Xray {PINNED_XRAY_VERSION}",
            "Xray",
        )
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _ensure_xray_binary(environ, arch: str, ca_file: str | None) -> Path:
    """Verify an explicit binary or stage the pinned release into the client dir."""
    pins = PINNED_CLIENT_SHA256[arch]
    explicit = (environ.get("GOWAVE_PROBE_XRAY_BIN") or "").strip()
    if explicit:
        path = Path(explicit)
        _verify_binary(path, pins["xray"], ["version"], f"Xray {PINNED_XRAY_VERSION}", "Xray")
        return path
    target = Path(DEFAULT_CLIENT_DIR) / "xray"
    if target.is_file() and os.access(target, os.X_OK) and _sha256_file(target) == pins["xray"]:
        _verify_binary(target, pins["xray"], ["version"], f"Xray {PINNED_XRAY_VERSION}", "Xray")
        return target
    for candidate in LOCAL_XRAY_CORE_CANDIDATES:
        source = Path(candidate)
        if not source.is_file() or not os.access(source, os.X_OK):
            continue
        try:
            if _sha256_file(source) != pins["xray"]:
                continue
        except OSError:
            continue
        _atomic_install_binary(
            source,
            target,
            pins["xray"],
            ["version"],
            f"Xray {PINNED_XRAY_VERSION}",
            "Xray",
        )
        return target
    _stage_xray_from_archive(arch, environ, ca_file, target)
    _verify_binary(target, pins["xray"], ["version"], f"Xray {PINNED_XRAY_VERSION}", "Xray")
    return target


def _egress_side_keys(node: dict, extra: tuple = ()) -> list[str]:
    keys = [
        node.get("uuid"),
        node.get("name"),
        node.get("address"),
        node.get("nodeDomain"),
        node.get("panelDomain"),
        *extra,
    ]
    ordered: list[str] = []
    for raw in keys:
        key = str(raw or "").strip()
        if key and key not in ordered:
            ordered.append(key)
    return ordered


def _mapped_side_egress(mapping: dict, side: str, keys: list[str]) -> str:
    for key in keys:
        if key not in mapping:
            continue
        value = mapping.get(key)
        if not isinstance(value, str):
            continue
        if not value.strip():
            raise ProbeUnavailable(
                f"GOWAVE_PROBE_EXPECTED_EGRESS has no address for the Cascade {side} node"
            )
        return value.strip()
    raise ProbeUnavailable(
        f"GOWAVE_PROBE_EXPECTED_EGRESS has no address for the Cascade {side} node"
    )


def _validate_egress_address(value: str, side: str) -> str:
    if "," in value or not value:
        raise ProbeUnavailable(
            f"GOWAVE_PROBE_EXPECTED_EGRESS must name one address per Cascade {side} node"
        )
    try:
        addr = socket.gethostbyname(value)
    except OSError as exc:
        raise ProbeUnavailable(f"cannot resolve expected {side} egress address {value!r}") from exc
    if addr.startswith("127.") or addr == "0.0.0.0":
        raise ProbeUnavailable(
            f"expected {side} egress must not be a loopback or unspecified address"
        )
    return addr


def _expected_egress(raw: str, entry: dict) -> tuple[str | None, str]:
    """Resolve (entry_egress, exit_egress) from the scalar or JSON setting."""
    value = str(raw or "").strip()
    if not value:
        raise ProbeUnavailable("GOWAVE_PROBE_EXPECTED_EGRESS is not configured")
    entry_node = entry.get("entry_node") if isinstance(entry.get("entry_node"), dict) else {}
    exit_node = entry.get("exit_node") if isinstance(entry.get("exit_node"), dict) else {}
    trunk = entry.get("trunk") if isinstance(entry.get("trunk"), dict) else {}
    direct_entry = entry.get("direct_entry") is True
    if value.startswith("{"):
        try:
            mapping = json.loads(value)
        except json.JSONDecodeError as exc:
            raise ProbeUnavailable("GOWAVE_PROBE_EXPECTED_EGRESS JSON is malformed") from exc
        if not isinstance(mapping, dict):
            raise ProbeUnavailable("GOWAVE_PROBE_EXPECTED_EGRESS JSON must be an object")
        exit_value = _mapped_side_egress(
            mapping,
            "exit",
            _egress_side_keys(exit_node, (trunk.get("exit_dial_address"),)),
        )
        entry_value = None
        if direct_entry:
            entry_value = _mapped_side_egress(
                mapping,
                "entry",
                _egress_side_keys(entry_node),
            )
        return (
            _validate_egress_address(entry_value, "entry") if entry_value else None,
            _validate_egress_address(exit_value, "exit"),
        )
    if direct_entry:
        raise ProbeUnavailable(
            "GOWAVE_PROBE_EXPECTED_EGRESS scalar has no address for the Cascade entry node "
            "when direct Entry is selected"
        )
    return None, _validate_egress_address(value, "exit")


def _global_ipv4(raw) -> str | None:
    text = str(raw or "").strip()
    if not text or "," in text:
        return None
    try:
        address = ipaddress.IPv4Address(text)
    except ipaddress.AddressValueError:
        return None
    return str(address) if address.is_global else None


def _resolve_global_candidate(raw) -> str | None:
    text = str(raw or "").strip()
    if not text or "," in text:
        return None
    try:
        resolved = socket.gethostbyname(text)
    except OSError:
        return None
    return _global_ipv4(resolved)


def _state_node_for_side(state: dict, side_node: dict) -> dict:
    nodes = state.get("nodes")
    if not isinstance(nodes, list):
        return {}
    uuid_value = str(side_node.get("uuid") or "")
    name_value = str(side_node.get("name") or "")
    if uuid_value:
        for node in nodes:
            if isinstance(node, dict) and str(node.get("uuid") or "") == uuid_value:
                return node
    if name_value:
        for node in nodes:
            if isinstance(node, dict) and str(node.get("name") or "") == name_value:
                return node
    return {}


def _is_local_side(state: dict, side_node: dict, node: dict) -> bool:
    local_uuid = str(state.get("localNodeUuid") or "")
    if local_uuid and str(side_node.get("uuid") or node.get("uuid") or "") == local_uuid:
        return True
    return str(side_node.get("address") or node.get("address") or "") == "127.0.0.1"


def _resolve_auto_egress(state: dict, entry: dict, environ) -> tuple[str | None, str]:
    """Resolve required side egress addresses from state, local measurement, or node address."""
    trunk = entry.get("trunk") if isinstance(entry.get("trunk"), dict) else {}
    sides: list[tuple[str, dict]] = []
    if entry.get("direct_entry") is True:
        sides.append(("entry", entry.get("entry_node") if isinstance(entry.get("entry_node"), dict) else {}))
    sides.append(("exit", entry.get("exit_node") if isinstance(entry.get("exit_node"), dict) else {}))
    resolved: dict[str, str] = {}
    for side, side_node in sides:
        node = _state_node_for_side(state, side_node)
        local_side = _is_local_side(state, side_node, node)
        candidates: list[str] = []
        stored = str(node.get("egressIp") or "").strip()
        if stored:
            candidates.append(stored)
        if local_side:
            local_ip = str(state.get("localEgressIp") or "").strip()
            if local_ip:
                candidates.append(local_ip)
        for raw in candidates:
            candidate = _resolve_global_candidate(raw)
            if candidate:
                resolved[side] = candidate
                break
        if side in resolved:
            continue
        if local_side:
            measured = _egress.measure_egress_ipv4(environ)
            candidate = _global_ipv4(measured) if measured else None
            if candidate:
                resolved[side] = candidate
                continue
        fallback_fields = [side_node.get("address"), side_node.get("nodeDomain")]
        if side == "exit":
            fallback_fields.append(trunk.get("exit_dial_address"))
        for raw in fallback_fields:
            candidate = _resolve_global_candidate(raw)
            if candidate:
                resolved[side] = candidate
                break
        if side not in resolved:
            raise ProbeUnavailable(
                f"could not resolve a globally routable expected {side} egress address"
            )
    return resolved.get("entry"), resolved["exit"]


def select_probe_user(users: list[dict], *, default_user_id=None, squad_uuid=None) -> dict | None:
    """Deterministically select the Panel user whose subscription the probe checks."""
    if default_user_id is not None:
        matches = [u for u in users if str(u.get("id")) == str(default_user_id)]
        if (
            len(matches) != 1
            or matches[0].get("username") != "default-user"
            or matches[0].get("status") != "ACTIVE"
        ):
            raise ProbeUnavailable("Could not verify the active default-user with the expected Panel ID")
        return matches[0]
    if squad_uuid:
        members = []
        for user in users:
            if user.get("status") != "ACTIVE":
                continue
            groups = user.get("_groups")
            if groups is None:
                groups = [
                    str(item.get("uuid"))
                    for item in (user.get("activeInternalSquads") or [])
                    if isinstance(item, dict) and item.get("uuid")
                ]
            if str(squad_uuid) not in {str(group) for group in groups}:
                continue
            short_uuid = user.get("shortUuid")
            if not isinstance(short_uuid, str) or not short_uuid.strip():
                continue
            members.append(user)
        if not members:
            return None
        return min(members, key=lambda user: int(user.get("id")))
    return None


def _panel_url(state: dict, env) -> str:
    raw = (env.get("GOWAVE_PROBE_PANEL_URL") or "").strip()
    if not raw:
        domain = str(state.get("panelDomain") or "").strip()
        if not domain:
            raise ProbeUnavailable("Panel domain is unknown for the Cascade probe")
        raw = f"https://{domain}"
    if not raw.startswith(("https://", "http://")):
        raise ProbeUnavailable("GOWAVE_PROBE_PANEL_URL must start with http:// or https://")
    return raw.rstrip("/")


def _resolve_receiver(host: str, entry: dict) -> str:
    try:
        receiver_ip = socket.gethostbyname(host)
    except OSError as exc:
        raise ProbeUnavailable(f"controlled receiver host does not resolve: {host}") from exc
    if receiver_ip.startswith("127.") or receiver_ip == "0.0.0.0":
        raise ProbeUnavailable("controlled receiver must not be a loopback address")
    exit_dial = str((entry.get("trunk") or {}).get("exit_dial_address") or "").strip()
    if exit_dial and host in {exit_dial}:
        raise ProbeUnavailable("controlled receiver cannot be the Cascade exit dial address")
    return receiver_ip


def _receiver_precheck(host: str, port: int) -> None:
    try:
        with socket.create_connection((host, port), timeout=DEFAULT_REQUEST_TIMEOUT):
            return
    except OSError as exc:
        raise ProbeUnavailable(f"controlled receiver is not reachable at {host}:{port}: {exc}") from exc


def _resolve_echo_services(environ) -> list[dict]:
    try:
        urls = _egress.parse_echo_urls(environ.get("GOWAVE_IP_ECHO_URLS"))
    except ValueError as exc:
        raise ProbeUnavailable(str(exc)) from exc
    services: list[dict] = []
    for url in urls:
        parsed = urllib.parse.urlsplit(url)
        host = parsed.hostname
        if not host:
            continue
        try:
            ip = socket.gethostbyname(host)
        except OSError:
            continue
        try:
            ipaddress.IPv4Address(ip)
        except ipaddress.AddressValueError:
            continue
        try:
            port = parsed.port or 443
        except ValueError as exc:
            raise ProbeUnavailable(f"GOWAVE_IP_ECHO_URLS entry has an invalid port: {url!r}") from exc
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        services.append({
            "url": url,
            "host": host,
            "ip": ip,
            "port": port,
            "path": path,
        })
    if not services:
        raise ProbeUnavailable("no GOWAVE_IP_ECHO_URLS entry resolved to an IPv4 address")
    return services


def _parse_udp_endpoints(environ) -> list[dict]:
    raw = (environ.get("GOWAVE_UDP_PROBE_ENDPOINTS") or "").strip()
    parts = raw.replace(",", " ").split() if raw else list(DEFAULT_UDP_PROBE_ENDPOINTS)
    endpoints: list[dict] = []
    for part in parts:
        host, separator, port_raw = part.rpartition(":")
        if not separator or not host:
            raise ProbeUnavailable(
                f"GOWAVE_UDP_PROBE_ENDPOINTS entry must be host:port: {part!r}"
            )
        port = _int_port(port_raw, "GOWAVE_UDP_PROBE_ENDPOINTS")
        try:
            ip = socket.gethostbyname(host)
        except OSError:
            continue
        endpoints.append({"host": host, "ip": ip, "port": port})
    if not endpoints:
        raise ProbeUnavailable("no GOWAVE_UDP_PROBE_ENDPOINTS entry resolved to an IPv4 address")
    return endpoints


def _trunk_usage(client, username: str) -> int:
    user = client.get_user_by_username(username)
    traffic = user.get("userTraffic") if isinstance(user, dict) else None
    used = traffic.get("usedTrafficBytes") if isinstance(traffic, dict) else None
    if type(used) is not int or used < 0:
        raise ProbeUnavailable(
            f"Panel did not expose userTraffic.usedTrafficBytes for Trunk service user {username!r}"
        )
    return used


def preflight_probe(state: dict, entry: dict, client, env=None) -> dict:
    """Validate binaries, mode pair, addresses, and receiver before any mutation."""
    environ = _env(env)
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}.get(machine)
    if arch not in PINNED_CLIENT_SHA256:
        raise ProbeUnavailable(f"probe client binaries are not pinned for architecture {machine!r}")
    pins = PINNED_CLIENT_SHA256[arch]
    receiver_host = (environ.get("GOWAVE_PROBE_RECEIVER_HOST") or "").strip()
    expected_raw = (environ.get("GOWAVE_PROBE_EXPECTED_EGRESS") or "").strip()
    if receiver_host and not expected_raw:
        raise ProbeUnavailable(
            "GOWAVE_PROBE_EXPECTED_EGRESS is required when GOWAVE_PROBE_RECEIVER_HOST is set"
        )
    if expected_raw and not receiver_host:
        raise ProbeUnavailable(
            "GOWAVE_PROBE_EXPECTED_EGRESS requires GOWAVE_PROBE_RECEIVER_HOST"
        )
    ca_file = _ca_file_from_env(environ)
    _ssl_context(ca_file)
    xray_bin = _ensure_xray_binary(environ, arch, ca_file)
    mihomo_bin = None
    mihomo_raw = (environ.get("GOWAVE_PROBE_MIHOMO_BIN") or "").strip()
    if mihomo_raw:
        mihomo_path = Path(mihomo_raw)
        _verify_binary(mihomo_path, pins["mihomo"], ["-v"], f"v{PINNED_MIHOMO_VERSION}", "Mihomo")
        mihomo_bin = str(mihomo_path)

    if receiver_host:
        mode = "controlled"
        entry_egress, exit_egress = _expected_egress(expected_raw, entry)
        receiver_ip = _resolve_receiver(receiver_host, entry)
        tcp_port = _int_port(
            environ.get("GOWAVE_PROBE_RECEIVER_TCP_PORT") or DEFAULT_RECEIVER_PORT,
            "GOWAVE_PROBE_RECEIVER_TCP_PORT",
        )
        udp_port = _int_port(
            environ.get("GOWAVE_PROBE_RECEIVER_UDP_PORT") or DEFAULT_RECEIVER_PORT,
            "GOWAVE_PROBE_RECEIVER_UDP_PORT",
        )
        echo_services: list[dict] = []
        udp_endpoints: list[dict] = []
        _receiver_precheck(receiver_host, tcp_port)
    else:
        mode = "automatic"
        entry_egress, exit_egress = _resolve_auto_egress(state, entry, environ)
        receiver_ip = None
        tcp_port = None
        udp_port = None
        echo_services = _resolve_echo_services(environ)
        udp_endpoints = _parse_udp_endpoints(environ)

    username = str(entry.get("probe_username") or "default-user").strip() or "default-user"
    probe_user_id = entry.get("probe_user_id")
    target_user = client.get_user_by_username(username)
    if (
        not isinstance(target_user, dict)
        or target_user.get("status") != "ACTIVE"
        or not target_user.get("shortUuid")
    ):
        raise ProbeUnavailable(
            f"Panel does not expose the active {username} user for the subscription probe"
        )
    if probe_user_id is not None and str(target_user.get("id")) != str(probe_user_id):
        raise ProbeUnavailable("Could not verify the active default-user with the expected Panel ID")
    traffic = target_user.get("userTraffic")
    if not isinstance(traffic, dict) or type(traffic.get("usedTrafficBytes")) is not int:
        raise ProbeUnavailable("Panel user traffic counters are unavailable for probe attribution")
    panel_url = _panel_url(state, environ)
    return {
        "mode": mode,
        "xray_bin": str(xray_bin),
        "mihomo_bin": mihomo_bin,
        "receiver_host": receiver_host or None,
        "receiver_ip": receiver_ip,
        "tcp_port": tcp_port,
        "udp_port": udp_port,
        "entry_egress": entry_egress,
        "exit_egress": exit_egress,
        "expected_egress": exit_egress,
        "ca_file": ca_file,
        "panel_url": panel_url,
        "echo_services": echo_services,
        "udp_endpoints": udp_endpoints,
        "probe_username": username,
    }


def _fetch_subscription(config: dict, short_uuid: str) -> list[dict]:
    url = f"{config['panel_url']}/api/sub/{short_uuid}/v2ray-json"
    context = _ssl_context(config.get("ca_file"))
    request = urllib.request.Request(url, headers={"User-Agent": "v2rayNG/1.9.0"})
    try:
        with urllib.request.urlopen(request, context=context, timeout=DEFAULT_REQUEST_TIMEOUT) as response:
            raw = response.read().decode("utf-8")
    except (OSError, urllib.error.URLError, TimeoutError) as exc:
        raise ProbeUnavailable(f"could not fetch the user subscription: {exc}") from exc
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise ProbeUnavailable("Panel returned a malformed v2ray-json subscription") from exc
    entries = parsed if isinstance(parsed, list) else [parsed]
    return [entry for entry in entries if isinstance(entry, dict)]


def _entry_proxy_outbound(entry: dict) -> tuple[dict | None, str, str, int | None]:
    outbounds = [o for o in (entry.get("outbounds") or []) if isinstance(o, dict)]
    proxy = next((o for o in outbounds if o.get("protocol") not in ("freedom", "blackhole", "dns")), None)
    if proxy is None:
        return None, "", "", None
    protocol = str(proxy.get("protocol") or "")
    settings = proxy.get("settings") if isinstance(proxy.get("settings"), dict) else {}
    if protocol == "vless":
        if "vnext" in settings:
            vnext = settings.get("vnext") or []
            if len(vnext) != 1 or not isinstance(vnext[0], dict):
                return proxy, protocol, "", None
            return proxy, protocol, str(vnext[0].get("address") or ""), vnext[0].get("port")
        return proxy, protocol, str(settings.get("address") or ""), settings.get("port")
    if protocol == "trojan" and "servers" in settings:
        servers = settings.get("servers") or []
        if len(servers) != 1 or not isinstance(servers[0], dict):
            return proxy, protocol, "", None
        return proxy, protocol, str(servers[0].get("address") or ""), servers[0].get("port")
    return proxy, protocol, str(settings.get("address") or ""), settings.get("port")


def _uuid_route_id(raw: str) -> int | None:
    try:
        raw_bytes = uuid.UUID(str(raw)).bytes
    except ValueError:
        return None
    return int.from_bytes(raw_bytes[6:8], "big")


def _select_subscription_entry(entries: list[dict], host: dict, route_id: int) -> dict:
    remark = str(host.get("remark") or "")
    matches = [entry for entry in entries if str(entry.get("remarks") or "") == remark]
    if len(matches) != 1:
        raise ProbeRouteFailure(
            f"Subscription does not hold exactly one record for published Cascade Host {remark!r} (found {len(matches)})"
        )
    selected = matches[0]
    proxy, protocol, address, port = _entry_proxy_outbound(selected)
    if proxy is None:
        raise ProbeRouteFailure(f"Cascade record {remark!r} has no proxy outbound")
    if address != str(host.get("address") or "") or str(port) != str(host.get("port") or ""):
        raise ProbeRouteFailure(f"Cascade record {remark!r} does not target its published Host address/port")
    if protocol == "vless":
        p_settings = proxy.get("settings") if isinstance(proxy.get("settings"), dict) else {}
        if "vnext" in p_settings:
            vnext_list = p_settings.get("vnext") or []
            if len(vnext_list) != 1 or not isinstance(vnext_list[0], dict):
                raise ProbeRouteFailure(f"Cascade record {remark!r} has ambiguous vnext entries")
            users = vnext_list[0].get("users") or []
            raw_id = users[0].get("id") if len(users) == 1 and isinstance(users[0], dict) else ""
        else:
            raw_id = p_settings.get("id") or ""
        if _uuid_route_id(str(raw_id)) != int(route_id):
            raise ProbeRouteFailure(
                f"Cascade record {remark!r} does not carry the Cascade vlessRoute label {route_id}"
            )
    elif protocol not in ("hysteria", "hysteria2"):
        raise ProbeRouteFailure(f"Cascade record {remark!r} uses unexpected protocol {protocol!r}")
    return selected


def _trust_anchor(outbound: dict, ca_file: str | None) -> None:
    if not ca_file:
        return
    stream = outbound.get("streamSettings") if isinstance(outbound.get("streamSettings"), dict) else {}
    if stream.get("security") != "tls":
        return
    pem = Path(ca_file).read_text(encoding="utf-8").strip() + "\n"
    tls = stream.setdefault("tlsSettings", {})
    certs = [c for c in (tls.get("certificates") or []) if isinstance(c, dict)]
    anchor = {"usage": "verify", "certificate": [pem]}
    if anchor not in certs:
        certs.append(anchor)
    tls["certificates"] = certs


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
        probe.bind(("127.0.0.1", 0))
        return int(probe.getsockname()[1])


def _wait_port(port: int, deadline: float, proc: subprocess.Popen, log_path: Path) -> None:
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise ProbeUnavailable(f"Xray client exited before listening: {_tail(log_path)}")
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.5):
                return
        except OSError:
            time.sleep(0.1)
    raise ProbeUnavailable(f"Xray client did not open its local proxy port: {_tail(log_path)}")


def _tail(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8", errors="replace")[-400:].strip()
    except OSError:
        return ""


def _stop(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


class _SocksRouteError(OSError):
    """The local SOCKS proxy refused or broke the tunnel, not the echo service."""


def _socks_connect(socks_port: int, dst_ip: str, dst_port: int, timeout: float) -> socket.socket:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect(("127.0.0.1", socks_port))
        sock.sendall(b"\x05\x01\x00")
        if sock.recv(2) != b"\x05\x00":
            raise _SocksRouteError("SOCKS5 greeting rejected")
        sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(dst_ip) + struct.pack("!H", dst_port))
        reply = sock.recv(10)
        if len(reply) < 4 or reply[1] != 0:
            raise _SocksRouteError(f"SOCKS5 CONNECT refused: {reply!r}")
        return sock
    except Exception:
        sock.close()
        raise


def _http_via_socks(socks_port: int, dst_ip: str, dst_port: int, path: str, timeout: float) -> dict:
    sock = _socks_connect(socks_port, dst_ip, dst_port, timeout)
    try:
        req_id = uuid.uuid4().hex
        http_request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {dst_ip}:{dst_port}\r\n"
            f"X-Request-Id: {req_id}\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        sock.sendall(http_request)
        chunks = []
        while True:
            chunk = sock.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
        raw = b"".join(chunks)
        _, _, body = raw.partition(b"\r\n\r\n")
        if not body:
            raise OSError("empty HTTP response through SOCKS5")
        data = json.loads(body.decode("utf-8"))
        if not isinstance(data, dict):
            raise ValueError("HTTP echo did not return a JSON object")
        return data
    finally:
        sock.close()


def _https_echo_via_socks(
    socks_port: int,
    dst_ip: str,
    dst_port: int,
    hostname: str,
    path: str,
    ca_file: str | None,
    timeout: float,
) -> tuple[int, str]:
    sock = _socks_connect(socks_port, dst_ip, dst_port, timeout)
    tls = None
    try:
        context = _ssl_context(ca_file)
        tls = context.wrap_socket(sock, server_hostname=hostname)
        tls.settimeout(timeout)
        host_header = hostname if dst_port == 443 else f"{hostname}:{dst_port}"
        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {host_header}\r\n"
            "User-Agent: gowave-auto-nginx-probe/1\r\n"
            "Accept: */*\r\n"
            "Connection: close\r\n\r\n"
        ).encode("ascii")
        tls.sendall(request)
        chunks = []
        total = 0
        while total < 65536:
            chunk = tls.recv(4096)
            if not chunk:
                break
            chunks.append(chunk)
            total += len(chunk)
        raw = b"".join(chunks)
    finally:
        if tls is not None:
            try:
                tls.close()
            except OSError:
                pass
        try:
            sock.close()
        except OSError:
            pass
    head, separator, body = raw.partition(b"\r\n\r\n")
    if not separator:
        raise OSError("malformed HTTP response through SOCKS5")
    status_line = head.split(b"\r\n", 1)[0].decode("ascii", "replace")
    parts = status_line.split()
    if len(parts) < 2 or not parts[1].isdigit():
        raise OSError(f"malformed HTTP status line: {status_line!r}")
    return int(parts[1]), _decode_http_body(head, body)


def _decode_chunked(data: bytes) -> bytes:
    out = bytearray()
    position = 0
    while True:
        line_end = data.find(b"\r\n", position)
        if line_end < 0:
            raise OSError("malformed chunked HTTP body through SOCKS5")
        size_text = data[position:line_end].split(b";", 1)[0].strip()
        try:
            size = int(size_text, 16)
        except ValueError as exc:
            raise OSError("malformed chunked HTTP body through SOCKS5") from exc
        position = line_end + 2
        if size == 0:
            break
        if position + size > len(data):
            raise OSError("truncated chunked HTTP body through SOCKS5")
        out.extend(data[position:position + size])
        position += size
        if data[position:position + 2] != b"\r\n":
            raise OSError("malformed chunked HTTP body through SOCKS5")
        position += 2
    return bytes(out)


def _decode_http_body(head: bytes, body: bytes) -> str:
    headers: dict[bytes, bytes] = {}
    for line in head.split(b"\r\n")[1:]:
        name, separator, value = line.partition(b":")
        if separator:
            headers[name.strip().lower()] = value.strip()
    if b"chunked" in headers.get(b"transfer-encoding", b"").lower():
        return _decode_chunked(body).decode("utf-8", errors="replace")
    length_raw = headers.get(b"content-length")
    if length_raw is not None:
        try:
            length = int(length_raw)
        except ValueError:
            length = None
        if length is not None:
            if len(body) < length:
                raise OSError("truncated HTTP response through SOCKS5")
            body = body[:length]
    return body.decode("utf-8", errors="replace")


def _udp_via_socks(socks_port: int, dst_ip: str, dst_port: int, payload: bytes, timeout: float) -> bytes:
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    ctrl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        ctrl.settimeout(timeout)
        ctrl.connect(("127.0.0.1", socks_port))
        ctrl.sendall(b"\x05\x01\x00")
        if ctrl.recv(2) != b"\x05\x00":
            raise OSError("SOCKS5 UDP greeting rejected")
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        header = ctrl.recv(4)
        if len(header) < 4 or header[1] != 0:
            raise OSError(f"SOCKS5 UDP ASSOCIATE refused: {header!r}")
        if header[3] == 1:
            relay_ip = socket.inet_ntoa(ctrl.recv(4))
        elif header[3] == 4:
            ctrl.recv(16)
            relay_ip = "127.0.0.1"
        else:
            length = ctrl.recv(1)[0]
            relay_ip = ctrl.recv(length).decode("ascii")
        relay_port = struct.unpack("!H", ctrl.recv(2))[0]
        if relay_ip in ("0.0.0.0", "::", ""):
            relay_ip = "127.0.0.1"
        udp.settimeout(timeout)
        packet = (
            b"\x00\x00\x00\x01"
            + socket.inet_aton(dst_ip)
            + struct.pack("!H", dst_port)
            + payload
        )
        udp.sendto(packet, (relay_ip, relay_port))
        raw = udp.recvfrom(65535)[0]
        if len(raw) < 10:
            raise OSError("truncated SOCKS5 UDP reply")
        atyp = raw[3]
        offset = 4 + (4 if atyp == 1 else (16 if atyp == 4 else 1 + raw[4])) + 2
        return raw[offset:]
    finally:
        udp.close()
        ctrl.close()


def _build_stun_request(txid: bytes) -> bytes:
    return struct.pack("!HHI", STUN_BINDING_REQUEST, 0, STUN_MAGIC_COOKIE) + txid


def _parse_stun_response(data: bytes, txid: bytes) -> str | None:
    if len(data) < 20:
        return None
    msg_type, length, cookie = struct.unpack("!HHI", data[:8])
    if cookie != STUN_MAGIC_COOKIE or msg_type != STUN_BINDING_SUCCESS:
        return None
    if data[8:20] != txid:
        return None
    offset = 20
    end = min(len(data), 20 + length)
    while offset + 4 <= end:
        attr_type, attr_len = struct.unpack("!HH", data[offset:offset + 4])
        value = data[offset + 4:offset + 4 + attr_len]
        offset += 4 + attr_len + ((4 - attr_len % 4) % 4)
        if attr_type == STUN_ATTR_XOR_MAPPED_ADDRESS and len(value) >= 8:
            if value[1] != 0x01:
                return None
            xip = struct.unpack("!I", value[4:8])[0]
            return str(ipaddress.IPv4Address(xip ^ STUN_MAGIC_COOKIE))
    return None


def _stun_via_socks(socks_port: int, dst_ip: str, dst_port: int, timeout: float) -> str | None:
    txid = os.urandom(12)
    payload = _build_stun_request(txid)
    raw = _udp_via_socks(socks_port, dst_ip, dst_port, payload, timeout)
    return _parse_stun_response(raw, txid)


def _stun_direct_reachable(dst_ip: str, dst_port: int, timeout: float) -> bool:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(timeout)
        txid = os.urandom(12)
        sock.sendto(_build_stun_request(txid), (dst_ip, dst_port))
        data, _ = sock.recvfrom(2048)
        return _parse_stun_response(data, txid) is not None
    except OSError:
        return False
    finally:
        sock.close()


def _auto_stun_check(
    socks_port: int,
    endpoints: list[dict],
    expected_egress: str,
    side: str,
    timeout: float,
    deadline: float | None = None,
) -> dict:
    any_infrastructure = False
    last_error = ""
    effective_deadline = time.monotonic() + timeout
    if deadline is not None:
        effective_deadline = min(effective_deadline, deadline)
    budget_exhausted = False
    endpoints_list = list(endpoints or [])
    for idx, endpoint in enumerate(endpoints_list):
        ip = str(endpoint.get("ip") or "")
        port = int(endpoint.get("port") or 443)
        if not ip:
            continue
        remaining = effective_deadline - time.monotonic()
        if remaining <= 0:
            budget_exhausted = True
            break
        # Split the remaining budget so one slow STUN endpoint cannot starve
        # subsequent endpoints or the direct reachability probe.
        slot = remaining / (len(endpoints_list) - idx)
        direct_reserve = min(2.0, slot / 4)
        try:
            mapped = _stun_via_socks(socks_port, ip, port, slot - direct_reserve)
        except OSError as exc:
            mapped = None
            last_error = str(exc)
        if mapped:
            if mapped == expected_egress:
                return {"ok": True, "source_ip": mapped, "endpoint": f"{endpoint.get('host')}:{port}"}
            return {
                "ok": False,
                "delivered": True,
                "retryable": True,
                "error": f"observed {side} UDP egress {mapped!r} does not match expected {expected_egress!r}",
                "source_ip": mapped,
            }
        direct_remaining = effective_deadline - time.monotonic()
        if direct_remaining <= 0:
            budget_exhausted = True
            break
        if _stun_direct_reachable(ip, port, min(direct_reserve, direct_remaining)):
            any_infrastructure = True
    if not any_infrastructure:
        if budget_exhausted or effective_deadline <= time.monotonic():
            raise ProbeUnavailable("probe budget exhausted while checking UDP/443 STUN endpoints")
        raise ProbeUnavailable(
            "no UDP/443 STUN probe endpoint is reachable as infrastructure"
            + (f" ({last_error})" if last_error else "")
        )
    return {
        "ok": False,
        "delivered": False,
        "retryable": True,
        "error": (
            f"HY2 record delivered a TCP response but no marked UDP/443 payload "
            f"from the {side} egress"
        ),
    }


def _auto_probe_attempt(
    config: dict,
    socks_port: int,
    target: dict,
    udp_marker: str | None,
    expected_egress: str,
    side: str,
    timeout: float,
    deadline: float,
) -> dict:
    remaining = min(timeout, max(0.5, deadline - time.monotonic()))
    try:
        status, body = _https_echo_via_socks(
            socks_port,
            str(target["ip"]),
            int(target.get("port") or 443),
            str(target["host"]),
            str(target.get("path") or "/"),
            config.get("ca_file"),
            remaining,
        )
    except _SocksRouteError as exc:
        return {
            "ok": False,
            "delivered": False,
            "retryable": True,
            "route_failure": True,
            "error": str(exc) or "SOCKS5 route failed",
        }
    except (OSError, ValueError, ssl.SSLError, TimeoutError) as exc:
        return {
            "ok": False,
            "delivered": False,
            "retryable": True,
            "service_unavailable": True,
            "transport_error": True,
            "error": str(exc) or "echo service transport failed",
        }
    if status != 200:
        return {
            "ok": False,
            "delivered": True,
            "retryable": True,
            "service_unavailable": True,
            "error": f"IP echo service answered HTTP {status}",
        }
    observed = _egress.parse_echo_body(body)
    if not observed:
        return {
            "ok": False,
            "delivered": True,
            "retryable": True,
            "service_unavailable": True,
            "error": "IP echo service returned no IPv4 address",
        }
    if observed != expected_egress:
        return {
            "ok": False,
            "delivered": True,
            "retryable": True,
            "error": f"observed {side} egress {observed!r} does not match expected {expected_egress!r}",
            "source_ip": observed,
        }
    if udp_marker is not None:
        udp_remaining = max(0.5, deadline - time.monotonic())
        udp_result = _auto_stun_check(
            socks_port,
            list(config.get("udp_endpoints") or []),
            expected_egress,
            side,
            min(udp_remaining, max(timeout, 12.0)),
            deadline=deadline,
        )
        if not udp_result.get("ok"):
            return {
                "ok": False,
                "delivered": True,
                "retryable": True,
                "error": udp_result.get("error") or "HY2 UDP/443 probe failed",
                "source_ip": observed,
                "udp": udp_result,
            }
        return {"ok": True, "delivered": True, "source_ip": observed, "udp": udp_result}
    return {"ok": True, "delivered": True, "source_ip": observed, "udp": None}


def _run_xray_probe(
    config: dict,
    selected_entry: dict,
    *,
    path: str,
    udp_marker: str | None,
    expected_egress: str,
    side: str,
    timeout: float,
    deadline: float,
    target: dict | None = None,
) -> tuple[bool, dict]:
    """Return (client_started, result). result has ok/delivered/error/source_ip/udp."""
    selected = copy.deepcopy(selected_entry)
    proxy, _, _, _ = _entry_proxy_outbound(selected)
    if proxy is None:
        return False, {"ok": False, "delivered": False, "error": "selected record has no proxy outbound"}
    _trust_anchor(proxy, config.get("ca_file"))
    socks_port = _free_port()
    selected["inbounds"] = [{
        "tag": "socks-in",
        "listen": "127.0.0.1",
        "port": socks_port,
        "protocol": "socks",
        "settings": {"auth": "noauth", "udp": True},
    }]
    selected["outbounds"] = [proxy]
    selected["routing"] = {
        "domainStrategy": "AsIs",
        "rules": [{"type": "field", "inboundTag": ["socks-in"], "outboundTag": proxy.get("tag", "proxy")}],
    }
    workdir = Path(tempfile.mkdtemp(prefix="gowave-cascade-probe-"))
    workdir.chmod(0o700)
    try:
        cfg_path = workdir / "xray.json"
        log_path = workdir / "xray.log"
        cfg_path.write_text(json.dumps(selected, indent=2), encoding="utf-8")
        os.chmod(cfg_path, 0o600)
        env = dict(os.environ)
        try:
            with log_path.open("w", encoding="utf-8") as log_handle:
                proc = subprocess.Popen(
                    [config["xray_bin"], "run", "-c", str(cfg_path)],
                    stdout=log_handle,
                    stderr=subprocess.STDOUT,
                    env=env,
                )
        except OSError as exc:
            raise ProbeUnavailable(f"could not start pinned Xray client: {exc}") from exc
        try:
            start_deadline = min(deadline, time.monotonic() + timeout)
            _wait_port(socks_port, start_deadline, proc, log_path)
            if target is not None and target.get("kind") == "echo":
                return True, _auto_probe_attempt(
                    config, socks_port, target, udp_marker, expected_egress, side, timeout, deadline
                )
            last_error = ""
            for attempt in range(2):
                remaining = min(timeout, max(0.5, deadline - time.monotonic()))
                try:
                    http_data = _http_via_socks(
                        socks_port, config["receiver_ip"], config["tcp_port"], path, min(remaining, timeout)
                    )
                    source_ip = str(http_data.get("source_ip") or "")
                    if str(http_data.get("path") or "") != path:
                        return True, {
                            "ok": False,
                            "delivered": True,
                            "retryable": False,
                            "error": "controlled receiver returned a different marker path",
                            "source_ip": source_ip,
                        }
                    if source_ip != expected_egress:
                        return True, {
                            "ok": False,
                            "delivered": True,
                            "retryable": True,
                            "error": f"observed {side} egress {source_ip!r} does not match expected {expected_egress!r}",
                            "source_ip": source_ip,
                        }
                    udp_data = None
                    if udp_marker is not None:
                        marker = udp_marker.encode("utf-8")
                        raw_reply = _udp_via_socks(
                            socks_port, config["receiver_ip"], config["udp_port"], marker, min(remaining, timeout)
                        )
                        udp_data = json.loads(raw_reply.decode("utf-8"))
                        if not isinstance(udp_data, dict) or udp_data.get("marker") != udp_marker:
                            return True, {
                                "ok": False,
                                "delivered": True,
                                "retryable": False,
                                "error": "controlled UDP receiver did not echo the exact marker",
                                "source_ip": source_ip,
                                "udp": udp_data,
                            }
                        udp_source = str(udp_data.get("source_ip") or "")
                        if udp_source != expected_egress:
                            return True, {
                                "ok": False,
                                "delivered": True,
                                "retryable": True,
                                "error": f"observed {side} UDP egress {udp_source!r} does not match expected {expected_egress!r}",
                                "source_ip": source_ip,
                                "udp": udp_data,
                            }
                    return True, {"ok": True, "delivered": True, "source_ip": source_ip, "udp": udp_data}
                except (OSError, ValueError, json.JSONDecodeError) as exc:
                    last_error = str(exc)
                    if attempt == 0:
                        time.sleep(min(0.2, max(0.0, deadline - time.monotonic())))
            return True, {"ok": False, "delivered": False, "retryable": True, "error": last_error or "route probe failed"}
        finally:
            _stop(proc)
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def _tamper_vless_route(selected: dict, route_id: int) -> dict:
    tampered = copy.deepcopy(selected)
    target_bytes = int(route_id).to_bytes(2, "big")
    for outbound in tampered.get("outbounds") or []:
        if not isinstance(outbound, dict) or outbound.get("protocol") != "vless":
            continue
        settings = outbound.get("settings")
        if not isinstance(settings, dict):
            continue
        holder = None
        if "vnext" in settings and "id" in settings:
            raise ProbeRouteFailure("Cascade record mixes legacy 'vnext' and flat 'id' for negative label check")
        if "vnext" in settings:
            vnext = settings.get("vnext") or []
            if len(vnext) != 1 or not isinstance(vnext[0], dict):
                raise ProbeRouteFailure("Cascade record has ambiguous VLESS vnext entries for negative label check")
            users = vnext[0].get("users") or []
            if len(users) != 1 or not isinstance(users[0], dict) or not users[0].get("id"):
                raise ProbeRouteFailure("Cascade record has missing or ambiguous VLESS user id for negative label check")
            holder = users[0]
        elif settings.get("id"):
            holder = settings
        if holder is None:
            continue
        orig_bytes = uuid.UUID(str(holder["id"])).bytes
        raw = bytearray(orig_bytes)
        raw[6:8] = target_bytes
        new_bytes = bytes(raw)
        if new_bytes[6:8] != target_bytes or new_bytes[6:8] == orig_bytes[6:8]:
            raise ProbeRouteFailure("Negative route-label rewrite did not change UUID bytes 6..7")
        if new_bytes[:6] != orig_bytes[:6] or new_bytes[8:] != orig_bytes[8:]:
            raise ProbeRouteFailure("Negative route-label rewrite modified unexpected UUID bytes")
        holder["id"] = str(uuid.UUID(bytes=new_bytes))
        return tampered
    raise ProbeRouteFailure("Cascade record has no VLESS UUID to build the negative label check")


def _free_unknown_label(state: dict, entry: dict) -> int:
    entry_uuid = entry["entry_node"]["uuid"]
    used = {int(c["vless_route_id"]) for c in (state.get("cascades") or {}).values()}
    retired = (state.get("cascadeRetiredRoutes") or {}).get(entry_uuid) or []
    used.update(int(x) for x in retired if isinstance(x, int))
    for candidate in range(1001, 16384):
        if candidate != int(entry["vless_route_id"]) and candidate not in used:
            return candidate
    for candidate in range(20480, 65535):
        if candidate not in used:
            return candidate
    raise ProbeUnavailable("no free vlessRouteId is available for the negative probe")


def _probe_with_readiness(
    config: dict,
    selected: dict,
    *,
    path: str,
    udp_marker: str | None,
    expected_egress: str,
    side: str,
    readiness_deadline: float,
    deadline: float,
    remark: str,
) -> dict:
    while True:
        started, result = _run_xray_probe(
            config,
            selected,
            path=path,
            udp_marker=udp_marker,
            expected_egress=expected_egress,
            side=side,
            timeout=DEFAULT_REQUEST_TIMEOUT,
            deadline=deadline,
        )
        if not started:
            raise ProbeUnavailable(f"client engine did not start for {remark!r}: {result.get('error')}")
        if result.get("ok"):
            return result
        if result.get("retryable") and time.monotonic() < readiness_deadline:
            time.sleep(min(2.0, max(0.05, readiness_deadline - time.monotonic())))
            continue
        raise ProbeRouteFailure(f"Cascade record {remark!r} failed: {result.get('error')}")


def _probe_auto_with_readiness(
    config: dict,
    selected: dict,
    *,
    udp_marker: str | None,
    expected_egress: str,
    side: str,
    readiness_deadline: float,
    deadline: float,
    remark: str,
    services: list[dict],
    pinned: dict,
) -> dict:
    last_service_error = ""
    last_route_error = ""
    while True:
        candidates: list[dict] = []
        if pinned.get("service") is not None:
            candidates.append(pinned["service"])
        for service in services:
            if service is not pinned.get("service"):
                candidates.append(service)
        saw_mismatch = False
        for service in candidates:
            if time.monotonic() >= deadline:
                raise ProbeUnavailable(f"probe budget exhausted while checking {remark!r}")
            started, result = _run_xray_probe(
                config,
                selected,
                path=str(service.get("path") or "/"),
                udp_marker=udp_marker,
                expected_egress=expected_egress,
                side=side,
                timeout=DEFAULT_REQUEST_TIMEOUT,
                deadline=deadline,
                target={"kind": "echo", **service},
            )
            if not started:
                raise ProbeUnavailable(
                    f"client engine did not start for {remark!r}: {result.get('error')}"
                )
            if result.get("ok"):
                pinned["service"] = service
                return result
            if result.get("service_unavailable"):
                last_service_error = str(result.get("error") or "")
                if service is pinned.get("service"):
                    pinned["service"] = None
                continue
            if result.get("source_ip"):
                pinned["service"] = service
                last_route_error = str(result.get("error") or "")
                saw_mismatch = True
                break
            last_route_error = str(result.get("error") or "")
            saw_mismatch = True
            break
        if saw_mismatch:
            if time.monotonic() < readiness_deadline:
                time.sleep(min(2.0, max(0.05, readiness_deadline - time.monotonic())))
                continue
            raise ProbeRouteFailure(f"Cascade record {remark!r} failed: {last_route_error}")
        if time.monotonic() >= readiness_deadline:
            raise ProbeUnavailable(
                f"no IP echo service answered for {remark!r}: {last_service_error or 'no response'}"
            )
        time.sleep(min(2.0, max(0.05, readiness_deadline - time.monotonic())))


def run_probe(client, state: dict, entry: dict, config: dict, *, env=None) -> dict:
    """Run positive, negative and direct checks with trunk-counter attribution."""
    environ = _env(env)
    deadline = time.monotonic() + DEFAULT_OVERALL_BUDGET
    client.wait_for_user_resync_window((entry["entry_node"]["uuid"], entry["exit_node"]["uuid"]))
    readiness_deadline = min(deadline, time.monotonic() + DEFAULT_READY_WAIT)
    username = str(config.get("probe_username") or "default-user")
    target_user = client.get_user_by_username(username)
    if not isinstance(target_user, dict) or not target_user.get("shortUuid"):
        raise ProbeUnavailable(f"active {username} user is missing from Panel")
    entries = _fetch_subscription(config, str(target_user["shortUuid"]))
    hosts = client.list_hosts()
    host_by_uuid = {str(host.get("uuid")): host for host in hosts if isinstance(host, dict) and host.get("uuid")}
    managed_hosts = []
    for host_uuid in entry.get("managed_host_uuids") or []:
        host = host_by_uuid.get(str(host_uuid))
        if host is None:
            raise ProbeRouteFailure(f"managed Cascade Host {host_uuid!r} is absent from Panel")
        managed_hosts.append(host)
    if not managed_hosts:
        raise ProbeRouteFailure("Cascade has no published Host records to probe")

    exit_egress = str(config.get("exit_egress") or config.get("expected_egress") or "")
    entry_egress = str(config.get("entry_egress") or "")

    def side_expected(side: str) -> str:
        address = entry_egress if side == "entry" else exit_egress
        if not address:
            raise ProbeUnavailable(
                f"expected egress address for the Cascade {side} node is not configured"
            )
        return address

    mode = str(config.get("mode") or "controlled")
    services = list(config.get("echo_services") or [])
    pinned = {"service": None}

    def probe_record(
        selected: dict,
        *,
        udp_marker: str | None,
        expected: str,
        side: str,
        remark: str,
        path: str,
    ) -> dict:
        if mode == "automatic":
            if not services:
                raise ProbeUnavailable("no IP echo service is configured for the automatic probe")
            return _probe_auto_with_readiness(
                config,
                selected,
                udp_marker=udp_marker,
                expected_egress=expected,
                side=side,
                readiness_deadline=readiness_deadline,
                deadline=deadline,
                remark=remark,
                services=services,
                pinned=pinned,
            )
        return _probe_with_readiness(
            config,
            selected,
            path=path,
            udp_marker=udp_marker,
            expected_egress=expected,
            side=side,
            readiness_deadline=readiness_deadline,
            deadline=deadline,
            remark=remark,
        )

    trunk_name = str(entry["trunk"]["service_user_name"])
    usage_before = _trunk_usage(client, trunk_name)
    results = []
    transport_entries: list[tuple[dict, dict]] = []
    for host in managed_hosts:
        selected = _select_subscription_entry(entries, host, int(entry["vless_route_id"]))
        transport_entries.append((host, selected))
        remark = str(host.get("remark") or "")
        is_hy2 = "HYSTERIA2" in remark
        marker = f"gowave-probe-{uuid.uuid4().hex}"
        path = f"/gowave-probe/{marker}"
        result = probe_record(
            selected,
            udp_marker=marker if is_hy2 else None,
            expected=side_expected("exit"),
            side="exit",
            remark=remark,
            path=path,
        )
        if is_hy2 and not (result.get("udp") or {}).get("ok"):
            raise ProbeRouteFailure(f"HY2 record {remark!r} delivered no marked UDP payload")
        results.append({"remark": remark, "source_ip": result.get("source_ip"), "udp": bool(result.get("udp"))})

    retry_candidates = [
        (host, selected)
        for host, selected in transport_entries
        if "HYSTERIA2" not in str(host.get("remark") or "")
    ] or list(transport_entries)
    retry_index = 0
    last_retry = 0.0
    retry_error = ""
    usage_after = _trunk_usage(client, trunk_name)
    while usage_after <= usage_before and time.monotonic() < deadline:
        now = time.monotonic()
        if retry_candidates and now - last_retry >= 4.0:
            host, selected = retry_candidates[retry_index % len(retry_candidates)]
            retry_index += 1
            last_retry = now
            try:
                retry_result = probe_record(
                    selected,
                    udp_marker=None,
                    expected=side_expected("exit"),
                    side="exit",
                    remark=str(host.get("remark") or ""),
                    path=f"/gowave-probe-trunk-{uuid.uuid4().hex}",
                )
                if not retry_result.get("ok"):
                    retry_error = str(retry_result.get("error") or "re-probe failed")
            except ProbeRouteFailure as exc:
                retry_error = str(exc)
        time.sleep(min(2.0, max(0.1, deadline - time.monotonic())))
        usage_after = _trunk_usage(client, trunk_name)
    if usage_after <= usage_before:
        raise ProbeUnavailable(
            "Panel Trunk service user traffic did not increase, so the selected trunk outbound is not proven"
            + (f" (last re-probe: {retry_error})" if retry_error else "")
        )

    direct_results = []
    direct_refs = entry.get("direct_host_refs") if isinstance(entry.get("direct_host_refs"), dict) else {}
    for side, flag in (("entry", "direct_entry"), ("exit", "direct_exit")):
        refs = [str(host_uuid) for host_uuid in (direct_refs.get(side) or []) if host_uuid]
        if entry.get(flag) is True and not refs:
            raise ProbeRouteFailure(
                f"Cascade {side} side has no direct Host records to probe"
            )
        if not refs:
            continue
        expected = side_expected(side)
        for host_uuid in refs:
            host = host_by_uuid.get(host_uuid)
            if host is None:
                raise ProbeRouteFailure(f"direct Host {host_uuid!r} is absent from Panel")
            remark = str(host.get("remark") or "")
            matches = [item for item in entries if str(item.get("remarks") or "") == remark]
            if len(matches) != 1:
                raise ProbeRouteFailure(
                    f"user subscription does not expose direct {side} record {remark!r} exactly once"
                )
            marker = f"gowave-probe-direct-{uuid.uuid4().hex}"
            path = f"/gowave-probe/{marker}"
            result = probe_record(
                matches[0],
                udp_marker=marker if "HYSTERIA2" in remark else None,
                expected=expected,
                side=side,
                remark=f"direct {side} record {remark!r}",
                path=path,
            )
            direct_results.append({"side": side, "remark": remark, "source_ip": result.get("source_ip")})

    vless_negative = next(
        (selected for host, selected in transport_entries if any(
            isinstance(outbound, dict) and outbound.get("protocol") == "vless"
            for outbound in (selected.get("outbounds") or [])
        )),
        None,
    )
    label_kind = "unknown"
    negative_label = _free_unknown_label(state, entry)
    target_groups = {
        str(group.get("uuid"))
        for group in (target_user.get("activeInternalSquads") or [])
        if isinstance(group, dict) and group.get("uuid")
    }
    other_labels = [
        int(cdata["vless_route_id"])
        for cid, cdata in (state.get("cascades") or {}).items()
        if str(cid) != str(entry["id"])
        and cdata.get("entry_node", {}).get("uuid") == entry["entry_node"]["uuid"]
        and int(cdata.get("vless_route_id", 0)) != int(entry["vless_route_id"])
        and str(cdata.get("client_squad_uuid")) not in target_groups
    ]
    if other_labels and entry.get("access_mode") != "shared":
        negative_label = other_labels[0]
        label_kind = "foreign"
    negative_result = None
    if vless_negative is not None:
        tampered = _tamper_vless_route(vless_negative, negative_label)
        if mode == "automatic":
            if not services:
                raise ProbeUnavailable("no IP echo service is configured for the negative probe")
            last_negative_error = ""
            while negative_result is None:
                transport_candidates: list[dict] = []
                for service in services:
                    if time.monotonic() >= deadline:
                        raise ProbeUnavailable(
                            f"probe budget exhausted while checking the {label_kind} negative label"
                        )
                    started, result = _run_xray_probe(
                        config,
                        tampered,
                        path=str(service.get("path") or "/"),
                        udp_marker=None,
                        expected_egress=side_expected("exit"),
                        side="exit",
                        timeout=DEFAULT_REQUEST_TIMEOUT,
                        deadline=deadline,
                        target={"kind": "echo", **service},
                    )
                    if not started:
                        raise ProbeUnavailable(
                            f"client engine did not start for the {label_kind} label negative: "
                            f"{result.get('error')}"
                        )
                    if result.get("ok") or result.get("delivered"):
                        source = result.get("source_ip") or "an unknown source"
                        raise ProbeRouteFailure(
                            f"Cascade accepted a {label_kind} route label {negative_label} without "
                            f"entitlement (response delivered from {source})"
                        )
                    if result.get("service_unavailable"):
                        last_negative_error = str(result.get("error") or "")
                        if result.get("transport_error"):
                            transport_candidates.append(service)
                        continue
                    if not result.get("route_failure"):
                        last_negative_error = str(
                            result.get("error") or "negative probe result was incomplete"
                        )
                        continue
                    negative_result = {"kind": label_kind, "label": negative_label, "delivered": False}
                    break
                if negative_result is None and transport_candidates:
                    service = transport_candidates[0]
                    if time.monotonic() >= deadline:
                        raise ProbeUnavailable(
                            f"probe budget exhausted while checking the {label_kind} negative label"
                        )
                    control_started, control = _run_xray_probe(
                        config,
                        vless_negative,
                        path=str(service.get("path") or "/"),
                        udp_marker=None,
                        expected_egress=side_expected("exit"),
                        side="exit",
                        timeout=DEFAULT_REQUEST_TIMEOUT,
                        deadline=deadline,
                        target={"kind": "echo", **service},
                    )
                    if not control_started:
                        raise ProbeUnavailable(
                            f"client engine did not start for the {label_kind} label negative control: "
                            f"{control.get('error')}"
                        )
                    if control.get("ok") or control.get("delivered"):
                        negative_result = {
                            "kind": label_kind,
                            "label": negative_label,
                            "delivered": False,
                        }
                        break
                    last_negative_error = str(
                        control.get("error") or last_negative_error or "negative control unavailable"
                    )
                if negative_result is not None:
                    break
                if time.monotonic() >= readiness_deadline:
                    raise ProbeUnavailable(
                        "no IP echo service answered for the negative label probe"
                        + (f": {last_negative_error}" if last_negative_error else "")
                    )
                time.sleep(min(2.0, max(0.05, readiness_deadline - time.monotonic())))
        else:
            marker = f"gowave-probe-negative-{uuid.uuid4().hex}"
            started, result = _run_xray_probe(
                config,
                tampered,
                path=f"/gowave-probe/{marker}",
                udp_marker=None,
                expected_egress=side_expected("exit"),
                side="exit",
                timeout=DEFAULT_REQUEST_TIMEOUT,
                deadline=deadline,
            )
            if not started:
                raise ProbeUnavailable(f"client engine did not start for the {label_kind} label negative")
            if result.get("ok") or result.get("delivered"):
                source = result.get("source_ip") or "an unknown source"
                raise ProbeRouteFailure(
                    f"Cascade accepted a {label_kind} route label {negative_label} without entitlement "
                    f"(response delivered from {source})"
                )
            negative_result = {"kind": label_kind, "label": negative_label, "delivered": False}

    return {
        "transports": results,
        "direct": direct_results,
        "negative": negative_result,
        "trunk_usage_before": usage_before,
        "trunk_usage_after": usage_after,
    }
