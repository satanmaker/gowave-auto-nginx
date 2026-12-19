#!/usr/bin/env python3
"""Mandatory production probe for a freshly installed Cascade's default user."""
from __future__ import annotations

import copy
import hashlib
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
import urllib.request
import uuid
from pathlib import Path

PINNED_XRAY_VERSION = "26.11.9"
PINNED_MIHOMO_VERSION = "1.19.34"
PINNED_CLIENT_SHA256 = {
    "x86_64": {
        "xray": "e87bce586acdb9136aa5b1f1d9c8db9f1ea1d145b6d86368c7f6f662f9f6a66d",
        "mihomo": "0a68807c7c93963bb66d07717fe0f3ac3945b422b525f8a1e19438d278d7ae11",
    },
    "aarch64": {
        "xray": "c2d1e66a130556d32089adcf38202fcb6f9027e41fb456cc2cda9a5fabdc093a",
        "mihomo": "022da41e03ce70641a2f50c485b4f69ade8f1c7aeeece2cf1ec45c614a029441",
    },
}
DEFAULT_CLIENT_DIR = "/opt/gowave-auto-nginx-probe"
DEFAULT_REQUEST_TIMEOUT = 5.0
DEFAULT_OVERALL_BUDGET = 180.0
DEFAULT_READY_WAIT = 45.0
DEFAULT_RECEIVER_PORT = 443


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


def _receiver_precheck(host: str, port: int) -> None:
    try:
        with socket.create_connection((host, port), timeout=DEFAULT_REQUEST_TIMEOUT):
            return
    except OSError as exc:
        raise ProbeUnavailable(f"controlled receiver is not reachable at {host}:{port}: {exc}") from exc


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
    """Validate binaries, receiver, attribution API and addresses before any mutation."""
    environ = _env(env)
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}.get(machine)
    if arch not in PINNED_CLIENT_SHA256:
        raise ProbeUnavailable(f"probe client binaries are not pinned for architecture {machine!r}")
    pins = PINNED_CLIENT_SHA256[arch]
    xray_bin = Path((environ.get("GOWAVE_PROBE_XRAY_BIN") or "").strip() or f"{DEFAULT_CLIENT_DIR}/xray")
    mihomo_bin = Path((environ.get("GOWAVE_PROBE_MIHOMO_BIN") or "").strip() or f"{DEFAULT_CLIENT_DIR}/mihomo")
    _verify_binary(xray_bin, pins["xray"], ["version"], f"Xray {PINNED_XRAY_VERSION}", "Xray")
    _verify_binary(mihomo_bin, pins["mihomo"], ["-v"], f"v{PINNED_MIHOMO_VERSION}", "Mihomo")
    receiver_host = (environ.get("GOWAVE_PROBE_RECEIVER_HOST") or "").strip()
    if not receiver_host:
        raise ProbeUnavailable("GOWAVE_PROBE_RECEIVER_HOST is not configured")
    try:
        receiver_ip = socket.gethostbyname(receiver_host)
    except OSError as exc:
        raise ProbeUnavailable(f"controlled receiver host does not resolve: {receiver_host}") from exc
    if receiver_ip.startswith("127.") or receiver_ip in {"0.0.0.0", "::1", "::"}:
        raise ProbeUnavailable("controlled receiver must not be a loopback address")
    exit_dial = str((entry.get("trunk") or {}).get("exit_dial_address") or "").strip()
    if exit_dial and receiver_host in {exit_dial}:
        raise ProbeUnavailable("controlled receiver cannot be the Cascade exit dial address")
    tcp_port = _int_port(
        environ.get("GOWAVE_PROBE_RECEIVER_TCP_PORT") or DEFAULT_RECEIVER_PORT,
        "GOWAVE_PROBE_RECEIVER_TCP_PORT",
    )
    udp_port = _int_port(
        environ.get("GOWAVE_PROBE_RECEIVER_UDP_PORT") or DEFAULT_RECEIVER_PORT,
        "GOWAVE_PROBE_RECEIVER_UDP_PORT",
    )
    entry_egress, exit_egress = _expected_egress(environ.get("GOWAVE_PROBE_EXPECTED_EGRESS") or "", entry)
    ca_file = (environ.get("GOWAVE_PROBE_CA_FILE") or "").strip() or None
    if ca_file and not Path(ca_file).is_file():
        raise ProbeUnavailable(f"GOWAVE_PROBE_CA_FILE does not exist: {ca_file}")
    panel_url = _panel_url(state, environ)
    default_user = client.get_user_by_username("default-user")
    if not isinstance(default_user, dict) or default_user.get("status") != "ACTIVE" or not default_user.get("shortUuid"):
        raise ProbeUnavailable("Panel does not expose the active default-user for the subscription probe")
    traffic = default_user.get("userTraffic")
    if not isinstance(traffic, dict) or type(traffic.get("usedTrafficBytes")) is not int:
        raise ProbeUnavailable("Panel user traffic counters are unavailable for probe attribution")
    _receiver_precheck(receiver_host, tcp_port)
    return {
        "xray_bin": str(xray_bin),
        "mihomo_bin": str(mihomo_bin),
        "receiver_host": receiver_host,
        "receiver_ip": receiver_ip,
        "tcp_port": tcp_port,
        "udp_port": udp_port,
        "entry_egress": entry_egress,
        "exit_egress": exit_egress,
        "expected_egress": exit_egress,
        "ca_file": ca_file,
        "panel_url": panel_url,
    }


def _fetch_subscription(config: dict, short_uuid: str) -> list[dict]:
    url = f"{config['panel_url']}/api/sub/{short_uuid}/v2ray-json"
    context = ssl.create_default_context(cafile=config["ca_file"]) if config.get("ca_file") else ssl.create_default_context()
    request = urllib.request.Request(url, headers={"User-Agent": "v2rayNG/1.9.0"})
    try:
        with urllib.request.urlopen(request, context=context, timeout=DEFAULT_REQUEST_TIMEOUT) as response:
            raw = response.read().decode("utf-8")
    except (OSError, urllib.error.URLError, TimeoutError) as exc:
        raise ProbeUnavailable(f"could not fetch the default-user subscription: {exc}") from exc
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
        vnext = settings.get("vnext") or []
        if not vnext or not isinstance(vnext[0], dict):
            return proxy, protocol, "", None
        return proxy, protocol, str(vnext[0].get("address") or ""), vnext[0].get("port")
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
        vnext = ((proxy.get("settings") or {}).get("vnext") or [{}])[0]
        users = (vnext.get("users") or []) if isinstance(vnext, dict) else []
        raw_id = users[0].get("id") if users and isinstance(users[0], dict) else ""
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


def _http_via_socks(socks_port: int, dst_ip: str, dst_port: int, path: str, timeout: float) -> dict:
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect(("127.0.0.1", socks_port))
        sock.sendall(b"\x05\x01\x00")
        if sock.recv(2) != b"\x05\x00":
            raise OSError("SOCKS5 greeting rejected")
        sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(dst_ip) + struct.pack("!H", dst_port))
        reply = sock.recv(10)
        if len(reply) < 4 or reply[1] != 0:
            raise OSError(f"SOCKS5 CONNECT refused: {reply!r}")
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
    selected["outbounds"] = [proxy, {"tag": "DIRECT", "protocol": "freedom"}]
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
        if config.get("ca_file"):
            env["SSL_CERT_FILE"] = config["ca_file"]
        try:
            proc = subprocess.Popen(
                [config["xray_bin"], "run", "-c", str(cfg_path)],
                stdout=log_path.open("w", encoding="utf-8"),
                stderr=subprocess.STDOUT,
                env=env,
            )
        except OSError as exc:
            raise ProbeUnavailable(f"could not start pinned Xray client: {exc}") from exc
        try:
            start_deadline = min(deadline, time.monotonic() + timeout)
            _wait_port(socks_port, start_deadline, proc, log_path)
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
    for outbound in tampered.get("outbounds") or []:
        if not isinstance(outbound, dict) or outbound.get("protocol") != "vless":
            continue
        vnext = (outbound.get("settings") or {}).get("vnext") or []
        if not vnext or not isinstance(vnext[0], dict):
            continue
        users = vnext[0].get("users") or []
        if not users or not isinstance(users[0], dict):
            continue
        raw = bytearray(uuid.UUID(str(users[0]["id"])).bytes)
        raw[6:8] = int(route_id).to_bytes(2, "big")
        users[0]["id"] = str(uuid.UUID(bytes=bytes(raw)))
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


def run_probe(client, state: dict, entry: dict, config: dict, *, env=None) -> dict:
    """Run positive, negative and direct checks with trunk-counter attribution."""
    environ = _env(env)
    deadline = time.monotonic() + DEFAULT_OVERALL_BUDGET
    readiness_deadline = min(deadline, time.monotonic() + DEFAULT_READY_WAIT)
    default_user = client.get_user_by_username("default-user")
    if not isinstance(default_user, dict) or not default_user.get("shortUuid"):
        raise ProbeUnavailable("active default-user is missing from Panel")
    entries = _fetch_subscription(config, str(default_user["shortUuid"]))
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
        result = _probe_with_readiness(
            config,
            selected,
            path=path,
            udp_marker=marker if is_hy2 else None,
            expected_egress=side_expected("exit"),
            side="exit",
            readiness_deadline=readiness_deadline,
            deadline=deadline,
            remark=remark,
        )
        if is_hy2 and not (result.get("udp") or {}).get("ok"):
            raise ProbeRouteFailure(f"HY2 record {remark!r} delivered no marked UDP payload")
        results.append({"remark": remark, "source_ip": result.get("source_ip"), "udp": bool(result.get("udp"))})

    usage_after = _trunk_usage(client, trunk_name)
    while usage_after <= usage_before and time.monotonic() < deadline:
        time.sleep(min(2.0, max(0.1, deadline - time.monotonic())))
        usage_after = _trunk_usage(client, trunk_name)
    if usage_after <= usage_before:
        raise ProbeUnavailable(
            "Panel Trunk service user traffic did not increase, so the selected trunk outbound is not proven"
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
                    f"default-user subscription does not expose direct {side} record {remark!r} exactly once"
                )
            marker = f"gowave-probe-direct-{uuid.uuid4().hex}"
            path = f"/gowave-probe/{marker}"
            result = _probe_with_readiness(
                config,
                matches[0],
                path=path,
                udp_marker=marker if "HYSTERIA2" in remark else None,
                expected_egress=expected,
                side=side,
                readiness_deadline=readiness_deadline,
                deadline=deadline,
                remark=f"direct {side} record {remark!r}",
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
    default_groups = {
        str(group.get("uuid"))
        for group in (default_user.get("activeInternalSquads") or [])
        if isinstance(group, dict) and group.get("uuid")
    }
    other_labels = [
        int(cdata["vless_route_id"])
        for cid, cdata in (state.get("cascades") or {}).items()
        if str(cid) != str(entry["id"])
        and cdata.get("entry_node", {}).get("uuid") == entry["entry_node"]["uuid"]
        and int(cdata.get("vless_route_id", 0)) != int(entry["vless_route_id"])
        and str(cdata.get("client_squad_uuid")) not in default_groups
    ]
    if other_labels:
        negative_label = other_labels[0]
        label_kind = "foreign"
    negative_result = None
    if vless_negative is not None:
        tampered = _tamper_vless_route(vless_negative, negative_label)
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
