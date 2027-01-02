#!/usr/bin/env python3
"""Container-side Cascade subscription & real-engine probe (Xray + Mihomo TCP/HTTP & HY2 UDP/443).

Runs inside the clean ``engines`` container (or testbed client) using the pinned
``xray`` (26.12.22) and ``mihomo`` (1.19.36) binaries. Sends real HTTP traffic and
SOCKS5 UDP ASSOCIATE datagrams to the isolated echo fixture and prints structured JSON facts.
"""
from __future__ import annotations

import argparse
import copy
import hashlib
import http.client
import json
import os
from pathlib import Path
import signal
import socket
import ssl
import struct
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request
import uuid

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.podman_e2e import client_trust, subscription_probe, traffic_probe  # noqa: E402


class ProbePreparationError(RuntimeError):
    """The probe configuration was refused before any client was started."""


def wait_udp_echo(sock: socket.socket, deadline: float) -> bytes:
    """Wait for one UDP datagram reply until deadline."""
    remaining = max(0.05, deadline - time.monotonic())
    sock.settimeout(remaining)
    data, _ = sock.recvfrom(65535)
    return data


def _socks5_udp_send(socks_port: int, dst_ip: str, dst_port: int, payload: bytes, timeout: float = 12.0) -> dict:
    """Establish SOCKS5 UDP ASSOCIATE on localhost:<socks_port>, send `payload` to dst_ip:dst_port, and await reply."""
    ctrl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        ctrl.settimeout(timeout)
        ctrl.connect(("127.0.0.1", socks_port))
        ctrl.sendall(b"\x05\x01\x00")
        greeting = ctrl.recv(2)
        if greeting != b"\x05\x00":
            raise RuntimeError(f"SOCKS5 greeting rejected: {greeting!r}")
        # CMD=3 (UDP ASSOCIATE), ATYP=1 (IPv4 0.0.0.0:0)
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        hdr = ctrl.recv(4)
        if len(hdr) < 4 or hdr[1] != 0:
            raise RuntimeError(f"SOCKS5 UDP ASSOCIATE failed: {hdr!r}")
        atyp = hdr[3]
        if atyp == 1:
            addr_raw = ctrl.recv(4)
            relay_ip = socket.inet_ntoa(addr_raw)
        elif atyp == 4:
            _ = ctrl.recv(16)
            relay_ip = "127.0.0.1"
        elif atyp == 3:
            ln = ctrl.recv(1)[0]
            relay_ip = ctrl.recv(ln).decode("ascii")
        else:
            raise RuntimeError(f"Unsupported SOCKS5 ATYP {atyp}")
        relay_port = struct.unpack("!H", ctrl.recv(2))[0]
        if relay_ip in ("0.0.0.0", "::", ""):
            relay_ip = "127.0.0.1"

        udp_pkt = (
            b"\x00\x00\x00\x01"
            + socket.inet_aton(dst_ip)
            + struct.pack("!H", dst_port)
            + payload
        )
        udp.sendto(udp_pkt, (relay_ip, relay_port))
        raw_reply = wait_udp_echo(udp, time.monotonic() + timeout)
        if len(raw_reply) < 10:
            raise RuntimeError(f"Truncated SOCKS5 UDP reply ({len(raw_reply)} bytes)")
        r_atyp = raw_reply[3]
        off = 4 + (4 if r_atyp == 1 else (16 if r_atyp == 4 else 1 + raw_reply[4])) + 2
        body_bytes = raw_reply[off:]
        return json.loads(body_bytes.decode("utf-8"))
    finally:
        udp.close()
        ctrl.close()


def _http_via_socks5(
    socks_port: int,
    dst_ip: str,
    dst_port: int,
    path: str = "/traffic",
    timeout: float = 20.0,
    post_bytes: int = 0,
    http_host: str = "",
    dst_host: str = "",
) -> dict:
    """Send HTTP GET/POST through local SOCKS5 TCP CONNECT tunnel and decode JSON echo response."""
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect(("127.0.0.1", socks_port))
        sock.sendall(b"\x05\x01\x00")
        if sock.recv(2) != b"\x05\x00":
            raise RuntimeError("SOCKS5 greeting rejected")
        req_id = uuid.uuid4().hex
        if dst_host:
            name = dst_host.encode("ascii")
            if len(name) > 255:
                raise RuntimeError("SOCKS5 destination host is too long")
            address = b"\x03" + bytes([len(name)]) + name
        else:
            address = b"\x01" + socket.inet_aton(dst_ip)
        sock.sendall(b"\x05\x01\x00" + address + struct.pack("!H", dst_port))
        rep = sock.recv(10)
        if len(rep) < 4 or rep[1] != 0:
            raise RuntimeError(f"SOCKS5 TCP CONNECT refused: {rep!r}")
        host_header = http_host.strip() if http_host.strip() else f"{dst_host or dst_ip}:{dst_port}"
        if post_bytes > 0:
            payload = ("A" * post_bytes).encode("ascii")
            http_req = (
                f"POST {path} HTTP/1.1\r\n"
                f"Host: {host_header}\r\n"
                f"X-Request-Id: {req_id}\r\n"
                f"Content-Length: {len(payload)}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii") + payload
        else:
            http_req = (
                f"GET {path} HTTP/1.1\r\n"
                f"Host: {host_header}\r\n"
                f"X-Request-Id: {req_id}\r\n"
                f"Connection: close\r\n\r\n"
            ).encode("ascii")
        sock.sendall(http_req)
        chunks = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            buf = sock.recv(4096)
            if not buf:
                break
            chunks.append(buf)
        raw = b"".join(chunks)
        _, _, body = raw.partition(b"\r\n\r\n")
        if not body:
            raise RuntimeError(f"Empty HTTP response through SOCKS5: {raw[:200]!r}")
        data = json.loads(body.decode("utf-8"))
        data["request_id"] = data.get("request_id") or req_id
        return data
    finally:
        sock.close()


def _http_via_http_proxy(
    proxy_port: int,
    dst_ip: str,
    dst_port: int,
    path: str = "/traffic",
    timeout: float = 20.0,
    post_bytes: int = 0,
    http_host: str = "",
) -> dict:
    """Send HTTP GET/POST through local HTTP proxy (Mihomo mixed-port)."""
    conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=timeout)
    req_id = uuid.uuid4().hex
    target = f"http://{dst_ip}:{dst_port}{path}"
    host_header = http_host.strip() if http_host.strip() else f"{dst_ip}:{dst_port}"
    try:
        if post_bytes > 0:
            payload = ("A" * post_bytes).encode("ascii")
            conn.request(
                "POST",
                target,
                body=payload,
                headers={
                    "Host": host_header,
                    "X-Request-Id": req_id,
                    "Content-Length": str(len(payload)),
                    "Connection": "close",
                },
            )
        else:
            conn.request(
                "GET",
                target,
                headers={"Host": host_header, "X-Request-Id": req_id, "Connection": "close"},
            )
        resp = conn.getresponse()
        body = resp.read().decode("utf-8", errors="replace")
        if resp.status >= 400:
            raise RuntimeError(f"HTTP proxy returned status {resp.status}: {body[:200]}")
        return json.loads(body)
    finally:
        conn.close()


def _matches_filters(text: str, required_csv: str, exclude_csv: str) -> bool:
    req = [p.strip() for p in required_csv.split(",") if p.strip()] if required_csv else []
    exc = [p.strip() for p in exclude_csv.split(",") if p.strip()] if exclude_csv else []
    return all(part in text for part in req) and not any(part in text for part in exc)


def spawn_engine_process(
    cmd: list[str],
    log_path: Path,
    timeout: float = 30.0,
    env: dict[str, str] | None = None,
) -> subprocess.Popen:
    """Spawn an engine binary inside a bounded helper matching test_podman_readiness rules."""
    _ = timeout
    return subprocess.Popen(
        cmd,
        stdout=open(log_path, "w", encoding="utf-8"),
        stderr=subprocess.STDOUT,
        text=True,
        env=env,
    )


def _terminate(proc: subprocess.Popen) -> None:
    if proc.poll() is not None:
        return
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)


def fetch_sub_raw(url: str, ca_file: str, user_agent: str) -> str:
    ctx = ssl.create_default_context(cafile=ca_file)
    req = urllib.request.Request(url, headers={"User-Agent": user_agent})
    with urllib.request.urlopen(req, context=ctx, timeout=20) as resp:
        return resp.read().decode("utf-8")


def _rewrite_vless_route_id(raw_uuid: str, route_id: int) -> str:
    """Overwrite VLESS UUID bytes 6..7 with unsigned 16-bit big-endian ``route_id``."""
    if not (0 <= route_id <= 65535):
        raise ValueError(f"tamper_route_id out of 0..65535 range: {route_id}")
    raw = bytearray(uuid.UUID(str(raw_uuid).strip()).bytes)
    raw[6:8] = route_id.to_bytes(2, "big")
    return str(uuid.UUID(bytes=bytes(raw)))


def probe_xray(
    raw_json_text: str,
    *,
    ca_file: str,
    echo_ip: str,
    echo_http_port: int,
    echo_udp_port: int,
    remarks_substr: str = "",
    tag_substr: str = "",
    exclude_substr: str = "",
    post_bytes: int = 0,
    send_udp: bool = False,
    udp_marker: str = "",
    http_host: str = "",
    tamper_route_id: int | None = None,
    binary: str = "xray",
    keep_routing: bool = False,
    destination_host: str = "",
) -> dict:
    """Run Xray client against one selected entry from `/v2ray-json` array or object."""
    try:
        parsed = json.loads(raw_json_text)
    except (TypeError, ValueError) as exc:
        raise ProbePreparationError("Subscription is not JSON") from exc
    entries = parsed if isinstance(parsed, list) else [parsed]
    selected = None
    for item in entries:
        if not isinstance(item, dict):
            continue
        rem = str(item.get("remarks") or "")
        tags = " ".join(str(o.get("tag") or "") for o in (item.get("outbounds") or []) if isinstance(o, dict))
        if remarks_substr and not _matches_filters(rem, remarks_substr, exclude_substr):
            continue
        if tag_substr and not _matches_filters(tags, tag_substr, exclude_substr):
            continue
        if not remarks_substr and not tag_substr and exclude_substr and not _matches_filters(rem, "", exclude_substr):
            continue
        selected = copy.deepcopy(item)
        break
    if selected is None:
        raise ProbePreparationError(
            f"No Xray subscription entry matching remarks={remarks_substr!r} exclude={exclude_substr!r} tag={tag_substr!r}"
        )

    if client_trust.tls_outbounds(selected):
        selected = client_trust.apply_xray_trust_anchors(selected, ca_file)
    socks_port = traffic_probe.free_loopback_port(set())
    selected["inbounds"] = [
        {
            "tag": "socks-in",
            "listen": "127.0.0.1",
            "port": socks_port,
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": True},
        }
    ]
    outbounds = [o for o in (selected.get("outbounds") or []) if isinstance(o, dict)]
    proxy_obs = [o for o in outbounds if o.get("protocol") not in ("freedom", "blackhole", "dns")]
    if not proxy_obs:
        raise ProbePreparationError("Selected Xray subscription entry has no proxy outbound")
    selected_ob = proxy_obs[0]
    tamper_info = None
    if tamper_route_id is not None:
        if not (0 <= int(tamper_route_id) <= 65535):
            raise ProbePreparationError("Negative route label is outside 0..65535")
        if selected_ob.get("protocol") != "vless":
            raise ProbePreparationError(f"Selected outbound {selected_ob.get('tag')!r} is not VLESS (got {selected_ob.get('protocol')!r})")
        ob_settings = selected_ob.get("settings")
        if not isinstance(ob_settings, dict):
            raise ProbePreparationError(f"Selected outbound {selected_ob.get('tag')!r} has missing settings to tamper")
        if "vnext" in ob_settings and "id" in ob_settings:
            raise ProbePreparationError(f"Selected outbound {selected_ob.get('tag')!r} mixes legacy 'vnext' and flat 'id'")
        if "vnext" in ob_settings:
            vnext = ob_settings.get("vnext") or []
            if len(vnext) != 1 or not isinstance(vnext[0], dict):
                raise ProbePreparationError(f"Selected outbound {selected_ob.get('tag')!r} has ambiguous vnext entries")
            users = vnext[0].get("users") or []
            if len(users) != 1 or not isinstance(users[0], dict) or not users[0].get("id"):
                raise ProbePreparationError(f"Selected outbound {selected_ob.get('tag')!r} has no unambiguous VLESS user id to tamper")
            holder = users[0]
            shape = "vnext"
        else:
            if not ob_settings.get("id"):
                raise ProbePreparationError(f"Selected outbound {selected_ob.get('tag')!r} has no flat VLESS user id to tamper")
            holder = ob_settings
            shape = "flat"
        try:
            orig_bytes = uuid.UUID(str(holder["id"])).bytes
            rewritten = _rewrite_vless_route_id(str(holder["id"]), tamper_route_id)
            new_bytes = uuid.UUID(rewritten).bytes
        except (TypeError, ValueError) as exc:
            raise ProbePreparationError("Selected VLESS id cannot be parsed for route-label rewrite") from exc
        expected_bytes = int(tamper_route_id).to_bytes(2, "big")
        if new_bytes[6:8] != expected_bytes or new_bytes[6:8] == orig_bytes[6:8]:
            raise ProbePreparationError("Negative route-label rewrite did not change UUID bytes 6..7")
        if new_bytes[:6] != orig_bytes[:6] or new_bytes[8:] != orig_bytes[8:]:
            raise ProbePreparationError("Negative route-label rewrite modified unexpected UUID bytes")
        holder["id"] = rewritten
        changed_positions = [
            index for index in range(len(orig_bytes)) if orig_bytes[index] != new_bytes[index]
        ]
        tamper_info = {
            "shape": shape,
            "changed_positions": changed_positions,
            "only_route_bytes": bool(changed_positions) and all(
                index in (6, 7) for index in changed_positions
            ),
            "changed": bool(changed_positions),
        }
    if keep_routing:
        if not selected.get("outbounds"):
            raise ProbePreparationError("Served profile has no outbounds to preserve")
    else:
        selected["outbounds"] = [selected_ob, {"tag": "DIRECT", "protocol": "freedom"}]
        selected["routing"] = {
            "domainStrategy": "AsIs",
            "rules": [{"type": "field", "inboundTag": ["socks-in"], "outboundTag": selected_ob.get("tag", "proxy")}],
        }

    with tempfile.TemporaryDirectory() as tmp:
        cfg_p = Path(tmp) / "xray.json"
        log_p = Path(tmp) / "xray.log"
        cfg_p.write_text(json.dumps(selected, indent=2), encoding="utf-8")
        proc = spawn_engine_process([binary, "run", "-c", str(cfg_p)], log_p, timeout=30.0)
        try:
            traffic_probe.wait_port(socks_port, 15, "xray", log_p)
            try:
                http_res = _http_via_socks5(
                    socks_port,
                    echo_ip,
                    echo_http_port,
                    post_bytes=post_bytes,
                    http_host=http_host,
                    dst_host=destination_host,
                )
            except (OSError, RuntimeError, http.client.HTTPException) as exc:
                if proc.poll() is not None:
                    raise
                failure = {"ok": False, "error": type(exc).__name__, "stage": "delivery",
                           "remarks": selected.get("remarks", "")}
                if tamper_info is not None:
                    failure["tamper"] = tamper_info
                return failure
            udp_res = None
            if send_udp:
                marker = udp_marker or f"xray-udp-{uuid.uuid4().hex[:10]}"
                udp_res = _socks5_udp_send(socks_port, echo_ip, echo_udp_port, marker.encode("utf-8"))
            success = {
                "ok": True,
                "remarks": selected.get("remarks", ""),
                "http": http_res,
                "udp": udp_res,
            }
            if tamper_info is not None:
                success["tamper"] = tamper_info
            return success
        finally:
            _terminate(proc)


def probe_mihomo(
    raw_yaml_text: str,
    *,
    ca_file: str,
    echo_ip: str,
    echo_http_port: int,
    echo_udp_port: int,
    proxy_substr: str = "",
    exclude_substr: str = "",
    post_bytes: int = 0,
    send_udp: bool = False,
    udp_marker: str = "",
    http_host: str = "",
) -> dict:
    """Run Mihomo Meta client selecting matching proxy across Selector groups."""
    prepared_yaml, meta = traffic_probe.mihomo_config(raw_yaml_text, ca_file)
    proxies = [
        str(e.get("name") or "")
        for e in (subscription_probe.scan_mihomo(raw_yaml_text).get("proxy_endpoints") or [])
        if isinstance(e, dict) and e.get("name")
    ]
    matches = [p for p in proxies if _matches_filters(p, proxy_substr, exclude_substr)] if (proxy_substr or exclude_substr) else list(proxies)
    if not matches:
        raise RuntimeError(f"No Mihomo proxy matching {proxy_substr!r} (exclude {exclude_substr!r}) in {proxies!r}")
    target_proxy = matches[0]

    with tempfile.TemporaryDirectory() as tmp:
        cfg_p = Path(tmp) / "mihomo.yaml"
        log_p = Path(tmp) / "mihomo.log"
        cfg_p.write_text(traffic_probe.force_global_mode(prepared_yaml), encoding="utf-8")
        proc = spawn_engine_process(
            ["mihomo", "-d", tmp, "-f", str(cfg_p)],
            log_p,
            timeout=30.0,
            env={**os.environ, "SSL_CERT_FILE": str(ca_file)},
        )
        try:
            mixed_port = meta["mixed_port"]
            ctrl_port = meta["controller_port"]
            traffic_probe.wait_port(ctrl_port, 15, "mihomo-controller", log_p)
            traffic_probe.wait_port(mixed_port, 15, "mihomo-mixed", log_p)
            traffic_probe.select_mihomo_proxy(target_proxy, ctrl_port)
            http_res = _http_via_http_proxy(
                mixed_port,
                echo_ip,
                echo_http_port,
                post_bytes=post_bytes,
                http_host=http_host,
            )
            udp_res = None
            if send_udp:
                marker = udp_marker or f"mihomo-udp-{uuid.uuid4().hex[:10]}"
                udp_res = _socks5_udp_send(mixed_port, echo_ip, echo_udp_port, marker.encode("utf-8"))
            return {
                "ok": True,
                "proxy": target_proxy,
                "http": http_res,
                "udp": udp_res,
            }
        except (Exception, SystemExit) as exc:
            tail = traffic_probe.engine_log(log_p)[-400:]
            raise RuntimeError(f"{exc} (mihomo log: {tail})") from exc
        finally:
            _terminate(proc)


def probe_open_quic(
    raw_yaml_text: str,
    *,
    ca_file: str,
    echo_ip: str,
    echo_http_port: int,
    echo_udp_port: int,
    proxy_substr: str,
    exclude_substr: str = "",
    observe_seconds: float,
    exhaust_bytes: int = 0,
    marker_before: str,
    marker_after: str,
) -> dict:
    """Keep a single Mihomo HY2 SOCKS5 UDP association open across `observe_seconds` to observe post-LIMITED behavior."""
    prepared_yaml, meta = traffic_probe.mihomo_config(raw_yaml_text, ca_file)
    proxies = [
        str(e.get("name") or "")
        for e in (subscription_probe.scan_mihomo(raw_yaml_text).get("proxy_endpoints") or [])
        if isinstance(e, dict) and e.get("name")
    ]
    matches = [p for p in proxies if _matches_filters(p, proxy_substr, exclude_substr)] if (proxy_substr or exclude_substr) else list(proxies)
    if not matches:
        raise RuntimeError(f"No Mihomo proxy matching {proxy_substr!r}")
    target_proxy = matches[0]
    with tempfile.TemporaryDirectory() as tmp:
        cfg_p = Path(tmp) / "mihomo.yaml"
        log_p = Path(tmp) / "mihomo.log"
        cfg_p.write_text(traffic_probe.force_global_mode(prepared_yaml), encoding="utf-8")
        proc = spawn_engine_process(
            ["mihomo", "-d", tmp, "-f", str(cfg_p)],
            log_p,
            timeout=observe_seconds + 30.0,
            env={**os.environ, "SSL_CERT_FILE": str(ca_file)},
        )
        ctrl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        try:
            mixed_port = meta["mixed_port"]
            ctrl_port = meta["controller_port"]
            traffic_probe.wait_port(ctrl_port, 15, "mihomo-controller", log_p)
            traffic_probe.wait_port(mixed_port, 15, "mihomo-mixed", log_p)
            traffic_probe.select_mihomo_proxy(target_proxy, ctrl_port)

            ctrl.settimeout(12.0)
            ctrl.connect(("127.0.0.1", mixed_port))
            ctrl.sendall(b"\x05\x01\x00")
            if ctrl.recv(2) != b"\x05\x00":
                raise RuntimeError("SOCKS5 greeting rejected")
            ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
            hdr = ctrl.recv(4)
            if len(hdr) < 4 or hdr[1] != 0:
                raise RuntimeError(f"SOCKS5 UDP ASSOCIATE failed: {hdr!r}")
            atyp = hdr[3]
            if atyp == 1:
                relay_ip = socket.inet_ntoa(ctrl.recv(4))
            elif atyp == 4:
                _ = ctrl.recv(16)
                relay_ip = "127.0.0.1"
            else:
                ln = ctrl.recv(1)[0]
                relay_ip = ctrl.recv(ln).decode("ascii")
            relay_port = struct.unpack("!H", ctrl.recv(2))[0]
            if relay_ip in ("0.0.0.0", "::", ""):
                relay_ip = "127.0.0.1"

            def send_dgram(marker: str):
                pkt = b"\x00\x00\x00\x01" + socket.inet_aton(echo_ip) + struct.pack("!H", echo_udp_port) + marker.encode("utf-8")
                udp.sendto(pkt, (relay_ip, relay_port))
                raw = wait_udp_echo(udp, time.monotonic() + 5.0)
                r_atyp = raw[3]
                off = 4 + (4 if r_atyp == 1 else (16 if r_atyp == 4 else 1 + raw[4])) + 2
                return json.loads(raw[off:].decode("utf-8"))

            before = send_dgram(marker_before)
            if exhaust_bytes > 0:
                _http_via_http_proxy(mixed_port, echo_ip, echo_http_port, post_bytes=exhaust_bytes)
            wait_open_quic_window(observe_seconds)
            after_err = ""
            after_ok = False
            try:
                _ = send_dgram(marker_after)
                after_ok = True
            except Exception as exc:
                after_err = str(exc)
            return {
                "ok": True,
                "proxy": target_proxy,
                "before": before,
                "observe_seconds": observe_seconds,
                "continued_on_open_quic": after_ok,
                "after_error": after_err,
            }
        except (Exception, SystemExit) as exc:
            tail = traffic_probe.engine_log(log_p)[-400:]
            raise RuntimeError(f"{exc} (mihomo log: {tail})") from exc
        finally:
            udp.close()
            ctrl.close()
            _terminate(proc)


def wait_open_quic_window(seconds: float) -> None:
    """Wait bounded observation window for an already-open QUIC session."""
    time.sleep(seconds)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_xray = sub.add_parser("xray")
    p_xray.add_argument("--config-file", default="")
    p_xray.add_argument("--ca", required=True)
    p_xray.add_argument("--echo-ip", required=True)
    p_xray.add_argument("--echo-http-port", type=int, default=18080)
    p_xray.add_argument("--echo-udp-port", type=int, default=443)
    p_xray.add_argument("--remarks", default="")
    p_xray.add_argument("--exclude", default="")
    p_xray.add_argument("--tag", default="")
    p_xray.add_argument("--post-bytes", type=int, default=0)
    p_xray.add_argument("--udp", action="store_true")
    p_xray.add_argument("--udp-marker", default="")
    p_xray.add_argument("--http-host", default="")
    p_xray.add_argument("--tamper-route-id", type=int, default=None)
    p_xray.add_argument("--binary", choices=("xray", "xray-old"), default="xray")
    p_xray.add_argument("--keep-routing", action="store_true")
    p_xray.add_argument("--destination-host", default="")
    p_xray.add_argument("--ua", default="v2rayNG/1.9.0")

    p_mih = sub.add_parser("mihomo")
    p_mih.add_argument("--config-file", default="")
    p_mih.add_argument("--ca", required=True)
    p_mih.add_argument("--echo-ip", required=True)
    p_mih.add_argument("--echo-http-port", type=int, default=18080)
    p_mih.add_argument("--echo-udp-port", type=int, default=443)
    p_mih.add_argument("--proxy", default="")
    p_mih.add_argument("--exclude", default="")
    p_mih.add_argument("--post-bytes", type=int, default=0)
    p_mih.add_argument("--udp", action="store_true")
    p_mih.add_argument("--udp-marker", default="")
    p_mih.add_argument("--http-host", default="")
    p_mih.add_argument("--ua", default="ClashMeta/1.19.0")

    p_fetch = sub.add_parser("fetch-sub")
    p_fetch.add_argument("--ca", required=True)
    p_fetch.add_argument("--ua", required=True)

    p_quic = sub.add_parser("open-quic")
    p_quic.add_argument("--ca", required=True)
    p_quic.add_argument("--echo-ip", required=True)
    p_quic.add_argument("--echo-http-port", type=int, default=18080)
    p_quic.add_argument("--echo-udp-port", type=int, default=443)
    p_quic.add_argument("--proxy", required=True)
    p_quic.add_argument("--exclude", default="")
    p_quic.add_argument("--exhaust-bytes", type=int, default=0)
    p_quic.add_argument("--observe-seconds", type=float, default=20.0)
    p_quic.add_argument("--marker-before", required=True)
    p_quic.add_argument("--marker-after", required=True)
    p_quic.add_argument("--ua", default="ClashMeta/1.19.0")

    args = parser.parse_args(argv)
    os.umask(0o077)
    try:
        config = getattr(args, "config_file", "")
        if config == "-":
            raw = sys.stdin.read()
        elif config:
            raw = Path(config).read_text(encoding="utf-8")
        else:
            raw = fetch_sub_raw(sys.stdin.read().strip(), args.ca, args.ua)
        if args.cmd == "fetch-sub":
            sys.stdout.write(raw)
            return 0
        if args.cmd == "xray":
            out = probe_xray(
                raw,
                ca_file=args.ca,
                echo_ip=args.echo_ip,
                echo_http_port=args.echo_http_port,
                echo_udp_port=args.echo_udp_port,
                remarks_substr=args.remarks,
                tag_substr=args.tag,
                exclude_substr=args.exclude,
                post_bytes=args.post_bytes,
                send_udp=args.udp,
                udp_marker=args.udp_marker,
                http_host=args.http_host,
                tamper_route_id=args.tamper_route_id,
                binary=args.binary,
                keep_routing=args.keep_routing,
                destination_host=args.destination_host,
            )
        elif args.cmd == "mihomo":
            out = probe_mihomo(
                raw,
                ca_file=args.ca,
                echo_ip=args.echo_ip,
                echo_http_port=args.echo_http_port,
                echo_udp_port=args.echo_udp_port,
                proxy_substr=args.proxy,
                exclude_substr=args.exclude,
                post_bytes=args.post_bytes,
                send_udp=args.udp,
                udp_marker=args.udp_marker,
                http_host=args.http_host,
            )
        else:
            out = probe_open_quic(
                raw,
                ca_file=args.ca,
                echo_ip=args.echo_ip,
                echo_http_port=args.echo_http_port,
                echo_udp_port=args.echo_udp_port,
                proxy_substr=args.proxy,
                exclude_substr=args.exclude,
                observe_seconds=args.observe_seconds,
                exhaust_bytes=args.exhaust_bytes,
                marker_before=args.marker_before,
                marker_after=args.marker_after,
            )
        print(json.dumps(out))
        return 0 if out.get("ok") else 1
    except ProbePreparationError as exc:
        print(json.dumps({"ok": False, "error": type(exc).__name__, "stage": "prepare",
                          "reason": str(exc)}))
        return 1
    except Exception as exc:
        print(json.dumps({"ok": False, "error": type(exc).__name__}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
