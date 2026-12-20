"""Live VPS Cascade E2E verification across 2-server and optional 3-server (`EXIT_*`) setups."""
from __future__ import annotations

import json
import os
import re
import shlex
import socket
import ssl
import struct
import subprocess
import tempfile
import time
import urllib.parse
import urllib.request
import uuid
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Tuple

import yaml

from .traffic import (
    apply_xray_trust_anchors,
    case_transport,
    find_free_port,
    get_remote_egress_ip,
    parse_ingress_evidence,
    start_ingress_capture,
    stop_ingress_capture,
)

CASCADE_TRANSPORTS = ("VLESS-REALITY", "VLESS-VISION", "VLESS-XHTTP", "VLESS-WS", "HYSTERIA2")
_CAS_CAPTURE_PREFIX = "/run/gowave-e2e-cas-"


@dataclass
class CascadeLiveResult:
    status: str
    placements_verified: List[str] = field(default_factory=list)
    transports_verified: Dict[str, List[str]] = field(default_factory=dict)
    udp443_observations: List[Dict[str, Any]] = field(default_factory=list)
    quota_result: Dict[str, Any] = field(default_factory=dict)
    open_quic_observation: Dict[str, Any] = field(default_factory=dict)
    outage_fail_closed: bool = False
    rollback_clean: bool = False
    error: str = ""

    def to_dict(self) -> Dict[str, Any]:
        return {
            "status": self.status,
            "placements_verified": list(self.placements_verified),
            "transports_verified": dict(self.transports_verified),
            "udp443_observations": list(self.udp443_observations),
            "quota_result": dict(self.quota_result),
            "open_quic_observation": dict(self.open_quic_observation),
            "outage_fail_closed": self.outage_fail_closed,
            "rollback_clean": self.rollback_clean,
            "error": self.error,
        }


def _ssh_run_panel_cli(
    panel_ssh: Any,
    args_line: str,
    timeout: int = 180,
    *,
    lease_token: Optional[str] = None,
) -> tuple[int, str, str]:
    cmd = f"/opt/gowave-auto-nginx/gowave-auto.sh {args_line}"
    if hasattr(panel_ssh, "run"):
        res = (
            panel_ssh.run(cmd, timeout=timeout, input_data=f"GOWAVE_LEASE: {lease_token}\n")
            if lease_token
            else panel_ssh.run(cmd, timeout=timeout)
        )
        return (
            int(getattr(res, "returncode", getattr(res, "exit_status", 1))),
            str(getattr(res, "stdout", "")),
            str(getattr(res, "stderr", "")),
        )
    return panel_ssh(cmd, timeout=timeout)


def _node_ref_ids(state: dict, placement: str, config: Any) -> tuple[str, str]:
    local_uuid = str(state.get("localNodeUuid") or "")
    nodes = [n for n in (state.get("nodes") or []) if isinstance(n, dict)]
    remote_node = next((n for n in nodes if n.get("address") == config.get("NODE_IP")), nodes[0] if nodes else {})
    exit_srv = next((n for n in nodes if n.get("address") == config.get("EXIT_IP")), {})
    if placement == "panel-entry":
        return local_uuid, str(remote_node.get("uuid") or "")
    if placement == "panel-exit":
        return str(remote_node.get("uuid") or ""), local_uuid
    if placement == "three-server":
        return str(remote_node.get("uuid") or ""), str(exit_srv.get("uuid") or "")
    raise ValueError(f"Unsupported Cascade placement: {placement!r}")


def _placement_ssh_pair(
    placement: str,
    panel_ssh: Any,
    node_ssh: Any,
    exit_ssh: Optional[Any],
    config: Any,
) -> tuple[Any, Any, Optional[str]]:
    if placement == "panel-entry":
        return panel_ssh, node_ssh, config.get("EXPECTED_NODE_EGRESS_IP")
    if placement == "panel-exit":
        return node_ssh, panel_ssh, config.get("EXPECTED_PANEL_EGRESS_IP")
    if placement == "three-server":
        if exit_ssh is None:
            raise RuntimeError("CASCADE_PLACEMENT=three-server requires exit_ssh")
        return node_ssh, exit_ssh, config.get("EXPECTED_EXIT_EGRESS_IP")
    raise ValueError(f"Unsupported Cascade placement: {placement!r}")


def build_quic_vn_trigger_packet(marker: str, dcid: Optional[bytes] = None, scid: Optional[bytes] = None) -> tuple[bytes, bytes, bytes]:
    """Build a 1200-byte RFC 9000 GREASE Version Negotiation trigger datagram carrying ``marker``."""
    d_bytes = dcid if dcid is not None else os.urandom(16)
    s_bytes = scid if scid is not None else os.urandom(16)
    m_bytes = marker.encode("ascii")
    header = (
        bytes([0xC0])
        + b"\x0a\x0a\x0a\x0a"
        + bytes([len(d_bytes)])
        + d_bytes
        + bytes([len(s_bytes)])
        + s_bytes
        + m_bytes
    )
    if len(header) < 1200:
        header += b"\x00" * (1200 - len(header))
    return header, d_bytes, s_bytes


def matches_quic_vn_reply(reply: Optional[bytes], dcid: bytes, scid: bytes) -> bool:
    """Return True if ``reply`` is an RFC 9000 Version Negotiation packet matching our connection IDs."""
    if not reply or len(reply) < 7:
        return False
    if (reply[0] & 0x80) == 0:
        return False
    if reply[1:5] != b"\x00\x00\x00\x00":
        return False
    return (dcid in reply) or (scid in reply)


def _select_xray_entry(entries: List[Dict[str, Any]], transport_tok: str, *, cascade_only: bool) -> Dict[str, Any]:
    for item in entries:
        if not isinstance(item, dict):
            continue
        rem = str(item.get("remarks") or "")
        if ("→" in rem) != cascade_only:
            continue
        if transport_tok not in rem:
            continue
        outbounds = [o for o in (item.get("outbounds") or []) if isinstance(o, dict)]
        proxy_obs = [o for o in outbounds if o.get("protocol") not in ("freedom", "blackhole", "dns")]
        if proxy_obs:
            return proxy_obs[0]
        if item.get("protocol"):
            return item
    raise RuntimeError(
        f"No Xray subscription outbound matching transport={transport_tok!r} cascade_only={cascade_only}"
    )


def _select_mihomo_proxy(parsed_yaml: Dict[str, Any], transport_tok: str, *, cascade_only: bool) -> tuple[Dict[str, Any], str]:
    proxies = [p for p in (parsed_yaml.get("proxies") or []) if isinstance(p, dict)]
    matched = next(
        (
            p
            for p in proxies
            if (("→" in str(p.get("name") or "")) == cascade_only)
            and transport_tok in str(p.get("name") or "")
        ),
        None,
    )
    if matched is None:
        raise RuntimeError(
            f"No Mihomo subscription proxy matching transport={transport_tok!r} cascade_only={cascade_only}"
        )
    groups = parsed_yaml.get("proxy-groups") or []
    global_group = next(
        (g for g in groups if isinstance(g, dict) and (g.get("name") in ("GLOBAL", "→ GoWave") or g.get("type") == "select")),
        None,
    )
    if global_group is None:
        raise RuntimeError("Mihomo subscription lacks a select proxy-group")
    return matched, str(global_group.get("name") or "GLOBAL")


def _wait_nodes_ready(panel_client: Any, timeout: int = 90) -> None:
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            nodes = panel_client.get_nodes()
            if nodes and all(n.get("isConnected") is True and n.get("isXrayRunning", True) is True for n in nodes):
                return
        except Exception:
            pass
        time.sleep(2.0)
    raise RuntimeError(f"Panel nodes did not become connected+XrayRunning within {timeout}s")


def _create_ephemeral_user(
    panel_client: Any,
    username: str,
    squad_uuids: List[str],
    *,
    traffic_limit_bytes: int = 0,
) -> Dict[str, Any]:
    payload = {
        "username": username,
        "status": "ACTIVE",
        "trafficLimitBytes": int(traffic_limit_bytes),
        "trafficLimitStrategy": "NO_RESET",
        "expireAt": "2035-01-01T00:00:00.000Z",
        "activeInternalSquads": list(squad_uuids),
    }
    resp = panel_client.client.request("POST", "/api/users", data=payload)
    if isinstance(resp, dict) and isinstance(resp.get("response"), dict):
        return resp["response"]
    if isinstance(resp, dict):
        return resp
    raise RuntimeError(f"Unexpected POST /api/users response for {username}: {resp!r}")


def _delete_user_quiet(panel_client: Any, user_uuid: str) -> None:
    if not user_uuid:
        return
    try:
        panel_client.client.request("DELETE", f"/api/users/{user_uuid}")
    except Exception:
        pass


def _user_used_bytes(user_obj: Dict[str, Any]) -> int:
    return int((user_obj.get("userTraffic") or {}).get("usedTrafficBytes") or user_obj.get("usedTrafficBytes") or 0)


def _fetch_live_subs(panel_domain: str, short_uuid: str, ssl_ctx: Optional[ssl.SSLContext]) -> tuple[List[Dict[str, Any]], Dict[str, Any]]:
    x_url = f"https://{panel_domain}/api/sub/{short_uuid}/v2ray-json"
    m_url = f"https://{panel_domain}/api/sub/{short_uuid}/mihomo"
    req_x = urllib.request.Request(x_url, headers={"User-Agent": "v2rayNG/1.9.0"})
    with urllib.request.urlopen(req_x, context=ssl_ctx, timeout=20) as resp:
        x_raw = resp.read().decode("utf-8")
    x_parsed = json.loads(x_raw)
    entries = x_parsed if isinstance(x_parsed, list) else [x_parsed]

    req_m = urllib.request.Request(m_url, headers={"User-Agent": "ClashMeta/1.19.0"})
    with urllib.request.urlopen(req_m, context=ssl_ctx, timeout=20) as resp:
        m_raw = resp.read().decode("utf-8")
    m_parsed = yaml.safe_load(m_raw)
    if not isinstance(m_parsed, dict):
        raise RuntimeError(f"Malformed Mihomo YAML subscription for {short_uuid}")
    return entries, m_parsed


def _start_payload_capture(ssh: Any, bpf_filter: str, *, direction: str = "out", ascii_dump: bool = True) -> Dict[str, str]:
    token = uuid.uuid4().hex
    base = _CAS_CAPTURE_PREFIX + token
    log_path, pid_path = base + ".log", base + ".pid"
    extra = "-s 0 -A " if ascii_dump else ""
    cmd = (
        "set -eu; umask 077; command -v tcpdump >/dev/null 2>&1 || exit 127; "
        f"nohup timeout --signal=INT 60s tcpdump -nn -i any -Q {shlex.quote(direction)} -l {extra}{shlex.quote(bpf_filter)} "
        f"> {shlex.quote(log_path)} 2>&1 </dev/null & echo $! > {shlex.quote(pid_path)}; "
        f"for i in $(seq 1 30); do grep -q 'listening on' {shlex.quote(log_path)} 2>/dev/null && exit 0; "
        f"kill -0 \"$(cat {shlex.quote(pid_path)})\" 2>/dev/null || exit 1; sleep 0.1; done; exit 1"
    )
    res = ssh.run(cmd, timeout=20)
    if not res.ok:
        ssh.run(
            f"if [ -f {shlex.quote(pid_path)} ]; then kill -INT \"$(cat {shlex.quote(pid_path)})\" 2>/dev/null || true; fi; "
            f"rm -f {shlex.quote(log_path)} {shlex.quote(pid_path)}",
            timeout=10,
        )
        raise RuntimeError(f"Failed starting tcpdump capture ({bpf_filter}) on {ssh.host}: {res.stderr or res.stdout}")
    return {"log_path": log_path, "pid_path": pid_path}


def _stop_payload_capture(ssh: Any, capture: Dict[str, str], *, marker: str = "") -> Dict[str, Any]:
    log_q = shlex.quote(capture["log_path"])
    pid_q = shlex.quote(capture["pid_path"])
    cmd = (
        f"set -eu; if [ -f {pid_q} ]; then kill -INT \"$(cat {pid_q})\" 2>/dev/null || true; fi; "
        f"for i in $(seq 1 50); do grep -qE '[0-9]+ packets? captured' {log_q} 2>/dev/null && break; sleep 0.1; done; "
        f"summary=$(grep -E '^[0-9]+ packets? captured$' {log_q} 2>/dev/null | tail -n 1 || true); "
        "printf 'SUMMARY %s\\n' \"${summary:-absent}\"; "
        + (f"if grep -qF {shlex.quote(marker)} {log_q} 2>/dev/null; then echo 'MARKER_SEEN 1'; else echo 'MARKER_SEEN 0'; fi; " if marker else "")
        + f"sed -n 's/.* IP6\\{{0,1\\}} \\([^ ]*\\) > .*/\\1/p' {log_q} 2>/dev/null "
        "| sed -E 's/\\.[0-9]+$//' | sort | uniq -c | sed -E 's/^ *([0-9]+) (.+)$/SOURCE \\2 \\1/' || true; "
        f"rm -f {log_q} {pid_q}"
    )
    res = ssh.run(cmd, timeout=20)
    if not res.ok:
        return {"captured": None, "sources": {}, "marker_seen": False}
    parsed = parse_ingress_evidence(res.stdout) or {"captured": None, "sources": {}}
    m = re.search(r"^MARKER_SEEN (\d+)$", res.stdout, re.MULTILINE)
    return {**parsed, "marker_seen": bool(m and m.group(1) == "1")}


def _start_xray_socks(outbound: Dict[str, Any], *, acme_mode: str, tmp_dir: Path) -> tuple[subprocess.Popen, int, Path]:
    socks_port = find_free_port()
    ob = apply_xray_trust_anchors(outbound, acme_mode)
    cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "socks-in",
                "port": socks_port,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": True, "ip": "127.0.0.1"},
            }
        ],
        "outbounds": [ob, {"tag": "DIRECT", "protocol": "freedom"}],
        "routing": {
            "domainStrategy": "AsIs",
            "rules": [{"type": "field", "inboundTag": ["socks-in"], "outboundTag": ob.get("tag", "proxy")}],
        },
    }
    cfg_p = tmp_dir / f"xray-{socks_port}.json"
    log_p = tmp_dir / f"xray-{socks_port}.log"
    cfg_p.write_text(json.dumps(cfg), encoding="utf-8")
    os.chmod(cfg_p, 0o600)
    log_f = log_p.open("w", encoding="utf-8")
    proc = subprocess.Popen(["xray", "run", "-config", str(cfg_p)], stdout=subprocess.DEVNULL, stderr=log_f)
    deadline = time.time() + 5.0
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", socks_port), timeout=0.2):
                log_f.close()
                return proc, socks_port, log_p
        except OSError:
            time.sleep(0.05)
    log_f.close()
    _stop_proc(proc)
    raise RuntimeError(f"Xray client failed to bind socks port {socks_port}: {log_p.read_text(errors='replace')[-400:]}")


def _start_mihomo_mixed(parsed_yaml: Dict[str, Any], target_proxy: str, group_name: str, *, ca_bundle: Optional[Path], tmp_dir: Path) -> tuple[subprocess.Popen, int, Path]:
    cfg = json.loads(json.dumps(parsed_yaml))
    mixed_port = find_free_port()
    ctrl_port = find_free_port()
    cfg["mixed-port"] = mixed_port
    cfg["allow-lan"] = False
    cfg["bind-address"] = "127.0.0.1"
    cfg["external-controller"] = f"127.0.0.1:{ctrl_port}"
    cfg["secret"] = ""
    cfg["mode"] = "global"
    for lk in ("socks-port", "redir-port", "tproxy-port"):
        if cfg.get(lk):
            cfg[lk] = find_free_port()
    cfg_p = tmp_dir / f"mihomo-{mixed_port}.yaml"
    log_p = tmp_dir / f"mihomo-{mixed_port}.log"
    cfg_p.write_text(yaml.dump(cfg), encoding="utf-8")
    os.chmod(cfg_p, 0o600)
    env = os.environ.copy()
    if ca_bundle is not None:
        env["SSL_CERT_FILE"] = str(ca_bundle)
    log_f = log_p.open("w", encoding="utf-8")
    proc = subprocess.Popen(["mihomo", "-d", str(tmp_dir), "-f", str(cfg_p)], stdout=log_f, stderr=subprocess.STDOUT, env=env)
    deadline = time.time() + 6.0
    ready = False
    while time.time() < deadline:
        try:
            with socket.create_connection(("127.0.0.1", ctrl_port), timeout=0.2):
                with socket.create_connection(("127.0.0.1", mixed_port), timeout=0.2):
                    ready = True
                    break
        except OSError:
            time.sleep(0.05)
    log_f.close()
    if not ready:
        _stop_proc(proc)
        raise RuntimeError(f"Mihomo client failed to start: {log_p.read_text(errors='replace')[-400:]}")
    if group_name != "GLOBAL":
        req_g = urllib.request.Request(
            f"http://127.0.0.1:{ctrl_port}/proxies/GLOBAL",
            data=json.dumps({"name": group_name}).encode("utf-8"),
            headers={"Content-Type": "application/json"},
            method="PUT",
        )
        with urllib.request.urlopen(req_g, timeout=3):
            pass
    req_p = urllib.request.Request(
        f"http://127.0.0.1:{ctrl_port}/proxies/{urllib.parse.quote(group_name)}",
        data=json.dumps({"name": target_proxy}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="PUT",
    )
    with urllib.request.urlopen(req_p, timeout=3):
        pass
    return proc, mixed_port, log_p


def _stop_proc(proc: Optional[subprocess.Popen]) -> None:
    if proc is None:
        return
    if proc.poll() is None:
        proc.terminate()
        try:
            proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=3)


def _curl_egress_via_proxy(proxy_url: str, timeout: int = 30) -> str:
    last_err = ""
    for url in ("https://api.ipify.org", "https://ifconfig.me"):
        res = subprocess.run(
            [
                "curl", "-4", "-fsS",
                "--connect-timeout", str(max(10, timeout // 2)),
                "--max-time", str(timeout),
                "-x", proxy_url,
                url,
            ],
            capture_output=True,
            text=True,
        )
        if res.returncode == 0 and res.stdout.strip():
            return res.stdout.strip()
        last_err = (res.stderr or res.stdout or f"rc={res.returncode}").strip()
    raise RuntimeError(f"Tunneled egress check failed via {proxy_url}: {last_err}")


def _curl_download_bytes(proxy_url: str, num_bytes: int, timeout: int = 60) -> int:
    urls = [
        ("https://speed.cloudflare.com/__down?bytes=" + str(num_bytes), []),
        ("https://ash-speed.hetzner.com/100MB.bin", ["-r", f"0-{num_bytes - 1}"]),
        ("https://proof.ovh.net/files/1Mb.dat", ["-r", f"0-{num_bytes - 1}"]),
    ]
    last_err = ""
    for url, extra in urls:
        res = subprocess.run(
            [
                "curl", "-4", "-fsS",
                "--connect-timeout", "12",
                "--max-time", str(timeout),
                "-x", proxy_url,
                *extra,
                url,
            ],
            capture_output=True,
        )
        if res.returncode == 0 and len(res.stdout) >= int(num_bytes * 0.8):
            return len(res.stdout)
        last_err = (res.stderr or b"").decode("utf-8", errors="replace").strip()
    raise RuntimeError(f"Quota byte download failed via {proxy_url}: {last_err}")


def _socks5_udp_open(socks_port: int, timeout: float = 10.0) -> tuple[socket.socket, socket.socket, str, int]:
    ctrl = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        ctrl.settimeout(timeout)
        ctrl.connect(("127.0.0.1", socks_port))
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
        elif atyp == 3:
            ln = ctrl.recv(1)[0]
            relay_ip = ctrl.recv(ln).decode("ascii")
        else:
            raise RuntimeError(f"Unsupported SOCKS5 ATYP {atyp}")
        relay_port = struct.unpack("!H", ctrl.recv(2))[0]
        if relay_ip in ("0.0.0.0", "::", ""):
            relay_ip = "127.0.0.1"
        return ctrl, udp, relay_ip, relay_port
    except Exception:
        udp.close()
        ctrl.close()
        raise


def _socks5_udp_send_once(ctrl_udp: tuple[socket.socket, socket.socket, str, int], dst_ip: str, dst_port: int, payload: bytes, wait_reply_s: float = 3.5) -> Optional[bytes]:
    _, udp, relay_ip, relay_port = ctrl_udp
    pkt = b"\x00\x00\x00\x01" + socket.inet_aton(dst_ip) + struct.pack("!H", dst_port) + payload
    udp.sendto(pkt, (relay_ip, relay_port))
    udp.settimeout(wait_reply_s)
    try:
        raw, _ = udp.recvfrom(65535)
        if len(raw) < 10:
            return None
        r_atyp = raw[3]
        off = 4 + (4 if r_atyp == 1 else (16 if r_atyp == 4 else 1 + raw[4])) + 2
        return raw[off:]
    except socket.timeout:
        return None


def evaluate_quota_usage(user_delta: int, *, total_transferred: int) -> bool:
    """Return True if ``trunk_double_charged`` is suspected (client charged ~2x Cascade leg)."""
    # Single charge has modest TLS/framing overhead; >= 1.55x total + 120 KB indicates Trunk double counting.
    return user_delta > int(total_transferred * 1.55) + 120_000


def _retry_on_transient(
    fn: Callable[[], Any],
    *,
    timeout_s: float = 25.0,
    interval_s: float = 2.5,
) -> Any:
    """Retry boundedly when post-reapply rw-core reload or upstream TLS hits a transient error."""
    deadline = time.monotonic() + timeout_s
    while True:
        try:
            return fn()
        except RuntimeError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(interval_s)


def _udp443_blocked_verdict(path_verdicts: Optional[Dict[str, Any]], host: str) -> Optional[Dict[str, Any]]:
    """Return the path verdict dict if UDP/443 from control to ``host`` is measured as blocked."""
    if not path_verdicts:
        return None
    from .pathprobe import verdict_for_case

    pv = verdict_for_case(path_verdicts, host, 443)
    if isinstance(pv, dict) and pv.get("verdict") == "blocked":
        return pv
    return None


def _live_probe_one(
    *,
    engine: str,
    transport: str,
    x_entries: List[Dict[str, Any]],
    m_parsed: Dict[str, Any],
    entry_ssh: Any,
    exit_ssh: Any,
    entry_control_source: Optional[str],
    entry_public_ips: set[str],
    expected_exit_egress: str,
    ca_bundle: Optional[Path],
    acme_mode: str,
    timeout: int,
    path_verdicts: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    if transport == "HYSTERIA2":
        blocked_pv = _udp443_blocked_verdict(path_verdicts, entry_ssh.host)
        if blocked_pv is not None:
            return {
                "ok": True,
                "status": "INCOMPLETE",
                "unmeasured_reason": "udp_path_blocked",
                "udp443": {
                    "status": "INCOMPLETE",
                    "unmeasured_reason": "udp_path_blocked",
                    "path_verdict": blocked_pv,
                },
            }
    proto = "udp" if transport == "HYSTERIA2" else "tcp"
    cap_entry = start_ingress_capture(entry_ssh, 443, protocol=proto)
    if cap_entry is None:
        raise RuntimeError(f"Failed starting Entry {proto}/443 capture for {engine}:{transport}")
    cap_trunk = start_ingress_capture(exit_ssh, 443, protocol="tcp")
    if cap_trunk is None:
        stop_ingress_capture(entry_ssh, cap_entry)
        raise RuntimeError(f"Failed starting Exit Trunk tcp/443 capture for {engine}:{transport}")

    egress_ip = ""
    with tempfile.TemporaryDirectory(prefix="gw-cas-probe-") as td_s:
        td = Path(td_s)
        proc: Optional[subprocess.Popen] = None
        try:
            if engine == "xray":
                ob = _select_xray_entry(x_entries, transport, cascade_only=True)
                proc, socks_p, _ = _start_xray_socks(ob, acme_mode=acme_mode, tmp_dir=td)
                egress_ip = _curl_egress_via_proxy(f"socks5h://127.0.0.1:{socks_p}", timeout=timeout)
            else:
                proxy_d, group_n = _select_mihomo_proxy(m_parsed, transport, cascade_only=True)
                proc, mixed_p, _ = _start_mihomo_mixed(m_parsed, str(proxy_d["name"]), group_n, ca_bundle=ca_bundle, tmp_dir=td)
                egress_ip = _curl_egress_via_proxy(f"http://127.0.0.1:{mixed_p}", timeout=timeout)
        finally:
            _stop_proc(proc)
            entry_ev = stop_ingress_capture(entry_ssh, cap_entry)
            trunk_ev = stop_ingress_capture(exit_ssh, cap_trunk)

    if egress_ip != expected_exit_egress:
        raise RuntimeError(f"{engine}:{transport} egress {egress_ip!r} != expected Exit {expected_exit_egress!r}")
    if entry_ev is None or not entry_ev.get("captured"):
        raise RuntimeError(f"{engine}:{transport} missing Entry {proto}/443 ingress packets: {entry_ev!r}")
    if entry_control_source and entry_ev.get("sources", {}).get(entry_control_source, 0) <= 0:
        raise RuntimeError(f"{engine}:{transport} zero Entry ingress packets from {entry_control_source}: {entry_ev!r}")
    trunk_from_entry = sum((trunk_ev or {}).get("sources", {}).get(ip, 0) for ip in entry_public_ips)
    if trunk_ev is None or trunk_from_entry <= 0:
        raise RuntimeError(f"{engine}:{transport} zero Exit Trunk TCP/443 packets from {sorted(entry_public_ips)}: {trunk_ev!r}")

    out: Dict[str, Any] = {
        "ok": True,
        "egress_ip": egress_ip,
        "entry_packets": entry_ev.get("captured"),
        "exit_trunk_packets_from_entry": trunk_from_entry,
    }
    if transport == "HYSTERIA2":
        out["udp443"] = _probe_live_hy2_udp443(
            engine=engine,
            x_entries=x_entries,
            m_parsed=m_parsed,
            entry_ssh=entry_ssh,
            exit_ssh=exit_ssh,
            entry_control_source=entry_control_source,
            ca_bundle=ca_bundle,
            acme_mode=acme_mode,
        )
    return out


def _probe_live_hy2_udp443(
    *,
    engine: str,
    x_entries: List[Dict[str, Any]],
    m_parsed: Dict[str, Any],
    entry_ssh: Any,
    exit_ssh: Any,
    entry_control_source: Optional[str],
    ca_bundle: Optional[Path],
    acme_mode: str,
) -> Dict[str, Any]:
    marker = f"GOWAVE-LIVE-UDP443-{uuid.uuid4().hex[:12]}"
    pkt, dcid, scid = build_quic_vn_trigger_packet(marker)
    small_pkt = f"GOWAVE-UDP443:{marker}".encode("ascii")
    cap_entry_in = _start_payload_capture(entry_ssh, "udp and dst port 443", direction="in", ascii_dump=False)
    cap_exit_out = _start_payload_capture(exit_ssh, "udp and dst port 443 and dst host 1.1.1.1", direction="out", ascii_dump=True)
    cap_entry_leak = _start_payload_capture(entry_ssh, "udp and dst port 443 and dst host 1.1.1.1", direction="out", ascii_dump=False)

    reply: Optional[bytes] = None
    with tempfile.TemporaryDirectory(prefix="gw-cas-udp443-") as td_s:
        td = Path(td_s)
        proc: Optional[subprocess.Popen] = None
        ctrl_udp = None
        try:
            if engine == "xray":
                ob = _select_xray_entry(x_entries, "HYSTERIA2", cascade_only=True)
                proc, socks_p, _ = _start_xray_socks(ob, acme_mode=acme_mode, tmp_dir=td)
            else:
                proxy_d, group_n = _select_mihomo_proxy(m_parsed, "HYSTERIA2", cascade_only=True)
                proc, socks_p, _ = _start_mihomo_mixed(m_parsed, str(proxy_d["name"]), group_n, ca_bundle=ca_bundle, tmp_dir=td)
            ctrl_udp = _socks5_udp_open(socks_p)
            _socks5_udp_send_once(ctrl_udp, "1.1.1.1", 443, small_pkt, wait_reply_s=0.8)
            _socks5_udp_send_once(ctrl_udp, "1.1.1.1", 443, small_pkt, wait_reply_s=0.4)
            _socks5_udp_send_once(ctrl_udp, "1.1.1.1", 443, small_pkt, wait_reply_s=0.4)
            reply = _socks5_udp_send_once(ctrl_udp, "1.1.1.1", 443, pkt, wait_reply_s=2.5)
        finally:
            if ctrl_udp is not None:
                ctrl_udp[1].close()
                ctrl_udp[0].close()
            _stop_proc(proc)
            entry_in_ev = _stop_payload_capture(entry_ssh, cap_entry_in)
            exit_out_ev = _stop_payload_capture(exit_ssh, cap_exit_out, marker=marker)
            entry_leak_ev = _stop_payload_capture(entry_ssh, cap_entry_leak)

    entry_quic = (
        entry_in_ev.get("sources", {}).get(entry_control_source, 0)
        if entry_control_source
        else (entry_in_ev.get("captured") or 0)
    )
    if entry_quic <= 0:
        raise RuntimeError(f"{engine} HY2 UDP/443 saw 0 Entry QUIC ingress packets: {entry_in_ev!r}")
    if not exit_out_ev.get("marker_seen"):
        raise RuntimeError(f"{engine} HY2 UDP/443 marker {marker!r} did not exit Exit host: {exit_out_ev!r}")
    if (entry_leak_ev.get("captured") or 0) > 0:
        raise RuntimeError(f"{engine} HY2 UDP/443 leaked direct packet from Entry: {entry_leak_ev!r}")

    return {
        "marker": marker,
        "entry_quic_packets": entry_quic,
        "exit_marker_seen": True,
        "entry_direct_leak_packets": int(entry_leak_ev.get("captured") or 0),
        "bidirectional_vn_reply": matches_quic_vn_reply(reply, dcid, scid),
    }


def run_live_cascade_suite(
    config: Any,
    panel_ssh: Any,
    node_ssh: Any,
    *,
    exit_ssh: Optional[Any] = None,
    probe_runner: Callable[[str, str, str], Dict[str, Any]] | None = None,
    quota_checker: Callable[[str, str], Dict[str, Any]] | None = None,
    outage_checker: Callable[[str, str], Dict[str, Any]] | None = None,
    state_reader: Callable[[], Dict[str, Any]] | None = None,
    panel_client: Optional[Any] = None,
    ca_bundle: Optional[Path] = None,
    ssl_ctx: Optional[ssl.SSLContext] = None,
    panel_source: Optional[str] = None,
    node_source: Optional[str] = None,
    acme_mode: str = "staging",
    path_verdicts: Optional[Dict[str, Any]] = None,
    panel_lease_token: Optional[str] = None,
) -> Dict[str, Any]:
    """Execute live Cascade E2E across requested placements with fail-safe cleanup/rollback."""
    result = CascadeLiveResult(status="RUNNING")
    created_ids: List[str] = []
    ephemeral_user_uuids: List[str] = []
    any_incomplete = False

    placement_cfg = config.get("CASCADE_PLACEMENT", "both-2server")
    if placement_cfg == "both-2server":
        placements = ["panel-entry", "panel-exit"]
    elif placement_cfg == "three-server":
        placements = ["three-server"]
    else:
        placements = [placement_cfg]

    def read_state() -> Dict[str, Any]:
        if state_reader is not None:
            return state_reader()
        if hasattr(panel_ssh, "run"):
            r = panel_ssh.run("cat /var/lib/gowave-auto-nginx/state.json", timeout=30)
            return json.loads(str(getattr(r, "stdout", "")) or "{}")
        _, out, _ = _ssh_run_panel_cli(panel_ssh, "cascade status --json", timeout=30, lease_token=panel_lease_token)
        return json.loads(out or "{}")

    def _remove_cascade_safe(cid: str) -> Optional[str]:
        rc_rm, out_rm, err_rm = _ssh_run_panel_cli(
            panel_ssh,
            f"cascade remove {shlex.quote(cid)} --yes",
            lease_token=panel_lease_token,
        )
        if rc_rm == 0:
            return None
        if rc_rm == 255:
            try:
                st_after = read_state()
                if cid not in (st_after.get("cascades") or {}):
                    return None
            except Exception:
                pass
            rc_rm2, out_rm2, err_rm2 = _ssh_run_panel_cli(
                panel_ssh,
                f"cascade remove {shlex.quote(cid)} --yes",
                lease_token=panel_lease_token,
            )
            if rc_rm2 == 0:
                return None
            try:
                st_after2 = read_state()
                if cid not in (st_after2.get("cascades") or {}):
                    return None
            except Exception:
                pass
            return f"{cid}: rc={rc_rm2} {out_rm2} {err_rm2}".strip()
        return f"{cid}: rc={rc_rm} {out_rm} {err_rm}".strip()

    try:
        for placement in placements:
            placement_user_uuids: List[str] = []
            state = read_state()
            entry_uuid, exit_uuid = _node_ref_ids(state, placement, config)
            if not entry_uuid or not exit_uuid:
                raise RuntimeError(f"Could not resolve entry/exit UUIDs for placement {placement!r}")
            cid = f"live-{placement}-{int(time.time())}"
            rc_add, out_add, err_add = _ssh_run_panel_cli(
                panel_ssh,
                f"cascade add --entry {shlex.quote(entry_uuid)} --exit {shlex.quote(exit_uuid)} "
                f"--id {shlex.quote(cid)} --composition cascade+direct-exit --no-recipients --yes",
                lease_token=panel_lease_token,
            )
            if rc_add != 0:
                raise RuntimeError(f"cascade add {cid} failed rc={rc_add}: {out_add}\n{err_add}")
            created_ids.append(cid)

            active_probe_runner = probe_runner
            active_quota_checker = quota_checker
            active_outage_checker = outage_checker
            sub_cache: Dict[str, Any] = {}

            if panel_client is not None and (active_probe_runner is None or active_quota_checker is None or active_outage_checker is None):
                _wait_nodes_ready(panel_client)
                post_add_state = read_state()
                cas_rec = (post_add_state.get("cascades") or {}).get(cid) or {}
                client_squad = str(cas_rec.get("client_squad_uuid") or "")
                trunk_service_name = str((cas_rec.get("trunk") or {}).get("service_user_name") or "")
                if not client_squad:
                    raise RuntimeError(f"Missing client_squad_uuid for cascade {cid}")

                entry_ssh, exit_target_ssh, exp_exit_cfg = _placement_ssh_pair(
                    placement, panel_ssh, node_ssh, exit_ssh, config
                )
                expected_exit_egress = exp_exit_cfg or get_remote_egress_ip(exit_target_ssh)
                if not expected_exit_egress:
                    raise RuntimeError(f"Could not determine Exit egress IP for {cid}")
                entry_egress = get_remote_egress_ip(entry_ssh)
                entry_public_ips = {ip for ip in (entry_ssh.host, entry_egress) if ip}
                entry_ctl_src = panel_source if entry_ssh is panel_ssh else node_source
                sub_cache["entry_ssh"] = entry_ssh
                sub_cache["exit_ssh"] = exit_target_ssh
                sub_cache["entry_egress"] = entry_egress or entry_ssh.host

                cas_uname = f"live_cas_{placement.replace('-', '_')}_{uuid.uuid4().hex[:6]}"
                cas_u = _create_ephemeral_user(panel_client, cas_uname, [client_squad])
                cas_uuid = str(cas_u.get("uuid") or cas_u.get("id") or "")
                ephemeral_user_uuids.append(cas_uuid)
                placement_user_uuids.append(cas_uuid)
                rc_re, out_re, err_re = _ssh_run_panel_cli(
                    panel_ssh,
                    f"cascade reapply {shlex.quote(cid)} --yes",
                    lease_token=panel_lease_token,
                )
                if rc_re != 0:
                    raise RuntimeError(f"cascade reapply {cid} failed rc={rc_re}: {out_re}\n{err_re}")
                _wait_nodes_ready(panel_client)

                x_entries, m_parsed = _fetch_live_subs(config.panel_domain, str(cas_u["shortUuid"]), ssl_ctx)
                sub_cache["x_entries"] = x_entries
                sub_cache["m_parsed"] = m_parsed

                if active_probe_runner is None:
                    def active_probe_runner(_cid: str, eng: str, tr: str) -> Dict[str, Any]:
                        return _retry_on_transient(
                            lambda: _live_probe_one(
                                engine=eng,
                                transport=tr,
                                x_entries=x_entries,
                                m_parsed=m_parsed,
                                entry_ssh=entry_ssh,
                                exit_ssh=exit_target_ssh,
                                entry_control_source=entry_ctl_src,
                                entry_public_ips=entry_public_ips,
                                expected_exit_egress=expected_exit_egress,
                                ca_bundle=ca_bundle,
                                acme_mode=acme_mode,
                                timeout=int(config.get("TRAFFIC_TIMEOUT", 30)),
                                path_verdicts=path_verdicts,
                            ),
                            timeout_s=25.0,
                            interval_s=2.5,
                        )

                if active_quota_checker is None:
                    def active_quota_checker(_cid: str, _pl: str) -> Dict[str, Any]:
                        q_uname = f"live_q_{placement.replace('-', '_')}_{uuid.uuid4().hex[:6]}"
                        q_limit = 600_000
                        q_u = _create_ephemeral_user(panel_client, q_uname, [client_squad], traffic_limit_bytes=q_limit)
                        q_uuid = str(q_u.get("uuid") or q_u.get("id") or "")
                        ephemeral_user_uuids.append(q_uuid)
                        placement_user_uuids.append(q_uuid)
                        rc_qr, out_qr, err_qr = _ssh_run_panel_cli(
                            panel_ssh,
                            f"cascade reapply {shlex.quote(_cid)} --yes",
                            lease_token=panel_lease_token,
                        )
                        if rc_qr != 0:
                            raise RuntimeError(f"cascade reapply quota user failed rc={rc_qr}: {out_qr}\n{err_qr}")
                        _wait_nodes_ready(panel_client)

                        qx_entries, qm_parsed = _fetch_live_subs(config.panel_domain, str(q_u["shortUuid"]), ssl_ctx)
                        q_user_before = _user_used_bytes(panel_client.get_user_by_username(q_uname))
                        trunk_before = _user_used_bytes(panel_client.get_user_by_username(trunk_service_name)) if trunk_service_name else 0
                        udp_blocked = _udp443_blocked_verdict(path_verdicts, entry_ssh.host) is not None

                        with tempfile.TemporaryDirectory(prefix="gw-cas-quota-") as td_q_s:
                            td_q = Path(td_q_s)
                            ob_dir = _select_xray_entry(qx_entries, "VLESS-REALITY", cascade_only=False)
                            ob_cas = _select_xray_entry(qx_entries, "VLESS-REALITY", cascade_only=True)
                            hy_m, hy_grp = _select_mihomo_proxy(qm_parsed, "HYSTERIA2", cascade_only=True)

                            # 1. Direct leg (~360 KB < 600 KB) -> must stay ACTIVE
                            def _run_direct_leg() -> int:
                                p_dir, s_dir, _ = _start_xray_socks(ob_dir, acme_mode=acme_mode, tmp_dir=td_q)
                                try:
                                    return _curl_download_bytes(f"socks5h://127.0.0.1:{s_dir}", 360_000)
                                finally:
                                    _stop_proc(p_dir)

                            dir_bytes = _retry_on_transient(_run_direct_leg, timeout_s=20.0, interval_s=2.5)
                            time.sleep(8.0)
                            mid_u = panel_client.get_user_by_username(q_uname)
                            if mid_u.get("status") != "ACTIVE":
                                raise RuntimeError(f"User became {mid_u.get('status')} after direct leg alone ({dir_bytes}B)")

                            # 2. Open persistent Mihomo HY2 QUIC association before exhausting quota (when UDP/443 reachable)
                            m_proc: Optional[subprocess.Popen] = None
                            ctrl_udp = None
                            ev_b: Dict[str, Any] = {}
                            ev_a: Dict[str, Any] = {}
                            reply_a: Optional[bytes] = None
                            observe_s = 0.0 if udp_blocked else 20.0
                            try:
                                if not udp_blocked:
                                    m_proc, m_port, _ = _start_mihomo_mixed(qm_parsed, str(hy_m["name"]), hy_grp, ca_bundle=ca_bundle, tmp_dir=td_q)
                                    ctrl_udp = _socks5_udp_open(m_port)
                                    m_before = f"GOWAVE-QUIC-BEFORE-{uuid.uuid4().hex[:8]}"
                                    pkt_b, _, _ = build_quic_vn_trigger_packet(m_before)
                                    small_b = f"GOWAVE-QUIC:{m_before}".encode("ascii")
                                    cap_b = _start_payload_capture(exit_target_ssh, "udp and dst port 443 and dst host 1.1.1.1", direction="out", ascii_dump=True)
                                    _socks5_udp_send_once(ctrl_udp, "1.1.1.1", 443, small_b, wait_reply_s=0.5)
                                    _socks5_udp_send_once(ctrl_udp, "1.1.1.1", 443, small_b, wait_reply_s=0.4)
                                    _socks5_udp_send_once(ctrl_udp, "1.1.1.1", 443, pkt_b, wait_reply_s=2.0)
                                    ev_b = _stop_payload_capture(exit_target_ssh, cap_b, marker=m_before)
                                    if not ev_b.get("marker_seen"):
                                        raise RuntimeError(f"Open QUIC pre-limit marker {m_before!r} was not seen on Exit")

                                # 3. Cascade leg (~360 KB) pushing sum past 600 KB -> LIMITED
                                p_cas, s_cas, _ = _start_xray_socks(ob_cas, acme_mode=acme_mode, tmp_dir=td_q)
                                try:
                                    cas_bytes = _curl_download_bytes(f"socks5h://127.0.0.1:{s_cas}", 360_000)
                                finally:
                                    _stop_proc(p_cas)

                                deadline = time.time() + 90.0
                                lim_u: Dict[str, Any] = {}
                                while time.time() < deadline:
                                    cur_u = panel_client.get_user_by_username(q_uname)
                                    if cur_u.get("status") == "LIMITED":
                                        lim_u = cur_u
                                        break
                                    time.sleep(2.5)
                                if lim_u.get("status") != "LIMITED":
                                    raise RuntimeError(f"Combined quota user {q_uname} did not reach LIMITED within 90s")

                                _wait_nodes_ready(panel_client)
                                q_user_after = _user_used_bytes(lim_u)
                                trunk_after = _user_used_bytes(panel_client.get_user_by_username(trunk_service_name)) if trunk_service_name else 0
                                user_delta = max(0, q_user_after - q_user_before)
                                double_charged = evaluate_quota_usage(user_delta, total_transferred=dir_bytes + cas_bytes)

                                # 4. Verify fresh connections fail on BOTH Direct and Cascade
                                fresh_dir_blocked = False
                                fresh_cas_blocked = False
                                blk_deadline = time.time() + 25.0
                                while time.time() < blk_deadline and not (fresh_dir_blocked and fresh_cas_blocked):
                                    pf1 = pf2 = None
                                    try:
                                        pf1, sf1, _ = _start_xray_socks(ob_dir, acme_mode=acme_mode, tmp_dir=td_q)
                                        try:
                                            _curl_egress_via_proxy(f"socks5h://127.0.0.1:{sf1}", timeout=8)
                                        except Exception:
                                            fresh_dir_blocked = True
                                        pf2, sf2, _ = _start_xray_socks(ob_cas, acme_mode=acme_mode, tmp_dir=td_q)
                                        try:
                                            _curl_egress_via_proxy(f"socks5h://127.0.0.1:{sf2}", timeout=8)
                                        except Exception:
                                            fresh_cas_blocked = True
                                    finally:
                                        _stop_proc(pf1)
                                        _stop_proc(pf2)
                                    if not (fresh_dir_blocked and fresh_cas_blocked):
                                        time.sleep(2.0)
                                if not (fresh_dir_blocked and fresh_cas_blocked):
                                    raise RuntimeError(f"Fresh connections remained active after LIMITED: direct_blocked={fresh_dir_blocked} cascade_blocked={fresh_cas_blocked}")

                                # 5. Observe already-open HY2 QUIC session over bounded window (when UDP/443 reachable)
                                if not udp_blocked and ctrl_udp is not None:
                                    time.sleep(observe_s)
                                    m_after = f"GOWAVE-QUIC-AFTER-{uuid.uuid4().hex[:8]}"
                                    pkt_a, _, _ = build_quic_vn_trigger_packet(m_after)
                                    small_a = f"GOWAVE-QUIC:{m_after}".encode("ascii")
                                    cap_a = _start_payload_capture(exit_target_ssh, "udp and dst port 443 and dst host 1.1.1.1", direction="out", ascii_dump=True)
                                    _socks5_udp_send_once(ctrl_udp, "1.1.1.1", 443, small_a, wait_reply_s=0.5)
                                    _socks5_udp_send_once(ctrl_udp, "1.1.1.1", 443, small_a, wait_reply_s=0.4)
                                    reply_a = _socks5_udp_send_once(ctrl_udp, "1.1.1.1", 443, pkt_a, wait_reply_s=2.0)
                                    ev_a = _stop_payload_capture(exit_target_ssh, cap_a, marker=m_after)
                            finally:
                                if ctrl_udp is not None:
                                    ctrl_udp[1].close()
                                    ctrl_udp[0].close()
                                _stop_proc(m_proc)

                        if udp_blocked:
                            open_quic_info: Dict[str, Any] = {
                                "status": "INCOMPLETE",
                                "unmeasured_reason": "udp_path_blocked",
                                "observe_seconds": 0,
                            }
                        else:
                            open_quic_info = {
                                "observe_seconds": observe_s,
                                "before_delivered": bool(ev_b.get("marker_seen")),
                                "continued_on_open_quic": bool(ev_a.get("marker_seen") or reply_a),
                                "exit_marker_after_seen": bool(ev_a.get("marker_seen")),
                            }

                        return {
                            "limited": True,
                            "trunk_double_charged": double_charged,
                            "direct_bytes": dir_bytes,
                            "cascade_bytes": cas_bytes,
                            "user_used_bytes": user_delta,
                            "trunk_used_delta_bytes": max(0, trunk_after - trunk_before),
                            "fresh_direct_blocked": fresh_dir_blocked,
                            "fresh_cascade_blocked": fresh_cas_blocked,
                            "open_quic": open_quic_info,
                        }

                if active_outage_checker is None:
                    def active_outage_checker(_cid: str, _pl: str) -> Dict[str, Any]:
                        res_stop = exit_target_ssh.run("systemctl stop gowave-node.service", timeout=30)
                        if not res_stop.ok:
                            raise RuntimeError(f"Failed stopping gowave-node on Exit {exit_target_ssh.host}: {res_stop.stderr}")
                        leaked = False
                        try:
                            with tempfile.TemporaryDirectory(prefix="gw-cas-outage-") as td_o:
                                ob_o = _select_xray_entry(x_entries, "VLESS-REALITY", cascade_only=True)
                                p_o, s_o, _ = _start_xray_socks(ob_o, acme_mode=acme_mode, tmp_dir=Path(td_o))
                                try:
                                    egress_o = _curl_egress_via_proxy(f"socks5h://127.0.0.1:{s_o}", timeout=12)
                                    leaked = bool(egress_o)
                                except Exception:
                                    leaked = False
                                finally:
                                    _stop_proc(p_o)
                        finally:
                            exit_target_ssh.run("systemctl start gowave-node.service", timeout=30)
                            _wait_nodes_ready(panel_client)
                        return {"fallback_leaked": leaked}

            if active_probe_runner is not None:
                verified_list: List[str] = []
                result.transports_verified[cid] = verified_list
                for engine in ("xray", "mihomo"):
                    for tr in CASCADE_TRANSPORTS:
                        try:
                            pdata = active_probe_runner(cid, engine, tr)
                        except RuntimeError as exc:
                            msg = str(exc)
                            if f"{engine}:{tr}" not in msg:
                                raise RuntimeError(f"{cid} {engine}:{tr}: {msg}") from exc
                            raise
                        if pdata.get("status") == "INCOMPLETE":
                            any_incomplete = True
                            verified_list.append(f"{engine}:{tr}:INCOMPLETE")
                        else:
                            if not pdata.get("ok"):
                                raise RuntimeError(f"Live probe failed ({cid}, {engine}, {tr}): {pdata!r}")
                            verified_list.append(f"{engine}:{tr}")
                        if tr == "HYSTERIA2" and "udp443" in pdata:
                            result.udp443_observations.append({
                                "cascade_id": cid,
                                "engine": engine,
                                **pdata["udp443"],
                            })
            else:
                result.transports_verified[cid] = list(CASCADE_TRANSPORTS)

            if active_quota_checker is not None:
                qdata = active_quota_checker(cid, placement)
                if not qdata.get("limited") or qdata.get("trunk_double_charged"):
                    raise RuntimeError(f"Combined quota check failed for {cid}: {qdata!r}")
                result.quota_result[cid] = qdata
                if "open_quic" in qdata:
                    result.open_quic_observation[cid] = qdata["open_quic"]
                    if (qdata["open_quic"] or {}).get("status") == "INCOMPLETE":
                        any_incomplete = True

            if active_outage_checker is not None:
                odata = active_outage_checker(cid, placement)
                if odata.get("fallback_leaked"):
                    raise RuntimeError(f"Trunk outage fell back to DIRECT for {cid}: {odata!r}")
                result.outage_fail_closed = True

            result.placements_verified.append(placement)

            if panel_client is not None:
                for u_uuid in reversed(placement_user_uuids):
                    _delete_user_quiet(panel_client, u_uuid)
                    if u_uuid in ephemeral_user_uuids:
                        ephemeral_user_uuids.remove(u_uuid)
            rm_err = _remove_cascade_safe(cid)
            if rm_err:
                raise RuntimeError(f"Failed removing placement cascade {rm_err}")
            if cid in created_ids:
                created_ids.remove(cid)

        result.status = "INCOMPLETE" if any_incomplete else "PASS"
    except Exception as exc:
        result.status = "FAIL"
        result.error = str(exc)
    finally:
        cleanup_errors: List[str] = []
        if panel_client is not None:
            for u_uuid in reversed(ephemeral_user_uuids):
                _delete_user_quiet(panel_client, u_uuid)
        for cid in reversed(created_ids):
            rm_err = _remove_cascade_safe(cid)
            if rm_err:
                cleanup_errors.append(rm_err)
        if cleanup_errors:
            result.rollback_clean = False
            if result.error:
                result.error += "; rollback errors: " + "; ".join(cleanup_errors)
            else:
                result.error = "rollback errors: " + "; ".join(cleanup_errors)
                if result.status == "PASS":
                    result.status = "FAIL"
        else:
            result.rollback_clean = True

    return result.to_dict()
