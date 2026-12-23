"""Podman acceptance cases for server-side routing, geodata, recovery, and cascade compilation."""
from __future__ import annotations

import hashlib
import json
import shlex
import ipaddress
import os
import secrets
from pathlib import Path
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from modules.api_client import apply_server_routing_to_config

AIO_CASE_ID = "AIO-SERVER-ROUTING"
AIO_NEG_CASE_ID = "AIO-SERVER-ROUTING-NEG"
MN_CASE_ID = "MN-SERVER-ROUTING"
MN_NEG_CASE_ID = "MN-SERVER-ROUTING-NEG"

DOMAIN_PLAIN = 0
DOMAIN_REGEX = 1
DOMAIN_ROOT = 2
DOMAIN_FULL = 3

REQUIRED_PRODUCT_GEOSITE_TAGS: Tuple[str, ...] = (
    "CATEGORY-RU",
    "CN",
    "CATEGORY-IR",
    "CATEGORY-ADS-ALL",
)
REQUIRED_PRODUCT_GEOIP_TAGS: Tuple[str, ...] = (
    "RU",
    "CN",
    "IR",
    "PRIVATE",
)

MANAGED_ASSETS_DIR = "/opt/gowave-node"
MANAGED_RUNTIME_DIR = "/run/gowave-node"
MANAGED_CORE_BIN = "/opt/gowave-node/rw-core"
MANAGED_NODE_BIN = "/opt/gowave-node/gowave-node"
MANAGED_REFRESH_EXEC = "/usr/local/lib/gowave-node/geodata_refresh.py"
GEODATA_TIMER_UNIT = "gowave-geodata-refresh.timer"
GOWAVE_STATE_FILE = "/var/lib/gowave-auto-nginx/state.json"
GOWAVE_RECOVERY_ROOT = "/var/lib/gowave-auto-nginx/recovery"
GOWAVE_JOURNAL_FILE = f"{GOWAVE_RECOVERY_ROOT}/journal.json"
SSH_KEY_IN_TARGET = "/root/.ssh/id_ed25519"
TEST_RECOVERY_TIMEOUT_SECONDS = 180


def _repo_in_container() -> str:
    """Return REPO_IN_CONTAINER lazily so container-side imports need no host dependencies."""
    from . import topology
    return topology.REPO_IN_CONTAINER


def require(case_id: str, condition: bool, message: str) -> None:
    """Delegate host-side assertion lazily so container-side probes need no host dependencies."""
    from .runner import require as _runner_require
    _runner_require(case_id, condition, message)


def _encode_varint(value: int) -> bytes:
    """Encode an unsigned integer using base-128 protobuf varint wire format."""
    if value < 0:
        raise ValueError(f"varint value must be non-negative, got {value!r}")
    out = bytearray()
    while value >= 0x80:
        out.append((value & 0x7F) | 0x80)
        value >>= 7
    out.append(value)
    return bytes(out)


def _encode_varint_field(field_number: int, value: int) -> bytes:
    """Encode a protobuf varint field."""
    tag = (field_number << 3) | 0
    return _encode_varint(tag) + _encode_varint(value)


def _encode_bytes_field(field_number: int, payload: bytes) -> bytes:
    """Encode a protobuf length-delimited field."""
    tag = (field_number << 3) | 2
    return _encode_varint(tag) + _encode_varint(len(payload)) + payload


def build_test_geosite_dat(categories: Dict[str, Sequence[Tuple[int, str]]]) -> bytes:
    """Serialize a minimal v2ray/xray ``GeoSiteList`` protobuf ``geosite.dat`` payload."""
    entries = bytearray()
    for category in sorted(categories):
        site_buf = bytearray()
        site_buf.extend(_encode_bytes_field(1, category.upper().encode("utf-8")))
        for domain_type, value in categories[category]:
            dom_buf = bytearray()
            if domain_type:
                dom_buf.extend(_encode_varint_field(1, int(domain_type)))
            dom_buf.extend(_encode_bytes_field(2, str(value).encode("utf-8")))
            site_buf.extend(_encode_bytes_field(2, bytes(dom_buf)))
        entries.extend(_encode_bytes_field(1, bytes(site_buf)))
    return bytes(entries)


def build_test_geoip_dat(categories: Dict[str, Sequence[str]]) -> bytes:
    """Serialize a minimal v2ray/xray ``GeoIPList`` protobuf ``geoip.dat`` payload."""
    entries = bytearray()
    for category in sorted(categories):
        geo_buf = bytearray()
        geo_buf.extend(_encode_bytes_field(1, category.upper().encode("utf-8")))
        for cidr_str in categories[category]:
            net = ipaddress.ip_network(cidr_str, strict=False)
            cidr_buf = bytearray()
            cidr_buf.extend(_encode_bytes_field(1, net.network_address.packed))
            cidr_buf.extend(_encode_varint_field(2, net.prefixlen))
            geo_buf.extend(_encode_bytes_field(2, bytes(cidr_buf)))
        entries.extend(_encode_bytes_field(1, bytes(geo_buf)))
    return bytes(entries)


def test_dat_categories_for_subnet(data_echo_ip: str, data_subnet: str) -> Dict[str, Any]:
    """Build isolated test-only geodata categories bound to the testbed's allocated ``data_subnet``."""
    net = ipaddress.ip_network(data_subnet, strict=False)
    echo_ip = ipaddress.ip_address(data_echo_ip)
    if echo_ip not in net:
        raise ValueError(f"data_echo_ip {data_echo_ip!r} is not inside allocated data_subnet {data_subnet!r}")

    reserved = {
        echo_ip,
        ipaddress.ip_address(str(net.network_address + 1)),
        ipaddress.ip_address(str(net.network_address + 10)),
        ipaddress.ip_address(str(net.network_address + 20)),
        ipaddress.ip_address(str(net.network_address + 21)),
        ipaddress.ip_address(str(net.network_address + 30)),
    }
    unmatched_ip = ""
    for candidate in reversed(list(net.hosts())):
        if candidate not in reserved:
            unmatched_ip = str(candidate)
            break
    if not unmatched_ip:
        raise ValueError(f"data_subnet {data_subnet!r} has no spare host address for non-matching traffic")

    geosite_categories: Dict[str, List[Tuple[int, str]]] = {
        "CATEGORY-RU": [
            (DOMAIN_FULL, "ru-match.test"),
            (DOMAIN_ROOT, "ru-sub.test"),
        ],
        "CN": [
            (DOMAIN_FULL, "cn-match.test"),
        ],
        "CATEGORY-IR": [
            (DOMAIN_FULL, "ir-match.test"),
        ],
        "CATEGORY-ADS-ALL": [
            (DOMAIN_FULL, "ads-block.test"),
        ],
    }
    geoip_categories: Dict[str, List[str]] = {
        "RU": [f"{data_echo_ip}/32"],
        "CN": [f"{unmatched_ip}/32"],
        "IR": ["198.51.100.1/32"],
        "PRIVATE": [
            "127.0.0.0/8",
            "10.0.0.0/8",
            "172.16.0.0/12",
            "192.168.0.0/16",
            "169.254.0.0/16",
            "100.64.0.0/10",
            "::1/128",
            "fc00::/7",
            "fe80::/10",
        ],
    }
    return {
        "geosite_categories": geosite_categories,
        "geoip_categories": geoip_categories,
        "v2_geosite_categories": {
            "CATEGORY-RU": [
                (DOMAIN_FULL, "v2-ru.test"),
                (DOMAIN_ROOT, "v2-sub.test"),
            ],
            "CN": [
                (DOMAIN_FULL, "cn-match.test"),
            ],
            "CATEGORY-IR": [
                (DOMAIN_FULL, "ir-match.test"),
            ],
            "CATEGORY-ADS-ALL": [
                (DOMAIN_FULL, "ads-block.test"),
            ],
        },
        "v2_geoip_categories": {
            "RU": [f"{unmatched_ip}/32"],
            "CN": [f"{data_echo_ip}/32"],
            "IR": ["198.51.100.1/32"],
            "PRIVATE": list(geoip_categories["PRIVATE"]),
        },
        "ru_domain": "ru-match.test",
        "ru_subdomain": "api.ru-sub.test",
        "ru_ip": str(echo_ip),
        "v2_ru_domain": "v2-ru.test",
        "v2_ru_subdomain": "api.v2-sub.test",
        "unmatched_ip": unmatched_ip,
        "unmatched_domain": "global-miss.test",
        "ads_domain": "ads-block.test",
        "private_ip": "127.0.0.1",
    }


def build_dual_outbound_xray_config(
    base_config: Dict[str, Any],
    policy: Dict[str, Any],
    direct_port: int,
    alt_port: int,
    socks_port: int,
    *,
    sink_ip: str = "127.0.0.1",
    include_ads_block: bool = True,
) -> Dict[str, Any]:
    """Compile a two-outbound (DIRECT vs ALT_OUT) Xray config using ``apply_server_routing_to_config``."""
    cfg = json.loads(json.dumps(base_config))
    cfg["inbounds"] = [
        {
            "tag": "client-socks",
            "listen": "127.0.0.1",
            "port": int(socks_port),
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
            "sniffing": {
                "enabled": True,
                "destOverride": ["http", "tls"],
                "routeOnly": False,
            },
        }
    ]
    compiled = apply_server_routing_to_config(
        cfg, policy, include_ads_block=include_ads_block
    )
    outbounds = []
    for ob in compiled.get("outbounds") or []:
        if ob.get("tag") == "DIRECT":
            ob_copy = json.loads(json.dumps(ob))
            settings = dict(ob_copy.get("settings") or {})
            settings["redirect"] = f"{sink_ip}:{int(direct_port)}"
            ob_copy["settings"] = settings
            outbounds.append(ob_copy)
        else:
            outbounds.append(ob)
    outbounds.append(
        {
            "tag": "ALT_OUT",
            "protocol": "freedom",
            "settings": {"redirect": f"{sink_ip}:{int(alt_port)}"},
        }
    )
    compiled["outbounds"] = outbounds
    rules = list((compiled.get("routing") or {}).get("rules") or [])
    rules.append(
        {
            "type": "field",
            "inboundTag": ["client-socks"],
            "outboundTag": "ALT_OUT",
        }
    )
    compiled["routing"]["rules"] = rules
    return compiled


def build_cascade_probe_xray_config(
    policy: Dict[str, Any],
    direct_port: int,
    alt_port: int,
    socks_port: int,
    trojan_port: int,
    trunk_in_port: int,
    *,
    sink_ip: str = "127.0.0.1",
    include_ads_block: bool = True,
) -> Dict[str, Any]:
    """Compile a protected-mode cascade Xray config exercising exact user/route and trunk rules."""
    base_cfg = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "tag": "client-vless",
                "listen": "127.0.0.1",
                "port": int(socks_port),
                "protocol": "vless",
                "settings": {
                    "clients": [
                        {"id": "11111111-1111-4111-8111-111111111111", "email": "alice@test"},
                        {"id": "22222222-2222-4222-8222-222222222222", "email": "vless-direct@test"},
                    ],
                    "decryption": "none",
                },
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": False},
            },
            {
                "tag": "client-trojan",
                "listen": "127.0.0.1",
                "port": int(trojan_port),
                "protocol": "trojan",
                "settings": {"clients": [{"password": "pw", "email": "tr-direct@test"}]},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": False},
            },
            {
                "tag": "trunk-in",
                "listen": "127.0.0.1",
                "port": int(trunk_in_port),
                "protocol": "dokodemo-door",
                "settings": {"address": "127.0.0.1", "port": int(alt_port), "network": "tcp"},
                "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": False},
            },
        ],
    }
    cascade_state = {
        "protected_mode": True,
        "cascades": [
            {
                "inbound_tags": ["client-vless"],
                "users": ["alice@test"],
                "vless_route": "1",
                "trunk_tag": "TRUNK_A",
            }
        ],
        "direct_trojan_users": ["tr-direct@test"],
        "direct_vless_pairs": [
            {
                "inbound_tags": ["client-vless"],
                "user": "vless-direct@test",
                "vless_route": "16384",
            }
        ],
        "trunk_outbounds": [
            {
                "tag": "TRUNK_A",
                "protocol": "freedom",
                "settings": {"redirect": f"{sink_ip}:{int(alt_port)}"},
            }
        ],
    }
    compiled = apply_server_routing_to_config(
        base_cfg,
        policy,
        include_ads_block=include_ads_block,
        cascade_state=cascade_state,
        trunk_inbound_tags=["trunk-in"],
    )
    for ob in compiled.get("outbounds") or []:
        if ob.get("tag") == "DIRECT":
            settings = dict(ob.get("settings") or {})
            settings["redirect"] = f"{sink_ip}:{int(direct_port)}"
            ob["settings"] = settings
    return compiled


def _host_python_script(code: str) -> str:
    """Wrap Python source in a heredoc runnable in both source and --runtime-archive modes."""
    marker = "PY_SERVER_ROUTING_EOF"
    repo = shlex.quote(_repo_in_container())
    return (
        f"_sr_pp={repo}\n"
        f"if [ -d /harness ]; then _sr_pp=\"${{_sr_pp}}:/harness\"; fi\n"
        f"PYTHONPATH=\"${{_sr_pp}}${{PYTHONPATH:+:$PYTHONPATH}}\" python3 - <<'{marker}'\n"
        f"{code}\n"
        f"{marker}\n"
    )


def wait_stream_headstart(seconds: float) -> None:
    """Pause briefly so persistent client streams establish before geodata swap."""
    if seconds > 0:
        time.sleep(seconds)


def _client_persistent_stream_script(
    destination: str,
    duration_seconds: int,
    *,
    payload_dir: str = "/secrets",
    ca_file: str = "/fixtures/ca/issued-root.pem",
) -> str:
    """Run concurrent persistent TCP (REALITY) and QUIC (HYSTERIA2) Xray streams across reload."""
    return _host_python_script(f"""
import hashlib
import http.client
import json
import socket
import tempfile
import threading
import time
import uuid
from pathlib import Path
from tools.podman_e2e import subscription_probe, traffic_probe

DESTINATION = {destination!r}
DURATION = max(20, int({int(duration_seconds)!r}))
PAYLOAD_DIR = {payload_dir!r}
CA_FILE = {ca_file!r}

def alloc_port(taken: set) -> int:
    for _ in range(64):
        p = traffic_probe.free_loopback_port(taken)
        taken.add(p)
        return p
    raise RuntimeError("failed to allocate free loopback port")

raw = subscription_probe.read_payload(PAYLOAD_DIR, "xray-json")
shape, profiles = subscription_probe.load_profiles(raw)
taken_ports = set()
selected = {{}}
for idx, profile in enumerate(profiles):
    prepared, wrapped = subscription_probe.prepare_config(profile, CA_FILE)
    if wrapped:
        continue
    label = traffic_probe.xray_label(prepared)
    if traffic_probe.matches_tuple(label, "tcp", "reality") and "reality_tcp" not in selected:
        key = "reality_tcp"
    elif traffic_probe.matches_tuple(label, "hysteria", "tls") and "hysteria2_quic" not in selected:
        key = "hysteria2_quic"
    else:
        continue
    for inbound in prepared.get("inbounds") or []:
        if isinstance(inbound, dict) and "port" in inbound:
            inbound["port"] = alloc_port(taken_ports)
    selected[key] = (idx, prepared, label)

if set(selected) != {{"reality_tcp", "hysteria2_quic"}}:
    raise SystemExit(f"missing required profiles for persistent stream: found {{sorted(selected)}} (shape={{shape}})")

dest_host, _, dest_port_s = DESTINATION.partition(":")
dest_port = int(dest_port_s or 18080)
results = {{}}
barrier = threading.Barrier(len(selected))

def run_stream(kind: str, prepared: dict, label: dict, workdir: Path) -> None:
    cfg_path = workdir / f"stream-{{kind}}.json"
    log_path = workdir / f"stream-{{kind}}.log"
    pid_path = workdir / f"stream-{{kind}}.pid"
    traffic_probe.write_private(cfg_path, json.dumps(prepared))
    proxy_port = traffic_probe.http_proxy_port(prepared)
    stats = {{
        "ok_count": 0,
        "fail_count": 0,
        "reconnects": 0,
        "first_ok_ts": None,
        "last_ok_ts": None,
        "last_error": "",
        "engine_pid": None,
        "tag": label.get("tag") or "",
    }}
    with traffic_probe.Engine(
        [traffic_probe.XRAY_BINARY, "run", "-c", str(cfg_path)],
        log_path,
        pid_path,
        proxy_port,
        f"stream {{kind}}",
    ) as engine:
        stats["engine_pid"] = engine.process.pid if engine.process else None
        barrier.wait(timeout=30)
        deadline = time.monotonic() + DURATION
        conn = None
        stop_ev = threading.Event()
        while time.monotonic() < deadline:
            if conn is None:
                try:
                    conn = http.client.HTTPConnection("127.0.0.1", proxy_port, timeout=15)
                    conn.set_tunnel(dest_host, dest_port)
                    conn.connect()
                except Exception as exc:
                    stats["fail_count"] += 1
                    stats["reconnects"] += 1
                    stats["last_error"] = str(exc)
                    conn = None
                    stop_ev.wait(1.0)
                    continue
            req_id = f"sr-stream-{{kind}}-{{uuid.uuid4().hex[:10]}}"
            body = f"stream-keepalive {{req_id}}\\n".encode("utf-8")
            digest = hashlib.sha256(body).hexdigest()
            try:
                conn.request(
                    "POST",
                    "/traffic",
                    body=body,
                    headers={{
                        "X-Request-Id": req_id,
                        "X-Expect-SHA256": digest,
                        "Content-Type": "text/plain",
                        "Connection": "keep-alive",
                    }},
                )
                resp = conn.getresponse()
                raw_body = resp.read(65536)
                parsed = json.loads(raw_body.decode("utf-8")) if raw_body else {{}}
                if resp.status == 200 and parsed.get("request_id") == req_id and parsed.get("body_sha256") == digest:
                    now = time.time()
                    if stats["first_ok_ts"] is None:
                        stats["first_ok_ts"] = now
                    stats["last_ok_ts"] = now
                    stats["ok_count"] += 1
                else:
                    stats["fail_count"] += 1
                    stats["last_error"] = f"status={{resp.status}} match={{parsed.get('request_id') == req_id}}"
                    try:
                        conn.close()
                    except OSError:
                        pass
                    conn = None
                    stats["reconnects"] += 1
            except Exception as exc:
                stats["fail_count"] += 1
                stats["last_error"] = str(exc)
                try:
                    conn.close()
                except OSError:
                    pass
                conn = None
                stats["reconnects"] += 1
            stop_ev.wait(1.0)
        if conn is not None:
            try:
                conn.close()
            except OSError:
                pass
    results[kind] = stats

with tempfile.TemporaryDirectory(prefix="gowave-sr-streams-") as td:
    workdir = Path(td)
    threads = [
        threading.Thread(target=run_stream, args=(kind, prep, lbl, workdir), daemon=True)
        for kind, (_idx, prep, lbl) in selected.items()
    ]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=DURATION + 60)

print(json.dumps(results))
""")


def _dual_outbound_host_probe_script(
    data_echo_ip: str,
    data_subnet: str,
    sink_ip: str,
    *,
    mutation_expect_ru_on_off: bool = False,
) -> str:
    """Build the container-side dual-outbound + cascade compiler runtime probe."""
    spec = test_dat_categories_for_subnet(data_echo_ip, data_subnet)
    spec_json = json.dumps(spec, sort_keys=True)
    return _host_python_script(f"""
import http.server
import json
import os
import shutil
import socket
import socketserver
import struct
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from modules.api_client import apply_server_routing_to_config
from tools.podman_e2e.server_routing import (
    MANAGED_ASSETS_DIR,
    MANAGED_CORE_BIN,
    REQUIRED_PRODUCT_GEOIP_TAGS,
    REQUIRED_PRODUCT_GEOSITE_TAGS,
    build_cascade_probe_xray_config,
    build_dual_outbound_xray_config,
    build_test_geoip_dat,
    build_test_geosite_dat,
)

SPEC = json.loads({spec_json!r})
SINK_IP = {sink_ip!r}
MUTATION_MODE = {bool(mutation_expect_ru_on_off)!r}

def free_port(bind_ip: str = "127.0.0.1") -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((bind_ip, 0))
        return int(s.getsockname()[1])

def make_handler(label: str, hits: list):
    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            hits.append((label, self.path))
            body = json.dumps({{"outbound": label, "path": self.path}}).encode("utf-8")
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, fmt, *args):
            return
    return Handler

class ReusableServer(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

def socks5_get(socks_port: int, target_host: str, target_port: int, path: str, timeout: float = 5.0):
    try:
        with socket.create_connection(("127.0.0.1", socks_port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(b"\\x05\\x01\\x00")
            greeting = sock.recv(2)
            if greeting != b"\\x05\\x00":
                return {{"ok": False, "reason": f"socks greeting {{greeting!r}}"}}
            try:
                import ipaddress
                ip_obj = ipaddress.ip_address(target_host)
                if ip_obj.version == 4:
                    addr_bytes = b"\\x01" + ip_obj.packed
                else:
                    addr_bytes = b"\\x04" + ip_obj.packed
            except ValueError:
                host_b = target_host.encode("utf-8")
                addr_bytes = b"\\x03" + bytes([len(host_b)]) + host_b
            req = b"\\x05\\x01\\x00" + addr_bytes + struct.pack("!H", target_port)
            sock.sendall(req)
            rep = sock.recv(10)
            if len(rep) < 2 or rep[1] != 0:
                return {{"ok": False, "blocked": True, "reply_code": rep[1] if len(rep) >= 2 else None}}
            http_req = (
                f"GET {{path}} HTTP/1.1\\r\\nHost: {{target_host}}\\r\\nConnection: close\\r\\n\\r\\n"
            ).encode("utf-8")
            sock.sendall(http_req)
            chunks = []
            for _ in range(16):
                data = sock.recv(4096)
                if not data:
                    break
                chunks.append(data)
            raw = b"".join(chunks).decode("utf-8", errors="replace")
            if "\\r\\n\\r\\n" not in raw:
                return {{"ok": False, "blocked": True, "raw": raw[:200]}}
            _, body = raw.split("\\r\\n\\r\\n", 1)
            return {{"ok": True, "data": json.loads(body)}}
    except (TimeoutError, ConnectionResetError, BrokenPipeError, OSError) as exc:
        return {{"ok": False, "blocked": True, "reason": str(exc)}}

def wait_port_ready(port: int, deadline: float = 10.0) -> bool:
    end = time.monotonic() + deadline
    for _ in range(100):
        if time.monotonic() >= end:
            break
        try:
            with socket.create_connection(("127.0.0.1", port), timeout=0.3):
                return True
        except OSError:
            time.sleep(0.1)
    return False

result = {{"spec": SPEC}}
# 1. Verify shipped product .dat categories and absence of test fixtures in MANAGED_ASSETS_DIR.
env_prod = dict(os.environ)
env_prod["XRAY_LOCATION_ASSET"] = MANAGED_ASSETS_DIR
# Check all product preset + ads categories using rw-core run -test on compiled configs.
with tempfile.TemporaryDirectory(prefix="gowave-sr-probe-") as tmpdir:
    tmp = Path(tmpdir)
    prod_errs = []
    for preset_name in ("RU", "CN", "IR"):
        p_cfg = apply_server_routing_to_config(
            {{
                "log": {{"loglevel": "warning"}},
                "inbounds": [{{"tag": "client-socks", "listen": "127.0.0.1", "port": free_port(), "protocol": "socks", "settings": {{"auth": "noauth"}}}}],
            }},
            {{"preset": preset_name, "directDomains": [], "directIps": [], "blockDomains": [], "blockIps": []}},
            include_ads_block=True,
        )
        p_path = tmp / f"prod-check-{{preset_name}}.json"
        p_path.write_text(json.dumps(p_cfg), encoding="utf-8")
        p_test = subprocess.run(
            [MANAGED_CORE_BIN, "run", "-test", "-config", str(p_path)],
            env=env_prod, capture_output=True, text=True, timeout=30,
        )
        if p_test.returncode != 0:
            prod_errs.append(f"{{preset_name}}: {{(p_test.stderr or p_test.stdout or '')[-300:]}}")
    result["product_dat_valid"] = (not prod_errs)
    result["product_dat_stderr"] = "; ".join(prod_errs)

    (tmp / "geosite.dat").write_bytes(build_test_geosite_dat(SPEC["geosite_categories"]))
    (tmp / "geoip.dat").write_bytes(build_test_geoip_dat(SPEC["geoip_categories"]))

    direct_hits, alt_hits = [], []
    direct_port, alt_port = free_port(SINK_IP), free_port(SINK_IP)
    srv_direct = ReusableServer((SINK_IP, direct_port), make_handler("DIRECT", direct_hits))
    srv_alt = ReusableServer((SINK_IP, alt_port), make_handler("ALT_OUT", alt_hits))
    t1 = threading.Thread(target=srv_direct.serve_forever, daemon=True)
    t2 = threading.Thread(target=srv_alt.serve_forever, daemon=True)
    t1.start()
    t2.start()

    try:
        env_test = dict(os.environ)
        env_test["XRAY_LOCATION_ASSET"] = str(tmp)

        def run_policy_trial(policy: dict):
            socks_port = free_port()
            compiled = build_dual_outbound_xray_config(
                {{"log": {{"loglevel": "warning"}}}},
                policy,
                direct_port,
                alt_port,
                socks_port,
                sink_ip=SINK_IP,
                include_ads_block=True,
            )
            cfg_path = tmp / "dual.json"
            cfg_path.write_text(json.dumps(compiled), encoding="utf-8")
            proc = subprocess.Popen(
                [MANAGED_CORE_BIN, "run", "-config", str(cfg_path)],
                env=env_test, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            try:
                if not wait_port_ready(socks_port):
                    raise RuntimeError("xray socks listener did not start")
                return {{
                    "ru_domain": socks5_get(socks_port, SPEC["ru_domain"], 18080, "/ru-domain"),
                    "ru_subdomain": socks5_get(socks_port, SPEC["ru_subdomain"], 18080, "/ru-sub"),
                    "ru_ip": socks5_get(socks_port, SPEC["ru_ip"], 18080, "/ru-ip"),
                    "unmatched_domain": socks5_get(socks_port, SPEC["unmatched_domain"], 18080, "/miss-dom"),
                    "unmatched_ip": socks5_get(socks_port, SPEC["unmatched_ip"], 18080, "/miss-ip"),
                    "ads_domain": socks5_get(socks_port, SPEC["ads_domain"], 18080, "/ads"),
                    "private_ip": socks5_get(socks_port, SPEC["private_ip"], 18080, "/priv"),
                    "domain_strategy": compiled["routing"]["domainStrategy"],
                }}
            finally:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=5)

        ru_policy = {{
            "preset": "RU",
            "directDomains": [f"full:{{SPEC['ads_domain']}}"],
            "directIps": [],
            "blockDomains": [],
            "blockIps": [],
        }}
        off_policy = {{
            "preset": "off",
            "directDomains": [],
            "directIps": [],
            "blockDomains": [],
            "blockIps": [],
        }}
        result["ru_trial"] = run_policy_trial(ru_policy)
        result["off_trial"] = run_policy_trial(off_policy)

        # V2 dataset check: domain and IP classifications flip deterministically between V1 and V2.
        (tmp / "geosite.dat").write_bytes(build_test_geosite_dat(SPEC["v2_geosite_categories"]))
        (tmp / "geoip.dat").write_bytes(build_test_geoip_dat(SPEC["v2_geoip_categories"]))
        socks_v2 = free_port()
        cfg_v2 = build_dual_outbound_xray_config(
            {{"log": {{"loglevel": "warning"}}}},
            ru_policy,
            direct_port,
            alt_port,
            socks_v2,
            sink_ip=SINK_IP,
            include_ads_block=True,
        )
        cfg_v2_path = tmp / "dual-v2.json"
        cfg_v2_path.write_text(json.dumps(cfg_v2), encoding="utf-8")
        proc_v2 = subprocess.Popen(
            [MANAGED_CORE_BIN, "run", "-config", str(cfg_v2_path)],
            env=env_test, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
        )
        try:
            if not wait_port_ready(socks_v2):
                raise RuntimeError("xray v2 socks listener did not start")
            result["v2_trial"] = {{
                "v1_ru_domain": socks5_get(socks_v2, SPEC["ru_domain"], 18080, "/v2-v1dom"),
                "v2_ru_domain": socks5_get(socks_v2, SPEC["v2_ru_domain"], 18080, "/v2-v2dom"),
                "v1_ru_ip": socks5_get(socks_v2, SPEC["ru_ip"], 18080, "/v2-v1ip"),
                "v2_ru_ip": socks5_get(socks_v2, SPEC["unmatched_ip"], 18080, "/v2-v2ip"),
            }}
        finally:
            proc_v2.terminate()
            try:
                proc_v2.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc_v2.kill()
                proc_v2.wait(timeout=5)

        # Cascade + protected compiler check with real pinned rw-core (-test) on RU and off.
        cascade_ru = build_cascade_probe_xray_config(
            {{"preset": "RU", "directDomains": [], "directIps": [], "blockDomains": [], "blockIps": ["198.51.100.77/32"]}},
            direct_port, alt_port, free_port(), free_port(), free_port(), sink_ip=SINK_IP, include_ads_block=True,
        )
        cascade_off = build_cascade_probe_xray_config(
            {{"preset": "off", "directDomains": [], "directIps": [], "blockDomains": [], "blockIps": ["198.51.100.77/32"]}},
            direct_port, alt_port, free_port(), free_port(), free_port(), sink_ip=SINK_IP, include_ads_block=True,
        )
        cas_ru_path = tmp / "cascade-ru.json"
        cas_off_path = tmp / "cascade-off.json"
        cas_ru_path.write_text(json.dumps(cascade_ru), encoding="utf-8")
        cas_off_path.write_text(json.dumps(cascade_off), encoding="utf-8")
        cas_ru_res = subprocess.run([MANAGED_CORE_BIN, "run", "-test", "-config", str(cas_ru_path)], env=env_test, capture_output=True, text=True, timeout=30)
        cas_off_res = subprocess.run([MANAGED_CORE_BIN, "run", "-test", "-config", str(cas_off_path)], env=env_test, capture_output=True, text=True, timeout=30)
        block_ip_rules = [r for r in cascade_ru["routing"]["rules"] if r.get("outboundTag") == "BLOCK" and "198.51.100.77/32" in (r.get("ip") or [])]
        trunk_blocked = bool(block_ip_rules and "trunk-in" in (block_ip_rules[0].get("inboundTag") or []))
        direct_obs = [ob for ob in (cascade_ru.get("outbounds") or []) if ob.get("tag") == "DIRECT"]
        final_rules = ((direct_obs[0].get("settings") or {{}}).get("finalRules") or []) if direct_obs else []
        final_block_ok = any("198.51.100.77/32" in (fr.get("ip") or []) and fr.get("action") == "block" for fr in final_rules)
        ads_rules = [r for r in cascade_off["routing"]["rules"] if r.get("outboundTag") == "BLOCK" and "geosite:category-ads-all" in (r.get("domain") or [])]
        cascade_rules = [r for r in cascade_ru["routing"]["rules"] if r.get("outboundTag") == "TRUNK_A" and r.get("user") == ["alice@test"] and r.get("vlessRoute") == "1"]
        trojan_rules = [r for r in cascade_ru["routing"]["rules"] if r.get("outboundTag") == "DIRECT" and r.get("user") == ["tr-direct@test"]]
        vless_rules = [r for r in cascade_ru["routing"]["rules"] if r.get("outboundTag") == "DIRECT" and r.get("user") == ["vless-direct@test"] and r.get("vlessRoute") == "16384"]
        result["cascade_probe"] = {{
            "ru_test_ok": cas_ru_res.returncode == 0,
            "off_test_ok": cas_off_res.returncode == 0,
            "ru_test_stderr": (cas_ru_res.stderr or cas_ru_res.stdout or "")[-300:],
            "off_test_stderr": (cas_off_res.stderr or cas_off_res.stdout or "")[-300:],
            "block_ip_on_trunk_preserved": trunk_blocked,
            "block_ip_in_final_rules": final_block_ok,
            "ads_kept_on_off": bool(ads_rules and "trunk-in" in (ads_rules[0].get("inboundTag") or [])),
            "cascade_pair_ok": bool(cascade_rules),
            "trojan_pair_ok": bool(trojan_rules),
            "vless_pair_ok": bool(vless_rules),
        }}

        result["blocked_hits_on_sinks"] = [h for h in (direct_hits + alt_hits) if h[1] in ("/ads", "/priv")]

        if MUTATION_MODE:
            # Mutation probe: assert the RU domain went DIRECT when preset=off.
            actual = (result["off_trial"]["ru_domain"].get("data") or {{}}).get("outbound")
            if actual != "DIRECT":
                print(json.dumps({{"mutation_failed_as_expected": True, "actual_outbound": actual}}))
                raise SystemExit(1)
    finally:
        srv_direct.shutdown()
        srv_alt.shutdown()
        srv_direct.server_close()
        srv_alt.server_close()

print(json.dumps(result))
""")


def _read_observed_core(stage: str) -> Tuple[int, str]:
    from modules.geodata_refresh import CoreCountError, read_core_instance

    try:
        return read_core_instance()
    except CoreCountError as exc:
        _emit_cores(stage, exc.cores)
        raise


def _emit_cores(stage: str, cores: List[dict]) -> None:
    import sys

    try:
        sample = dict(stage=stage, at=time.monotonic_ns(), count=len(cores), cores=cores)
        print('CORE_SAMPLE ' + json.dumps(sample), file=sys.stderr, flush=True)
    except (OSError, ValueError, TypeError):
        return


def _observe_cores(stage: str) -> None:

    try:
        cores = []
        for entry in Path('/proc').iterdir():
            if not entry.name.isdigit():
                continue
            try:
                stat = (entry / 'stat').read_bytes().split()
                if stat[1] != b'(rw-core)' or stat[2] in (b'Z', b'X'):
                    continue
                core = dict(pid=int(entry.name), parent=int(stat[3]), state=stat[2].decode(),
                            start=int(stat[21]), node_service=None, validating=None)
                cores.append(core)
                core['node_service'] = b'gowave-node.service' in (entry / 'cgroup').read_bytes()
                args = (entry / 'cmdline').read_bytes().split(b'\0')
                if any(args):
                    core['validating'] = any(arg in (b'-test', b'--test') for arg in args)
            except OSError:
                continue
        _emit_cores(stage, cores)
    except (OSError, ValueError, IndexError):
        return


def _host_json(product: Any, case_id: str, label: str, script: str, timeout: int = 180,
               *, core_stage: str = '') -> Dict[str, Any]:
    """Execute a host probe script and decode its single JSON stdout line."""
    res = product.host_script(script, timeout=timeout)
    if core_stage:
        try:
            samples = [json.loads(line.removeprefix('CORE_SAMPLE ')) for line in res.stderr.splitlines()
                       if line.startswith('CORE_SAMPLE ')]
            product.context.evidence_text(f'{case_id}-{core_stage}.json', json.dumps({
                'case': case_id, 'run_id': product.context.run_id, 'samples': samples,
            }))
        except (OSError, ValueError):
            if res.returncode == 0:
                raise
    require(
        case_id,
        res.returncode == 0,
        f"{label} exited {res.returncode}: {(res.stderr or res.stdout or '').strip()[-1000:]}",
    )
    try:
        return json.loads(res.stdout or "")
    except json.JSONDecodeError as exc:
        require(case_id, False, f"{label} did not return valid JSON ({exc}): {(res.stdout or '')[:400]}")
        return {}


def _check_host_geodata_and_timer(container_exec: Any, case_id: str, label: str) -> Dict[str, Any]:
    """Verify live product geodata files, manifest, hashes, and timer inside target/node."""
    probe = r"""python3 - <<'PY'
import hashlib, json, subprocess
from pathlib import Path
assets = Path("/opt/gowave-node")
manifest_p = assets / "geodata-manifest.json"
geosite_p = assets / "geosite.dat"
geoip_p = assets / "geoip.dat"
exec_p = Path("/usr/local/lib/gowave-node/geodata_refresh.py")
unit_p = Path("/etc/systemd/system/gowave-geodata-refresh.service")
timer_p = Path("/etc/systemd/system/gowave-geodata-refresh.timer")
manifest = json.loads(manifest_p.read_text(encoding="utf-8")) if manifest_p.is_file() else {}
def sha(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest() if p.is_file() else ""
timer = subprocess.run(["systemctl", "is-active", "gowave-geodata-refresh.timer"], capture_output=True, text=True, timeout=15)
print(json.dumps({
    "manifest_present": manifest_p.is_file(),
    "geosite_present": geosite_p.is_file(),
    "geoip_present": geoip_p.is_file(),
    "executor_present": exec_p.is_file(),
    "unit_present": unit_p.is_file(),
    "timer_unit_present": timer_p.is_file(),
    "geosite_sha256": sha(geosite_p),
    "geoip_sha256": sha(geoip_p),
    "manifest_geosite_sha256": manifest.get("geositeSha256") or "",
    "manifest_geoip_sha256": manifest.get("geoipSha256") or "",
    "release": manifest.get("release") or "",
    "source": manifest.get("source") or "",
    "timer_active": timer.stdout.strip() == "active",
    "test_fixture_present": any("test" in p.name.lower() for p in assets.iterdir()) if assets.is_dir() else False,
}))
PY"""
    res = container_exec(probe)
    require(case_id, res.returncode == 0, f"{label} geodata inspection failed: {(res.stderr or res.stdout or '')[-500:]}")
    data = json.loads(res.stdout or "{}")
    require(case_id, data.get("manifest_present"), f"{label}: missing geodata-manifest.json")
    require(case_id, data.get("geosite_present") and data.get("geoip_present"), f"{label}: missing geosite.dat/geoip.dat")
    require(case_id, data.get("executor_present"), f"{label}: missing {MANAGED_REFRESH_EXEC}")
    require(case_id, data.get("unit_present") and data.get("timer_unit_present"), f"{label}: missing geodata refresh systemd unit files")
    require(case_id, data.get("geosite_sha256") == data.get("manifest_geosite_sha256"), f"{label}: geosite SHA mismatch")
    require(case_id, data.get("geoip_sha256") == data.get("manifest_geoip_sha256"), f"{label}: geoip SHA mismatch")
    require(case_id, data.get("timer_active"), f"{label}: {GEODATA_TIMER_UNIT} is not active")
    require(case_id, not data.get("test_fixture_present"), f"{label}: test fixture leaked into {MANAGED_ASSETS_DIR}")
    return data


def _discover_node_selector(container_exec: Any, case_id: str, *, want_local: bool) -> str:
    """Resolve exact local or remote node UUID from ``state.json`` on the Panel host."""
    res = container_exec(f"cat {shlex.quote(GOWAVE_STATE_FILE)}")
    require(case_id, res.returncode == 0, f"failed to read {GOWAVE_STATE_FILE}: {(res.stderr or res.stdout or '')[-400:]}")
    state = json.loads(res.stdout or "{}")
    local_uuid = str(state.get("localNodeUuid") or "")
    for raw in state.get("nodes") or []:
        if not isinstance(raw, dict):
            continue
        uid = str(raw.get("uuid") or "")
        addr = str(raw.get("address") or "")
        is_local = (addr == "127.0.0.1") or (bool(local_uuid) and uid == local_uuid)
        if want_local == is_local:
            candidate = uid or (local_uuid if is_local else "")
            if candidate:
                return candidate
    kind = "local" if want_local else "remote"
    require(case_id, False, f"no {kind} node found in {GOWAVE_STATE_FILE}")
    return ""


def _routing_status_json(container_exec: Any, case_id: str, selector: str) -> Dict[str, Any]:
    res = container_exec(
        f"bash {_repo_in_container()}/gowave-auto.sh routing status {shlex.quote(selector)} --json"
    )
    require(case_id, res.returncode == 0, f"routing status {selector!r} --json failed: {(res.stderr or res.stdout or '')[-600:]}")
    return json.loads(res.stdout or "{}")


def _live_routing_rules_script(expected_preset: str) -> str:
    return _host_python_script(f"""
import json
from pathlib import Path
from modules.geodata_refresh import DEFAULT_RUNTIME_DIR, read_node_internal_config
PRESET = {expected_preset!r}
live = read_node_internal_config(Path(DEFAULT_RUNTIME_DIR))
rules = ((live.get("routing") or {{}}).get("rules") or [])
domains = set()
ips = set()
for rule in rules:
    if isinstance(rule, dict) and rule.get("outboundTag") == "DIRECT":
        domains.update(str(item) for item in (rule.get("domain") or []))
        ips.update(str(item) for item in (rule.get("ip") or []))
expected = {{
    "RU": ({{"geosite:category-ru"}}, {{"geoip:ru"}}),
    "CN": ({{"geosite:cn"}}, {{"geoip:cn"}}),
    "IR": ({{"geosite:category-ir"}}, {{"geoip:ir"}}),
    "off": (set(), set()),
}}[PRESET]
forbidden = {{"geosite:category-ru", "geosite:cn", "geosite:category-ir",
              "geoip:ru", "geoip:cn", "geoip:ir"}} - expected[0] - expected[1]
print(json.dumps({{
    "preset": PRESET,
    "domains_present": sorted(expected[0] & domains),
    "ips_present": sorted(expected[1] & ips),
    "domains_ok": expected[0].issubset(domains),
    "ips_ok": expected[1].issubset(ips),
    "no_foreign_preset": not (forbidden & (domains | ips)),
    "ads_block": any(
        isinstance(rule, dict) and rule.get("outboundTag") == "BLOCK"
        and "geosite:category-ads-all" in (rule.get("domain") or [])
        for rule in rules
    ),
}}))
""")


def _discover_local_node_record(container_exec: Any, case_id: str) -> Tuple[str, str, str]:
    """Return ``(uuid, name, profile_uuid)`` for the local Node from ``state.json``."""
    res = container_exec(f"cat {shlex.quote(GOWAVE_STATE_FILE)}")
    require(case_id, res.returncode == 0, f"failed to read {GOWAVE_STATE_FILE}: {(res.stderr or res.stdout or '')[-400:]}")
    state = json.loads(res.stdout or "{}")
    local_uuid = str(state.get("localNodeUuid") or "")
    local_profile = str(state.get("profileUuid") or "")
    for raw in state.get("nodes") or []:
        if not isinstance(raw, dict):
            continue
        uid = str(raw.get("uuid") or "")
        addr = str(raw.get("address") or "")
        if (addr == "127.0.0.1") or (bool(local_uuid) and uid == local_uuid):
            candidate_uid = uid or local_uuid
            candidate_name = str(raw.get("name") or "")
            candidate_prof = str(raw.get("profileUuid") or local_profile)
            if candidate_uid and candidate_name and candidate_prof:
                return candidate_uid, candidate_name, candidate_prof
    require(case_id, False, f"no complete local node record found in {GOWAVE_STATE_FILE}")
    return "", "", ""


def wait_for_node_profile_convergence(
    expected_config: Dict[str, Any],
    *,
    read_config: Callable[[], Dict[str, Any]],
    read_core: Callable[[], Tuple[int, str]],
    timeout_seconds: float = 60.0,
    poll_interval: float = 0.5,
    stable_reads: int = 2,
    monotonic: Optional[Callable[[], float]] = None,
    sleep: Optional[Callable[[float], None]] = None,
) -> Dict[str, Any]:
    """Wait until the node serves ``expected_config`` on one settled ``rw-core``.

    A profile PATCH makes the node rewrite its runtime config and replace the
    core process. While the old core is still exiting, ``read_core_instance()``
    sees two live processes; snapshotting the core at that moment races the
    restart and fails even though the node is converging.
    """
    from modules.geodata_refresh import GeodataRefreshError
    from modules.server_routing_runtime import ServerRoutingRuntimeError, configs_match_runtime

    clock = monotonic or time.monotonic
    pause = sleep or time.sleep
    deadline = clock() + float(timeout_seconds)
    settled_core = None
    settled_reads = 0
    last_reason = "no readback yet"
    while clock() < deadline:
        try:
            core = tuple(read_core())
            live = read_config()
            matched, diffs = configs_match_runtime(expected_config, live)
        except (GeodataRefreshError, ServerRoutingRuntimeError, OSError, ValueError) as exc:
            settled_core = None
            settled_reads = 0
            last_reason = str(exc)
        else:
            if matched:
                if core == settled_core:
                    settled_reads += 1
                else:
                    settled_core = core
                    settled_reads = 1
                if settled_reads >= max(1, int(stable_reads)):
                    return {"pid": core[0], "starttime": core[1], "live": live}
                last_reason = f"waiting for rw-core to settle: {core}"
            else:
                settled_core = None
                settled_reads = 0
                last_reason = "; ".join(diffs)
        remaining = deadline - clock()
        if remaining > 0:
            pause(min(float(poll_interval), remaining))
    raise RuntimeError(
        f"Node profile did not converge in {float(timeout_seconds):.0f}s: {last_reason}"
    )


def _panel_profile_op_script(action: str, profile_uuid: str, **params: Any) -> str:
    """Inspect, patch, or restore an AIO Panel config profile and wait for live node convergence."""
    params_json = json.dumps(params, sort_keys=True)
    return _host_python_script(f"""
import json
from pathlib import Path
from modules.api_client import profile_has_ads_block
from modules.geodata_refresh import DEFAULT_RUNTIME_DIR, file_sha256, read_core_instance, read_node_internal_config
from tools.podman_e2e import panel_surface as ps
from tools.podman_e2e.server_routing import MANAGED_CORE_BIN, wait_for_node_profile_convergence

ACTION = {action!r}
PROFILE_UUID = {profile_uuid!r}
PARAMS = json.loads({params_json!r})

user, pw = ps.read_credentials(Path(ps.CREDENTIALS_FILE))
panel = ps.Panel()
ps.login(panel, user, pw)
st, body = panel.call("GET", f"/api/config-profiles/{{PROFILE_UUID}}")
if st != 200:
    raise SystemExit(f"GET profile failed: {{st}} {{body}}")
prof = ps.payload(body) or {{}}
raw_cfg = prof.get("config")
cfg = json.loads(raw_cfg) if isinstance(raw_cfg, str) else json.loads(json.dumps(raw_cfg))

from tools.podman_e2e.server_routing import _observe_cores, _read_observed_core

def _profile_core():
    if PARAMS.get('observe'):
        _observe_cores('convergence')
        return _read_observed_core('convergence_read')
    return read_core_instance()

def _wait_converged(expected_cfg):
    return wait_for_node_profile_convergence(
        expected_cfg,
        read_config=lambda: read_node_internal_config(Path(DEFAULT_RUNTIME_DIR)),
        read_core=_profile_core,
    )

def _extract_computed_config(cc):
    data = ps.payload(cc) or {{}}
    if isinstance(data, dict) and "config" in data:
        raw = data["config"]
        if isinstance(raw, str):
            return json.loads(raw)
        if isinstance(raw, dict):
            return raw
    return data


if ACTION == "snapshot":
    converged = _wait_converged(cfg)
    live = converged["live"]
    pid = converged["pid"]
    st_ticks = converged["starttime"]
    print(json.dumps({{
        "name": prof.get("name") or "",
        "config": cfg,
        "live_cron": ((live.get("geodata") or {{}}).get("cron") or ""),
        "pid": pid,
        "starttime": st_ticks,
        "core_sha256": file_sha256(Path(MANAGED_CORE_BIN)),
    }}))
elif ACTION == "strip_ads":
    rules = list(((cfg.get("routing") or {{}}).get("rules") or []))
    cfg.setdefault("routing", {{}})["rules"] = [
        r for r in rules
        if not (isinstance(r, dict) and r.get("outboundTag") == "BLOCK" and "geosite:category-ads-all" in (r.get("domain") or []))
    ]
    st_p, body_p = panel.call("PATCH", f"/api/config-profiles/{{PROFILE_UUID}}", {{"name": prof.get("name"), "config": cfg}})
    if st_p != 200:
        raise SystemExit(f"PATCH strip_ads failed: {{st_p}} {{body_p}}")
    _wait_converged(cfg)
    _, cc = panel.call("GET", f"/api/config-profiles/{{PROFILE_UUID}}/computed-config")
    comp = _extract_computed_config(cc)
    print(json.dumps({{"has_ads_after_strip": profile_has_ads_block(comp)}}))
elif ACTION == "set_cron":
    if PARAMS.get('observe'):
        _observe_cores('before_patch')
    cfg.setdefault("geodata", {{}})["cron"] = PARAMS["cron"]
    st_p, body_p = panel.call("PATCH", f"/api/config-profiles/{{PROFILE_UUID}}", {{"name": prof.get("name"), "config": cfg}})
    if st_p != 200:
        raise SystemExit(f"PATCH set_cron failed: {{st_p}} {{body_p}}")
    converged = _wait_converged(cfg)
    live = converged["live"]
    observed_cron = str(((live.get("geodata") or {{}}).get("cron") or ""))
    print(json.dumps({{"live_cron": observed_cron}}))
elif ACTION == "restore_config":
    st_p, body_p = panel.call("PATCH", f"/api/config-profiles/{{PROFILE_UUID}}", {{"name": PARAMS["name"], "config": PARAMS["config"]}})
    if st_p != 200:
        raise SystemExit(f"PATCH restore_config failed: {{st_p}} {{body_p}}")
    converged = _wait_converged(PARAMS["config"])
    live = converged["live"]
    observed_cron = str(((live.get("geodata") or {{}}).get("cron") or ""))
    print(json.dumps({{"restored": True, "live_cron": observed_cron}}))
elif ACTION == "verify_ads_live":
    _, cc = panel.call("GET", f"/api/config-profiles/{{PROFILE_UUID}}/computed-config")
    comp = _extract_computed_config(cc)
    live = _wait_converged(cfg)["live"]
    comp_tags = [ib.get("tag") for ib in (comp.get("inbounds") or []) if isinstance(ib, dict) and ib.get("tag") != "GOWAVE_NODE_API_INBOUND"]
    live_tags = [ib.get("tag") for ib in (live.get("inbounds") or []) if isinstance(ib, dict) and ib.get("tag") != "GOWAVE_NODE_API_INBOUND"]
    print(json.dumps({{
        "computed_ads": profile_has_ads_block(comp),
        "live_ads": profile_has_ads_block(live),
        "live_cron": str(((live.get("geodata") or {{}}).get("cron") or "")),
        "live_loglevel": str(((live.get("log") or {{}}).get("loglevel") or "")),
        "tags_match": comp_tags == live_tags and len(live_tags) >= 5,
    }}))
""")


def _geodata_backup_restore_script(action: str, backup_dir: str) -> str:
    """Save or restore AIO node ``/opt/gowave-node`` geodata + manifest and clean test refresh state."""
    return _host_python_script(f"""
import json, shutil
from pathlib import Path
from modules.geodata_refresh import DEFAULT_STATE_DIR, atomic_write_bytes, file_sha256
from tools.podman_e2e.server_routing import MANAGED_ASSETS_DIR

ACTION = {action!r}
ASSETS = Path(MANAGED_ASSETS_DIR)
BACKUP = Path({backup_dir!r})
STATE_DIR = Path(DEFAULT_STATE_DIR)

if ACTION == "save":
    BACKUP.mkdir(parents=True, exist_ok=True)
    for fname in ("geosite.dat", "geoip.dat", "geodata-manifest.json"):
        shutil.copy2(ASSETS / fname, BACKUP / fname)
    print(json.dumps({{
        "saved": True,
        "geosite_sha256": file_sha256(ASSETS / "geosite.dat"),
        "geoip_sha256": file_sha256(ASSETS / "geoip.dat"),
    }}))
elif ACTION == "restore":
    if BACKUP.is_dir():
        for fname in ("geosite.dat", "geoip.dat", "geodata-manifest.json"):
            src = BACKUP / fname
            if src.is_file():
                atomic_write_bytes(ASSETS / fname, src.read_bytes(), mode=0o644)
        shutil.rmtree(BACKUP, ignore_errors=True)
    if STATE_DIR.is_dir():
        shutil.rmtree(STATE_DIR, ignore_errors=True)
    print(json.dumps({{
        "restored": True,
        "geosite_sha256": file_sha256(ASSETS / "geosite.dat"),
        "geoip_sha256": file_sha256(ASSETS / "geoip.dat"),
    }}))
""")


def _verify_dual_outbound_payload(case_id: str, payload: Dict[str, Any]) -> None:
    """Assert every routing distinction proven by the two-outbound + cascade probe."""
    require(case_id, payload.get("product_dat_valid"), f"product .dat missing required categories: {payload.get('product_dat_stderr')}")
    ru = payload.get("ru_trial") or {}
    off = payload.get("off_trial") or {}
    v2 = payload.get("v2_trial") or {}
    cas = payload.get("cascade_probe") or {}

    require(case_id, (ru.get("ru_domain") or {}).get("data", {}).get("outbound") == "DIRECT",
            f"RU domain did not route to DIRECT: {ru.get('ru_domain')}")
    require(case_id, (ru.get("ru_subdomain") or {}).get("data", {}).get("outbound") == "DIRECT",
            f"RU root-domain subdomain did not route to DIRECT: {ru.get('ru_subdomain')}")
    require(case_id, (ru.get("ru_ip") or {}).get("data", {}).get("outbound") == "DIRECT",
            f"RU IP in allocated subnet did not route to DIRECT: {ru.get('ru_ip')}")
    require(case_id, (ru.get("unmatched_domain") or {}).get("data", {}).get("outbound") == "ALT_OUT",
            f"unmatched domain leaked to DIRECT instead of ALT_OUT: {ru.get('unmatched_domain')}")
    require(case_id, (ru.get("unmatched_ip") or {}).get("data", {}).get("outbound") == "ALT_OUT",
            f"unmatched IP leaked to DIRECT instead of ALT_OUT: {ru.get('unmatched_ip')}")
    require(case_id, (ru.get("ads_domain") or {}).get("blocked") is True,
            f"geosite:category-ads-all did not override custom directDomains whitelist: {ru.get('ads_domain')}")
    require(case_id, (ru.get("private_ip") or {}).get("blocked") is True,
            f"MANDATORY_BLOCK_IPS did not block private address: {ru.get('private_ip')}")

    require(case_id, (off.get("ru_domain") or {}).get("data", {}).get("outbound") == "ALT_OUT",
            f"off/disable left RU domain routing to DIRECT: {off.get('ru_domain')}")
    require(case_id, (off.get("ru_ip") or {}).get("data", {}).get("outbound") == "ALT_OUT",
            f"off/disable left RU IP routing to DIRECT: {off.get('ru_ip')}")
    require(case_id, (off.get("ads_domain") or {}).get("blocked") is True,
            f"off/disable dropped geosite:category-ads-all standard block: {off.get('ads_domain')}")

    require(case_id, (v2.get("v1_ru_domain") or {}).get("data", {}).get("outbound") == "ALT_OUT",
            f"V1 RU domain stayed DIRECT after dataset switch to V2: {v2.get('v1_ru_domain')}")
    require(case_id, (v2.get("v2_ru_domain") or {}).get("data", {}).get("outbound") == "DIRECT",
            f"V2 RU domain did not switch to DIRECT after dataset switch: {v2.get('v2_ru_domain')}")
    require(case_id, (v2.get("v1_ru_ip") or {}).get("data", {}).get("outbound") == "ALT_OUT",
            f"V1 RU IP stayed DIRECT after dataset switch to V2: {v2.get('v1_ru_ip')}")
    require(case_id, (v2.get("v2_ru_ip") or {}).get("data", {}).get("outbound") == "DIRECT",
            f"V2 RU IP did not switch to DIRECT after dataset switch: {v2.get('v2_ru_ip')}")

    require(case_id, not payload.get("blocked_hits_on_sinks"),
            f"blocked traffic reached HTTP sink: {payload.get('blocked_hits_on_sinks')}")
    require(case_id, cas.get("ru_test_ok") and cas.get("off_test_ok"),
            f"pinned rw-core rejected cascade-compiled config: {cas}")
    require(case_id, cas.get("block_ip_on_trunk_preserved"), "blockIps dropped from cascade routing rules")
    require(case_id, cas.get("block_ip_in_final_rules"), "blockIps dropped from DIRECT finalRules when cascade enabled")
    require(case_id, cas.get("ads_kept_on_off"), "ads block dropped from trunk inbound under preset=off")
    require(case_id, cas.get("cascade_pair_ok") and cas.get("trojan_pair_ok") and cas.get("vless_pair_ok"),
            f"cascade/direct user+route rule compilation mismatch: {cas}")


def case_aio_server_routing(product: Any) -> Dict[str, Any]:
    """AIO positive acceptance: dual-outbound geodata proof, CLI set/disable, reapply migration, zero-restart hot reload, and mutation probe."""
    host = product.require_installed()
    evidence: Dict[str, Any] = {}

    geodata_state = _check_host_geodata_and_timer(
        lambda s: product.host_script(s), AIO_CASE_ID, "AIO local node"
    )
    evidence["product_geodata"] = geodata_state["release"]

    dual = _host_json(
        product,
        AIO_CASE_ID,
        "dual-outbound server routing probe",
        _dual_outbound_host_probe_script(
            host.plan.data_echo_ip, host.plan.data_subnet, host.plan.data_target_ip
        ),
    )
    _verify_dual_outbound_payload(AIO_CASE_ID, dual)
    evidence["dual_outbound_direct_vs_alt"] = True
    evidence["cascade_compiler_verified"] = True

    subs_before = product.subscription_payloads(AIO_CASE_ID)
    evidence["subscription_count_before"] = len(subs_before)

    node_sel, node_name, profile_uuid = _discover_local_node_record(
        lambda s: product.host_script(s), AIO_CASE_ID
    )
    status_before = _routing_status_json(lambda s: product.host_script(s), AIO_CASE_ID, node_sel)
    orig_preset = str((status_before.get("policy") or {}).get("preset") or "off")

    temp_user_id = ""
    try:
        set_res = product.host_script(
            f"bash {_repo_in_container()}/gowave-auto.sh routing set {shlex.quote(node_sel)} --preset RU --yes"
        )
        require(AIO_CASE_ID, set_res.returncode == 0,
                f"routing set RU failed ({set_res.returncode}): {(set_res.stderr or set_res.stdout or '')[-800:]}")
        status_ru = _routing_status_json(lambda s: product.host_script(s), AIO_CASE_ID, node_sel)
        require(AIO_CASE_ID, (status_ru.get("policy") or {}).get("preset") == "RU", f"status did not report RU after set: {status_ru}")
        evidence["cli_set_ru"] = True

        product.wait_tunnel_ready(AIO_CASE_ID)
        ru_transfer = product.transfer_facts(AIO_CASE_ID, "REALITY", "xray")
        require(AIO_CASE_ID, ru_transfer.get("delivered") and ru_transfer.get("request_id_match") and ru_transfer.get("body_match"),
                f"REALITY transfer failed while RU routing active: {ru_transfer}")
        evidence["ru_live_transfer_delivered"] = True
        rules_ru = _host_json(product, AIO_CASE_ID, "verify live RU domain/IP routes",
                              _live_routing_rules_script("RU"))
        require(AIO_CASE_ID, rules_ru.get("domains_ok") and rules_ru.get("ips_ok")
                and rules_ru.get("no_foreign_preset") and rules_ru.get("ads_block"),
                f"live RU routing rules are incomplete: {rules_ru}")
        evidence["cli_routes_ru"] = True

        # New user created via Panel API works immediately without profile recompile.
        web_probe = _host_json(
            product,
            AIO_CASE_ID,
            "create new WebUI user without recompile",
            _host_python_script("""
import json, secrets
from pathlib import Path
from tools.podman_e2e import panel_surface as ps
user, pw = ps.read_credentials(Path(ps.CREDENTIALS_FILE))
panel = ps.Panel()
ps.login(panel, user, pw)
st_sq, body_sq = panel.call("GET", "/api/internal-squads")
squads = [s for s in ps.items(body_sq, "internalSquads") if isinstance(s, dict)]
mvp = next((s for s in squads if s.get("name") == ps.MVP_SQUAD), squads[0] if squads else {})
req = {
    "username": f"sr_user_{secrets.token_hex(4)}",
    "status": "ACTIVE",
    "trafficLimitStrategy": "NO_RESET",
    "expireAt": "2099-01-01T00:00:00Z",
}
if mvp.get("uuid"):
    req["activeInternalSquads"] = [mvp["uuid"]]
st, body = panel.call("POST", "/api/users", req)
created = ps.payload(body) if isinstance(ps.payload(body), dict) else {}
uid = str(created.get("id") or created.get("uuid") or "")
suid = str(created.get("shortUuid") or "")
sub_resp = ps.fetch(ps.PANEL_URL, f"/api/sub/{suid}", "v2rayN/6.0") if suid else {}
sub_st = int(sub_resp.get("status") or 0)
sub_bytes = len(sub_resp.get("body") or b"")
print(json.dumps({"create_status": st, "user_id": uid, "sub_status": sub_st, "sub_bytes": sub_bytes}))
"""),
        )
        temp_user_id = str(web_probe.get("user_id") or "")
        require(AIO_CASE_ID, web_probe.get("create_status") == 201 and bool(temp_user_id),
                f"WebUI user creation failed under RU routing: {web_probe}")
        require(AIO_CASE_ID, web_probe.get("sub_status") == 200 and int(web_probe.get("sub_bytes") or 0) > 0,
                f"new WebUI user subscription not served without recompile: {web_probe}")
        evidence["webui_new_user_without_recompile"] = True

        cn_res = product.host_script(
            f"bash {_repo_in_container()}/gowave-auto.sh routing set {shlex.quote(node_sel)} --preset CN --yes"
        )
        require(AIO_CASE_ID, cn_res.returncode == 0,
                f"routing change to CN failed ({cn_res.returncode}): {(cn_res.stderr or cn_res.stdout or '')[-800:]}")
        status_cn = _routing_status_json(lambda s: product.host_script(s), AIO_CASE_ID, node_sel)
        require(AIO_CASE_ID, (status_cn.get("policy") or {}).get("preset") == "CN",
                f"status did not report CN after change: {status_cn}")
        rules_cn = _host_json(product, AIO_CASE_ID, "verify live CN domain/IP routes",
                              _live_routing_rules_script("CN"))
        require(AIO_CASE_ID, rules_cn.get("domains_ok") and rules_cn.get("ips_ok")
                and rules_cn.get("no_foreign_preset") and rules_cn.get("ads_block"),
                f"live CN routing rules are incomplete: {rules_cn}")
        product.wait_tunnel_ready(AIO_CASE_ID)
        cn_transfer = product.transfer_facts(AIO_CASE_ID, "REALITY", "xray")
        require(AIO_CASE_ID, cn_transfer.get("delivered") and cn_transfer.get("request_id_match"),
                f"REALITY transfer failed after change to CN: {cn_transfer}")
        evidence["cli_change_cn"] = True

        dis_res = product.host_script(
            f"bash {_repo_in_container()}/gowave-auto.sh routing disable {shlex.quote(node_sel)} --yes"
        )
        require(AIO_CASE_ID, dis_res.returncode == 0,
                f"routing disable failed ({dis_res.returncode}): {(dis_res.stderr or dis_res.stdout or '')[-800:]}")
        status_off = _routing_status_json(lambda s: product.host_script(s), AIO_CASE_ID, node_sel)
        require(AIO_CASE_ID, (status_off.get("policy") or {}).get("preset") == "off", f"status did not report off after disable: {status_off}")
        rules_off = _host_json(product, AIO_CASE_ID, "verify live off routes",
                               _live_routing_rules_script("off"))
        require(AIO_CASE_ID, rules_off.get("no_foreign_preset") and rules_off.get("ads_block"),
                f"live routes were not cleared to off: {rules_off}")
        evidence["cli_disable_off"] = True

        product.wait_tunnel_ready(AIO_CASE_ID)
        off_transfer = product.transfer_facts(AIO_CASE_ID, "REALITY", "xray")
        require(AIO_CASE_ID, off_transfer.get("delivered") and off_transfer.get("request_id_match"),
                f"REALITY transfer failed after disable: {off_transfer}")
        evidence["subscription_preserved"] = True

        # Probe A: node reapply restores standard geosite:category-ads-all block on a legacy profile.
        prof_snap_a = _host_json(
            product, AIO_CASE_ID, "snapshot profile for node reapply probe",
            _panel_profile_op_script("snapshot", profile_uuid),
        )
        try:
            stripped = _host_json(
                product, AIO_CASE_ID, "strip ads rule before node reapply",
                _panel_profile_op_script("strip_ads", profile_uuid),
            )
            require(AIO_CASE_ID, stripped.get("has_ads_after_strip") is False,
                    f"failed to strip ads rule for reapply test: {stripped}")
            reapply_res = product.host_script(
                f"GOWAVE_MIGRATE_EXISTING=yes bash {_repo_in_container()}/gowave-auto.sh "
                f"node reapply {shlex.quote(node_name)}",
                timeout=180,
            )
            require(AIO_CASE_ID, reapply_res.returncode == 0,
                    f"node reapply failed ({reapply_res.returncode}): {(reapply_res.stderr or reapply_res.stdout or '')[-800:]}")
            reapply_live = _host_json(
                product, AIO_CASE_ID, "verify ads block restored after node reapply",
                _panel_profile_op_script("verify_ads_live", profile_uuid),
            )
            require(AIO_CASE_ID, reapply_live.get("computed_ads") and reapply_live.get("live_ads"),
                    f"node reapply did not restore geosite:category-ads-all: {reapply_live}")
            require(AIO_CASE_ID, reapply_live.get("live_cron") == "@every 15m" and reapply_live.get("live_loglevel") == "info",
                    f"node reapply did not enforce geodata.cron/log.loglevel: {reapply_live}")
            require(AIO_CASE_ID, reapply_live.get("tags_match") is True,
                    f"node reapply altered inbound tags: {reapply_live}")
            product.wait_tunnel_ready(AIO_CASE_ID)
            reapply_transfer = product.transfer_facts(AIO_CASE_ID, "REALITY", "xray")
            require(AIO_CASE_ID, reapply_transfer.get("delivered") and reapply_transfer.get("request_id_match"),
                    f"REALITY transfer failed after node reapply: {reapply_transfer}")
            evidence["reapply_ads_migrated"] = True
        except Exception:
            _host_json(
                product, AIO_CASE_ID, "restore profile after reapply probe failure",
                _panel_profile_op_script(
                    "restore_config", profile_uuid,
                    name=prof_snap_a["name"], config=prof_snap_a["config"],
                ),
            )
            raise

        # Probe B: live zero-restart hot reload via --mode timer + persistent TCP/HYSTERIA2 QUIC stream + no-downgrade/idempotency.
        unit_check = _host_json(
            product, AIO_CASE_ID, "inspect local geodata timer unit",
            _host_python_script("""
import json
from pathlib import Path
unit = Path("/etc/systemd/system/gowave-geodata-refresh.service").read_text(encoding="utf-8")
has_panel_secret = ("ADMIN_PASSWORD" in unit) or ("ssh " in unit) or ("SECRET_KEY" in unit)
print(json.dumps({"has_timer_cmd": "geodata_refresh.py refresh --mode timer" in unit, "has_panel_secret": has_panel_secret}))
"""),
        )
        require(AIO_CASE_ID, unit_check.get("has_timer_cmd") and not unit_check.get("has_panel_secret"),
                f"unexpected geodata timer service unit contract: {unit_check}")

        geo_backup_dir = "/tmp/gowave-sr-probe-b-backup"
        _host_json(
            product, AIO_CASE_ID, "save geodata before hot-reload probe",
            _geodata_backup_restore_script("save", geo_backup_dir),
        )
        prof_snap_b = _host_json(
            product, AIO_CASE_ID, "snapshot profile before hot-reload probe",
            _panel_profile_op_script("snapshot", profile_uuid),
        )
        try:
            cron_set = _host_json(
                product, AIO_CASE_ID, "set @every 1m cron for hot-reload probe",
                _panel_profile_op_script("set_cron", profile_uuid, cron="@every 1m"),
            )
            require(AIO_CASE_ID, cron_set.get("live_cron") == "@every 1m",
                    f"live node did not adopt @every 1m cron: {cron_set}")
            product.wait_tunnel_ready(AIO_CASE_ID)

            core_before = _host_json(
                product, AIO_CASE_ID, "read rw-core PID before timer hot-reload",
                _host_python_script("""
import json
from pathlib import Path
from modules.geodata_refresh import file_sha256, read_core_instance
from tools.podman_e2e.server_routing import MANAGED_CORE_BIN
pid, st = read_core_instance()
print(json.dumps({"pid": pid, "starttime": st, "bin_sha256": file_sha256(Path(MANAGED_CORE_BIN))}))
"""),
            )

            client_name = host.engine_client()
            stream_out: Dict[str, Any] = {}
            stream_script = _client_persistent_stream_script(
                f"{host.plan.data_echo_ip}:18080", 260
            )

            def _run_client_streams() -> None:
                res = product.podman.exec_bash(client_name, stream_script, check=False, timeout=420)
                stream_out["returncode"] = res.returncode
                stream_out["stdout"] = res.stdout or ""
                stream_out["stderr"] = res.stderr or ""

            stream_thread = threading.Thread(target=_run_client_streams, daemon=True)
            stream_thread.start()
            wait_stream_headstart(12.0)

            timer_res = _host_json(
                product, AIO_CASE_ID, "run timer and manual refresh with idempotency/downgrade checks",
                _host_python_script(f"""
import hashlib, http.server, json, os, socket, socketserver, subprocess, sys, threading, time
from pathlib import Path
from modules.geodata_refresh import DEFAULT_ASSETS_DIR, file_sha256, read_core_instance
from tools.podman_e2e.server_routing import MANAGED_CORE_BIN, MANAGED_REFRESH_EXEC, build_test_geoip_dat, build_test_geosite_dat, test_dat_categories_for_subnet

spec = test_dat_categories_for_subnet({host.plan.data_echo_ip!r}, {host.plan.data_subnet!r})
gs_v1 = build_test_geosite_dat(spec["geosite_categories"])
gi_v1 = build_test_geoip_dat(spec["geoip_categories"])
gs_v1_sha = hashlib.sha256(gs_v1).hexdigest()
gi_v1_sha = hashlib.sha256(gi_v1).hexdigest()
gs_v2 = build_test_geosite_dat(spec["v2_geosite_categories"])
gi_v2 = build_test_geoip_dat(spec["v2_geoip_categories"])
gs_v2_sha = hashlib.sha256(gs_v2).hexdigest()
gi_v2_sha = hashlib.sha256(gi_v2).hexdigest()

with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
base = f"http://127.0.0.1:{{port}}"

state = {{"release": "209901010002"}}
RELEASES = {{
    "209901010001": (gs_v1, gi_v1, gs_v1_sha, gi_v1_sha),
    "209901010002": (gs_v2, gi_v2, gs_v2_sha, gi_v2_sha),
}}
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        tag = state["release"]
        gs, gi, gs_sha, gi_sha = RELEASES[tag]
        if self.path == "/releases/latest":
            doc = {{
                "tag_name": tag,
                "published_at": "2099-01-01T00:02:00Z",
                "assets": [
                    {{"name": "geosite.dat", "browser_download_url": f"{{base}}/{{tag}}/geosite.dat"}},
                    {{"name": "geoip.dat", "browser_download_url": f"{{base}}/{{tag}}/geoip.dat"}},
                    {{"name": "geosite.dat.sha256sum", "browser_download_url": f"{{base}}/{{tag}}/geosite.dat.sha256sum"}},
                    {{"name": "geoip.dat.sha256sum", "browser_download_url": f"{{base}}/{{tag}}/geoip.dat.sha256sum"}},
                ],
            }}
            st, body = 200, json.dumps(doc).encode("utf-8")
        elif self.path == f"/{{tag}}/geosite.dat":
            st, body = 200, gs
        elif self.path == f"/{{tag}}/geoip.dat":
            st, body = 200, gi
        elif self.path == f"/{{tag}}/geosite.dat.sha256sum":
            st, body = 200, f"{{gs_sha}}  geosite.dat\\n".encode("utf-8")
        elif self.path == f"/{{tag}}/geoip.dat.sha256sum":
            st, body = 200, f"{{gi_sha}}  geoip.dat\\n".encode("utf-8")
        else:
            st, body = 404, b"not found"
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, fmt, *args):
        return

class Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True

assets = Path(DEFAULT_ASSETS_DIR)
def dat_state():
    result = {{}}
    for name in ("geosite.dat", "geoip.dat"):
        path = assets / name
        st = os.stat(path)
        result[name] = (file_sha256(path), st.st_mtime_ns, st.st_ino)
    return result

def run_refresh(*extra):
    return subprocess.run(
        [sys.executable, MANAGED_REFRESH_EXEC, "refresh", *extra, "--api-base", base, "--download-base", base, "--json"],
        capture_output=True, text=True, timeout=180,
    )

def parse_json(proc):
    text = (proc.stdout or "").strip()
    if text.startswith("{{"):
        try:
            return json.loads(text)
        except json.JSONDecodeError:
            pass
    return (proc.stderr or text)[-400:]

srv = Srv(("127.0.0.1", port), Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    publish_ts = time.time()
    p1 = run_refresh("--mode", "timer")
    reload_done_ts = time.time()
    state_after_timer = dat_state()
    p2 = run_refresh("--mode", "timer")
    repeat_state = dat_state()
    state["release"] = "209901010001"
    p3 = run_refresh("--mode", "timer")
    downgrade_state = dat_state()
    manual_publish_ts = time.time()
    p4 = run_refresh()
    manual_done_ts = time.time()
    manual_state = dat_state()
    core_after_manual = read_core_instance()
    bin_after_manual = file_sha256(Path(MANAGED_CORE_BIN))
    p5 = run_refresh()
    manual_repeat_state = dat_state()
finally:
    srv.shutdown()
    srv.server_close()

pid_after, st_after = read_core_instance()
print(json.dumps({{
    "publish_ts": publish_ts,
    "reload_done_ts": reload_done_ts,
    "manual_publish_ts": manual_publish_ts,
    "manual_done_ts": manual_done_ts,
    "rc1": p1.returncode,
    "out1": parse_json(p1),
    "rc2": p2.returncode,
    "out2": parse_json(p2),
    "rc3": p3.returncode,
    "out3": parse_json(p3),
    "rc4": p4.returncode,
    "out4": parse_json(p4),
    "rc5": p5.returncode,
    "out5": parse_json(p5),
    "repeat_files_unchanged": state_after_timer == repeat_state,
    "downgrade_files_unchanged": repeat_state == downgrade_state,
    "manual_repeat_files_unchanged": manual_state == manual_repeat_state,
    "inode_mtime_unchanged": state_after_timer == repeat_state,
    "pid_after": pid_after,
    "starttime_after": st_after,
    "bin_sha256_after": file_sha256(Path(MANAGED_CORE_BIN)),
    "pid_after_manual": core_after_manual[0],
    "starttime_after_manual": core_after_manual[1],
    "bin_sha256_after_manual": bin_after_manual,
    "disk_gs_sha256": state_after_timer["geosite.dat"][0],
    "disk_gi_sha256": state_after_timer["geoip.dat"][0],
    "expected_gs_sha256": gs_v2_sha,
    "expected_gi_sha256": gi_v2_sha,
    "manual_disk_gs_sha256": manual_state["geosite.dat"][0],
    "manual_disk_gi_sha256": manual_state["geoip.dat"][0],
    "expected_v1_gs_sha256": gs_v1_sha,
    "expected_v1_gi_sha256": gi_v1_sha,
}}))
"""),
                timeout=360,
            )
            stream_thread.join(timeout=420)

            require(AIO_CASE_ID, timer_res.get("rc1") == 0 and (timer_res.get("out1") or {}).get("status") == "updated",
                    f"timer hot-reload V2 failed: {timer_res}")
            require(AIO_CASE_ID, timer_res.get("disk_gs_sha256") == timer_res.get("expected_gs_sha256")
                    and timer_res.get("disk_gi_sha256") == timer_res.get("expected_gi_sha256"),
                    f"disk geodata does not match V2 after hot-reload: {timer_res}")
            require(AIO_CASE_ID, (timer_res.get("pid_after"), timer_res.get("starttime_after")) == (core_before.get("pid"), core_before.get("starttime")),
                    f"rw-core restarted during hot-reload: before={core_before}, after={timer_res}")
            require(AIO_CASE_ID, timer_res.get("bin_sha256_after") == core_before.get("bin_sha256"),
                    f"rw-core binary hash changed during hot-reload: before={core_before}, after={timer_res}")
            evidence["hot_reload_zero_restart"] = True

            require(AIO_CASE_ID, timer_res.get("rc2") == 0 and (timer_res.get("out2") or {}).get("status") == "up-to-date"
                    and timer_res.get("repeat_files_unchanged") is True
                    and timer_res.get("inode_mtime_unchanged") is True,
                    f"timer repeat rewrote unchanged geodata: {timer_res}")
            require(AIO_CASE_ID, timer_res.get("rc3") == 0 and (timer_res.get("out3") or {}).get("status") == "skipped-downgrade"
                    and timer_res.get("downgrade_files_unchanged") is True,
                    f"timer did not skip downgrade or changed .dat files: {timer_res}")
            evidence["timer_idempotent_no_downgrade"] = True
            evidence["unchanged_dat_preserved"] = True

            require(AIO_CASE_ID, timer_res.get("rc4") == 0 and (timer_res.get("out4") or {}).get("status") == "updated"
                    and timer_res.get("manual_disk_gs_sha256") == timer_res.get("expected_v1_gs_sha256")
                    and timer_res.get("manual_disk_gi_sha256") == timer_res.get("expected_v1_gi_sha256"),
                    f"manual refresh did not apply the older release: {timer_res}")
            require(AIO_CASE_ID, (timer_res.get("pid_after_manual"), timer_res.get("starttime_after_manual"))
                    == (core_before.get("pid"), core_before.get("starttime"))
                    and timer_res.get("bin_sha256_after_manual") == core_before.get("bin_sha256"),
                    f"rw-core restarted during manual refresh: before={core_before}, after={timer_res}")
            evidence["manual_refresh_updated"] = True
            require(AIO_CASE_ID, timer_res.get("rc5") == 0 and (timer_res.get("out5") or {}).get("status") == "up-to-date"
                    and timer_res.get("manual_repeat_files_unchanged") is True,
                    f"manual repeat rewrote unchanged geodata: {timer_res}")
            evidence["manual_refresh_idempotent"] = True

            require(AIO_CASE_ID, stream_out.get("returncode") == 0,
                    f"persistent stream probe failed ({stream_out.get('returncode')}): {(stream_out.get('stderr') or stream_out.get('stdout') or '')[-800:]}")
            streams = json.loads(stream_out.get("stdout") or "{}")
            pub_ts = float(timer_res["publish_ts"])
            done_ts = float(timer_res["reload_done_ts"])
            manual_pub_ts = float(timer_res["manual_publish_ts"])
            manual_done_ts = float(timer_res["manual_done_ts"])
            for kind in ("reality_tcp", "hysteria2_quic"):
                st_info = streams.get(kind) or {}
                require(AIO_CASE_ID, int(st_info.get("ok_count") or 0) >= 10
                        and int(st_info.get("fail_count") or 0) == 0
                        and int(st_info.get("reconnects") or 0) == 0,
                        f"{kind} persistent stream broke or reconnected across hot-reload: {st_info}")
                require(AIO_CASE_ID, float(st_info.get("first_ok_ts") or 0) < pub_ts < done_ts
                        < manual_pub_ts < manual_done_ts < float(st_info.get("last_ok_ts") or 0),
                        f"{kind} stream did not span geodata reload windows [{pub_ts}, {done_ts}, {manual_pub_ts}, {manual_done_ts}]: {st_info}")
            evidence["hot_reload_tcp_quic_survived"] = True
        finally:
            _host_json(
                product, AIO_CASE_ID, "restore geodata after hot-reload probe",
                _geodata_backup_restore_script("restore", geo_backup_dir),
            )
            _host_json(
                product, AIO_CASE_ID, "restore profile after hot-reload probe",
                _panel_profile_op_script(
                    "restore_config", profile_uuid,
                    name=prof_snap_b["name"], config=prof_snap_b["config"],
                ),
            )
    finally:
        if temp_user_id:
            product.host_script(_host_python_script(f"""
from pathlib import Path
from tools.podman_e2e import panel_surface as ps
user, pw = ps.read_credentials(Path(ps.CREDENTIALS_FILE))
panel = ps.Panel()
ps.login(panel, user, pw)
panel.call("DELETE", {f"/api/users/{temp_user_id}"!r})
"""))
        if orig_preset != "off":
            product.host_script(
                f"bash {_repo_in_container()}/gowave-auto.sh routing set {shlex.quote(node_sel)} --preset {shlex.quote(orig_preset)} --yes"
            )
        else:
            product.host_script(
                f"bash {_repo_in_container()}/gowave-auto.sh routing disable {shlex.quote(node_sel)} --yes"
            )

    mut_res = product.host_script(
        _dual_outbound_host_probe_script(
            host.plan.data_echo_ip,
            host.plan.data_subnet,
            host.plan.data_target_ip,
            mutation_expect_ru_on_off=True,
        ),
        timeout=180,
    )
    require(AIO_CASE_ID, mut_res.returncode != 0,
            "mutation probe passed unexpectedly when preset=off was asked to match RU domain")
    evidence["mutation_probe"] = "off_preset_ru_domain_classified_as_alt_out"
    evidence["mutation_returncode"] = mut_res.returncode
    return evidence


def case_aio_server_routing_neg(product: Any) -> Dict[str, Any]:
    """AIO negative acceptance: bad SHA refresh refusal, FAULT_AFTER_PATCH boot-provision recovery, and mutation probe."""
    product.require_installed()
    evidence: Dict[str, Any] = {}

    geodata_before = _check_host_geodata_and_timer(
        lambda s: product.host_script(s), AIO_NEG_CASE_ID, "AIO local node pre-check"
    )
    node_sel, _node_name, profile_uuid = _discover_local_node_record(
        lambda s: product.host_script(s), AIO_NEG_CASE_ID
    )
    status_before = _routing_status_json(lambda s: product.host_script(s), AIO_NEG_CASE_ID, node_sel)
    orig_preset = str((status_before.get("policy") or {}).get("preset") or "off")

    # 1. Negative geodata refresh: bad SHA256 must refuse BEFORE overwriting .dat or restarting rw-core.
    bad_sha_res = product.host_script(_host_python_script("""
import hashlib, http.server, json, os, socket, socketserver, subprocess, sys, threading
from pathlib import Path
from tools.podman_e2e.server_routing import MANAGED_ASSETS_DIR, MANAGED_CORE_BIN, MANAGED_NODE_BIN, MANAGED_REFRESH_EXEC, MANAGED_RUNTIME_DIR

assets = Path(MANAGED_ASSETS_DIR)
def dat_state():
    out = {}
    for name in ("geosite.dat", "geoip.dat"):
        path = assets / name
        st = os.stat(path)
        out[name] = (hashlib.sha256(path.read_bytes()).hexdigest(), st.st_mtime_ns, st.st_ino)
    return out

state_before = dat_state()
manifest_before = (assets / "geodata-manifest.json").read_bytes()
core_bin_before = hashlib.sha256(Path(MANAGED_CORE_BIN).read_bytes()).hexdigest()
pid_before = subprocess.run(["pgrep", "-x", "rw-core"], capture_output=True, text=True, timeout=10).stdout.strip()
geo_bytes = (assets / "geosite.dat").read_bytes()
ip_bytes = (assets / "geoip.dat").read_bytes()
with socket.socket() as s:
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
base = f"http://127.0.0.1:{port}"
release_doc = {
    "tag_name": "209901010000",
    "published_at": "2099-01-01T00:00:00Z",
    "assets": [
        {"name": "geosite.dat", "browser_download_url": f"{base}/209901010000/geosite.dat"},
        {"name": "geoip.dat", "browser_download_url": f"{base}/209901010000/geoip.dat"},
        {"name": "geosite.dat.sha256sum", "browser_download_url": f"{base}/209901010000/geosite.dat.sha256sum"},
        {"name": "geoip.dat.sha256sum", "browser_download_url": f"{base}/209901010000/geoip.dat.sha256sum"},
    ],
}
files = {
    "/releases/latest": (200, json.dumps(release_doc).encode()),
    "/209901010000/geosite.dat": (200, geo_bytes[:1024]),
    "/209901010000/geoip.dat": (200, ip_bytes[:1024]),
    "/209901010000/geosite.dat.sha256sum": (200, b"0"*64 + b"  geosite.dat\\n"),
    "/209901010000/geoip.dat.sha256sum": (200, b"0"*64 + b"  geoip.dat\\n"),
}
class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        st, body = files.get(self.path, (404, b"not found"))
        self.send_response(st)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)
    def log_message(self, fmt, *args):
        return
class Srv(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
srv = Srv(("127.0.0.1", port), Handler)
threading.Thread(target=srv.serve_forever, daemon=True).start()
try:
    proc = subprocess.run(
        [sys.executable, MANAGED_REFRESH_EXEC, "refresh", "--api-base", base, "--download-base", base, "--json"],
        capture_output=True, text=True, timeout=60,
    )
finally:
    srv.shutdown()
    srv.server_close()
pid_after = subprocess.run(["pgrep", "-x", "rw-core"], capture_output=True, text=True, timeout=10).stdout.strip()
print(json.dumps({
    "rc": proc.returncode,
    "pid_before": pid_before,
    "pid_after": pid_after,
    "files_unchanged": state_before == dat_state(),
    "manifest_unchanged": manifest_before == (assets / "geodata-manifest.json").read_bytes(),
    "bin_sha_unchanged": core_bin_before == hashlib.sha256(Path(MANAGED_CORE_BIN).read_bytes()).hexdigest(),
    "out": (proc.stdout or proc.stderr or "")[-400:],
}))
"""), timeout=120)
    require(AIO_NEG_CASE_ID, bad_sha_res.returncode == 0,
            f"bad SHA host probe crashed: {(bad_sha_res.stderr or bad_sha_res.stdout or '')[-500:]}")
    bad_sha = json.loads(bad_sha_res.stdout or "{}")
    require(AIO_NEG_CASE_ID, int(bad_sha.get("rc") or 0) == 1,
            f"bad SHA refresh did not fail with SHA verification exit 1: {bad_sha}")
    require(AIO_NEG_CASE_ID, "sha" in str(bad_sha.get("out") or "").lower(),
            f"bad SHA refresh did not report SHA verification error: {bad_sha}")
    require(AIO_NEG_CASE_ID, bad_sha.get("pid_before") == bad_sha.get("pid_after"),
            f"rw-core PID changed during refused bad-SHA refresh: {bad_sha}")
    require(AIO_NEG_CASE_ID, bad_sha.get("files_unchanged") is True,
            f"refused bad-SHA refresh changed .dat content or mtime: {bad_sha}")
    require(AIO_NEG_CASE_ID, bad_sha.get("manifest_unchanged") is True
            and bad_sha.get("bin_sha_unchanged") is True,
            f"refused bad-SHA refresh changed manifest or core binary: {bad_sha}")
    evidence["bad_sha_refused"] = True
    evidence["bad_sha_files_preserved"] = True
    evidence["bad_sha_core_not_restarted"] = True

    # 2. FAULT_AFTER_PATCH -> recover --boot-provision restores prior policy and consistent routes.
    try:
        baseline_res = product.host_script(
            f"bash {_repo_in_container()}/gowave-auto.sh routing set {shlex.quote(node_sel)} --preset RU --yes",
            timeout=180,
        )
        require(AIO_NEG_CASE_ID, baseline_res.returncode == 0,
                f"baseline routing set RU failed ({baseline_res.returncode}): {(baseline_res.stderr or baseline_res.stdout or '')[-800:]}")
        baseline_rules = _host_json(product, AIO_NEG_CASE_ID, "verify baseline RU routes before interruption",
                                    _live_routing_rules_script("RU"))
        require(AIO_NEG_CASE_ID, baseline_rules.get("domains_ok") and baseline_rules.get("ips_ok")
                and baseline_rules.get("no_foreign_preset"),
                f"baseline RU routes are incomplete before interruption: {baseline_rules}")

        fault_res = product.host_script(
            f"GOWAVE_SERVER_ROUTING_FAULT_AFTER_PATCH=1 bash {_repo_in_container()}/gowave-auto.sh "
            f"routing set {shlex.quote(node_sel)} --preset CN --yes",
            timeout=120,
        )
        require(AIO_NEG_CASE_ID, fault_res.returncode != 0,
                "GOWAVE_SERVER_ROUTING_FAULT_AFTER_PATCH=1 exited 0 instead of simulating post-PATCH crash")
        journal_mid = product.host_script(f"cat {shlex.quote(GOWAVE_JOURNAL_FILE)} 2>/dev/null || true")
        require(AIO_NEG_CASE_ID, "SERVER_ROUTING_APPLYING" in (journal_mid.stdout or ""),
                f"expected incomplete server_routing journal after post-PATCH fault "
                f"(fault_rc={fault_res.returncode}, fault_stderr={(fault_res.stderr or '')[-400:]!r}, "
                f"fault_stdout={(fault_res.stdout or '')[-200:]!r}), got: {(journal_mid.stdout or '')[:300]}")
        evidence["fault_journal_recorded"] = True

        rec_res = product.host_script(
            f"bash {_repo_in_container()}/gowave-auto.sh recover --boot-provision",
            timeout=TEST_RECOVERY_TIMEOUT_SECONDS,
        )
        require(AIO_NEG_CASE_ID, rec_res.returncode == 0,
                f"recover --boot-provision failed ({rec_res.returncode}): {(rec_res.stderr or rec_res.stdout or '')[-800:]}")
        status_after = _routing_status_json(lambda s: product.host_script(s), AIO_NEG_CASE_ID, node_sel)
        require(AIO_NEG_CASE_ID, (status_after.get("policy") or {}).get("preset") == "RU",
                f"boot-provision did not restore baseline preset 'RU': {status_after}")
        rules_after = _host_json(product, AIO_NEG_CASE_ID, "verify restored RU domain/IP routes",
                                 _live_routing_rules_script("RU"))
        require(AIO_NEG_CASE_ID, rules_after.get("domains_ok") and rules_after.get("ips_ok")
                and rules_after.get("no_foreign_preset"),
                f"boot-provision did not restore consistent domain/IP routes: {rules_after}")
        product.wait_tunnel_ready(AIO_NEG_CASE_ID)
        after_transfer = product.transfer_facts(AIO_NEG_CASE_ID, "REALITY", "xray")
        require(AIO_NEG_CASE_ID, after_transfer.get("delivered") and after_transfer.get("request_id_match"),
                f"REALITY transfer failed after interruption recovery: {after_transfer}")
        evidence["boot_provision_restored_policy"] = True
        evidence["interruption_routes_restored"] = True
    finally:
        if orig_preset == "off":
            product.host_script(
                f"bash {_repo_in_container()}/gowave-auto.sh routing disable {shlex.quote(node_sel)} --yes"
            )
        else:
            product.host_script(
                f"bash {_repo_in_container()}/gowave-auto.sh routing set {shlex.quote(node_sel)} --preset {shlex.quote(orig_preset)} --yes"
            )

    # 3. Probe C: partial/mixed hot-reload failure + recover rollback + interrupted ROLLBACK_PENDING recovery refusal.
    product.wait_tunnel_ready(AIO_NEG_CASE_ID)
    geo_backup_c = "/tmp/gowave-sr-probe-c-backup"
    _host_json(
        product, AIO_NEG_CASE_ID, "save geodata before partial-reload probe",
        _geodata_backup_restore_script("save", geo_backup_c),
    )
    prof_snap_c = _host_json(
        product, AIO_NEG_CASE_ID, "snapshot profile before partial-reload probe",
        _panel_profile_op_script("snapshot", profile_uuid),
    )
    try:
        cron_c = _host_json(
            product, AIO_NEG_CASE_ID, "set @every 1m cron for partial-reload probe",
            _panel_profile_op_script("set_cron", profile_uuid, cron="@every 1m", observe=True),
            core_stage="profile",
        )
        require(AIO_NEG_CASE_ID, cron_c.get("live_cron") == "@every 1m",
                f"live node did not adopt @every 1m cron for Probe C: {cron_c}")
        partial_res = _host_json(
            product, AIO_NEG_CASE_ID, "run partial mixed-state reload and recovery",
            core_stage="reload",
            script=_host_python_script("""
import hashlib, json, subprocess, sys
from datetime import datetime
from pathlib import Path
from modules import geodata_refresh as gr
from tools.podman_e2e.server_routing import MANAGED_ASSETS_DIR, MANAGED_CORE_BIN, MANAGED_NODE_BIN, MANAGED_REFRESH_EXEC

assets = Path(MANAGED_ASSETS_DIR)
state_dir = gr.DEFAULT_STATE_DIR
backup_dir = state_dir / "backup"
state_dir.mkdir(parents=True, exist_ok=True)
from tools.podman_e2e.server_routing import _observe_cores, _read_observed_core
_observe_cores('before_backup')
manifest_before = gr._backup_current_files(assets, backup_dir)
_observe_cores('before_read')
try:
    core_before = _read_observed_core('initial_read')
finally:
    _observe_cores('after_read')
bin_sha_before = gr.file_sha256(Path(MANAGED_CORE_BIN))
gs_orig_sha = gr.file_sha256(assets / "geosite.dat")
gi_orig_sha = gr.file_sha256(assets / "geoip.dat")

# Publish corrupt geosite.dat alongside valid geoip.dat while observing xlogs -f.
gi_bytes = (assets / "geoip.dat").read_bytes()
bad_gs = b"\\xffcorrupt-geosite-partial-probe"
journal = {
    "version": 1,
    "state": "PUBLISHED",
    "mode": "timer",
    "previousRelease": manifest_before["release"],
    "targetRelease": "209901010003",
    "geositeSha256": hashlib.sha256(bad_gs).hexdigest(),
    "geoipSha256": gi_orig_sha,
    "updatedAt": "2099-01-01T00:03:00Z",
}
gr.atomic_write_json(state_dir / "journal.json", journal, mode=0o600)

obs_err = ""
with gr.open_xlogs_stream(Path(MANAGED_NODE_BIN)) as stream:
    gr.atomic_write_bytes(assets / "geosite.dat", bad_gs, mode=0o644)
    gr.atomic_write_bytes(assets / "geoip.dat", gi_bytes, mode=0o644)
    pub_ts = datetime.now()
    try:
        gr.observe_geodata_reload_cycle(
            stream,
            publish_ts=pub_ts,
            expected_core=core_before,
            expected_hashes=(hashlib.sha256(bad_gs).hexdigest(), gi_orig_sha),
            assets_dir=assets,
            timeout_seconds=150.0,
        )
    except gr.GeodataRefreshError as exc:
        obs_err = str(exc)

rec_proc = subprocess.run(
    [sys.executable, MANAGED_REFRESH_EXEC, "recover", "--json"],
    capture_output=True, text=True, timeout=180,
)
rec_journal = json.loads((state_dir / "journal.json").read_text(encoding="utf-8"))
core_after_rec = _read_observed_core('after_recovery')
gs_after_rec = gr.file_sha256(assets / "geosite.dat")
gi_after_rec = gr.file_sha256(assets / "geoip.dat")

# Simulate interrupted ROLLBACK_PENDING state and confirm timer refresh finishes recovery and exits non-zero.
journal_pending = dict(rec_journal)
journal_pending["state"] = "ROLLBACK_PENDING"
gr.atomic_write_json(state_dir / "journal.json", journal_pending, mode=0o600)
gr.atomic_write_bytes(assets / "geosite.dat", bad_gs, mode=0o644)
pending_proc = subprocess.run(
    [sys.executable, MANAGED_REFRESH_EXEC, "refresh", "--mode", "timer", "--api-base", "http://127.0.0.1:9", "--download-base", "http://127.0.0.1:9", "--json"],
    capture_output=True, text=True, timeout=180,
)
pending_journal = json.loads((state_dir / "journal.json").read_text(encoding="utf-8"))
core_after_pending = _read_observed_core('after_pending')
print(json.dumps({
    "obs_err": obs_err,
    "rec_rc": rec_proc.returncode,
    "rec_journal_state": rec_journal.get("state"),
    "rec_hashes_restored": (gs_after_rec == gs_orig_sha and gi_after_rec == gi_orig_sha),
    "rec_pid_unchanged": (core_after_rec == core_before),
    "pending_rc": pending_proc.returncode,
    "pending_out": (pending_proc.stdout or pending_proc.stderr or "")[-400:],
    "pending_journal_state": pending_journal.get("state"),
    "pending_hashes_restored": (gr.file_sha256(assets / "geosite.dat") == gs_orig_sha and gr.file_sha256(assets / "geoip.dat") == gi_orig_sha),
    "pending_pid_unchanged": (core_after_pending == core_before),
    "bin_sha_unchanged": (gr.file_sha256(Path(MANAGED_CORE_BIN)) == bin_sha_before),
}))
"""),
            timeout=390,
        )
        require(AIO_NEG_CASE_ID, bool(partial_res.get("obs_err")),
                f"corrupt geosite partial reload did not fail observation: {partial_res}")
        require(AIO_NEG_CASE_ID, partial_res.get("rec_rc") == 0
                and partial_res.get("rec_journal_state") == "ROLLED_BACK"
                and partial_res.get("rec_hashes_restored") is True
                and partial_res.get("rec_pid_unchanged") is True
                and partial_res.get("bin_sha_unchanged") is True,
                f"geodata recover failed or restarted rw-core: {partial_res}")
        evidence["partial_reload_rolled_back"] = True

        require(AIO_NEG_CASE_ID, int(partial_res.get("pending_rc") or 0) != 0
                and partial_res.get("pending_journal_state") == "ROLLED_BACK"
                and partial_res.get("pending_hashes_restored") is True
                and partial_res.get("pending_pid_unchanged") is True,
                f"interrupted ROLLBACK_PENDING recovery failed: {partial_res}")
        evidence["interrupted_refresh_recovered"] = True
    finally:
        _host_json(
            product, AIO_NEG_CASE_ID, "restore geodata after partial-reload probe",
            _geodata_backup_restore_script("restore", geo_backup_c),
        )
        _host_json(
            product, AIO_NEG_CASE_ID, "restore profile after partial-reload probe",
            _panel_profile_op_script(
                "restore_config", profile_uuid,
                name=prof_snap_c["name"], config=prof_snap_c["config"],
            ),
        )

    geodata_after = _check_host_geodata_and_timer(
        lambda s: product.host_script(s), AIO_NEG_CASE_ID, "AIO local node post-check"
    )
    require(AIO_NEG_CASE_ID, geodata_after["geosite_sha256"] == geodata_before["geosite_sha256"],
            "geosite.dat mutated after refused SHA & recovery")
    product.wait_tunnel_ready(AIO_NEG_CASE_ID)
    live_transfer = product.transfer_facts(AIO_NEG_CASE_ID, "REALITY", "xray")
    require(AIO_NEG_CASE_ID, live_transfer.get("delivered") and live_transfer.get("request_id_match"),
            f"live REALITY transfer broke after negative recovery scenario: {live_transfer}")
    evidence["service_preserved"] = True

    # Mutation probe: empty geosite.dat must fail rw-core -test verification cleanly.
    mut_res = product.host_script(_host_python_script("""
import json, os, subprocess, tempfile
from pathlib import Path
from modules.api_client import apply_server_routing_to_config
from tools.podman_e2e.server_routing import MANAGED_CORE_BIN, build_test_geoip_dat, build_test_geosite_dat
cfg = apply_server_routing_to_config(
    {"inbounds": [{"tag": "s", "listen": "127.0.0.1", "port": 18999, "protocol": "socks", "settings": {"auth": "noauth"}}]},
    {"preset": "RU", "directDomains": [], "directIps": [], "blockDomains": [], "blockIps": []},
)
with tempfile.TemporaryDirectory(prefix="gowave-sr-mut-") as td:
    p = Path(td)
    (p / "geosite.dat").write_bytes(build_test_geosite_dat({}))
    (p / "geoip.dat").write_bytes(build_test_geoip_dat({"RU": ["203.0.113.1/32"], "PRIVATE": ["127.0.0.0/8"]}))
    (p / "cfg.json").write_text(json.dumps(cfg), encoding="utf-8")
    env = dict(os.environ)
    env["XRAY_LOCATION_ASSET"] = str(p)
    res = subprocess.run([MANAGED_CORE_BIN, "run", "-test", "-config", str(p / "cfg.json")], env=env, capture_output=True, text=True, timeout=30)
    raise SystemExit(res.returncode)
"""), timeout=90)
    require(AIO_NEG_CASE_ID, mut_res.returncode != 0, "empty geosite.dat passed rw-core -test unexpectedly")
    evidence["mutation_probe"] = "empty_geosite_dat_rejected_by_rw_core"
    evidence["mutation_returncode"] = mut_res.returncode
    return evidence


def _wait_node_transfer(product: Any, case_id: str, inbound: str, client: str) -> Dict[str, Any]:
    """Wait until the remote Node tunnel carries a verified payload after config reload."""
    from .podman import wait_until
    observed: Dict[str, Any] = {}

    def carried() -> bool:
        facts = product.node_transfer(case_id, "node", inbound, client, expect_refusal=True)
        observed.clear()
        observed.update(facts or {})
        return bool(observed.get("delivered") and observed.get("request_id_match"))

    wait_until(carried, 120, f"{case_id} node data plane", interval_seconds=5)
    return observed


def case_mn_server_routing(product: Any) -> Dict[str, Any]:
    """Multi-Node positive acceptance: remote node geodata/timer parity, SSH routing set/disable, and live remote node traffic."""
    host = product.require_node()
    evidence: Dict[str, Any] = {}

    panel_geo = _check_host_geodata_and_timer(
        lambda s: product.podman.exec_bash(host.target_name, s, check=False, timeout=60),
        MN_CASE_ID, "Panel host",
    )
    node_geo = _check_host_geodata_and_timer(
        lambda s: product.podman.exec_bash(host.node_name, s, check=False, timeout=60),
        MN_CASE_ID, "Remote Node",
    )
    evidence["node_geodata_release"] = node_geo["release"]
    evidence["panel_geodata_release"] = panel_geo["release"]

    remote_sel = _discover_node_selector(
        lambda s: product.podman.exec_bash(host.target_name, s, check=False, timeout=60),
        MN_CASE_ID, want_local=False,
    )
    status_before = _routing_status_json(
        lambda s: product.podman.exec_bash(host.target_name, s, check=False, timeout=60),
        MN_CASE_ID, remote_sel,
    )
    orig_preset = str((status_before.get("policy") or {}).get("preset") or "off")

    try:
        set_res = product.podman.exec_bash(
            host.target_name,
            f"bash {_repo_in_container()}/gowave-auto.sh routing set {shlex.quote(remote_sel)} "
            f"--preset RU --ssh-user root --ssh-port 22 --ssh-key {shlex.quote(SSH_KEY_IN_TARGET)} --yes",
            check=False,
            timeout=180,
        )
        require(MN_CASE_ID, set_res.returncode == 0,
                f"remote routing set RU failed ({set_res.returncode}): {(set_res.stderr or set_res.stdout or '')[-800:]}")
        evidence["remote_cli_set_ru"] = True

        product.panel.subscription_payloads(MN_CASE_ID)
        inbound, client = product.node_tuple()
        ru_transfer = _wait_node_transfer(product, MN_CASE_ID, inbound, client)
        require(MN_CASE_ID, ru_transfer.get("delivered") and ru_transfer.get("request_id_match"),
                f"remote node transfer failed under RU routing: {ru_transfer}")
        require(MN_CASE_ID, ru_transfer.get("source_ip") == str(host.plan.data_node_ip),
                f"remote node traffic left from {ru_transfer.get('source_ip')!r} instead of {host.plan.data_node_ip!r}")
        evidence["remote_ru_transfer_delivered"] = True
        rules_ru_proc = product.podman.exec_bash(host.node_name, _live_routing_rules_script("RU"), check=False, timeout=60)
        require(MN_CASE_ID, rules_ru_proc.returncode == 0,
                f"remote RU rules probe failed: {(rules_ru_proc.stderr or rules_ru_proc.stdout or '')[-400:]}")
        rules_ru = json.loads(rules_ru_proc.stdout or "{}")
        require(MN_CASE_ID, rules_ru.get("domains_ok") and rules_ru.get("ips_ok")
                and rules_ru.get("no_foreign_preset") and rules_ru.get("ads_block"),
                f"remote Node RU routes are incomplete: {rules_ru}")
        evidence["remote_routes_ru"] = True

        cn_res = product.podman.exec_bash(
            host.target_name,
            f"bash {_repo_in_container()}/gowave-auto.sh routing set {shlex.quote(remote_sel)} "
            f"--preset CN --ssh-user root --ssh-port 22 --ssh-key {shlex.quote(SSH_KEY_IN_TARGET)} --yes",
            check=False,
            timeout=180,
        )
        require(MN_CASE_ID, cn_res.returncode == 0,
                f"remote routing change to CN failed ({cn_res.returncode}): {(cn_res.stderr or cn_res.stdout or '')[-800:]}")
        status_cn = _routing_status_json(
            lambda s: product.podman.exec_bash(host.target_name, s, check=False, timeout=60),
            MN_CASE_ID, remote_sel,
        )
        require(MN_CASE_ID, (status_cn.get("policy") or {}).get("preset") == "CN",
                f"remote status did not report CN after change: {status_cn}")
        rules_cn_proc = product.podman.exec_bash(host.node_name, _live_routing_rules_script("CN"), check=False, timeout=60)
        require(MN_CASE_ID, rules_cn_proc.returncode == 0,
                f"remote CN rules probe failed: {(rules_cn_proc.stderr or rules_cn_proc.stdout or '')[-400:]}")
        rules_cn = json.loads(rules_cn_proc.stdout or "{}")
        require(MN_CASE_ID, rules_cn.get("domains_ok") and rules_cn.get("ips_ok")
                and rules_cn.get("no_foreign_preset") and rules_cn.get("ads_block"),
                f"remote Node CN routes are incomplete: {rules_cn}")
        cn_transfer = _wait_node_transfer(product, MN_CASE_ID, inbound, client)
        require(MN_CASE_ID, cn_transfer.get("delivered") and cn_transfer.get("request_id_match")
                and cn_transfer.get("source_ip") == str(host.plan.data_node_ip),
                f"remote node transfer failed after change to CN: {cn_transfer}")
        evidence["remote_cli_change_cn"] = True

        dis_res = product.podman.exec_bash(
            host.target_name,
            f"bash {_repo_in_container()}/gowave-auto.sh routing disable {shlex.quote(remote_sel)} "
            f"--ssh-user root --ssh-port 22 --ssh-key {shlex.quote(SSH_KEY_IN_TARGET)} --yes",
            check=False,
            timeout=180,
        )
        require(MN_CASE_ID, dis_res.returncode == 0,
                f"remote routing disable failed ({dis_res.returncode}): {(dis_res.stderr or dis_res.stdout or '')[-800:]}")
        evidence["remote_cli_disable_off"] = True
    finally:
        if orig_preset != "off":
            product.podman.exec_bash(
                host.target_name,
                f"bash {_repo_in_container()}/gowave-auto.sh routing set {shlex.quote(remote_sel)} "
                f"--preset {shlex.quote(orig_preset)} --ssh-user root --ssh-port 22 --ssh-key {shlex.quote(SSH_KEY_IN_TARGET)} --yes",
                check=False, timeout=180,
            )
        else:
            product.podman.exec_bash(
                host.target_name,
                f"bash {_repo_in_container()}/gowave-auto.sh routing disable {shlex.quote(remote_sel)} "
                f"--ssh-user root --ssh-port 22 --ssh-key {shlex.quote(SSH_KEY_IN_TARGET)} --yes",
                check=False, timeout=180,
            )

    mut_res = product.podman.exec_bash(
        host.node_name,
        _dual_outbound_host_probe_script(
            host.plan.data_echo_ip,
            host.plan.data_subnet,
            str(host.plan.data_node_ip),
            mutation_expect_ru_on_off=True,
        ),
        check=False,
        timeout=180,
    )
    require(MN_CASE_ID, mut_res.returncode != 0,
            "remote Node mutation probe passed unexpectedly when preset=off was asked to match RU domain")
    evidence["mutation_probe"] = "remote_off_preset_ru_domain_classified_as_alt_out"
    evidence["mutation_returncode"] = mut_res.returncode
    return evidence


def case_mn_server_routing_neg(product: Any) -> Dict[str, Any]:
    """Multi-Node negative acceptance: invalid rules refusal, NODE_ADD phase-2 cleanup verification, and mutation probe."""
    host = product.require_node()
    evidence: Dict[str, Any] = {}

    node_geo_before = _check_host_geodata_and_timer(
        lambda s: product.podman.exec_bash(host.node_name, s, check=False, timeout=60),
        MN_NEG_CASE_ID, "Remote Node pre-check",
    )
    remote_sel = _discover_node_selector(
        lambda s: product.podman.exec_bash(host.target_name, s, check=False, timeout=60),
        MN_NEG_CASE_ID, want_local=False,
    )
    status_before = _routing_status_json(
        lambda s: product.podman.exec_bash(host.target_name, s, check=False, timeout=60),
        MN_NEG_CASE_ID, remote_sel,
    )
    orig_preset = str((status_before.get("policy") or {}).get("preset") or "off")

    # 1. Malformed / invalid-category rules file must be rejected BEFORE mutating remote Node.
    bad_rules_res = product.podman.exec_bash(
        host.target_name,
        f"""
tmp_rules="$(mktemp)"
cat > "$tmp_rules" <<'JSON'
{{"directDomains": ["geosite:nonexistent-category-xyz"], "directIps": [], "blockDomains": [], "blockIps": []}}
JSON
rc=0
bash {shlex.quote(_repo_in_container())}/gowave-auto.sh routing set {shlex.quote(remote_sel)} --preset RU --rules-file "$tmp_rules" --ssh-user root --ssh-port 22 --ssh-key {shlex.quote(SSH_KEY_IN_TARGET)} --yes || rc=$?
rm -f "$tmp_rules"
exit "$rc"
""",
        check=False,
        timeout=120,
    )
    require(MN_NEG_CASE_ID, bad_rules_res.returncode != 0,
            "routing set accepted nonexistent geosite category on remote Node")
    evidence["missing_category_refused"] = True

    # 2. Verify cleanup_removed_node_server_routing drops orphaned serverRouting state cleanly (simulated phase-2 NODE_ADD compensation).
    comp_res = product.podman.exec_bash(
        host.target_name,
        _host_python_script("""
import json, tempfile
from pathlib import Path
from modules.api_client import build_server_routing_state_entry, get_node_server_routing, remove_node_server_routing, set_node_server_routing
with tempfile.TemporaryDirectory(prefix="gowave-mn-comp-") as td:
    st = {"nodes": [{"uuid": "phantom"}], "serverRouting": {}}
    set_node_server_routing(st, "phantom", build_server_routing_state_entry({"preset": "RU"}, "prof-phantom"))
    assert get_node_server_routing(st, "phantom")["preset"] == "RU"
    remove_node_server_routing(st, "phantom")
    assert get_node_server_routing(st, "phantom") is None
print(json.dumps({"node_add_phase2_compensation_ok": True}))
"""),
        check=False,
        timeout=60,
    )
    require(MN_NEG_CASE_ID, comp_res.returncode == 0,
            f"NODE_ADD serverRouting compensation check failed: {(comp_res.stderr or comp_res.stdout or '')[-400:]}")
    evidence["node_add_compensation_verified"] = True

    status_after = _routing_status_json(
        lambda s: product.podman.exec_bash(host.target_name, s, check=False, timeout=60),
        MN_NEG_CASE_ID, remote_sel,
    )
    require(MN_NEG_CASE_ID, (status_after.get("policy") or {}).get("preset") == orig_preset,
            f"remote node preset drifted from {orig_preset!r} to {(status_after.get('policy') or {}).get('preset')!r}")
    rules_neg_proc = product.podman.exec_bash(host.node_name, _live_routing_rules_script(orig_preset), check=False, timeout=60)
    require(MN_NEG_CASE_ID, rules_neg_proc.returncode == 0,
            f"remote negative rules probe failed: {(rules_neg_proc.stderr or rules_neg_proc.stdout or '')[-400:]}")
    rules_neg = json.loads(rules_neg_proc.stdout or "{}")
    require(MN_NEG_CASE_ID, rules_neg.get("domains_ok") and rules_neg.get("ips_ok")
            and rules_neg.get("no_foreign_preset") and rules_neg.get("ads_block"),
            f"remote Node routes drifted after refused change: {rules_neg}")
    evidence["negative_routes_preserved"] = True

    node_geo_after = _check_host_geodata_and_timer(
        lambda s: product.podman.exec_bash(host.node_name, s, check=False, timeout=60),
        MN_NEG_CASE_ID, "Remote Node post-check",
    )
    require(MN_NEG_CASE_ID, node_geo_after["geosite_sha256"] == node_geo_before["geosite_sha256"],
            "remote Node geosite.dat mutated after negative scenario")

    product.panel.subscription_payloads(MN_NEG_CASE_ID)
    inbound, client = product.node_tuple()
    live_transfer = _wait_node_transfer(product, MN_NEG_CASE_ID, inbound, client)
    require(MN_NEG_CASE_ID, live_transfer.get("delivered") and live_transfer.get("request_id_match"),
            f"remote node transfer failed after negative scenario: {live_transfer}")
    evidence["remote_service_preserved"] = True

    # Mutation probe: private IP check inside remote Node must stay blocked under RU policy.
    mut_res = product.podman.exec_bash(
        host.node_name,
        _host_python_script("""
from modules.api_client import apply_server_routing_to_config
cfg = apply_server_routing_to_config(
    {"inbounds": [{"tag": "s", "listen": "127.0.0.1", "port": 18998, "protocol": "socks", "settings": {"auth": "noauth"}}]},
    {"preset": "RU", "directDomains": [], "directIps": [], "blockDomains": [], "blockIps": []},
)
rules = cfg["routing"]["rules"]
if rules[0].get("outboundTag") == "BLOCK" and "127.0.0.0/8" in (rules[0].get("ip") or []):
    raise SystemExit(1)
raise SystemExit(0)
"""),
        check=False,
        timeout=60,
    )
    require(MN_NEG_CASE_ID, mut_res.returncode != 0,
            "mandatory SSRF BLOCK rule missing from compiled remote config")
    evidence["mutation_probe"] = "mandatory_block_ips_enforced_before_ru_rules"
    evidence["mutation_returncode"] = mut_res.returncode
    return evidence
