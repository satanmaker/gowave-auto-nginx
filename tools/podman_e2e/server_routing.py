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

from modules.api_client import (
    GEODATA_ASSETS,
    LEGACY_MANDATORY_BLOCK_IPS,
    apply_server_routing_to_config,
)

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
ROUTING_LEGACY_BLOCK_CIDRS: Tuple[str, ...] = tuple(LEGACY_MANDATORY_BLOCK_IPS)
ROUTING_LEGACY_BLOCK_TARGETS: Tuple[str, ...] = (
    "127.0.0.1",
    "10.11.12.13",
    "172.16.0.1",
    "192.168.1.1",
    "169.254.1.1",
    "100.64.0.1",
    "::1",
    "fc00::1",
    "fe80::1",
)
ROUTING_NAT64_TARGET = "64:ff9b::7f00:1"
ROUTING_PRODUCT_ADS_DOMAIN = "doubleclick.net"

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
TEST_RECOVERY_TIMEOUT_SECONDS = 600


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
    extra_inbounds: Sequence[Dict[str, Any]] = (),
    trunk_inbound_tags: Sequence[str] = (),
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
    cfg["inbounds"].extend(json.loads(json.dumps(list(extra_inbounds))))
    compiled = apply_server_routing_to_config(
        cfg,
        policy,
        include_ads_block=include_ads_block,
        trunk_inbound_tags=tuple(trunk_inbound_tags),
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


def _reality_transfer_with_retry(
    product: Any, case_id: str, timeout_seconds: float = 30.0,
) -> Dict[str, Any]:
    deadline = time.monotonic() + timeout_seconds
    while True:
        try:
            return product.transfer_facts(case_id, "REALITY", "xray")
        except AssertionError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(2.0)


def _host_json(product: Any, case_id: str, label: str, script: str, timeout: int = 360,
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
    """Verify v2 geodata manifest/hashes and that the legacy timer/executor are absent."""
    probe = r"""python3 - <<'PY'
import hashlib, json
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
geoip = manifest.get("geoip") if isinstance(manifest.get("geoip"), dict) else {}
geosite = manifest.get("geosite") if isinstance(manifest.get("geosite"), dict) else {}
print(json.dumps({
    "manifest_present": manifest_p.is_file(),
    "geosite_present": geosite_p.is_file(),
    "geoip_present": geoip_p.is_file(),
    "executor_present": exec_p.is_file(),
    "unit_present": unit_p.is_file(),
    "timer_unit_present": timer_p.is_file(),
    "geosite_sha256": sha(geosite_p),
    "geoip_sha256": sha(geoip_p),
    "manifest_geosite_sha256": geosite.get("sha256") or "",
    "manifest_geoip_sha256": geoip.get("sha256") or "",
    "geoip_source": str(geoip.get("source") or ""),
    "geoip_release": str(geoip.get("release") or ""),
    "geosite_source": str(geosite.get("source") or ""),
    "geosite_release": str(geosite.get("release") or ""),
    "geosite_prefix_hex": geosite_p.read_bytes()[:3].hex() if geosite_p.is_file() else "",
    "geoip_prefix_hex": geoip_p.read_bytes()[:3].hex() if geoip_p.is_file() else "",
    "schema_version": manifest.get("schemaVersion"),
    "release": f"{geoip.get('release') or 'unknown'}/{geosite.get('release') or 'unknown'}",
    "test_fixture_present": any("test" in p.name.lower() for p in assets.iterdir()) if assets.is_dir() else False,
}))
PY"""
    res = container_exec(probe)
    require(case_id, res.returncode == 0, f"{label} geodata inspection failed: {(res.stderr or res.stdout or '')[-500:]}")
    data = json.loads(res.stdout or "{}")
    require(case_id, data.get("manifest_present"), f"{label}: missing geodata-manifest.json")
    require(case_id, data.get("geosite_present") and data.get("geoip_present"), f"{label}: missing geosite.dat/geoip.dat")
    require(case_id, data.get("schema_version") == 2,
            f"{label}: geodata-manifest.json is not schemaVersion 2: {data.get('schema_version')}")
    require(case_id, data.get("geoip_source") == "XTLS/Xray-rules-dat"
            and data.get("geosite_source") == "Loyalsoldier/v2ray-rules-dat",
            f"{label}: geodata manifest providers are incomplete: {data}")
    require(case_id, not data.get("executor_present") and not data.get("unit_present") and not data.get("timer_unit_present"),
            f"{label}: legacy geodata refresh executor or systemd units are still installed")
    require(case_id, not data.get("test_fixture_present"), f"{label}: test fixture leaked into {MANAGED_ASSETS_DIR}")
    from tools.podman_e2e import matrix as _matrix
    pins = _matrix.geodata(_matrix.load())
    modes: Dict[str, str] = {}
    for key, sha_field, manifest_field, prefix_field in (
        ("geoip", "geoip_sha256", "manifest_geoip_sha256", "geoip_prefix_hex"),
        ("geosite", "geosite_sha256", "manifest_geosite_sha256", "geosite_prefix_hex"),
    ):
        expected = pins.get(key) if isinstance(pins.get(key), dict) else {}
        pin_source = str(expected.get("source") or "")
        pin_release = str(expected.get("release") or "")
        pin_sha = str(expected.get("sha256") or "")
        require(case_id, bool(pin_source and pin_release and pin_sha),
                f"{label}: matrix.yaml geodata pin for {key} is incomplete: {expected}")
        require(case_id, data.get(f"{key}_source") == pin_source,
                f"{label}: {key} source {data.get(f'{key}_source')!r} differs from matrix {pin_source!r}")
        actual_sha = str(data.get(sha_field) or "")
        manifest_sha = str(data.get(manifest_field) or "")
        release = str(data.get(f"{key}_release") or "")
        prefix_hex = str(data.get(prefix_field) or "")
        if actual_sha == pin_sha and manifest_sha == pin_sha:
            require(case_id, release == pin_release,
                    f"{label}: pinned {key} release {release!r} differs from matrix {pin_release!r}")
            modes[key] = "pinned"
        elif actual_sha == manifest_sha and prefix_hex.startswith("120100") and release == "":
            modes[key] = "xray-prefixed"
        elif manifest_sha == pin_sha and release == pin_release and prefix_hex.startswith("120100"):
            # Xray's own daily schedule replaced the file with the prefixed
            # pair before any installer run rewrote the manifest with
            # release:null; that pair is valid until the next reapply.
            modes[key] = "xray-prefixed-pending-manifest"
        else:
            require(case_id, False,
                    f"{label}: {key} is neither the matrix-pinned file nor an Xray-prefixed pair "
                    f"(sha={actual_sha} manifest={manifest_sha} prefix={prefix_hex[:6]!r} release={release!r})")
            modes[key] = "unknown"
    data["matrix_pin_mode"] = modes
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


def _live_geodata_binding_script(expected_uuid: str) -> str:
    return _host_python_script(f"""
import json
from pathlib import Path
from modules.geodata_refresh import DEFAULT_RUNTIME_DIR, read_node_internal_config

live = read_node_internal_config(Path(DEFAULT_RUNTIME_DIR))
geo = live.get("geodata") if isinstance(live.get("geodata"), dict) else {{}}
inbounds = [ib for ib in (live.get("inbounds") or []) if isinstance(ib, dict)]
managed = [ib for ib in inbounds if str(ib.get("tag") or "") not in ("api", "GOWAVE_NODE_API_INBOUND")]
def standard(ib):
    sniff = ib.get("sniffing") if isinstance(ib.get("sniffing"), dict) else {{}}
    return (
        sniff.get("enabled") is True and sniff.get("metadataOnly") is False
        and sniff.get("routeOnly") is True
        and sorted(str(x) for x in (sniff.get("destOverride") or [])) == ["http", "quic", "tls"]
    )
print(json.dumps({{
    "expected_uuid": {expected_uuid!r},
    "geodata": {{
        "cron": str(geo.get("cron") or ""),
        "outbound": str(geo.get("outbound") or ""),
        "assets": [
            {{"file": str(item.get("file") or ""), "url": str(item.get("url") or "")}}
            for item in (geo.get("assets") or []) if isinstance(item, dict)
        ],
    }},
    "managed_route_only_standard": bool(managed) and all(standard(ib) for ib in managed),
    "outbound_tags": [str(ob.get("tag") or "") for ob in (live.get("outbounds") or []) if isinstance(ob, dict)],
    "rule_count": len((live.get("routing") or {{}}).get("rules") or []),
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
    timeout_seconds: float = 240.0,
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

def _profile_inbounds_snapshot():
    st_i, body_i = panel.call("GET", f"/api/config-profiles/{{PROFILE_UUID}}/inbounds")
    data_i = ps.payload(body_i) or {{}}
    rows = data_i.get("inbounds") if isinstance(data_i, dict) else []
    if not isinstance(rows, list):
        rows = []
    return [
        {{"tag": str(row.get("tag") or ""), "uuid": str(row.get("uuid") or "")}}
        for row in rows
        if isinstance(row, dict) and row.get("tag") and row.get("uuid")
    ]

def _host_inbound_links_snapshot():
    tag_by_uuid = {{item["uuid"]: item["tag"] for item in _profile_inbounds_snapshot()}}
    st_hs, body_hs = panel.call("GET", "/api/hosts")
    host_rows = ps.payload(body_hs) or []
    if not isinstance(host_rows, list):
        host_rows = []
    links = []
    for row in host_rows:
        if not isinstance(row, dict):
            continue
        inbound = row.get("inbound") if isinstance(row.get("inbound"), dict) else {{}}
        inbound_uuid = str(inbound.get("configProfileInboundUuid") or "")
        tag = tag_by_uuid.get(inbound_uuid, "")
        if tag and row.get("uuid"):
            links.append({{"uuid": str(row["uuid"]), "tag": tag}})
    return links

def _squad_inbound_links_snapshot():
    tag_by_uuid = {{item["uuid"]: item["tag"] for item in _profile_inbounds_snapshot()}}
    st_q, body_q = panel.call("GET", "/api/internal-squads")
    data_q = ps.payload(body_q) or {{}}
    if isinstance(data_q, dict) and "response" in data_q and isinstance(data_q["response"], (dict, list)):
        data_q = data_q["response"]
    rows = data_q if isinstance(data_q, list) else (data_q.get("internalSquads") if isinstance(data_q, dict) else [])
    if not isinstance(rows, list):
        rows = []
    links = []
    for row in rows:
        if not isinstance(row, dict) or not row.get("uuid"):
            continue
        tags = []
        for inb in row.get("inbounds") or []:
            uuid = str(inb.get("uuid") or "") if isinstance(inb, dict) else str(inb or "")
            tag = tag_by_uuid.get(uuid, "")
            if tag:
                tags.append(tag)
        links.append({{
            "uuid": str(row["uuid"]),
            "name": str(row.get("name") or ""),
            "tags": sorted(set(tags)),
        }})
    return links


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
        "inbounds": _profile_inbounds_snapshot(),
        "hosts": _host_inbound_links_snapshot(),
        "squads": _squad_inbound_links_snapshot(),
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
elif ACTION == "strip_hysteria2":
    def _has_hy2(doc):
        return any(
            isinstance(ib, dict) and (
                str(ib.get("protocol") or "") in ("hysteria", "hysteria2")
                or str(ib.get("tag") or "").startswith("hysteria2")
            )
            for ib in (doc.get("inbounds") or [])
        )
    cfg["inbounds"] = [ib for ib in (cfg.get("inbounds") or []) if not _has_hy2({{"inbounds": [ib]}})]
    st_p, body_p = panel.call("PATCH", f"/api/config-profiles/{{PROFILE_UUID}}", {{"name": prof.get("name"), "config": cfg}})
    if st_p != 200:
        raise SystemExit(f"PATCH strip_hysteria2 failed: {{st_p}} {{body_p}}")
    _, cc = panel.call("GET", f"/api/config-profiles/{{PROFILE_UUID}}/computed-config")
    comp = _extract_computed_config(cc)
    print(json.dumps({{
        "profile_has_hysteria2": _has_hy2(cfg),
        "computed_has_hysteria2": _has_hy2(comp),
    }}))
elif ACTION == "verify_no_hysteria2":
    def _has_hy2(doc):
        return any(
            isinstance(ib, dict) and (
                str(ib.get("protocol") or "") in ("hysteria", "hysteria2")
                or str(ib.get("tag") or "").startswith("hysteria2")
            )
            for ib in (doc.get("inbounds") or [])
        )
    import time as _time
    deadline = _time.monotonic() + 60.0
    live = {{}}
    while _time.monotonic() < deadline:
        converged = _wait_converged(cfg)
        candidate = converged["live"]
        if not _has_hy2(candidate):
            live = candidate
            break
        _time.sleep(0.5)
    if not live:
        raise SystemExit("Node kept the Hysteria2 inbound after reapply")
    _, cc = panel.call("GET", f"/api/config-profiles/{{PROFILE_UUID}}/computed-config")
    comp = _extract_computed_config(cc)
    profile_tags = [ib.get("tag") for ib in (cfg.get("inbounds") or []) if isinstance(ib, dict) and ib.get("tag") != "GOWAVE_NODE_API_INBOUND"]
    live_tags = [ib.get("tag") for ib in (live.get("inbounds") or []) if isinstance(ib, dict) and ib.get("tag") != "GOWAVE_NODE_API_INBOUND"]
    managed = [ib for ib in (live.get("inbounds") or []) if isinstance(ib, dict) and ib.get("tag") != "GOWAVE_NODE_API_INBOUND"]
    route_only_all = bool(managed) and all(
        isinstance(ib.get("sniffing"), dict) and ib["sniffing"].get("routeOnly") is True for ib in managed
    )
    print(json.dumps({{
        "profile_has_hysteria2": _has_hy2(cfg),
        "computed_has_hysteria2": _has_hy2(comp),
        "live_has_hysteria2": _has_hy2(live),
        "profile_tags": profile_tags,
        "live_tags": live_tags,
        "tags_match": profile_tags == live_tags and len(live_tags) >= 2,
        "route_only_all": route_only_all,
        "live_ads": profile_has_ads_block(live),
        "computed_ads": profile_has_ads_block(comp),
        "live_cron": str(((live.get("geodata") or {{}}).get("cron") or "")),
    }}))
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
    if PARAMS.get("node_uuid") or PARAMS.get("host_links"):
        tag_to_uuid = {{item["tag"]: item["uuid"] for item in _profile_inbounds_snapshot()}}
        node_link = str(PARAMS.get("node_uuid") or "")
        if node_link:
            st_n, body_n = panel.call("PATCH", f"/api/nodes/{{node_link}}", {{
                "configProfile": {{
                    "activeConfigProfileUuid": PROFILE_UUID,
                    "activeInbounds": sorted(tag_to_uuid.values()),
                }},
            }})
            if st_n != 200:
                raise SystemExit(f"PATCH node links failed: {{st_n}} {{body_n}}")
        host_links = PARAMS.get("host_links") or []
        if host_links:
            st_h0, body_h0 = panel.call("GET", "/api/hosts")
            current_hosts = ps.payload(body_h0) or []
            if not isinstance(current_hosts, list):
                current_hosts = []
            current_inb = {{}}
            for host_row in current_hosts:
                if not isinstance(host_row, dict):
                    continue
                host_inb = host_row.get("inbound") if isinstance(host_row.get("inbound"), dict) else {{}}
                current_inb[str(host_row.get("uuid") or "")] = str(host_inb.get("configProfileInboundUuid") or "")
            for link in host_links:
                link_uuid = str((link or {{}}).get("uuid") or "")
                link_tag = str((link or {{}}).get("tag") or "")
                target_uuid = tag_to_uuid.get(link_tag, "")
                if not link_uuid or not target_uuid or current_inb.get(link_uuid) == target_uuid:
                    continue
                st_h, body_h = panel.call("PATCH", "/api/hosts", {{
                    "uuid": link_uuid,
                    "inbound": {{
                        "configProfileUuid": PROFILE_UUID,
                        "configProfileInboundUuid": target_uuid,
                    }},
                }})
                if st_h != 200:
                    raise SystemExit(f"PATCH host link failed: {{st_h}} {{body_h}}")
        squad_links = PARAMS.get("squad_links") or []
        if squad_links:
            previous_inbounds = PARAMS.get("previous_inbounds") or []
            old_tag_by_uuid = {{
                str(item.get("uuid") or ""): str(item.get("tag") or "")
                for item in previous_inbounds if isinstance(item, dict)
            }}
            st_s0, body_s0 = panel.call("GET", "/api/internal-squads")
            data_s0 = ps.payload(body_s0) or {{}}
            if isinstance(data_s0, dict) and "response" in data_s0 and isinstance(data_s0["response"], (dict, list)):
                data_s0 = data_s0["response"]
            current_squads = (
                data_s0 if isinstance(data_s0, list)
                else (data_s0.get("internalSquads") if isinstance(data_s0, dict) else [])
            )
            if not isinstance(current_squads, list):
                current_squads = []
            squad_by_uuid = {{
                str(row.get("uuid") or ""): row
                for row in current_squads if isinstance(row, dict) and row.get("uuid")
            }}
            for link in squad_links:
                suuid = str((link or {{}}).get("uuid") or "")
                row = squad_by_uuid.get(suuid)
                if not row:
                    continue
                current = []
                for inb in row.get("inbounds") or []:
                    uuid = str(inb.get("uuid") or "") if isinstance(inb, dict) else str(inb or "")
                    if uuid:
                        current.append(uuid)
                desired = []
                for uuid in current:
                    old_tag = old_tag_by_uuid.get(uuid, "")
                    mapped = tag_to_uuid.get(old_tag, uuid) if old_tag else uuid
                    if mapped and mapped not in desired:
                        desired.append(mapped)
                for tag in (link or {{}}).get("tags") or []:
                    mapped = tag_to_uuid.get(str(tag), "")
                    if mapped and mapped not in desired:
                        desired.append(mapped)
                if sorted(desired) == sorted(current):
                    continue
                st_s, body_s = panel.call("PATCH", "/api/internal-squads", {{
                    "uuid": suuid,
                    "name": str(row.get("name") or (link or {{}}).get("name") or ""),
                    "inbounds": desired,
                }})
                if st_s != 200:
                    raise SystemExit(f"PATCH squad links failed: {{st_s}} {{body_s}}")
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
        "tags_match": comp_tags == live_tags and len(live_tags) >= 3,
    }}))
elif ACTION == "verify_geodata_live":
    from modules.api_client import GEODATA_ASSETS, geodata_cron_for_node
    converged = _wait_converged(cfg)
    live = converged["live"]
    geo = live.get("geodata") if isinstance(live.get("geodata"), dict) else {{}}
    outbound = str(geo.get("outbound") or "")
    expected_cron = geodata_cron_for_node(PARAMS["node_uuid"], depends_on_trunk=outbound != "DIRECT")
    expected_assets = {{(a["file"], a["url"]) for a in GEODATA_ASSETS}}
    actual_assets = {{(str(a.get("file")), str(a.get("url"))) for a in (geo.get("assets") or []) if isinstance(a, dict)}}
    outbound_tags = {{str(ob.get("tag")) for ob in live.get("outbounds") or [] if isinstance(ob, dict)}}
    managed = [ib for ib in live.get("inbounds") or [] if isinstance(ib, dict) and ib.get("tag") != "GOWAVE_NODE_API_INBOUND"]
    route_only_all = bool(managed) and all(
        isinstance(ib.get("sniffing"), dict) and ib["sniffing"].get("routeOnly") is True for ib in managed
    )
    private_block = any(
        isinstance(r, dict) and r.get("outboundTag") == "BLOCK" and "geoip:private" in (r.get("ip") or [])
        for r in ((live.get("routing") or {{}}).get("rules") or [])
    )
    print(json.dumps({{
        "live_cron": str(geo.get("cron") or ""),
        "expected_cron": expected_cron,
        "cron_matches_node": str(geo.get("cron") or "") == expected_cron,
        "cron_window_ok": bool(
            expected_cron and (
                (outbound == "DIRECT" and expected_cron == geodata_cron_for_node(PARAMS["node_uuid"], depends_on_trunk=False))
                or (outbound != "DIRECT" and expected_cron == geodata_cron_for_node(PARAMS["node_uuid"], depends_on_trunk=True))
            )
        ),
        "assets_match": actual_assets == expected_assets,
        "outbound": outbound,
        "outbound_ok": outbound in outbound_tags and outbound not in ("", "BLOCK"),
        "outbound_is_direct": outbound == "DIRECT",
        "route_only_all": route_only_all,
        "geoip_private_block": private_block,
        "pid": converged["pid"],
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
            f"geoip:private did not block private address: {ru.get('private_ip')}")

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


def _run_routing_blocks_runtime(sink_ip: str) -> Dict[str, Any]:
    """Run pinned-Xray runtime checks for mandatory, user and built-in routing blocks."""
    import concurrent.futures
    import http.server
    import ipaddress
    import re
    import socket
    import socketserver
    import struct
    import subprocess
    import tempfile
    import threading
    import time

    core = MANAGED_CORE_BIN
    assets = MANAGED_ASSETS_DIR
    legacy_cidrs = ROUTING_LEGACY_BLOCK_CIDRS
    legacy_targets = ROUTING_LEGACY_BLOCK_TARGETS
    nat64_target = ROUTING_NAT64_TARGET
    product_ads_domain = ROUTING_PRODUCT_ADS_DOMAIN
    probe_uuid = "11111111-1111-4111-8111-111111111111"
    bt_handshake = b"\x13BitTorrent protocol" + b"\x00" * 8 + b"A" * 20 + b"B" * 20
    legacy_domains = tuple(f"sr-legacy-{idx}.test" for idx in range(len(legacy_targets)))
    hosts_map = {f"sr-legacy-{idx}.test": target for idx, target in enumerate(legacy_targets)}
    hosts_map.update({
        "sr-nat64.test": nat64_target,
        "sr-blockip.test": sink_ip,
        "sr-userblocked.test": sink_ip,
        "sr-control.test": sink_ip,
    })

    def free_port(bind_ip: str = "127.0.0.1") -> int:
        family = socket.AF_INET6 if ":" in bind_ip else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((bind_ip, 0))
            return int(sock.getsockname()[1])

    def wait_port_ready(port: int, bind_ip: str = "127.0.0.1", deadline: float = 10.0) -> bool:
        family = socket.AF_INET6 if ":" in bind_ip else socket.AF_INET
        end = time.monotonic() + deadline
        while time.monotonic() < end:
            try:
                with socket.socket(family, socket.SOCK_STREAM) as probe:
                    probe.settimeout(0.3)
                    probe.connect((bind_ip, int(port)))
                    return True
            except OSError:
                time.sleep(0.1)
        return False

    def make_handler(label: str, hits: list):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append((label, self.path))
                body = json.dumps({"outbound": label, "path": self.path}).encode("utf-8")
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

    class ReusableServerV6(ReusableServer):
        address_family = socket.AF_INET6

    def socks5_get(socks_port: int, target_host: str, target_port: int, path: str,
                   host_header: Optional[str] = None, timeout: float = 5.0) -> Dict[str, Any]:
        try:
            with socket.create_connection(("127.0.0.1", int(socks_port)), timeout=timeout) as sock:
                sock.settimeout(timeout)
                sock.sendall(b"\x05\x01\x00")
                greeting = sock.recv(2)
                if greeting != b"\x05\x00":
                    return {"ok": False, "reason": f"socks greeting {greeting!r}"}
                try:
                    ip_obj = ipaddress.ip_address(target_host)
                    if ip_obj.version == 4:
                        addr_bytes = b"\x01" + ip_obj.packed
                    else:
                        addr_bytes = b"\x04" + ip_obj.packed
                except ValueError:
                    host_b = target_host.encode("utf-8")
                    addr_bytes = b"\x03" + bytes([len(host_b)]) + host_b
                sock.sendall(b"\x05\x01\x00" + addr_bytes + struct.pack("!H", int(target_port)))
                rep = sock.recv(10)
                if len(rep) < 2 or rep[1] != 0:
                    return {"ok": False, "blocked": True, "reply_code": rep[1] if len(rep) >= 2 else None}
                header_host = host_header or target_host
                http_req = (
                    f"GET {path} HTTP/1.1\r\nHost: {header_host}\r\nConnection: close\r\n\r\n"
                ).encode("utf-8")
                sock.sendall(http_req)
                chunks = []
                for _ in range(16):
                    data = sock.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
                raw = b"".join(chunks).decode("utf-8", errors="replace")
                if "\r\n\r\n" not in raw:
                    return {"ok": False, "blocked": True, "raw": raw[:200]}
                _, body = raw.split("\r\n\r\n", 1)
                return {"ok": True, "data": json.loads(body)}
        except (TimeoutError, ConnectionResetError, BrokenPipeError, OSError) as exc:
            return {"ok": False, "blocked": True, "reason": str(exc)}

    def socks5_connect(socks_port: int, target_host: str, target_port: int, timeout: float = 4.0) -> socket.socket:
        sock = socket.create_connection(("127.0.0.1", int(socks_port)), timeout=timeout)
        try:
            sock.settimeout(timeout)
            sock.sendall(b"\x05\x01\x00")
            if sock.recv(2) != b"\x05\x00":
                raise OSError("unexpected SOCKS greeting")
            ip_obj = ipaddress.ip_address(target_host)
            addr_bytes = (b"\x01" if ip_obj.version == 4 else b"\x04") + ip_obj.packed
            sock.sendall(b"\x05\x01\x00" + addr_bytes + struct.pack("!H", int(target_port)))
            rep = sock.recv(10)
            if len(rep) < 2 or rep[1] != 0:
                raise OSError(f"SOCKS reply {rep!r}")
            return sock
        except Exception:
            sock.close()
            raise

    def start_core(config_path: Path, env: Dict[str, str], log_path: Path):
        log_handle = open(log_path, "w", encoding="utf-8")
        proc = subprocess.Popen(
            [core, "run", "-config", str(config_path)],
            env=env, stdout=log_handle, stderr=subprocess.STDOUT, text=True,
        )
        return proc, log_handle

    def stop_core(proc, log_handle) -> None:
        if proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=4)
        log_handle.close()

    def socks_inbound(tag: str, port: int) -> Dict[str, Any]:
        return {
            "tag": tag,
            "listen": "127.0.0.1",
            "port": int(port),
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
            "sniffing": {"enabled": True, "destOverride": ["http", "tls"], "routeOnly": False},
        }

    def vless_server_config(entry_port: int, exit_port: int) -> Dict[str, Any]:
        return {
            "log": {"loglevel": "info", "access": "none"},
            "inbounds": [
                {
                    "tag": "entry-vless",
                    "listen": "127.0.0.1",
                    "port": int(entry_port),
                    "protocol": "vless",
                    "settings": {
                        "clients": [{"id": probe_uuid, "email": "entry@probe.test"}],
                        "decryption": "none",
                    },
                },
                {
                    "tag": "exit-vless",
                    "listen": "127.0.0.1",
                    "port": int(exit_port),
                    "protocol": "vless",
                    "settings": {
                        "clients": [{"id": probe_uuid, "email": "exit@probe.test"}],
                        "decryption": "none",
                    },
                },
            ],
        }

    def vless_client_config(socks_port: int, server_port: int) -> Dict[str, Any]:
        return {
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "socks",
                "listen": "127.0.0.1",
                "port": int(socks_port),
                "protocol": "socks",
                "settings": {"auth": "noauth"},
            }],
            "outbounds": [{
                "tag": "proxy",
                "protocol": "vless",
                "settings": {
                    "vnext": [{
                        "address": "127.0.0.1",
                        "port": int(server_port),
                        "users": [{"id": probe_uuid, "encryption": "none"}],
                    }]
                },
                "streamSettings": {"network": "tcp", "security": "none"},
            }],
        }

    def has_key(obj: Any, key: str) -> bool:
        if isinstance(obj, dict):
            return key in obj or any(has_key(value, key) for value in obj.values())
        if isinstance(obj, list):
            return any(has_key(value, key) for value in obj)
        return False

    def compile_facts(compiled: Dict[str, Any], policy: Dict[str, Any]) -> Dict[str, Any]:
        rules = [rule for rule in ((compiled.get("routing") or {}).get("rules") or []) if isinstance(rule, dict)]
        outbounds = [ob for ob in (compiled.get("outbounds") or []) if isinstance(ob, dict)]
        direct = next((ob for ob in outbounds if ob.get("tag") == "DIRECT"), {})
        direct_settings = direct.get("settings") if isinstance(direct.get("settings"), dict) else {}
        final_rules = direct_settings.get("finalRules")

        def find_first(predicate):
            return next((idx for idx, rule in enumerate(rules) if predicate(rule)), None)

        geoip_idx = find_first(lambda rule: rule.get("outboundTag") == "BLOCK" and "geoip:private" in (rule.get("ip") or []))
        bt_idx = find_first(lambda rule: rule.get("outboundTag") == "BLOCK" and "bittorrent" in (rule.get("protocol") or []))
        ads_idx = find_first(lambda rule: rule.get("outboundTag") == "BLOCK" and "geosite:category-ads-all" in (rule.get("domain") or []))
        configured_block_domains = [str(item) for item in (policy.get("blockDomains") or [])]
        configured_block_ips = [str(item) for item in (policy.get("blockIps") or [])]
        blockdom_idx = find_first(lambda rule: (
            rule.get("outboundTag") == "BLOCK" and configured_block_domains
            and list(rule.get("domain") or []) == configured_block_domains
        ))
        blockip_idx = find_first(lambda rule: (
            rule.get("outboundTag") == "BLOCK" and configured_block_ips
            and list(rule.get("ip") or []) == configured_block_ips
        ))
        allow_idx = find_first(lambda rule: rule.get("outboundTag") != "BLOCK")
        sequence = [idx for idx in (geoip_idx, bt_idx, ads_idx, blockdom_idx, blockip_idx, allow_idx) if idx is not None]
        order_strict = bool(
            geoip_idx is not None and bt_idx is not None and ads_idx is not None
            and sequence == sorted(sequence) and len(set(sequence)) == len(sequence)
            and (allow_idx is None or ads_idx < allow_idx)
        )

        def inbounds_at(idx):
            if idx is None:
                return []
            tags = rules[idx].get("inboundTag")
            return sorted(str(tag) for tag in tags) if isinstance(tags, list) else []

        routing_ips = []
        for rule in rules:
            if isinstance(rule.get("ip"), list):
                routing_ips.extend(str(item) for item in rule["ip"])
        final_ips = []
        for final_rule in final_rules or []:
            if isinstance(final_rule, dict) and isinstance(final_rule.get("ip"), list):
                final_ips.extend(str(item) for item in final_rule["ip"])
        return {
            "geoip_private": geoip_idx is not None,
            "bittorrent": bt_idx is not None,
            "ads_before_allow": ads_idx is not None and (allow_idx is None or ads_idx < allow_idx),
            "order_strict": order_strict,
            "rule_indices": {
                "geoip": geoip_idx,
                "bittorrent": bt_idx,
                "ads": ads_idx,
                "blockDomains": blockdom_idx,
                "blockIps": blockip_idx,
                "allow": allow_idx,
            },
            "ads_inbounds": inbounds_at(ads_idx),
            "block_domains_inbounds": inbounds_at(blockdom_idx),
            "block_ips_inbounds": inbounds_at(blockip_idx),
            "configured_block_ips": configured_block_ips,
            "final_rules": final_rules,
            "has_final_rules": bool(final_rules),
            "direct_settings_keys": sorted(direct_settings.keys()),
            "has_dialer_proxy": has_key(compiled, "dialerProxy"),
            "has_ips_blocked": has_key(compiled, "ipsBlocked"),
            "legacy_in_routing": sorted({item for item in routing_ips if item in legacy_cidrs}),
            "legacy_in_final_rules": sorted({item for item in final_ips if item in legacy_cidrs}),
        }

    def facts_for_policy(policy: Dict[str, Any]) -> Dict[str, Any]:
        cfg = {
            "log": {"loglevel": "warning"},
            "inbounds": [
                socks_inbound("client-socks", free_port()),
                socks_inbound("trunk-in", free_port()),
            ],
        }
        compiled = apply_server_routing_to_config(
            cfg, policy, include_ads_block=True, trunk_inbound_tags=["trunk-in"]
        )
        return compile_facts(compiled, policy)

    plain_policy = {
        "preset": "off",
        "directDomains": ["full:control-allowed.test"],
        "directIps": [],
        "blockDomains": [],
        "blockIps": [],
    }
    user_policy = {
        "preset": "off",
        "directDomains": ["full:control-allowed.test"],
        "directIps": [],
        "blockDomains": ["full:sr-userblocked.test"],
        "blockIps": [f"{sink_ip}/32"],
    }
    cascade_with_policy = {
        "preset": "RU",
        "directDomains": [],
        "directIps": [],
        "blockDomains": [],
        "blockIps": ["198.51.100.77/32"],
    }
    cascade_without_policy = {
        "preset": "RU",
        "directDomains": [],
        "directIps": [],
        "blockDomains": [],
        "blockIps": [],
    }

    direct_hits: List[Tuple[str, str]] = []
    alt_hits: List[Tuple[str, str]] = []
    loopback_hits: List[Tuple[str, str]] = []
    torrent_hits: List[bytes] = []
    direct_port = free_port(sink_ip)
    alt_port = free_port(sink_ip)
    v4_port = free_port("127.0.0.1")
    v6_port = free_port("::1")
    torrent_port = free_port(sink_ip)

    srv_direct = ReusableServer((sink_ip, direct_port), make_handler("DIRECT", direct_hits))
    srv_alt = ReusableServer((sink_ip, alt_port), make_handler("ALT_OUT", alt_hits))
    srv_v4 = ReusableServer(("127.0.0.1", v4_port), make_handler("LOOPBACK_V4", loopback_hits))
    srv_v6 = ReusableServerV6(("::1", v6_port), make_handler("LOOPBACK_V6", loopback_hits))
    for server in (srv_direct, srv_alt, srv_v4, srv_v6):
        threading.Thread(target=server.serve_forever, daemon=True).start()

    torrent_sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    torrent_sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    torrent_sock.bind((sink_ip, torrent_port))
    torrent_sock.listen(16)
    torrent_stop = threading.Event()

    def accept_torrent_connections() -> None:
        torrent_sock.settimeout(0.2)
        while not torrent_stop.is_set():
            try:
                conn, _peer = torrent_sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            conn.settimeout(0.4)
            received = b""
            try:
                while len(received) < 256:
                    chunk = conn.recv(256 - len(received))
                    if not chunk:
                        break
                    received += chunk
                    if b"\n" in received:
                        break
            except OSError:
                pass
            torrent_hits.append(received)
            try:
                conn.close()
            except OSError:
                pass

    threading.Thread(target=accept_torrent_connections, daemon=True).start()

    hosts_path = Path("/etc/hosts")
    hosts_original = hosts_path.read_bytes()
    env_prod = dict(os.environ)
    env_prod["XRAY_LOCATION_ASSET"] = assets
    result: Dict[str, Any] = {"sink_ip": sink_ip}
    try:
        suffix = b"" if hosts_original.endswith(b"\n") else b"\n"
        entries = "".join(f"{ip}\t{name}\n" for name, ip in hosts_map.items()).encode("utf-8")
        hosts_path.write_bytes(hosts_original + suffix + entries)

        result["rule_compile"] = {
            "plain": facts_for_policy(plain_policy),
            "with_user_rules": facts_for_policy(user_policy),
            "cleared": facts_for_policy(plain_policy),
            "cascade_with_block": compile_facts(
                build_cascade_probe_xray_config(
                    cascade_with_policy,
                    direct_port, alt_port, free_port(), free_port(), free_port(),
                    sink_ip=sink_ip, include_ads_block=True,
                ),
                cascade_with_policy,
            ),
            "cascade_without_block": compile_facts(
                build_cascade_probe_xray_config(
                    cascade_without_policy,
                    direct_port, alt_port, free_port(), free_port(), free_port(),
                    sink_ip=sink_ip, include_ads_block=True,
                ),
                cascade_without_policy,
            ),
        }

        with tempfile.TemporaryDirectory(prefix="gowave-sr-blocks-") as tmpdir:
            tmp = Path(tmpdir)

            # 1. Product geodata: off preset blocks nine legacy ranges, IPv6, NAT64 and real ads
            #    on both the client entry and the trunk payload inbound.
            product_entry = free_port()
            product_trunk = free_port()
            product_cfg = build_dual_outbound_xray_config(
                {"log": {"loglevel": "warning"}},
                plain_policy,
                direct_port,
                alt_port,
                product_entry,
                sink_ip=sink_ip,
                include_ads_block=True,
                extra_inbounds=[socks_inbound("trunk-in", product_trunk)],
                trunk_inbound_tags=["trunk-in"],
            )
            product_cfg_path = tmp / "product-trial.json"
            product_cfg_path.write_text(json.dumps(product_cfg), encoding="utf-8")
            direct_hits.clear()
            alt_hits.clear()
            proc, log_handle = start_core(product_cfg_path, env_prod, tmp / "product-trial.log")
            try:
                if not (wait_port_ready(product_entry) and wait_port_ready(product_trunk)):
                    raise RuntimeError("product trial socks listener did not start")
                product_control: Dict[str, Any] = {}
                product_ads: Dict[str, Any] = {}
                product_legacy: Dict[str, Any] = {}
                for side, socks_port in (("entry", product_entry), ("exit", product_trunk)):
                    product_control[side] = socks5_get(
                        socks_port, sink_ip, direct_port, f"/product-control-{side}",
                        host_header="control-allowed.test", timeout=4.0,
                    )
                    product_ads[side] = socks5_get(
                        socks_port, sink_ip, direct_port, f"/product-ads-{side}",
                        host_header=product_ads_domain, timeout=2.0,
                    )
                    for idx, target in enumerate((*legacy_targets, nat64_target)):
                        product_legacy[f"{side}:{target}"] = socks5_get(
                            socks_port, target, 18080, f"/product-legacy-{side}-{idx}", timeout=1.5,
                        )
                time.sleep(0.2)
            finally:
                stop_core(proc, log_handle)
            result["product_trial"] = {
                "control": product_control,
                "ads": product_ads,
                "legacy": product_legacy,
                "hits": sorted(path for _label, path in direct_hits),
            }

            # 2. BitTorrent block on both entry and trunk payload inbounds; an ordinary HTTP
            #    control connection reaches the same TCP receiver.
            torrent_entry = free_port()
            torrent_trunk = free_port()
            torrent_compiled = apply_server_routing_to_config(
                {
                    "log": {"loglevel": "warning"},
                    "inbounds": [
                        socks_inbound("client-socks", torrent_entry),
                        socks_inbound("trunk-in", torrent_trunk),
                    ],
                },
                plain_policy,
                include_ads_block=True,
                trunk_inbound_tags=["trunk-in"],
            )
            torrent_cfg_path = tmp / "torrent-trial.json"
            torrent_cfg_path.write_text(json.dumps(torrent_compiled), encoding="utf-8")
            proc, log_handle = start_core(torrent_cfg_path, env_prod, tmp / "torrent-trial.log")
            try:
                if not (wait_port_ready(torrent_entry) and wait_port_ready(torrent_trunk)):
                    raise RuntimeError("torrent trial socks listener did not start")
                torrent_control: Dict[str, Any] = {}
                torrent_blocked: Dict[str, Any] = {}
                for side, socks_port in (("entry", torrent_entry), ("exit", torrent_trunk)):
                    torrent_hits.clear()
                    control_sock = socks5_connect(socks_port, sink_ip, torrent_port, timeout=4.0)
                    control_sock.sendall(
                        f"GET /torrent-control-{side} HTTP/1.1\r\nHost: control-allowed.test\r\n\r\n".encode()
                    )
                    deadline = time.monotonic() + 2.0
                    while time.monotonic() < deadline:
                        if any(hit.startswith(f"GET /torrent-control-{side} ".encode()) for hit in list(torrent_hits)):
                            break
                        time.sleep(0.05)
                    control_sock.close()
                    torrent_control[side] = {
                        "accepted": any(
                            hit.startswith(f"GET /torrent-control-{side} ".encode())
                            for hit in list(torrent_hits)
                        )
                    }
                    time.sleep(0.2)
                    torrent_hits.clear()
                    error = ""
                    try:
                        torrent_sock_client = socks5_connect(socks_port, sink_ip, torrent_port, timeout=4.0)
                        torrent_sock_client.sendall(bt_handshake)
                        time.sleep(0.5)
                        torrent_sock_client.close()
                    except OSError as exc:
                        error = str(exc)
                    time.sleep(0.3)
                    torrent_blocked[side] = {
                        "accepted": bool(torrent_hits),
                        "error": error,
                        "hits": [hit[:32].hex() for hit in list(torrent_hits[:2])],
                    }
            finally:
                stop_core(proc, log_handle)
            result["torrent_trial"] = {
                "control": torrent_control,
                "torrent": torrent_blocked,
            }

            def run_after_dns_trial(name: str, policy: Dict[str, Any]) -> Dict[str, Any]:
                entry_vport = free_port()
                exit_vport = free_port()
                entry_socks = free_port()
                exit_socks = free_port()
                server_base = vless_server_config(entry_vport, exit_vport)
                compiled = apply_server_routing_to_config(
                    server_base,
                    policy,
                    include_ads_block=True,
                    trunk_inbound_tags=["exit-vless"],
                )
                server_cfg_path = tmp / f"{name}-server.json"
                server_cfg_path.write_text(json.dumps(compiled), encoding="utf-8")
                entry_cfg_path = tmp / f"{name}-entry.json"
                exit_cfg_path = tmp / f"{name}-exit.json"
                entry_cfg_path.write_text(json.dumps(vless_client_config(entry_socks, entry_vport)), encoding="utf-8")
                exit_cfg_path.write_text(json.dumps(vless_client_config(exit_socks, exit_vport)), encoding="utf-8")
                direct_hits.clear()
                loopback_hits.clear()
                server_proc, server_log = start_core(server_cfg_path, env_prod, tmp / f"{name}-server.log")
                entry_proc, entry_log = start_core(entry_cfg_path, env_prod, tmp / f"{name}-entry.log")
                exit_proc, exit_log = start_core(exit_cfg_path, env_prod, tmp / f"{name}-exit.log")
                try:
                    if not (wait_port_ready(entry_vport) and wait_port_ready(exit_vport)):
                        raise RuntimeError(f"{name}: vless server listener did not start")
                    if not (wait_port_ready(entry_socks) and wait_port_ready(exit_socks)):
                        raise RuntimeError(f"{name}: vless client socks listener did not start")
                    controls: Dict[str, Any] = {}
                    for side, socks_port in (("entry", entry_socks), ("exit", exit_socks)):
                        controls[side] = socks5_get(
                            socks_port, "sr-control.test", direct_port,
                            f"/{name}-control-{side}", timeout=4.0,
                        )
                    tasks = []
                    for side, socks_port in (("entry", entry_socks), ("exit", exit_socks)):
                        for idx, (domain, ip_obj) in enumerate(zip(legacy_domains, legacy_targets)):
                            target_port = v4_port if ip_obj == "127.0.0.1" else (v6_port if ip_obj == "::1" else 18080)
                            tasks.append((
                                "legacy", f"{side}:{ip_obj}", socks_port, domain, target_port,
                                f"/{name}-legacy-{side}-{idx}", None, 1.6,
                            ))
                        tasks.append((
                            "legacy", f"{side}:{nat64_target}", socks_port, "sr-nat64.test", 18080,
                            f"/{name}-legacy-{side}-{len(legacy_domains)}", None, 1.6,
                        ))
                        tasks.append((
                            "blockip", side, socks_port, "sr-blockip.test", direct_port,
                            f"/{name}-blockip-{side}", None, 2.2,
                        ))
                        tasks.append((
                            "userblocked", side, socks_port, "sr-userblocked.test", direct_port,
                            f"/{name}-userblocked-{side}", None, 2.2,
                        ))
                        tasks.append((
                            "ads", side, socks_port, sink_ip, direct_port,
                            f"/{name}-ads-{side}", product_ads_domain, 2.2,
                        ))

                    def run_task(task):
                        category, key, socks_port, target_host, target_port, path, host_header, timeout = task
                        return category, key, socks5_get(
                            socks_port, target_host, target_port, path,
                            host_header=host_header, timeout=timeout,
                        )

                    grouped = {"legacy": {}, "blockip": {}, "userblocked": {}, "ads": {}}
                    with concurrent.futures.ThreadPoolExecutor(max_workers=12) as pool:
                        for category, key, outcome in pool.map(run_task, tasks):
                            grouped[category][key] = outcome
                    time.sleep(0.3)
                finally:
                    stop_core(entry_proc, entry_log)
                    stop_core(exit_proc, exit_log)
                    stop_core(server_proc, server_log)
                log_text = (tmp / f"{name}-server.log").read_text(encoding="utf-8", errors="replace")
                finalrule_targets = sorted({
                    match.group(1)
                    for match in re.finditer(
                        r"target blocked by a finalrule: tcp:\[?([0-9A-Fa-f:.]+)\]?:\d+", log_text
                    )
                })
                opened_targets = sorted({
                    match.group(1)
                    for match in re.finditer(
                        r"connection opened to tcp:\[?([0-9A-Fa-f:.]+)\]?:\d+", log_text
                    )
                })
                return {
                    "controls": controls,
                    "legacy": grouped["legacy"],
                    "blockip": grouped["blockip"],
                    "userblocked": grouped["userblocked"],
                    "ads": grouped["ads"],
                    "hits": sorted((label, path) for label, path in direct_hits),
                    "loopback_hits": sorted((label, path) for label, path in loopback_hits),
                    "finalrule_targets": finalrule_targets,
                    "opened_targets": opened_targets,
                    "detour_ads": f"taking detour [BLOCK] for [tcp:{product_ads_domain}:" in log_text,
                    "detour_userblocked": "taking detour [BLOCK] for [tcp:sr-userblocked.test:" in log_text,
                    "compiled": compile_facts(compiled, policy),
                }

            result["after_dns_with_user_rules"] = run_after_dns_trial("after-ru", user_policy)
            result["after_dns_cleared"] = run_after_dns_trial("after-cleared", plain_policy)
    finally:
        torrent_stop.set()
        try:
            torrent_sock.close()
        except OSError:
            pass
        for server in (srv_direct, srv_alt, srv_v4, srv_v6):
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass
        hosts_path.write_bytes(hosts_original)
    return result


def _routing_blocks_host_probe_script(sink_ip: str) -> str:
    return _host_python_script(f"""
import json
from tools.podman_e2e.server_routing import _run_routing_blocks_runtime
print(json.dumps(_run_routing_blocks_runtime({sink_ip!r})))
""")


def _run_route_only_runtime(sink_ip: str, repo_root: str) -> Dict[str, Any]:
    """Probe routeOnly compilation, target preservation, and installed listener boundaries."""
    import copy
    import hashlib
    import http.server
    import ipaddress
    import re
    import socket
    import socketserver
    import ssl
    import struct
    import subprocess
    import tempfile
    import threading
    import time
    import uuid as uuidlib
    from collections import Counter
    from pathlib import Path

    from modules.api_client import (
        STANDARD_SNIFFING,
        _API_OUTBOUND_TAGS,
        _is_api_inbound,
        _is_api_rule,
        apply_server_routing_to_config,
    )
    from modules.geodata_refresh import DEFAULT_RUNTIME_DIR, read_node_internal_config
    from modules.server_routing_runtime import (
        ServerRoutingRuntimeError,
        migrate_managed_profile_to_standard,
    )

    core = MANAGED_CORE_BIN
    assets = MANAGED_ASSETS_DIR
    probe_uuid = "11111111-1111-4111-8111-111111111111"
    route_uuid_bytes = bytearray(uuidlib.UUID(probe_uuid).bytes)
    route_uuid_bytes[6:8] = (1).to_bytes(2, "big")
    route_one_uuid = str(uuidlib.UUID(bytes=bytes(route_uuid_bytes)))
    api_inbound_tags = {"api", "GOWAVE_NODE_API_INBOUND"}
    legacy_sniffing = {
        "enabled": True,
        "destOverride": ["http", "tls", "quic", "fakedns"],
        "metadataOnly": False,
        "routeOnly": False,
    }
    off_policy = {
        "preset": "off",
        "directDomains": [],
        "directIps": [],
        "blockDomains": [],
        "blockIps": [],
    }
    ru_policy = {
        "preset": "RU",
        "directDomains": [],
        "directIps": [],
        "blockDomains": [],
        "blockIps": [],
    }
    api_inbound = {
        "tag": "GOWAVE_NODE_API_INBOUND",
        "listen": "@gowave-probe-api",
        "protocol": "tunnel",
        "settings": {},
        "sniffing": {
            "enabled": True,
            "destOverride": ["fakedns"],
            "metadataOnly": True,
            "routeOnly": False,
        },
    }
    api_outbound = {"tag": "GOWAVE_NODE_API", "protocol": "freedom"}
    api_rule = {
        "type": "field",
        "inboundTag": ["GOWAVE_NODE_API_INBOUND"],
        "outboundTag": "GOWAVE_NODE_API",
    }

    def free_port(bind_ip: str = "127.0.0.1") -> int:
        family = socket.AF_INET6 if ":" in bind_ip else socket.AF_INET
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((bind_ip, 0))
            return int(sock.getsockname()[1])

    def wait_port_ready(port: int, deadline: float = 10.0) -> bool:
        end = time.monotonic() + deadline
        while time.monotonic() < end:
            try:
                with socket.create_connection(("127.0.0.1", int(port)), timeout=0.3):
                    return True
            except OSError:
                time.sleep(0.1)
        return False

    def template_facts() -> Dict[str, Any]:
        tdir = Path(repo_root) / "assets" / "xray"
        files = sorted(tdir.glob("*.json"))
        hashes = {path.name: hashlib.sha256(path.read_bytes()).hexdigest() for path in files}
        sniff = {}
        for path in files:
            doc = json.loads(path.read_text(encoding="utf-8"))
            value = doc.get("sniffing") if isinstance(doc.get("sniffing"), dict) else {}
            sniff[path.name] = {
                "enabled": value.get("enabled"),
                "metadataOnly": value.get("metadataOnly"),
                "destOverride": value.get("destOverride"),
                "routeOnly": value.get("routeOnly"),
            }
        return {"hashes": hashes, "sniffing": sniff}

    def legacy_base() -> Dict[str, Any]:
        return {
            "log": {"loglevel": "warning"},
            "dns": {"servers": ["localhost"]},
            "inbounds": [
                {
                    "tag": "client-vless",
                    "listen": "127.0.0.1",
                    "port": free_port(),
                    "protocol": "vless",
                    "settings": {
                        "clients": [{"id": probe_uuid, "email": "alice@test"}],
                        "decryption": "none",
                    },
                    "sniffing": copy.deepcopy(legacy_sniffing),
                },
                {
                    "tag": "trunk-in",
                    "listen": "127.0.0.1",
                    "port": free_port(),
                    "protocol": "vless",
                    "settings": {
                        "clients": [{"id": probe_uuid, "email": "alice@test"}],
                        "decryption": "none",
                    },
                    "sniffing": copy.deepcopy(legacy_sniffing),
                },
                copy.deepcopy(api_inbound),
            ],
            "outbounds": [
                {"tag": "DIRECT", "protocol": "freedom"},
                {"tag": "BLOCK", "protocol": "blackhole"},
                copy.deepcopy(api_outbound),
            ],
            "routing": {"rules": [copy.deepcopy(api_rule)]},
        }

    def compare_compile(compiled: Dict[str, Any], base_doc: Dict[str, Any]) -> Dict[str, Any]:
        orig_in = [ib for ib in base_doc.get("inbounds") or [] if isinstance(ib, dict)]
        comp_in = [ib for ib in compiled.get("inbounds") or [] if isinstance(ib, dict)]
        orig_api_in = [ib for ib in orig_in if _is_api_inbound(ib)]
        comp_api_in = [ib for ib in comp_in if _is_api_inbound(ib)]
        orig_rules = [r for r in (base_doc.get("routing") or {}).get("rules") or [] if isinstance(r, dict)]
        comp_rules = [r for r in (compiled.get("routing") or {}).get("rules") or [] if isinstance(r, dict)]
        orig_api_rules = [r for r in orig_rules if _is_api_rule(r)]
        comp_api_rules = [r for r in comp_rules if _is_api_rule(r)]
        orig_api_out = [
            ob for ob in base_doc.get("outbounds") or []
            if isinstance(ob, dict) and ob.get("tag") in _API_OUTBOUND_TAGS
        ]
        comp_out = [ob for ob in compiled.get("outbounds") or [] if isinstance(ob, dict)]
        comp_api_out = [ob for ob in comp_out if ob.get("tag") in _API_OUTBOUND_TAGS]
        managed = [ib for ib in comp_in if not _is_api_inbound(ib)]
        orig_tags = [str(ib.get("tag")) for ib in orig_in]
        comp_tags = [str(ib.get("tag")) for ib in comp_in]
        sniffing = {str(ib.get("tag")): ib.get("sniffing") for ib in managed}
        return {
            "inbound_tags": comp_tags,
            "extra_inbounds": sorted(set(comp_tags) - set(orig_tags)),
            "missing_inbounds": sorted(set(orig_tags) - set(comp_tags)),
            "managed_sniffing": sniffing,
            "managed_sniff_standard": bool(managed) and all(ib.get("sniffing") == STANDARD_SNIFFING for ib in managed),
            "route_only_all": bool(managed) and all(
                isinstance(ib.get("sniffing"), dict) and ib["sniffing"].get("routeOnly") is True for ib in managed
            ),
            "api_inbound_same": orig_api_in == comp_api_in,
            "api_outbound_same": orig_api_out == comp_api_out,
            "api_rules_same": orig_api_rules == comp_api_rules,
            "dns_same": compiled.get("dns") == base_doc.get("dns"),
            "fakedns_same": compiled.get("fakedns") == base_doc.get("fakedns"),
            "domain_strategy": ((compiled.get("routing") or {}).get("domainStrategy") or ""),
            "outbound_tags": [str(ob.get("tag")) for ob in comp_out],
            "first_outbound": {
                "tag": comp_out[0].get("tag") if comp_out else "",
                "protocol": comp_out[0].get("protocol") if comp_out else "",
            },
        }

    def capture_error(func):
        try:
            func()
        except Exception as exc:
            return {"raised": True, "type": type(exc).__name__, "message": str(exc)}
        return {"raised": False, "type": "", "message": ""}

    before_templates = template_facts()
    compile_result: Dict[str, Any] = {}
    base_doc = legacy_base()
    standard_off = apply_server_routing_to_config(
        copy.deepcopy(base_doc), off_policy, include_ads_block=True, trunk_inbound_tags=["trunk-in"]
    )
    compile_result["standard_off"] = compare_compile(standard_off, base_doc)
    standard_ru = apply_server_routing_to_config(
        copy.deepcopy(base_doc), ru_policy, include_ads_block=True, trunk_inbound_tags=["trunk-in"]
    )
    compile_result["standard_ru"] = compare_compile(standard_ru, base_doc)
    cascade_state = {
        "protected_mode": True,
        "cascades": [{
            "inbound_tags": ["client-vless"],
            "users": ["alice@test"],
            "vless_route": "1",
            "trunk_tag": "TRUNK_A",
        }],
        "trunk_outbounds": [{"tag": "TRUNK_A", "protocol": "freedom"}],
    }
    protected_compile = apply_server_routing_to_config(
        copy.deepcopy(base_doc),
        off_policy,
        include_ads_block=True,
        cascade_state=cascade_state,
        trunk_inbound_tags=["trunk-in"],
    )
    compile_result["protected_cascade"] = compare_compile(protected_compile, base_doc)

    legacy_profile = legacy_base()
    legacy_profile["routing"]["rules"] = [
        copy.deepcopy(api_rule),
        {"type": "field", "outboundTag": "BLOCK", "ip": ["geoip:private"]},
        {"type": "field", "outboundTag": "BLOCK", "protocol": ["bittorrent"]},
    ]
    raw_before = json.dumps(legacy_profile, sort_keys=True)
    migrated = migrate_managed_profile_to_standard(
        legacy_profile,
        policy_entry=off_policy,
        geodata_cron="",
        node_uuid="00000000-0000-4000-8000-000000000001",
    )
    migrated_facts = compare_compile(migrated, legacy_profile)
    migrated_facts["input_unmodified"] = json.dumps(legacy_profile, sort_keys=True) == raw_before
    migrated_facts["geodata_present"] = "geodata" in migrated
    compile_result["migration_legacy"] = migrated_facts

    variant_doc = legacy_base()
    variant_doc["inbounds"][0]["sniffing"] = {
        "enabled": True,
        "destOverride": ["http", "tls", "quic", "fakedns+others"],
        "metadataOnly": False,
        "routeOnly": True,
    }
    pool_doc = legacy_base()
    pool_doc["fakedns"] = [{"ipPool": "198.18.0.0/15", "poolSize": 65535}]
    migration_bad = legacy_base()
    migration_bad["routing"]["rules"] = copy.deepcopy(legacy_profile["routing"]["rules"])
    migration_bad["inbounds"][0]["sniffing"] = copy.deepcopy(variant_doc["inbounds"][0]["sniffing"])
    compile_result["refusals"] = {
        "fakedns_legacy_variant": capture_error(lambda: apply_server_routing_to_config(
            copy.deepcopy(variant_doc), off_policy, include_ads_block=True, trunk_inbound_tags=["trunk-in"]
        )),
        "fakedns_pool": capture_error(lambda: apply_server_routing_to_config(
            copy.deepcopy(pool_doc), off_policy, include_ads_block=True, trunk_inbound_tags=["trunk-in"]
        )),
        "migration_fakedns": capture_error(lambda: migrate_managed_profile_to_standard(
            migration_bad, policy_entry=off_policy, geodata_cron="", node_uuid="00000000-0000-4000-8000-000000000001"
        )),
    }
    api_fakedns_doc = legacy_base()
    api_fakedns_doc["fakedns"] = [{"ipPool": "198.18.0.0/15", "poolSize": 65535}]
    for ib in api_fakedns_doc["inbounds"]:
        if not _is_api_inbound(ib):
            ib["sniffing"] = {
                "enabled": True,
                "destOverride": ["http", "tls", "quic"],
                "metadataOnly": False,
                "routeOnly": False,
            }
    try:
        api_fakedns_compiled = apply_server_routing_to_config(
            api_fakedns_doc, off_policy, include_ads_block=True, trunk_inbound_tags=["trunk-in"]
        )
        api_fakedns_result = {"raised": False, **compare_compile(api_fakedns_compiled, api_fakedns_doc)}
    except Exception as exc:
        api_fakedns_result = {"raised": True, "type": type(exc).__name__, "message": str(exc)}
    compile_result["api_fakedns_preserved"] = api_fakedns_result
    after_templates = template_facts()
    templates_result = {
        "files": sorted(before_templates["hashes"]),
        "sniffing": before_templates["sniffing"],
        "hashes_before": before_templates["hashes"],
        "hashes_after": after_templates["hashes"],
        "unchanged": before_templates["hashes"] == after_templates["hashes"],
    }

    def socks_inbound(tag: str, port: int) -> Dict[str, Any]:
        return {
            "tag": tag,
            "listen": "127.0.0.1",
            "port": int(port),
            "protocol": "socks",
            "settings": {"auth": "noauth", "udp": False},
            "sniffing": {
                "enabled": True,
                "destOverride": ["http", "tls", "quic"],
                "metadataOnly": False,
                "routeOnly": False,
            },
        }

    def make_handler(label: str, hits: list):
        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                hits.append((label, self.path))
                body = json.dumps({"outbound": label, "path": self.path}).encode("utf-8")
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

    def socks5_get(socks_port: int, target_host: str, target_port: int, path: str,
                   host_header: Optional[str] = None, timeout: float = 4.0) -> Dict[str, Any]:
        try:
            with socket.create_connection(("127.0.0.1", int(socks_port)), timeout=timeout) as sock:
                sock.settimeout(timeout)
                sock.sendall(b"\x05\x01\x00")
                if sock.recv(2) != b"\x05\x00":
                    return {"ok": False, "reason": "socks greeting"}
                try:
                    ip_obj = ipaddress.ip_address(target_host)
                    addr_bytes = (b"\x01" if ip_obj.version == 4 else b"\x04") + ip_obj.packed
                except ValueError:
                    host_b = target_host.encode("utf-8")
                    addr_bytes = b"\x03" + bytes([len(host_b)]) + host_b
                sock.sendall(b"\x05\x01\x00" + addr_bytes + struct.pack("!H", int(target_port)))
                rep = sock.recv(10)
                if len(rep) < 2 or rep[1] != 0:
                    return {"ok": False, "blocked": True, "reply_code": rep[1] if len(rep) >= 2 else None}
                header_host = host_header or target_host
                sock.sendall(
                    f"GET {path} HTTP/1.1\r\nHost: {header_host}\r\nConnection: close\r\n\r\n".encode("utf-8")
                )
                chunks = []
                for _ in range(16):
                    data = sock.recv(4096)
                    if not data:
                        break
                    chunks.append(data)
                raw = b"".join(chunks).decode("utf-8", errors="replace")
                if "\r\n\r\n" not in raw:
                    return {"ok": False, "blocked": True, "raw": raw[:160]}
                _, body = raw.split("\r\n\r\n", 1)
                return {"ok": True, "data": json.loads(body)}
        except (TimeoutError, ConnectionResetError, BrokenPipeError, OSError) as exc:
            return {"ok": False, "blocked": True, "reason": str(exc)}

    def start_core(config_path: Path, log_path: Path, env: Dict[str, str]):
        log_handle = open(log_path, "w", encoding="utf-8")
        proc = subprocess.Popen(
            [core, "run", "-config", str(config_path)],
            env=env, stdout=log_handle, stderr=subprocess.STDOUT, text=True,
        )
        return proc, log_handle

    def stop_core(proc, log_handle) -> None:
        if proc.poll() is None:
            try:
                proc.terminate()
            except OSError:
                pass
        try:
            proc.wait(timeout=4)
        except subprocess.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=4)
        log_handle.close()

    original_hits: List[Tuple[str, str]] = []
    resolved_hits: List[Tuple[str, str]] = []
    sink_port = None
    srv_original = None
    srv_resolved = None
    for _ in range(30):
        candidate = free_port(sink_ip)
        try:
            original_srv = ReusableServer((sink_ip, candidate), make_handler("ORIGINAL_TARGET", original_hits))
        except OSError:
            continue
        try:
            resolved_srv = ReusableServer(("127.0.0.1", candidate), make_handler("RESOLVED_LOOPBACK", resolved_hits))
        except OSError:
            original_srv.server_close()
            continue
        sink_port, srv_original, srv_resolved = candidate, original_srv, resolved_srv
        break
    if sink_port is None or srv_original is None or srv_resolved is None:
        raise RuntimeError(f"could not bind original and loopback sinks on {sink_ip}")
    for server in (srv_original, srv_resolved):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    env_prod = dict(os.environ)
    env_prod["XRAY_LOCATION_ASSET"] = assets
    result: Dict[str, Any] = {
        "compile": compile_result,
        "templates": templates_result,
    }
    hosts_path = Path("/etc/hosts")
    hosts_original = hosts_path.read_bytes()
    try:
        with socket.create_connection(("127.0.0.1", sink_port), timeout=3) as alive:
            alive.sendall(b"GET /resolved-alive HTTP/1.1\r\nHost: probe.test\r\nConnection: close\r\n\r\n")
            resolved_alive = b"200" in alive.recv(128)
        resolved_hits.clear()
        original_hits.clear()
        ro_hosts = {
            "sr-routeonly-off.test": "127.0.0.1",
            "sr-routeonly.ru": "127.0.0.1",
            "sr-unknown.test": "127.0.0.1",
            "sr-routeonly-cascade.test": "127.0.0.1",
        }
        hosts_suffix = b"" if hosts_original.endswith(b"\n") else b"\n"
        hosts_entries = "".join(f"{ip}\t{name}\n" for name, ip in ro_hosts.items()).encode("utf-8")
        hosts_path.write_bytes(hosts_original + hosts_suffix + hosts_entries)
        target_result: Dict[str, Any] = {"resolved_sink_alive": resolved_alive}
        off_ro_policy = {
            "preset": "off",
            "directDomains": ["full:sr-routeonly-off.test"],
            "directIps": [],
            "blockDomains": [],
            "blockIps": [],
        }
        with tempfile.TemporaryDirectory(prefix="gowave-ro-") as tmpdir:
            tmp = Path(tmpdir)

            def run_socks_target_trial(name: str, policy: Dict[str, Any], requests: Dict[str, str]) -> Dict[str, Any]:
                socks_port = free_port()
                base_cfg = {
                    "log": {"loglevel": "info", "access": "none"},
                    "inbounds": [socks_inbound("client-socks", socks_port)],
                }
                compiled = apply_server_routing_to_config(base_cfg, policy, include_ads_block=True)
                cfg_path = tmp / f"ro-{name}.json"
                cfg_path.write_text(json.dumps(compiled), encoding="utf-8")
                log_path = tmp / f"ro-{name}.log"
                original_hits.clear()
                resolved_hits.clear()
                proc, log_handle = start_core(cfg_path, log_path, env_prod)
                try:
                    if not wait_port_ready(socks_port):
                        raise RuntimeError(f"routeOnly {name} socks listener did not start")
                    outcomes = {}
                    for key, header_host in requests.items():
                        outcomes[key] = socks5_get(
                            socks_port, sink_ip, sink_port, f"/ro-{name}-{key}",
                            host_header=header_host, timeout=4.0,
                        )
                    time.sleep(0.2)
                finally:
                    stop_core(proc, log_handle)
                log_text = log_path.read_text(encoding="utf-8", errors="replace")
                return {
                    "requests": outcomes,
                    "route_only_all": all(
                        isinstance(ib.get("sniffing"), dict) and ib["sniffing"].get("routeOnly") is True
                        for ib in compiled.get("inbounds") or []
                    ),
                    "hits_original": sorted(path for _label, path in original_hits),
                    "hits_resolved": sorted(path for _label, path in resolved_hits),
                    "sniffed": sorted(set(re.findall(r"sniffed domain: ([^\s]+)", log_text))),
                    "detours": dict(Counter(re.findall(r"taking detour \[([^\]]+)\]", log_text))),
                }

            target_result["off"] = run_socks_target_trial(
                "off", off_ro_policy, {"matched": "sr-routeonly-off.test", "unknown": "sr-unknown.test"}
            )
            target_result["ru"] = run_socks_target_trial(
                "ru", ru_policy, {"matched": "sr-routeonly.ru", "unknown": "sr-unknown.test"}
            )

            vless_port = free_port()
            cli_socks = free_port()
            cascade_base = {
                "log": {"loglevel": "info", "access": "none"},
                "inbounds": [{
                    "tag": "client-vless",
                    "listen": "127.0.0.1",
                    "port": vless_port,
                    "protocol": "vless",
                    "settings": {
                        "clients": [{"id": probe_uuid, "email": "alice@test"}],
                        "decryption": "none",
                    },
                    "sniffing": copy.deepcopy(legacy_sniffing),
                }],
            }
            cascade_compiled = apply_server_routing_to_config(
                cascade_base, off_policy, include_ads_block=True, cascade_state=cascade_state
            )
            cascade_cfg_path = tmp / "ro-cascade-server.json"
            cascade_cfg_path.write_text(json.dumps(cascade_compiled), encoding="utf-8")
            cascade_client_cfg = {
                "log": {"loglevel": "warning"},
                "inbounds": [{
                    "tag": "socks",
                    "listen": "127.0.0.1",
                    "port": cli_socks,
                    "protocol": "socks",
                    "settings": {"auth": "noauth"},
                }],
                "outbounds": [{
                    "tag": "proxy",
                    "protocol": "vless",
                    "settings": {
                        "vnext": [{
                            "address": "127.0.0.1",
                            "port": vless_port,
                            "users": [{"id": route_one_uuid, "encryption": "none"}],
                        }]
                    },
                    "streamSettings": {"network": "tcp", "security": "none"},
                }],
            }
            cascade_client_path = tmp / "ro-cascade-client.json"
            cascade_client_path.write_text(json.dumps(cascade_client_cfg), encoding="utf-8")
            cascade_server_log = tmp / "ro-cascade-server.log"
            cascade_client_log = tmp / "ro-cascade-client.log"
            original_hits.clear()
            resolved_hits.clear()
            server_proc, server_handle = start_core(cascade_cfg_path, cascade_server_log, env_prod)
            client_proc, client_handle = start_core(cascade_client_path, cascade_client_log, env_prod)
            try:
                if not wait_port_ready(vless_port) or not wait_port_ready(cli_socks):
                    raise RuntimeError("routeOnly cascade listeners did not start")
                cascade_outcomes = {}
                for key, header_host in (
                    ("matched", "sr-routeonly-cascade.test"),
                    ("unknown", "sr-unknown.test"),
                ):
                    cascade_outcomes[key] = socks5_get(
                        cli_socks, sink_ip, sink_port, f"/ro-cascade-{key}",
                        host_header=header_host, timeout=4.0,
                    )
                time.sleep(0.2)
            finally:
                stop_core(client_proc, client_handle)
                stop_core(server_proc, server_handle)
            cascade_log_text = cascade_server_log.read_text(encoding="utf-8", errors="replace")
            target_result["cascade"] = {
                "requests": cascade_outcomes,
                "route_only_all": all(
                    isinstance(ib.get("sniffing"), dict) and ib["sniffing"].get("routeOnly") is True
                    for ib in cascade_compiled.get("inbounds") or []
                ),
                "hits_original": sorted(path for _label, path in original_hits),
                "hits_resolved": sorted(path for _label, path in resolved_hits),
                "sniffed": sorted(set(re.findall(r"sniffed domain: ([^\s]+)", cascade_log_text))),
                "detours": dict(Counter(re.findall(r"taking detour \[([^\]]+)\]", cascade_log_text))),
            }
        result["target_ip"] = target_result

        # Installed listeners and REALITY / cover boundaries read back from the real host.
        live = read_node_internal_config(Path(DEFAULT_RUNTIME_DIR))
        inbounds = [ib for ib in live.get("inbounds") or [] if isinstance(ib, dict)]
        managed = [ib for ib in inbounds if str(ib.get("tag")) not in api_inbound_tags]
        reality = next((
            ib for ib in inbounds
            if str(ib.get("protocol")) == "vless"
            and str(ib.get("port")) == "8443"
            and ((ib.get("streamSettings") or {}).get("security") == "reality")
        ), None)
        hy2 = next((
            ib for ib in inbounds
            if str(ib.get("protocol")) == "hysteria" and str(ib.get("port")) == "443"
        ), None)
        reality_facts = None
        if reality is not None:
            stream = reality.get("streamSettings") if isinstance(reality.get("streamSettings"), dict) else {}
            reality_settings = stream.get("realitySettings") if isinstance(stream.get("realitySettings"), dict) else {}
            tcp_settings = stream.get("tcpSettings") if isinstance(stream.get("tcpSettings"), dict) else {}
            reality_facts = {
                "listen": reality.get("listen"),
                "port": reality.get("port"),
                "protocol": reality.get("protocol"),
                "network": stream.get("network"),
                "security": stream.get("security"),
                "acceptProxyProtocol": tcp_settings.get("acceptProxyProtocol"),
                "dest": reality_settings.get("dest"),
                "xver": reality_settings.get("xver"),
                "serverNames": reality_settings.get("serverNames"),
            }
        reality_domain = ""
        if reality_facts and isinstance(reality_facts.get("serverNames"), list) and reality_facts["serverNames"]:
            reality_domain = str(reality_facts["serverNames"][0])
        hy2_facts = None
        if hy2 is not None:
            hy2_facts = {
                "listen": hy2.get("listen"),
                "port": hy2.get("port"),
                "protocol": hy2.get("protocol"),
            }

        def sniff_standard(value: Any) -> bool:
            return (
                isinstance(value, dict)
                and value.get("enabled") is True
                and value.get("metadataOnly") is False
                and value.get("routeOnly") is True
                and isinstance(value.get("destOverride"), list)
                and sorted(str(x) for x in value["destOverride"]) == ["http", "quic", "tls"]
            )

        live_route_only = {
            str(ib.get("tag")): ib.get("sniffing") for ib in managed
        }
        api_live = [ib for ib in inbounds if str(ib.get("tag")) in api_inbound_tags]
        live_facts = {
            "managed_sniff_standard": bool(managed) and all(sniff_standard(ib.get("sniffing")) for ib in managed),
            "managed_sniffing": live_route_only,
            "reality": reality_facts,
            "hysteria2": hy2_facts,
            "api_inbound_present": bool(api_live),
            "api_inbound_count": len(api_live),
        }

        tcp_proc = subprocess.run(["ss", "-ltnp"], capture_output=True, text=True, timeout=20)
        udp_proc = subprocess.run(["ss", "-lunp"], capture_output=True, text=True, timeout=20)

        def parse_tcp(text: str) -> Dict[int, Dict[str, Any]]:
            table: Dict[int, Dict[str, Any]] = {}
            for line in text.splitlines():
                fields = line.split()
                if len(fields) < 4:
                    continue
                local = fields[3]
                addr, _, port_text = local.rpartition(":")
                if not port_text.isdigit():
                    continue
                port = int(port_text)
                entry = table.setdefault(port, {"addresses": set(), "processes": set()})
                entry["addresses"].add(addr or "*")
                entry["processes"].update(re.findall(r'users:\(\("([^"]+)"', line))
            return {
                port: {
                    "addresses": sorted(value["addresses"]),
                    "processes": sorted(value["processes"]),
                }
                for port, value in table.items()
            }

        tcp_table = parse_tcp(tcp_proc.stdout or "")
        udp443_addresses = set()
        udp443_processes = set()
        for line in (udp_proc.stdout or "").splitlines():
            fields = line.split()
            if len(fields) < 4:
                continue
            addr, _, port_text = fields[3].rpartition(":")
            if port_text != "443":
                continue
            udp443_addresses.add(addr or "*")
            udp443_processes.update(re.findall(r'users:\(\("([^"]+)"', line))

        nginx_proc = subprocess.run(["nginx", "-T"], capture_output=True, text=True, timeout=20)
        nginx_text = (nginx_proc.stdout or "") + "\n" + (nginx_proc.stderr or "")
        nginx_lines = nginx_text.splitlines()
        listen_9443 = [
            line.strip() for line in nginx_lines
            if line.strip().startswith("listen ") and "127.0.0.1:9443" in line
        ]
        nginx_version_proc = subprocess.run(["nginx", "-v"], capture_output=True, text=True, timeout=10)
        nginx_facts = {
            "returncode": nginx_proc.returncode,
            "version": (nginx_version_proc.stderr or nginx_version_proc.stdout or "").strip(),
            "proxy_protocol_on": any("proxy_protocol on;" in line for line in nginx_lines),
            "ssl_preread_on": any("ssl_preread on;" in line for line in nginx_lines),
            "listen_9443_lines": listen_9443[:4],
            "listen_9443_proxy": any("proxy_protocol" in line for line in listen_9443),
            "reality_map_route": bool(reality_domain) and f"{reality_domain} 127.0.0.1:8443;" in nginx_text,
            "cover_route_count": nginx_text.count("127.0.0.1:9443;"),
            "listen_443_v4": bool(re.search(r"\blisten\s+443\b", nginx_text)),
            "listen_443_v6": bool(re.search(r"\blisten\s+\[::\]:443\b", nginx_text)),
            "xhttp_forwarded_remote": "grpc_set_header X-Forwarded-For $remote_addr;" in nginx_text,
            "xhttp_real_ip_remote": "grpc_set_header X-Real-IP $remote_addr;" in nginx_text,
            "xhttp_body_zero": "client_max_body_size 0;" in nginx_text,
        }

        def http_cover_through_443() -> Dict[str, Any]:
            if not reality_domain:
                return {"ok": False, "status": None, "error": "no REALITY server name"}
            try:
                ctx = ssl._create_unverified_context()
                with socket.create_connection(("127.0.0.1", 443), timeout=5) as raw:
                    with ctx.wrap_socket(raw, server_hostname=reality_domain) as tls:
                        tls.settimeout(5)
                        tls.sendall(
                            f"GET / HTTP/1.1\r\nHost: {reality_domain}\r\nConnection: close\r\n\r\n".encode()
                        )
                        data = b""
                        while len(data) < 16384:
                            chunk = tls.recv(4096)
                            if not chunk:
                                break
                            data += chunk
                text = data.decode("utf-8", errors="replace")
                parts = text.split("\r\n", 1)[0].split()
                status = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None
                body = text.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in text else ""
                return {
                    "ok": True,
                    "status": status,
                    "body_len": len(body),
                    "has_html": "<html" in body.lower() or "<!doctype" in body.lower(),
                    "sni": reality_domain,
                }
            except Exception as exc:
                return {"ok": False, "status": None, "error": str(exc), "sni": reality_domain}

        def direct_tls_handshake(port: int) -> bool:
            if not reality_domain:
                return False
            try:
                ctx = ssl._create_unverified_context()
                with socket.create_connection(("127.0.0.1", port), timeout=2) as raw:
                    raw.settimeout(2)
                    with ctx.wrap_socket(raw, server_hostname=reality_domain):
                        return True
            except Exception:
                return False

        ipv6_kernel = Path("/proc/net/if_inet6").exists() and bool(Path("/proc/net/if_inet6").read_text().strip())
        installed = {
            "live": live_facts,
            "ipv6_kernel": ipv6_kernel,
            "tcp_listeners": {
                "443": tcp_table.get(443, {"addresses": [], "processes": []}),
                "8443": tcp_table.get(8443, {"addresses": [], "processes": []}),
                "9443": tcp_table.get(9443, {"addresses": [], "processes": []}),
            },
            "udp443": {
                "addresses": sorted(udp443_addresses),
                "processes": sorted(udp443_processes),
            },
            "nginx": nginx_facts,
            "https_cover_443": http_cover_through_443(),
            "direct_8443_tls_ok": direct_tls_handshake(8443),
            "direct_9443_tls_ok": direct_tls_handshake(9443),
        }
        # Xray trusts only X-Forwarded-For supplied by the local proxy layer.
        xff_hits: List[Tuple[str, str]] = []
        xff_port = free_port(sink_ip)
        srv_xff = ReusableServer((sink_ip, xff_port), make_handler("XFF_SINK", xff_hits))
        threading.Thread(target=srv_xff.serve_forever, daemon=True).start()
        ws_port = free_port()
        ws_server = {
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "ws-in",
                "listen": "127.0.0.1",
                "port": ws_port,
                "protocol": "vless",
                "settings": {"clients": [{"id": probe_uuid, "email": "xff@test"}], "decryption": "none"},
                "streamSettings": {
                    "network": "ws",
                    "wsSettings": {"path": "/ws"},
                    "sockopt": {"trustedXForwardedFor": ["X-Forwarded-For"]},
                },
            }],
            "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}, {"tag": "BLOCK", "protocol": "blackhole"}],
            "routing": {
                "domainStrategy": "AsIs",
                "rules": [{
                    "type": "field",
                    "source": ["203.0.113.77", "203.0.113.88"],
                    "outboundTag": "BLOCK",
                }],
            },
        }
        xff_variants = {
            "no_header": {},
            "xff_forged": {"X-Forwarded-For": "203.0.113.77"},
            "xreal_forged": {"X-Real-IP": "203.0.113.88"},
            "xff_and_xreal": {"X-Forwarded-For": "203.0.113.77", "X-Real-IP": "203.0.113.88"},
        }
        with tempfile.TemporaryDirectory(prefix="gowave-xff-") as xffdir:
            xtmp = Path(xffdir)
            ws_srv_path = xtmp / "ws-server.json"
            ws_srv_path.write_text(json.dumps(ws_server), encoding="utf-8")
            server_proc, server_log_handle = start_core(ws_srv_path, xtmp / "ws-server.log", env_prod)
            xff_facts: Dict[str, Any] = {}
            try:
                if not wait_port_ready(ws_port):
                    raise RuntimeError("WS XFF server listener did not start")
                for variant, headers in xff_variants.items():
                    socks = free_port()
                    ws_settings: Dict[str, Any] = {"path": "/ws"}
                    if headers:
                        ws_settings["headers"] = dict(headers)
                    client_cfg = {
                        "log": {"loglevel": "warning"},
                        "inbounds": [{"tag": "socks", "listen": "127.0.0.1", "port": socks,
                                      "protocol": "socks", "settings": {"auth": "noauth"}}],
                        "outbounds": [{
                            "tag": "ws", "protocol": "vless",
                            "settings": {"vnext": [{
                                "address": "127.0.0.1", "port": ws_port,
                                "users": [{"id": probe_uuid, "encryption": "none"}],
                            }]},
                            "streamSettings": {"network": "ws", "wsSettings": ws_settings},
                        }],
                    }
                    cli_path = xtmp / f"ws-client-{variant}.json"
                    cli_path.write_text(json.dumps(client_cfg), encoding="utf-8")
                    xff_hits.clear()
                    client_proc, client_log_handle = start_core(cli_path, xtmp / f"ws-client-{variant}.log", env_prod)
                    try:
                        if not wait_port_ready(socks):
                            raise RuntimeError(f"WS XFF client {variant} did not start")
                        outcome = socks5_get(socks, sink_ip, xff_port, f"/xff-{variant}", timeout=4.0)
                    finally:
                        stop_core(client_proc, client_log_handle)
                    delivered = bool(outcome.get("ok")) and f"/xff-{variant}" in [
                        path for _label, path in xff_hits
                    ]
                    xff_facts[variant] = {
                        "delivered": delivered,
                        "ok": bool(outcome.get("ok")),
                        "blocked": bool(outcome.get("blocked")),
                        "hits": [path for _label, path in xff_hits],
                    }
            finally:
                stop_core(server_proc, server_log_handle)
                try:
                    srv_xff.shutdown()
                except Exception:
                    pass
                try:
                    srv_xff.server_close()
                except Exception:
                    pass
            result["xray_xff"] = {
                "trusted": ["X-Forwarded-For"],
                "variants": xff_facts,
            }

        result["installed"] = installed
    finally:
        hosts_path.write_bytes(hosts_original)
        for server in (srv_original, srv_resolved):
            try:
                server.shutdown()
            except Exception:
                pass
            try:
                server.server_close()
            except Exception:
                pass
    return result


def _route_only_host_probe_script(sink_ip: str) -> str:
    return _host_python_script(f"""
import json
from tools.podman_e2e.server_routing import _run_route_only_runtime
print(json.dumps(_run_route_only_runtime({sink_ip!r}, {_repo_in_container()!r})))
""")


def _verify_routing_blocks_payload(case_id: str, payload: Dict[str, Any]) -> None:
    """Assert mandatory, user and built-in Freedom block boundaries observed by the probe."""
    legacy_targets = tuple(ROUTING_LEGACY_BLOCK_TARGETS)
    all_targets = legacy_targets + (ROUTING_NAT64_TARGET,)
    managed_inbounds = ["client-socks", "trunk-in"]

    compile_facts = payload.get("rule_compile") or {}
    for key in ("plain", "with_user_rules", "cleared"):
        facts = compile_facts.get(key) or {}
        require(case_id, facts.get("geoip_private") is True and facts.get("bittorrent") is True,
                f"{key} profile lacks geoip:private or bittorrent BLOCK: {facts}")
        require(case_id, facts.get("ads_before_allow") is True and facts.get("order_strict") is True,
                f"{key} rule order is not geoip/bittorrent/ads/blocks/allow: {facts.get('rule_indices')}")
        require(case_id, facts.get("has_dialer_proxy") is False and facts.get("has_ips_blocked") is False,
                f"{key} config contains dialerProxy or removed ipsBlocked: {facts}")
        require(case_id, facts.get("legacy_in_routing") == [] and facts.get("legacy_in_final_rules") == [],
                f"{key} profile duplicates the nine legacy CIDRs: {facts}")
        require(case_id, facts.get("ads_inbounds") == managed_inbounds,
                f"{key} ads block does not cover client and trunk payload inbounds: {facts.get('ads_inbounds')}")
    plain_facts = compile_facts.get("plain") or {}
    require(case_id, plain_facts.get("has_final_rules") is False and not plain_facts.get("final_rules"),
            f"plain profile unexpectedly creates DIRECT finalRules: {plain_facts.get('final_rules')}")
    user_facts = compile_facts.get("with_user_rules") or {}
    user_block_ips = user_facts.get("configured_block_ips") or []
    user_final = user_facts.get("final_rules") or []
    require(case_id, len(user_final) == 1 and user_final[0].get("action") == "block"
            and user_final[0].get("ip") == user_block_ips and user_block_ips,
            f"DIRECT finalRules are not limited to operator blockIps: {user_final}")
    require(case_id, user_facts.get("block_domains_inbounds") == managed_inbounds
            and user_facts.get("block_ips_inbounds") == managed_inbounds,
            f"custom user blocks do not cover client and trunk payload inbounds: {user_facts}")
    cleared_facts = compile_facts.get("cleared") or {}
    require(case_id, cleared_facts.get("has_final_rules") is False,
            f"cleared user rules left DIRECT finalRules behind: {cleared_facts.get('final_rules')}")
    cascade_with = compile_facts.get("cascade_with_block") or {}
    cascade_with_final = cascade_with.get("final_rules") or []
    require(case_id, len(cascade_with_final) == 1 and cascade_with_final[0].get("action") == "block"
            and cascade_with_final[0].get("ip") == ["198.51.100.77/32"]
            and cascade_with.get("has_dialer_proxy") is False
            and cascade_with.get("legacy_in_routing") == []
            and cascade_with.get("legacy_in_final_rules") == []
            and cascade_with.get("has_ips_blocked") is False,
            f"protected cascade DIRECT outbound is not limited to operator blockIps: {cascade_with}")
    cascade_without = compile_facts.get("cascade_without_block") or {}
    require(case_id, cascade_without.get("has_final_rules") is False
            and cascade_without.get("has_dialer_proxy") is False
            and cascade_without.get("legacy_in_routing") == []
            and cascade_without.get("legacy_in_final_rules") == [],
            f"protected cascade without blockIps kept finalRules or dialerProxy: {cascade_without}")

    product = payload.get("product_trial") or {}
    for side in ("entry", "exit"):
        control = (product.get("control") or {}).get(side) or {}
        require(case_id, (control.get("data") or {}).get("outbound") == "DIRECT",
                f"product off control did not reach the DIRECT receiver via {side}: {control}")
        ads = (product.get("ads") or {}).get(side) or {}
        require(case_id, ads.get("blocked") is True,
                f"product geosite:category-ads-all did not block the ads domain via {side}: {ads}")
        for target in all_targets:
            outcome = (product.get("legacy") or {}).get(f"{side}:{target}") or {}
            require(case_id, outcome.get("blocked") is True,
                    f"product geoip:private did not block {target} via {side}: {outcome}")
    product_hits = product.get("hits") or []
    require(case_id, all(f"/product-control-{side}" in product_hits for side in ("entry", "exit")),
            f"product off controls are not observed on the receiver: {product_hits}")
    require(case_id, not any(
        path.startswith(("/product-ads-", "/product-legacy-")) for path in product_hits
    ), f"blocked product request reached the receiver: {product_hits}")

    torrent = payload.get("torrent_trial") or {}
    for side in ("entry", "exit"):
        control = (torrent.get("control") or {}).get(side) or {}
        blocked = (torrent.get("torrent") or {}).get(side) or {}
        require(case_id, control.get("accepted") is True,
                f"BitTorrent control did not reach the TCP receiver via {side}: {control}")
        require(case_id, blocked.get("accepted") is False,
                f"BitTorrent handshake reached the receiver via {side}: {blocked}")

    ru = payload.get("after_dns_with_user_rules") or {}
    ru_compiled = ru.get("compiled") or {}
    require(case_id, ru_compiled.get("has_final_rules") is True
            and ru_compiled.get("has_dialer_proxy") is False
            and ru_compiled.get("legacy_in_routing") == []
            and ru_compiled.get("legacy_in_final_rules") == []
            and ru_compiled.get("block_ips_inbounds") == ["entry-vless", "exit-vless"]
            and ru_compiled.get("block_domains_inbounds") == ["entry-vless", "exit-vless"],
            f"RU after-DNS profile blocks/inbounds are incomplete: {ru_compiled}")
    for side in ("entry", "exit"):
        control = (ru.get("controls") or {}).get(side) or {}
        require(case_id, control.get("blocked") is True,
                f"operator blockIps did not block the resolved control via {side}: {control}")
        for target in all_targets:
            outcome = (ru.get("legacy") or {}).get(f"{side}:{target}") or {}
            require(case_id, outcome.get("blocked") is True,
                    f"Freedom did not block after DNS {target} via {side}: {outcome}")
        for category in ("blockip", "userblocked", "ads"):
            outcome = (ru.get(category) or {}).get(side) or {}
            require(case_id, outcome.get("blocked") is True,
                    f"RU {category} block did not apply via {side}: {outcome}")
    ru_final = set(ru.get("finalrule_targets") or [])
    for target in all_targets:
        require(case_id, target in ru_final,
                f"Freedom finalrule did not log the blocked after-DNS target {target}: {sorted(ru_final)}")
    require(case_id, payload.get("sink_ip") in ru_final,
            f"operator blockIps did not block after DNS: {sorted(ru_final)}")
    ru_opened = set(ru.get("opened_targets") or [])
    require(case_id, not (ru_opened & set(all_targets)),
            f"Freedom opened a connection to a blocked legacy target: {sorted(ru_opened & set(all_targets))}")
    require(case_id, ru.get("detour_ads") is True and ru.get("detour_userblocked") is True,
            "RU ads or user blockDomains did not route to BLOCK")
    ru_hits = {path for _label, path in (ru.get("hits") or [])}
    require(case_id, not ru_hits,
            f"RU blocked after-DNS request reached the receiver: {sorted(ru_hits)}")
    require(case_id, not (ru.get("loopback_hits") or []),
            f"RU after-DNS loopback sink was reached: {ru.get('loopback_hits')}")

    cleared = payload.get("after_dns_cleared") or {}
    cleared_compiled = cleared.get("compiled") or {}
    require(case_id, cleared_compiled.get("has_final_rules") is False
            and cleared_compiled.get("has_dialer_proxy") is False
            and cleared_compiled.get("legacy_in_routing") == []
            and cleared_compiled.get("legacy_in_final_rules") == [],
            f"cleared after-DNS profile kept finalRules or legacy CIDRs: {cleared_compiled}")
    for side in ("entry", "exit"):
        control = (cleared.get("controls") or {}).get(side) or {}
        require(case_id, (control.get("data") or {}).get("outbound") == "DIRECT",
                f"cleared after-DNS control failed via {side}: {control}")
        for category in ("blockip", "userblocked"):
            outcome = (cleared.get(category) or {}).get(side) or {}
            require(case_id, outcome.get("ok") is True and (outcome.get("data") or {}).get("outbound") == "DIRECT",
                    f"cleared {category} rule still blocked an allowed request via {side}: {outcome}")
        for target in all_targets:
            outcome = (cleared.get("legacy") or {}).get(f"{side}:{target}") or {}
            require(case_id, outcome.get("blocked") is True,
                    f"cleared profile lost built-in Freedom block for {target} via {side}: {outcome}")
        ads = (cleared.get("ads") or {}).get(side) or {}
        require(case_id, ads.get("blocked") is True,
                f"cleared profile lost standard ads block via {side}: {ads}")
    cleared_final = set(cleared.get("finalrule_targets") or [])
    for target in all_targets:
        require(case_id, target in cleared_final,
                f"cleared profile did not log built-in block for {target}: {sorted(cleared_final)}")
    require(case_id, payload.get("sink_ip") not in cleared_final,
            f"cleared profile still blocked the operator target through finalRules: {sorted(cleared_final)}")
    cleared_opened = set(cleared.get("opened_targets") or [])
    require(case_id, not (cleared_opened & set(all_targets)),
            f"cleared profile opened a connection to a blocked legacy target: {sorted(cleared_opened & set(all_targets))}")
    require(case_id, cleared.get("detour_ads") is True,
            "cleared profile lost the ads BLOCK detour")
    cleared_hits = {path for _label, path in (cleared.get("hits") or [])}
    require(case_id, all(f"/after-cleared-control-{side}" in cleared_hits for side in ("entry", "exit"))
            and all(f"/after-cleared-blockip-{side}" in cleared_hits for side in ("entry", "exit"))
            and all(f"/after-cleared-userblocked-{side}" in cleared_hits for side in ("entry", "exit")),
            f"cleared profile allowed requests did not reach the receiver: {sorted(cleared_hits)}")
    require(case_id, not any(
        path.startswith(("/after-cleared-legacy-", "/after-cleared-ads-")) for path in cleared_hits
    ), f"cleared profile blocked request reached the receiver: {sorted(cleared_hits)}")
    require(case_id, not (cleared.get("loopback_hits") or []),
            f"cleared after-DNS loopback sink was reached: {cleared.get('loopback_hits')}")


def _verify_route_only_payload(case_id: str, payload: Dict[str, Any]) -> None:
    """Assert routeOnly sniffing, target-IP preservation and installed listener boundaries."""
    templates = payload.get("templates") or {}
    require(case_id, templates.get("unchanged") is True,
            f"compilation modified shipped assets/xray templates: "
            f"{templates.get('hashes_before')} != {templates.get('hashes_after')}")
    files = templates.get("files") or []
    require(case_id, len(files) >= 6, f"no shipped Xray templates read: {files}")
    sniffing = templates.get("sniffing") or {}
    for name in files:
        fact = sniffing.get(name) or {}
        require(
            case_id,
            fact.get("enabled") is True
            and fact.get("metadataOnly") is False
            and fact.get("routeOnly") is True
            and sorted(str(x) for x in (fact.get("destOverride") or [])) == ["http", "quic", "tls"],
            f"template {name} is not standard routeOnly sniffing: {fact}",
        )

    compile_facts = payload.get("compile") or {}
    expected_inbounds = ["client-vless", "trunk-in", "GOWAVE_NODE_API_INBOUND"]
    for key, strategy in (
        ("standard_off", "IPIfNonMatch"),
        ("standard_ru", "AsIs"),
        ("protected_cascade", "AsIs"),
    ):
        facts = compile_facts.get(key) or {}
        require(
            case_id,
            facts.get("managed_sniff_standard") is True and facts.get("route_only_all") is True,
            f"{key} managed inbounds do not use standard routeOnly sniffing: {facts.get('managed_sniffing')}",
        )
        require(
            case_id,
            facts.get("inbound_tags") == expected_inbounds
            and facts.get("extra_inbounds") == []
            and facts.get("missing_inbounds") == [],
            f"{key} compilation changed the inbound inventory: {facts.get('inbound_tags')}",
        )
        require(
            case_id,
            facts.get("api_inbound_same") is True
            and facts.get("api_outbound_same") is True
            and facts.get("api_rules_same") is True,
            f"{key} compilation changed the service API inbound, outbound or rule: {facts}",
        )
        require(case_id, facts.get("dns_same") is True, f"{key} compilation changed DNS config")
        require(
            case_id,
            facts.get("domain_strategy") == strategy,
            f"{key} domainStrategy is {facts.get('domain_strategy')!r}, expected {strategy!r}",
        )
    cascade_compile = compile_facts.get("protected_cascade") or {}
    require(
        case_id,
        cascade_compile.get("first_outbound") == {"tag": "BLOCK", "protocol": "blackhole"}
        and "TRUNK_A" in (cascade_compile.get("outbound_tags") or [])
        and "GOWAVE_NODE_API" in (cascade_compile.get("outbound_tags") or []),
        f"protected cascade outbound order/API outbound mismatch: {cascade_compile.get('outbound_tags')}",
    )
    legacy = compile_facts.get("migration_legacy") or {}
    require(
        case_id,
        legacy.get("managed_sniff_standard") is True
        and legacy.get("route_only_all") is True
        and legacy.get("input_unmodified") is True
        and legacy.get("geodata_present") is False
        and legacy.get("extra_inbounds") == []
        and legacy.get("api_inbound_same") is True
        and legacy.get("api_outbound_same") is True
        and legacy.get("api_rules_same") is True,
        f"legacy profile migration did not preserve API and adopt routeOnly sniffing: {legacy}",
    )
    refusals = compile_facts.get("refusals") or {}
    for key, expected_type in (
        ("fakedns_legacy_variant", "ValueError"),
        ("fakedns_pool", "ValueError"),
        ("migration_fakedns", "ServerRoutingRuntimeError"),
    ):
        outcome = refusals.get(key) or {}
        require(
            case_id,
            outcome.get("raised") is True
            and outcome.get("type") == expected_type
            and "FakeDNS" in str(outcome.get("message") or ""),
            f"{key} did not refuse non-standard server FakeDNS explicitly: {outcome}",
        )
    api_pool = compile_facts.get("api_fakedns_preserved") or {}
    require(
        case_id,
        api_pool.get("raised") is False
        and api_pool.get("api_inbound_same") is True
        and api_pool.get("fakedns_same") is True
        and api_pool.get("api_rules_same") is True
        and api_pool.get("managed_sniff_standard") is True,
        f"API-only server FakeDNS pool was not preserved untouched: {api_pool}",
    )

    target = payload.get("target_ip") or {}
    require(case_id, target.get("resolved_sink_alive") is True,
            "resolved-loopback receiver was not reachable before routeOnly trials")
    expected_requests = {
        "off": {"matched": "sr-routeonly-off.test", "unknown": "sr-unknown.test"},
        "ru": {"matched": "sr-routeonly.ru", "unknown": "sr-unknown.test"},
        "cascade": {"matched": "sr-routeonly-cascade.test", "unknown": "sr-unknown.test"},
    }
    for trial, hosts in expected_requests.items():
        facts = target.get(trial) or {}
        require(case_id, facts.get("route_only_all") is True,
                f"routeOnly {trial} compiled config lacks routeOnly=true")
        for key, header in hosts.items():
            outcome = (facts.get("requests") or {}).get(key) or {}
            require(
                case_id,
                outcome.get("ok") is True
                and (outcome.get("data") or {}).get("outbound") == "ORIGINAL_TARGET",
                f"routeOnly {trial}/{key} did not reach the original target IP: {outcome}",
            )
            expected_path = f"/ro-{trial}-{key}"
            require(
                case_id,
                expected_path in (facts.get("hits_original") or []),
                f"routeOnly {trial}/{key} original receiver misses {expected_path}: "
                f"{facts.get('hits_original')}",
            )
            require(
                case_id,
                header in (facts.get("sniffed") or []),
                f"routeOnly {trial}/{key} did not recognize {header}: {facts.get('sniffed')}",
            )
        require(
            case_id,
            not (facts.get("hits_resolved") or []),
            f"routeOnly {trial} dialed the resolved loopback address: {facts.get('hits_resolved')}",
        )
    cascade_target = target.get("cascade") or {}
    detours = cascade_target.get("detours") or {}
    require(
        case_id,
        int(detours.get("TRUNK_A") or 0) >= 2 and int(detours.get("DIRECT") or 0) == 0,
        f"cascade routeOnly requests did not stay on TRUNK_A: {detours}",
    )

    xff = payload.get("xray_xff") or {}
    variants = xff.get("variants") or {}
    require(case_id, xff.get("trusted") == ["X-Forwarded-For"],
            f"Xray trusted header list is not X-Forwarded-For only: {xff.get('trusted')}")
    for variant in ("no_header", "xreal_forged"):
        entry = variants.get(variant) or {}
        require(case_id, entry.get("delivered") is True,
                f"Xray did not deliver control/header-untrusted WS variant {variant}: {entry}")
    for variant in ("xff_forged", "xff_and_xreal"):
        entry = variants.get(variant) or {}
        require(case_id, entry.get("delivered") is False,
                f"Xray trusted a forged X-Forwarded-For in WS variant {variant}: {entry}")
    require(case_id, (variants.get("xff_forged") or {}).get("ok") is False,
            f"Xray accepted a blocked source via forged XFF: {variants.get('xff_forged')}")

    installed = payload.get("installed") or {}
    live = installed.get("live") or {}
    require(
        case_id,
        live.get("managed_sniff_standard") is True,
        f"live installed managed inbounds lack standard routeOnly sniffing: {live.get('managed_sniffing')}",
    )
    reality = live.get("reality") or {}
    require(
        case_id,
        reality.get("listen") == "127.0.0.1"
        and str(reality.get("port")) == "8443"
        and reality.get("protocol") == "vless"
        and reality.get("network") == "tcp"
        and reality.get("security") == "reality"
        and reality.get("acceptProxyProtocol") is True
        and reality.get("dest") == "127.0.0.1:9443"
        and reality.get("xver") == 1
        and isinstance(reality.get("serverNames"), list)
        and bool(reality.get("serverNames")),
        f"live REALITY inbound boundary mismatch: {reality}",
    )
    hy2 = live.get("hysteria2") or {}
    require(
        case_id,
        hy2.get("protocol") == "hysteria"
        and str(hy2.get("port")) == "443"
        and hy2.get("listen") in (None, "", "0.0.0.0", "::"),
        f"live Hysteria2 inbound is not a direct UDP/443 listener: {hy2}",
    )
    tcp = installed.get("tcp_listeners") or {}
    listeners_443 = tcp.get("443") or {}
    listeners_8443 = tcp.get("8443") or {}
    listeners_9443 = tcp.get("9443") or {}
    addresses_443 = set(listeners_443.get("addresses") or [])
    require(
        case_id,
        bool(addresses_443 & {"0.0.0.0", "*"}),
        f"TCP/443 lacks an IPv4 wildcard listener: {sorted(addresses_443)}",
    )
    if installed.get("ipv6_kernel") is True:
        require(
            case_id,
            bool(addresses_443 & {"[::]", "::"}),
            f"TCP/443 lacks an IPv6 wildcard listener: {sorted(addresses_443)}",
        )
    require(
        case_id,
        set(listeners_8443.get("addresses") or []) == {"127.0.0.1"},
        f"REALITY listener on 8443 is not bound only to 127.0.0.1: {listeners_8443}",
    )
    require(
        case_id,
        set(listeners_9443.get("addresses") or []) == {"127.0.0.1"},
        f"cover listener on 9443 is not bound only to 127.0.0.1: {listeners_9443}",
    )
    require(
        case_id,
        "nginx" in (listeners_443.get("processes") or [])
        and "rw-core" in (listeners_8443.get("processes") or [])
        and "nginx" in (listeners_9443.get("processes") or []),
        f"TCP listener ownership is unexpected: {tcp}",
    )
    udp = installed.get("udp443") or {}
    require(
        case_id,
        bool(udp.get("addresses"))
        and "rw-core" in (udp.get("processes") or [])
        and "nginx" not in (udp.get("processes") or []),
        f"UDP/443 is not bound directly by rw-core without NGINX: {udp}",
    )
    nginx = installed.get("nginx") or {}
    require(
        case_id,
        nginx.get("returncode") == 0
        and nginx.get("proxy_protocol_on") is True
        and nginx.get("ssl_preread_on") is True
        and nginx.get("listen_9443_proxy") is True
        and nginx.get("reality_map_route") is True
        and int(nginx.get("cover_route_count") or 0) >= 1
        and nginx.get("listen_443_v4") is True
        and (installed.get("ipv6_kernel") is not True or nginx.get("listen_443_v6") is True)
        and nginx.get("xhttp_forwarded_remote") is True
        and nginx.get("xhttp_real_ip_remote") is True
        and nginx.get("xhttp_body_zero") is True,
        f"NGINX stream/cover directives mismatch: {nginx}",
    )
    cover = installed.get("https_cover_443") or {}
    require(
        case_id,
        cover.get("ok") is True and cover.get("status") == 200 and cover.get("has_html") is True,
        f"HTTPS cover fallback through 443 failed: {cover}",
    )
    require(
        case_id,
        installed.get("direct_8443_tls_ok") is False,
        "REALITY on 8443 accepted TLS without PROXY protocol",
    )
    require(
        case_id,
        installed.get("direct_9443_tls_ok") is False,
        "cover listener on 9443 accepted TLS without PROXY protocol",
    )


def _run_geodata_pin_runtime(repo_root: str, pins: Dict[str, Any]) -> Dict[str, Any]:
    """Probe pinned geodata delivery, category checks, wrong SHA refusal and no downgrade."""
    import copy
    import gzip
    import hashlib
    import json
    import os
    import socket
    import ssl
    import struct
    import subprocess
    import tempfile
    import threading
    import time
    from pathlib import Path

    core = MANAGED_CORE_BIN
    assets = Path(MANAGED_ASSETS_DIR)
    repo = Path(repo_root)

    def sha_bytes(data: bytes) -> str:
        return hashlib.sha256(data).hexdigest()

    def sha_file(path: Path) -> str:
        return hashlib.sha256(path.read_bytes()).hexdigest()

    result: Dict[str, Any] = {}
    installed: Dict[str, Any] = {}
    manifest_path = assets / "geodata-manifest.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8")) if manifest_path.is_file() else {}
    for key, fname, prefix_key in (
        ("geoip", "geoip.dat", "geoip"),
        ("geosite", "geosite.dat", "geosite"),
    ):
        path = assets / fname
        data = path.read_bytes() if path.is_file() else b""
        actual = sha_bytes(data)
        entry = manifest.get(key) if isinstance(manifest.get(key), dict) else {}
        expected = pins.get(key) if isinstance(pins.get(key), dict) else {}
        pin_sha = str(expected.get("sha256") or "")
        pin_source = str(expected.get("source") or "")
        pin_release = str(expected.get("release") or "")
        release = entry.get("release")
        pinned_match = (
            bool(data) and actual == pin_sha and entry.get("sha256") == pin_sha
            and release == pin_release and entry.get("source") == pin_source
        )
        prefixed_match = (
            bool(data) and data.startswith(b"\x12\x01\x00")
            and entry.get("sha256") == actual and release is None
            and entry.get("source") == pin_source
        )
        installed[key] = {
            "present": bool(data),
            "sha256": actual,
            "manifest_sha256": str(entry.get("sha256") or ""),
            "source": str(entry.get("source") or ""),
            "release": "" if release is None else str(release),
            "pinned_match": pinned_match,
            "prefixed_match": prefixed_match,
        }
    result["installed"] = installed
    result["manifest_schema"] = manifest.get("schemaVersion")
    result["release_download_urls"] = not any(
        "api.github.com" in str(item.get(str(key), {}).get(field, ""))
        for item in (pins,)
        for key in ("geoip", "geosite")
        for field in ("archive_url", "url")
    )

    categories_script = (
        'set -Eeuo pipefail\n'
        'source "$1/modules/xray_core.sh"\n'
        'verify_geodata_categories "$2" "$3"\n'
    )
    cat_proc = subprocess.run(
        ["bash", "-c", categories_script, "bash", str(repo), core, str(assets)],
        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=90,
    )
    result["categories"] = {
        "rc": cat_proc.returncode,
        "error": (cat_proc.stderr or cat_proc.stdout or "")[-600:],
    }

    profile_error = ""
    profile_ok = False
    try:
        from modules.geodata_refresh import DEFAULT_RUNTIME_DIR, read_node_internal_config
        live = read_node_internal_config(Path(DEFAULT_RUNTIME_DIR))
        fd, profile_path = tempfile.mkstemp(prefix="gowave-live-profile-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as handle:
                json.dump(live, handle)
            os.chmod(profile_path, 0o600)
            env = dict(os.environ)
            env["XRAY_LOCATION_ASSET"] = str(assets)
            proc = subprocess.run(
                [core, "run", "-test", "-config", profile_path],
                env=env, stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=45,
            )
            profile_ok = proc.returncode == 0
            if not profile_ok:
                profile_error = ((proc.stderr or "") + "\n" + (proc.stdout or ""))[-600:]
        finally:
            try:
                os.unlink(profile_path)
            except OSError:
                pass
    except Exception as exc:  # probe reports the failure as data
        profile_error = f"{type(exc).__name__}: {exc}"
    result["profile_test"] = {"ok": profile_ok, "error": profile_error}

    try:
        from modules.api_client import apply_server_routing_to_config
        cycle_base = {
            "log": {"loglevel": "warning"},
            "inbounds": [{
                "tag": "client-vless",
                "listen": "127.0.0.1",
                "port": 19997,
                "protocol": "vless",
                "settings": {"clients": [{"id": "11111111-1111-4111-8111-111111111111",
                                          "email": "alice@test"}], "decryption": "none"},
            }],
            "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}, {"tag": "BLOCK", "protocol": "blackhole"}],
            "routing": {"rules": []},
        }
        cycle_state = {
            "protected_mode": True,
            "cascades": [],
            "trunk_outbounds": [
                {"tag": "cascade-trunk-loop-a", "protocol": "freedom",
                 "streamSettings": {"sockopt": {"dialerProxy": "cascade-trunk-loop-b"}}},
                {"tag": "cascade-trunk-loop-b", "protocol": "freedom",
                 "streamSettings": {"sockopt": {"dialerProxy": "cascade-trunk-loop-a"}}},
            ],
        }
        cycle_error = ""
        refused = False
        try:
            apply_server_routing_to_config(
                cycle_base,
                {"preset": "off", "directDomains": [], "directIps": [], "blockDomains": [], "blockIps": []},
                include_ads_block=True,
                geodata_cron="CRON_TZ=UTC 1 4 * * *",
                cascade_state=cycle_state,
            )
        except Exception as exc:
            cycle_error = f"{type(exc).__name__}: {exc}"
            refused = "cycle" in cycle_error.lower()
        result["cycle_refusal"] = {"refused": refused, "error": cycle_error}

        def refusal_for(cstate, label):
            doc = copy.deepcopy(cycle_base)
            try:
                apply_server_routing_to_config(
                    doc,
                    {"preset": "off", "directDomains": [], "directIps": [], "blockDomains": [], "blockIps": []},
                    include_ads_block=True,
                    geodata_cron="CRON_TZ=UTC 1 4 * * *",
                    cascade_state=cstate,
                )
            except Exception as exc:
                return {"raised": True, "error": f"{type(exc).__name__}: {exc}"}
            return {"raised": False, "error": ""}

        def cascade_state(trunks, entries):
            return {"protected_mode": True, "cascades": entries, "trunk_outbounds": trunks}

        entry_a = {"inbound_tags": ["client-vless"], "users": ["alice@test"],
                   "vless_route": "1", "trunk_tag": "cascade-trunk-a"}
        entry_b = {"inbound_tags": ["client-vless"], "users": ["alice@test"],
                   "vless_route": "2", "trunk_tag": "cascade-trunk-b"}
        trunk_a = {"tag": "cascade-trunk-a", "protocol": "freedom"}
        trunk_b = {"tag": "cascade-trunk-b", "protocol": "freedom"}
        result["outbound_refusals"] = {
            "missing_tag": refusal_for(cascade_state([trunk_a], [
                {**entry_a, "trunk_tag": "cascade-trunk-missing"}]), "missing"),
            "block_tag": refusal_for(cascade_state([trunk_a], [
                {**entry_a, "trunk_tag": "BLOCK"}]), "block"),
            "api_tag": refusal_for(cascade_state([trunk_a], [
                {**entry_a, "trunk_tag": "GOWAVE_NODE_API"}]), "api"),
            "blackhole_trunk": refusal_for(cascade_state(
                [trunk_a, {"tag": "cascade-trunk-dead", "protocol": "blackhole"}],
                [entry_a, {**entry_b, "trunk_tag": "cascade-trunk-dead"}]), "dead"),
        }
        positive_policy = {"preset": "off", "directDomains": [], "directIps": [],
                           "blockDomains": [], "blockIps": []}
        positive = apply_server_routing_to_config(
            copy.deepcopy(cycle_base), positive_policy, include_ads_block=True,
            geodata_cron="CRON_TZ=UTC 1 4 * * *",
            cascade_state=cascade_state([trunk_a, trunk_b], [entry_a, entry_b]),
        )
        reverse = apply_server_routing_to_config(
            copy.deepcopy(cycle_base), positive_policy, include_ads_block=True,
            geodata_cron="CRON_TZ=UTC 1 4 * * *",
            cascade_state=cascade_state([trunk_b, trunk_a], [entry_a, entry_b]),
        )
        prior_doc = copy.deepcopy(cycle_base)
        prior_doc["geodata"] = {"outbound": "cascade-trunk-b"}
        prior = apply_server_routing_to_config(
            prior_doc, positive_policy, include_ads_block=True,
            geodata_cron="CRON_TZ=UTC 1 4 * * *",
            cascade_state=cascade_state([trunk_a, trunk_b], [entry_a, entry_b]),
        )
        def _geodata_of(raw):
            return json.loads(raw) if isinstance(raw, str) else raw
        positive_doc = _geodata_of(positive)
        reverse_doc = _geodata_of(reverse)
        prior_out = _geodata_of(prior)
        result["outbound_selection"] = {
            "first": (positive_doc.get("geodata") or {}).get("outbound"),
            "reverse": (reverse_doc.get("geodata") or {}).get("outbound"),
            "previous_kept": (prior_out.get("geodata") or {}).get("outbound"),
            "outbound_tags": [str(ob.get("tag") or "") for ob in positive_doc.get("outbounds") or []
                              if isinstance(ob, dict)],
        }
    except Exception as exc:
        result["cycle_refusal"] = {"refused": False, "error": f"{type(exc).__name__}: {exc}"}

    with tempfile.TemporaryDirectory(prefix="gowave-geodata-pin-") as tmpdir:
        tmp = Path(tmpdir)
        bad_file = tmp / "bad.bin"
        bad_file.write_bytes(b"not the pinned geodata\n")

        wrong_target = tmp / "wrong-target"
        wrong_proc = subprocess.run(
            [
                "bash", "-c",
                'set -Eeuo pipefail\n'
                'source "$1/modules/xray_core.sh"\n'
                'GOWAVE_PINNED_GEOSITE_URL="$2" ensure_pinned_geodata "$3"\n',
                "bash", str(repo), bad_file.as_uri(), str(wrong_target),
            ],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
        )
        result["wrong_sha"] = {
            "rc": wrong_proc.returncode,
            "error": (wrong_proc.stderr or wrong_proc.stdout or "")[-600:],
            "files": sorted(p.name for p in wrong_target.iterdir()) if wrong_target.is_dir() else [],
        }

        geoip_bytes = (assets / "geoip.dat").read_bytes()
        geosite_bytes = (assets / "geosite.dat").read_bytes()
        gz_good = tmp / "geoip-lite.dat.gz"
        gz_good.write_bytes(gzip.compress(geoip_bytes, mtime=0))
        gz_sha = sha_file(gz_good)
        good_target = tmp / "good-target"
        good_proc = subprocess.run(
            [
                "bash", "-c",
                'set -Eeuo pipefail\n'
                'source "$1/modules/xray_core.sh"\n'
                'GOWAVE_PINNED_GEOIP_URL="$2" '
                'GOWAVE_PINNED_GEOSITE_URL="$3" '
                'GOWAVE_PINNED_GEOIP_ARCHIVE_SHA256="$4" '
                'ensure_pinned_geodata "$5"\n',
                "bash", str(repo), gz_good.as_uri(), (assets / "geosite.dat").as_uri(), gz_sha,
                str(good_target),
            ],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
        )
        good_manifest = {}
        if (good_target / "geodata-manifest.json").is_file():
            try:
                good_manifest = json.loads((good_target / "geodata-manifest.json").read_text(encoding="utf-8"))
            except ValueError:
                good_manifest = {}
        result["gzip_good"] = {
            "rc": good_proc.returncode,
            "error": (good_proc.stderr or good_proc.stdout or "")[-600:],
            "geoip_sha256": sha_file(good_target / "geoip.dat") if (good_target / "geoip.dat").is_file() else "",
            "geosite_sha256": sha_file(good_target / "geosite.dat") if (good_target / "geosite.dat").is_file() else "",
            "manifest_schema": good_manifest.get("schemaVersion"),
            "geoip_release": (good_manifest.get("geoip") or {}).get("release"),
            "geosite_release": (good_manifest.get("geosite") or {}).get("release"),
        }

        gz_corrupt = tmp / "corrupt-geoip.dat.gz"
        gz_corrupt.write_bytes(b"\x1f\x8bcorrupt-not-gzip-stream")
        corrupt_target = tmp / "corrupt-target"
        corrupt_proc = subprocess.run(
            [
                "bash", "-c",
                'set -Eeuo pipefail\n'
                'source "$1/modules/xray_core.sh"\n'
                'GOWAVE_PINNED_GEOIP_URL="$2" '
                'GOWAVE_PINNED_GEOIP_ARCHIVE_SHA256="$3" '
                'ensure_pinned_geodata "$4"\n',
                "bash", str(repo), gz_corrupt.as_uri(), sha_file(gz_corrupt), str(corrupt_target),
            ],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
        )
        result["corrupt_archive"] = {
            "rc": corrupt_proc.returncode,
            "error": (corrupt_proc.stderr or corrupt_proc.stdout or "")[-600:],
            "files": sorted(p.name for p in corrupt_target.iterdir()) if corrupt_target.is_dir() else [],
        }

        gz_bad = tmp / "bad-geoip.dat.gz"
        gz_bad.write_bytes(gzip.compress(b"not geoip", mtime=0))
        bad_unpack_target = tmp / "bad-unpack-target"
        bad_unpack_proc = subprocess.run(
            [
                "bash", "-c",
                'set -Eeuo pipefail\n'
                'source "$1/modules/xray_core.sh"\n'
                'GOWAVE_PINNED_GEOIP_URL="$2" '
                'GOWAVE_PINNED_GEOIP_ARCHIVE_SHA256="$3" '
                'ensure_pinned_geodata "$4"\n',
                "bash", str(repo), gz_bad.as_uri(), sha_file(gz_bad), str(bad_unpack_target),
            ],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
        )
        result["bad_unpack_sha"] = {
            "rc": bad_unpack_proc.returncode,
            "error": (bad_unpack_proc.stderr or bad_unpack_proc.stdout or "")[-600:],
            "files": sorted(p.name for p in bad_unpack_target.iterdir()) if bad_unpack_target.is_dir() else [],
        }

        updated_target = tmp / "updated-target"
        updated_target.mkdir()
        prefix = b"\x12\x01\x00"
        (updated_target / "geoip.dat").write_bytes(prefix + geoip_bytes)
        (updated_target / "geosite.dat").write_bytes(prefix + geosite_bytes)
        updated_hashes = {
            "geoip": sha_file(updated_target / "geoip.dat"),
            "geosite": sha_file(updated_target / "geosite.dat"),
        }
        repeat_proc = subprocess.run(
            [
                "bash", "-c",
                'set -Eeuo pipefail\n'
                'source "$1/modules/xray_core.sh"\n'
                'GOWAVE_PINNED_GEOIP_URL="file:///nonexistent/geoip" '
                'GOWAVE_PINNED_GEOSITE_URL="file:///nonexistent/geosite" '
                'ensure_pinned_geodata "$2"\n'
                'ensure_pinned_geodata "$2"\n',
                "bash", str(repo), str(updated_target),
            ],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=60,
        )
        repeat_manifest = {}
        if (updated_target / "geodata-manifest.json").is_file():
            try:
                repeat_manifest = json.loads((updated_target / "geodata-manifest.json").read_text(encoding="utf-8"))
            except ValueError:
                repeat_manifest = {}
        result["no_downgrade"] = {
            "rc": repeat_proc.returncode,
            "error": (repeat_proc.stderr or repeat_proc.stdout or "")[-600:],
            "geoip_unchanged": sha_file(updated_target / "geoip.dat") == updated_hashes["geoip"],
            "geosite_unchanged": sha_file(updated_target / "geosite.dat") == updated_hashes["geosite"],
            "manifest_schema": repeat_manifest.get("schemaVersion"),
            "geoip_release": (repeat_manifest.get("geoip") or {}).get("release"),
            "geosite_release": (repeat_manifest.get("geosite") or {}).get("release"),
            "manifest_geoip_sha256": (repeat_manifest.get("geoip") or {}).get("sha256"),
            "manifest_geosite_sha256": (repeat_manifest.get("geosite") or {}).get("sha256"),
            "expected_geoip_sha256": updated_hashes["geoip"],
            "expected_geosite_sha256": updated_hashes["geosite"],
        }

    # Controlled Xray 26.11.9 cron updater probe: real HTTP/2 TLS fixtures.
    def h2_frame(frame_type: int, flags: int, stream_id: int, payload: bytes = b"") -> bytes:
        return (len(payload).to_bytes(3, "big") + bytes([frame_type, flags])
                + struct.pack("!I", stream_id) + payload)

    class H2Fixture:
        def __init__(self, ssl_ctx, responses):
            self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.sock.bind(("127.0.0.1", 0))
            self.port = self.sock.getsockname()[1]
            self.sock.listen(8)
            self.ssl_ctx = ssl_ctx
            self.responses = list(responses)
            self.requests = 0
            self.stop = False
            self.thread = threading.Thread(target=self._accept_loop, daemon=True)
            self.thread.start()

        def _accept_loop(self) -> None:
            self.sock.settimeout(0.2)
            while not self.stop:
                try:
                    conn, _addr = self.sock.accept()
                except socket.timeout:
                    continue
                except OSError:
                    break
                threading.Thread(target=self._conn, args=(conn,), daemon=True).start()

        def _conn(self, raw: socket.socket) -> None:
            tls = None
            try:
                tls = self.ssl_ctx.wrap_socket(raw, server_side=True)
                tls.settimeout(0.5)
                preface = b""
                while len(preface) < 24:
                    chunk = tls.recv(24 - len(preface))
                    if not chunk:
                        return
                    preface += chunk
                tls.sendall(h2_frame(4, 0, 0))
                buffer = b""
                while not self.stop:
                    try:
                        chunk = tls.recv(65536)
                    except socket.timeout:
                        continue
                    if not chunk:
                        break
                    buffer += chunk
                    while len(buffer) >= 9:
                        length = int.from_bytes(buffer[:3], "big")
                        if len(buffer) < 9 + length:
                            break
                        frame_type = buffer[3]
                        flags = buffer[4]
                        stream_id = struct.unpack("!I", buffer[5:9])[0] & 0x7FFFFFFF
                        payload = buffer[9:9 + length]
                        buffer = buffer[9 + length:]
                        if frame_type == 4 and not (flags & 1):
                            tls.sendall(h2_frame(4, 1, 0))
                        elif frame_type == 6 and not (flags & 1):
                            tls.sendall(h2_frame(6, 1, 0, payload))
                        elif frame_type == 1:
                            index = self.requests
                            self.requests += 1
                            if index >= len(self.responses):
                                status, body = 404, b""
                            else:
                                status, body = self.responses[index]
                            header = bytes([0x88 if status == 200 else 0x8D])
                            if status != 200:
                                tls.sendall(h2_frame(1, 5, stream_id, header))
                                continue
                            if body is None:
                                tls.sendall(h2_frame(1, 4, stream_id, header)
                                            + h2_frame(0, 0, stream_id, b"partial"))
                                return
                            tls.sendall(h2_frame(1, 4, stream_id, header)
                                        + h2_frame(0, 1, stream_id, body))
            except Exception:
                pass
            finally:
                if tls is not None:
                    try:
                        tls.close()
                    except OSError:
                        pass
                else:
                    try:
                        raw.close()
                    except OSError:
                        pass

        def close(self) -> None:
            self.stop = True
            try:
                self.sock.close()
            except OSError:
                pass

    try:
        old_geo = build_test_geoip_dat({"PRIVATE": ["127.0.0.0/8"]})
        old_site = build_test_geosite_dat({"CATEGORY-ADS-ALL": [(2, "old-ads.test")]})
        new_geo = build_test_geoip_dat({"PRIVATE": ["10.0.0.0/8"]})
        new_site = build_test_geosite_dat({"CATEGORY-ADS-ALL": [(2, "new-ads.test")]})
        responses_by_mode = {
            "success": [(200, gzip.compress(new_geo, mtime=0)),
                         (200, gzip.compress(new_site, mtime=0))],
            "missing": [(200, new_geo), (404, b"")],
            "bad_registry": [(200, new_geo), (200, b"\xff\xff\xff")],
            "interrupt": [(200, new_geo), (200, None)],
        }
        updater: Dict[str, Any] = {}
        with tempfile.TemporaryDirectory(prefix="gowave-geo-update-") as upd_root:
            uroot = Path(upd_root)
            cert_path = uroot / "cert.pem"
            key_path = uroot / "key.pem"
            cert_proc = subprocess.run(
                ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                 "-keyout", str(key_path), "-out", str(cert_path), "-days", "1",
                 "-subj", "/CN=127.0.0.1",
                 "-addext", "subjectAltName=IP:127.0.0.1",
                 "-addext", "basicConstraints=critical,CA:TRUE"],
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=30,
            )
            if cert_proc.returncode != 0:
                raise RuntimeError(f"openssl fixture cert failed: {cert_proc.stderr[-400:]}")
            ssl_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ssl_ctx.load_cert_chain(cert_path, key_path)
            ssl_ctx.set_alpn_protocols(["h2"])
            runs = {}
            fixtures = []
            try:
                for mode, responses in responses_by_mode.items():
                    case_dir = uroot / mode
                    case_assets = case_dir / "assets"
                    case_assets.mkdir(parents=True)
                    (case_assets / "geoip.dat").write_bytes(old_geo)
                    (case_assets / "geosite.dat").write_bytes(old_site)
                    fixture = H2Fixture(ssl_ctx, responses)
                    fixtures.append(fixture)
                    cfg = {
                        "log": {"loglevel": "info", "access": "none"},
                        "geodata": {
                            "cron": "CRON_TZ=UTC * * * * *",
                            "outbound": "DIRECT",
                            "assets": [
                                {"file": "geoip.dat",
                                 "url": f"https://127.0.0.1:{fixture.port}/geoip.dat"},
                                {"file": "geosite.dat",
                                 "url": f"https://127.0.0.1:{fixture.port}/geosite.dat"},
                            ],
                        },
                        "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}],
                        "routing": {"rules": [
                            {"type": "field", "outboundTag": "DIRECT",
                             "domain": ["geosite:category-ads-all"]},
                            {"type": "field", "outboundTag": "DIRECT",
                             "ip": ["geoip:private"]},
                        ]},
                    }
                    cfg_path = case_dir / "config.json"
                    cfg_path.write_text(json.dumps(cfg), encoding="utf-8")
                    log_path = case_dir / "rw-core.log"
                    log_handle = open(log_path, "w", encoding="utf-8")
                    env = dict(os.environ)
                    env["XRAY_LOCATION_ASSET"] = str(case_assets)
                    env["SSL_CERT_FILE"] = str(cert_path)
                    proc = subprocess.Popen(
                        [core, "run", "-config", str(cfg_path)],
                        env=env, stdin=subprocess.DEVNULL,
                        stdout=log_handle, stderr=subprocess.STDOUT, text=True,
                    )
                    runs[mode] = {
                        "proc": proc, "log": log_handle, "log_path": log_path,
                        "fixture": fixture, "assets": case_assets, "pid": proc.pid,
                    }
                now = time.time()
                boundary = (int(now // 60) + 1) * 60
                if boundary - now < 5:
                    boundary += 60
                target = boundary + 6
                while time.time() < target:
                    time.sleep(0.2)
                # Give slow fixture writes a bounded moment, without hiding failures.
                settle_until = time.time() + 10
                while time.time() < settle_until:
                    if all(
                        ("downloading geodata asset" in run["log_path"].read_text(errors="replace")
                         and ("reloaded GeoSite data" in run["log_path"].read_text(errors="replace")
                              or "scheduled geodata reload failed" in run["log_path"].read_text(errors="replace")))
                        for run in runs.values()
                    ):
                        break
                    time.sleep(0.2)
                for mode, run in runs.items():
                    proc = run["proc"]
                    alive = proc.poll() is None
                    proc.terminate()
                    try:
                        proc.wait(timeout=3)
                    except subprocess.TimeoutExpired:
                        proc.kill()
                        proc.wait(timeout=3)
                    run["log"].close()
                    log_text = run["log_path"].read_text(encoding="utf-8", errors="replace")
                    geo_bytes = (run["assets"] / "geoip.dat").read_bytes()
                    site_bytes = (run["assets"] / "geosite.dat").read_bytes()
                    leftovers = sorted(p.name for p in run["assets"].iterdir() if p.name.endswith(".tmp"))
                    interesting = [
                        line for line in log_text.splitlines()
                        if ("geodata" in line or "downloading" in line or "reload" in line
                            or "rolling back" in line or "failed" in line)
                    ]
                    updater[mode] = {
                        "alive_after": alive,
                        "pid_same": proc.pid == run["pid"],
                        "pid_before": run["pid"],
                        "pid_after": proc.pid,
                        "outbound": "DIRECT",
                        "requests": run["fixture"].requests,
                        "geoip_old_preserved": geo_bytes == old_geo,
                        "geosite_old_preserved": site_bytes == old_site,
                        "geoip_new_prefixed": geo_bytes == b"\x12\x01\x00" + new_geo,
                        "geosite_new_prefixed": site_bytes == b"\x12\x01\x00" + new_site,
                        "leftovers": leftovers,
                        "log": interesting[-12:],
                        "log_text_has_404": "404" in log_text,
                        "log_text_has_reload_failure": "scheduled geodata reload failed" in log_text,
                        "log_text_has_rollback": "rolling back" in log_text
                        or "failed to reload geodata" in log_text,
                        "log_text_has_category_error": "CATEGORY-ADS-ALL" in log_text
                        and "failed to load code" in log_text,
                    }
            finally:
                for run in runs.values():
                    proc = run["proc"]
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                    if not run["log"].closed:
                        run["log"].close()
                for fixture in fixtures:
                    fixture.close()
        result["updater"] = updater
    except Exception as exc:
        result["updater"] = {"error": f"{type(exc).__name__}: {exc}"}
    return result


def _geodata_pin_host_probe_script() -> str:
    from tools.podman_e2e import matrix as _matrix
    pins = _matrix.geodata(_matrix.load())
    return _host_python_script(f"""
import json
from tools.podman_e2e.server_routing import _run_geodata_pin_runtime
print(json.dumps(_run_geodata_pin_runtime({_repo_in_container()!r}, {pins!r})))
""")


def _verify_geodata_pin_payload(case_id: str, payload: Dict[str, Any]) -> None:
    """Assert pinned geodata delivery, category/profile verification and no downgrade."""
    require(case_id, payload.get("manifest_schema") == 2,
            f"installed geodata manifest is not schemaVersion 2: {payload.get('manifest_schema')}")
    installed = payload.get("installed") or {}
    for key in ("geoip", "geosite"):
        entry = installed.get(key) or {}
        require(case_id, entry.get("present") is True,
                f"installed {key} geodata file is missing: {entry}")
        require(case_id, entry.get("pinned_match") is True or entry.get("prefixed_match") is True,
                f"installed {key} geodata matches neither the matrix pin nor an Xray-prefixed pair: {entry}")
    require(case_id, payload.get("release_download_urls") is True,
            "pinned geodata URLs use api.github.com instead of direct release downloads")
    cycle = payload.get("cycle_refusal") or {}
    require(case_id, cycle.get("refused") is True,
            f"geodata outbound cycle was not refused: {cycle}")
    refusals = payload.get("outbound_refusals") or {}
    for key, needle in (
        ("missing_tag", "Missing or ambiguous Cascade"),
        ("block_tag", "Missing or ambiguous Cascade"),
        ("api_tag", "Missing or ambiguous Cascade"),
        ("blackhole_trunk", "not permitted"),
    ):
        outcome = refusals.get(key) or {}
        require(case_id, outcome.get("raised") is True and needle in str(outcome.get("error") or ""),
                f"invalid geodata.outbound case {key} was not refused: {outcome}")
    selection = payload.get("outbound_selection") or {}
    require(case_id,
            selection.get("first") == "cascade-trunk-a"
            and selection.get("reverse") == "cascade-trunk-a"
            and selection.get("previous_kept") == "cascade-trunk-b"
            and selection.get("outbound_tags") == [
                "BLOCK", "cascade-trunk-a", "cascade-trunk-b", "DIRECT"
            ],
            f"geodata.outbound multi-trunk selection or outbound set is wrong: {selection}")
    categories = payload.get("categories") or {}
    require(case_id, categories.get("rc") == 0,
            f"all-eight geodata category check failed: {categories.get('error')}")
    profile = payload.get("profile_test") or {}
    require(case_id, profile.get("ok") is True,
            f"real live profile failed rw-core run -test: {profile.get('error')}")
    wrong = payload.get("wrong_sha") or {}
    require(case_id, int(wrong.get("rc") or 0) != 0
            and "sha" in str(wrong.get("error") or "").lower()
            and wrong.get("files") == [],
            f"wrong pinned SHA was not refused without installing files: {wrong}")
    gzip_good = payload.get("gzip_good") or {}
    require(case_id, gzip_good.get("rc") == 0
            and gzip_good.get("geoip_sha256") == (installed.get("geoip") or {}).get("sha256")
            and gzip_good.get("geosite_sha256") == (installed.get("geosite") or {}).get("sha256")
            and gzip_good.get("manifest_schema") == 2
            and gzip_good.get("geoip_release")
            and gzip_good.get("geosite_release"),
            f"controlled gzip pinned delivery failed: {gzip_good}")
    corrupt = payload.get("corrupt_archive") or {}
    require(case_id, int(corrupt.get("rc") or 0) != 0 and corrupt.get("files") == [],
            f"corrupt gzip archive was not refused cleanly: {corrupt}")
    bad_unpack = payload.get("bad_unpack_sha") or {}
    bad_files = list(bad_unpack.get("files") or [])
    require(case_id,
            int(bad_unpack.get("rc") or 0) != 0
            and "sha" in str(bad_unpack.get("error") or "").lower()
            and "geoip.dat" not in bad_files
            and "geodata-manifest.json" not in bad_files,
            f"gzip with mismatched unpacked SHA was not refused cleanly: {bad_unpack}")
    updater = payload.get("updater") or {}
    require(case_id, "error" not in updater and set(updater) == {
        "success", "missing", "bad_registry", "interrupt",
    }, f"geodata cron updater probe did not run all scenarios: {updater}")
    success = updater.get("success") or {}
    require(case_id,
            success.get("pid_same") is True and success.get("alive_after") is True
            and int(success.get("requests") or 0) >= 2
            and success.get("geoip_new_prefixed") is True
            and success.get("geosite_new_prefixed") is True
            and success.get("leftovers") == [],
            f"Xray geodata cron did not swap both files with prefix and stable PID: {success}")
    missing = updater.get("missing") or {}
    require(case_id,
            missing.get("pid_same") is True and int(missing.get("requests") or 0) >= 2
            and missing.get("log_text_has_404") is True
            and missing.get("log_text_has_reload_failure") is True
            and missing.get("geoip_old_preserved") is True
            and missing.get("geosite_old_preserved") is True
            and missing.get("leftovers") == [],
            f"missing second asset did not leave the old pair intact: {missing}")
    bad_registry = updater.get("bad_registry") or {}
    require(case_id,
            bad_registry.get("pid_same") is True and int(bad_registry.get("requests") or 0) >= 2
            and bad_registry.get("log_text_has_reload_failure") is True
            and bad_registry.get("log_text_has_rollback") is True
            and bad_registry.get("log_text_has_category_error") is True
            and bad_registry.get("geoip_old_preserved") is True
            and bad_registry.get("geosite_old_preserved") is True
            and bad_registry.get("leftovers") == [],
            f"bad second registry did not roll back to the old pair: {bad_registry}")
    interrupted = updater.get("interrupt") or {}
    require(case_id,
            interrupted.get("pid_same") is True and int(interrupted.get("requests") or 0) >= 2
            and interrupted.get("log_text_has_reload_failure") is True
            and interrupted.get("geoip_old_preserved") is True
            and interrupted.get("geosite_old_preserved") is True
            and interrupted.get("leftovers") == [],
            f"interrupted geodata update did not keep the old pair: {interrupted}")
    repeat = payload.get("no_downgrade") or {}
    require(case_id, repeat.get("rc") == 0
            and repeat.get("geoip_unchanged") is True
            and repeat.get("geosite_unchanged") is True
            and repeat.get("manifest_schema") == 2
            and repeat.get("geoip_release") is None
            and repeat.get("geosite_release") is None
            and repeat.get("manifest_geoip_sha256") == repeat.get("expected_geoip_sha256")
            and repeat.get("manifest_geosite_sha256") == repeat.get("expected_geosite_sha256"),
            f"repeat delivery downgraded or rewrote an Xray-prefixed pair: {repeat}")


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

    blocks = _host_json(
        product,
        AIO_CASE_ID,
        "server routing block boundaries probe",
        _routing_blocks_host_probe_script(host.plan.data_target_ip),
        timeout=180,
    )
    _verify_routing_blocks_payload(AIO_CASE_ID, blocks)
    evidence["routing_rule_order_and_final_rules"] = True
    evidence["product_private_ranges_blocked"] = True
    evidence["ads_blocked_entry_and_exit"] = True
    evidence["bittorrent_blocked_entry_and_exit"] = True
    evidence["freedom_after_dns_protection"] = True
    evidence["user_block_rules_after_dns"] = True
    evidence["cleared_user_rules_keep_builtin"] = True

    route_only = _host_json(
        product,
        AIO_CASE_ID,
        "routeOnly destination and listener probe",
        _route_only_host_probe_script(host.plan.data_target_ip),
        timeout=180,
    )
    _verify_route_only_payload(AIO_CASE_ID, route_only)
    evidence["route_only_compile_and_migration"] = True
    evidence["shipped_xray_templates_unchanged"] = True
    evidence["service_api_untouched_by_compiler"] = True
    evidence["nonstandard_server_fakedns_refused"] = True
    evidence["route_only_preserves_target_ip"] = True
    evidence["installed_reality_cover_listeners"] = True
    evidence["xray_trusted_forwarded_for_only"] = True
    evidence["nginx_xff_xreal_remote_addr"] = True
    evidence["xray_xff_facts"] = {
        "trusted": (route_only.get("xray_xff") or {}).get("trusted"),
        "variants": {
            key: {
                "delivered": (val or {}).get("delivered"),
                "ok": (val or {}).get("ok"),
                "blocked": (val or {}).get("blocked"),
            }
            for key, val in (((route_only.get("xray_xff") or {}).get("variants")) or {}).items()
        },
    }

    geodata_pin = _host_json(
        product,
        AIO_CASE_ID,
        "pinned geodata delivery and category probe",
        _geodata_pin_host_probe_script(),
        timeout=180,
    )
    _verify_geodata_pin_payload(AIO_CASE_ID, geodata_pin)
    evidence["geodata_matrix_and_categories"] = True
    evidence["geodata_wrong_sha_refused"] = True
    evidence["geodata_real_profile_pre_activation"] = True
    evidence["geodata_gzip_and_no_downgrade"] = True
    evidence["geodata_cycle_refused"] = True
    evidence["geodata_outbound_selection_verified"] = True
    evidence["geodata_cron_xray_update_verified"] = True
    updater_facts = geodata_pin.get("updater") or {}
    evidence["geodata_update_facts"] = {
        "outbound": "DIRECT",
        "providers": {
            key: {
                "source": (geodata_pin.get("installed") or {}).get(key, {}).get("source"),
                "release": (geodata_pin.get("installed") or {}).get(key, {}).get("release"),
                "sha256": (geodata_pin.get("installed") or {}).get(key, {}).get("sha256"),
            }
            for key in ("geoip", "geosite")
        },
        "scenarios": {
            key: {
                "pid_before": (val or {}).get("pid_before"),
                "pid_after": (val or {}).get("pid_after"),
                "requests": (val or {}).get("requests"),
                "geoip_old_preserved": (val or {}).get("geoip_old_preserved"),
                "geosite_old_preserved": (val or {}).get("geosite_old_preserved"),
                "geoip_new_prefixed": (val or {}).get("geoip_new_prefixed"),
                "geosite_new_prefixed": (val or {}).get("geosite_new_prefixed"),
                "leftovers": (val or {}).get("leftovers"),
            }
            for key, val in updater_facts.items()
        },
    }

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
            f"bash {_repo_in_container()}/gowave-auto.sh routing set {shlex.quote(node_sel)} --preset RU --yes",
            timeout=600,
        )
        require(AIO_CASE_ID, set_res.returncode == 0,
                f"routing set RU failed ({set_res.returncode}): {(set_res.stderr or set_res.stdout or '')[-800:]}")
        status_ru = _routing_status_json(lambda s: product.host_script(s), AIO_CASE_ID, node_sel)
        require(AIO_CASE_ID, (status_ru.get("policy") or {}).get("preset") == "RU", f"status did not report RU after set: {status_ru}")
        evidence["cli_set_ru"] = True

        product.wait_tunnel_ready(AIO_CASE_ID)
        ru_transfer = _reality_transfer_with_retry(product, AIO_CASE_ID)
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
            f"bash {_repo_in_container()}/gowave-auto.sh routing set {shlex.quote(node_sel)} --preset CN --yes",
            timeout=600,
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
        cn_transfer = _reality_transfer_with_retry(product, AIO_CASE_ID)
        require(AIO_CASE_ID, cn_transfer.get("delivered") and cn_transfer.get("request_id_match"),
                f"REALITY transfer failed after change to CN: {cn_transfer}")
        evidence["cli_change_cn"] = True

        dis_res = product.host_script(
            f"bash {_repo_in_container()}/gowave-auto.sh routing disable {shlex.quote(node_sel)} --yes",
            timeout=600,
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
        off_transfer = _reality_transfer_with_retry(product, AIO_CASE_ID)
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
                timeout=600,
            )
            require(AIO_CASE_ID, reapply_res.returncode == 0,
                    f"node reapply failed ({reapply_res.returncode}): {(reapply_res.stderr or reapply_res.stdout or '')[-800:]}")
            reapply_live = _host_json(
                product, AIO_CASE_ID, "verify ads block restored after node reapply",
                _panel_profile_op_script("verify_ads_live", profile_uuid),
            )
            require(AIO_CASE_ID, reapply_live.get("computed_ads") and reapply_live.get("live_ads"),
                    f"node reapply did not restore geosite:category-ads-all: {reapply_live}")
            require(AIO_CASE_ID, str(reapply_live.get("live_cron") or "").startswith("CRON_TZ=UTC ")
                    and reapply_live.get("live_loglevel") == "info",
                    f"node reapply did not enforce a daily geodata.cron/log.loglevel: {reapply_live}")
            require(AIO_CASE_ID, reapply_live.get("tags_match") is True,
                    f"node reapply altered inbound tags: {reapply_live}")
            product.wait_tunnel_ready(AIO_CASE_ID)
            reapply_transfer = _reality_transfer_with_retry(product, AIO_CASE_ID)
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

        # Probe B: daily geodata schedule is live in the profile; the removed manual refresh command is refused.
        live_check = _host_json(
            product, AIO_CASE_ID, "verify live geodata schedule and providers",
            _panel_profile_op_script("verify_geodata_live", profile_uuid, node_uuid=node_sel),
        )
        require(AIO_CASE_ID, live_check.get("cron_matches_node") is True
                and live_check.get("cron_window_ok") is True
                and live_check.get("outbound_is_direct") is True
                and live_check.get("assets_match") is True
                and live_check.get("outbound_ok") is True
                and live_check.get("route_only_all") is True
                and live_check.get("geoip_private_block") is True,
                f"live geodata schedule/assets/routeOnly/private block are incomplete: {live_check}")
        evidence["geodata_schedule_live"] = live_check.get("live_cron")
        evidence["route_only_live"] = True
        evidence["geoip_private_block_live"] = True

        geo_backup_dir = "/tmp/gowave-sr-probe-b-backup"
        _host_json(
            product, AIO_CASE_ID, "save geodata before removed-command probe",
            _geodata_backup_restore_script("save", geo_backup_dir),
        )
        prof_snap_b = _host_json(
            product, AIO_CASE_ID, "snapshot profile before removed-command probe",
            _panel_profile_op_script("snapshot", profile_uuid),
        )
        try:
            core_before = _host_json(
                product, AIO_CASE_ID, "read rw-core PID before removed refresh command",
                _host_python_script("""
import json
from pathlib import Path
from modules.geodata_refresh import file_sha256, read_core_instance
from tools.podman_e2e.server_routing import MANAGED_CORE_BIN
pid, st = read_core_instance()
print(json.dumps({"pid": pid, "starttime": st, "bin_sha256": file_sha256(Path(MANAGED_CORE_BIN))}))
"""),
            )
            removed = _host_json(
                product, AIO_CASE_ID, "verify obsolete routing refresh-data call is refused",
                _host_python_script("""
import json, subprocess
from pathlib import Path
from modules.geodata_refresh import DEFAULT_ASSETS_DIR, file_sha256, read_core_instance
import os\nfrom pathlib import Path\nfrom tools.podman_e2e.server_routing import MANAGED_CORE_BIN\nREPO = next((p for p in os.environ.get("PYTHONPATH", "").split(":") if p and (Path(p) / "gowave-auto.sh").is_file()), "/repo")
assets = Path(DEFAULT_ASSETS_DIR)
before = {name: file_sha256(assets / name) for name in ("geosite.dat", "geoip.dat", "geodata-manifest.json")}
proc = subprocess.run(
    ["bash", f"{REPO}/gowave-auto.sh", "routing", "refresh-data", "local-node", "--release", "209901010000"],
    capture_output=True, text=True, timeout=60,
)
after = {name: file_sha256(assets / name) for name in ("geosite.dat", "geoip.dat", "geodata-manifest.json")}
pid, st = read_core_instance()
print(json.dumps({
    "rc": proc.returncode,
    "out": (proc.stderr or proc.stdout or "")[-300:],
    "files_unchanged": before == after,
    "pid": pid,
    "starttime": st,
    "bin_sha256": file_sha256(Path(MANAGED_CORE_BIN)),
}))
"""),
            )
            require(AIO_CASE_ID, int(removed.get("rc") or 0) != 0,
                    f"removed routing refresh-data unexpectedly succeeded: {removed}")
            require(AIO_CASE_ID, removed.get("files_unchanged") is True
                    and (removed.get("pid"), removed.get("starttime"), removed.get("bin_sha256"))
                    == (core_before.get("pid"), core_before.get("starttime"), core_before.get("bin_sha256")),
                    f"removed routing refresh-data changed files or rw-core: {removed}")
            evidence["legacy_refresh_removed"] = True
        finally:
            _host_json(
                product, AIO_CASE_ID, "restore geodata after removed-command probe",
                _geodata_backup_restore_script("restore", geo_backup_dir),
            )
            _host_json(
                product, AIO_CASE_ID, "restore profile after removed-command probe",
                _panel_profile_op_script(
                    "restore_config", profile_uuid,
                    name=prof_snap_b["name"], config=prof_snap_b["config"],
                ),
            )

        # Probe C: a legacy node profile without Hysteria2 keeps that composition
        # across node reapply, and the standard routing safeguards stay applied.
        prof_snap_c = _host_json(
            product, AIO_CASE_ID, "snapshot profile before legacy-composition probe",
            _panel_profile_op_script("snapshot", profile_uuid),
        )
        try:
            stripped_hy2 = _host_json(
                product, AIO_CASE_ID, "strip Hysteria2 from live profile",
                _panel_profile_op_script("strip_hysteria2", profile_uuid),
            )
            require(AIO_CASE_ID,
                    not stripped_hy2.get("profile_has_hysteria2")
                    and not stripped_hy2.get("computed_has_hysteria2"),
                    f"the profile still carries Hysteria2 after strip: {stripped_hy2}")
            reapply_legacy = product.host_script(
                f"GOWAVE_MIGRATE_EXISTING=yes bash {_repo_in_container()}/gowave-auto.sh "
                f"node reapply {shlex.quote(node_name)}",
                timeout=600,
            )
            require(AIO_CASE_ID, reapply_legacy.returncode == 0,
                    f"node reapply on a legacy profile without Hysteria2 failed "
                    f"({reapply_legacy.returncode}): {(reapply_legacy.stderr or reapply_legacy.stdout or '')[-800:]}")
            kept = _host_json(
                product, AIO_CASE_ID, "verify legacy node composition after reapply",
                _panel_profile_op_script("verify_no_hysteria2", profile_uuid),
            )
            require(AIO_CASE_ID,
                    not kept.get("profile_has_hysteria2")
                    and not kept.get("computed_has_hysteria2")
                    and not kept.get("live_has_hysteria2"),
                    f"node reapply added Hysteria2 to a legacy node: {kept}")
            require(AIO_CASE_ID,
                    kept.get("tags_match") is True and kept.get("route_only_all") is True
                    and kept.get("live_ads") is True and kept.get("computed_ads") is True,
                    f"legacy node lost standard routing safeguards after reapply: {kept}")
            evidence["legacy_node_without_hysteria2_preserved"] = True
            legacy_transfer = _reality_transfer_with_retry(product, AIO_CASE_ID)
            require(AIO_CASE_ID,
                    legacy_transfer.get("delivered") and legacy_transfer.get("request_id_match"),
                    f"REALITY transfer failed on the legacy node after reapply: {legacy_transfer}")
        finally:
            _host_json(
                product, AIO_CASE_ID, "restore profile after legacy-composition probe",
                _panel_profile_op_script(
                    "restore_config", profile_uuid,
                    name=prof_snap_c["name"], config=prof_snap_c["config"],
                    node_uuid=node_sel, host_links=prof_snap_c.get("hosts") or [],
                    previous_inbounds=prof_snap_c.get("inbounds") or [],
                    squad_links=prof_snap_c.get("squads") or [],
                ),
            )
        product.wait_tunnel_ready(AIO_CASE_ID)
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
                f"bash {_repo_in_container()}/gowave-auto.sh routing set {shlex.quote(node_sel)} --preset {shlex.quote(orig_preset)} --yes",
                timeout=600,
            )
        else:
            product.host_script(
                f"bash {_repo_in_container()}/gowave-auto.sh routing disable {shlex.quote(node_sel)} --yes",
                timeout=600,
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

    # 1. Negative check: removed manual refresh command is refused without touching geodata or rw-core.
    bad_sha_res = product.host_script(_host_python_script("""
import hashlib, json, subprocess
from pathlib import Path
from modules.geodata_refresh import DEFAULT_ASSETS_DIR, file_sha256, read_core_instance
import os\nfrom pathlib import Path\nfrom tools.podman_e2e.server_routing import MANAGED_CORE_BIN\nREPO = next((p for p in os.environ.get("PYTHONPATH", "").split(":") if p and (Path(p) / "gowave-auto.sh").is_file()), "/repo")

assets = Path(DEFAULT_ASSETS_DIR)
before = {name: file_sha256(assets / name) for name in ("geosite.dat", "geoip.dat", "geodata-manifest.json")}
pid_before, st_before = read_core_instance()
bin_before = file_sha256(Path(MANAGED_CORE_BIN))
proc = subprocess.run(
    ["bash", f"{REPO}/gowave-auto.sh", "routing", "refresh-data", "local-node", "--release", "209901010000"],
    capture_output=True, text=True, timeout=60,
)
after = {name: file_sha256(assets / name) for name in ("geosite.dat", "geoip.dat", "geodata-manifest.json")}
pid_after, st_after = read_core_instance()
print(json.dumps({
    "rc": proc.returncode,
    "out": (proc.stderr or proc.stdout or "")[-400:],
    "pid_before": pid_before,
    "pid_after": pid_after,
    "files_unchanged": before == after,
    "bin_sha_unchanged": bin_before == file_sha256(Path(MANAGED_CORE_BIN)),
}))
"""), timeout=120)
    require(AIO_NEG_CASE_ID, bad_sha_res.returncode == 0,
            f"removed refresh host probe crashed: {(bad_sha_res.stderr or bad_sha_res.stdout or '')[-500:]}")
    bad_sha = json.loads(bad_sha_res.stdout or "{}")
    require(AIO_NEG_CASE_ID, int(bad_sha.get("rc") or 0) != 0,
            f"removed routing refresh-data was accepted: {bad_sha}")
    require(AIO_NEG_CASE_ID, bad_sha.get("pid_before") == bad_sha.get("pid_after"),
            f"rw-core PID changed during refused obsolete call: {bad_sha}")
    require(AIO_NEG_CASE_ID, bad_sha.get("files_unchanged") is True and bad_sha.get("bin_sha_unchanged") is True,
            f"refused obsolete call changed .dat, manifest or binary: {bad_sha}")
    evidence["legacy_refresh_removed"] = True

    # 2. FAULT_AFTER_PATCH -> recover --boot-provision restores prior policy and consistent routes.
    try:
        baseline_res = product.host_script(
            f"bash {_repo_in_container()}/gowave-auto.sh routing set {shlex.quote(node_sel)} --preset RU --yes",
            timeout=600,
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
        after_transfer = _reality_transfer_with_retry(product, AIO_NEG_CASE_ID)
        require(AIO_NEG_CASE_ID, after_transfer.get("delivered") and after_transfer.get("request_id_match"),
                f"REALITY transfer failed after interruption recovery: {after_transfer}")
        evidence["boot_provision_restored_policy"] = True
        evidence["interruption_routes_restored"] = True
    finally:
        if orig_preset == "off":
            product.host_script(
                f"bash {_repo_in_container()}/gowave-auto.sh routing disable {shlex.quote(node_sel)} --yes",
                timeout=600,
            )
        else:
            product.host_script(
                f"bash {_repo_in_container()}/gowave-auto.sh routing set {shlex.quote(node_sel)} --preset {shlex.quote(orig_preset)} --yes",
                timeout=600,
            )

    # 3. Probe C: legacy timer/manual refresh removal and per-provider status.
    status_c = _routing_status_json(lambda s: product.host_script(s), AIO_NEG_CASE_ID, node_sel)
    geo_c = status_c.get("geodata") if isinstance(status_c.get("geodata"), dict) else {}
    providers = geo_c.get("providers") if isinstance(geo_c.get("providers"), dict) else {}
    for pkey, source in (("geoip", "XTLS/Xray-rules-dat"), ("geosite", "Loyalsoldier/v2ray-rules-dat")):
        pentry = providers.get(pkey) if isinstance(providers.get(pkey), dict) else {}
        require(AIO_NEG_CASE_ID,
                pentry.get("source") == source and bool(pentry.get("release")) and bool(pentry.get("sha256")),
                f"routing status lacks the {pkey} provider details: {geo_c}")
    expected_providers = {
        pkey: {field: (providers.get(pkey) or {}).get(field) for field in ("source", "release", "sha256")}
        if isinstance(providers.get(pkey), dict) else {}
        for pkey in ("geoip", "geosite")
    }
    outage_c = _host_json(
        product, AIO_NEG_CASE_ID, "verify per-database provider status during simulated GitHub outage",
        _host_python_script("""
import json, os, socket, subprocess
from pathlib import Path
REPO = next((p for p in os.environ.get("PYTHONPATH", "").split(":") if p and (Path(p) / "gowave-auto.sh").is_file()), "/repo")
state_file = Path("/var/lib/gowave-auto-nginx/state.json")
state_data = json.loads(state_file.read_text(encoding="utf-8"))
local_uuid = str(state_data.get("localNodeUuid") or "")
selector = local_uuid or "local-node"
for raw in state_data.get("nodes") or []:
    if isinstance(raw, dict) and (
        str(raw.get("address") or "") == "127.0.0.1"
        or (local_uuid and str(raw.get("uuid") or "") == local_uuid)
    ):
        selector = str(raw.get("uuid") or local_uuid)
        break
hosts = Path("/etc/hosts")
original = hosts.read_bytes()
observation = {"hosts_restored": False}
try:
    suffix = b"" if original.endswith(b"\\n") else b"\\n"
    hosts.write_bytes(original + suffix + b"127.0.0.1 github.com api.github.com raw.githubusercontent.com codeload.github.com objects.githubusercontent.com\\n")
    resolved = socket.gethostbyname("api.github.com")
    proc = subprocess.run(
        ["bash", f"{REPO}/gowave-auto.sh", "routing", "status", str(selector), "--json"],
        capture_output=True, text=True, timeout=60,
    )
    payload = {}
    try:
        payload = json.loads(proc.stdout or "{}")
    except ValueError:
        payload = {}
    geo = payload.get("geodata") if isinstance(payload.get("geodata"), dict) else {}
    found = geo.get("providers") if isinstance(geo.get("providers"), dict) else {}
    observation.update({
        "rc": proc.returncode,
        "resolved": resolved,
        "providers": {
            pkey: {
                field: (found.get(pkey) or {}).get(field)
                for field in ("source", "release", "sha256")
            }
            for pkey in ("geoip", "geosite")
            if isinstance(found.get(pkey), dict)
        },
        "providersError": geo.get("providersError") or "",
        "stderr_tail": (proc.stderr or "")[-200:],
    })
finally:
    hosts.write_bytes(original)
    observation["hosts_restored"] = hosts.read_bytes() == original
print(json.dumps(observation))
"""), timeout=120,
    )
    require(AIO_NEG_CASE_ID, outage_c.get("rc") == 0 and outage_c.get("resolved") == "127.0.0.1"
            and outage_c.get("hosts_restored") is True and not outage_c.get("providersError")
            and outage_c.get("providers") == expected_providers,
            f"routing status did not keep per-database providers during GitHub outage: {outage_c}")
    unreadable_c = _host_json(
        product, AIO_NEG_CASE_ID, "verify non-root routing status reports unreadable state",
        _host_python_script("""
import json, os, stat, subprocess
from pathlib import Path
REPO = next((p for p in os.environ.get("PYTHONPATH", "").split(":") if p and (Path(p) / "gowave-auto.sh").is_file()), "/repo")
state_file = Path("/var/lib/gowave-auto-nginx/state.json")
before = stat.S_IMODE(state_file.stat().st_mode)
try:
    selector = str(json.loads(state_file.read_text(encoding="utf-8")).get("localNodeUuid") or "local-node")
except Exception:
    selector = "local-node"
def drop_privileges():
    os.setgid(65534)
    os.setuid(65534)
proc = subprocess.run(
    ["bash", f"{REPO}/gowave-auto.sh", "routing", "status", selector, "--json"],
    capture_output=True, text=True, timeout=60, preexec_fn=drop_privileges,
)
try:
    payload = json.loads(proc.stdout or "{}")
except ValueError:
    payload = {}
after = stat.S_IMODE(state_file.stat().st_mode)
print(json.dumps({
    "rc": proc.returncode,
    "status": payload.get("status"),
    "has_policy": "policy" in payload,
    "error": str(payload.get("error") or "")[:200],
    "mode_before": oct(before),
    "mode_after": oct(after),
    "traceback": "Traceback" in (proc.stderr or ""),
}))
"""), timeout=120,
    )
    require(AIO_NEG_CASE_ID, unreadable_c.get("rc") == 1 and unreadable_c.get("status") == "unreadable"
            and unreadable_c.get("has_policy") is False
            and unreadable_c.get("mode_before") == "0o600" and unreadable_c.get("mode_after") == "0o600"
            and unreadable_c.get("traceback") is False,
            f"non-root routing status did not report unreadable state cleanly: {unreadable_c}")
    evidence["github_outage_provider_status"] = True
    evidence["provider_status_unreadable_state"] = True
    core_before_c = _host_json(
        product, AIO_NEG_CASE_ID, "read rw-core PID before obsolete refresh probe",
        _host_python_script("""
import json
from pathlib import Path
from modules.geodata_refresh import file_sha256
from tools.podman_e2e.server_routing import MANAGED_CORE_BIN, _observe_cores, _read_observed_core
_observe_cores("neg_before_refresh")
pid, st = _read_observed_core("neg_before_refresh")
print(json.dumps({"pid": pid, "starttime": st, "bin_sha256": file_sha256(Path(MANAGED_CORE_BIN))}))
"""),
        core_stage="neg-core-before-refresh",
    )
    removed_c = _host_json(
        product, AIO_NEG_CASE_ID, "verify removed refresh-data --release is refused without changes",
        _host_python_script("""
import json, subprocess
from pathlib import Path
from modules.geodata_refresh import DEFAULT_ASSETS_DIR, file_sha256
import os\nfrom pathlib import Path\nfrom tools.podman_e2e.server_routing import MANAGED_CORE_BIN, _observe_cores, _read_observed_core\nREPO = next((p for p in os.environ.get("PYTHONPATH", "").split(":") if p and (Path(p) / "gowave-auto.sh").is_file()), "/repo")
assets = Path(DEFAULT_ASSETS_DIR)
before = {name: file_sha256(assets / name) for name in ("geosite.dat", "geoip.dat", "geodata-manifest.json")}
proc = subprocess.run(
    ["bash", f"{REPO}/gowave-auto.sh", "routing", "refresh-data", "local-node"],
    capture_output=True, text=True, timeout=60,
)
after = {name: file_sha256(assets / name) for name in ("geosite.dat", "geoip.dat", "geodata-manifest.json")}
_observe_cores("neg_after_refresh")
pid, st = _read_observed_core("neg_after_refresh")
print(json.dumps({
    "rc": proc.returncode,
    "files_unchanged": before == after,
    "pid": pid,
    "starttime": st,
    "bin_sha256": file_sha256(Path(MANAGED_CORE_BIN)),
}))
"""),
        core_stage="neg-core-after-refresh",
    )
    require(AIO_NEG_CASE_ID, int(removed_c.get("rc") or 0) != 0 and removed_c.get("files_unchanged") is True
            and (removed_c.get("pid"), removed_c.get("starttime"), removed_c.get("bin_sha256"))
            == (core_before_c.get("pid"), core_before_c.get("starttime"), core_before_c.get("bin_sha256")),
            f"obsolete refresh-data call changed state or was accepted: {removed_c}")
    evidence["legacy_refresh_removed"] = True

    geodata_after = _check_host_geodata_and_timer(
        lambda s: product.host_script(s), AIO_NEG_CASE_ID, "AIO local node post-check"
    )
    require(AIO_NEG_CASE_ID, geodata_after["geosite_sha256"] == geodata_before["geosite_sha256"],
            "geosite.dat mutated after refused SHA & recovery")
    product.wait_tunnel_ready(AIO_NEG_CASE_ID)
    live_transfer = _reality_transfer_with_retry(product, AIO_NEG_CASE_ID)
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

    wait_until(carried, 360, f"{case_id} node data plane", interval_seconds=5)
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

    from modules.api_client import geodata_cron_for_node
    node_uuid = str(status_before.get("uuid") or remote_sel)
    live_geo_proc = product.podman.exec_bash(
        host.node_name, _live_geodata_binding_script(node_uuid), check=False, timeout=60,
    )
    require(MN_CASE_ID, live_geo_proc.returncode == 0,
            f"remote live geodata readback failed: {(live_geo_proc.stderr or live_geo_proc.stdout or '')[-500:]}")
    live_geo = json.loads(live_geo_proc.stdout or "{}")
    live_geo_data = live_geo.get("geodata") or {}
    expected_cron = geodata_cron_for_node(node_uuid, depends_on_trunk=False)
    expected_assets = [
        {"file": str(item["file"]), "url": str(item["url"])} for item in GEODATA_ASSETS
    ]
    require(MN_CASE_ID,
            live_geo.get("managed_route_only_standard") is True
            and live_geo_data.get("outbound") == "DIRECT"
            and live_geo_data.get("cron") == expected_cron
            and live_geo_data.get("assets") == expected_assets
            and "DIRECT" in (live_geo.get("outbound_tags") or []),
            f"remote Node live geodata/routeOnly does not match Panel profile: {live_geo}")
    evidence["remote_geodata_binding"] = {
        "cron": live_geo_data.get("cron"),
        "outbound": live_geo_data.get("outbound"),
        "assets": live_geo_data.get("assets"),
    }

    try:
        set_res = product.podman.exec_bash(
            host.target_name,
            f"bash {_repo_in_container()}/gowave-auto.sh routing set {shlex.quote(remote_sel)} "
            f"--preset RU --ssh-user root --ssh-port 22 --ssh-key {shlex.quote(SSH_KEY_IN_TARGET)} --yes",
            check=False,
            timeout=600,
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
            timeout=600,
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
            timeout=600,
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
                check=False, timeout=600,
            )
        else:
            product.podman.exec_bash(
                host.target_name,
                f"bash {_repo_in_container()}/gowave-auto.sh routing disable {shlex.quote(remote_sel)} "
                f"--ssh-user root --ssh-port 22 --ssh-key {shlex.quote(SSH_KEY_IN_TARGET)} --yes",
                check=False, timeout=600,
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
if rules[0].get("outboundTag") == "BLOCK" and "geoip:private" in (rules[0].get("ip") or []):
    raise SystemExit(1)
raise SystemExit(0)
"""),
        check=False,
        timeout=60,
    )
    require(MN_NEG_CASE_ID, mut_res.returncode != 0,
            "mandatory geoip:private BLOCK rule missing from compiled remote config")
    evidence["mutation_probe"] = "mandatory_geoip_private_enforced_before_ru_rules"
    evidence["mutation_returncode"] = mut_res.returncode
    return evidence
