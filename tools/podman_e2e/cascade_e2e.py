"""Podman acceptance drivers for M x N Cascade routing across 2-, 3-, and 4-server topologies."""
from __future__ import annotations

from contextlib import contextmanager
import copy
import hashlib
import http.client
import ipaddress
import json
import platform
import re
import shlex
import socket
import time
import urllib.parse
import uuid
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from modules import cascade_live_probe as live_probe
from modules.api_client import GEODATA_ASSETS, geodata_cron_for_node
from . import matrix, terminal_driver, topology
from .runner import require

PO_PAIR_CASE_ID = "PO-CASCADE-PAIR"
PO_PAIR_NEG_CASE_ID = "PO-CASCADE-PAIR-NEG"
PO_DIRECT_PROBE_CASE_ID = "PO-CASCADE-DIRECT"
PO_AUTO_CASE_ID = "PO-CASCADE-AUTO"
PO_SHARED_CASE_ID = "PO-CASCADE-SHARED"
PO_FANOUT_CASE_ID = "PO-CASCADE-FANOUT"
PO_FANOUT_NEG_CASE_ID = "PO-CASCADE-FANOUT-NEG"
MN_2SERVER_CASE_ID = "MN-CASCADE-2SERVER"
MN_2SERVER_NEG_CASE_ID = "MN-CASCADE-2SERVER-NEG"

TIMEOUT_SECONDS = 1200
# The fresh-Wizard automatic Cascade case owns a cleanup, a full two-node
# install and an interactive menu add in one step; its internal budgets add up
# to ~2700 s, so it cannot share the 1200 s pair/fan-out bound.
PO_AUTO_TIMEOUT_SECONDS = 3000
NODE_SYNC_TIMEOUT_SECONDS = 45
QUOTA_SYNC_TIMEOUT_SECONDS = 90
CASCADE_TRANSPORTS = ("VLESS-REALITY", "VLESS-VISION", "VLESS-XHTTP", "VLESS-WS", "HYSTERIA2")


def _host(product: Any) -> Any:
    return getattr(product, "topology", None) or product.host


def _ensure_cascade_node(
    product: Any,
    case_id: str,
    container_key: str,
    name: str,
    address: Any,
    data_address: Any,
    domains: Sequence[str],
    evidence_prefix: str,
) -> bool:
    """Register one remote Cascade node on a host that may already hold it.

    The unified acceptance reaches each Cascade step after the Panel has already
    onboarded node-2 and node-3, while the legacy suite provisions them inside
    the Cascade case. A registered node is read from state.json and reused; a
    missing one goes through the same operator node add as before.
    """
    host = _host(product)
    state = _panel_state(product)
    if _node_by_uuid_or_name(state, name):
        return False
    container = host.context.resource_name(container_key) if container_key else name
    if getattr(host, "qemu_state", None) is not None:
        host.pin_secondary_trust(container, address)
    elif host.podman._run(["container", "exists", container], check=False).returncode == 0:
        host.pin_secondary_trust(container, address)
    else:
        host.start_cascade_node(container, address, data_address, list(domains))
    added = host.node_add(
        name,
        address=address,
        node_domain=domains[0],
        reality_domain=domains[1],
        vision_domain=domains[2],
        protocol_pack=4,
        observe=False,
        evidence_prefix=evidence_prefix,
    )
    require(case_id, added.ok, f"{name} onboarding failed: {added.tail(2000)}")
    wait_for_node_sync(product)
    return True


def _panel_api(product: Any, method: str, path: str, body: Any = None) -> tuple[int, Any]:
    host = _host(product)
    payload_arg = json.dumps(body) if body is not None else ""
    script = f"""
python3 - {shlex.quote(method)} {shlex.quote(path)} {shlex.quote(payload_arg)} <<'PY'
import json
import sys
from pathlib import Path

sys.path.insert(0, "/repo/tools/podman_e2e")
from panel_surface import Panel, login, read_credentials

method, path, payload_s = sys.argv[1:4]
u, p = read_credentials(Path("/root/gowave-credentials.txt"))
panel = Panel("http://127.0.0.1:3000")
login(panel, u, p)
payload = json.loads(payload_s) if payload_s else None
status, resp = panel.call(method, path, payload)
print(json.dumps({{"status": status, "body": resp}}))
PY
"""
    proc = host.podman.exec_bash(host.target_name, script, check=True, timeout=60)
    parsed = json.loads((proc.stdout or "{}").strip().splitlines()[-1])
    return int(parsed["status"]), parsed["body"]


def _run_gowave_cli(
    product: Any,
    args_cmd: str,
    *,
    check: bool = False,
    extra_env: Optional[Dict[str, str]] = None,
    timeout: int = 600,
) -> tuple[int, str, str]:
    host = _host(product)
    env_parts = []
    if getattr(topology, "REPO_IN_CONTAINER", None):
        env_parts.append(f"PYTHONPATH={topology.REPO_IN_CONTAINER}")
    for k, v in sorted((extra_env or {}).items()):
        env_parts.append(f"{k}={shlex.quote(str(v))}")
    env_prefix = " ".join(env_parts)
    cmd = f"{env_prefix} bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh {args_cmd}".strip()
    proc = host.podman.exec_bash(host.target_name, cmd, check=check, timeout=timeout)
    return proc.returncode, proc.stdout or "", proc.stderr or ""


def _panel_state(product: Any) -> dict:
    host = _host(product)
    proc = host.podman.exec(host.target_name, ["cat", "/var/lib/gowave-auto-nginx/state.json"], check=True, timeout=30)
    return json.loads(proc.stdout)


def _panel_profile_config(product: Any, node_name: str) -> tuple[dict, dict]:
    state = _panel_state(product)
    entry = next(
        (n for n in (state.get("nodes") or []) if isinstance(n, dict) and n.get("name") == node_name),
        None,
    )
    require(PO_FANOUT_CASE_ID, isinstance(entry, dict),
            f"node {node_name!r} missing from Panel state nodes: {[n.get('name') for n in (state.get('nodes') or []) if isinstance(n, dict)]}")
    profile_uuid = str(entry.get("profileUuid") or entry.get("configProfileUuid") or "")
    require(PO_FANOUT_CASE_ID, bool(profile_uuid), f"node {node_name!r} has no profile UUID in state: {entry}")
    status, body = _panel_api(product, "GET", f"/api/config-profiles/{profile_uuid}")
    require(PO_FANOUT_CASE_ID, status == 200, f"GET profile {profile_uuid} for {node_name} failed: {status} {body}")
    data = body.get("response") if isinstance(body, dict) and isinstance(body.get("response"), dict) else body
    raw = data.get("config") if isinstance(data, dict) else None
    cfg = json.loads(raw) if isinstance(raw, str) else raw
    require(PO_FANOUT_CASE_ID, isinstance(cfg, dict), f"profile {profile_uuid} for {node_name} is not a config object")
    return entry, cfg


def _node_live_geodata(product: Any, container_name: str) -> dict:
    host = _host(product)
    script = """python3 - <<'PY'
import http.client, json, socket, urllib.parse
from pathlib import Path

class UnixHTTPConnection(http.client.HTTPConnection):
    def __init__(self, address, timeout=15):
        super().__init__("localhost", timeout=timeout)
        self._address = address

    def connect(self):
        target = self._address if self._address.startswith("/") else "\\0" + self._address
        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.settimeout(self.timeout)
        sock.connect(target.encode("utf-8"))
        self.sock = sock

discovery = json.loads(Path("/run/gowave-node/connection.json").read_text(encoding="utf-8"))
sock_addr = str(discovery.get("socket") or "")
token = str(discovery.get("token") or "")
if not sock_addr or not token:
    raise SystemExit("node discovery has no socket or token")
conn = UnixHTTPConnection(sock_addr, timeout=15)
try:
    conn.request("GET", "/internal/get-config?" + urllib.parse.urlencode({"token": token}))
    resp = conn.getresponse()
    body = resp.read()
    status = resp.status
except (OSError, http.client.HTTPException) as exc:
    raise SystemExit(f"node internal config query failed: {type(exc).__name__}: {exc}")
finally:
    conn.close()
if status != 200:
    raise SystemExit(f"node internal config returned HTTP {status}")
live = json.loads(body.decode("utf-8"))
geo = live.get("geodata") if isinstance(live.get("geodata"), dict) else {}
outbounds = [
    {"tag": str(ob.get("tag") or ""),
     "dialerProxy": str(((ob.get("streamSettings") or {}).get("sockopt") or {}).get("dialerProxy") or "")}
    for ob in (live.get("outbounds") or []) if isinstance(ob, dict)
]
print(json.dumps({"geodata": geo, "outbounds": outbounds}))
PY"""
    proc = host.podman.exec_bash(container_name, script, check=False, timeout=60)
    require(PO_FANOUT_CASE_ID, proc.returncode == 0,
            f"live node readback on {container_name} failed ({proc.returncode}): {(proc.stderr or proc.stdout or '')[-600:]}")
    lines = [line for line in (proc.stdout or "").splitlines() if line.strip()]
    require(PO_FANOUT_CASE_ID, bool(lines), f"live node readback on {container_name} returned no JSON")
    return json.loads(lines[-1])


def _outbound_graph_cycle_free(outbounds: list[dict]) -> bool:
    by_tag = {str(ob.get("tag") or ""): ob for ob in outbounds if isinstance(ob, dict) and ob.get("tag")}
    for tag in by_tag:
        seen = set()
        current = tag
        while current:
            if current in seen:
                return False
            seen.add(current)
            ob = by_tag.get(current) or {}
            stream = ob.get("streamSettings") if isinstance(ob.get("streamSettings"), dict) else {}
            sockopt = stream.get("sockopt") if isinstance(stream.get("sockopt"), dict) else {}
            current = str(sockopt.get("dialerProxy") or ob.get("dialerProxy") or "")
    return True


def _prove_node_geodata_schedule(
    product: Any,
    case_id: str,
    node_name: str,
    container_name: str,
    expected_outbound: str,
    *,
    trunk: bool,
) -> dict:
    node, cfg = _panel_profile_config(product, node_name)
    node_uuid = str(node.get("uuid") or "")
    require(case_id, bool(node_uuid), f"node {node_name!r} has no UUID: {node}")
    geo = cfg.get("geodata") if isinstance(cfg.get("geodata"), dict) else {}
    outbound = str(geo.get("outbound") or "")
    cron = str(geo.get("cron") or "")
    expected_cron = geodata_cron_for_node(node_uuid, depends_on_trunk=trunk)
    require(case_id, outbound == expected_outbound,
            f"{node_name}: geodata.outbound={outbound!r}, expected {expected_outbound!r}")
    require(case_id, cron == expected_cron,
            f"{node_name}: geodata.cron={cron!r}, expected {expected_cron!r}")
    match = re.fullmatch(r"CRON_TZ=UTC (\d{1,2}) (\d{1,2}) \* \* \*", cron)
    require(case_id, match is not None, f"{node_name}: geodata.cron is not a daily UTC cron: {cron!r}")
    hour = int(match.group(2))
    window_ok = 4 <= hour <= 6 if trunk else 1 <= hour <= 3
    require(case_id, window_ok,
            f"{node_name}: geodata.cron hour {hour} is outside the {'04-06' if trunk else '01-03'} UTC window")
    configured_assets = [
        (str(item.get("file") or ""), str(item.get("url") or ""))
        for item in (geo.get("assets") or []) if isinstance(item, dict)
    ]
    expected_assets = [(str(item["file"]), str(item["url"])) for item in GEODATA_ASSETS]
    require(case_id, configured_assets == expected_assets,
            f"{node_name}: geodata.assets differ from the pinned pair: {configured_assets}")
    require(case_id, not trunk or outbound.startswith("cascade-trunk-"),
            f"{node_name}: trunk geodata.outbound is not a service trunk tag: {outbound!r}")
    deadline = time.monotonic() + 90
    live, live_geo = {}, {}
    while True:
        try:
            live = _node_live_geodata(product, container_name)
        except AssertionError as exc:
            if time.monotonic() >= deadline:
                raise AssertionError(
                    f"{node_name}: live node readback did not become available: {exc}"
                ) from exc
            time.sleep(2)
            continue
        live_geo = live.get("geodata") if isinstance(live.get("geodata"), dict) else {}
        if (str(live_geo.get("outbound") or "") == outbound
                and str(live_geo.get("cron") or "") == cron
                and live_geo.get("assets") == geo.get("assets")):
            break
        if time.monotonic() >= deadline:
            raise AssertionError(
                f"{node_name}: live node geodata differs from profile: live={live_geo} profile={geo}"
            )
        time.sleep(2)
    outbounds = list(cfg.get("outbounds") or []) + list(live.get("outbounds") or [])
    require(case_id, _outbound_graph_cycle_free(outbounds),
            f"{node_name}: outbound graph contains a cycle: {outbounds}")
    return {
        "uuid": node_uuid,
        "outbound": outbound,
        "cron": cron,
        "hour": hour,
        "assets": configured_assets,
    }


def _echo_diagnostics(product: Any) -> dict:
    host = _host(product)
    conn = http.client.HTTPConnection(host.plan.echo_ip, topology.ECHO_HTTP_PORT, timeout=10)
    try:
        conn.request("GET", "/diagnostics")
        resp = conn.getresponse()
        return json.loads(resp.read().decode("utf-8"))
    finally:
        conn.close()


def _stun_events(product: Any, source_ip: str) -> List[dict]:
    diag = _echo_diagnostics(product)
    return [
        event for event in (diag.get("stun_requests") or [])
        if event.get("protocol") == "stun" and str(event.get("source_ip")) == str(source_ip)
    ]


def wait_for_node_sync(product: Any, timeout_s: int = NODE_SYNC_TIMEOUT_SECONDS) -> None:
    """Bounded poll until Panel node endpoints show connected and running Xray."""
    deadline = time.monotonic() + timeout_s
    last: Dict[str, Any] = {}
    while time.monotonic() < deadline:
        st, body = _panel_api(product, "GET", "/api/nodes")
        resp = body.get("response") if isinstance(body, dict) else None
        items = resp if isinstance(resp, list) else (resp.get("nodes") if isinstance(resp, dict) else [])
        nodes = [n for n in (items or []) if isinstance(n, dict)]
        last = {"status": st, "count": len(nodes),
                "connected": sum(1 for n in nodes if n.get("isConnected") is True)}
        # Panel 1.5.1 does not publish isXrayRunning on every endpoint; absence is not a stop.
        if st == 200 and nodes and all(
            n.get("isConnected") is True and n.get("isXrayRunning") is not False for n in nodes
        ):
            return
        time.sleep(1.5)
    raise AssertionError(f"Panel nodes did not reach connected state within {timeout_s}s: {last!r}")


def wait_for_user_limited(product: Any, username: str, timeout_s: int = QUOTA_SYNC_TIMEOUT_SECONDS) -> dict:
    """Bounded poll until `username` reaches status == 'LIMITED' on the Panel."""
    deadline = time.monotonic() + timeout_s
    while time.monotonic() < deadline:
        _, body = _panel_api(product, "GET", f"/api/users?size=100&start=0")
        users = (body.get("response") or {}).get("users") or (body.get("response") if isinstance(body, dict) and isinstance(body.get("response"), list) else [])
        for u in users:
            if isinstance(u, dict) and u.get("username") == username:
                if u.get("status") == "LIMITED":
                    return u
        time.sleep(2.0)
    return {}


def _edge_log_lines(product: Any, container_name: str) -> int:
    """Read NGINX stream access log line count on an Exit container; never treat missing log as 0."""
    host = _host(product)
    log_path = "/var/log/nginx/gowave-edge-access.log"
    proc = host.podman.exec_bash(
        container_name,
        f"test -r {log_path} && wc -l < {log_path}",
        check=False,
        timeout=20,
    )
    raw = (proc.stdout or "").strip()
    if proc.returncode != 0 or not raw.isdigit():
        raise AssertionError(
            f"Exit Trunk observation unavailable on {container_name} ({log_path}): "
            f"rc={proc.returncode} out={raw!r} err={(proc.stderr or '')[:200]!r}"
        )
    return int(raw)


def _probe_engine(
    product: Any,
    *,
    engine: str,
    sub_url: str,
    target_substr: str,
    exclude_substr: str = "",
    post_bytes: int = 0,
    send_udp: bool = False,
    udp_marker: str = "",
    http_host: str = "",
    tamper_route_id: Optional[int] = None,
    saved_config: bool = False,
    binary: str = "xray",
    keep_routing: bool = False,
    destination_host: str = "",
) -> dict:
    host = _host(product)
    eng = host.engine_client()
    cmd = [
        "python3",
        f"{topology.REPO_IN_CONTAINER}/tools/podman_e2e/cascade_probe.py",
        engine,
        "--ca",
        f"{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}",
        "--echo-ip",
        str(host.plan.data_echo_ip),
        "--echo-http-port",
        str(topology.ECHO_HTTP_PORT),
        "--echo-udp-port",
        str(topology.ECHO_UDP_PORT),
    ]
    if engine == "xray":
        cmd.extend(["--remarks", target_substr])
    else:
        cmd.extend(["--proxy", target_substr])
    if exclude_substr:
        cmd.extend(["--exclude", exclude_substr])
    if post_bytes > 0:
        cmd.extend(["--post-bytes", str(post_bytes)])
    if send_udp:
        cmd.append("--udp")
    if udp_marker:
        cmd.extend(["--udp-marker", udp_marker])
    if http_host:
        cmd.extend(["--http-host", http_host])
    if tamper_route_id is not None and engine == "xray":
        cmd.extend(["--tamper-route-id", str(tamper_route_id)])
    if engine == "xray":
        if binary != "xray":
            cmd.extend(["--binary", binary])
        if keep_routing:
            cmd.append("--keep-routing")
        if destination_host:
            cmd.extend(["--destination-host", destination_host])
    if saved_config:
        cmd.extend(["--config-file", "-"])
    proc = host.podman.exec(eng, cmd, input_text=sub_url, check=False, timeout=60)
    try:
        data = json.loads((proc.stdout or "{}").strip().splitlines()[-1])
    except (ValueError, IndexError):
        data = {"ok": False, "error": (proc.stderr or proc.stdout or "")[:400]}
    data["returncode"] = proc.returncode
    return data


def wait_for_probe_ok(
    product: Any,
    *,
    engine: str,
    sub_url: str,
    target_substr: str,
    exclude_substr: str = "",
    post_bytes: int = 0,
    send_udp: bool = False,
    udp_marker: str = "",
    http_host: str = "",
    timeout_s: int = 20,
) -> dict:
    """Bounded retry on positive Cascade probes while rw-core applies an updated config."""
    deadline = time.monotonic() + timeout_s
    last: dict = {"ok": False, "error": "not attempted"}
    while time.monotonic() < deadline:
        last = _probe_engine(
            product,
            engine=engine,
            sub_url=sub_url,
            target_substr=target_substr,
            exclude_substr=exclude_substr,
            post_bytes=post_bytes,
            send_udp=send_udp,
            udp_marker=udp_marker,
            http_host=http_host,
        )
        if last.get("ok") and (not send_udp or (last.get("udp") or {}).get("ok")):
            return last
        time.sleep(2.0)
    return last


def _probe_open_quic(
    product: Any,
    *,
    sub_url: str,
    target_substr: str,
    exhaust_bytes: int,
    observe_seconds: float,
    marker_before: str,
    marker_after: str,
) -> dict:
    host = _host(product)
    eng = host.engine_client()
    cmd = [
        "python3",
        f"{topology.REPO_IN_CONTAINER}/tools/podman_e2e/cascade_probe.py",
        "open-quic",
        "--ca",
        f"{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}",
        "--echo-ip",
        str(host.plan.data_echo_ip),
        "--echo-http-port",
        str(topology.ECHO_HTTP_PORT),
        "--echo-udp-port",
        str(topology.ECHO_UDP_PORT),
        "--proxy",
        target_substr,
        "--exhaust-bytes",
        str(exhaust_bytes),
        "--observe-seconds",
        str(observe_seconds),
        "--marker-before",
        marker_before,
        "--marker-after",
        marker_after,
    ]
    proc = host.podman.exec(eng, cmd, input_text=sub_url, check=False, timeout=int(observe_seconds) + 60)
    try:
        return json.loads((proc.stdout or "{}").strip().splitlines()[-1])
    except (ValueError, IndexError):
        return {"ok": False, "error": (proc.stderr or proc.stdout or "")[:400]}


def _panel_users_bounded(product: Any, page_size: int = 100,
                         case_id: str = PO_FANOUT_NEG_CASE_ID) -> tuple[List[dict], Dict[str, Any]]:
    rows: List[dict] = []
    pages: List[Dict[str, int]] = []
    seen_ids: set[str] = set()
    total: Optional[int] = None
    start = 0
    for _ in range(100):
        st, body = _panel_api(product, "GET", f"/api/users?size={page_size}&start={start}")
        require(case_id, st == 200, f"GET /api/users window start={start} failed: {st}")
        response = body.get("response") if isinstance(body, dict) else body
        page_total = None
        if isinstance(response, dict):
            page = response.get("users") or []
            for key in ("total", "totalCount", "count"):
                if isinstance(response.get(key), int):
                    page_total = response[key]
                    break
        elif isinstance(response, list):
            page = response
        else:
            page = []
        require(case_id, page_total is not None,
                f"GET /api/users window start={start} did not declare a total")
        total = page_total if total is None else total
        require(case_id, total == page_total,
                f"GET /api/users total changed across pages: {total} vs {page_total}")
        require(case_id, len(page) <= page_size, "GET /api/users exceeded requested page size")
        page = [item for item in page if isinstance(item, dict)]
        require(case_id, len(page) == len(response.get("users") if isinstance(response, dict) else response),
                "GET /api/users window returned non-object rows")
        for item in page:
            identity = str(item.get("id") or item.get("uuid") or item.get("username") or "")
            require(case_id, bool(identity) and identity not in seen_ids,
                    f"GET /api/users window returned duplicate/missing id at start={start}")
            seen_ids.add(identity)
        pages.append({"start": start, "size": page_size, "returned": len(page)})
        rows.extend(page)
        start += len(page)
        if len(rows) == total:
            break
        require(case_id, bool(page),
                f"GET /api/users window stopped at {len(rows)} of total {total}")
    require(case_id, total is not None and len(rows) == total,
            f"bounded user enumeration returned {len(rows)} of total {total}")
    window = {"start": 0, "page_size": page_size, "pages": pages,
              "returned": len(rows), "total": total, "complete": True}
    return rows, window


def _user_record(product: Any, username: str) -> dict:
    start = 0
    for _ in range(100):
        _, body = _panel_api(product, "GET", f"/api/users?size=100&start={start}")
        response = body.get("response") if isinstance(body, dict) else body
        if isinstance(response, dict):
            users = response.get("users") or []
            total = next(
                (response[key] for key in ("total", "totalCount", "count")
                 if isinstance(response.get(key), int)),
                None,
            )
        elif isinstance(response, list):
            users, total = response, None
        else:
            users, total = [], None
        for user in users:
            if isinstance(user, dict) and user.get("username") == username:
                return user
        if not users:
            break
        start += len(users)
        if total is not None and start >= total:
            break
        if total is None and len(users) < 100:
            break
    return {}


def _user_squad_ids(user: dict) -> set[str]:
    return {
        str(item.get("uuid")) if isinstance(item, dict) else str(item)
        for item in (user.get("activeInternalSquads") or [])
    }


def _squad_member_names(product: Any, squad_uuid: str,
                        case_id: str = PO_FANOUT_NEG_CASE_ID) -> List[str]:
    users, _ = _panel_users_bounded(product, case_id=case_id)
    return sorted(
        str(user.get("username"))
        for user in users
        if squad_uuid in _user_squad_ids(user)
    )


def _receiver_ids(product: Any) -> tuple[set[str], set[str]]:
    diag = _echo_diagnostics(product)
    return (
        {str(e.get("request_id")) for e in (diag.get("requests") or []) if e.get("request_id")},
        {str(e.get("payload_text")) for e in (diag.get("udp_requests") or []) if e.get("payload_text")},
    )


def _fetch_sub_on_engine(product: Any, url: str, ua: str) -> str:
    host = _host(product)
    eng = host.engine_client()
    proc = host.podman.exec(
        eng,
        [
            "python3",
            f"{topology.REPO_IN_CONTAINER}/tools/podman_e2e/cascade_probe.py",
            "fetch-sub",
            "--ca",
            f"{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}",
            "--ua",
            ua,
        ],
        input_text=url,
        check=True,
        timeout=30,
    )
    return proc.stdout or ""


def _create_user_with_squads(product: Any, username: str, squad_uuids: Sequence[str], traffic_limit_bytes: int = 0) -> dict:
    payload = {
        "username": username,
        "status": "ACTIVE",
        "trafficLimitBytes": traffic_limit_bytes,
        "trafficLimitStrategy": "NO_RESET",
        "expireAt": "2035-01-01T00:00:00.000Z",
        "activeInternalSquads": list(squad_uuids),
    }
    st, body = _panel_api(product, "POST", "/api/users", payload)
    require("cascade-user", st in (200, 201), f"Failed creating test user {username}: status={st} body={body!r}")
    return (body.get("response") or body) if isinstance(body, dict) else {}


def _set_user_squads(product: Any, user_id: str, squad_uuids: Sequence[str]) -> None:
    st, body = _panel_api(product, "PATCH", f"/api/users/{user_id}", {"activeInternalSquads": list(squad_uuids)})
    require("cascade-user-squad", st == 200, f"PATCH /api/users/{user_id} failed: status={st} body={body!r}")


def _internal_squads(product: Any) -> List[dict]:
    st, body = _panel_api(product, "GET", "/api/internal-squads")
    require("cascade-squad", st == 200, f"GET /api/internal-squads failed: status={st} body={body!r}")
    response = body.get("response") if isinstance(body, dict) else body
    if isinstance(response, dict):
        items = response.get("internalSquads") or response.get("squads") or []
    else:
        items = response
    return [item for item in (items or []) if isinstance(item, dict)]


def _create_internal_squad(product: Any, name: str, inbound_uuids: Sequence[str] = ()) -> dict:
    st, body = _panel_api(
        product, "POST", "/api/internal-squads",
        {"name": name, "inbounds": list(inbound_uuids)},
    )
    require("cascade-squad", st in (200, 201), f"POST /api/internal-squads failed: status={st} body={body!r}")
    response = body.get("response") if isinstance(body, dict) else body
    if isinstance(response, dict) and response.get("uuid"):
        return response
    for squad in _internal_squads(product):
        if str(squad.get("name")) == name:
            return squad
    require("cascade-squad", False, f"created internal squad {name!r} was not read back")
    return {}


def _menu_targets(product: Any) -> dict:
    host = _host(product)
    proc = host.podman.exec_bash(
        host.target_name,
        f"cd {shlex.quote(topology.REPO_IN_CONTAINER)} && "
        f"PYTHONDONTWRITEBYTECODE=1 PYTHONPATH={shlex.quote(topology.REPO_IN_CONTAINER)} "
        "python3 -m modules.cascade_cli menu-targets",
        check=False,
        timeout=60,
    )
    require(
        "cascade-menu-targets",
        proc.returncode == 0,
        f"cascade menu-targets failed: {(proc.stderr or proc.stdout or '')[-400:]}",
    )
    try:
        data = json.loads((proc.stdout or "{}").strip().splitlines()[-1])
    except (ValueError, IndexError) as exc:
        raise AssertionError(f"cascade menu-targets returned no JSON: {(proc.stdout or '')[:400]}") from exc
    require("cascade-menu-targets", isinstance(data, dict) and isinstance(data.get("squads"), list),
            f"cascade menu-targets returned {data!r}")
    return data


def _node_by_uuid_or_name(state: dict, sel: str) -> dict:
    for node in state.get("nodes") or []:
        if node.get("uuid") == sel or node.get("name") == sel:
            return node
    return {}


PAIR_ROUTE_DOMAIN = "receiver.gstatic.com"
_PAIR_SPLIT_RECORDS: Optional[List[Dict[str, Any]]] = None


def _split_preset_records() -> List[Dict[str, Any]]:
    import base64
    from modules import subscription_presets

    global _PAIR_SPLIT_RECORDS
    if _PAIR_SPLIT_RECORDS is None:
        records = subscription_presets.prepare("split-ru")
        _PAIR_SPLIT_RECORDS = [{
            **{key: value for key, value in record.items() if key != "body"},
            "body": base64.b64encode(record["body"]).decode("ascii"),
        } for record in records]
    return _PAIR_SPLIT_RECORDS


_SPLIT_PANEL_CODE = """
import base64, json, sys
sys.path.insert(0, "/repo")
sys.path.insert(0, "/harness")
from modules.api_client import GoWaveClient
from modules import subscription_presets
from tools.podman_e2e import template_compat
payload = json.load(sys.stdin)
client = GoWaveClient.management("/var/lib/gowave-auto-nginx/state.json")
if payload["mode"] == "snapshot":
    snapshot = template_compat.snapshot_rows(client.get_subscription_templates())
    print(json.dumps({"snapshot": snapshot}))
elif payload["mode"] == "apply":
    records = [{**{k: v for k, v in row.items() if k != "body"},
                "body": base64.b64decode(row["body"])} for row in payload["records"]]
    applied = subscription_presets.apply_preset(client, records)
    print(json.dumps({"applied": len(applied)}))
else:
    restored, failed = [], {}
    for template_type, entry in payload["snapshot"].items():
        before = dict(entry["before"])
        text = before.get("templateJson")
        if isinstance(text, str) and text.lstrip()[:1] in ("{", "["):
            before["templateJson"] = json.loads(text)
        try:
            client.request("PATCH", "/api/subscription-templates",
                           {"uuid": entry["uuid"], **before})
            restored.append(template_type)
        except Exception as exc:
            failed[template_type] = type(exc).__name__ + ": " + str(exc)[:500]
    print(json.dumps({"restored": sorted(restored), "failed": failed,
                      "snapshot_types": sorted(payload["snapshot"])}))
"""


def _panel_json_python(product: Any, code: str, payload: Any, timeout: int = 120) -> dict:
    host = _host(product)
    proc = host.podman.exec(
        host.target_name, ["python3", "-c", code],
        input_text=json.dumps(payload), check=False, timeout=timeout,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"Panel script failed with exit {proc.returncode}: "
            f"{((proc.stderr or '') + (proc.stdout or ''))[-3000:]}"
        )
    return json.loads((proc.stdout or "{}").strip().splitlines()[-1])


@contextmanager
def _with_split_preset(product: Any):
    records = _split_preset_records()
    snapshotted = _panel_json_python(product, _SPLIT_PANEL_CODE, {"mode": "snapshot"})
    snapshot = snapshotted.get("snapshot") or {}
    if not snapshot:
        raise AssertionError("split-ru snapshot returned no subscription templates")
    try:
        applied = _panel_json_python(product, _SPLIT_PANEL_CODE, {"mode": "apply", "records": records})
        if applied.get("applied") != 4:
            raise AssertionError(f"split-ru preset applied {applied.get('applied')} templates, expected 4")
        yield
    finally:
        restored = _panel_json_python(
            product, _SPLIT_PANEL_CODE,
            {"mode": "restore", "snapshot": snapshot},
        )
        if set(restored.get("restored") or []) != set(snapshot):
            raise AssertionError(
                f"split-ru preset restored {restored.get('restored')!r}, expected all "
                f"{sorted(snapshot)}: failed={restored.get('failed')!r}"
            )


def _preserve_hosts_files(host: Any, containers: List[str], line: str):
    originals: Dict[str, str] = {}
    for container in containers:
        proc = host.podman.exec(container, ["cat", "/etc/hosts"], check=True, timeout=30)
        originals[container] = proc.stdout or ""
    for container in containers:
        proc = host.podman.exec(
            container, ["bash", "-c", f"printf '\\n%s\\n' {shlex.quote(line)} >> /etc/hosts"],
            check=True, timeout=30,
        )
    return originals


def _restore_hosts_files(host: Any, originals: Dict[str, str]) -> None:
    for container, content in originals.items():
        host.podman.exec(container, ["bash", "-c", "cat > /etc/hosts"], input_text=content,
                         check=False, timeout=30)


def _subscription_entries(raw: str) -> List[Dict[str, Any]]:
    parsed = json.loads(raw)
    entries = parsed if isinstance(parsed, list) else [parsed]
    return [item for item in entries if isinstance(item, dict)]


def _subscription_remarks(raw: str) -> List[str]:
    return [str(item.get("remarks") or "") for item in _subscription_entries(raw)]


def _replace_vless_id(raw: str, remark: str, identifier: str) -> str:
    parsed = json.loads(raw)
    entries = parsed if isinstance(parsed, list) else [parsed]
    selected = None
    for item in entries:
        if isinstance(item, dict) and str(item.get("remarks") or "") == remark:
            selected = copy.deepcopy(item)
            break
    if selected is None:
        raise AssertionError(f"direct subscription record {remark!r} missing")
    replaced = False
    for outbound in selected.get("outbounds") or []:
        if not isinstance(outbound, dict) or outbound.get("protocol") != "vless":
            continue
        settings = outbound.get("settings")
        if not isinstance(settings, dict):
            continue
        if "vnext" in settings:
            users = (settings.get("vnext") or [{}])[0].get("users") or []
            if len(users) == 1 and isinstance(users[0], dict):
                users[0]["id"] = identifier
                replaced = True
                break
        elif "id" in settings:
            settings["id"] = identifier
            replaced = True
            break
    if not replaced:
        raise AssertionError("direct subscription record has no replaceable VLESS id")
    return json.dumps(selected, ensure_ascii=False)


def _user_vless_uuid(product: Any, username: str) -> str:
    record = _user_record(product, username)
    value = str(record.get("vlessUuid") or "")
    if not value and record.get("id"):
        _, body = _panel_api(product, "GET", "/api/users/" + str(record["id"]))
        payload = (body.get("response") if isinstance(body, dict) else body) or {}
        if isinstance(payload, dict):
            value = str(payload.get("vlessUuid") or "")
    if not value:
        raise AssertionError(f"Panel did not expose vlessUuid for {username!r}")
    return value


def _delete_probe_user(product: Any, username: str) -> None:
    record = _user_record(product, username)
    if record.get("id"):
        _panel_api(product, "DELETE", "/api/users/" + str(record["id"]))


def _probe_with_saved_config(
    product: Any,
    *,
    raw: str,
    binary: str,
    target_substr: str,
    exclude_substr: str = "",
    keep_routing: bool = False,
    destination_host: str = "",
    http_host: str = "",
    timeout_s: int = 20,
) -> dict:
    deadline = time.monotonic() + timeout_s
    last: dict = {"ok": False, "error": "not attempted"}
    while time.monotonic() < deadline:
        last = _probe_engine(
            product, engine="xray", sub_url=raw, target_substr=target_substr,
            exclude_substr=exclude_substr, saved_config=True, binary=binary,
            keep_routing=keep_routing, destination_host=destination_host,
            http_host=http_host,
        )
        if last.get("ok"):
            return last
        time.sleep(2.0)
    return last


def _receiver_matches(product: Any, request_id: str, source_ip: str) -> int:
    if not request_id:
        return 0
    rows = _echo_diagnostics(product).get("requests") or []
    return sum(1 for row in rows if isinstance(row, dict)
               and row.get("request_id") == request_id and row.get("source_ip") == source_ip)


UUID_RE = re.compile(r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}")


def _find_profile_entry(raw: str, required: str, exclude: str = "") -> Dict[str, Any]:
    entries = _subscription_entries(raw)
    req = [part.strip() for part in required.split(",") if part.strip()]
    exc = [part.strip() for part in exclude.split(",") if part.strip()] if exclude else []
    for item in entries:
        remark = str(item.get("remarks") or "")
        if all(part in remark for part in req) and not any(part in remark for part in exc):
            return item
    remarks = [str(item.get("remarks") or "") for item in entries]
    raise AssertionError(
        f"subscription has no profile matching {required!r} exclude={exclude!r}; remarks={remarks!r}"
    )


def _profile_vless_outbound(entry: Dict[str, Any]) -> Dict[str, Any]:
    for outbound in entry.get("outbounds") or []:
        if isinstance(outbound, dict) and outbound.get("protocol") == "vless":
            return outbound
    raise AssertionError("profile entry has no VLESS outbound")


def _profile_uuid_holder(entry: Dict[str, Any]) -> tuple[Dict[str, Any], str]:
    outbound = _profile_vless_outbound(entry)
    settings = outbound.get("settings")
    if not isinstance(settings, dict):
        raise AssertionError("VLESS outbound settings are not an object")
    if "vnext" in settings:
        users = (settings.get("vnext") or [{}])[0].get("users") or []
        holder = users[0]
        return holder, str(holder.get("id") or "")
    return settings, str(settings.get("id") or "")


def _mutated_profile(raw: str, required: str, mutate) -> str:
    entry = copy.deepcopy(_find_profile_entry(raw, required))
    mutate(entry)
    return json.dumps(entry, ensure_ascii=False)


def _uuid_values(raw: str) -> List[str]:
    return sorted(set(UUID_RE.findall(raw)))


def _exercise_label_probe_formats(
    product: Any,
    host: Any,
    user: Dict[str, Any],
    flat_url: str,
    target_required: str,
    bad_marks: Sequence[tuple[str, int]],
) -> Dict[str, Any]:
    flat_raw = _fetch_sub_on_engine(product, flat_url, "v2rayNG/1.9.0")
    legacy_url = f"https://{host.panel_domain}/api/sub/{user['shortUuid']}/json-old"
    legacy_raw = _fetch_sub_on_engine(product, legacy_url, "Xray/26.11.9")
    flat_entry = _find_profile_entry(flat_raw, target_required)
    legacy_entry = _find_profile_entry(legacy_raw, target_required)
    _, flat_id = _profile_uuid_holder(flat_entry)
    _, legacy_id = _profile_uuid_holder(legacy_entry)
    require(PO_FANOUT_CASE_ID, "vnext" not in _profile_vless_outbound(flat_entry).get("settings", {}),
            "flat subscription unexpectedly carries vnext outbound")
    require(PO_FANOUT_CASE_ID, "vnext" in _profile_vless_outbound(legacy_entry).get("settings", {}),
            "legacy subscription lacks vnext outbound")
    flat_uuid = uuid.UUID(flat_id)
    legacy_uuid = uuid.UUID(legacy_id)
    require(PO_FANOUT_CASE_ID, flat_uuid.bytes[6:8] == legacy_uuid.bytes[6:8],
            "flat and vnext profiles disagree on route bytes")

    positives = {}
    for fmt, raw, binary in (("flat", flat_raw, "xray"), ("vnext", legacy_raw, "xray-old")):
        positive = _probe_with_saved_config(
            product, raw=raw, binary=binary, target_substr=target_required,
            http_host="local-bypass.ru", timeout_s=30,
        )
        positive_http = positive.get("http") or {}
        require(
            PO_FANOUT_CASE_ID,
            positive.get("ok")
            and positive_http.get("source_ip") == str(host.plan.data_second_node_ip)
            and _receiver_matches(product, str(positive_http.get("request_id") or ""),
                                  str(host.plan.data_second_node_ip)) >= 1,
            f"{fmt} positive control failed: {positive!r}",
        )
        positives[fmt] = positive_http.get("request_id")

    blocked: Dict[str, Any] = {}
    for label, bad_mark in bad_marks:
        for fmt, raw, binary, target in (
            ("flat", flat_raw, "xray", target_required),
            ("vnext", legacy_raw, "xray-old", target_required),
        ):
            before = _receiver_ids(product)
            probe = _probe_engine(
                product, engine="xray", sub_url=raw, target_substr=target,
                http_host="local-bypass.ru", tamper_route_id=bad_mark,
                saved_config=True, binary=binary,
            )
            tamper = probe.get("tamper") or {}
            changed_positions = tamper.get("changed_positions")
            require(
                PO_FANOUT_CASE_ID,
                probe.get("ok") is False and probe.get("stage") == "delivery"
                and tamper.get("shape") == fmt
                and isinstance(changed_positions, list) and bool(changed_positions)
                and set(changed_positions) <= {6, 7}
                and tamper.get("only_route_bytes") is True,
                f"{label} {fmt} route-label probe was not a delivery block: {probe!r}",
            )
            require(PO_FANOUT_CASE_ID, _receiver_ids(product) == before,
                    f"{label} {fmt} tampered profile reached receiver")
            rendered = json.dumps(probe, ensure_ascii=False)
            for value in _uuid_values(flat_raw) + _uuid_values(legacy_raw):
                require(PO_FANOUT_CASE_ID, value not in rendered,
                        f"{label} {fmt} probe disclosed a UUID value")
            blocked[f"{label}-{fmt}"] = {"positions": tamper.get("changed_positions"), "shape": fmt}

    def without_id(entry):
        holder, _ = _profile_uuid_holder(entry)
        holder.pop("id", None)

    def mixed_vnext(entry):
        holder, current = _profile_uuid_holder(entry)
        holder["vnext"] = [{"address": "198.51.100.10", "port": 443,
                            "users": [{"id": current, "encryption": "none", "flow": ""}]}]

    def ambiguous_vnext(entry):
        outbound = _profile_vless_outbound(entry)
        settings = outbound.get("settings")
        vnext = settings.get("vnext") if isinstance(settings, dict) else None
        users = (vnext[0].get("users") if isinstance(vnext, list) and vnext
                 and isinstance(vnext[0], dict) else None)
        if isinstance(users, list) and users:
            users.append(copy.deepcopy(users[0]))

    def duplicate_vnext(entry):
        outbound = _profile_vless_outbound(entry)
        settings = outbound.get("settings")
        if isinstance(settings, dict) and isinstance(settings.get("vnext"), list) and settings["vnext"]:
            settings["vnext"].append(copy.deepcopy(settings["vnext"][0]))

    actual_mark = int(flat_uuid.bytes[6:8].hex(), 16)
    preparation_cases = (
        ("flat-missing-id", flat_raw, "xray", without_id, "no flat VLESS user id to tamper"),
        ("flat-mixed-vnext", flat_raw, "xray", mixed_vnext, "mixes legacy 'vnext' and flat 'id'"),
        ("vnext-ambiguous-users", legacy_raw, "xray-old", ambiguous_vnext,
         "no unambiguous VLESS user id to tamper"),
        ("vnext-ambiguous-servers", legacy_raw, "xray-old", duplicate_vnext,
         "ambiguous vnext entries"),
        ("flat-unchanged-label", flat_raw, "xray", None, "did not change UUID bytes 6..7"),
    )
    refused_prepare: Dict[str, Any] = {}
    for label, source_raw, binary, mutate, expected_reason in preparation_cases:
        if mutate is None:
            raw = source_raw
            mark = actual_mark
        else:
            raw = _mutated_profile(source_raw, target_required, mutate)
            mark = bad_marks[0][1]
        before = _receiver_ids(product)
        probe = _probe_engine(
            product, engine="xray", sub_url=raw, target_substr=target_required,
            http_host="local-bypass.ru", tamper_route_id=mark,
            saved_config=True, binary=binary,
        )
        require(
            PO_FANOUT_CASE_ID,
            probe.get("ok") is False and probe.get("stage") == "prepare"
            and expected_reason in str(probe.get("reason") or ""),
            f"preparation refusal case {label} did not fail before sending for "
            f"{expected_reason!r}: {probe!r}",
        )
        require(PO_FANOUT_CASE_ID, _receiver_ids(product) == before,
                f"preparation refusal case {label} reached receiver")
        refused_prepare[label] = True
    return {
        "positive_flat": True,
        "positive_vnext": True,
        "positive_requests": positives,
        "blocked": blocked,
        "preparation_refusals_not_counted_as_block": refused_prepare,
    }


def _exercise_pair_routes(product: Any, host: Any) -> Dict[str, Any]:
    """Both pair directions, Xray generations and routing presets from matrix.yaml."""
    state = _panel_state(product)
    names = {str(node.get("name")) for node in (state.get("nodes") or []) if isinstance(node, dict)}
    require(PO_PAIR_CASE_ID, {"node-1", "node-2"} <= names,
            f"Both pair nodes must precede pair route matrix: {sorted(names)}")
    engine_container = host.engine_client()
    n1_container = host.node_name
    n2_container = host.context.resource_name("node2")
    containers = [engine_container, n1_container, n2_container]
    originals = _preserve_hosts_files(
        host, containers,
        f"{host.plan.data_echo_ip} {PAIR_ROUTE_DOMAIN}",
    )
    matrix_cascade = (matrix.load().get("cascade") or {})
    declared_positions = list(matrix_cascade.get("positions") or [])
    position_map = {
        "local-entry -> remote-exit": ("node-1", "node-2", str(host.plan.data_second_node_ip)),
        "remote-entry -> local-exit": ("node-2", "node-1", str(host.plan.data_node_ip)),
    }
    require(PO_PAIR_CASE_ID, sorted(declared_positions) == sorted(position_map),
            f"matrix.yaml cascade positions changed: {declared_positions!r}")
    directions = tuple(position_map[label] for label in declared_positions)
    declared_compositions = matrix_cascade.get("compositions") or {}
    require(PO_PAIR_CASE_ID,
            set(declared_compositions) == {"cascade-only", "cascade+direct-exit", "custom"},
            f"matrix.yaml cascade compositions changed: {sorted(declared_compositions)!r}")

    def declared_flags(name: str) -> tuple[bool, bool]:
        body = declared_compositions.get(name)
        require(PO_PAIR_CASE_ID, isinstance(body, dict),
                f"matrix.yaml cascade composition {name!r} is not a mapping: {body!r}")
        direct_entry, direct_exit = body.get("direct_entry"), body.get("direct_exit")
        require(PO_PAIR_CASE_ID, isinstance(direct_entry, bool) and isinstance(direct_exit, bool),
                f"matrix.yaml cascade composition {name!r} flags changed: {body!r}")
        return direct_entry, direct_exit

    require(PO_PAIR_CASE_ID, declared_flags("cascade-only") == (False, False)
            and declared_flags("cascade+direct-exit") == (False, True),
            f"matrix.yaml cascade composition flags changed: {declared_compositions!r}")
    custom = declared_compositions.get("custom") or {}
    custom_entry, custom_exit = custom.get("direct_entry"), custom.get("direct_exit")
    require(PO_PAIR_CASE_ID,
            isinstance(custom_entry, list) and isinstance(custom_exit, list)
            and all(isinstance(value, bool) for value in (*custom_entry, *custom_exit))
            and set(custom_entry) == {False, True} and set(custom_exit) == {False, True},
            f"matrix.yaml custom Cascade rights changed: {custom!r}")
    # Capture a direct template from direct-exit before a no-direct composition
    # forges that record with its own user UUID.
    composition_specs = [
        {"label": "cascade+direct-exit", "composition": "cascade+direct-exit",
         "direct_entry": False, "direct_exit": True},
        {"label": "cascade-only", "composition": "cascade-only",
         "direct_entry": False, "direct_exit": False},
    ]
    for direct_entry, direct_exit in ((False, False), (False, True), (True, False), (True, True)):
        if direct_entry in custom_entry and direct_exit in custom_exit:
            composition_specs.append({
                "label": f"custom[entry={int(direct_entry)},exit={int(direct_exit)}]",
                "composition": "custom",
                "direct_entry": direct_entry,
                "direct_exit": direct_exit,
            })
    compositions = [spec["label"] for spec in composition_specs]
    declared_binaries = list(matrix_cascade.get("binaries") or [])
    require(PO_PAIR_CASE_ID, set(declared_binaries) == {"xray", "xray-old"},
            f"matrix.yaml cascade binaries changed: {declared_binaries!r}")
    binaries = tuple(declared_binaries)
    declared_presets = list(matrix_cascade.get("presets") or [])
    require(PO_PAIR_CASE_ID, set(declared_presets) == {"none", "split-ru"},
            f"matrix.yaml cascade presets changed: {declared_presets!r}")
    presets = tuple(declared_presets)
    node_data_ips = {
        "node-1": str(host.plan.data_node_ip),
        "node-2": str(host.plan.data_second_node_ip),
    }
    evidence: Dict[str, Any] = {
        "directions": [f"{entry} -> {exit_node}" for entry, exit_node, _ in directions],
        "compositions": list(compositions),
        "binaries": list(binaries),
        "presets": list(presets),
        "delivered": {},
        "direct_right_absent_denied": {},
    }
    tag = uuid.uuid4().hex[:6]
    try:
        for direction_index, (entry, exit_node, exit_ip) in enumerate(directions):
            entry_ip = node_data_ips[entry]
            direct_raws: Dict[str, str] = {}
            direct_remarks: Dict[str, str] = {}
            for composition_index, spec in enumerate(composition_specs):
                composition = spec["composition"]
                label = spec["label"]
                direct_entry_right = spec["direct_entry"]
                direct_exit_right = spec["direct_exit"]
                cascade_id = f"route-{tag}-{direction_index}-{composition_index}"
                suffix = f"{direction_index}-{composition_index}-{tag}"
                username = f"cas_route_u_{suffix}"
                try:
                    add_command = (
                        f"cascade add --entry {entry} --exit {exit_node} --id {cascade_id} "
                        f"--composition {composition}"
                    )
                    if composition == "custom":
                        add_command += " --direct-entry" if direct_entry_right else " --no-direct-entry"
                        add_command += " --direct-exit" if direct_exit_right else " --no-direct-exit"
                    add_command += " --no-recipients --yes"
                    code, out, err = _run_gowave_cli(product, add_command)
                    require(PO_PAIR_CASE_ID, code == 0,
                            f"route matrix cascade add {label} {entry}->{exit_node} failed: {out}\n{err}")
                    wait_for_node_sync(product)
                    cascade_data = (_panel_state(product).get("cascades") or {}).get(cascade_id) or {}
                    require(
                        PO_PAIR_CASE_ID,
                        cascade_data.get("composition") == composition
                        and cascade_data.get("direct_entry") is direct_entry_right
                        and cascade_data.get("direct_exit") is direct_exit_right,
                        f"cascade {cascade_id} composition/flags differ from {label}: "
                        f"{cascade_data.get('composition')!r} "
                        f"{cascade_data.get('direct_entry')!r}/{cascade_data.get('direct_exit')!r}",
                    )
                    refs = cascade_data.get("direct_host_refs") if isinstance(
                        cascade_data.get("direct_host_refs"), dict) else {}
                    entry_refs = [str(item) for item in (refs.get("entry") or []) if item]
                    exit_refs = [str(item) for item in (refs.get("exit") or []) if item]
                    require(
                        PO_PAIR_CASE_ID,
                        bool(entry_refs) == direct_entry_right and bool(exit_refs) == direct_exit_right,
                        f"cascade {cascade_id} direct refs disagree with {label}: "
                        f"entry={len(entry_refs)} exit={len(exit_refs)}",
                    )
                    status_hosts, hosts_body = _panel_api(product, "GET", "/api/hosts")
                    hosts = hosts_body.get("response") if isinstance(hosts_body, dict) else hosts_body
                    require(PO_PAIR_CASE_ID, status_hosts == 200 and isinstance(hosts, list),
                            f"Panel hosts read failed for {cascade_id}: {status_hosts}")
                    remark_by_uuid = {
                        str(item.get("uuid") or ""): str(item.get("remark") or "")
                        for item in hosts if isinstance(item, dict)
                    }
                    expected_direct: Dict[str, str] = {}
                    for side, side_refs in (("entry", entry_refs), ("exit", exit_refs)):
                        for host_uuid in side_refs:
                            remark = remark_by_uuid.get(host_uuid, "")
                            require(PO_PAIR_CASE_ID, bool(remark),
                                    f"direct host {host_uuid} for {label} has no remark")
                            if "VLESS-REALITY" in remark:
                                require(PO_PAIR_CASE_ID, remark not in expected_direct,
                                        f"duplicate direct VLESS-REALITY remark {remark!r} in {label}")
                                expected_direct[remark] = side
                    require(
                        PO_PAIR_CASE_ID,
                        len(expected_direct) == int(direct_entry_right) + int(direct_exit_right),
                        f"direct refs for {label} lack one VLESS-REALITY record per right: {expected_direct!r}",
                    )
                    client_squad = str(cascade_data.get("client_squad_uuid") or "")
                    require(PO_PAIR_CASE_ID, bool(client_squad), f"{cascade_id} lacks client squad")
                    _create_user_with_squads(product, username, [client_squad], traffic_limit_bytes=1_000_000)
                    code, out, err = _run_gowave_cli(product, "cascade reapply --yes")
                    require(PO_PAIR_CASE_ID, code == 0, f"route matrix reapply failed: {out}\n{err}")
                    wait_for_node_sync(product)
                    sub_url = f"https://{host.panel_domain}/api/sub/{_user_record(product, username)['shortUuid']}/v2ray-json"
                    raws: Dict[str, str] = {"none": _fetch_sub_on_engine(product, sub_url, "v2rayNG/1.9.0")}
                    with _with_split_preset(product):
                        raws["split-ru"] = _fetch_sub_on_engine(product, sub_url, "v2rayNG/1.9.0")
                    remarks = _subscription_remarks(raws["none"])
                    cascade_remarks = [r for r in remarks if "→" in r and "VLESS-REALITY" in r]
                    direct_remarks_here = [r for r in remarks if "→" not in r and "VLESS-REALITY" in r]
                    require(PO_PAIR_CASE_ID, bool(cascade_remarks),
                            f"{cascade_id} subscription lacks cascade VLESS-REALITY record: {remarks!r}")
                    require(PO_PAIR_CASE_ID, set(direct_remarks_here) == set(expected_direct),
                            f"{cascade_id} direct records differ from {label}: "
                            f"{direct_remarks_here!r} vs {sorted(expected_direct)!r}")
                    for preset in presets:
                        preset_remarks = _subscription_remarks(raws[preset])
                        preset_direct = {r for r in preset_remarks if "→" not in r and "VLESS-REALITY" in r}
                        require(
                            PO_PAIR_CASE_ID,
                            set(remarks) <= set(preset_remarks) and preset_direct == set(expected_direct),
                            f"{cascade_id} {preset} changed record set or direct records: {preset_remarks!r}",
                        )
                    if direct_exit_right and direction_index not in direct_raws:
                        direct_remarks[direction_index] = next(
                            remark for remark, side in expected_direct.items() if side == "exit")
                        direct_raws[direction_index] = raws["none"]
                    for preset in presets:
                        raw = raws[preset]
                        for binary in binaries:
                            cascade_probe = _probe_with_saved_config(
                                product, raw=raw, binary=binary,
                                target_substr=cascade_remarks[0], keep_routing=True,
                                destination_host=PAIR_ROUTE_DOMAIN,
                            )
                            http = cascade_probe.get("http") or {}
                            require(
                                PO_PAIR_CASE_ID,
                                cascade_probe.get("ok")
                                and http.get("source_ip") == exit_ip
                                and _receiver_matches(product, str(http.get("request_id") or ""), exit_ip) == 1,
                                f"cascade route {entry}->{exit_node} {label} {preset} {binary} "
                                f"did not deliver via {exit_ip}: {cascade_probe!r}",
                            )
                            evidence["delivered"][
                                f"{entry}->{exit_node}/{label}/{preset}/{binary}/cascade"
                            ] = exit_ip
                            for remark, side in expected_direct.items():
                                side_ip = entry_ip if side == "entry" else exit_ip
                                direct_probe = _probe_with_saved_config(
                                    product, raw=raw, binary=binary,
                                    target_substr=remark, exclude_substr="→",
                                    keep_routing=True, destination_host=PAIR_ROUTE_DOMAIN,
                                )
                                d_http = direct_probe.get("http") or {}
                                require(
                                    PO_PAIR_CASE_ID,
                                    direct_probe.get("ok")
                                    and d_http.get("source_ip") == side_ip
                                    and _receiver_matches(product, str(d_http.get("request_id") or ""), side_ip) == 1,
                                    f"direct {side} route {entry}->{exit_node} {label} {preset} {binary} "
                                    f"did not deliver via {side_ip}: {direct_probe!r}",
                                )
                                evidence["delivered"][
                                    f"{entry}->{exit_node}/{label}/{preset}/{binary}/direct-{side}"
                                ] = d_http.get("source_ip")
                    if not direct_entry_right and not direct_exit_right and direction_index in direct_raws:
                        base_uuid = _user_vless_uuid(product, username)
                        for preset in presets:
                            forged = _replace_vless_id(direct_raws[direction_index], direct_remarks[direction_index], base_uuid)
                            before_ids = _receiver_ids(product)
                            for binary in binaries:
                                blocked = _probe_with_saved_config(
                                    product, raw=forged, binary=binary,
                                    target_substr=direct_remarks[direction_index], exclude_substr="→",
                                    timeout_s=8,
                                )
                                require(
                                    PO_PAIR_CASE_ID,
                                    not blocked.get("ok") and blocked.get("stage") == "delivery",
                                    f"direct-right-absent user {username} was not denied at delivery "
                                    f"via {binary}/{preset}: {blocked!r}",
                                )
                            require(PO_PAIR_CASE_ID, _receiver_ids(product) == before_ids,
                                    f"direct-right-absent attempt reached receiver for {username}/{preset}")
                            evidence["direct_right_absent_denied"][
                                f"{entry}->{exit_node}/{label}/{preset}"
                            ] = True
                finally:
                    if cascade_id in (_panel_state(product).get("cascades") or {}):
                        _run_gowave_cli(product, f"cascade remove {cascade_id} --yes")
                    _delete_probe_user(product, username)
                    wait_for_node_sync(product)
    finally:
        _restore_hosts_files(host, originals)
    no_direct_specs = [spec for spec in composition_specs
                       if not spec["direct_entry"] and not spec["direct_exit"]]
    expected_denied = {
        f"{entry}->{exit_node}/{spec['label']}/{preset}"
        for spec in no_direct_specs for entry, exit_node, _ in directions for preset in presets
    }
    require(PO_PAIR_CASE_ID,
            expected_denied and set(evidence["direct_right_absent_denied"]) == expected_denied,
            f"forged direct denial was not proven for every no-direct composition/direction/preset: "
            f"{sorted(evidence['direct_right_absent_denied'])} vs {sorted(expected_denied)}")
    return evidence


def case_po_cascade_pair(product: Any) -> Dict[str, Any]:
    """3-server standalone Panel Cascade acceptance: compositions, 5 transports, UDP/443, and quota."""
    host = _host(product)
    _ensure_cascade_node(
        product, PO_PAIR_CASE_ID, "node2", "node-2",
        host.plan.second_node_ip, host.plan.data_second_node_ip,
        [topology.NODE2_DOMAIN, topology.NODE2_REALITY_DOMAIN, topology.NODE2_VISION_DOMAIN],
        "po-cascade-node2-add",
    )

    refusal_state_before = _panel_state(product)
    rc_bare, out_bare, err_bare = _run_gowave_cli(
        product, "cascade add --entry node-2 --exit node-1 --yes",
    )
    require(
        PO_PAIR_CASE_ID,
        rc_bare == 2 and "--default-user-id" in err_bare,
        f"bare cascade add was not refused with code 2: rc={rc_bare} out={out_bare!r} err={err_bare!r}",
    )
    rc_trunk_squad, out_trunk_squad, err_trunk_squad = _run_gowave_cli(
        product,
        'cascade add --entry node-2 --exit node-1 --squad "GoWave Cascade Trunk Squad (node-1)" --yes',
    )
    require(
        PO_PAIR_CASE_ID,
        rc_trunk_squad == 2 and "Trunk service squad" in err_trunk_squad,
        "cascade add accepted a Trunk service squad as recipient: "
        f"rc={rc_trunk_squad} out={out_trunk_squad!r} err={err_trunk_squad!r}",
    )
    require(
        PO_PAIR_CASE_ID,
        _panel_state(product) == refusal_state_before,
        "refused cascade add mutated state.json",
    )

    route_evidence = _exercise_pair_routes(product, host)

    st_add, out_add, err_add = _run_gowave_cli(
        product,
        "cascade add --entry node-2 --exit node-1 --id pair-cas --composition cascade+direct-exit --no-recipients --yes",
    )
    require(PO_PAIR_CASE_ID, st_add == 0, f"cascade add failed: {out_add}\n{err_add}")
    wait_for_node_sync(product)

    state = _panel_state(product)
    cas = (state.get("cascades") or {}).get("pair-cas") or {}
    cli_sq = str(cas.get("client_squad_uuid") or "")
    mvp_sq = str(state.get("squadUuid") or "")

    # Verify compositions & preserved Trojan-gRPC direct Host
    u_pair = _create_user_with_squads(product, "cas_pair_u1", [cli_sq], traffic_limit_bytes=120_000)
    u_ctrl = _create_user_with_squads(product, "cas_ctrl_direct", [mvp_sq], traffic_limit_bytes=0)
    u_quic = _create_user_with_squads(product, "cas_quic_open", [cli_sq], traffic_limit_bytes=60_000)
    u_mih = _create_user_with_squads(product, "cas_mih_u1", [cli_sq], traffic_limit_bytes=120_000)
    u_qctrl = _create_user_with_squads(product, "cas_q_ctrl", [cli_sq], traffic_limit_bytes=2_000_000)
    require(PO_PAIR_CASE_ID, _run_gowave_cli(product, "cascade reapply --yes")[0] == 0, "cascade reapply for pair users failed")
    wait_for_node_sync(product)
    trunk_info = cas.get("trunk") or {}
    trunk_uname = str(trunk_info.get("service_user_name") or "")
    trunk_sq = str(trunk_info.get("service_squad_uuid") or "")
    trunk_user = _user_record(product, trunk_uname)
    require(
        PO_PAIR_CASE_ID,
        bool(trunk_uname) and bool(trunk_sq) and bool(trunk_user),
        f"Trunk service identity missing from Panel: {trunk_uname!r}/{trunk_sq!r}/{trunk_user!r}",
    )
    require(
        PO_PAIR_CASE_ID,
        _user_squad_ids(trunk_user) == {trunk_sq} and cli_sq not in _user_squad_ids(trunk_user),
        f"Trunk service user holds client squad or unexpected squads: {sorted(_user_squad_ids(trunk_user))}",
    )
    client_members = _squad_member_names(product, cli_sq, PO_PAIR_CASE_ID)
    require(
        PO_PAIR_CASE_ID,
        client_members == sorted(["cas_pair_u1", "cas_quic_open", "cas_mih_u1", "cas_q_ctrl"]),
        f"Client squad members are not exactly the client users: {client_members!r}",
    )

    xray_sub_url = f"https://{host.panel_domain}/api/sub/{u_pair['shortUuid']}/v2ray-json"
    mihomo_sub_url = f"https://{host.panel_domain}/api/sub/{u_pair['shortUuid']}/mihomo"
    ctrl_sub_url = f"https://{host.panel_domain}/api/sub/{u_ctrl['shortUuid']}/v2ray-json"
    quic_mih_url = f"https://{host.panel_domain}/api/sub/{u_quic['shortUuid']}/mihomo"
    quic_xray_url = f"https://{host.panel_domain}/api/sub/{u_quic['shortUuid']}/v2ray-json"
    mih_quota_mih_url = f"https://{host.panel_domain}/api/sub/{u_mih['shortUuid']}/mihomo"
    qctrl_xray_url = f"https://{host.panel_domain}/api/sub/{u_qctrl['shortUuid']}/v2ray-json"

    ctrl_raw = _fetch_sub_on_engine(product, ctrl_sub_url, "v2rayNG/1.9.0")
    pair_xray_raw = _fetch_sub_on_engine(product, xray_sub_url, "v2rayNG/1.9.0")
    pair_mih_raw = _fetch_sub_on_engine(product, mihomo_sub_url, "ClashMeta/1.19.0")

    direct_ctrl_remarks = _subscription_remarks(ctrl_raw)
    require(
        PO_PAIR_CASE_ID,
        any("node-1" in remark and "trojan" in remark.lower() for remark in direct_ctrl_remarks),
        f"Direct control user lost node-1 trojan-grpc host: {direct_ctrl_remarks!r}",
    )
    require(PO_PAIR_CASE_ID, "→" in pair_xray_raw and "→" in pair_mih_raw, "Cascade labels missing '→'")

    # Probe all 5 Cascade transports exiting via Exit data_node_ip + direct Exit without →
    transport_egress = {}
    xray_udp_marker = f"po-xray-hy2-{uuid.uuid4().hex[:8]}"
    for tok in CASCADE_TRANSPORTS:
        res_x = wait_for_probe_ok(
            product,
            engine="xray",
            sub_url=xray_sub_url,
            target_substr=f"→,{tok}",
            send_udp=(tok == "HYSTERIA2"),
            udp_marker=xray_udp_marker if tok == "HYSTERIA2" else "",
        )
        require(PO_PAIR_CASE_ID, res_x.get("ok"), f"Xray transport probe {tok} failed: {res_x!r}")
        require(
            PO_PAIR_CASE_ID,
            res_x["http"].get("source_ip") == str(host.plan.data_node_ip),
            f"Expected Exit IP {host.plan.data_node_ip} for {tok}, got {res_x!r}",
        )
        transport_egress[tok] = res_x["http"].get("source_ip")

    udp_marker = f"po-mih-udp443-{uuid.uuid4().hex[:8]}"
    res_mih_hy2 = wait_for_probe_ok(
        product,
        engine="mihomo",
        sub_url=mihomo_sub_url,
        target_substr="→,HYSTERIA2",
        send_udp=True,
        udp_marker=udp_marker,
    )
    require(PO_PAIR_CASE_ID, res_mih_hy2.get("ok") and res_mih_hy2.get("udp", {}).get("ok"), f"Mihomo HY2 UDP failed: {res_mih_hy2!r}")
    diag = _echo_diagnostics(product)
    xray_udp_hits = [e for e in diag.get("udp_requests") or [] if e.get("payload_text") == xray_udp_marker]
    udp_hits = [e for e in diag.get("udp_requests") or [] if e.get("payload_text") == udp_marker]
    require(
        PO_PAIR_CASE_ID,
        bool(xray_udp_hits) and xray_udp_hits[0].get("source_ip") == str(host.plan.data_node_ip),
        f"Echo UDP/443 did not record Xray Exit IP delivery for marker {xray_udp_marker}: {xray_udp_hits!r}",
    )
    require(
        PO_PAIR_CASE_ID,
        bool(udp_hits) and udp_hits[0].get("source_ip") == str(host.plan.data_node_ip),
        f"Echo UDP/443 did not record Mihomo Exit IP delivery for marker {udp_marker}: {udp_hits!r}",
    )

    # Combined direct + cascade quota triggers LIMITED without Trunk double charge
    trunk_uname = (cas.get("trunk") or {}).get("service_user_name", "")
    trunk_before = _user_record(product, trunk_uname)
    trunk_used_before = int((trunk_before.get("userTraffic") or {}).get("usedTrafficBytes") or trunk_before.get("usedTrafficBytes") or 0)

    res_dir = _probe_engine(
        product,
        engine="xray",
        sub_url=xray_sub_url,
        target_substr="node-1,VLESS-REALITY",
        exclude_substr="→",
        post_bytes=75_000,
    )
    require(PO_PAIR_CASE_ID, res_dir.get("ok"), f"Direct Exit quota leg failed: {res_dir!r}")
    res_cas_q = _probe_engine(
        product,
        engine="xray",
        sub_url=xray_sub_url,
        target_substr="→,VLESS-REALITY",
        post_bytes=75_000,
    )
    require(PO_PAIR_CASE_ID, res_cas_q.get("ok"), f"Cascade quota leg failed: {res_cas_q!r}")

    limited = wait_for_user_limited(product, "cas_pair_u1")
    require(PO_PAIR_CASE_ID, limited.get("status") == "LIMITED", f"cas_pair_u1 did not transition to LIMITED: {limited!r}")
    wait_for_node_sync(product)
    receiver_before_limited = _receiver_ids(product)
    after_limited_dir = _probe_engine(
        product,
        engine="xray",
        sub_url=xray_sub_url,
        target_substr="node-1,VLESS-REALITY",
        exclude_substr="→",
    )
    after_limited_x = _probe_engine(product, engine="xray", sub_url=xray_sub_url, target_substr="→,VLESS-REALITY")
    require(
        PO_PAIR_CASE_ID,
        not after_limited_dir.get("ok") and not after_limited_x.get("ok"),
        f"Fresh connections stayed open after LIMITED: direct={after_limited_dir!r} cascade={after_limited_x!r}",
    )
    require(
        PO_PAIR_CASE_ID,
        _receiver_ids(product) == receiver_before_limited,
        "Blocked LIMITED direct or Cascade attempt reached the receiver",
    )
    ctrl_after_limit = wait_for_probe_ok(
        product, engine="xray", sub_url=ctrl_sub_url, target_substr="VLESS-REALITY", exclude_substr="→",
    )
    ctrl_limit_rid = (ctrl_after_limit.get("http") or {}).get("request_id")
    require(
        PO_PAIR_CASE_ID,
        ctrl_after_limit.get("ok")
        and ctrl_after_limit.get("http", {}).get("source_ip") in {str(host.plan.data_node_ip), str(host.plan.data_second_node_ip)}
        and bool(ctrl_limit_rid)
        and any(e.get("request_id") == ctrl_limit_rid for e in (_echo_diagnostics(product).get("requests") or [])),
        f"Positive direct control failed or was not recorded after LIMITED: {ctrl_after_limit!r}",
    )
    trunk_after = _user_record(product, trunk_uname)
    trunk_used_after = int((trunk_after.get("userTraffic") or {}).get("usedTrafficBytes") or trunk_after.get("usedTrafficBytes") or 0)
    user_used = int((limited.get("userTraffic") or {}).get("usedTrafficBytes") or limited.get("usedTrafficBytes") or 0)
    xray_trunk_delta = max(0, trunk_used_after - trunk_used_before)
    require(PO_PAIR_CASE_ID, user_used >= 150_000,
            f"Panel usage does not reflect combined Xray direct+cascade transfer: {user_used}")
    require(PO_PAIR_CASE_ID, xray_trunk_delta >= 75_000 and user_used >= xray_trunk_delta + 70_000,
            f"Xray Trunk service usage {xray_trunk_delta} is double charged or absent against user usage {user_used}")
    qctrl_after_limit_dir = wait_for_probe_ok(
        product, engine="xray", sub_url=qctrl_xray_url,
        target_substr="node-1,VLESS-REALITY", exclude_substr="→",
    )
    qctrl_after_limit_cas = wait_for_probe_ok(
        product, engine="xray", sub_url=qctrl_xray_url, target_substr="→,VLESS-REALITY",
    )
    for label, sample in (("direct", qctrl_after_limit_dir), ("cascade", qctrl_after_limit_cas)):
        sample_http = sample.get("http") or {}
        require(
            PO_PAIR_CASE_ID,
            sample.get("ok")
            and sample_http.get("source_ip") == str(host.plan.data_node_ip)
            and _receiver_matches(product, str(sample_http.get("request_id") or ""),
                                  str(host.plan.data_node_ip)) == 1,
            f"Second Xray user lost {label} access after LIMIT: {sample!r}",
        )

    # Separate open-QUIC observation over an already-established Hysteria2 connection when quota exhausts
    quic_marker_before = f"quic-before-{uuid.uuid4().hex[:6]}"
    quic_marker_after = f"quic-after-{uuid.uuid4().hex[:6]}"
    open_quic_result = _probe_open_quic(
        product,
        sub_url=quic_mih_url,
        target_substr="→,HYSTERIA2",
        exhaust_bytes=85_000,
        observe_seconds=20.0,
        marker_before=quic_marker_before,
        marker_after=quic_marker_after,
    )
    quic_limited = wait_for_user_limited(product, "cas_quic_open", timeout_s=30)
    require(PO_PAIR_CASE_ID, open_quic_result.get("ok"), f"Open-QUIC observation failed: {open_quic_result!r}")
    require(PO_PAIR_CASE_ID, quic_limited.get("status") == "LIMITED", f"cas_quic_open did not reach LIMITED: {quic_limited!r}")
    diag_quic = _echo_diagnostics(product)
    quic_before_hits = [e for e in diag_quic.get("udp_requests") or [] if e.get("payload_text") == quic_marker_before]
    quic_after_hits = [e for e in diag_quic.get("udp_requests") or [] if e.get("payload_text") == quic_marker_after]
    require(
        PO_PAIR_CASE_ID,
        bool(quic_before_hits) and quic_before_hits[-1].get("source_ip") == str(host.plan.data_node_ip),
        f"Receiver did not record the open-QUIC marker before quota exhaustion: {quic_before_hits!r}",
    )
    if open_quic_result.get("continued_on_open_quic"):
        require(
            PO_PAIR_CASE_ID,
            bool(quic_after_hits) and quic_after_hits[-1].get("source_ip") == str(host.plan.data_node_ip),
            f"Open QUIC reported continued but receiver recorded no post-LIMITED marker: {quic_after_hits!r}",
        )
    else:
        require(
            PO_PAIR_CASE_ID,
            not quic_after_hits,
            f"Open QUIC reported blocked but receiver recorded the post-LIMITED marker: {quic_after_hits!r}",
        )
    receiver_before_quic_fresh = _receiver_ids(product)
    quic_fresh_probe = _probe_engine(product, engine="xray", sub_url=quic_xray_url, target_substr="→,HYSTERIA2")
    quic_fresh_blocked = bool(quic_limited) and not quic_fresh_probe.get("ok")
    require(PO_PAIR_CASE_ID, quic_fresh_blocked, f"Fresh HY2 connection stayed open after LIMITED: {quic_fresh_probe!r}")
    require(
        PO_PAIR_CASE_ID,
        _receiver_ids(product) == receiver_before_quic_fresh,
        "Blocked fresh HY2 connection after LIMITED reached the receiver",
    )
    ctrl_after_quic = wait_for_probe_ok(
        product, engine="xray", sub_url=ctrl_sub_url, target_substr="VLESS-REALITY", exclude_substr="→",
    )
    ctrl_quic_rid = (ctrl_after_quic.get("http") or {}).get("request_id")
    require(
        PO_PAIR_CASE_ID,
        ctrl_after_quic.get("ok")
        and ctrl_after_quic.get("http", {}).get("source_ip") in {str(host.plan.data_node_ip), str(host.plan.data_second_node_ip)}
        and bool(ctrl_quic_rid)
        and any(e.get("request_id") == ctrl_quic_rid for e in (_echo_diagnostics(product).get("requests") or [])),
        f"Positive direct control failed or was not recorded after fresh HY2 block: {ctrl_after_quic!r}",
    )

    # Separate clean-quota Mihomo direct+cascade exhaustion, counters and second user
    mih_trunk_before = _user_record(product, trunk_uname)
    mih_trunk_used_before = int((mih_trunk_before.get("userTraffic") or {}).get("usedTrafficBytes") or mih_trunk_before.get("usedTrafficBytes") or 0)
    mih_dir = _probe_engine(
        product,
        engine="mihomo",
        sub_url=mih_quota_mih_url,
        target_substr="node-1,VLESS-REALITY",
        exclude_substr="→",
        post_bytes=75_000,
    )
    require(PO_PAIR_CASE_ID, mih_dir.get("ok"), f"Mihomo direct quota leg failed: {mih_dir!r}")
    mih_cas = _probe_engine(
        product,
        engine="mihomo",
        sub_url=mih_quota_mih_url,
        target_substr="→,VLESS-REALITY",
        post_bytes=75_000,
    )
    require(PO_PAIR_CASE_ID, mih_cas.get("ok"), f"Mihomo cascade quota leg failed: {mih_cas!r}")
    mih_limited = wait_for_user_limited(product, "cas_mih_u1")
    require(PO_PAIR_CASE_ID, mih_limited.get("status") == "LIMITED",
            f"cas_mih_u1 did not transition to LIMITED: {mih_limited!r}")
    wait_for_node_sync(product)
    receiver_before_mih_limited = _receiver_ids(product)
    after_mih_dir = _probe_engine(
        product, engine="mihomo", sub_url=mih_quota_mih_url,
        target_substr="node-1,VLESS-REALITY", exclude_substr="→",
    )
    after_mih_cas = _probe_engine(
        product, engine="mihomo", sub_url=mih_quota_mih_url,
        target_substr="→,VLESS-REALITY",
    )
    require(
        PO_PAIR_CASE_ID,
        not after_mih_dir.get("ok") and not after_mih_cas.get("ok"),
        f"Fresh Mihomo connections stayed open after LIMITED: direct={after_mih_dir!r} cascade={after_mih_cas!r}",
    )
    require(
        PO_PAIR_CASE_ID,
        _receiver_ids(product) == receiver_before_mih_limited,
        "Blocked Mihomo LIMITED direct or Cascade attempt reached the receiver",
    )
    mih_deadline = time.monotonic() + QUOTA_SYNC_TIMEOUT_SECONDS
    mih_trunk_used_after = mih_trunk_used_before
    while time.monotonic() < mih_deadline:
        mih_trunk_after = _user_record(product, trunk_uname)
        mih_trunk_used_after = int((mih_trunk_after.get("userTraffic") or {}).get("usedTrafficBytes")
                                   or mih_trunk_after.get("usedTrafficBytes") or 0)
        if mih_trunk_used_after > mih_trunk_used_before:
            break
        time.sleep(2.0)
    mih_user_used = int((mih_limited.get("userTraffic") or {}).get("usedTrafficBytes")
                        or mih_limited.get("usedTrafficBytes") or 0)
    mih_trunk_delta = max(0, mih_trunk_used_after - mih_trunk_used_before)
    require(PO_PAIR_CASE_ID, mih_user_used >= 120_000,
            f"Panel usage does not reflect combined Mihomo direct+cascade transfer: {mih_user_used}")
    require(
        PO_PAIR_CASE_ID,
        mih_trunk_delta >= 75_000 and mih_user_used >= mih_trunk_delta + 70_000,
        f"Mihomo Trunk service usage {mih_trunk_delta} is double charged or absent against user usage {mih_user_used}",
    )
    qctrl_direct = wait_for_probe_ok(
        product, engine="xray", sub_url=qctrl_xray_url,
        target_substr="node-1,VLESS-REALITY", exclude_substr="→",
    )
    qctrl_cascade = wait_for_probe_ok(
        product, engine="xray", sub_url=qctrl_xray_url, target_substr="→,VLESS-REALITY",
    )
    for label, sample in (("direct", qctrl_direct), ("cascade", qctrl_cascade)):
        sample_http = sample.get("http") or {}
        require(
            PO_PAIR_CASE_ID,
            sample.get("ok")
            and sample_http.get("source_ip") == str(host.plan.data_node_ip)
            and _receiver_matches(product, str(sample_http.get("request_id") or ""),
                                  str(host.plan.data_node_ip)) == 1,
            f"Second user lost {label} access after Mihomo quota exhaustion: {sample!r}",
        )

    evidence: Dict[str, Any] = {}
    evidence["po_pair_routes"] = route_evidence
    evidence["po_cascade_transports"] = transport_egress
    evidence["po_xray_hy2_udp_source"] = xray_udp_hits[0].get("source_ip")
    evidence["po_mihomo_hy2_udp_source"] = udp_hits[0].get("source_ip")
    evidence["po_control_has_trojan"] = any(
        "node-1" in remark and "trojan" in remark.lower() for remark in direct_ctrl_remarks
    )
    evidence["po_user_limited_observed"] = limited.get("status") == "LIMITED"
    evidence["po_user_used_bytes"] = user_used
    evidence["po_trunk_used_delta_bytes"] = xray_trunk_delta
    evidence["po_xray_second_user_access"] = True
    evidence["po_fresh_both_blocked"] = (not after_limited_dir.get("ok")) and (not after_limited_x.get("ok"))
    evidence["po_open_quic_observation"] = {**open_quic_result, "fresh_blocked_after": quic_fresh_blocked}
    evidence["po_trunk_service_user"] = trunk_uname
    evidence["po_trunk_service_user_excluded"] = True
    evidence["po_client_squad_members"] = client_members
    evidence["po_limited_blocked_receiver_confirmed"] = True
    evidence["po_limited_positive_control_recorded"] = True
    evidence["po_open_quic_receiver_confirmed"] = True
    evidence["po_quic_fresh_blocked_receiver_confirmed"] = True
    evidence["po_mihomo_user_limited_observed"] = mih_limited.get("status") == "LIMITED"
    evidence["po_mihomo_user_used_bytes"] = mih_user_used
    evidence["po_mihomo_trunk_used_delta_bytes"] = mih_trunk_delta
    evidence["po_mihomo_fresh_both_blocked"] = True
    evidence["po_mihomo_limited_receiver_confirmed"] = True
    evidence["po_mihomo_second_user_access"] = True
    return evidence


def case_po_cascade_pair_neg(product: Any) -> Dict[str, Any]:
    """Fail-closed Trunk outage, node removal guard, squad revocation + reapply, and clean remove."""
    host = _host(product)
    rc_rm, out_rm, err_rm = _run_gowave_cli(
        product,
        f"node remove {host.plan.second_node_ip} {topology.NODE2_DOMAIN} {topology.NODE2_REALITY_DOMAIN}",
    )
    require(PO_PAIR_NEG_CASE_ID, rc_rm != 0 and "pair-cas" in (out_rm + err_rm), f"node remove should refuse: {out_rm}\n{err_rm}")

    rc_rb, out_rb, err_rb = _run_gowave_cli(
        product,
        f"node rollback {host.plan.node_ip} {host.node_domain} {host.reality_domain}",
    )
    require(PO_PAIR_NEG_CASE_ID, rc_rb != 0 and "pair-cas" in (out_rb + err_rb), f"node rollback should refuse: {out_rb}\n{err_rb}")

    # Trunk outage fail-closed: stop Exit node service -> verify zero Entry-DIRECT fallback -> restore!
    u_neg = _create_user_with_squads(
        product,
        "cas_neg_u1",
        [str((_panel_state(product).get("cascades") or {})["pair-cas"]["client_squad_uuid"])],
        traffic_limit_bytes=1_000_000,
    )
    require(PO_PAIR_NEG_CASE_ID, _run_gowave_cli(product, "cascade reapply pair-cas --yes")[0] == 0, "cascade reapply failed")
    wait_for_node_sync(product)
    xray_sub_url = f"https://{host.panel_domain}/api/sub/{u_neg['shortUuid']}/v2ray-json"
    cached_raw = _fetch_sub_on_engine(product, xray_sub_url, "v2rayNG/1.9.0")
    ctrl_direct_sub = f"https://{host.panel_domain}/api/sub/{_user_record(product, 'cas_ctrl_direct')['shortUuid']}/v2ray-json"

    baseline_restored = _probe_with_saved_config(
        product, raw=cached_raw, binary="xray", target_substr="→,VLESS-REALITY", timeout_s=60,
    )
    baseline_http = baseline_restored.get("http") or {}
    require(
        PO_PAIR_NEG_CASE_ID,
        baseline_restored.get("ok")
        and baseline_http.get("source_ip") == str(host.plan.data_node_ip)
        and _receiver_matches(product, str(baseline_http.get("request_id") or ""),
                              str(host.plan.data_node_ip)) == 1,
        f"Saved cascade profile did not deliver before outage: {baseline_restored!r}",
    )

    before_reqs = len((_echo_diagnostics(product)).get("requests") or [])
    host.podman.exec(host.node_name, ["systemctl", "stop", "gowave-node.service"], check=True, timeout=60)
    try:
        outage_probe = _probe_engine(product, engine="xray", sub_url=xray_sub_url, target_substr="→,VLESS-REALITY")
        require(PO_PAIR_NEG_CASE_ID, not outage_probe.get("ok"), f"Cascade succeeded during Exit outage: {outage_probe!r}")
        after_reqs = (_echo_diagnostics(product)).get("requests") or []
        entry_leaks = [r for r in after_reqs[before_reqs:] if r.get("source_ip") == str(host.plan.data_second_node_ip)]
        require(PO_PAIR_NEG_CASE_ID, not entry_leaks, f"Outage leaked Entry-DIRECT fallback: {entry_leaks!r}")
    finally:
        host.podman.exec(host.node_name, ["systemctl", "start", "gowave-node.service"], check=True, timeout=60)
        wait_for_node_sync(product)

    restored_delivery = _probe_with_saved_config(
        product, raw=cached_raw, binary="xray", target_substr="→,VLESS-REALITY", timeout_s=60,
    )
    restored_http = restored_delivery.get("http") or {}
    require(
        PO_PAIR_NEG_CASE_ID,
        restored_delivery.get("ok")
        and restored_http.get("source_ip") == str(host.plan.data_node_ip)
        and str(restored_http.get("request_id") or "") != str(baseline_http.get("request_id") or "")
        and _receiver_matches(product, str(restored_http.get("request_id") or ""),
                              str(host.plan.data_node_ip)) == 1,
        f"Restored Exit trunk did not deliver a new saved-profile request: {restored_delivery!r}",
    )

    negative_state = _panel_state(product)
    pair_cas = (negative_state.get("cascades") or {}).get("pair-cas") or {}
    pair_entry_uuid = str((pair_cas.get("entry_node") or {}).get("uuid") or "")
    pair_route_id = int(pair_cas.get("vless_route_id") or 0)
    require(PO_PAIR_NEG_CASE_ID, bool(pair_entry_uuid) and pair_route_id > 0,
            f"pair-cas lacks route identity before removal: {pair_cas!r}")
    neg_user = _user_record(product, "cas_neg_u1")
    neg_limit = int(neg_user.get("trafficLimitBytes") or 0)
    neg_used = int((neg_user.get("userTraffic") or {}).get("usedTrafficBytes")
                   or neg_user.get("usedTrafficBytes") or 0)
    saved_profile_quota_available = (neg_limit > 0 and neg_used < neg_limit
                                     and str(neg_user.get("status") or "") != "LIMITED")
    require(
        PO_PAIR_NEG_CASE_ID,
        saved_profile_quota_available,
        f"Saved-profile user quota is unavailable before revocation: "
        f"limit={neg_limit} used={neg_used} status={neg_user.get('status')!r}",
    )

    # Squad revocation + cascade reapply refuses cached cascade while keeping control direct access
    _set_user_squads(product, str(u_neg.get("uuid") or u_neg.get("id")), [])
    rc_re, out_re, err_re = _run_gowave_cli(product, "cascade reapply pair-cas --yes")
    require(PO_PAIR_NEG_CASE_ID, rc_re == 0, f"cascade reapply failed: {out_re}\n{err_re}")
    wait_for_node_sync(product)
    revoked_user = _user_record(product, "cas_neg_u1")
    require(PO_PAIR_NEG_CASE_ID, _user_squad_ids(revoked_user) == set(),
            f"Panel still lists revoked user squads: {sorted(_user_squad_ids(revoked_user))}")
    fresh_revoked_sub = _fetch_sub_on_engine(product, xray_sub_url, "v2rayNG/1.9.0")
    require(PO_PAIR_NEG_CASE_ID, "→" not in fresh_revoked_sub,
            "Panel still serves Cascade records to the revoked user")
    receiver_before_revoked = _receiver_ids(product)
    cached_probe_proc = host.podman.exec(
        host.engine_client(),
        [
            "python3",
            f"{topology.REPO_IN_CONTAINER}/tools/podman_e2e/cascade_probe.py",
            "xray",
            "--config-file",
            "-",
            "--ca",
            f"{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}",
            "--echo-ip",
            str(host.plan.data_echo_ip),
            "--remarks",
            "→,VLESS-REALITY",
        ],
        input_text=cached_raw,
        check=False,
        timeout=30,
    )
    try:
        try:
            cached_probe_result = json.loads((cached_probe_proc.stdout or "{}").strip().splitlines()[-1])
        except (ValueError, IndexError):
            cached_probe_result = {"ok": True, "stage": "unparsed"}
        require(
            PO_PAIR_NEG_CASE_ID,
            cached_probe_proc.returncode != 0
            and cached_probe_result.get("ok") is False
            and cached_probe_result.get("stage") == "delivery",
            f"Revoked user's cached Cascade was not refused at delivery: {cached_probe_result!r}",
        )
        require(PO_PAIR_NEG_CASE_ID, _receiver_ids(product) == receiver_before_revoked,
                "Revoked user's cached Cascade attempt reached the receiver")
        ctrl_after = wait_for_probe_ok(product, engine="xray", sub_url=ctrl_direct_sub, target_substr="VLESS-REALITY", exclude_substr="→")
        ctrl_rid = (ctrl_after.get("http") or {}).get("request_id")
        require(
            PO_PAIR_NEG_CASE_ID,
            ctrl_after.get("ok")
            and ctrl_after.get("http", {}).get("source_ip") in {str(host.plan.data_node_ip), str(host.plan.data_second_node_ip)}
            and bool(ctrl_rid)
            and any(e.get("request_id") == ctrl_rid for e in (_echo_diagnostics(product).get("requests") or [])),
            f"Direct control user broke or was not recorded after cascade revocation: {ctrl_after!r}",
        )

        # Clean removal leaves retired route blocked and zero leaked active pairs
        trunk_name = str((((_panel_state(product).get("cascades") or {}).get("pair-cas") or {}).get("trunk") or {}).get("service_user_name") or "")
        rc_del, out_del, err_del = _run_gowave_cli(product, "cascade remove pair-cas --yes")
        require(PO_PAIR_NEG_CASE_ID, rc_del == 0, f"cascade remove failed: {out_del}\n{err_del}")
        removed_users, removed_window = _panel_users_bounded(
            product, case_id=PO_PAIR_NEG_CASE_ID)
        removed_names = {str(user.get("username") or "") for user in removed_users}
        trunk_removed = bool(trunk_name) and trunk_name not in removed_names
        require(PO_PAIR_NEG_CASE_ID, trunk_removed,
                f"Trunk service user {trunk_name!r} leaked after last Cascade removal")
        require(
            PO_PAIR_NEG_CASE_ID,
            removed_window.get("complete") is True
            and removed_window.get("returned") == removed_window.get("total"),
            f"User API sample window was not bounded completely: {removed_window!r}",
        )
    finally:
        if "pair-cas" in (_panel_state(product).get("cascades") or {}):
            _run_gowave_cli(product, "cascade remove pair-cas --yes")
    post_state = _panel_state(product)
    require(PO_PAIR_NEG_CASE_ID, "pair-cas" not in (post_state.get("cascades") or {}), "pair-cas remained in state.json")
    post_retired = [int(x) for x in ((post_state.get("cascadeRetiredRoutes") or {}).get(pair_entry_uuid) or [])]
    retired_preserved = pair_route_id in post_retired
    require(
        PO_PAIR_NEG_CASE_ID,
        retired_preserved,
        f"pair-cas route {pair_route_id} is absent from retired routes on {pair_entry_uuid}: {post_retired!r}",
    )

    evidence: Dict[str, Any] = {}
    evidence["po_node_remove_refused"] = True
    evidence["po_node_rollback_refused"] = True
    evidence["po_trunk_outage_fail_closed"] = True
    evidence["po_squad_revoked_reapplied"] = True
    evidence["po_revoked_receiver_confirmed"] = True
    evidence["po_revocation_positive_control_recorded"] = True
    evidence["po_trunk_service_user_removed"] = trunk_removed
    evidence["po_retired_routes_preserved"] = retired_preserved
    evidence["po_saved_profile_available_quota"] = saved_profile_quota_available
    evidence["po_restored_new_delivery_confirmed"] = True
    evidence["po_revocation_delivery_stage_confirmed"] = True
    return evidence


def _install_probe_clients(product: Any, case_id: str) -> Dict[str, str]:
    """Copy the pinned client engines from the client image into the Panel container."""
    host = _host(product)
    engine = host.engine_client()
    panel = host.target_name
    probe_dir = str(live_probe.DEFAULT_CLIENT_DIR)
    host.podman.exec(panel, ["mkdir", "-p", probe_dir], check=True, timeout=30)
    for name in ("xray", "mihomo"):
        host.podman.copy(
            f"{engine}:/usr/local/bin/{name}",
            f"{panel}:{probe_dir}/{name}",
            timeout=180,
        )
    host.podman.exec_bash(
        panel,
        f"chmod 0700 {shlex.quote(probe_dir)} && "
        f"chmod 0755 {shlex.quote(probe_dir)}/xray {shlex.quote(probe_dir)}/mihomo",
        check=True,
        timeout=30,
    )
    proc = host.podman.exec(
        panel,
        ["sha256sum", f"{probe_dir}/xray", f"{probe_dir}/mihomo"],
        check=True,
        timeout=30,
    )
    observed: Dict[str, str] = {}
    for line in (proc.stdout or "").splitlines():
        parts = line.split()
        if len(parts) >= 2:
            observed[Path(parts[1]).name] = parts[0]
    arch = platform.machine().lower()
    pins = live_probe.PINNED_CLIENT_SHA256.get(arch)
    require(
        case_id,
        isinstance(pins, dict) and set(pins) == {"xray", "mihomo"},
        f"no pinned probe client checksums for architecture {arch!r}",
    )
    require(
        case_id,
        observed == {"xray": pins["xray"], "mihomo": pins["mihomo"]},
        f"copied Panel probe clients do not match the pinned checksums: {observed!r}",
    )
    return {"xray": observed["xray"], "mihomo": observed["mihomo"]}


def case_po_cascade_direct_probe(product: Any) -> Dict[str, Any]:
    """Fresh direct-Entry/direct-Exit Cascade must pass the real mandatory probe."""
    host = _host(product)
    for container_key, name, address, data_address, domains, prefix in (
        (
            "node2", "node-2", host.plan.second_node_ip, host.plan.data_second_node_ip,
            [topology.NODE2_DOMAIN, topology.NODE2_REALITY_DOMAIN, topology.NODE2_VISION_DOMAIN],
            "po-cascade-direct-node2-add",
        ),
        (
            "node3", "node-3", host.plan.third_node_ip, host.plan.data_third_node_ip,
            [topology.NODE3_DOMAIN, topology.NODE3_REALITY_DOMAIN, topology.NODE3_VISION_DOMAIN],
            "po-cascade-direct-node3-add",
        ),
    ):
        _ensure_cascade_node(
            product, PO_DIRECT_PROBE_CASE_ID, container_key, name, address, data_address, domains, prefix,
        )

    state = _panel_state(product)
    entry_node = _node_by_uuid_or_name(state, "node-2")
    exit_node = _node_by_uuid_or_name(state, "node-3")
    require(PO_DIRECT_PROBE_CASE_ID, bool(entry_node), "node-2 is absent from state.json")
    require(PO_DIRECT_PROBE_CASE_ID, bool(exit_node), "node-3 is absent from state.json")
    entry_address = str(entry_node.get("address") or "")
    exit_address = str(exit_node.get("address") or "")
    require(
        PO_DIRECT_PROBE_CASE_ID,
        bool(entry_address and exit_address and entry_address != exit_address),
        f"need two distinct node addresses, got {entry_address!r} and {exit_address!r}",
    )
    default_user_id = state.get("defaultUserId")
    require(
        PO_DIRECT_PROBE_CASE_ID,
        type(default_user_id) is int and default_user_id > 0,
        f"state.json has no valid defaultUserId: {default_user_id!r}",
    )
    if "direct-cas" in (state.get("cascades") or {}):
        rc_pre, out_pre, err_pre = _run_gowave_cli(product, "cascade remove direct-cas --yes")
        require(PO_DIRECT_PROBE_CASE_ID, rc_pre == 0, f"stale direct-cas removal failed: {out_pre}\n{err_pre}")
        wait_for_node_sync(product)
        state = _panel_state(product)

    _install_probe_clients(product, PO_DIRECT_PROBE_CASE_ID)
    expected = json.dumps({
        "node-2": str(host.plan.data_second_node_ip),
        "node-3": str(host.plan.data_third_node_ip),
    }, sort_keys=True)
    extra_env = {
        "GOWAVE_PROBE_RECEIVER_HOST": str(host.plan.data_echo_ip),
        "GOWAVE_PROBE_RECEIVER_TCP_PORT": str(topology.ECHO_HTTP_PORT),
        "GOWAVE_PROBE_RECEIVER_UDP_PORT": str(topology.ECHO_UDP_PORT),
        "GOWAVE_PROBE_EXPECTED_EGRESS": expected,
        "GOWAVE_PROBE_PANEL_URL": f"https://{host.panel_domain}",
        "GOWAVE_PROBE_CA_FILE": f"{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}",
    }
    evidence: Dict[str, Any] = {}
    try:
        rc_add, out_add, err_add = _run_gowave_cli(
            product,
            "cascade add --entry node-2 --exit node-3 --id direct-cas "
            "--composition custom --direct-entry --direct-exit "
            f"--default-user-id {default_user_id} --yes",
            extra_env=extra_env,
            timeout=600,
        )
        require(
            PO_DIRECT_PROBE_CASE_ID,
            rc_add == 0,
            f"cascade add with real direct-entry probe failed (rc={rc_add}):\n{out_add[-4000:]}\n{err_add[-4000:]}",
        )
        wait_for_node_sync(product)
        state = _panel_state(product)
        cas = (state.get("cascades") or {}).get("direct-cas") or {}
        require(PO_DIRECT_PROBE_CASE_ID, bool(cas), "direct-cas did not land in state.json")
        refs = cas.get("direct_host_refs") if isinstance(cas.get("direct_host_refs"), dict) else {}
        entry_records = list(refs.get("entry") or [])
        exit_records = list(refs.get("exit") or [])
        managed_records = list(cas.get("managed_host_uuids") or [])
        require(
            PO_DIRECT_PROBE_CASE_ID,
            cas.get("composition") == "custom" and cas.get("direct_entry") is True and cas.get("direct_exit") is True,
            f"unexpected Cascade composition record: {cas.get('composition')!r} "
            f"direct_entry={cas.get('direct_entry')!r} direct_exit={cas.get('direct_exit')!r}",
        )
        require(
            PO_DIRECT_PROBE_CASE_ID,
            len(entry_records) == 6 and len(exit_records) == 6 and len(managed_records) == 5,
            f"unexpected record counts: entry={len(entry_records)} exit={len(exit_records)} "
            f"cascade={len(managed_records)}",
        )
        default_user = _user_record(product, "default-user")
        short_uuid = str(default_user.get("shortUuid") or "")
        require(PO_DIRECT_PROBE_CASE_ID, bool(short_uuid), f"default-user shortUuid unavailable: {default_user!r}")
        raw_subscription = _fetch_sub_on_engine(
            product,
            f"https://{host.panel_domain}/api/sub/{short_uuid}/v2ray-json",
            "v2rayNG/1.9.0",
        )
        subscription = json.loads(raw_subscription)
        require(
            PO_DIRECT_PROBE_CASE_ID,
            isinstance(subscription, list),
            f"default-user subscription is not a list: {type(subscription).__name__}",
        )
        st_hosts, hosts_body = _panel_api(product, "GET", "/api/hosts")
        hosts = hosts_body.get("response") if isinstance(hosts_body, dict) else hosts_body
        require(PO_DIRECT_PROBE_CASE_ID, st_hosts == 200 and isinstance(hosts, list), "Panel hosts read failed")
        remark_by_uuid = {
            str(item.get("uuid") or ""): str(item.get("remark") or "")
            for item in hosts if isinstance(item, dict)
        }
        cascade_uuids = [*entry_records, *exit_records, *managed_records]
        cascade_remarks = [remark_by_uuid.get(str(host_uuid), "") for host_uuid in cascade_uuids]
        require(
            PO_DIRECT_PROBE_CASE_ID,
            len(cascade_uuids) == 17 and all(cascade_remarks) and len(set(cascade_remarks)) == 17,
            f"Cascade references do not resolve to 17 distinct Host remarks: {cascade_remarks!r}",
        )
        served_remarks = [str(item.get("remarks") or "") for item in subscription if isinstance(item, dict)]
        missing = [remark for remark in cascade_remarks if served_remarks.count(remark) != 1]
        require(
            PO_DIRECT_PROBE_CASE_ID,
            not missing,
            f"default-user subscription does not carry each selected record exactly once: {missing!r}",
        )
        evidence["po_direct_clients_sha256_match"] = True
        evidence["po_direct_entry_records"] = len(entry_records)
        evidence["po_direct_exit_records"] = len(exit_records)
        evidence["po_direct_cascade_records"] = len(managed_records)
        evidence["po_direct_selected_records_served"] = len(cascade_remarks)
        evidence["po_direct_subscription_entries"] = len(subscription)
        evidence["po_direct_add_rc"] = rc_add
        return evidence
    finally:
        if "direct-cas" in (_panel_state(product).get("cascades") or {}):
            rc_del, out_del, err_del = _run_gowave_cli(product, "cascade remove direct-cas --yes")
            require(
                PO_DIRECT_PROBE_CASE_ID,
                rc_del == 0,
                f"direct-cas cleanup failed: {out_del}\n{err_del}",
            )
            wait_for_node_sync(product)



def _is_qemu_host(host: Any) -> bool:
    return getattr(host, "qemu_state", None) is not None


def _wait_qemu_tcp(host: Any, address: str, port: int, case_id: str, timeout: int = 60) -> None:
    script = (
        "python3 - <<'PY'\n"
        "import socket, time\n"
        f"address, port, end = {address!r}, {port}, time.monotonic() + {timeout}\n"
        "while time.monotonic() < end:\n"
        "    try:\n"
        "        sock = socket.create_connection((address, port), 2); sock.close()\n"
        "        print('open'); break\n"
        "    except OSError:\n"
        "        time.sleep(1)\n"
        "else:\n"
        "    raise SystemExit(1)\n"
        "PY"
    )
    result = host.operator.run(script, timeout=timeout + 15)
    require(case_id, result.returncode == 0,
            f"TCP {address}:{port} was not reachable from Panel within {timeout}s")


def _prepare_auto_wizard_node(
    host: Any,
    container: str,
    address: str,
    data_address: str,
    domains: Sequence[str],
    password: str,
    *,
    case_id: str = PO_AUTO_CASE_ID,
) -> None:
    """Prepare a password-SSH node on both subnets for wizard onboarding."""
    podman = host.podman
    if not _is_qemu_host(host):
        if container in host.started:
            host.started = [name for name in host.started if name != container]
        podman.remove(container)
        host.start_cascade_node(container, address, data_address, domains)
    podman.exec(container, ["bash", "-c", "chpasswd"], input_text=f"root:{password}\n", check=True, timeout=30)
    podman.exec_bash(
        container,
        "set -Eeuo pipefail\n"
        "mkdir -p /etc/ssh/sshd_config.d\n"
        "printf 'PermitRootLogin yes\\nPasswordAuthentication yes\\n' "
        "> /etc/ssh/sshd_config.d/00-testbed-password.conf\n"
        "rm -f /etc/ssh/sshd_config.d/99-testbed-password.conf\n"
        "sshd -t\n"
        "systemctl restart ssh",
        check=True,
        timeout=60,
    )
    if _is_qemu_host(host):
        _wait_qemu_tcp(host, address, 22, case_id, timeout=60)
    else:
        podman.wait_tcp(container, "127.0.0.1", 22, timeout_seconds=60)
    podman.exec_bash(
        container,
        f"grep -q ' echo.testbed.internal' /etc/hosts || "
        f"printf '%s echo.testbed.internal\\n' {shlex.quote(str(host.plan.data_echo_ip))} >> /etc/hosts",
        check=True,
        timeout=30,
    )
    ca_content = (host._ca_dir / topology.ACME_CA_BUNDLE_NAME).read_text(encoding="utf-8")
    podman.exec(
        container,
        ["bash", "-c", f"mkdir -p {topology.CA_MOUNT} && cat > {topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}"],
        input_text=ca_content,
        check=True,
        timeout=30,
    )


def _ssh_host_fingerprint(podman: Any, container: str) -> str:
    return podman.exec(
        container,
        ["ssh-keygen", "-lf", "/etc/ssh/ssh_host_ed25519_key.pub", "-E", "sha256"],
        check=True, timeout=30,
    ).stdout.split()[1]


AUTO_COUNTRY_PROMPT = (
    r"(?:Enter the two-letter code of its exit country|"
    r"Press Enter to confirm, or type a two-letter country code): "
)


def _auto_runtime_env(host: Any, *, draft: bool = False) -> Dict[str, str]:
    """Environment overrides for the automatic probe on the lab echo fixture.

    The target was created with ``install_environment()``; the automatic
    Cascade probe uses only the lab echo endpoint and fixture CA bundle, with
    no ``GOWAVE_PROBE_*`` overrides and no pre-staged client binaries.
    """
    env = {
        "PAGER": "cat",
        "PYTHONDONTWRITEBYTECODE": "1",
        "GOWAVE_REACHABILITY": "never",
        "GOWAVE_COUNTRY_LOOKUP_URL": f"http://{host.plan.echo_ip}:1/country",
        "GOWAVE_IP_ECHO_URLS": f"https://{topology.ECHO_HOST}:{topology.ECHO_HTTPS_PORT}/",
        "GOWAVE_UDP_PROBE_ENDPOINTS": f"{topology.ECHO_HOST}:{topology.ECHO_UDP_PORT}",
        "GOWAVE_TLS_CA_FILE": f"{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}",
    }
    if draft:
        env["GOWAVE_DRAFT_PATH"] = "/root/.po-auto-wizard-draft.json"
    return env


def _auto_terminal_argv(
    host: Any, entrypoint: str, arguments: Sequence[str], *, draft: bool = False,
) -> List[str]:
    environment = dict(host.install_environment())
    environment.update(_auto_runtime_env(host, draft=draft))
    if getattr(host, "operator", None) is not None:
        command = shlex.join([
            "env", *(f"{key}={value}" for key, value in sorted(environment.items())),
            "bash", entrypoint, *arguments,
        ])
        return [*host.operator.command(terminal=True), command]
    argv = [host.podman.binary, "exec", "-it"]
    for key, value in sorted(environment.items()):
        argv += ["--env", f"{key}={value}"]
    argv += [host.target_name, "bash", entrypoint, *arguments]
    return host.podman.container_argv(argv)


def _drive_auto_terminal(
    host: Any,
    case_id: str,
    argv: Sequence[str],
    prompts: Sequence[terminal_driver.Prompt],
    *,
    evidence_name: str,
    completion: str,
    driver_timeout: float,
    finish_timeout: float,
    forbidden_markers: Sequence[str] = (),
) -> str:
    steps: List[str] = []
    relaxed = {
        "node1-fingerprint", "node1-password", "node1-country", "node1-name",
        "node2-fingerprint", "node2-password", "node2-country", "node2-name",
        "menu-return", "menu-exit", "menu-pause", "menu-squad",
    }
    with terminal_driver.TerminalDriver(argv, timeout=driver_timeout) as terminal:
        for prompt in prompts:
            try:
                terminal.expect(
                    prompt.pattern,
                    timeout_seconds=prompt.timeout_seconds,
                    name=prompt.name,
                    detect_unexpected=prompt.name not in relaxed,
                )
                terminal.send(prompt.answer, secret=prompt.secret)
            except terminal_driver.TerminalDriverError as error:
                host.context.evidence_text(f"{evidence_name}-failure.txt", terminal.transcript())
                raise AssertionError(
                    f"{case_id}: terminal dialog did not complete prompt {prompt.name}: {error}"
                ) from None
            steps.append(prompt.name)
        try:
            code = terminal.finish(timeout_seconds=finish_timeout)
        except terminal_driver.TerminalDriverError:
            host.context.evidence_text(f"{evidence_name}-exit.txt", terminal.transcript())
            raise AssertionError(
                f"{case_id}: terminal command did not exit after prompt "
                f"{steps[-1] if steps else 'start'}"
            ) from None
        transcript = terminal.transcript()
    require(case_id, code == 0, f"interactive command exited {code}; tail:\n{transcript[-2000:]}")
    require(case_id, completion in transcript, f"terminal output lacks {completion!r}")
    for marker in forbidden_markers:
        require(case_id, marker not in transcript, f"terminal output contains failure marker {marker!r}")
    return transcript


def _auto_wizard_prompts(
    host: Any,
    node2_fingerprint: str,
    node2_password: str,
    node3_fingerprint: str,
    node3_password: str,
    *, shared: bool = False,
) -> List[terminal_driver.Prompt]:
    p = terminal_driver.Prompt
    prompts = [
        p("language", r"Select language / Выберите язык \[en/ru\]: ", "en"),
        p("deployment", r"Select deployment scheme[^\n]*\n(?:[^\n]*\n)+?> ", "2"),
        p("panel", r"Panel domain \([^\n]*\): ", host.panel_domain),
        p("cover-sni", r"REALITY domain \(SNI;[^\n]*\): ", host.reality_domain),
        p("email", r"Email for Let's Encrypt notices \(not the Panel login\): ", host.admin_email),
        p("remote-count", r"How many remote nodes should be onboarded\? ", "2"),
        p("node1-domain", r"Node 1 primary domain \([^\n]*\): ", topology.NODE2_DOMAIN),
        p("node1-reality", r"Node 1 REALITY domain \(the REALITY SNI\): ", topology.NODE2_REALITY_DOMAIN),
        p("node1-protocol-pack", r"Select protocol pack[\s\S]*?Your choice \[[1-4]\]: ",
          "4" if shared else "3"),
    ]
    if shared:
        prompts.append(p("node1-vision-domain", r"Vision domain \(empty — skip\): ",
                         topology.NODE2_VISION_DOMAIN))
    prompts.extend([
        p("node1-routing", r"Choose 1-4 or preset \[current: off\]: ", "off"),
        p("node2-domain", r"Node 2 primary domain \([^\n]*\): ", topology.NODE3_DOMAIN),
        p("node2-reality", r"Node 2 REALITY domain \(the REALITY SNI\): ", topology.NODE3_REALITY_DOMAIN),
        p("node2-protocol-pack", r"Select protocol pack[\s\S]*?Your choice \[[1-4]\]: ",
          "4" if shared else "3"),
    ])
    if shared:
        prompts.append(p("node2-vision-domain", r"Vision domain \(empty — skip\): ",
                         topology.NODE3_VISION_DOMAIN))
    prompts.extend([
        p("node2-routing", r"Choose 1-4 or preset \[current: off\]: ", "off"),
        p("shared-domain", r"Do all servers share one registered domain\? \[y/N\]: ", "n"),
        p("client-routing", r"Choose 1-3 \[1\]: ", "1"),
        p("cascade-enable", r"Configure Cascade routing between nodes now\? \[y/N\]: ", "y"),
        p("cascade-entry", r"Select Entry node \[1-2\] \(0 to finish\): ", "1"),
        p("cascade-exit", r"Select Exit node for [^\n]* \[1-1\]: ", "1"),
        p("cascade-composition", r"Cascade subscription composition for [^\n]*\[1\]: ", ""),
        p("cascade-access", r"Enable shared access\? \[y/N\]: ", "n"),
        p("apply", r"Choose an action: ", "1"),
        p("node1-fingerprint",
          r"Type the confirmed fingerprint in full \(Ctrl\+C to cancel\): ", node2_fingerprint,
          timeout_seconds=600),
        p("node1-password", r"SSH password for [^\n]*: ", node2_password, secret=True),
        p("node1-country", AUTO_COUNTRY_PROMPT, "DE", timeout_seconds=180),
        p("node1-name", r"Node name in the Panel and subscriptions \([^\n]*\): ", "node-two"),
        p("node2-fingerprint",
          r"Type the confirmed fingerprint in full \(Ctrl\+C to cancel\): ", node3_fingerprint,
          timeout_seconds=600),
        p("node2-password", r"SSH password for [^\n]*: ", node3_password, secret=True),
        p("node2-country", AUTO_COUNTRY_PROMPT, "NL", timeout_seconds=180),
        p("node2-name", r"Node name in the Panel and subscriptions \([^\n]*\): ", "node-three"),
    ])
    if shared:
        pos = next(i for i, step in enumerate(prompts) if step.name == "cascade-composition")
        prompts[pos:pos + 2] = [
            p("cascade-composition", prompts[pos].pattern, "3"),
            p("direct-entry", r"Grant direct Entry access in this Cascade's squad\? \[y/N\]: ", "y"),
            p("direct-exit", r"Grant direct Exit access in this Cascade's squad\? \[Y/n\]: ", "y"),
            p("cascade-access", prompts[pos + 1].pattern, "y"),
        ]
    return prompts


def _auto_menu_prompts(entry_selector: str, exit_selector: str) -> List[terminal_driver.Prompt]:
    p = terminal_driver.Prompt
    return [
        p("language", r"Select language / Выберите язык \[en/ru\]: ", "en"),
        p("menu", r"Select option \[0-9/i/r/d/c/n/x\]: ", "c"),
        p("cascade-action", r"Action \(status\|add\|remove\|reapply\): ", "add"),
        p("cascade-entry", r"Entry node UUID or unique name: ", entry_selector),
        p("cascade-exit", r"Exit node UUID or unique name: ", exit_selector),
        p("cascade-id", r"Cascade ID \(optional on add/reapply, required on remove\): ", "menu-cas"),
        p("cascade-composition", r"Cascade subscription composition for [^\n]*\[1\]: ", ""),
        p("cascade-access", r"Enable shared access\? \[y/N\]: ", "n"),
        p("recipient", r"Grant this Cascade access to default-user\? \[Y/n\]: ", ""),
        p("menu-return", r"Press Enter to return to the menu: ", "", timeout_seconds=900),
        p("menu-exit", r"Select option \[0-9/i/r/d/c/n/x\]: ", "0"),
    ]


def _auto_menu_squad_prompts(
    entry_selector: str,
    exit_selector: str,
    cascade_id: str,
    squad_choice: int,
    squad_count: int,
) -> List[terminal_driver.Prompt]:
    p = terminal_driver.Prompt
    return [
        p("language", r"Select language / Выберите язык \[en/ru\]: ", "en"),
        p("menu", r"Select option \[0-9/i/r/d/c/n/x\]: ", "c"),
        p("cascade-action", r"Action \(status\|add\|remove\|reapply\): ", "add"),
        p("cascade-entry", r"Entry node UUID or unique name: ", entry_selector),
        p("cascade-exit", r"Exit node UUID or unique name: ", exit_selector),
        p("cascade-id", r"Cascade ID \(optional on add/reapply, required on remove\): ", cascade_id),
        p("cascade-composition", r"Cascade subscription composition for [^\n]*\[1\]: ", ""),
        p("cascade-access", r"Enable shared access\? \[y/N\]: ", "n"),
        p("recipient", r"Grant this Cascade access to default-user\? \[Y/n\]: ", "n"),
        p("menu-squad", rf"Select a client internal squad \[1-{squad_count}\] \(0 to cancel\): ", str(squad_choice)),
        p("menu-return", r"Press Enter to return to the menu: ", "", timeout_seconds=900),
        p("menu-exit", r"Select option \[0-9/i/r/d/c/n/x\]: ", "0"),
    ]


def _auto_menu_failure_prompts(
    entry_selector: str,
    exit_selector: str,
    cascade_id: str,
) -> List[terminal_driver.Prompt]:
    p = terminal_driver.Prompt
    return [
        p("language", r"Select language / Выберите язык \[en/ru\]: ", "en"),
        p("menu", r"Select option \[0-9/i/r/d/c/n/x\]: ", "c"),
        p("cascade-action", r"Action \(status\|add\|remove\|reapply\): ", "add"),
        p("cascade-entry", r"Entry node UUID or unique name: ", entry_selector),
        p("cascade-exit", r"Exit node UUID or unique name: ", exit_selector),
        p("cascade-id", r"Cascade ID \(optional on add/reapply, required on remove\): ", cascade_id),
        p("cascade-composition", r"Cascade subscription composition for [^\n]*\[1\]: ", ""),
        p("cascade-access", r"Enable shared access\? \[y/N\]: ", "n"),
        p("menu-pause", r"Press Enter to return to the menu: ", ""),
        p("menu-exit", r"Select option \[0-9/i/r/d/c/n/x\]: ", "0"),
    ]


def _subscription_remarks_for_cascade(product: Any, case_id: str, cascade_id: str) -> tuple[list[str], list[str]]:
    host = _host(product)
    state = _panel_state(product)
    cas = (state.get("cascades") or {}).get(cascade_id) or {}
    require(case_id, bool(cas), f"Cascade {cascade_id!r} is absent from state.json")
    refs = cas.get("direct_host_refs") if isinstance(cas.get("direct_host_refs"), dict) else {}
    entry_refs = [str(u) for u in (refs.get("entry") or []) if u]
    exit_refs = [str(u) for u in (refs.get("exit") or []) if u]
    if str(cas.get("composition") or "") == "cascade+direct-exit":
        require(
            case_id,
            bool(exit_refs) and not entry_refs,
            f"Cascade {cascade_id!r} is cascade+direct-exit and must carry only a direct exit reference: {refs!r}",
        )
    else:
        require(
            case_id,
            bool(entry_refs) or bool(exit_refs),
            f"Cascade {cascade_id!r} has no direct host references: {refs!r}",
        )
    expected_uuids = [
        *[str(u) for u in (cas.get("managed_host_uuids") or []) if u],
        *entry_refs,
        *exit_refs,
    ]
    st_hosts, hosts_body = _panel_api(product, "GET", "/api/hosts")
    hosts = hosts_body.get("response") if isinstance(hosts_body, dict) else hosts_body
    require(case_id, st_hosts == 200 and isinstance(hosts, list), "Panel hosts read failed")
    remark_by_uuid = {
        str(item.get("uuid") or ""): str(item.get("remark") or "")
        for item in hosts if isinstance(item, dict)
    }
    expected = sorted(remark_by_uuid.get(uid, "") for uid in expected_uuids)
    require(case_id, bool(expected) and all(expected) and len(expected) == len(set(expected)),
            f"Cascade {cascade_id!r} expected records are empty or do not resolve uniquely: {expected!r}")
    default_user = _user_record(product, "default-user")
    short_uuid = str(default_user.get("shortUuid") or "")
    require(case_id, bool(short_uuid), f"default-user shortUuid unavailable: {default_user!r}")
    sub_url = f"https://{host.panel_domain}/api/sub/{short_uuid}/v2ray-json"
    raw_subscription = _fetch_sub_on_engine(product, sub_url, "v2rayNG/1.9.0")
    subscription = json.loads(raw_subscription)
    require(case_id, isinstance(subscription, list), "default-user subscription is not a list")
    served = sorted(str(item.get("remarks") or "") for item in subscription if isinstance(item, dict))
    require(
        case_id,
        served == expected,
        f"default-user subscription records differ from the selected set: served={served!r} expected={expected!r}",
    )
    return expected, sub_url


def _cascade_profile_remark(product: Any, case_id: str, cascade_id: str,
                            token: str = "VLESS-REALITY") -> str:
    state = _panel_state(product)
    cas = (state.get("cascades") or {}).get(cascade_id) or {}
    require(case_id, bool(cas), f"Cascade {cascade_id!r} is absent from state.json")
    uuids = [str(item) for item in (cas.get("managed_host_uuids") or []) if item]
    require(case_id, bool(uuids), f"Cascade {cascade_id!r} has no managed hosts in state.json")
    status, hosts_body = _panel_api(product, "GET", "/api/hosts")
    hosts = hosts_body.get("response") if isinstance(hosts_body, dict) else hosts_body
    require(case_id, status == 200 and isinstance(hosts, list),
            f"Panel hosts read failed for {cascade_id}: {status}")
    remark_by_uuid = {
        str(item.get("uuid") or ""): str(item.get("remark") or "")
        for item in hosts if isinstance(item, dict)
    }
    remarks = [remark_by_uuid.get(host_uuid, "") for host_uuid in uuids]
    matches = [remark for remark in remarks if remark and token in remark]
    require(case_id, len(matches) == 1,
            f"Cascade {cascade_id!r} lacks one {token} managed record: {remarks!r}")
    return matches[0]


def case_po_cascade_shared(
    product: Any, *, fresh_host: bool = False, entrypoint: Optional[str] = None,
) -> Dict[str, Any]:
    """Fresh shared Entry, two Exits, browser-only grants, user lifecycle and retired routes."""
    from . import cascade_shared

    if fresh_host:
        require(PO_SHARED_CASE_ID, bool(entrypoint), "shared cascade needs delivered entrypoint")
        observed = cascade_shared.verify_shared_entry(product, entrypoint)
    else:
        from . import fresh_install
        isolated, _, host, isolated_product, delivery = fresh_install._panel_only_stand(
            product.context, product.distribution, product.panel_version, "shared-cascade",
        )
        try:
            observed = cascade_shared.verify_shared_entry(isolated_product, delivery["entrypoint"])
        finally:
            require(PO_SHARED_CASE_ID, not isolated.run_cleanup(), "shared Cascade stand cleanup failed")
    return {
        "po_shared_transfers": observed["transfers"],
        "po_shared_ui_grants": observed["ui_grants"],
        "po_shared_lifecycle": observed["lifecycle"],
        "po_shared_route_isolation": observed["isolation"],
    }


def case_po_cascade_auto(
    product: Any, *, fresh_host: bool = False, entrypoint: Optional[str] = None,
) -> Dict[str, Any]:
    """Fresh wizard plan with a Cascade and interactive menu add in automatic probe mode."""
    host = _host(product)
    case_id = PO_AUTO_CASE_ID
    podman = host.podman
    panel = host.target_name
    wizard_entrypoint = entrypoint or f"{topology.REPO_IN_CONTAINER}/gowave-auto.sh"
    node2_password = "PoAutoNodeTwo-2026"
    node3_password = "PoAutoNodeThree-2026"
    node2 = host.context.resource_name("node2")
    node3 = host.context.resource_name("node3")
    original_hosts = podman.exec(panel, ["cat", "/etc/hosts"], check=True, timeout=30).stdout
    hosts_restored = False
    evidence: Dict[str, Any] = {}
    try:
        if not fresh_host:
            cleanup = podman.exec_bash(
                panel,
                f"printf 'YES\\n' | bash {topology.REPO_IN_CONTAINER}/gowave-cleanup.sh",
                check=False,
                timeout=900,
            )
            require(case_id, cleanup.returncode == 0, f"Panel cleanup failed: {cleanup.stderr[-1500:]}")
            podman.exec_bash(
                panel,
                "rm -rf /opt/gowave-auto-nginx-probe /usr/local/bin/rw-core /root/.ssh/po-auto-node.pass /root/.po-auto-wizard-draft.json /etc/letsencrypt/renewal-hooks/deploy/gowave-nginx.sh",
                check=True,
                timeout=60,
            )
        absent = podman.exec_bash(panel, "test ! -e /opt/gowave-auto-nginx-probe && echo ABSENT", check=False, timeout=30)
        require(case_id, "ABSENT" in (absent.stdout or ""), "probe binary directory existed before fresh install")
        podman.exec_bash(
            panel,
            f"grep -q ' echo.testbed.internal' /etc/hosts || "
            f"printf '%s echo.testbed.internal\\n' {shlex.quote(str(host.plan.data_echo_ip))} >> /etc/hosts",
            check=True,
            timeout=30,
        )
        engine = host.engine_client()
        podman.copy(f"{engine}:/usr/local/bin/xray", f"{panel}:/usr/local/bin/rw-core", timeout=180)
        podman.exec(panel, ["chmod", "0755", "/usr/local/bin/rw-core"], check=True, timeout=30)
        arch = {"amd64": "x86_64", "x86_64": "x86_64", "arm64": "aarch64", "aarch64": "aarch64"}.get(
            platform.machine().lower(), platform.machine().lower()
        )
        pins = live_probe.PINNED_CLIENT_SHA256[arch]
        local_sha = podman.exec(panel, ["sha256sum", "/usr/local/bin/rw-core"], check=True, timeout=30).stdout.split()[0]
        require(case_id, local_sha == pins["xray"], "testbed local core does not match the pinned Xray checksum")

        _prepare_auto_wizard_node(host, node2, host.plan.second_node_ip, host.plan.data_second_node_ip,
                                  [topology.NODE2_DOMAIN, topology.NODE2_REALITY_DOMAIN, topology.NODE2_VISION_DOMAIN],
                                  node2_password)
        _prepare_auto_wizard_node(host, node3, host.plan.third_node_ip, host.plan.data_third_node_ip,
                                  [topology.NODE3_DOMAIN, topology.NODE3_REALITY_DOMAIN, topology.NODE3_VISION_DOMAIN],
                                  node3_password)
        node2_fingerprint = _ssh_host_fingerprint(podman, node2)
        node3_fingerprint = _ssh_host_fingerprint(podman, node3)
        require(case_id, node2_fingerprint != node3_fingerprint,
                "two fresh nodes share one SSH host fingerprint; the wizard would not prove distinct hosts")
        # The nodes are recreated under the addresses earlier cases already used.
        # A stale neighbour entry for the old container makes the first scan from
        # the Panel fail; a successful TCP attempt proves the path is usable and
        # refreshes it before the wizard scans either host.
        if _is_qemu_host(host):
            _wait_qemu_tcp(host, str(host.plan.second_node_ip), 22, case_id, timeout=60)
            _wait_qemu_tcp(host, str(host.plan.third_node_ip), 22, case_id, timeout=60)
        else:
            podman.wait_tcp(panel, str(host.plan.second_node_ip), 22, timeout_seconds=60)
            podman.wait_tcp(panel, str(host.plan.third_node_ip), 22, timeout_seconds=60)
        stun_before = len(_stun_events(product, host.plan.data_third_node_ip))

        install_transcript = _drive_auto_terminal(
            host,
            case_id,
            _auto_terminal_argv(host, wizard_entrypoint, ["install"], draft=True),
            _auto_wizard_prompts(
                host, node2_fingerprint, node2_password, node3_fingerprint, node3_password,
            ),
            evidence_name="po-cascade-auto-install",
            completion="GoWave Auto NGINX Installation Complete",
            driver_timeout=1000.0,
            finish_timeout=900.0,
            forbidden_markers=("failed to fetch a security report",),
        )
        require(
            case_id,
            "cascade reapply" in install_transcript,
            "fresh planned-Cascade summary did not remind the operator about cascade reapply",
        )
        wait_for_node_sync(product)
        aggregate = podman.exec_bash(
            panel,
            "python3 - <<'PY'\n"
            "import json\n"
            "doc = json.load(open('/var/lib/gowave-auto-nginx/security-report-aggregate.json', encoding='utf-8'))\n"
            "print(json.dumps({'readiness': doc.get('readiness'), 'nodes': {k: v.get('status') for k, v in (doc.get('nodes') or {}).items()}}))\n"
            "PY",
            check=False,
            timeout=30,
        )
        require(
            case_id,
            aggregate.returncode == 0
            and json.loads(aggregate.stdout or "{}").get("nodes") == {
                topology.NODE2_DOMAIN: "ok",
                topology.NODE3_DOMAIN: "ok",
            }
            and json.loads(aggregate.stdout or "{}").get("readiness") != "failed"
            and "failed to fetch a security report" not in install_transcript,
            f"wizard install did not aggregate fresh Node security reports: {aggregate.stdout!r} {aggregate.stderr!r}",
        )
        state = _panel_state(product)
        nodes = {str(node.get("name") or ""): node for node in (state.get("nodes") or []) if isinstance(node, dict)}
        node2_rec = next((n for n in nodes.values() if str(n.get("address") or "") == str(host.plan.second_node_ip)), {})
        node3_rec = next((n for n in nodes.values() if str(n.get("address") or "") == str(host.plan.third_node_ip)), {})
        require(case_id, bool(node2_rec) and bool(node3_rec),
                f"fresh wizard install did not register both planned nodes: {state.get('nodes')!r}")
        require(case_id, node2_rec.get("egressIp") == str(host.plan.data_second_node_ip),
                f"node-2 egressIp not recorded from remote payload: {node2_rec!r}")
        require(case_id, node3_rec.get("egressIp") == str(host.plan.data_third_node_ip),
                f"node-3 egressIp not recorded from remote payload: {node3_rec!r}")
        cascades = state.get("cascades") or {}
        require(case_id, len(cascades) == 1, f"fresh wizard plan did not apply one Cascade: {cascades!r}")
        planned_id = next(iter(cascades))
        planned = cascades[planned_id]
        require(case_id, planned.get("composition") == "cascade+direct-exit",
                f"planned Cascade composition is not the default: {planned.get('composition')!r}")
        staged = podman.exec_bash(
            panel,
            "test -x /opt/gowave-auto-nginx-probe/xray && "
            "test ! -e /opt/gowave-auto-nginx-probe/mihomo && "
            "sha256sum /opt/gowave-auto-nginx-probe/xray",
            check=False,
            timeout=30,
        )
        require(case_id, staged.returncode == 0 and (staged.stdout or "").split()[0] == pins["xray"],
                f"automatic staging did not place the pinned Xray without Mihomo: {staged.stdout!r} {staged.stderr!r}")
        planned_expected, planned_sub_url = _subscription_remarks_for_cascade(product, case_id, planned_id)
        planned_vless = wait_for_probe_ok(
            product, engine="xray", sub_url=planned_sub_url, target_substr="→,VLESS-REALITY",
        )
        require(case_id, planned_vless.get("ok") and planned_vless.get("http", {}).get("source_ip") == str(host.plan.data_third_node_ip),
                f"planned Cascade VLESS traffic did not leave from node-3: {planned_vless!r}")
        planned_hy2 = wait_for_probe_ok(
            product, engine="xray", sub_url=planned_sub_url, target_substr="→,HYSTERIA2", send_udp=True,
        )
        require(case_id, planned_hy2.get("ok") and (planned_hy2.get("udp") or {}).get("source_ip") == str(host.plan.data_third_node_ip),
                f"planned Cascade HY2 UDP traffic did not leave from node-3: {planned_hy2!r}")
        planned_stun = len(_stun_events(product, host.plan.data_third_node_ip))
        require(case_id, planned_stun > stun_before,
                f"automatic STUN check added no event from node-3 data IP ({stun_before} -> {planned_stun})")

        rc_del, out_del, err_del = _run_gowave_cli(product, f"cascade remove {planned_id} --yes")
        require(case_id, rc_del == 0, f"planned Cascade removal failed: {out_del}\n{err_del}")
        wait_for_node_sync(product)
        podman.exec_bash(panel, "rm -rf /opt/gowave-auto-nginx-probe", check=True, timeout=60)
        absent_again = podman.exec_bash(panel, "test ! -e /opt/gowave-auto-nginx-probe && echo ABSENT", check=False, timeout=30)
        require(case_id, "ABSENT" in (absent_again.stdout or ""), "probe binary directory was not absent before menu add")
        stun_before_menu = len(_stun_events(product, host.plan.data_third_node_ip))
        menu_transcript = _drive_auto_terminal(
            host,
            case_id,
            _auto_terminal_argv(host, wizard_entrypoint, []),
            _auto_menu_prompts(str(node2_rec.get("uuid")), str(node3_rec.get("uuid"))),
            evidence_name="po-cascade-auto-menu",
            completion="Applying Cascade",
            driver_timeout=600.0,
            finish_timeout=60.0,
            forbidden_markers=("The action exited with status",),
        )
        require(
            case_id,
            "default-user" in menu_transcript and "Grant this Cascade access to default-user?" in menu_transcript,
            f"menu did not show the default-user recipient grant: {menu_transcript[-1500:]}",
        )
        require(
            case_id,
            "cascade reapply" in menu_transcript,
            "interactive Cascade menu did not remind the operator about cascade reapply",
        )
        wait_for_node_sync(product)
        menu_state = _panel_state(product)
        menu_cas = (menu_state.get("cascades") or {}).get("menu-cas") or {}
        require(case_id, bool(menu_cas), f"menu cascade add did not land menu-cas: {menu_state.get('cascades')!r}")
        require(case_id, menu_cas.get("composition") == "cascade+direct-exit",
                f"menu Cascade composition is not the default: {menu_cas.get('composition')!r}")
        menu_refs = menu_cas.get("direct_host_refs") if isinstance(menu_cas.get("direct_host_refs"), dict) else {}
        require(
            case_id,
            bool(menu_refs.get("exit")) and not menu_refs.get("entry"),
            f"menu Cascade cascade+direct-exit must carry only a direct exit reference: {menu_refs!r}",
        )
        staged_menu = podman.exec_bash(
            panel,
            "test -x /opt/gowave-auto-nginx-probe/xray && "
            "test ! -e /opt/gowave-auto-nginx-probe/mihomo && "
            "sha256sum /opt/gowave-auto-nginx-probe/xray",
            check=False,
            timeout=30,
        )
        require(case_id, staged_menu.returncode == 0 and (staged_menu.stdout or "").split()[0] == pins["xray"],
                f"menu add did not auto-stage the pinned Xray without Mihomo: {staged_menu.stdout!r}")
        menu_expected, menu_sub_url = _subscription_remarks_for_cascade(product, case_id, "menu-cas")
        menu_vless = wait_for_probe_ok(
            product, engine="xray", sub_url=menu_sub_url, target_substr="→,VLESS-REALITY",
        )
        require(case_id, menu_vless.get("ok") and menu_vless.get("http", {}).get("source_ip") == str(host.plan.data_third_node_ip),
                f"menu Cascade VLESS traffic did not leave from node-3: {menu_vless!r}")
        menu_hy2 = wait_for_probe_ok(
            product, engine="xray", sub_url=menu_sub_url, target_substr="→,HYSTERIA2", send_udp=True,
        )
        require(case_id, menu_hy2.get("ok") and (menu_hy2.get("udp") or {}).get("source_ip") == str(host.plan.data_third_node_ip),
                f"menu Cascade HY2 UDP traffic did not leave from node-3: {menu_hy2!r}")
        menu_stun = len(_stun_events(product, host.plan.data_third_node_ip))
        require(case_id, menu_stun > stun_before_menu,
                f"menu automatic STUN check added no event from node-3 data IP ({stun_before_menu} -> {menu_stun})")

        # A node outside the active Cascade gets its own Direct group and keeps
        # default-user access through it. It is a fresh host, because the shared
        # node container already carries the Node installed by earlier cases.
        node_one_name = "node-one"
        if fresh_host:
            node4_address = str(host.plan.node_ip)
            node4_domain = host.node_domain
            node4_reality_domain = host.node_reality_domain
            host.pin_node_trust()
        else:
            node4_network = ipaddress.ip_network(str(host.plan.subnet), strict=False)
            node4_data_network = ipaddress.ip_network(str(host.plan.data_subnet), strict=False)
            node4_address = str(node4_network.network_address + 14)
            node4_data_address = str(node4_data_network.network_address + 14)
            node4_domain = "node4.testbed.internal"
            node4_reality_domain = "node4-reality.testbed.internal"
            node4_container = host.context.resource_name("node4")
            host.start_cascade_node(
                node4_container, node4_address, node4_data_address,
                [node4_domain, node4_reality_domain],
            )
        node_one_add = host.node_add(
            node_one_name,
            address=node4_address,
            node_domain=node4_domain,
            reality_domain=node4_reality_domain,
            observe=False,
            evidence_prefix="po-cascade-auto-node-one",
        )
        require(case_id, node_one_add.ok,
                f"node outside the Cascade failed to onboard: {node_one_add.tail(2000)}")
        wait_for_node_sync(product)
        state_with_one = _panel_state(product)
        node_one_rec = next(
            (n for n in (state_with_one.get("nodes") or [])
             if isinstance(n, dict) and str(n.get("name")) == node_one_name),
            {},
        )
        require(case_id, bool(node_one_rec.get("uuid")),
                f"node-one was not registered in state.json: {state_with_one.get('nodes')!r}")
        direct_squad = next(
            (sq for sq in _internal_squads(product) if str(sq.get("name")) == f"Direct: {node_one_name}"),
            {},
        )
        direct_uuid = str(direct_squad.get("uuid") or "")
        require(case_id, bool(direct_uuid),
                f"Direct group for {node_one_name} was not created outside the Cascade")
        default_with_one = _user_record(product, "default-user")
        require(case_id, direct_uuid in _user_squad_ids(default_with_one),
                f"default-user did not receive the Direct group for {node_one_name}: "
                f"{sorted(_user_squad_ids(default_with_one))}")

        empty_menu_squad = _create_internal_squad(product, "Menu Choice Squad")
        require(case_id, bool(empty_menu_squad.get("uuid")),
                f"menu client squad was not created: {empty_menu_squad!r}")
        menu_targets = _menu_targets(product)
        menu_squad_names = [str(sq.get("name") or "") for sq in (menu_targets.get("squads") or [])]
        require(case_id, "Menu Choice Squad" in menu_squad_names,
                f"cascade menu-targets did not list the new client squad: {menu_squad_names!r}")
        require(case_id, not any(name.startswith("GoWave Cascade Trunk Squad (") for name in menu_squad_names),
                f"cascade menu-targets exposed a Trunk service squad: {menu_squad_names!r}")
        squad_choice = menu_squad_names.index("Menu Choice Squad") + 1
        menu_squad_transcript = _drive_auto_terminal(
            host,
            case_id,
            _auto_terminal_argv(host, wizard_entrypoint, []),
            _auto_menu_squad_prompts(
                str(node_one_rec["uuid"]), str(node3_rec["uuid"]),
                "menu-cas-2", squad_choice, len(menu_squad_names),
            ),
            evidence_name="po-cascade-auto-menu-squad",
            completion="Applying Cascade",
            driver_timeout=600.0,
            finish_timeout=60.0,
            forbidden_markers=("The action exited with status",),
        )
        require(
            case_id,
            "Client internal squads:" in menu_squad_transcript
            and "squad Menu Choice Squad" in menu_squad_transcript
            and not any(name.startswith("GoWave Cascade Trunk Squad (") for name in menu_squad_names),
            f"menu did not select the client squad or filter Trunk groups: {menu_squad_transcript[-1800:]}",
        )
        wait_for_node_sync(product)
        menu_squad_state = _panel_state(product)
        require(
            case_id,
            bool(((menu_squad_state.get("cascades") or {}).get("menu-cas-2"))),
            f"menu Cascade with a client squad did not land: {menu_squad_state.get('cascades')!r}",
        )
        default_after_cascade = _user_record(product, "default-user")
        require(
            case_id,
            direct_uuid not in _user_squad_ids(default_after_cascade),
            f"default-user kept the Direct group of {node_one_name} after it entered the Cascade",
        )
        require(
            case_id,
            any(str(sq.get("uuid")) == direct_uuid for sq in _internal_squads(product)),
            f"the Direct group for {node_one_name} disappeared when it entered the Cascade",
        )

        # A mismatched recorded defaultUserId makes the interactive recipient
        # dialog abort before the menu can offer the client-squad fallback.
        state_file = "/var/lib/gowave-auto-nginx/state.json"
        original_state_text = podman.exec(panel, ["cat", state_file], check=True, timeout=30).stdout
        default_mismatch_refused = False
        try:
            tampered = podman.exec(
                panel,
                [
                    "python3", "-c",
                    "import json, os, tempfile\n"
                    "path = '/var/lib/gowave-auto-nginx/state.json'\n"
                    "data = json.load(open(path, encoding='utf-8'))\n"
                    "data['defaultUserId'] = int(data.get('defaultUserId') or 1) + 100000\n"
                    "fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix='.audit-default-')\n"
                    "with os.fdopen(fd, 'w', encoding='utf-8') as handle:\n"
                    "    json.dump(data, handle, indent=2, sort_keys=True)\n"
                    "os.chmod(tmp, 0o600)\n"
                    "os.replace(tmp, path)\n",
                ],
                check=False, timeout=30,
            )
            require(case_id, tampered.returncode == 0,
                    f"could not tamper defaultUserId for the menu failure branch: {tampered.stderr[-300:]}")
            failure_transcript = _drive_auto_terminal(
                host,
                case_id,
                _auto_terminal_argv(host, wizard_entrypoint, []),
                _auto_menu_failure_prompts(
                    str(node2_rec.get("uuid")), str(node3_rec.get("uuid")), "ambig-cas",
                ),
                evidence_name="po-cascade-auto-menu-default-mismatch",
                completion="Cannot activate the Cascade for default-user",
                driver_timeout=300.0,
                finish_timeout=60.0,
            )
            require(
                case_id,
                "does not match the active default-user" in failure_transcript
                and "ambig-cas" not in ((_panel_state(product).get("cascades") or {})),
                f"menu did not refuse a mismatched default-user: {failure_transcript[-1200:]}",
            )
            default_mismatch_refused = True
        finally:
            written_back = podman.exec(
                panel, ["bash", "-c", f"umask 077; cat > {shlex.quote(state_file)}"],
                input_text=original_state_text, check=False, timeout=30,
            )
            require(case_id, written_back.returncode == 0,
                    "could not restore state.json after the default-user mismatch probe")
        restored_state = podman.exec(panel, ["cat", state_file], check=True, timeout=30).stdout
        require(case_id, restored_state == original_state_text,
                "state.json differs after restoring the mismatched default-user probe")

        # Removing the added Cascade restores the existing Direct group of the
        # node only when it was the last link; removing the last link restores it.
        rc_rm_squad, out_rm_squad, err_rm_squad = _run_gowave_cli(
            product, "cascade remove menu-cas-2 --yes",
        )
        require(case_id, rc_rm_squad == 0,
                f"menu-cas-2 removal failed: {out_rm_squad}\n{err_rm_squad}")
        wait_for_node_sync(product)
        default_mid_remove = _user_record(product, "default-user")
        require(
            case_id,
            direct_uuid not in _user_squad_ids(default_mid_remove),
            "Direct group was restored while another Cascade still existed",
        )
        rc_rm_last, out_rm_last, err_rm_last = _run_gowave_cli(
            product, "cascade remove menu-cas --yes",
        )
        require(case_id, rc_rm_last == 0,
                f"menu-cas removal failed: {out_rm_last}\n{err_rm_last}")
        wait_for_node_sync(product)
        default_restored = _user_record(product, "default-user")
        require(
            case_id,
            direct_uuid in _user_squad_ids(default_restored),
            f"last Cascade removal did not restore the Direct group for {node_one_name}: "
            f"{sorted(_user_squad_ids(default_restored))}",
        )

        evidence["po_auto_planned_cascade_id"] = planned_id
        evidence["po_auto_planned_subscription_records"] = len(planned_expected)
        evidence["po_auto_planned_vless_exit_ip"] = planned_vless["http"].get("source_ip")
        evidence["po_auto_planned_hy2_exit_ip"] = planned_hy2["udp"].get("source_ip")
        evidence["po_auto_menu_subscription_records"] = len(menu_expected)
        evidence["po_auto_menu_vless_exit_ip"] = menu_vless["http"].get("source_ip")
        evidence["po_auto_menu_hy2_exit_ip"] = menu_hy2["udp"].get("source_ip")
        evidence["po_auto_remote_egress_forwarded"] = True
        evidence["po_auto_probe_staged_without_controlled_env"] = True
        evidence["po_auto_direct_group_created"] = True
        evidence["po_auto_menu_squad_selected"] = True
        evidence["po_auto_default_user_ambiguity_refused"] = default_mismatch_refused
        evidence["po_auto_direct_group_restored"] = True
        podman.exec(panel, ["bash", "-c", "cat > /etc/hosts"], input_text=original_hosts, check=True, timeout=30)
        restored = podman.exec(panel, ["cat", "/etc/hosts"], check=True, timeout=30).stdout
        require(case_id, restored == original_hosts, "Panel /etc/hosts was not restored after the wizard case")
        hosts_restored = True
        return evidence
    finally:
        if not hosts_restored:
            podman.exec(panel, ["bash", "-c", "cat > /etc/hosts"], input_text=original_hosts, check=False, timeout=30)

def case_po_cascade_fanout(product: Any) -> Dict[str, Any]:
    """4-server 1 -> 2 fan-out and 2 -> 1 fan-in acceptance on standalone Panel."""
    host = _host(product)
    _ensure_cascade_node(
        product, PO_FANOUT_CASE_ID, "node3", "node-3",
        host.plan.third_node_ip, host.plan.data_third_node_ip,
        [topology.NODE3_DOMAIN, topology.NODE3_REALITY_DOMAIN, topology.NODE3_VISION_DOMAIN],
        "po-cascade-node3-add",
    )
    n3_name = host.context.resource_name("node3")

    # Retire one route on Entry node-2 inside this case instead of relying on
    # another case's cleanup to leave a retired vlessRouteId behind.
    rc_ret_add, out_ret_add, err_ret_add = _run_gowave_cli(
        product,
        "cascade add --entry node-2 --exit node-3 --id fan-retired --no-recipients --yes",
    )
    require(PO_FANOUT_CASE_ID, rc_ret_add == 0,
            f"fan-retired add failed: {out_ret_add}\n{err_ret_add}")
    wait_for_node_sync(product)
    retired_cas = (_panel_state(product).get("cascades") or {}).get("fan-retired") or {}
    retired_mark = int(retired_cas.get("vless_route_id") or 0)
    require(PO_FANOUT_CASE_ID, retired_mark > 0,
            f"fan-retired has no route id in state.json: {retired_cas!r}")
    rc_ret_del, out_ret_del, err_ret_del = _run_gowave_cli(
        product, "cascade remove fan-retired --yes")
    require(PO_FANOUT_CASE_ID, rc_ret_del == 0,
            f"fan-retired remove failed: {out_ret_del}\n{err_ret_del}")
    wait_for_node_sync(product)

    # 1 -> 2: node-2 -> node-1 (fan-1) and node-2 -> node-3 (fan-2)
    rc_f1, out_f1, err_f1 = _run_gowave_cli(product, "cascade add --entry node-2 --exit node-1 --id fan-1 --no-recipients --yes")
    require(PO_FANOUT_CASE_ID, rc_f1 == 0, f"fan-1 add failed: {out_f1}\n{err_f1}")
    rc_f2, out_f2, err_f2 = _run_gowave_cli(product, "cascade add --entry node-2 --exit node-3 --id fan-2 --no-recipients --yes")
    require(PO_FANOUT_CASE_ID, rc_f2 == 0, f"fan-2 add failed: {out_f2}\n{err_f2}")
    wait_for_node_sync(product)

    state = _panel_state(product)
    c_f1 = state["cascades"]["fan-1"]
    c_f2 = state["cascades"]["fan-2"]
    u_fan = _create_user_with_squads(product, "cas_fan_u1", [c_f1["client_squad_uuid"], c_f2["client_squad_uuid"]])
    control = _create_user_with_squads(product, "cas_fan_control", [c_f1["client_squad_uuid"]])
    default = _user_record(product, "default-user")
    require(PO_FANOUT_CASE_ID, state["squadUuid"] in _user_squad_ids(default),
            "default-user lost the original MVP group before the direct control")
    rc_fr, out_fr, err_fr = _run_gowave_cli(product, "cascade reapply --yes")
    require(PO_FANOUT_CASE_ID, rc_fr == 0, f"cascade reapply fan-out failed: {out_fr}\n{err_fr}")
    wait_for_node_sync(product)
    fan_geo_initial = {}
    for geo_node, geo_container, geo_outbound, geo_trunk in (
        ("node-2", host.context.resource_name("node2"), "cascade-trunk-fan-1", True),
        ("node-1", host.node_name, "DIRECT", False),
        ("node-3", n3_name, "DIRECT", False),
    ):
        fan_geo_initial[geo_node] = _prove_node_geodata_schedule(
            product, PO_FANOUT_CASE_ID, geo_node, geo_container, geo_outbound, trunk=geo_trunk
        )
    for cid, cdata in (("fan-1", c_f1), ("fan-2", c_f2)):
        trunk = cdata.get("trunk") or {}
        svc_name = str(trunk.get("service_user_name") or "")
        svc_squad = str(trunk.get("service_squad_uuid") or "")
        svc_user = _user_record(product, svc_name)
        require(
            PO_FANOUT_CASE_ID,
            bool(svc_name) and bool(svc_squad) and bool(svc_user)
            and _user_squad_ids(svc_user) == {svc_squad}
            and cdata["client_squad_uuid"] not in _user_squad_ids(svc_user),
            f"{cid} Trunk service user holds unexpected squads: {svc_name!r} {sorted(_user_squad_ids(svc_user))}",
        )
        require(
            PO_FANOUT_CASE_ID,
            svc_name not in _squad_member_names(
                product, cdata["client_squad_uuid"], PO_FANOUT_CASE_ID),
            f"{cid} Trunk service user {svc_name!r} appears in its client squad",
        )
    sub_url = f"https://{host.panel_domain}/api/sub/{u_fan['shortUuid']}/v2ray-json"
    p_exit1 = wait_for_probe_ok(product, engine="xray", sub_url=sub_url, target_substr="→,node-1")
    p_exit3 = wait_for_probe_ok(product, engine="xray", sub_url=sub_url, target_substr="→,node-3")
    require(PO_FANOUT_CASE_ID, p_exit1.get("http", {}).get("source_ip") == str(host.plan.data_node_ip), f"fan-1 wrong exit IP: {p_exit1!r}")
    require(PO_FANOUT_CASE_ID, p_exit3.get("http", {}).get("source_ip") == str(host.plan.data_third_node_ip), f"fan-2 wrong exit IP: {p_exit3!r}")

    baseline = {"panel": product.require_panel_version()["panel_version"], "routes": {}}
    for route, container, domain, expected, probe in (
        ("A", host.context.resource_name("node2"), topology.NODE2_DOMAIN, host.plan.data_second_node_ip, None),
        ("B", host.node_name, host.node_domain, host.plan.data_node_ip, p_exit1),
        ("C", n3_name, topology.NODE3_DOMAIN, host.plan.data_third_node_ip, p_exit3),
    ):
        if probe is None:
            probe = wait_for_probe_ok(
                product, engine="xray", sub_url=f"https://{host.panel_domain}/api/sub/{default['shortUuid']}/v2ray-json",
                target_substr="node-2,VLESS-REALITY", exclude_substr="→",
            )
        http = probe.get("http") or {}
        require(PO_FANOUT_CASE_ID, http.get("source_ip") == str(expected) and http.get("request_id") in _receiver_ids(product)[0],
                f"Missing receiver confirmation for {route}")
        listeners = host.podman.exec(container, ["ss", "-Hlnut"], check=True, timeout=15).stdout.splitlines()
        versions = [host.podman.exec(container, [f"/opt/gowave-node/{binary}", "version"], check=True, timeout=15).stdout.splitlines()[0]
                    for binary in ("gowave-node", "rw-core")]
        baseline["routes"][route] = {
            "domain": domain, "versions": versions, "source": http["source_ip"], "request": http["request_id"],
            "listeners": sorted({(line.split()[0], line.split()[4]) for line in listeners}),
        }
    independent = wait_for_probe_ok(
        product, engine="xray", sub_url=f"https://{host.panel_domain}/api/sub/{control['shortUuid']}/v2ray-json",
        target_substr="→,node-1,VLESS-REALITY",
    ).get("http") or {}
    require(PO_FANOUT_CASE_ID, independent.get("source_ip") == str(host.plan.data_node_ip)
            and independent.get("request_id") in _receiver_ids(product)[0], "Independent B control failed")
    baseline["control_request"] = independent["request_id"]

    # Task 4.3: Joint 1 -> 2 server-routing + Cascade verification
    host.add_dns_records({
        "nonlocal-base.testbed.internal": {"A": [str(host.plan.data_echo_ip)]},
        "nonlocal-target.testbed.internal": {"A": [str(host.plan.data_echo_ip)]},
        "local-bypass.ru": {"A": [str(host.plan.data_echo_ip)]},
        "exit-blocked.testbed.internal": {"A": [str(host.plan.data_echo_ip)]},
    })
    n1_container = host.node_name
    n2_container = host.context.resource_name("node2")
    n3_container = n3_name
    ssh_flags = "--ssh-user root --ssh-port 22 --ssh-key /root/.ssh/id_ed25519 --yes"
    joint_evidence: Dict[str, Any] = {}
    try:
        # 1. Positive Trunk observation baseline on both Exit containers
        n1_base = _edge_log_lines(product, n1_container)
        n3_base = _edge_log_lines(product, n3_container)
        base1 = wait_for_probe_ok(
            product, engine="xray", sub_url=sub_url, target_substr="→,node-1,VLESS-REALITY",
            http_host="nonlocal-base.testbed.internal",
        )
        base3 = wait_for_probe_ok(
            product, engine="xray", sub_url=sub_url, target_substr="→,node-3,VLESS-REALITY",
            http_host="nonlocal-base.testbed.internal",
        )
        require(PO_FANOUT_CASE_ID, base1.get("http", {}).get("source_ip") == str(host.plan.data_node_ip), f"joint baseline fan-1 failed: {base1!r}")
        require(PO_FANOUT_CASE_ID, base3.get("http", {}).get("source_ip") == str(host.plan.data_third_node_ip), f"joint baseline fan-2 failed: {base3!r}")
        n1_after_base = _edge_log_lines(product, n1_container)
        n3_after_base = _edge_log_lines(product, n3_container)
        require(
            PO_FANOUT_CASE_ID,
            n1_after_base > n1_base and n3_after_base > n3_base,
            f"Exit edge logs did not advance on positive baseline: n1 {n1_base}->{n1_after_base}, n3 {n3_base}->{n3_after_base}",
        )
        joint_evidence["joint_trunk_obs_baseline"] = True

        # 2. Apply unified RU whitelist on Entry node-2
        rc_ru, out_ru, err_ru = _run_gowave_cli(product, f"routing set node-2 --preset RU {ssh_flags}")
        require(PO_FANOUT_CASE_ID, rc_ru == 0, f"routing set node-2 RU failed: {out_ru}\n{err_ru}")
        wait_for_node_sync(product)

        n1_before_ru = _edge_log_lines(product, n1_container)
        n3_before_ru = _edge_log_lines(product, n3_container)
        loc_f1 = wait_for_probe_ok(
            product, engine="xray", sub_url=sub_url, target_substr="→,node-1,VLESS-REALITY",
            http_host="local-bypass.ru",
        )
        loc_f2 = wait_for_probe_ok(
            product, engine="xray", sub_url=sub_url, target_substr="→,node-3,VLESS-REALITY",
            http_host="local-bypass.ru",
        )
        require(
            PO_FANOUT_CASE_ID,
            loc_f1.get("http", {}).get("source_ip") == str(host.plan.data_second_node_ip)
            and loc_f2.get("http", {}).get("source_ip") == str(host.plan.data_second_node_ip),
            f"RU local bypass did not exit via Entry (.12): f1={loc_f1!r} f2={loc_f2!r}",
        )
        n1_after_loc = _edge_log_lines(product, n1_container)
        n3_after_loc = _edge_log_lines(product, n3_container)
        require(
            PO_FANOUT_CASE_ID,
            n1_after_loc == n1_before_ru and n3_after_loc == n3_before_ru,
            f"Local RU request touched Exit Trunk logs: n1 {n1_before_ru}->{n1_after_loc}, n3 {n3_before_ru}->{n3_after_loc}",
        )
        joint_evidence["joint_ru_local_bypass_zero_trunk"] = True

        # 3. Non-local targets still route via selected Exit only
        non_f1 = wait_for_probe_ok(
            product, engine="xray", sub_url=sub_url, target_substr="→,node-1,VLESS-REALITY",
            http_host="nonlocal-target.testbed.internal",
        )
        n1_after_non1 = _edge_log_lines(product, n1_container)
        n3_after_non1 = _edge_log_lines(product, n3_container)
        require(
            PO_FANOUT_CASE_ID,
            non_f1.get("http", {}).get("source_ip") == str(host.plan.data_node_ip)
            and n1_after_non1 > n1_after_loc
            and n3_after_non1 == n3_after_loc,
            f"fan-1 non-local did not stay isolated to node-1: {non_f1!r} n1={n1_after_non1}/{n1_after_loc} n3={n3_after_non1}/{n3_after_loc}",
        )
        non_f2 = wait_for_probe_ok(
            product, engine="xray", sub_url=sub_url, target_substr="→,node-3,VLESS-REALITY",
            http_host="nonlocal-target.testbed.internal",
        )
        n1_after_non2 = _edge_log_lines(product, n1_container)
        n3_after_non2 = _edge_log_lines(product, n3_container)
        require(
            PO_FANOUT_CASE_ID,
            non_f2.get("http", {}).get("source_ip") == str(host.plan.data_third_node_ip)
            and n3_after_non2 > n3_after_non1
            and n1_after_non2 == n1_after_non1,
            f"fan-2 non-local did not stay isolated to node-3: {non_f2!r} n1={n1_after_non2}/{n1_after_non1} n3={n3_after_non2}/{n3_after_non1}",
        )
        joint_evidence["joint_nonlocal_selected_exits"] = True

        # 4. Foreign & retired vlessRouteId blocked even for local-bypass.ru
        entry_uuid = c_f1["entry_node"]["uuid"]
        entry_retired = [int(x) for x in ((state.get("cascadeRetiredRoutes") or {}).get(entry_uuid) or [])]
        require(
            PO_FANOUT_CASE_ID,
            retired_mark in entry_retired,
            f"fan-retired route {retired_mark} is absent from retired routes on {entry_uuid}: "
            f"{state.get('cascadeRetiredRoutes')!r}",
        )
        active_marks = {int(c_f1["vless_route_id"]), int(c_f2["vless_route_id"])}
        used_marks = {*active_marks, *entry_retired}
        foreign_id = next(candidate for candidate in range(1099, 1200) if candidate not in used_marks)
        retired_id = retired_mark
        bad_marks = (("foreign", foreign_id), ("retired", retired_id))
        positive_before = wait_for_probe_ok(
            product, engine="xray", sub_url=sub_url, target_substr="→,node-1,VLESS-REALITY",
            http_host="local-bypass.ru",
        )
        require(
            PO_FANOUT_CASE_ID,
            positive_before.get("http", {}).get("source_ip") == str(host.plan.data_second_node_ip),
            f"Positive local-bypass control before bad-mark probes failed: {positive_before!r}",
        )
        receiver_before_bad_marks = _receiver_ids(product)
        for label, bad_mark in bad_marks:
            bad_probe = _probe_engine(
                product,
                engine="xray",
                sub_url=sub_url,
                target_substr="→,node-1,VLESS-REALITY",
                http_host="local-bypass.ru",
                tamper_route_id=bad_mark,
            )
            require(PO_FANOUT_CASE_ID, not bad_probe.get("ok"), f"{label} vlessRouteId {bad_mark} bypassed block: {bad_probe!r}")
        require(
            PO_FANOUT_CASE_ID,
            _receiver_ids(product) == receiver_before_bad_marks,
            "Foreign or retired vlessRouteId attempt reached the receiver",
        )
        positive_after = wait_for_probe_ok(
            product, engine="xray", sub_url=sub_url, target_substr="→,node-1,VLESS-REALITY",
            http_host="local-bypass.ru",
        )
        positive_rid = (positive_after.get("http") or {}).get("request_id")
        require(
            PO_FANOUT_CASE_ID,
            positive_after.get("http", {}).get("source_ip") == str(host.plan.data_second_node_ip)
            and bool(positive_rid)
            and any(e.get("request_id") == positive_rid for e in (_echo_diagnostics(product).get("requests") or [])),
            f"Positive local-bypass control after bad-mark probes failed: {positive_after!r}",
        )
        joint_evidence["joint_foreign_and_retired_blocked"] = True
        joint_evidence["joint_foreign_retired_receiver_blocked"] = True
        joint_evidence["joint_label_probe_formats"] = _exercise_label_probe_formats(
            product, host, u_fan, sub_url, "→,node-1,VLESS-REALITY", bad_marks,
        )

        # 5. Local egress outage on Entry -> local-bypass.ru fails with 0 Trunk failover
        drop_rule = f"-d {host.plan.data_echo_ip} -p tcp --dport {topology.ECHO_HTTP_PORT} -j DROP"
        host.podman.exec_bash(n2_container, f"iptables -I OUTPUT {drop_rule}", check=True, timeout=20)
        try:
            n1_pre_drop = _edge_log_lines(product, n1_container)
            n3_pre_drop = _edge_log_lines(product, n3_container)
            loc_down = _probe_engine(
                product, engine="xray", sub_url=sub_url, target_substr="→,node-1,VLESS-REALITY",
                http_host="local-bypass.ru",
            )
            require(PO_FANOUT_CASE_ID, not loc_down.get("ok"), f"Local RU traffic bypassed local outage: {loc_down!r}")
            require(
                PO_FANOUT_CASE_ID,
                _edge_log_lines(product, n1_container) == n1_pre_drop and _edge_log_lines(product, n3_container) == n3_pre_drop,
                "Local RU outage spilled onto Exit Trunk",
            )
            non_while_loc_down = wait_for_probe_ok(
                product, engine="xray", sub_url=sub_url, target_substr="→,node-1,VLESS-REALITY",
                http_host="nonlocal-target.testbed.internal",
            )
            require(
                PO_FANOUT_CASE_ID,
                non_while_loc_down.get("http", {}).get("source_ip") == str(host.plan.data_node_ip),
                f"fan-1 non-local failed during Entry local drop: {non_while_loc_down!r}",
            )
        finally:
            host.podman.exec_bash(n2_container, f"iptables -D OUTPUT {drop_rule} || true", check=False, timeout=20)
        joint_evidence["joint_local_outage_no_failover"] = True

        # 6. Trunk outage on node-1 -> fan-1 non-local fails closed; local-bypass.ru and fan-2 stay up
        host.podman.exec(n1_container, ["systemctl", "stop", "gowave-node.service"], check=True, timeout=60)
        try:
            f1_down = _probe_engine(
                product, engine="xray", sub_url=sub_url, target_substr="→,node-1,VLESS-REALITY",
                http_host="nonlocal-target.testbed.internal",
            )
            require(PO_FANOUT_CASE_ID, not f1_down.get("ok"), f"fan-1 non-local succeeded during node-1 outage: {f1_down!r}")
            loc_still = wait_for_probe_ok(
                product, engine="xray", sub_url=sub_url, target_substr="→,node-1,VLESS-REALITY",
                http_host="local-bypass.ru",
            )
            f2_still = wait_for_probe_ok(
                product, engine="xray", sub_url=sub_url, target_substr="→,node-3,VLESS-REALITY",
                http_host="nonlocal-target.testbed.internal",
            )
            require(
                PO_FANOUT_CASE_ID,
                loc_still.get("http", {}).get("source_ip") == str(host.plan.data_second_node_ip)
                and f2_still.get("http", {}).get("source_ip") == str(host.plan.data_third_node_ip),
                f"Surviving paths failed during node-1 Trunk outage: loc={loc_still!r} f2={f2_still!r}",
            )
        finally:
            host.podman.exec(n1_container, ["systemctl", "start", "gowave-node.service"], check=True, timeout=60)
            wait_for_node_sync(product)
        joint_evidence["joint_trunk_outage_isolated"] = True

        # 7. Exit BLOCK on node-1 blocks only on fan-1 while fan-2 & other targets on fan-1 continue
        rules_path = "/tmp/joint_exit_block_rules.json"
        host.podman.exec(
            host.target_name,
            ["bash", "-c", f"cat > {rules_path} <<'JSON'\n{{\"blockDomains\": [\"domain:exit-blocked.testbed.internal\"]}}\nJSON"],
            check=True,
            timeout=20,
        )
        try:
            rc_blk, out_blk, err_blk = _run_gowave_cli(
                product, f"routing set node-1 --preset off --rules-file {rules_path} {ssh_flags}"
            )
            require(PO_FANOUT_CASE_ID, rc_blk == 0, f"Exit BLOCK set on node-1 failed: {out_blk}\n{err_blk}")
        finally:
            host.podman.exec(host.target_name, ["rm", "-f", rules_path], check=False, timeout=15)
        wait_for_node_sync(product)

        blk_f1 = _probe_engine(
            product, engine="xray", sub_url=sub_url, target_substr="→,node-1,VLESS-REALITY",
            http_host="exit-blocked.testbed.internal",
        )
        require(PO_FANOUT_CASE_ID, not blk_f1.get("ok"), f"Exit BLOCK failed on fan-1: {blk_f1!r}")
        blk_f2 = wait_for_probe_ok(
            product, engine="xray", sub_url=sub_url, target_substr="→,node-3,VLESS-REALITY",
            http_host="exit-blocked.testbed.internal",
        )
        allow_f1 = wait_for_probe_ok(
            product, engine="xray", sub_url=sub_url, target_substr="→,node-1,VLESS-REALITY",
            http_host="nonlocal-target.testbed.internal",
        )
        require(
            PO_FANOUT_CASE_ID,
            blk_f2.get("http", {}).get("source_ip") == str(host.plan.data_third_node_ip)
            and allow_f1.get("http", {}).get("source_ip") == str(host.plan.data_node_ip),
            f"Exit BLOCK leaked to fan-2 or blocked non-matching on fan-1: f2={blk_f2!r} f1={allow_f1!r}",
        )
        joint_evidence["joint_exit_block_isolated"] = True

        # 8. Joint rollback after PATCH fault on Entry node-2 preserves RU + both Cascades
        rc_flt, out_flt, err_flt = _run_gowave_cli(
            product,
            f"routing set node-2 --preset CN {ssh_flags}",
            extra_env={"GOWAVE_SERVER_ROUTING_FAULT_AFTER_PATCH": "1"},
        )
        require(PO_FANOUT_CASE_ID, rc_flt != 0, f"Fault injection unexpectedly returned 0: {out_flt}\n{err_flt}")
        node2_addr = _node_by_uuid_or_name(state, "node-2").get("address") or str(host.plan.second_node_ip)
        rb_cmd = (
            f"PYTHONPATH={topology.REPO_IN_CONTAINER} python3 -m modules.server_routing_cli rollback "
            "/var/lib/gowave-auto-nginx/recovery/journal.json "
            "/var/lib/gowave-auto-nginx/state.json "
            "/root/gowave-credentials.txt "
            f"{topology.REPO_IN_CONTAINER}/gowave-node-auto.sh "
            f"{shlex.quote(str(node2_addr))} 22 root /root/.ssh/known_hosts /root/.ssh/id_ed25519"
        )
        # The rollback CLI waits up to 240s for the remote readback, so the
        # exec must outlive that limit instead of killing the waiter first.
        rb_proc = host.podman.exec_bash(host.target_name, rb_cmd, check=False, timeout=300)
        require(
            PO_FANOUT_CASE_ID,
            rb_proc.returncode == 0,
            f"Joint server-routing rollback failed ({rb_proc.returncode}): {rb_proc.stdout}\n{rb_proc.stderr}",
        )
        wait_for_node_sync(product)
        post_rb_state = _panel_state(product)
        require(
            PO_FANOUT_CASE_ID,
            (post_rb_state.get("serverRouting") or {}).get(entry_uuid, {}).get("preset") == "RU",
            f"Entry preset not restored to RU: {post_rb_state.get('serverRouting')!r}",
        )
        rb_loc = wait_for_probe_ok(
            product, engine="xray", sub_url=sub_url, target_substr="→,node-1,VLESS-REALITY",
            http_host="local-bypass.ru",
        )
        rb_f1 = wait_for_probe_ok(
            product, engine="xray", sub_url=sub_url, target_substr="→,node-1,VLESS-REALITY",
            http_host="nonlocal-target.testbed.internal",
        )
        rb_f2 = wait_for_probe_ok(
            product, engine="xray", sub_url=sub_url, target_substr="→,node-3,VLESS-REALITY",
            http_host="nonlocal-target.testbed.internal",
        )
        require(
            PO_FANOUT_CASE_ID,
            rb_loc.get("http", {}).get("source_ip") == str(host.plan.data_second_node_ip)
            and rb_f1.get("http", {}).get("source_ip") == str(host.plan.data_node_ip)
            and rb_f2.get("http", {}).get("source_ip") == str(host.plan.data_third_node_ip),
            f"Post-rollback routing check failed: loc={rb_loc!r} f1={rb_f1!r} f2={rb_f2!r}",
        )
        joint_evidence["joint_fault_rollback_restored"] = True
    finally:
        _run_gowave_cli(product, f"routing disable node-1 {ssh_flags}")
        _run_gowave_cli(product, f"routing disable node-2 {ssh_flags}")
        wait_for_node_sync(product)

    # Convert to 2 -> 1 fan-in onto node-3 (node-2 -> node-3 + node-1 -> node-3)
    rc_rm1, out_rm1, err_rm1 = _run_gowave_cli(product, "cascade remove fan-1 --yes")
    require(PO_FANOUT_CASE_ID, rc_rm1 == 0, f"fan-1 remove failed: {out_rm1}\n{err_rm1}")
    wait_for_node_sync(product)
    fan_geo_after_remove = _prove_node_geodata_schedule(
        product, PO_FANOUT_CASE_ID, "node-2", host.context.resource_name("node2"),
        "cascade-trunk-fan-2", trunk=True,
    )
    empty_squad = _create_internal_squad(product, "Fanin Empty Squad")
    require(PO_FANOUT_CASE_ID, bool(empty_squad.get("uuid")),
            f"empty client squad was not created: {empty_squad!r}")
    rc_fi, out_fi, err_fi = _run_gowave_cli(
        product,
        'cascade add --entry node-1 --exit node-3 --id fin-1 --squad "Fanin Empty Squad" --yes',
    )
    require(PO_FANOUT_CASE_ID, rc_fi == 0, f"fin-1 add failed: {out_fi}\n{err_fi}")
    wait_for_node_sync(product)
    fan_geo_fin1 = _prove_node_geodata_schedule(
        product, PO_FANOUT_CASE_ID, "node-1", host.node_name,
        "cascade-trunk-fin-1", trunk=True,
    )
    require(PO_FANOUT_CASE_ID,
            fan_geo_fin1.get("uuid") == fan_geo_initial["node-1"].get("uuid")
            and fan_geo_after_remove.get("uuid") == fan_geo_initial["node-2"].get("uuid"),
            f"node UUID changed across cascade recomputation: "
            f"n1={fan_geo_initial['node-1'].get('uuid')}/{fan_geo_fin1.get('uuid')} "
            f"n2={fan_geo_initial['node-2'].get('uuid')}/{fan_geo_after_remove.get('uuid')}")

    st_shared = _panel_state(product)
    svc_u_fan2 = st_shared["cascades"]["fan-2"]["trunk"]["service_user_name"]
    svc_u_fin1 = st_shared["cascades"]["fin-1"]["trunk"]["service_user_name"]
    require(PO_FANOUT_CASE_ID, svc_u_fan2 == svc_u_fin1, f"Shared Exit service user mismatch: {svc_u_fan2} vs {svc_u_fin1}")
    fan2_squad = str(st_shared["cascades"]["fan-2"].get("client_squad_uuid") or "")
    fin1_squad = str(st_shared["cascades"]["fin-1"].get("client_squad_uuid") or "")
    require(PO_FANOUT_CASE_ID, bool(fan2_squad) and bool(fin1_squad),
            f"fan-in links lack client squads: fan-2={fan2_squad!r} fin-1={fin1_squad!r}")
    fanin_user = _create_user_with_squads(product, "cas_fanin_u1", [fan2_squad, fin1_squad])
    require(PO_FANOUT_CASE_ID, bool(fanin_user.get("shortUuid")),
            f"fan-in user has no subscription identity: {fanin_user!r}")
    rc_refi, out_refi, err_refi = _run_gowave_cli(product, "cascade reapply --yes")
    require(PO_FANOUT_CASE_ID, rc_refi == 0, f"fan-in reapply failed: {out_refi}\n{err_refi}")
    wait_for_node_sync(product)
    fan2_remark = _cascade_profile_remark(product, PO_FANOUT_CASE_ID, "fan-2")
    fin1_remark = _cascade_profile_remark(product, PO_FANOUT_CASE_ID, "fin-1")
    require(PO_FANOUT_CASE_ID, fan2_remark != fin1_remark,
            f"fan-in links share the same profile remark: {fan2_remark!r}")
    fanin_sub_url = f"https://{host.panel_domain}/api/sub/{fanin_user['shortUuid']}/v2ray-json"
    fanin_links: Dict[str, Dict[str, Any]] = {}
    for link_name, remark in (("fan-2", fan2_remark), ("fin-1", fin1_remark)):
        link_probe = wait_for_probe_ok(
            product, engine="xray", sub_url=fanin_sub_url, target_substr=remark,
        )
        link_http = link_probe.get("http") or {}
        require(
            PO_FANOUT_CASE_ID,
            link_probe.get("ok")
            and link_http.get("source_ip") == str(host.plan.data_third_node_ip)
            and _receiver_matches(product, str(link_http.get("request_id") or ""),
                                  str(host.plan.data_third_node_ip)) == 1,
            f"fan-in {link_name} did not deliver through shared Exit node-3: {link_probe!r}",
        )
        fanin_links[link_name] = {
            "request_id": link_http.get("request_id"),
            "source_ip": link_http.get("source_ip"),
        }

    # Remove fin-1 and confirm fan-2 & shared service user stay intact
    rc_rm2, out_rm2, err_rm2 = _run_gowave_cli(product, "cascade remove fin-1 --yes")
    require(PO_FANOUT_CASE_ID, rc_rm2 == 0, f"fin-1 remove failed: {out_rm2}\n{err_rm2}")
    wait_for_node_sync(product)
    post_rm_state = _panel_state(product)
    post_fan2 = (post_rm_state.get("cascades") or {}).get("fan-2") or {}
    shared_service_user_survived = (
        "fin-1" not in (post_rm_state.get("cascades") or {})
        and str((post_fan2.get("trunk") or {}).get("service_user_name") or "") == svc_u_fan2
        and bool(_user_record(product, svc_u_fan2))
    )
    require(
        PO_FANOUT_CASE_ID,
        shared_service_user_survived,
        f"fin-1 removal changed surviving fan-2 or shared service user: {post_rm_state.get('cascades')!r}",
    )
    fan_geo_last_removed = _prove_node_geodata_schedule(
        product, PO_FANOUT_CASE_ID, "node-1", host.node_name, "DIRECT", trunk=False,
    )
    fan_geo_fan2_survives = _prove_node_geodata_schedule(
        product, PO_FANOUT_CASE_ID, "node-2", host.context.resource_name("node2"),
        "cascade-trunk-fan-2", trunk=True,
    )
    require(PO_FANOUT_CASE_ID,
            fan_geo_last_removed.get("uuid") == fan_geo_initial["node-1"].get("uuid")
            and fan_geo_fan2_survives.get("uuid") == fan_geo_initial["node-2"].get("uuid"),
            "node UUID changed after removing the last trunk")
    fresh_fanin_raw = _fetch_sub_on_engine(product, fanin_sub_url, "v2rayNG/1.9.0")
    fresh_fanin_remarks = _subscription_remarks(fresh_fanin_raw)
    require(
        PO_FANOUT_CASE_ID,
        fin1_remark not in fresh_fanin_remarks and fan2_remark in fresh_fanin_remarks,
        f"Removing fin-1 changed surviving fan-2 subscription records: {fresh_fanin_remarks!r}",
    )
    p_surv = wait_for_probe_ok(product, engine="xray", sub_url=sub_url, target_substr="→,node-3")
    require(PO_FANOUT_CASE_ID, p_surv.get("http", {}).get("source_ip") == str(host.plan.data_third_node_ip), f"Surviving fan-2 failed: {p_surv!r}")

    evidence: Dict[str, Any] = {}
    evidence["joint_trunk_obs_baseline"] = joint_evidence["joint_trunk_obs_baseline"]
    evidence["joint_ru_local_bypass_zero_trunk"] = joint_evidence["joint_ru_local_bypass_zero_trunk"]
    evidence["joint_nonlocal_selected_exits"] = joint_evidence["joint_nonlocal_selected_exits"]
    evidence["joint_foreign_and_retired_blocked"] = joint_evidence["joint_foreign_and_retired_blocked"]
    evidence["joint_local_outage_no_failover"] = joint_evidence["joint_local_outage_no_failover"]
    evidence["joint_trunk_outage_isolated"] = joint_evidence["joint_trunk_outage_isolated"]
    evidence["joint_exit_block_isolated"] = joint_evidence["joint_exit_block_isolated"]
    evidence["joint_fault_rollback_restored"] = joint_evidence["joint_fault_rollback_restored"]
    evidence["joint_foreign_retired_receiver_blocked"] = joint_evidence["joint_foreign_retired_receiver_blocked"]
    evidence["joint_label_probe_formats"] = joint_evidence["joint_label_probe_formats"]
    evidence["po_fanout_trunk_service_users_excluded"] = True
    evidence["po_fanout_access_baseline"] = baseline
    evidence["po_fanout_exit1_ip"] = p_exit1["http"].get("source_ip")
    evidence["po_fanout_exit3_ip"] = p_exit3["http"].get("source_ip")
    evidence["po_fanin_shared_service_user"] = svc_u_fan2
    evidence["po_fanin_surviving_exit_ip"] = p_surv["http"].get("source_ip")
    evidence["po_squad_recipient_accepted"] = rc_fi == 0
    evidence["po_fanin_links"] = fanin_links
    evidence["po_fanin_shared_service_user_survived"] = shared_service_user_survived
    evidence["po_fanout_geodata_two_trunks_deterministic"] = True
    evidence["po_fanout_geodata_removal_deterministic"] = True
    evidence["po_fanout_geodata_last_trunk_restores_direct"] = True
    evidence["po_fanout_geodata_uuid_stable"] = True
    evidence["po_fanout_geodata_outbounds_no_cycles"] = True
    evidence["po_fanout_geodata_service_outbound_not_user"] = True
    return evidence


def case_po_cascade_fanout_neg(product: Any) -> Dict[str, Any]:
    """Cross-Exit isolation, non-bipartite refusal, and last-link Exit service cleanup."""
    host = _host(product)
    # Non-bipartite: node-3 is already Exit for fan-2, so cannot become Entry
    st_before = _panel_state(product)
    rc_bip, out_bip, err_bip = _run_gowave_cli(product, "cascade add --entry node-3 --exit node-1 --id bad-bip --no-recipients --yes")
    require(
        PO_FANOUT_NEG_CASE_ID,
        rc_bip != 0 and "Entry ∩ Exit" in (out_bip + err_bip),
        f"Non-bipartite graph was not refused for role conflict: {out_bip}\n{err_bip}",
    )
    require(
        PO_FANOUT_NEG_CASE_ID,
        _panel_state(product) == st_before,
        "Refused non-bipartite cascade add mutated state.json",
    )

    # Remove last Cascade targeting node-3 and confirm Exit service user is cleaned up
    fan2 = st_before["cascades"]["fan-2"]
    svc_name = str(fan2["trunk"]["service_user_name"])
    require(PO_FANOUT_NEG_CASE_ID, bool(svc_name), "fan-2 lacks trunk service user name")
    entry_uuid = str((fan2.get("entry_node") or {}).get("uuid") or "")
    route_id = int(fan2.get("vless_route_id") or 0)
    require(PO_FANOUT_NEG_CASE_ID, bool(entry_uuid) and route_id > 0,
            f"fan-2 lacks Entry route identity: {fan2!r}")
    require(PO_FANOUT_NEG_CASE_ID, _run_gowave_cli(product, "cascade remove fan-2 --yes")[0] == 0, "fan-2 remove failed")
    post_state = _panel_state(product)
    require(
        PO_FANOUT_NEG_CASE_ID,
        "fan-2" not in (post_state.get("cascades") or {})
        and not (post_state.get("cascades") or {})
        and any(isinstance(node, dict) and node.get("name") == "node-3"
                for node in (post_state.get("nodes") or [])),
        f"fan-2 removal left wrong Cascade graph or removed node-3: {post_state.get('cascades')!r}",
    )
    retired = [int(x) for x in ((post_state.get("cascadeRetiredRoutes") or {}).get(entry_uuid) or [])]
    require(
        PO_FANOUT_NEG_CASE_ID,
        route_id in retired,
        f"fan-2 removal did not retire route {route_id} on {entry_uuid}: {retired!r}",
    )

    users, window = _panel_users_bounded(product)
    remaining_names = [str(u.get("username") or "") for u in users]
    require(PO_FANOUT_NEG_CASE_ID, svc_name not in remaining_names,
            f"Exit service user {svc_name!r} leaked after last remove")
    require(PO_FANOUT_NEG_CASE_ID, window.get("complete") is True and window.get("returned") == window.get("total"),
            f"User API sample window was not bounded completely: {window!r}")

    evidence: Dict[str, Any] = {}
    evidence["po_non_bipartite_refused"] = rc_bip != 0
    evidence["po_exit_service_cleaned"] = svc_name not in remaining_names
    evidence["po_exit_service_cleaned_api_window"] = window
    evidence["po_retired_route_preserved"] = route_id in retired
    return evidence


def case_mn_cascade_2server(product: Any) -> Dict[str, Any]:
    """2-server placements (local Entry warning & remote->local Exit domain-change + Format v1 restore)."""
    host = _host(product)
    state = _panel_state(product)
    local_uuid = str(state["localNodeUuid"])
    remote_nodes = [n for n in (state.get("nodes") or []) if isinstance(n, dict) and n.get("uuid") != local_uuid]
    require(MN_2SERVER_CASE_ID, bool(remote_nodes), f"Expected remote node besides localNodeUuid={local_uuid}: {state.get('nodes')!r}")
    remote_uuid = str(remote_nodes[0]["uuid"])

    # Placement A: Panel+local Entry -> remote Exit (CLI non-blocking local-Entry warning)
    rc_a, out_a, err_a = _run_gowave_cli(
        product,
        f"cascade add --entry {local_uuid} --exit {remote_uuid} --id mn-a --no-recipients --yes",
    )
    require(MN_2SERVER_CASE_ID, rc_a == 0, f"Placement A failed: {out_a}\n{err_a}")
    require(MN_2SERVER_CASE_ID, "Warning" in (out_a + err_a), "Local Entry warning missing on cascade add --yes")
    u_a = _create_user_with_squads(product, "cas_mn_a", [_panel_state(product)["cascades"]["mn-a"]["client_squad_uuid"]])
    require(MN_2SERVER_CASE_ID, _run_gowave_cli(product, "cascade reapply mn-a --yes")[0] == 0, "cascade reapply mn-a failed")
    wait_for_node_sync(product)
    p_a = wait_for_probe_ok(product, engine="xray", sub_url=f"https://{host.panel_domain}/api/sub/{u_a['shortUuid']}/v2ray-json", target_substr="→,VLESS-REALITY")
    require(MN_2SERVER_CASE_ID, p_a.get("http", {}).get("source_ip") == str(host.plan.data_node_ip), f"Placement A wrong Exit IP: {p_a!r}")
    require(MN_2SERVER_CASE_ID, _run_gowave_cli(product, "cascade remove mn-a --yes")[0] == 0, "mn-a remove failed")

    # Placement B: remote Entry -> Panel+local Exit + domain-change propagation + backup/restore
    rc_b, out_b, err_b = _run_gowave_cli(
        product,
        f"cascade add --entry {remote_uuid} --exit {local_uuid} --id mn-b --no-recipients --yes",
    )
    require(MN_2SERVER_CASE_ID, rc_b == 0, f"Placement B failed: {out_b}\n{err_b}")
    wait_for_node_sync(product)

    st_b = _panel_state(product)
    u_mn = _create_user_with_squads(product, "cas_mn_u1", [st_b["cascades"]["mn-b"]["client_squad_uuid"]])
    require(MN_2SERVER_CASE_ID, _run_gowave_cli(product, "cascade reapply mn-b --yes")[0] == 0, "cascade reapply mn-b failed")
    wait_for_node_sync(product)
    sub_url = f"https://{host.panel_domain}/api/sub/{u_mn['shortUuid']}/v2ray-json"
    p_b = wait_for_probe_ok(product, engine="xray", sub_url=sub_url, target_substr="→,VLESS-REALITY")
    require(MN_2SERVER_CASE_ID, p_b.get("http", {}).get("source_ip") == str(host.plan.data_target_ip), f"Placement B wrong Exit IP: {p_b!r}")

    # Local Exit domain-change propagates Trunk dial address & REALITY SNI to remote Entry while preserving direct Hosts/keys
    alt_reality = f"rel2-{host.reality_domain}"
    host.add_dns_records({alt_reality: {"A": [host.plan.target_ip]}})
    acme_env = host.install_environment()
    domain_changed = False
    restored = False
    try:
        rc_dc, out_dc, err_dc = _run_gowave_cli(product, f"domain-change {host.panel_domain} {alt_reality}", extra_env=acme_env)
        require(MN_2SERVER_CASE_ID, rc_dc == 0, f"domain-change failed: {out_dc}\n{err_dc}")
        domain_changed = True
        wait_for_node_sync(product)
        st_dc = _panel_state(product)
        require(
            MN_2SERVER_CASE_ID,
            st_dc["cascades"]["mn-b"]["trunk"]["exit_reality_sni"] == alt_reality,
            f"Remote Entry Trunk SNI did not update to {alt_reality}: {st_dc['cascades']['mn-b']['trunk']!r}",
        )
        p_dc = wait_for_probe_ok(product, engine="xray", sub_url=sub_url, target_substr="→,VLESS-REALITY", timeout_s=60)
        require(MN_2SERVER_CASE_ID, p_dc.get("http", {}).get("source_ip") == str(host.plan.data_target_ip), f"Post domain-change traffic failed: {p_dc!r}")
        rc_res, out_res, err_res = _run_gowave_cli(product, f"domain-change {host.panel_domain} {host.reality_domain}", extra_env=acme_env)
        require(MN_2SERVER_CASE_ID, rc_res == 0, f"domain-change restore failed: {out_res}\n{err_res}")
        restored = True
        wait_for_node_sync(product)
    finally:
        if domain_changed and not restored:
            _run_gowave_cli(product, f"domain-change {host.panel_domain} {host.reality_domain}", extra_env=acme_env)
            wait_for_node_sync(product)

    # Backup compatible state
    arc_path = f"{topology.BACKUP_STORE}/mn-cascade-compat.tar.gz"
    rc_bk = host.podman.exec(
        host.target_name,
        ["bash", f"{topology.REPO_IN_CONTAINER}/assets/backup/gowave-backup.sh", "backup", "--type", "panel", arc_path],
        check=False,
        timeout=120,
    ).returncode
    require(MN_2SERVER_CASE_ID, rc_bk == 0, f"Panel backup failed rc={rc_bk}")

    evidence: Dict[str, Any] = {}
    evidence["mn_local_entry_warning_non_blocking"] = "Warning" in (out_a + err_a)
    evidence["mn_local_to_remote_exit_ip"] = p_a["http"].get("source_ip")
    evidence["mn_remote_to_local_exit_ip"] = p_b["http"].get("source_ip")
    evidence["mn_domain_change_propagated"] = st_dc["cascades"]["mn-b"]["trunk"]["exit_reality_sni"] == alt_reality
    evidence["mn_compatible_backup_rc"] = rc_bk
    return evidence


def case_mn_cascade_2server_neg(product: Any) -> Dict[str, Any]:
    """2-server domain-change joint rollback, Format v1 Panel restore preflight refusal before stop, and teardown."""
    host = _host(product)
    pid_proc = host.podman.exec(host.target_name, ["systemctl", "show", "-p", "MainPID", "--value", "gowave.service"], check=True, timeout=30)
    pid_before = pid_proc.stdout.strip()

    # Joint rollback on domain-change fault restores both local Exit & dependent remote Entry Trunk
    fault_dropin = "/etc/systemd/system/gowave.service.d/99-cascade-fault.conf"
    fault_bin = "/usr/local/sbin/gowave-cascade-once-fail"
    fault_flag = "/run/gowave-cascade-once-fail.flag"
    alt_fail_reality = f"fail-{host.reality_domain}"
    host.add_dns_records({alt_fail_reality: {"A": [host.plan.target_ip]}})
    bad_arc = "/tmp/mn-bad-no-state.tar.gz"
    try:
        try:
            host.podman.exec_bash(
                host.target_name,
                f"""
cat > {fault_bin} <<'EOF'
#!/usr/bin/env bash
if [[ -f {fault_flag} ]]; then
    rm -f {fault_flag}
    exit 1
fi
exit 0
EOF
chmod 0755 {fault_bin}
touch {fault_flag}
mkdir -p /etc/systemd/system/gowave.service.d
printf '[Service]\\nExecStartPre=+{fault_bin}\\n' > {fault_dropin}
systemctl daemon-reload
""",
                check=True,
                timeout=30,
            )
            rc_fail, _, _ = _run_gowave_cli(
                product,
                f"domain-change {host.panel_domain} {alt_fail_reality}",
                extra_env=host.install_environment(),
            )
            require(MN_2SERVER_NEG_CASE_ID, rc_fail != 0, "Faulted domain-change unexpectedly succeeded")
        finally:
            host.podman.exec_bash(host.target_name, f"rm -f {fault_dropin} {fault_bin} {fault_flag} && systemctl daemon-reload", check=False, timeout=45)
            wait_for_node_sync(product)
        st_rb = _panel_state(product)
        require(
            MN_2SERVER_NEG_CASE_ID,
            st_rb["cascades"]["mn-b"]["trunk"]["exit_reality_sni"] == host.reality_domain,
            f"Joint rollback did not restore Entry Trunk SNI: {st_rb['cascades']['mn-b']['trunk']!r}",
        )

        pid_before = host.podman.exec(host.target_name, ["systemctl", "show", "-p", "MainPID", "--value", "gowave.service"], check=True, timeout=30).stdout.strip()

        # Construct empty-state incompatible archive inside target and confirm restore refuses without restarting Panel
        make_bad = host.podman.exec_bash(
            host.target_name,
            f"""
python3 - <<'PY'
import hashlib, io, json, sqlite3, tarfile, tempfile
from pathlib import Path

with tempfile.TemporaryDirectory() as td:
    db = Path(td) / "b0.db"
    conn = sqlite3.connect(str(db))
    conn.execute("CREATE TABLE config_profiles (uuid TEXT PRIMARY KEY, name TEXT, config TEXT);")
    conn.execute("CREATE TABLE nodes (uuid TEXT PRIMARY KEY, name TEXT, address TEXT, active_config_profile_uuid TEXT);")
    conn.commit()
    conn.close()
    raw = db.read_bytes()
    meta = {{"format_version": 1, "backup_type": "panel", "files": [{{"path": "opt/gowave/gowave.db", "sha256": hashlib.sha256(raw).hexdigest()}}]}}
    with tarfile.open("{bad_arc}", "w:gz") as tar:
        mb = json.dumps(meta).encode()
        ti = tarfile.TarInfo("meta.json"); ti.size = len(mb); tar.addfile(ti, io.BytesIO(mb))
        ti2 = tarfile.TarInfo("files/opt/gowave/gowave.db"); ti2.size = len(raw); ti2.mode = 0o600; tar.addfile(ti2, io.BytesIO(raw))
PY
""",
            check=True,
            timeout=60,
        )
        _ = make_bad
        res_bad = host.podman.exec(
            host.target_name,
            ["bash", f"{topology.REPO_IN_CONTAINER}/assets/backup/gowave-backup.sh", "restore", bad_arc, "--type", "panel"],
            check=False,
            timeout=60,
        )
        require(MN_2SERVER_NEG_CASE_ID, res_bad.returncode != 0, "Incompatible archive without state.json was accepted")
        pid_after = host.podman.exec(host.target_name, ["systemctl", "show", "-p", "MainPID", "--value", "gowave.service"], check=True, timeout=30).stdout.strip()
        require(MN_2SERVER_NEG_CASE_ID, pid_before == pid_after, f"gowave.service restarted during refused preflight ({pid_before} -> {pid_after})")
        rc_clean, out_clean, err_clean = _run_gowave_cli(product, "cascade remove mn-b --yes")
        require(MN_2SERVER_NEG_CASE_ID, rc_clean == 0, f"cascade remove mn-b failed: {out_clean}\n{err_clean}")
    finally:
        host.podman.exec(host.target_name, ["rm", "-f", bad_arc], check=False, timeout=20)
        if "mn-b" in (_panel_state(product).get("cascades") or {}):
            _run_gowave_cli(product, "cascade remove mn-b --yes")

    evidence: Dict[str, Any] = {}
    evidence["mn_restore_refused_before_stop"] = True
    evidence["mn_gowave_pid_unchanged"] = pid_before
    evidence["mn_cascade_cleaned"] = "mn-b" not in (_panel_state(product).get("cascades") or {})
    return evidence
