"""Podman E2E acceptance cases for server-dns-over-vless (AIO & Multi-Node)."""
from __future__ import annotations

from contextlib import contextmanager
from datetime import datetime
import json
from pathlib import Path
import shlex
import subprocess
import time
from typing import Any, Dict, Iterator, List, Optional, Sequence, Tuple
import uuid

from . import cascade_e2e, server_routing, topology
from .podman import Podman
from .runner import RunContext, require

AIO_CASE_ID = "AIO-SERVER-DNS"
AIO_NEG_CASE_ID = "AIO-SERVER-DNS-NEG"
MN_CASE_ID = "MN-SERVER-DNS"
MN_NEG_CASE_ID = "MN-SERVER-DNS-NEG"

GOWAVE_STATE_FILE = "/var/lib/gowave-auto-nginx/state.json"
GOWAVE_JOURNAL_FILE = "/var/lib/gowave-auto-nginx/recovery/journal.json"
SSH_KEY_IN_TARGET = "/root/.ssh/id_ed25519"
CA_IN_ENGINE = f"{topology.CA_MOUNT}/{topology.ISSUED_ROOT_NAME}"


def _read_panel_state(host: Any) -> Dict[str, Any]:
    cmd = f"cat {shlex.quote(GOWAVE_STATE_FILE)}"
    proc = host.podman.exec_bash(host.target_name, cmd, check=False, timeout=30)
    return json.loads(proc.stdout or "{}")


def _read_live_node_config(host: Any, container: str) -> Dict[str, Any]:
    script = (
        f"PYTHONPATH={topology.REPO_IN_CONTAINER} python3 -B -c "
        "'import json; from pathlib import Path; "
        "from modules.geodata_refresh import read_node_internal_config; "
        "print(json.dumps(read_node_internal_config(Path(\"/run/gowave-node\"))))'"
    )
    proc = host.podman.exec_bash(container, script, check=False, timeout=30)
    if proc.returncode != 0:
        raise RuntimeError(f"failed to read live config on {container}: {proc.stderr or proc.stdout}")
    return json.loads(proc.stdout or "{}")


def _core_identity(host: Any, container: str) -> str:
    """Return ``pid:starttime`` of the single running rw-core, or empty."""
    script = (
        f"PYTHONPATH={topology.REPO_IN_CONTAINER} python3 -B -m modules.server_routing_runtime core-instance"
    )
    proc = host.podman.exec_bash(container, script, check=False, timeout=30)
    return (proc.stdout or "").strip() if proc.returncode == 0 else ""


def wait_local_user_resync_window(host: Any, case_id: str, node_uuids: Any = None) -> None:
    selector = (
        "    local_uuid = json.load(stream)['localNodeUuid']\n"
        "    targets = [local_uuid]\n"
        if node_uuids is None
        else f"    targets = {list(node_uuids)!r}\n"
    )
    script = (
        f"PYTHONPATH={topology.REPO_IN_CONTAINER} python3 -B - {GOWAVE_STATE_FILE} <<'PY'\n"
        "import json, sys\n"
        "from modules.api_client import GoWaveClient\n"
        "with open(sys.argv[1]) as stream:\n"
        f"{selector}"
        "GoWaveClient.management(sys.argv[1]).wait_for_user_resync_window(targets)\n"
        "PY"
    )
    proc = host.podman.exec_bash(host.target_name, script, check=False, timeout=150)
    require(case_id, proc.returncode == 0, f"node user sync did not settle: {proc.stderr[-400:]}")


def _wait_live_node_dns(
    host: Any,
    container: str,
    expected_dns: Any,
    *,
    timeout_s: float = 90.0,
) -> Dict[str, Any]:
    """Wait for a restarted node to receive its profile and expose expected DNS."""
    deadline = time.time() + timeout_s
    last: Any = None
    while True:
        try:
            cfg = _read_live_node_config(host, container)
        except Exception as exc:
            last = exc
        else:
            if cfg.get("dns") == expected_dns:
                return cfg
            last = cfg.get("dns")
        if time.time() >= deadline:
            raise RuntimeError(
                f"node {container} did not restore dns {expected_dns!r} within {timeout_s:.0f}s (last={last!r})"
            )
        time.sleep(1.0)


def _event_timestamp(ev: Dict[str, Any]) -> float:
    raw = ev.get("ts")
    if raw is None:
        raw = ev.get("timestamp")
    try:
        return float(raw or 0.0)
    except (TypeError, ValueError):
        pass
    if isinstance(raw, str) and raw:
        try:
            return datetime.fromisoformat(raw.replace("Z", "+00:00")).timestamp()
        except ValueError:
            return 0.0
    return 0.0


def _read_dns_port53_queries(host: Any, *, since_ts: float = 0.0) -> List[Dict[str, Any]]:
    log_path = host.dns_query_log()
    if not log_path.is_file():
        return []
    out: List[Dict[str, Any]] = []
    for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        ts = _event_timestamp(ev)
        if ts >= since_ts or ts == 0.0:
            out.append(ev)
    return out


def _read_echo_requests(host: Any, *, since_ts: float = 0.0) -> List[Dict[str, Any]]:
    if host.echo_dir is None:
        return []
    log_path = host.echo_dir / "requests.jsonl"
    if not log_path.is_file():
        return []
    out: List[Dict[str, Any]] = []
    for line in log_path.read_text(encoding="utf-8", errors="replace").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            ev = json.loads(line)
        except ValueError:
            continue
        ts = _event_timestamp(ev)
        if ts >= since_ts or ts == 0.0:
            out.append(ev)
    return out


def _doh_queries_for_domain(events: Sequence[Dict[str, Any]], domain: str) -> List[Dict[str, Any]]:
    target = domain.rstrip(".").lower()
    return [ev for ev in events if str(ev.get("qname") or "").rstrip(".").lower() == target]


def _count_doh_by_group(events: Sequence[Dict[str, Any]]) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for ev in events:
        grp = str(ev.get("group") or "unknown")
        counts[grp] = counts.get(grp, 0) + 1
    return counts


def _doh_qtype_counts_for_domain(events: Sequence[Dict[str, Any]], domain: str) -> Dict[str, int]:
    counts: Dict[str, int] = {}
    for ev in _doh_queries_for_domain(events, domain):
        qtype = str(ev.get("qtype") or "unknown")
        counts[qtype] = counts.get(qtype, 0) + 1
    return counts


def _doh_groups_for_domain(events: Sequence[Dict[str, Any]], domain: str) -> set[str]:
    return {str(ev.get("group") or "") for ev in _doh_queries_for_domain(events, domain)}


def _doh_listeners_for_domain(events: Sequence[Dict[str, Any]], domain: str) -> set[str]:
    return {str(ev.get("listener") or "") for ev in _doh_queries_for_domain(events, domain)}


def _doh_clients_for_domain(events: Sequence[Dict[str, Any]], domain: str) -> set[str]:
    return {str(ev.get("client_ip") or "") for ev in _doh_queries_for_domain(events, domain)}


def _port53_count_for_domain(events: Sequence[Dict[str, Any]], domain: str) -> int:
    target = domain.rstrip(".").lower()
    return sum(
        1 for ev in events
        if str(ev.get("name") or ev.get("qname") or "").rstrip(".").lower() == target
    )


def _patch_node_country_code(host: Any, node_uuid: str, country_code: str) -> None:
    cmd = (
        f"PYTHONPATH={topology.REPO_IN_CONTAINER} python3 -B -c "
        "'import sys; from modules.api_client import GoWaveClient; "
        "c = GoWaveClient.management(sys.argv[1]); "
        "c.request(\"PATCH\", \"/api/nodes/\" + sys.argv[2], {\"countryCode\": sys.argv[3]})' "
        f"{shlex.quote(GOWAVE_STATE_FILE)} {shlex.quote(node_uuid)} {shlex.quote(country_code)}"
    )
    proc = host.podman.exec_bash(host.target_name, cmd, check=False, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(f"failed to patch node {node_uuid} countryCode={country_code!r}: {proc.stderr or proc.stdout}")


def _write_panel_state(host: Any, state_doc: Dict[str, Any]) -> Any:
    cmd = (
        f"PYTHONPATH={topology.REPO_IN_CONTAINER} python3 -B -c "
        "'import json, sys; from modules.api_client import atomic_write_state; "
        "atomic_write_state(json.loads(sys.argv[1]), sys.argv[2])' "
        f"{shlex.quote(json.dumps(state_doc))} {shlex.quote(GOWAVE_STATE_FILE)}"
    )
    return host.podman.exec_bash(host.target_name, cmd, check=False, timeout=30)


def _fetch_default_user_v2ray_json(host: Any) -> str:
    """Fetch default-user v2ray-json subscription directly from the Panel via engine_client."""
    script = (
        f"PYTHONPATH={topology.REPO_IN_CONTAINER} python3 -B -c "
        "'import sys; from modules.api_client import GoWaveClient; "
        "c = GoWaveClient.management(sys.argv[1]); "
        "u = c.get_user_by_username(\"default-user\"); "
        "print(u.get(\"shortUuid\") or \"\")' "
        f"{shlex.quote(GOWAVE_STATE_FILE)}"
    )
    proc = host.podman.exec_bash(host.target_name, script, check=False, timeout=60)
    short_uuid = (proc.stdout or "").strip().splitlines()[-1].strip() if (proc.stdout or "").strip() else ""
    if not short_uuid:
        raise RuntimeError(f"could not read default-user shortUuid: {proc.stderr or proc.stdout}")
    url = f"https://{host.panel_domain}/api/sub/{short_uuid}/v2ray-json"
    engine = host.engine_client()
    fetch_script = (
        "python3 -B -c "
        "'import ssl, sys, urllib.request; ctx = ssl.create_default_context(cafile=sys.argv[1]); "
        "req = urllib.request.Request(sys.argv[2], headers={\"User-Agent\": \"v2rayNG/1.9.39\"}); "
        "print(urllib.request.urlopen(req, context=ctx, timeout=30).read().decode(\"utf-8\"))' "
        f"{shlex.quote(CA_IN_ENGINE)} {shlex.quote(url)}"
    )
    res = host.podman.exec_bash(engine, fetch_script, check=False, timeout=60)
    if res.returncode != 0 or not (res.stdout or "").strip():
        raise RuntimeError(f"failed to fetch v2ray-json subscription: {res.stderr or res.stdout}")
    return res.stdout


def _probe_via_subscription(
    host: Any,
    sub_json: str,
    *,
    mode: str,
    dest_host: str,
    dest_port: int,
    remark_tokens: Sequence[str] = ("VLESS-REALITY",),
    exclude_tokens: Sequence[str] = (),
    sni_host: str = "",
    force_vless_route_id: Optional[int] = None,
    timeout_s: float = 15.0,
) -> Dict[str, Any]:
    """Run real pinned client Xray inside `engine_client` and send TCP, TLS-IP-SNI, or UDP-STUN traffic."""
    engine = host.engine_client()
    driver = r"""
import copy, hashlib, http.client, json, os, secrets, socket, ssl, struct, sys, tempfile, time, uuid
from pathlib import Path
sys.path.insert(0, "/harness" if os.path.isdir("/harness") else "/repo")
from tools.podman_e2e import subscription_probe, traffic_probe

params = json.loads(sys.stdin.read())
raw = params["sub_json"]
mode = params["mode"]
dest_host = params["dest_host"]
dest_port = int(params["dest_port"])
remark_tokens = params["remark_tokens"]
exclude_tokens = params["exclude_tokens"]
sni_host = params.get("sni_host") or ""
force_route = params.get("force_vless_route_id")
timeout_s = float(params.get("timeout_s") or 15.0)
ca_file = params["ca_file"]

_shape, profiles = subscription_probe.load_profiles(raw)
chosen = None
chosen_remark = ""
for prof in profiles:
    remarks = str(prof.get("remarks") or "")
    if remark_tokens and not all(tok in remarks for tok in remark_tokens):
        continue
    if exclude_tokens and any(tok in remarks for tok in exclude_tokens):
        continue
    chosen = copy.deepcopy(prof)
    chosen_remark = remarks
    break

if chosen is None:
    all_remarks = [str(p.get("remarks") or "") for p in profiles]
    print(json.dumps({"ok": False, "error": f"no matching profile for {remark_tokens} (excl {exclude_tokens}) in {all_remarks}"}))
    sys.exit(0)

prepared, _wrapped = subscription_probe.prepare_config(chosen, ca_file)
# Ensure pure domain-forwarding client config without local client DNS routing interference
socks_port = traffic_probe.free_loopback_port(set())
prepared["inbounds"] = [{
    "tag": "socks-in",
    "listen": "127.0.0.1",
    "port": socks_port,
    "protocol": "socks",
    "settings": {"udp": True, "auth": "noauth"},
}]
prepared.pop("routing", None)
prepared.pop("dns", None)

if force_route is not None:
    # Override UUID bytes 6..7 to test unauthorized vlessRoute mark (flat or legacy vnext)
    target_bytes = int(force_route).to_bytes(2, "big")
    rewritten_count = 0
    for ob in prepared.get("outbounds") or []:
        if isinstance(ob, dict) and ob.get("protocol") == "vless":
            ob_settings = ob.get("settings") if isinstance(ob.get("settings"), dict) else {}
            if "vnext" in ob_settings and "id" in ob_settings:
                print(json.dumps({"ok": False, "error": "outbound mixes legacy vnext and flat id for force_route"}))
                sys.exit(0)
            if "vnext" in ob_settings:
                vnext = ob_settings.get("vnext") or []
                if len(vnext) != 1 or not isinstance(vnext[0], dict):
                    print(json.dumps({"ok": False, "error": "ambiguous vnext entries for force_route"}))
                    sys.exit(0)
                users = vnext[0].get("users") or []
                if len(users) != 1 or not isinstance(users[0], dict) or not users[0].get("id"):
                    print(json.dumps({"ok": False, "error": "missing or ambiguous vnext user id for force_route"}))
                    sys.exit(0)
                holder = users[0]
            elif ob_settings.get("id"):
                holder = ob_settings
            else:
                continue
            orig_bytes = uuid.UUID(str(holder["id"])).bytes
            raw_b = bytearray(orig_bytes)
            raw_b[6:8] = target_bytes
            new_bytes = bytes(raw_b)
            if new_bytes[6:8] != target_bytes or new_bytes[6:8] == orig_bytes[6:8]:
                print(json.dumps({"ok": False, "error": "force_route did not change UUID bytes 6..7"}))
                sys.exit(0)
            if new_bytes[:6] != orig_bytes[:6] or new_bytes[8:] != orig_bytes[8:]:
                print(json.dumps({"ok": False, "error": "force_route modified unexpected UUID bytes"}))
                sys.exit(0)
            holder["id"] = str(uuid.UUID(bytes=new_bytes))
            rewritten_count += 1
    if rewritten_count == 0:
        print(json.dumps({"ok": False, "error": "no VLESS outbound UUID found to rewrite for force_route"}))
        sys.exit(0)

def socks5_connect(sock, host_str, port_int, is_ip=False):
    sock.sendall(b"\x05\x01\x00")
    if sock.recv(2) != b"\x05\x00":
        raise RuntimeError("SOCKS5 greeting failed")
    if is_ip:
        addr = socket.inet_pton(socket.AF_INET, host_str)
        req = b"\x05\x01\x00\x01" + addr + struct.pack("!H", port_int)
    else:
        hb = host_str.encode("ascii")
        req = b"\x05\x01\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", port_int)
    sock.sendall(req)
    hdr = sock.recv(4)
    if len(hdr) < 4 or hdr[1] != 0x00:
        rep = hdr[1] if len(hdr) >= 2 else -1
        raise RuntimeError(f"SOCKS5 connect rejected rep={rep}")
    atyp = hdr[3]
    if atyp == 1:
        sock.recv(6)
    elif atyp == 3:
        ln = sock.recv(1)[0]
        sock.recv(ln + 2)
    elif atyp == 4:
        sock.recv(18)

def socks5_udp_stun(proxy_port, host_str, port_int, timeout_val):
    ctrl = socket.create_connection(("127.0.0.1", proxy_port), timeout=timeout_val)
    ctrl.settimeout(timeout_val)
    try:
        ctrl.sendall(b"\x05\x01\x00")
        if ctrl.recv(2) != b"\x05\x00":
            raise RuntimeError("SOCKS5 UDP greeting failed")
        ctrl.sendall(b"\x05\x03\x00\x01\x00\x00\x00\x00\x00\x00")
        hdr = ctrl.recv(4)
        if len(hdr) < 4 or hdr[1] != 0x00:
            raise RuntimeError(f"SOCKS5 UDP associate rejected rep={hdr[1] if len(hdr) >= 2 else -1}")
        atyp = hdr[3]
        if atyp == 1:
            bnd = ctrl.recv(6)
            relay_ip = socket.inet_ntop(socket.AF_INET, bnd[:4])
            relay_port = struct.unpack("!H", bnd[4:6])[0]
        else:
            raise RuntimeError(f"Unexpected SOCKS5 UDP bind atyp={atyp}")
        if relay_ip in ("0.0.0.0", ""):
            relay_ip = "127.0.0.1"
        txid = secrets.token_bytes(12)
        stun_req = struct.pack("!HHI", 0x0001, 0, 0x2112A442) + txid
        hb = host_str.encode("ascii")
        udp_pkt = b"\x00\x00\x00\x03" + bytes([len(hb)]) + hb + struct.pack("!H", port_int) + stun_req
        udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        udp.settimeout(timeout_val)
        try:
            udp.sendto(udp_pkt, (relay_ip, relay_port))
            resp, _ = udp.recvfrom(4096)
        finally:
            udp.close()
        # Strip SOCKS5 UDP header
        r_atyp = resp[3]
        if r_atyp == 1:
            payload = resp[10:]
        elif r_atyp == 3:
            ln = resp[4]
            payload = resp[5 + ln + 2:]
        elif r_atyp == 4:
            payload = resp[22:]
        else:
            raise RuntimeError(f"Unexpected SOCKS5 UDP response atyp={r_atyp}")
        if len(payload) < 20 or struct.unpack("!H", payload[:2])[0] != 0x0101 or payload[8:20] != txid:
            raise RuntimeError("Invalid STUN Binding Response")
        # Parse XOR-MAPPED-ADDRESS (0x0020)
        mapped_ip = ""
        pos = 20
        while pos + 4 <= len(payload):
            atype, alen = struct.unpack("!HH", payload[pos:pos + 4])
            val = payload[pos + 4:pos + 4 + alen]
            if atype == 0x0020 and alen >= 8 and val[1] == 0x01:
                xip = struct.unpack("!I", val[4:8])[0] ^ 0x2112A442
                mapped_ip = socket.inet_ntop(socket.AF_INET, struct.pack("!I", xip))
            pos += 4 + ((alen + 3) & ~3)
        return {"ok": True, "source_ip": mapped_ip, "txid": txid.hex()}
    finally:
        ctrl.close()

with tempfile.TemporaryDirectory(prefix="sdns-cli-") as td:
    td_p = Path(td)
    cfg_p = td_p / "client.json"
    log_p = td_p / "client.log"
    pid_p = td_p / "client.pid"
    traffic_probe.write_private(cfg_p, json.dumps(prepared))
    with traffic_probe.Engine(
        [traffic_probe.XRAY_BINARY, "run", "-c", str(cfg_p)],
        log_p, pid_p, socks_port, "sdns-probe",
    ):
        try:
            if mode == "udp":
                res = socks5_udp_stun(socks_port, dest_host, dest_port, timeout_s)
                res["remark"] = chosen_remark
                print(json.dumps(res))
            else:
                req_id = f"sdns-{uuid.uuid4().hex[:12]}"
                body = f"payload-{req_id}\n".encode("utf-8")
                digest = hashlib.sha256(body).hexdigest()
                s = socket.create_connection(("127.0.0.1", socks_port), timeout=timeout_s)
                s.settimeout(timeout_s)
                try:
                    is_ip = (mode == "tls-ip-sni")
                    socks5_connect(s, dest_host, dest_port, is_ip=is_ip)
                    if mode == "tls-ip-sni":
                        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                        ctx.check_hostname = False
                        ctx.verify_mode = ssl.CERT_NONE
                        s = ctx.wrap_socket(s, server_hostname=sni_host)
                    req_raw = (
                        f"POST /traffic HTTP/1.1\r\n"
                        f"Host: {sni_host or dest_host}\r\n"
                        f"X-Request-Id: {req_id}\r\n"
                        f"X-Expect-SHA256: {digest}\r\n"
                        f"Content-Type: text/plain\r\n"
                        f"Content-Length: {len(body)}\r\n"
                        f"Connection: close\r\n\r\n"
                    ).encode("ascii") + body
                    s.sendall(req_raw)
                    chunks = []
                    while True:
                        data = s.recv(4096)
                        if not data:
                            break
                        chunks.append(data)
                finally:
                    s.close()
                raw_resp = b"".join(chunks)
                head, _, rbody = raw_resp.partition(b"\r\n\r\n")
                status_line = head.split(b"\r\n", 1)[0].decode("ascii", errors="replace")
                if " 200 " not in status_line:
                    raise RuntimeError(f"HTTP status not 200: {status_line!r}")
                parsed_body = json.loads(rbody.decode("utf-8"))
                print(json.dumps({
                    "ok": True,
                    "remark": chosen_remark,
                    "request_id": req_id,
                    "source_ip": parsed_body.get("source_ip") or "",
                    "body": parsed_body,
                }))
        except Exception as exc:
            print(json.dumps({
                "ok": False,
                "remark": chosen_remark,
                "stage": "delivery",
                "error": f"{type(exc).__name__}: {exc}",
            }))
"""
    payload = {
        "sub_json": sub_json,
        "mode": mode,
        "dest_host": dest_host,
        "dest_port": dest_port,
        "remark_tokens": list(remark_tokens),
        "exclude_tokens": list(exclude_tokens),
        "sni_host": sni_host,
        "force_vless_route_id": force_vless_route_id,
        "timeout_s": timeout_s,
        "ca_file": CA_IN_ENGINE,
    }
    proc = host.podman.exec(
        engine,
        ["python3", "-B", "-c", driver],
        input_text=json.dumps(payload),
        check=False,
        timeout=int(timeout_s) + 45,
    )
    out_lines = [ln for ln in (proc.stdout or "").splitlines() if ln.strip()]
    if not out_lines:
        return {"ok": False, "error": f"probe produced no output (rc={proc.returncode}): {proc.stderr}"}
    try:
        return json.loads(out_lines[-1])
    except ValueError:
        return {"ok": False, "error": f"unparseable probe output: {out_lines[-1][:300]}"}


def _probe_doh_port_result(
    host: Any, container: str, doh_ip: str, port: int, *, use_domain: bool = False,
) -> Tuple[bool, str]:
    """Synchronous real TLS DoH check executed directly on the target node with failure detail."""
    url = (
        f"https://{topology.DOH_DOMAIN_HOST}:{port}/dns-query"
        if use_domain
        else f"https://{doh_ip}:{port}/dns-query"
    )
    ip_mode = "pinned" if use_domain else "local"
    probe_doc = {
        "url": url,
        "ips": [doh_ip],
        "ipMode": ip_mode,
    }
    script = (
        f"PYTHONPATH={topology.REPO_IN_CONTAINER} python3 -B -c "
        "'import json, sys; from modules.server_dns import probe_doh_server; "
        "r = probe_doh_server(json.loads(sys.argv[1]), \"probe-intl.testbed.internal\", timeout_s=3.0); "
        "print(json.dumps(r)); sys.exit(0 if r.get(\"ok\") else 1)' "
        f"{shlex.quote(json.dumps(probe_doc))}"
    )
    proc = host.podman.exec_bash(container, script, check=False, timeout=20)
    detail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[-400:]
    return proc.returncode == 0, detail


def _probe_doh_port_from_node(host: Any, container: str, doh_ip: str, port: int, *, use_domain: bool = False) -> bool:
    """Synchronous real TLS DoH check executed directly on the target node."""
    return _probe_doh_port_result(host, container, doh_ip, port, use_domain=use_domain)[0]


def _probe_tcp_port_from_node(
    host: Any, container: str, doh_ip: str, port: int,
) -> Tuple[bool, str]:
    """TCP reachability probe from a pristine node container without Python installed."""
    script = (
        f"timeout 3 bash -c 'exec 3<>/dev/tcp/{doh_ip}/{port}' 2>&1"
    )
    proc = host.podman.exec_bash(container, script, check=False, timeout=20)
    detail = ((proc.stderr or "") + "\n" + (proc.stdout or "")).strip()[-400:]
    return proc.returncode == 0, detail


@contextmanager
def _doh_port_outage(
    host: Any,
    container: str,
    doh_ip: str,
    blocked_ports: Sequence[Tuple[int, bool]],
    healthy_ports: Sequence[Tuple[int, bool]],
    case_id: str,
    *,
    probe: str = "doh",
) -> Iterator[None]:
    """Block selected DoH ports on `container`, synchronously prove outage & healthy peers, and guarantee cleanup."""
    def probe_port(port: int, is_dom: bool) -> Tuple[bool, str]:
        if probe == "tcp":
            return _probe_tcp_port_from_node(host, container, doh_ip, port)
        return _probe_doh_port_result(host, container, doh_ip, port, use_domain=is_dom)

    in_container_iptables = host.podman.exec_bash(
        container, "command -v iptables >/dev/null 2>&1", check=False, timeout=20,
    ).returncode == 0
    netns_pid = ""
    if not in_container_iptables:
        inspect = host.podman._run(["inspect", "-f", "{{.State.Pid}}", container], check=False, timeout=30)
        netns_pid = (inspect.stdout or "").strip()
        require(case_id, netns_pid.isdigit(), f"cannot resolve {container} PID for netns iptables: {inspect.stderr}")

    def run_ipt(args: Sequence[str]) -> subprocess.CompletedProcess:
        if in_container_iptables:
            cmd = "iptables " + " ".join(shlex.quote(str(a)) for a in args)
            return host.podman.exec_bash(container, cmd, check=False, timeout=30)
        return subprocess.run(
            ["nsenter", "--target", netns_pid, "--net", "--", "iptables", *[str(a) for a in args]],
            capture_output=True, text=True, timeout=30,
        )

    def delete_rule(port: int) -> None:
        rule = ["-D", "OUTPUT", "-d", doh_ip, "-p", "tcp", "--dport", str(port),
                "-j", "REJECT", "--reject-with", "tcp-reset"]
        for _ in range(16):
            if run_ipt(rule).returncode != 0:
                break

    added: List[int] = []
    try:
        for port, _is_dom in blocked_ports:
            proc = run_ipt([
                "-I", "OUTPUT", "1", "-d", doh_ip, "-p", "tcp", "--dport", str(port),
                "-j", "REJECT", "--reject-with", "tcp-reset",
            ])
            require(case_id, proc.returncode == 0, f"failed to insert iptables block for {doh_ip}:{port}: {proc.stderr}")
            added.append(port)

        # Synchronous pre-probe proof from the node itself (Task 2.6):
        # blocked endpoints MUST fail, unaffected endpoints MUST succeed.
        for port, is_dom in blocked_ports:
            ok, _detail = probe_port(port, is_dom)
            require(
                case_id,
                not ok,
                f"pre-probe verification failed: blocked DoH port {doh_ip}:{port} still answered on {container}",
            )
        for port, is_dom in healthy_ports:
            ok, detail = probe_port(port, is_dom)
            require(
                case_id,
                ok,
                f"pre-probe verification failed: unaffected DoH port {doh_ip}:{port} failed on {container} ({detail})",
            )
        yield
    finally:
        cleanup_errors: List[str] = []
        for port in reversed(added):
            try:
                delete_rule(port)
            except Exception as exc:
                cleanup_errors.append(f"iptables delete failed for {port}: {exc}")
        check_rules = run_ipt(["-S", "OUTPUT"])
        for port in added:
            if f"--dport {port} " in (check_rules.stdout or ""):
                cleanup_errors.append(f"iptables rule for port {port} still present after cleanup")
        for port, is_dom in blocked_ports:
            recovered = False
            detail = ""
            for attempt in range(6):
                recovered, detail = probe_port(port, is_dom)
                if recovered:
                    break
                if attempt < 5:
                    time.sleep(0.5)
            if not recovered:
                cleanup_errors.append(
                    f"DoH port {doh_ip}:{port} did not recover after removing iptables block ({detail})"
                )
        require(case_id, not cleanup_errors, "DoH outage cleanup verification failed: " + "; ".join(cleanup_errors))


def _set_doh_zone(host: Any, *, ttl: int = 30, records: Optional[Dict[str, Any]] = None, group_records: Optional[Dict[str, Any]] = None, behaviors: Optional[Dict[str, Any]] = None) -> None:
    echo_ip = str(host.plan.data_echo_ip)
    base_records: Dict[str, Any] = {
        "probe-intl.testbed.internal": {"A": [echo_ip]},
        "probe-ru.ru": {"A": [echo_ip]},
        "probe-cn.cn": {"A": [echo_ip]},
        "irnic.ir": {"A": [echo_ip]},
        "echo.testbed.internal": {"A": [echo_ip]},
    }
    if records:
        base_records.update(records)
    host.write_doh_zone({
        "ttl": ttl,
        "records": base_records,
        "group_records": group_records or {},
        "listener_records": {},
        "behaviors": behaviors or {},
    })


def _discover_local_node_uuid(host: Any) -> str:
    st = _read_panel_state(host)
    return str(st.get("localNodeUuid") or "")


def _run_dns_cli(
    host: Any,
    args: Sequence[str],
    *,
    catalog_path: str = "",
    extra_env: Optional[Dict[str, str]] = None,
    timeout: int = 240,
) -> Any:
    env_bits = []
    if catalog_path:
        env_bits.append(f"GOWAVE_SERVER_DNS_CATALOG_FILE={shlex.quote(catalog_path)}")
    for k, v in (extra_env or {}).items():
        env_bits.append(f"{k}={shlex.quote(str(v))}")
    prefix = (" ".join(env_bits) + " ") if env_bits else ""
    quoted = " ".join(shlex.quote(str(a)) for a in args)
    cmd = f"{prefix}bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh dns {quoted}"
    return host.podman.exec_bash(host.target_name, cmd, check=False, timeout=timeout)


def _snapshot_profile_config(host: Any, profile_uuid: str, path: str) -> None:
    """Save one Panel profile config to a private file inside the target container."""
    script = (
        f"PYTHONPATH={topology.REPO_IN_CONTAINER} python3 -B -c "
        "'import json, os, sys; from modules.api_client import GoWaveClient; "
        "c = GoWaveClient.management(sys.argv[1]); "
        "p = c.get_config_profile(sys.argv[2]); "
        "fd = os.open(sys.argv[3], os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600); "
        "f = os.fdopen(fd, \"w\", encoding=\"utf-8\"); "
        "json.dump({\"uuid\": sys.argv[2], \"name\": p.get(\"name\"), \"config\": p.get(\"config\")}, f); f.close()' "
        f"{shlex.quote(GOWAVE_STATE_FILE)} {shlex.quote(profile_uuid)} {shlex.quote(path)}"
    )
    proc = host.podman.exec_bash(host.target_name, script, check=False, timeout=60)
    if proc.returncode != 0:
        raise RuntimeError(f"could not snapshot profile {profile_uuid}: {proc.stderr or proc.stdout}")


def _restore_profile_config_snapshot(host: Any, path: str) -> None:
    """Restore the Panel profile config saved by `_snapshot_profile_config` and remove it."""
    script = (
        f"PYTHONPATH={topology.REPO_IN_CONTAINER} python3 -B -c "
        "'import json, os, sys; from modules.api_client import GoWaveClient; "
        "d = json.load(open(sys.argv[2], encoding=\"utf-8\")); "
        "GoWaveClient.management(sys.argv[1]).patch_config_profile(d[\"uuid\"], d[\"name\"], d[\"config\"]); "
        "os.remove(sys.argv[2])' "
        f"{shlex.quote(GOWAVE_STATE_FILE)} {shlex.quote(path)}"
    )
    proc = host.podman.exec_bash(host.target_name, script, check=False, timeout=120)
    if proc.returncode != 0:
        raise RuntimeError(f"could not restore profile snapshot {path}: {proc.stderr or proc.stdout}")


def _start_aux_echo_receiver(
    host: Any,
    name: str,
    control_ip: str,
    data_ip: str,
    allow_sources: Sequence[str],
) -> None:
    """Start an echo endpoint that accepts payloads only from the given egress identities.

    The shared echo keeps its two-node allow list intact for MN-EGRESS; a case
    that adds a third egress identity gets its own receiver instead of widening
    the endpoint every other case relies on.
    """
    directory = host.context.secret_dir / f"echo-{name}"
    directory.mkdir(parents=True, exist_ok=True, mode=0o700)
    host.podman.run(
        name=name,
        image_alias=topology.FIXTURE_IMAGE,
        network=host.network,
        privileged=False,
        volumes=(
            f"{host._ca_dir}:{topology.CA_MOUNT}:ro,Z",
            f"{directory}:{topology.ECHO_MOUNT}:Z",
        ),
        command=(
            "python3", topology.ECHO_FIXTURE_SCRIPT,
            "--http-port", str(topology.ECHO_HTTP_PORT),
            "--udp-port", str(topology.ECHO_UDP_PORT),
            "--probe-udp-port", str(topology.ECHO_UDP_PROBE_PORT),
            "--control", f"{topology.ECHO_MOUNT}/control.json",
            "--log", f"{topology.ECHO_MOUNT}/requests.jsonl",
            *[
                option
                for source in allow_sources
                for option in ("--allow-source", source)
            ],
        ),
        systemd="false",
        extra_args=("--ip", control_ip, "--dns", host.plan.dns_ip),
    )
    host.started.append(name)
    host.podman.network_connect(name, host.data_network, ip=data_ip)
    host.podman.wait_tcp(name, "127.0.0.1", topology.ECHO_HTTP_PORT, timeout_seconds=60)


def _delete_panel_node_records(
    host: Any,
    node_name: str,
    node_address: str,
    node_domain: str,
    reality_domain: str,
) -> None:
    """Remove a test-created Node and its own profile/Hosts/Direct squad from the Panel API."""
    args = " ".join(shlex.quote(v) for v in (
        GOWAVE_STATE_FILE, node_name, node_address, node_domain, reality_domain,
    ))
    script = (
        f"PYTHONPATH={topology.REPO_IN_CONTAINER} python3 -B - {args} <<'PY'\n"
        "import json\n"
        "import sys\n"
        "from modules.api_client import GoWaveClient\n"
        "from modules.cascade import direct_node_squad_name, find_internal_squad_by_name\n"
        "\n"
        "state, name, address, domain, reality = sys.argv[1:6]\n"
        "client = GoWaveClient.management(state)\n"
        "record = next(\n"
        "    (n for n in client.list_nodes() if n.get('name') == name or n.get('address') == address),\n"
        "    None,\n"
        ")\n"
        "result = {'deleted': False}\n"
        "if record is not None:\n"
        "    uuid = record.get('uuid')\n"
        "    profile = record.get('configProfile') if isinstance(record.get('configProfile'), dict) else {}\n"
        "    profile_uuid = profile.get('activeConfigProfileUuid') or record.get('configProfileUuid')\n"
        "    for host in client.list_hosts():\n"
        "        inbound = host.get('inbound') if isinstance(host.get('inbound'), dict) else {}\n"
        "        belongs = (\n"
        "            (profile_uuid and (\n"
        "                host.get('configProfileUuid') == profile_uuid\n"
        "                or inbound.get('configProfileUuid') == profile_uuid\n"
        "            ))\n"
        "            or host.get('address') in (domain, reality)\n"
        "            or name in str(host.get('remark') or '')\n"
        "        )\n"
        "        if belongs:\n"
        "            client.delete_host(host.get('uuid'))\n"
        "    client.delete_node(uuid)\n"
        "    remaining = client.list_nodes()\n"
        "    still_used = any(\n"
        "        ((n.get('configProfile') or {}).get('activeConfigProfileUuid') == profile_uuid\n"
        "         or n.get('configProfileUuid') == profile_uuid)\n"
        "        for n in remaining\n"
        "    )\n"
        "    if profile_uuid and not still_used:\n"
        "        client.delete_config_profile(profile_uuid)\n"
        "    squad = find_internal_squad_by_name(client, direct_node_squad_name(name))\n"
        "    if squad is not None:\n"
        "        client.delete_internal_squad(squad.get('uuid'))\n"
        "    result = {'deleted': True, 'node_uuid': uuid, 'profile_uuid': profile_uuid}\n"
        "print(json.dumps(result))\n"
        "PY\n"
    )
    proc = host.podman.exec_bash(host.target_name, script, check=False, timeout=120)
    if proc.returncode != 0:
        raise RuntimeError(
            f"Panel node cleanup failed for {node_name}: {proc.stderr or proc.stdout}"
        )


def _cascade_probe_env_prefix(host: Any, state_doc: Dict[str, Any], receiver_host: str = "") -> str:
    """Controlled live-probe environment for cascade add on documentation-range data IPs."""
    mapping: Dict[str, str] = {}
    local_uuid = str(state_doc.get("localNodeUuid") or "")
    plan = host.plan
    for node in state_doc.get("nodes") or []:
        if not isinstance(node, dict):
            continue
        address = str(node.get("address") or "")
        uuid = str(node.get("uuid") or "")
        if (uuid and uuid == local_uuid) or address == "127.0.0.1":
            egress = str(plan.data_target_ip)
        elif address == str(plan.node_ip):
            egress = str(plan.data_node_ip)
        elif address == str(plan.second_node_ip):
            egress = str(plan.data_second_node_ip)
        else:
            continue
        for key in (uuid, str(node.get("name") or "")):
            if key:
                mapping[key] = egress
    env = {
        "GOWAVE_PROBE_RECEIVER_HOST": receiver_host or str(plan.data_echo_ip),
        "GOWAVE_PROBE_RECEIVER_TCP_PORT": str(topology.ECHO_HTTP_PORT),
        "GOWAVE_PROBE_RECEIVER_UDP_PORT": str(topology.ECHO_UDP_PORT),
        "GOWAVE_PROBE_EXPECTED_EGRESS": json.dumps(mapping, sort_keys=True),
        "GOWAVE_PROBE_PANEL_URL": f"https://{host.panel_domain}",
        "GOWAVE_PROBE_CA_FILE": f"{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}",
    }
    return " ".join(f"{key}={shlex.quote(value)}" for key, value in env.items())


def _fresh_aio_install_initial_dns_check(parent_host: Any, case_id: str) -> Dict[str, Any]:
    """Task 4.1 & 1.3: clean AIO container with confirmed RU and serverRouting=off proves initial DNS on first connection."""
    sub_ctx = RunContext(
        "aio",
        parent_host.context.artifact_dir / "fresh-aio-sdns",
        int(parent_host.context.remaining()),
        distribution=parent_host.distribution,
        campaign_id=parent_host.context.campaign_id,
    )
    sub_ctx.product_root = parent_host.context.product_root
    sub_ctx.harness_root = parent_host.context.harness_root
    sub_ctx.client_build_context = parent_host.context.client_build_context
    sub_ctx.client_cache_dir = parent_host.context.client_cache_dir
    if "product" in parent_host.context.environment:
        sub_ctx.environment["product"] = parent_host.context.environment["product"]
    sub_podman = Podman(sub_ctx)
    sub_podman.register_cleanup()
    parent_host.context.add_cleanup(sub_ctx.run_cleanup)
    fresh = topology.AioTopology(
        podman=sub_podman,
        distribution=parent_host.distribution,
        protocol_pack=1,
        local_country="RU",
    )
    try:
        fresh.create()
        doh = fresh.ensure_doh_fixture(trust_containers=[fresh.target_name])
        fresh.server_dns_catalog_in_container = doh["catalog_in_container"]
        outcome = fresh.install_must_succeed()
        require(case_id, outcome.ok, f"fresh RU AIO install failed: {outcome.tail()}")

        st = _read_panel_state(fresh)
        local_uuid = str(st.get("localNodeUuid") or "")
        sdns = (st.get("serverDns") or {}).get(local_uuid) or {}
        require(case_id, sdns.get("mode") == "auto" and sdns.get("status") == "active", f"fresh RU AIO serverDns not active: {sdns}")
        require(case_id, sdns.get("region") == "RU" and sdns.get("profileKind") == "combined", f"unexpected fresh RU serverDns: {sdns}")
        require(case_id, sdns.get("source") == "install-confirmed", f"unexpected source: {sdns}")

        live_cfg = _read_live_node_config(fresh, fresh.target_name)
        require(
            case_id,
            (live_cfg.get("routing") or {}).get("domainStrategy") == "IPIfNonMatch",
            f"standalone RU node with serverRouting=off must keep IPIfNonMatch, got {(live_cfg.get('routing') or {}).get('domainStrategy')!r}",
        )
        direct_ob = next((ob for ob in live_cfg.get("outbounds") or [] if isinstance(ob, dict) and ob.get("tag") == "DIRECT"), {})
        require(
            case_id,
            (((direct_ob.get("streamSettings") or {}).get("sockopt") or {}).get("domainStrategy") == "ForceIP"),
            f"DIRECT outbound must carry ForceIP on active DoH: {direct_ob}",
        )

        # First connection before ANY manual menu/CLI change:
        # `fresh-ru-<tag>.ru` -> RU local group only; `fresh-other-<tag>.ru.test` -> international only.
        tag = uuid.uuid4().hex[:8]
        ru_dom = f"fresh-{tag}.ru"
        other_dom = f"fresh-{tag}.ru.test"
        _set_doh_zone(fresh, ttl=30, records={
            ru_dom: {"A": [str(fresh.plan.data_echo_ip)]},
            other_dom: {"A": [str(fresh.plan.data_echo_ip)]},
        })
        sub_json = _fetch_default_user_v2ray_json(fresh)
        t0 = time.time() - 0.1
        res_ru = _probe_via_subscription(fresh, sub_json, mode="tcp", dest_host=ru_dom, dest_port=topology.ECHO_HTTP_PORT)
        res_other = _probe_via_subscription(fresh, sub_json, mode="tcp", dest_host=other_dom, dest_port=topology.ECHO_HTTP_PORT)
        t1 = time.time() + 0.1
        require(case_id, res_ru.get("ok"), f"first-connection RU domain failed on fresh AIO: {res_ru}")
        require(case_id, res_other.get("ok"), f"first-connection non-RU (.ru.test) failed on fresh AIO: {res_other}")
        require(case_id, res_ru.get("source_ip") == str(fresh.plan.data_target_ip), f"unexpected RU egress: {res_ru}")
        require(case_id, res_other.get("source_ip") == str(fresh.plan.data_target_ip), f"unexpected non-RU egress: {res_other}")

        events = fresh.read_doh_queries(since_ts=t0)
        require(case_id, _doh_groups_for_domain(events, ru_dom) == {"RU"}, f"RU domain queried wrong groups: {_doh_groups_for_domain(events, ru_dom)}")
        require(case_id, _doh_groups_for_domain(events, other_dom) == {"international"}, f".ru.test queried wrong groups: {_doh_groups_for_domain(events, other_dom)}")
        p53 = _read_dns_port53_queries(fresh, since_ts=t0)
        require(case_id, _port53_count_for_domain(p53, ru_dom) == 0 and _port53_count_for_domain(p53, other_dom) == 0, "OS port-53 DNS was queried during managed DoH")
        return {
            "fresh_aio_commit": fresh.context.environment.get("product", {}).get("commit", ""),
            "window": [round(t0, 3), round(t1, 3)],
            "doh_counts": _count_doh_by_group(events),
            "ru_domain_groups": sorted(_doh_groups_for_domain(events, ru_dom)),
            "other_domain_groups": sorted(_doh_groups_for_domain(events, other_dom)),
        }
    finally:
        sub_ctx.run_cleanup()


def _verify_geoip_two_points_and_positional_silence(host: Any, case_id: str) -> Dict[str, Any]:
    """Task 1.3: verify Setup Wizard & interactive Add Node query GeoIP while positional path makes 0 GeoIP calls."""
    geoip_script = (
        "set -Eeuo pipefail\n"
        "td=$(mktemp -d /tmp/sdns-geoip-XXXXXX)\n"
        "hits=\"$td/hits.log\"\n"
        "port_file=\"$td/port.txt\"\n"
        "python3 -B -u - \"$hits\" \"$port_file\" <<'PY' &\n"
        "import http.server, socketserver, sys\n"
        "hits_path, port_path = sys.argv[1], sys.argv[2]\n"
        "class H(http.server.BaseHTTPRequestHandler):\n"
        "    def do_GET(self):\n"
        "        with open(hits_path, 'a', encoding='utf-8') as f:\n"
        "            f.write(self.path + '\\n')\n"
        "        self.send_response(200)\n"
        "        self.send_header('Content-Type', 'text/plain')\n"
        "        self.end_headers()\n"
        "        self.wfile.write(b'RU\\n')\n"
        "    def log_message(self, *args):\n"
        "        pass\n"
        "srv = socketserver.TCPServer(('127.0.0.1', 0), H)\n"
        "with open(port_path, 'w', encoding='utf-8') as f:\n"
        "    f.write(str(srv.server_address[1]))\n"
        "srv.serve_forever()\n"
        "PY\n"
        "srv_pid=$!\n"
        "trap 'kill \"$srv_pid\" 2>/dev/null || true; rm -rf \"$td\"' EXIT\n"
        "for _ in $(seq 1 50); do [[ -s \"$port_file\" ]] && break; sleep 0.1; done\n"
        "port=$(cat \"$port_file\")\n"
        "export GOWAVE_COUNTRY_LOOKUP_URL=\"http://127.0.0.1:${port}/country\"\n"
        "export GOWAVE_COUNTRY_PROMPT_OUT=/dev/null\n"
        f"source {topology.REPO_IN_CONTAINER}/modules/wizard.sh\n"
        "set_wizard_language en\n"
        "export GOWAVE_COUNTRY_ASK=yes\n"
        "wiz_cc=$(wizard_local_exit_country local-node <<< '')\n"
        "hits_after_wiz=$(wc -l < \"$hits\")\n"
        "node_cc=$(bash -c \"$(country_lookup_command)\" | country_parse)\n"
        "hits_after_node=$(wc -l < \"$hits\")\n"
        "unset GOWAVE_COUNTRY_ASK\n"
        "pos_cc=$(wizard_local_exit_country local-node <<< '')\n"
        "hits_after_pos=$(wc -l < \"$hits\")\n"
        "python3 -B -c 'import json, sys; print(json.dumps({"
        "\"wiz_cc\": sys.argv[1], \"hits_after_wiz\": int(sys.argv[2]), "
        "\"node_cc\": sys.argv[3], \"hits_after_node\": int(sys.argv[4]), "
        "\"pos_cc\": sys.argv[5], \"hits_after_pos\": int(sys.argv[6])}))' "
        "\"$wiz_cc\" \"$hits_after_wiz\" \"$node_cc\" \"$hits_after_node\" \"$pos_cc\" \"$hits_after_pos\"\n"
    )
    proc = host.podman.exec_bash(host.target_name, geoip_script, check=False, timeout=45)
    require(case_id, proc.returncode == 0, f"GeoIP two-point check failed: {proc.stderr or proc.stdout}")
    res = json.loads((proc.stdout or "").strip().splitlines()[-1])
    require(
        case_id,
        res["wiz_cc"] == "RU" and res["hits_after_wiz"] == 1
        and res["node_cc"] == "RU" and res["hits_after_node"] == 2
        and res["pos_cc"] == "" and res["hits_after_pos"] == 2,
        f"GeoIP two-point / positional silence mismatch: {res}",
    )
    return res


def case_aio_server_dns(product: Any) -> Dict[str, Any]:
    """Positive AIO acceptance: positional no-country, GeoIP 2-points, fresh RU AIO 4.1, 3 domain sets, 5 modes incl. auto & menu d, TTL cache & flush, backup v1 (custom/auto/legacy)."""
    host = product.require_installed()
    evidence: Dict[str, Any] = {}

    # 1. Positional install without country code on main AIO host -> inactive with explicit diagnostic (1.3)
    st_init = _read_panel_state(host)
    local_uuid = _discover_local_node_uuid(host)
    require(AIO_CASE_ID, bool(local_uuid), "localNodeUuid missing on installed AIO host")
    init_dns = (st_init.get("serverDns") or {}).get(local_uuid) or {}
    require(
        AIO_CASE_ID,
        init_dns.get("mode") == "auto"
        and init_dns.get("status") == "inactive"
        and init_dns.get("source") == "unconfirmed"
        and "unconfirmed_country" in str(init_dns.get("reason") or ""),
        f"positional install without country should record inactive unconfirmed_country, got: {init_dns}",
    )
    evidence["positional_no_country"] = init_dns["reason"]
    evidence["geoip_two_points"] = _verify_geoip_two_points_and_positional_silence(host, AIO_CASE_ID)

    # 2. Fresh AIO clean container install with confirmed RU and serverRouting=off (4.1, 1.3, 1.4, 2.2)
    evidence["fresh_aio_ru"] = _fresh_aio_install_initial_dns_check(host, AIO_CASE_ID)

    # 3. Verify Setup Wizard plan summary EN/RU and Panel-only absence of local DNS profile (3.3)
    wiz_script = (
        f"set -Eeuo pipefail; source {topology.REPO_IN_CONTAINER}/modules/wizard.sh; "
        "set_wizard_language en; GOWAVE_PLAN_VARIANT=all-in-one; GOWAVE_PLAN_PANEL_NAME=panel.t.test; "
        "GOWAVE_PLAN_REALITY_NAME=real.t.test; GOWAVE_PLAN_EMAIL=a@b.test; GOWAVE_PLAN_LOCAL_PACK=1; "
        "GOWAVE_PLAN_SERVER_ROUTING_PRESET=off; "
        "out_aio=$(wizard_plan_summary); "
        "GOWAVE_PLAN_VARIANT=panel-only; out_po=$(wizard_plan_summary); "
        "set_wizard_language ru; GOWAVE_PLAN_VARIANT=all-in-one; out_ru=$(wizard_plan_summary); "
        "A=\"$out_aio\" P=\"$out_po\" R=\"$out_ru\" "
        "python3 -B -c 'import json, os; print(json.dumps({\"en_aio\": os.environ[\"A\"], \"en_po\": os.environ[\"P\"], \"ru_aio\": os.environ[\"R\"]}))'"
    )
    wiz_proc = host.podman.exec_bash(host.target_name, wiz_script, check=False, timeout=30)
    require(AIO_CASE_ID, wiz_proc.returncode == 0, f"wizard plan summary failed: {wiz_proc.stderr}")
    wiz_out = json.loads((wiz_proc.stdout or "").strip().splitlines()[-1])
    require(AIO_CASE_ID, "User-traffic DNS" in wiz_out["en_aio"], "EN wizard plan missing User-traffic DNS summary")
    require(AIO_CASE_ID, "Panel-only host has no local traffic node" in wiz_out["en_po"], "Panel-only wizard plan must not assign local node DNS")
    require(AIO_CASE_ID, "DNS пользовательского трафика" in wiz_out["ru_aio"], "RU wizard plan missing DNS summary")
    evidence["wizard_summary_en_ru"] = True

    # Start DoH fixture on main AIO host and capture initial OS DoT + subscription baselines
    doh = host.ensure_doh_fixture(trust_containers=[host.target_name])
    doh_ip = doh["doh_ip"]
    cat_path = doh["catalog_in_container"]
    resolved_before = host.podman.exec_bash(
        host.target_name,
        "cat /etc/systemd/resolved.conf /etc/systemd/resolved.conf.d/* 2>/dev/null || true",
        check=False,
        timeout=30,
    ).stdout
    sub_before = _fetch_default_user_v2ray_json(host)
    orig_state = _read_panel_state(host)
    tag = uuid.uuid4().hex[:8]
    bkp_legacy = f"{topology.BACKUP_STORE}/sdns-legacy-{tag}.tar.gz"
    bkp_custom = f"{topology.BACKUP_STORE}/sdns-custom-{tag}.tar.gz"
    bkp_auto = f"{topology.BACKUP_STORE}/sdns-auto-{tag}.tar.gz"

    try:
        # Take legacy Backup v1 (state without serverDns key) to verify legacy restore preserves absence (3.5)
        legacy_state = dict(orig_state)
        legacy_state.pop("serverDns", None)
        require(AIO_CASE_ID, _write_panel_state(host, legacy_state).returncode == 0, "failed to write legacy state")
        mk_leg = host.podman.exec_bash(
            host.target_name,
            f"bash {topology.REPO_IN_CONTAINER}/assets/backup/gowave-backup.sh backup {shlex.quote(bkp_legacy)}",
            check=False,
            timeout=180,
        )
        require(AIO_CASE_ID, _write_panel_state(host, orig_state).returncode == 0, "failed to restore original state")
        require(AIO_CASE_ID, mk_leg.returncode == 0, f"legacy backup creation failed: {mk_leg.stderr}")

        # 4. Interactive menu [d]: check + regional RU + international + custom (1 & 2 groups incl. IR split) + auto + system (3.3, 1.4, 3.6)
        chk0 = _run_dns_cli(host, ["check", local_uuid, "--json"], catalog_path=cat_path)
        require(AIO_CASE_ID, chk0.returncode == 0, f"dns check failed: {chk0.stderr}")
        chk0_doc = json.loads(chk0.stdout)
        require(AIO_CASE_ID, chk0_doc["nodes"][0]["probe"]["active"] is False, f"expected inactive probe before set: {chk0_doc}")

        menu_cmd = (
            f"GOWAVE_WIZARD_LANG=en GOWAVE_SERVER_DNS_CATALOG_FILE={shlex.quote(cat_path)} "
            f"bash -c 'source {topology.REPO_IN_CONTAINER}/gowave-auto.sh; set_wizard_language en; menu_dns_action' "
            f"<<'EOF'\n{local_uuid}\n3\nRU\ny\nEOF"
        )
        menu_ru = host.podman.exec_bash(host.target_name, menu_cmd, check=False, timeout=240)
        require(AIO_CASE_ID, menu_ru.returncode == 0, f"menu_dns_action regional RU failed: {menu_ru.stdout}\n{menu_ru.stderr}")

        # Test all 10 RU suffixes boundary + TTL caching + expiry (1.4, 2.3)
        ru_xn = f"idn-{tag}.xn--p1ai"
        ru_moscow = f"city-{tag}.moscow"
        non_ru_boundary = f"bnd-{tag}.ru.test"
        short_ttl_dom = f"short-{tag}.ru"
        _set_doh_zone(host, ttl=300, records={
            ru_xn: {"A": [str(host.plan.data_echo_ip)], "ttl": 300},
            ru_moscow: {"A": [str(host.plan.data_echo_ip)], "ttl": 300},
            non_ru_boundary: {"A": [str(host.plan.data_echo_ip)], "ttl": 300},
            short_ttl_dom: {"A": [str(host.plan.data_echo_ip)], "ttl": 2},
        })
        sub_json = _fetch_default_user_v2ray_json(host)
        # A background profile sync right after the menu apply can restart the
        # core and drop its DNS cache; a restart between the two probes is not
        # a cache miss, so the pair is re-measured on a settled core.
        ru_qtype_counts: Dict[str, int] = {}
        ru_groups: set[str] = set()
        for _attempt in range(3):
            before_identity = _core_identity(host, host.target_name)
            t_pair = time.time() - 0.1
            r1 = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=ru_xn, dest_port=topology.ECHO_HTTP_PORT)
            r2 = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=ru_xn, dest_port=topology.ECHO_HTTP_PORT)
            require(AIO_CASE_ID, r1.get("ok") and r2.get("ok"), f"xn--p1ai traffic failed: {(r1, r2)}")
            evs_pair = host.read_doh_queries(since_ts=t_pair)
            ru_qtype_counts = _doh_qtype_counts_for_domain(evs_pair, ru_xn)
            ru_groups = _doh_groups_for_domain(evs_pair, ru_xn)
            if _core_identity(host, host.target_name) == before_identity:
                break
        t0 = time.time() - 0.1
        r3 = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=ru_moscow, dest_port=topology.ECHO_HTTP_PORT)
        r4 = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=non_ru_boundary, dest_port=topology.ECHO_HTTP_PORT)
        r_ttl1 = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=short_ttl_dom, dest_port=topology.ECHO_HTTP_PORT)
        time.sleep(3.2)
        r_ttl2 = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=short_ttl_dom, dest_port=topology.ECHO_HTTP_PORT)
        require(AIO_CASE_ID, all(x.get("ok") for x in (r3, r4, r_ttl1, r_ttl2)), f"RU/TTL traffic failed: {(r3, r4, r_ttl1, r_ttl2)}")
        evs = host.read_doh_queries(since_ts=t0)
        require(AIO_CASE_ID, ru_groups == {"RU"}, f"xn--p1ai wrong groups: {ru_groups}")
        require(
            AIO_CASE_ID,
            ru_qtype_counts.get("A") == 1 and all(count == 1 for count in ru_qtype_counts.values()),
            f"expected cached single DoH query per qtype before TTL=300, got {ru_qtype_counts}",
        )
        require(AIO_CASE_ID, _doh_groups_for_domain(evs, ru_moscow) == {"RU"}, ".moscow wrong groups")
        require(AIO_CASE_ID, _doh_groups_for_domain(evs, non_ru_boundary) == {"international"}, ".ru.test boundary failed")
        ttl_qtype_counts = _doh_qtype_counts_for_domain(evs, short_ttl_dom)
        require(
            AIO_CASE_ID,
            ttl_qtype_counts.get("A") == 2,
            f"expected re-query of A after TTL=2 expiry, got {ttl_qtype_counts}",
        )
        evidence["ttl_cache_and_expiry"] = True

        # 4c. DNS region CN while serverRouting=RU -> complete independence (1.4, 3.1)
        sr_ru_cmd = f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh routing set {shlex.quote(local_uuid)} --preset RU --yes"
        sr_ru = host.podman.exec_bash(host.target_name, sr_ru_cmd, check=False, timeout=240)
        require(AIO_CASE_ID, sr_ru.returncode == 0, f"routing set RU failed: {sr_ru.stderr}")
        st_after_sr = _read_panel_state(host)
        require(AIO_CASE_ID, (st_after_sr.get("serverDns") or {}).get(local_uuid, {}).get("region") == "RU", "serverDns lost after routing set RU")

        set_cn = _run_dns_cli(host, ["set", local_uuid, "regional", "CN", "--yes"], catalog_path=cat_path)
        require(AIO_CASE_ID, set_cn.returncode == 0, f"dns set regional CN failed: {set_cn.stderr}")
        cn_dom = "baidu.com"
        _set_doh_zone(host, ttl=300, records={cn_dom: {"A": [str(host.plan.data_echo_ip)]}, ru_xn: {"A": [str(host.plan.data_echo_ip)]}})
        wait_local_user_resync_window(host, AIO_CASE_ID)
        t_cn = time.time() - 0.1
        rcn = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=cn_dom, dest_port=topology.ECHO_HTTP_PORT)
        rru_on_cn = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=ru_xn, dest_port=topology.ECHO_HTTP_PORT)
        require(AIO_CASE_ID, rcn.get("ok") and rru_on_cn.get("ok"), f"CN-DNS+RU-routing traffic failed: {rcn}, {rru_on_cn}")
        evs_cn = host.read_doh_queries(since_ts=t_cn)
        require(AIO_CASE_ID, _doh_groups_for_domain(evs_cn, cn_dom) == {"CN"}, f"geosite:cn did not use CN group: {_doh_groups_for_domain(evs_cn, cn_dom)}")
        require(AIO_CASE_ID, _doh_groups_for_domain(evs_cn, ru_xn) == {"international"}, f"RU domain under CN DNS should use international, got {_doh_groups_for_domain(evs_cn, ru_xn)}")

        sr_off_cmd = f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh routing disable {shlex.quote(local_uuid)} --yes"
        sr_off = host.podman.exec_bash(host.target_name, sr_off_cmd, check=False, timeout=240)
        require(AIO_CASE_ID, sr_off.returncode == 0, f"routing disable failed: {sr_off.stderr}")
        require(AIO_CASE_ID, (_read_panel_state(host).get("serverDns") or {}).get(local_uuid, {}).get("region") == "CN", "CN DNS lost after routing disable")

        # 4d. Custom 2-group split with region=IR + cache flush before TTL=300 + Backup v1 restore (1.4, 3.5, 3.6)
        custom_a_url = f"https://{doh_ip}:{doh['ports']['custom-a']}/dns-query"
        custom_b_url = f"https://{doh_ip}:{doh['ports']['custom-b']}/dns-query"
        set_cust_split = _run_dns_cli(
            host,
            ["set", local_uuid, "custom", "--servers", custom_b_url, "--region", "IR", "--local-servers", custom_a_url, "--yes"],
            catalog_path=cat_path,
        )
        require(AIO_CASE_ID, set_cust_split.returncode == 0, f"custom IR split failed: {set_cust_split.stderr}")
        ir_dom = f"split-{tag}.ir"
        ir_bnd = f"split-{tag}.ir.test"
        cache_dom = f"flush-{tag}.example.test"
        _set_doh_zone(host, ttl=300, records={
            ir_dom: {"A": [str(host.plan.data_echo_ip)], "ttl": 300},
            ir_bnd: {"A": [str(host.plan.data_echo_ip)], "ttl": 300},
            cache_dom: {"A": [str(host.plan.data_echo_ip)], "ttl": 300},
        })
        wait_local_user_resync_window(host, AIO_CASE_ID)
        t_ir = time.time() - 0.1
        for domain in (ir_dom, ir_bnd, cache_dom):
            result = _probe_via_subscription(
                host, sub_json, mode="tcp", dest_host=domain, dest_port=topology.ECHO_HTTP_PORT,
            )
            require(AIO_CASE_ID, result.get("ok"), f"custom IR split traffic failed for {domain}: {result.get('error')}")
        evs_ir = host.read_doh_queries(since_ts=t_ir)
        require(AIO_CASE_ID, _doh_groups_for_domain(evs_ir, ir_dom) == {"custom-a"}, f"domain:ir did not hit custom-a: {evs_ir}")
        require(AIO_CASE_ID, _doh_groups_for_domain(evs_ir, ir_bnd) == {"custom-b"}, f".ir.test did not hit custom-b: {evs_ir}")
        require(AIO_CASE_ID, _doh_groups_for_domain(evs_ir, cache_dom) == {"custom-b"}, "cache_dom did not hit custom-b")

        b_cmd = f"bash {topology.REPO_IN_CONTAINER}/assets/backup/gowave-backup.sh backup {shlex.quote(bkp_custom)}"
        b_proc = host.podman.exec_bash(host.target_name, b_cmd, check=False, timeout=180)
        require(AIO_CASE_ID, b_proc.returncode == 0, f"backup v1 failed: {b_proc.stderr}")

        set_cust_single = _run_dns_cli(
            host,
            ["set", local_uuid, "custom", "--servers", custom_a_url, "--yes"],
            catalog_path=cat_path,
        )
        require(AIO_CASE_ID, set_cust_single.returncode == 0, f"custom single failed: {set_cust_single.stderr}")
        wait_local_user_resync_window(host, AIO_CASE_ID)
        require(AIO_CASE_ID, time.time() - t_ir < 300, "profile switch exceeded the cache TTL before the probe")
        t_flush = time.time() - 0.1
        rcache2 = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=cache_dom, dest_port=topology.ECHO_HTTP_PORT)
        require(AIO_CASE_ID, rcache2.get("ok"), f"post-switch probe failed: {rcache2}")
        evs_flush = host.read_doh_queries(since_ts=t_flush)
        require(
            AIO_CASE_ID,
            _doh_groups_for_domain(evs_flush, cache_dom) == {"custom-a"},
            f"cache survived profile change before TTL=300: expected custom-a, got {_doh_groups_for_domain(evs_flush, cache_dom)}",
        )
        evidence["cache_flush_on_switch"] = True

        r_cmd = f"bash {topology.REPO_IN_CONTAINER}/assets/backup/gowave-backup.sh restore {shlex.quote(bkp_custom)}"
        r_proc = host.podman.exec_bash(host.target_name, r_cmd, check=False, timeout=240)
        require(AIO_CASE_ID, r_proc.returncode == 0, f"backup restore failed: {r_proc.stderr}")
        st_rest = _read_panel_state(host)
        rest_dns = (st_rest.get("serverDns") or {}).get(local_uuid) or {}
        require(AIO_CASE_ID, rest_dns.get("profileKind") == "custom-split" and rest_dns.get("region") == "IR", f"restored serverDns mismatch: {rest_dns}")
        wait_local_user_resync_window(host, AIO_CASE_ID)
        require(AIO_CASE_ID, time.time() - t_flush < 300, "restore exceeded the cache TTL before the probe")
        t_rflush = time.time() - 0.1
        rcache3 = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=cache_dom, dest_port=topology.ECHO_HTTP_PORT)
        require(AIO_CASE_ID, rcache3.get("ok"), f"post-restore probe failed: {rcache3}")
        evs_rflush = host.read_doh_queries(since_ts=t_rflush)
        require(
            AIO_CASE_ID,
            _doh_groups_for_domain(evs_rflush, cache_dom) == {"custom-b"},
            f"cache survived backup restore before TTL=300: expected custom-b, got {_doh_groups_for_domain(evs_rflush, cache_dom)}",
        )
        evidence["backup_v1_restore_and_cache_flush"] = True

        # 4e. 5th mode: explicit return to `auto` using stored node countryCode=RU + Backup v1 restore for `auto` and legacy (3.3, 3.5, 3.6)
        _patch_node_country_code(host, local_uuid, "RU")
        set_auto = _run_dns_cli(host, ["set", local_uuid, "auto", "--yes"], catalog_path=cat_path)
        require(AIO_CASE_ID, set_auto.returncode == 0, f"dns set auto (RU) failed: {set_auto.stdout}\n{set_auto.stderr}")
        st_auto = _read_panel_state(host)
        auto_dns = (st_auto.get("serverDns") or {}).get(local_uuid) or {}
        require(
            AIO_CASE_ID,
            auto_dns.get("mode") == "auto" and auto_dns.get("status") == "active" and auto_dns.get("region") == "RU",
            f"explicit return to auto did not activate RU combined profile: {auto_dns}",
        )
        auto_ru_dom = f"autoru-{tag}.ru"
        _set_doh_zone(host, ttl=300, records={
            auto_ru_dom: {"A": [str(host.plan.data_echo_ip)], "ttl": 300},
            ru_xn: {"A": [str(host.plan.data_echo_ip)], "ttl": 300},
        })
        wait_local_user_resync_window(host, AIO_CASE_ID)
        t_auto = time.time() - 0.1
        r_auto = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=auto_ru_dom, dest_port=topology.ECHO_HTTP_PORT)
        require(AIO_CASE_ID, r_auto.get("ok"), f"auto RU probe failed: {r_auto}")
        require(AIO_CASE_ID, _doh_groups_for_domain(host.read_doh_queries(since_ts=t_auto), auto_ru_dom) == {"RU"}, "auto RU did not hit RU group")

        b_auto_cmd = f"bash {topology.REPO_IN_CONTAINER}/assets/backup/gowave-backup.sh backup {shlex.quote(bkp_auto)}"
        require(AIO_CASE_ID, host.podman.exec_bash(host.target_name, b_auto_cmd, check=False, timeout=180).returncode == 0, "auto backup v1 failed")

        # 4f. International & System modes + unchanged OS DoT & subscriptions (3.3)
        set_intl = _run_dns_cli(host, ["set", local_uuid, "international", "--yes"], catalog_path=cat_path)
        require(AIO_CASE_ID, set_intl.returncode == 0, f"dns set international failed: {set_intl.stderr}")
        wait_local_user_resync_window(host, AIO_CASE_ID)
        t_in = time.time() - 0.1
        rin = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=ru_xn, dest_port=topology.ECHO_HTTP_PORT)
        require(AIO_CASE_ID, rin.get("ok"), f"international mode probe failed: {rin}")
        require(AIO_CASE_ID, _doh_groups_for_domain(host.read_doh_queries(since_ts=t_in), ru_xn) == {"international"}, "international mode did not route .ru to international")

        set_sys = _run_dns_cli(host, ["set", local_uuid, "system", "--yes"], catalog_path=cat_path)
        require(AIO_CASE_ID, set_sys.returncode == 0, f"dns set system failed: {set_sys.stderr}")
        require(AIO_CASE_ID, "without Xray DoH group separation" in (set_sys.stdout or ""), "system mode missing separation warning")
        live_sys = _read_live_node_config(host, host.target_name)
        require(AIO_CASE_ID, not live_sys.get("dns"), f"system mode left dns block: {live_sys.get('dns')}")
        direct_sys = next((ob for ob in live_sys.get("outbounds") or [] if isinstance(ob, dict) and ob.get("tag") == "DIRECT"), {})
        require(
            AIO_CASE_ID,
            not (((direct_sys.get("streamSettings") or {}).get("sockopt") or {}).get("domainStrategy")),
            f"system mode left ForceIP on DIRECT: {direct_sys}",
        )

        # Restore `auto` backup (must preserve source/region/groups without GeoIP) then `legacy` backup (must not invent serverDns) (3.5)
        r_auto_cmd = (
            f"GOWAVE_COUNTRY_LOOKUP_URL=http://127.0.0.1:1/unreachable "
            f"bash {topology.REPO_IN_CONTAINER}/assets/backup/gowave-backup.sh restore {shlex.quote(bkp_auto)}"
        )
        require(AIO_CASE_ID, host.podman.exec_bash(host.target_name, r_auto_cmd, check=False, timeout=240).returncode == 0, "auto backup restore failed")
        st_rauto = _read_panel_state(host)
        rauto_dns = (st_rauto.get("serverDns") or {}).get(local_uuid) or {}
        require(
            AIO_CASE_ID,
            rauto_dns.get("mode") == "auto"
            and rauto_dns.get("region") == "RU"
            and rauto_dns.get("source") == auto_dns.get("source")
            and rauto_dns.get("localServers") == auto_dns.get("localServers")
            and rauto_dns.get("internationalServers") == auto_dns.get("internationalServers"),
            f"auto backup restore altered source/region/groups: before={auto_dns}, after={rauto_dns}",
        )

        r_leg_cmd = f"bash {topology.REPO_IN_CONTAINER}/assets/backup/gowave-backup.sh restore {shlex.quote(bkp_legacy)}"
        require(AIO_CASE_ID, host.podman.exec_bash(host.target_name, r_leg_cmd, check=False, timeout=240).returncode == 0, "legacy backup restore failed")
        st_rleg = _read_panel_state(host)
        require(AIO_CASE_ID, "serverDns" not in st_rleg or not st_rleg.get("serverDns"), f"legacy backup restore invented serverDns: {st_rleg.get('serverDns')}")
        evidence["backup_v1_auto_and_legacy_restored"] = True

        # Verify OS DoT and client subscriptions untouched
        resolved_after = host.podman.exec_bash(
            host.target_name,
            "cat /etc/systemd/resolved.conf /etc/systemd/resolved.conf.d/* 2>/dev/null || true",
            check=False,
            timeout=30,
        ).stdout
        require(AIO_CASE_ID, resolved_before == resolved_after, "OS DoT / systemd-resolved configuration was modified")
        sub_after = _fetch_default_user_v2ray_json(host)
        require(AIO_CASE_ID, json.loads(sub_before) == json.loads(sub_after), "client subscriptions were modified by node DNS changes")
        evidence["os_dot_and_subscriptions_unchanged"] = True
    finally:
        _patch_node_country_code(host, local_uuid, "")
        _run_dns_cli(host, ["set", local_uuid, "system", "--yes"], catalog_path=cat_path)
        _write_panel_state(host, orig_state)
        rm_bkp_cmd = f"rm -f {shlex.quote(bkp_legacy)} {shlex.quote(bkp_custom)} {shlex.quote(bkp_auto)}"
        host.podman.exec_bash(host.target_name, rm_bkp_cmd, check=False, timeout=30)
    return evidence


def case_aio_server_dns_neg(product: Any) -> Dict[str, Any]:
    """Negative & failure-isolation AIO acceptance: IR manual/auto & custom validation, TCP+UDP outage isolation with 2.6 sync proof, blocks before/after DNS, routeOnly IP+SNI, rollback-at-message & INCOMPLETE, legacy unmanaged preservation."""
    host = product.require_installed()
    evidence: Dict[str, Any] = {}
    doh = host.ensure_doh_fixture(trust_containers=[host.target_name])
    doh_ip = doh["doh_ip"]
    cat_path = doh["catalog_in_container"]
    local_uuid = _discover_local_node_uuid(host)
    orig_state = _read_panel_state(host)
    tag = uuid.uuid4().hex[:8]
    rules_file = f"/tmp/sdns-rules-{tag}.json"

    try:
        # 1. Refusal of IR (manual & auto), empty groups, credentials, bad schemes, private/loopback/service literal & domain IPs BEFORE connect (1.2, 2.1, 3.6)
        host.add_dns_records({"private-doh.testbed.internal": {"A": ["127.0.0.1"]}})
        secret_pw = "TopSecretDohCred999"
        bad_invocations = [
            (["set", local_uuid, "regional", "IR", "--yes"], "IR unverified manual refusal"),
            (["set", local_uuid, "custom", "--servers", f"https://u:{secret_pw}@{doh_ip}:{doh['ports']['custom-a']}/dns-query", "--yes"], "credentials refusal"),
            (["set", local_uuid, "custom", "--servers", f"http://{doh_ip}:{doh['ports']['custom-a']}/dns-query", "--yes"], "http scheme refusal"),
            (["set", local_uuid, "custom", "--servers", f"tls://{doh_ip}:853", "--yes"], "tls scheme refusal"),
            (["set", local_uuid, "custom", "--servers", "https://127.0.0.1/dns-query", "--yes"], "loopback IP refusal"),
            (["set", local_uuid, "custom", "--servers", "https://10.0.0.1/dns-query", "--yes"], "private 10/8 refusal"),
            (["set", local_uuid, "custom", "--servers", "https://100.64.0.1/dns-query", "--yes"], "CGNAT refusal"),
            (["set", local_uuid, "custom", "--servers", "https://169.254.169.254/dns-query", "--yes"], "link-local refusal"),
            (["set", local_uuid, "custom", "--servers", "https://private-doh.testbed.internal/dns-query", "--yes"], "domain-to-loopback refusal"),
            (["set", local_uuid, "custom", "--servers", f"https://{doh_ip}:{doh['ports']['custom-a']}/dns-query", "--region", "RU", "--yes"], "empty local group refusal"),
            (["set", local_uuid, "custom", "--servers", f"https://{doh_ip}:{doh['ports']['untrusted']}/dns-query", "--yes"], "untrusted TLS refusal"),
        ]
        for cli_args, label in bad_invocations:
            proc = _run_dns_cli(host, cli_args, catalog_path=cat_path)
            combined = (proc.stdout or "") + "\n" + (proc.stderr or "")
            require(AIO_NEG_CASE_ID, proc.returncode != 0, f"{label} unexpectedly succeeded: {combined}")
            require(AIO_NEG_CASE_ID, secret_pw not in combined, f"secret leaked in error output for {label}")

        # Automatic IR refusal when node countryCode=IR (1.2, 3.6)
        _patch_node_country_code(host, local_uuid, "IR")
        auto_ir = _run_dns_cli(host, ["set", local_uuid, "auto", "--yes"], catalog_path=cat_path)
        auto_ir_out = (auto_ir.stdout or "") + "\n" + (auto_ir.stderr or "")
        require(AIO_NEG_CASE_ID, auto_ir.returncode != 0 and "IR" in auto_ir_out, f"auto IR must fail closed with explanation: {auto_ir_out}")
        _patch_node_country_code(host, local_uuid, "")
        evidence["invalid_inputs_and_tls_rejected"] = len(bad_invocations) + 1

        # 2. Activate regional RU + blockDomains + blockIps to verify fail-closed isolation, blocks before/after DNS, and routeOnly IP+SNI (2.3, 2.4, 2.6)
        set_ru = _run_dns_cli(host, ["set", local_uuid, "regional", "RU", "--yes"], catalog_path=cat_path)
        require(AIO_NEG_CASE_ID, set_ru.returncode == 0, f"failed to set regional RU: {set_ru.stderr}")

        blocked_dom = f"blocked-{tag}.example.test"
        bad_ip_dom = f"badip-{tag}.example.test"
        priv_ip_dom = f"privip-{tag}.example.test"
        sni_only_dom = f"sniff-{tag}.ru"
        blocked_target_ip = str(host.plan.data_third_node_ip)
        write_rules_cmd = (
            f"cat > {shlex.quote(rules_file)} <<'EOF'\n"
            + json.dumps({"blockDomains": [f"full:{blocked_dom}"], "blockIps": [f"{blocked_target_ip}/32"]})
            + "\nEOF"
        )
        host.podman.exec_bash(host.target_name, write_rules_cmd, check=False, timeout=30)
        sr_blk_cmd = f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh routing set {shlex.quote(local_uuid)} --preset off --rules-file {shlex.quote(rules_file)} --yes"
        sr_blk = host.podman.exec_bash(host.target_name, sr_blk_cmd, check=False, timeout=240)
        require(AIO_NEG_CASE_ID, sr_blk.returncode == 0, f"failed to set block rules: {sr_blk.stderr}")

        ru_failover = f"fo-ru-{tag}.ru"
        ru_total = f"down-ru-{tag}.ru"
        intl_failover = f"fo-in-{tag}.example.test"
        intl_total = f"down-in-{tag}.example.test"
        _set_doh_zone(host, ttl=30, records={
            ru_failover: {"A": [str(host.plan.data_echo_ip)]},
            ru_total: {"A": [str(host.plan.data_echo_ip)]},
            intl_failover: {"A": [str(host.plan.data_echo_ip)]},
            intl_total: {"A": [str(host.plan.data_echo_ip)]},
            "doubleclick.net": {"A": [str(host.plan.data_echo_ip)]},
            blocked_dom: {"A": [str(host.plan.data_echo_ip)]},
            bad_ip_dom: {"A": [blocked_target_ip]},
            priv_ip_dom: {"A": ["127.0.0.1"]},
            sni_only_dom: {"A": ["198.51.101.99"]},
        })
        sub_json = _fetch_default_user_v2ray_json(host)

        wait_local_user_resync_window(host, AIO_NEG_CASE_ID)
        # 2a. RU primary down -> TCP & UDP failover to ru-secondary; RU total down -> TCP & UDP fail closed (0 intl, 0 port-53)
        p_ru1, p_ru2 = doh["ports"]["ru-primary"], doh["ports"]["ru-secondary"]
        p_in1, p_in2 = doh["ports"]["intl-primary"], doh["ports"]["intl-secondary"]
        with _doh_port_outage(host, host.target_name, doh_ip, [(p_ru1, True)], [(p_ru2, True), (p_in1, False)], AIO_NEG_CASE_ID):
            t_fo = time.time() - 0.1
            tcp_ok = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=ru_failover, dest_port=topology.ECHO_HTTP_PORT)
            udp_ok = _probe_via_subscription(host, sub_json, mode="udp", dest_host=ru_failover, dest_port=topology.ECHO_UDP_PROBE_PORT)
            require(AIO_NEG_CASE_ID, tcp_ok.get("ok") and udp_ok.get("ok"), f"RU primary->secondary failover failed: tcp={tcp_ok}, udp={udp_ok}")
            require(AIO_NEG_CASE_ID, _doh_listeners_for_domain(host.read_doh_queries(since_ts=t_fo), ru_failover) == {"ru-secondary"}, "failover did not hit ru-secondary")

        with _doh_port_outage(host, host.target_name, doh_ip, [(p_ru1, True), (p_ru2, True)], [(p_in1, False), (p_in2, False)], AIO_NEG_CASE_ID):
            t_dn = time.time() - 0.1
            tcp_dn = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=ru_total, dest_port=topology.ECHO_HTTP_PORT, timeout_s=8.0)
            udp_dn = _probe_via_subscription(host, sub_json, mode="udp", dest_host=ru_total, dest_port=topology.ECHO_UDP_PROBE_PORT, timeout_s=8.0)
            require(AIO_NEG_CASE_ID, not tcp_dn.get("ok") and not udp_dn.get("ok"), f"RU total outage must fail closed: tcp={tcp_dn}, udp={udp_dn}")
            evs_dn = host.read_doh_queries(since_ts=t_dn)
            require(AIO_NEG_CASE_ID, len(_doh_queries_for_domain(evs_dn, ru_total)) == 0, f"RU total outage leaked query to another DoH group: {evs_dn}")
            require(AIO_NEG_CASE_ID, _port53_count_for_domain(_read_dns_port53_queries(host, since_ts=t_dn), ru_total) == 0, "RU total outage fell back to OS port-53 DNS")

        # 2b. International primary down -> TCP & UDP failover to intl-secondary; International total down -> fail closed (0 RU, 0 port-53)
        with _doh_port_outage(host, host.target_name, doh_ip, [(p_in1, False)], [(p_in2, False), (p_ru1, True)], AIO_NEG_CASE_ID):
            t_ifo = time.time() - 0.1
            tcp_ok = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=intl_failover, dest_port=topology.ECHO_HTTP_PORT)
            udp_ok = _probe_via_subscription(host, sub_json, mode="udp", dest_host=intl_failover, dest_port=topology.ECHO_UDP_PROBE_PORT)
            require(AIO_NEG_CASE_ID, tcp_ok.get("ok") and udp_ok.get("ok"), f"intl failover failed: tcp={tcp_ok}, udp={udp_ok}")
            require(AIO_NEG_CASE_ID, _doh_listeners_for_domain(host.read_doh_queries(since_ts=t_ifo), intl_failover) == {"intl-secondary"}, "failover did not hit intl-secondary")

        with _doh_port_outage(host, host.target_name, doh_ip, [(p_in1, False), (p_in2, False)], [(p_ru1, True), (p_ru2, True)], AIO_NEG_CASE_ID):
            t_idn = time.time() - 0.1
            tcp_dn = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=intl_total, dest_port=topology.ECHO_HTTP_PORT, timeout_s=8.0)
            udp_dn = _probe_via_subscription(host, sub_json, mode="udp", dest_host=intl_total, dest_port=topology.ECHO_UDP_PROBE_PORT, timeout_s=8.0)
            require(AIO_NEG_CASE_ID, not tcp_dn.get("ok") and not udp_dn.get("ok"), f"intl total outage must fail closed: tcp={tcp_dn}, udp={udp_dn}")
            evs_idn = host.read_doh_queries(since_ts=t_idn)
            require(AIO_NEG_CASE_ID, len(_doh_queries_for_domain(evs_idn, intl_total)) == 0, f"intl total outage leaked to RU group: {evs_idn}")
            require(AIO_NEG_CASE_ID, _port53_count_for_domain(_read_dns_port53_queries(host, since_ts=t_idn), intl_total) == 0, "intl total outage fell back to OS port-53 DNS")
        evidence["tcp_udp_failover_and_isolation"] = True

        # 2c. Blocked ads & blockDomains -> 0 DoH queries; blockIps & private IP -> blocked after DNS; literal IP + SNI -> no IP override & 0 DoH queries (2.4)
        t_blk = time.time() - 0.1
        r_ads = _probe_via_subscription(host, sub_json, mode="tcp", dest_host="doubleclick.net", dest_port=topology.ECHO_HTTP_PORT, timeout_s=8.0)
        r_bdom = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=blocked_dom, dest_port=topology.ECHO_HTTP_PORT, timeout_s=8.0)
        r_bip = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=bad_ip_dom, dest_port=topology.ECHO_HTTP_PORT, timeout_s=8.0)
        r_pip = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=priv_ip_dom, dest_port=topology.ECHO_HTTP_PORT, timeout_s=8.0)
        r_sni = _probe_via_subscription(
            host, sub_json, mode="tls-ip-sni", dest_host=str(host.plan.data_echo_ip),
            dest_port=topology.ECHO_HTTPS_PORT, sni_host=sni_only_dom, timeout_s=12.0,
        )
        evs_blk = host.read_doh_queries(since_ts=t_blk)
        require(AIO_NEG_CASE_ID, not r_ads.get("ok") and len(_doh_queries_for_domain(evs_blk, "doubleclick.net")) == 0, f"ads block triggered DoH or passed: {r_ads}")
        require(AIO_NEG_CASE_ID, not r_bdom.get("ok") and len(_doh_queries_for_domain(evs_blk, blocked_dom)) == 0, f"blockDomains triggered DoH or passed: {r_bdom}")
        require(AIO_NEG_CASE_ID, not r_bip.get("ok") and not r_pip.get("ok"), f"post-DNS IP block passed: bip={r_bip}, pip={r_pip}")
        require(AIO_NEG_CASE_ID, r_sni.get("ok") and r_sni.get("source_ip") == str(host.plan.data_target_ip), f"literal IP + SNI failed: {r_sni}")
        require(AIO_NEG_CASE_ID, len(_doh_queries_for_domain(evs_blk, sni_only_dom)) == 0, f"literal IP + sniffed SNI triggered DoH query: {evs_blk}")
        evidence["blocks_before_after_dns_and_routeonly_sni"] = True

        # 3. Failed DNS switch -> synchronous rollback verified AT THE MOMENT rollback reports success (3.2)
        live_before_rb = _read_live_node_config(host, host.target_name)
        p_cn1, p_cn2 = doh["ports"]["cn-primary"], doh["ports"]["cn-secondary"]
        with _doh_port_outage(host, host.target_name, doh_ip, [(p_cn1, False), (p_cn2, False)], [(p_ru1, True), (p_in1, False)], AIO_NEG_CASE_ID):
            rb_proc = _run_dns_cli(host, ["set", local_uuid, "regional", "CN", "--yes"], catalog_path=cat_path)
            rb_out = (rb_proc.stdout or "") + "\n" + (rb_proc.stderr or "")
            require(AIO_NEG_CASE_ID, rb_proc.returncode != 0, f"dns set CN with CN blocked must fail: {rb_out}")
            require(AIO_NEG_CASE_ID, "restored and verified live" in rb_out, f"expected confirmed rollback message: {rb_out}")
            live_after_rb = _read_live_node_config(host, host.target_name)
            require(AIO_NEG_CASE_ID, live_after_rb.get("dns") == live_before_rb.get("dns"), "live Xray dns differed from snapshot at moment of rollback message")
            rb_ru = f"afterrb-{tag}.ru"
            rb_in = f"afterrb-{tag}.example.test"
            _set_doh_zone(host, ttl=30, records={
                rb_ru: {"A": [str(host.plan.data_echo_ip)]},
                rb_in: {"A": [str(host.plan.data_echo_ip)]},
            })
            t_rb = time.time() - 0.1
            rr1 = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=rb_ru, dest_port=topology.ECHO_HTTP_PORT)
            rr2 = _probe_via_subscription(host, sub_json, mode="tcp", dest_host=rb_in, dest_port=topology.ECHO_HTTP_PORT)
            require(AIO_NEG_CASE_ID, rr1.get("ok") and rr2.get("ok"), f"traffic failed immediately after rollback: {rr1}, {rr2}")
            evs_rb = host.read_doh_queries(since_ts=t_rb)
            require(AIO_NEG_CASE_ID, _doh_groups_for_domain(evs_rb, rb_ru) == {"RU"} and _doh_groups_for_domain(evs_rb, rb_in) == {"international"}, "post-rollback groups mismatch")
        evidence["rollback_verified_at_message"] = True

        # 4. Unconfirmed rollback -> explicit INCOMPLETE & SERVER_DNS_ROLLBACK_REQUIRED (3.2)
        inc_cmd = (
            "set -Eeuo pipefail; "
            "systemctl stop gowave-node.service; "
            "trap 'systemctl start gowave-node.service || true' EXIT; "
            f"GOWAVE_SERVER_DNS_CATALOG_FILE={shlex.quote(cat_path)} GOWAVE_DNS_READBACK_TIMEOUT=5 "
            f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh dns set {shlex.quote(local_uuid)} international --yes || true"
        )
        inc_proc = host.podman.exec_bash(host.target_name, inc_cmd, check=False, timeout=180)
        inc_out = (inc_proc.stdout or "") + "\n" + (inc_proc.stderr or "")
        require(AIO_NEG_CASE_ID, "INCOMPLETE" in inc_out, f"unconfirmed rollback must report INCOMPLETE: {inc_out}")
        jdoc = json.loads(
            host.podman.exec_bash(host.target_name, f"cat {shlex.quote(GOWAVE_JOURNAL_FILE)}", check=False, timeout=30).stdout
        )
        require(AIO_NEG_CASE_ID, jdoc.get("state") == "SERVER_DNS_ROLLBACK_REQUIRED", f"expected SERVER_DNS_ROLLBACK_REQUIRED journal, got {jdoc}")
        recover_cmd = (
            "systemctl start gowave-node.service && "
            f"GOWAVE_SERVER_DNS_CATALOG_FILE={shlex.quote(cat_path)} "
            f"PYTHONPATH={topology.REPO_IN_CONTAINER} python3 -B -m modules.server_dns_cli rollback "
            f"{shlex.quote(GOWAVE_JOURNAL_FILE)} {shlex.quote(GOWAVE_STATE_FILE)}"
        )
        recover_proc = host.podman.exec_bash(host.target_name, recover_cmd, check=False, timeout=180)
        require(
            AIO_NEG_CASE_ID,
            recover_proc.returncode == 0,
            f"explicit rollback after INCOMPLETE must confirm recovery: {recover_proc.stdout}\n{recover_proc.stderr}",
        )
        jdoc_after = json.loads(
            host.podman.exec_bash(
                host.target_name, f"cat {shlex.quote(GOWAVE_JOURNAL_FILE)}", check=False, timeout=30
            ).stdout
        )
        require(
            AIO_NEG_CASE_ID,
            jdoc_after.get("state") == "SERVER_DNS_ROLLED_BACK",
            f"expected SERVER_DNS_ROLLED_BACK journal after recovery, got {jdoc_after}",
        )
        evidence["unconfirmed_rollback_incomplete"] = True

        # 5. Missing GeoSite category refused by rw-core run -test (1.4) + legacy unmanaged dns block preserved on reapply (3.1)
        missing_cat_cmd = (
            "set -Eeuo pipefail; td=$(mktemp -d /tmp/sdns-nocat-XXXXXX); trap 'rm -rf \"$td\"' EXIT; "
            "cp /opt/gowave-node/geoip.dat \"$td/geoip.dat\"; : > \"$td/geosite.dat\"; "
            f"PYTHONPATH={topology.REPO_IN_CONTAINER} python3 -B -c "
            "'import json, sys; from modules.server_routing_runtime import verify_compiled_profile_with_core; "
            "from modules.api_client import apply_server_routing_to_config; "
            "from modules.server_dns import load_server_dns_catalog, plan_operator_server_dns; "
            "cat = load_server_dns_catalog(sys.argv[2]); "
            "ent, _ = plan_operator_server_dns(\"regional\", region=\"RU\", catalog=cat); "
            "cfg = apply_server_routing_to_config({\"inbounds\": [{\"tag\": \"in-1\", \"listen\": \"127.0.0.1\", \"port\": 19991, \"protocol\": \"dokodemo-door\", \"settings\": {\"address\": \"127.0.0.1\"}}], \"outbounds\": [{\"tag\": \"DIRECT\", \"protocol\": \"freedom\"}, {\"tag\": \"BLOCK\", \"protocol\": \"blackhole\"}], \"routing\": {\"rules\": []}}, {\"preset\": \"off\"}, server_dns=ent); "
            f"verify_compiled_profile_with_core(cfg, \"/opt/gowave-node/rw-core\", sys.argv[1])' \"$td\" {shlex.quote(cat_path)}"
        )
        missing_cat_proc = host.podman.exec_bash(host.target_name, missing_cat_cmd, check=False, timeout=60)
        require(AIO_NEG_CASE_ID, missing_cat_proc.returncode != 0, "rw-core run -test unexpectedly accepted missing geosite category for RU DNS")

        legacy_cmd = (
            f"PYTHONPATH={topology.REPO_IN_CONTAINER} python3 -B -m modules.server_routing_runtime migrate-profile --node-uuid {shlex.quote(local_uuid)} <<'EOF'\n"
            + json.dumps({
                "config": {
                    "dns": {"servers": ["9.9.9.9"]},
                    "inbounds": [{"tag": "vless-reality-local", "listen": "127.0.0.1", "port": 8443, "protocol": "vless"}],
                    "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}, {"tag": "BLOCK", "protocol": "blackhole"}],
                    "routing": {
                        "rules": [
                            {"type": "field", "outboundTag": "BLOCK", "ip": ["geoip:private"]},
                            {"type": "field", "outboundTag": "BLOCK", "protocol": ["bittorrent"]},
                        ]
                    },
                },
                "policy": {"preset": "off"},
                "serverDns": None,
            })
            + "\nEOF"
        )
        legacy_proc = host.podman.exec_bash(host.target_name, legacy_cmd, check=False, timeout=60)
        require(AIO_NEG_CASE_ID, legacy_proc.returncode == 0, f"legacy unmanaged dns migration failed: {legacy_proc.stderr}")
        legacy_doc = json.loads(legacy_proc.stdout)
        require(AIO_NEG_CASE_ID, legacy_doc.get("dns") == {"servers": ["9.9.9.9"]}, f"unmanaged dns block was overwritten on legacy migration: {legacy_doc.get('dns')}")
        evidence["missing_geosite_refused_and_legacy_dns_preserved"] = True
    finally:
        _patch_node_country_code(host, local_uuid, "")
        host.podman.exec_bash(host.target_name, f"rm -f {shlex.quote(rules_file)}", check=False, timeout=30)
        host.podman.exec_bash(
            host.target_name,
            f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh routing disable {shlex.quote(local_uuid)} --yes || true",
            check=False,
            timeout=240,
        )
        _run_dns_cli(host, ["set", local_uuid, "system", "--yes"], catalog_path=cat_path)
        _write_panel_state(host, orig_state)
    return evidence


def case_mn_server_dns(product: Any) -> Dict[str, Any]:
    """Positive Multi-Node acceptance: 4.1 fresh remote CN node, 2.3 IPv4 vs dual-stack A/AAAA, 4.2 RU entry + local exception + NL & CN cascades, 2.5 4x domainStrategy & domain trunk during local DoH outage, 3.5 node-scope backup."""
    host = product.require_installed()
    evidence: Dict[str, Any] = {}

    doh = host.ensure_doh_fixture(trust_containers=[host.target_name, host.node_name])
    doh_ip = doh["doh_ip"]
    cat_path = doh["catalog_in_container"]
    orig_state = _read_panel_state(host)
    panel_uuid = str(orig_state.get("localNodeUuid") or "")
    node1_uuid = next(
        (str(n.get("uuid")) for n in orig_state.get("nodes") or [] if isinstance(n, dict) and n.get("address") == host.plan.node_ip),
        "",
    )
    require(MN_CASE_ID, bool(panel_uuid and node1_uuid), f"missing panel/node UUIDs in state: {orig_state}")
    orig_panel_profile = f"/tmp/mn-sdns-orig-profile-{uuid.uuid4().hex[:8]}.json"
    _snapshot_profile_config(host, str(orig_state.get("profileUuid") or ""), orig_panel_profile)
    node1_profile_uuid = next(
        (str(n.get("profileUuid")) for n in orig_state.get("nodes") or []
         if isinstance(n, dict) and n.get("uuid") == node1_uuid),
        "",
    )
    orig_node1_profile = f"/tmp/mn-sdns-orig-node1-profile-{uuid.uuid4().hex[:8]}.json"
    if node1_profile_uuid:
        _snapshot_profile_config(host, node1_profile_uuid, orig_node1_profile)

    sec_container = host.context.resource_name("node-cn")
    sec_name = "cn-exit-node"
    sec_domain = "cn-node.testbed.internal"
    sec_reality = "cn-reality.testbed.internal"
    sec_ip = str(host.plan.second_node_ip)
    sec_data_ip = str(host.plan.data_second_node_ip)
    cn_echo_name = host.context.resource_name("node-cn-echo")
    cn_echo_data_ip = str(host.plan._address(55, host.plan.data_subnet))
    host.add_dns_records({
        sec_domain: {"A": [sec_ip]},
        sec_reality: {"A": [sec_ip]},
    })
    added_cascades: List[str] = []
    sec_added = False
    tag = uuid.uuid4().hex[:8]
    rules_p = f"/tmp/mn-sdns-rules-{tag}.json"
    try:
        host.start_secondary_node(sec_container, sec_ip, (sec_domain, sec_reality))
        host.podman.network_connect(sec_container, host.data_network, ip=sec_data_ip)
        host.install_doh_trust(sec_container)
        host.pin_secondary_trust(sec_container, sec_ip)
        _start_aux_echo_receiver(
            host, cn_echo_name, str(host.plan._address(55)), cn_echo_data_ip,
            [str(host.plan.data_target_ip), sec_data_ip],
        )

        add_script = host.node_add_script(
            name=sec_name,
            address=sec_ip,
            node_domain=sec_domain,
            reality_domain=sec_reality,
            protocol_pack=1,
            environment={
                "GOWAVE_NODE_COUNTRY": "CN",
                "GOWAVE_SERVER_DNS_CATALOG_FILE": cat_path,
                "GOWAVE_ACME_SERVER": topology.acme_fixture.ACME_DIRECTORY_URL,
                "GOWAVE_ACME_TEST_MODE": "1",
                "GOWAVE_ACME_TEST_CA_FILE": f"{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}",
                "GOWAVE_TLS_CA_FILE": f"{topology.CA_MOUNT}/{topology.ISSUED_ROOT_NAME}",
                "GOWAVE_PODMAN_TEST_MODE": "1",
            },
        )
        add_proc = host.podman.exec_bash(host.target_name, add_script, check=False, timeout=1800)
        host.context.evidence_text("mn-server-dns-cn-node-add.stdout.log", add_proc.stdout or "")
        host.context.evidence_text("mn-server-dns-cn-node-add.stderr.log", add_proc.stderr or "")
        require(MN_CASE_ID, add_proc.returncode == 0, f"adding fresh CN remote node failed: {add_proc.stderr or add_proc.stdout}")
        sec_added = True

        st_cn = _read_panel_state(host)
        node2_uuid = next(
            (str(n.get("uuid")) for n in st_cn.get("nodes") or [] if isinstance(n, dict) and n.get("name") == sec_name),
            "",
        )
        require(MN_CASE_ID, bool(node2_uuid), "fresh CN node UUID missing from state.json")
        cn_dns = (st_cn.get("serverDns") or {}).get(node2_uuid) or {}
        require(
            MN_CASE_ID,
            cn_dns.get("mode") == "auto" and cn_dns.get("status") == "active" and cn_dns.get("region") == "CN",
            f"fresh remote CN node did not activate combined CN DNS automatically: {cn_dns}",
        )

        # Configure Panel (dual-stack) -> RU, Node 1 (IPv4-only) -> international (NL)
        require(MN_CASE_ID, _run_dns_cli(host, ["set", panel_uuid, "regional", "RU", "--yes"], catalog_path=cat_path).returncode == 0, "failed to set Panel RU DNS")
        require(
            MN_CASE_ID,
            _run_dns_cli(host, ["set", node1_uuid, "international", "--yes", "--ssh-key", SSH_KEY_IN_TARGET], catalog_path=cat_path).returncode == 0,
            "failed to set Node1 international DNS",
        )
        wait_local_user_resync_window(host, MN_CASE_ID, (panel_uuid, node1_uuid))

        # Check IPv4-only vs dual-stack A/AAAA queries (2.3)
        ds_dom = f"ds-{tag}.example.test"
        v4_dom = f"v4-{tag}.example.test"
        _set_doh_zone(host, ttl=30, records={
            ds_dom: {"A": [str(host.plan.data_echo_ip)], "AAAA": ["2001:db8::1"]},
            v4_dom: {"A": [str(host.plan.data_echo_ip)], "AAAA": ["2001:db8::1"]},
        })
        sub_json = _fetch_default_user_v2ray_json(host)
        t_ds = time.time() - 0.1
        _probe_via_subscription(host, sub_json, mode="tcp", dest_host=ds_dom, dest_port=topology.ECHO_HTTP_PORT, remark_tokens=("local-node", "VLESS-REALITY"))
        _probe_via_subscription(host, sub_json, mode="tcp", dest_host=v4_dom, dest_port=topology.ECHO_HTTP_PORT, remark_tokens=(topology.NODE_NODE_NAME, "VLESS-REALITY"))
        evs_ds = host.read_doh_queries(since_ts=t_ds)
        ds_qtypes = {str(e.get("qtype")) for e in _doh_queries_for_domain(evs_ds, ds_dom)}
        v4_qtypes = {str(e.get("qtype")) for e in _doh_queries_for_domain(evs_ds, v4_dom)}
        require(MN_CASE_ID, "A" in ds_qtypes and "AAAA" in ds_qtypes, f"dual-stack Panel did not query A+AAAA: {ds_qtypes}")
        require(MN_CASE_ID, v4_qtypes == {"A"}, f"IPv4-only Node queried unexpected qtypes: {v4_qtypes}")
        evidence["dual_stack_vs_ipv4_qtypes"] = {"panel": sorted(ds_qtypes), "node": sorted(v4_qtypes)}

        # Add local exception on RU Entry + two Cascades: RU -> NL and RU -> CN (4.2, 2.5, 3.1)
        exc_dom = f"local-exc-{tag}.example.test"
        host.podman.exec_bash(
            host.target_name,
            f"cat > {shlex.quote(rules_p)} <<'EOF'\n{json.dumps({'directDomains': [f'full:{exc_dom}']})}\nEOF",
            check=False,
            timeout=30,
        )
        sr_exc_cmd = f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh routing set {shlex.quote(panel_uuid)} --preset off --rules-file {shlex.quote(rules_p)} --yes"
        require(
            MN_CASE_ID,
            host.podman.exec_bash(host.target_name, sr_exc_cmd, check=False, timeout=240).returncode == 0,
            "failed to set local exception on RU entry",
        )
        live_p_pol = _read_live_node_config(host, host.target_name)
        require(MN_CASE_ID, (live_p_pol.get("routing") or {}).get("domainStrategy") == "AsIs", "active policy standalone node must use AsIs")

        cas_nl = f"sdns-nl-{tag}"
        cas_cn = f"sdns-cn-{tag}"
        default_user_id = str(orig_state.get("defaultUserId") or "")
        require(MN_CASE_ID, default_user_id.isdigit(), f"missing defaultUserId in state: {orig_state}")
        for cid, exit_sel, receiver_host in ((cas_nl, node1_uuid, ""), (cas_cn, node2_uuid, cn_echo_data_ip)):
            probe_prefix = _cascade_probe_env_prefix(host, st_cn, receiver_host)
            cas_cmd = (
                f"{probe_prefix} bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh cascade add --id {shlex.quote(cid)} "
                f"--entry {shlex.quote(panel_uuid)} --exit {shlex.quote(exit_sel)} "
                f"--composition custom --direct-entry --default-user-id {default_user_id} --yes"
            )
            c_proc = host.podman.exec_bash(host.target_name, cas_cmd, check=False, timeout=300)
            require(MN_CASE_ID, c_proc.returncode == 0, f"cascade add {cid} failed: {c_proc.stderr or c_proc.stdout}")
            added_cascades.append(cid)

        live_entry_cas = _read_live_node_config(host, host.target_name)
        require(MN_CASE_ID, (live_entry_cas.get("routing") or {}).get("domainStrategy") == "AsIs", "protected cascade entry must use AsIs")
        require(MN_CASE_ID, bool(live_entry_cas.get("dns")), "Entry DNS dropped after cascade add")

        # 4.2 Traffic attribution across Direct RU, Local Exception, Cascade RU->NL, Cascade RU->CN
        d_ru = f"dir-{tag}.ru"
        d_nl_ru = f"casnl-{tag}.ru"
        d_cn_cn = "baidu.com"
        d_cn_intl = f"cascn-{tag}.example.test"
        _set_doh_zone(host, ttl=30, records={
            d_ru: {"A": [str(host.plan.data_echo_ip)]},
            exc_dom: {"A": [str(host.plan.data_echo_ip)]},
            d_nl_ru: {"A": [str(host.plan.data_echo_ip)]},
            d_cn_cn: {"A": [cn_echo_data_ip]},
            d_cn_intl: {"A": [cn_echo_data_ip]},
        })
        sub_cas = _fetch_default_user_v2ray_json(host)
        wait_local_user_resync_window(host, MN_CASE_ID, (panel_uuid, node1_uuid))
        t_42_start = time.time() - 0.1
        r_dir = _probe_via_subscription(host, sub_cas, mode="tcp", dest_host=d_ru, dest_port=topology.ECHO_HTTP_PORT, remark_tokens=("local-node", "VLESS-REALITY"), exclude_tokens=("→",))
        r_exc = _probe_via_subscription(host, sub_cas, mode="tcp", dest_host=exc_dom, dest_port=topology.ECHO_HTTP_PORT, remark_tokens=("→", topology.NODE_NODE_NAME, "VLESS-REALITY"))
        r_nl = _probe_via_subscription(host, sub_cas, mode="tcp", dest_host=d_nl_ru, dest_port=topology.ECHO_HTTP_PORT, remark_tokens=("→", topology.NODE_NODE_NAME, "VLESS-REALITY"))
        r_cn_loc = _probe_via_subscription(host, sub_cas, mode="tcp", dest_host=d_cn_cn, dest_port=topology.ECHO_HTTP_PORT, remark_tokens=("→", sec_name, "VLESS-REALITY"))
        r_cn_int = _probe_via_subscription(host, sub_cas, mode="tcp", dest_host=d_cn_intl, dest_port=topology.ECHO_HTTP_PORT, remark_tokens=("→", sec_name, "VLESS-REALITY"))
        t_42_end = time.time() + 0.1

        require(MN_CASE_ID, r_dir.get("ok") and r_dir.get("source_ip") == str(host.plan.data_target_ip), f"direct RU failed: {r_dir}")
        require(MN_CASE_ID, r_exc.get("ok") and r_exc.get("source_ip") == str(host.plan.data_target_ip), f"local exception did not egress from RU entry: {r_exc}")
        require(MN_CASE_ID, r_nl.get("ok") and r_nl.get("source_ip") == str(host.plan.data_node_ip), f"cascade RU->NL failed: {r_nl}")
        require(MN_CASE_ID, r_cn_loc.get("ok") and r_cn_loc.get("source_ip") == sec_data_ip, f"cascade RU->CN local failed: {r_cn_loc}")
        require(MN_CASE_ID, r_cn_int.get("ok") and r_cn_int.get("source_ip") == sec_data_ip, f"cascade RU->CN intl failed: {r_cn_int}")

        evs_42 = host.read_doh_queries(since_ts=t_42_start)
        require(MN_CASE_ID, _doh_clients_for_domain(evs_42, d_ru) == {str(host.plan.data_target_ip)} and _doh_groups_for_domain(evs_42, d_ru) == {"RU"}, "direct RU attribution mismatch")
        require(MN_CASE_ID, _doh_clients_for_domain(evs_42, exc_dom) == {str(host.plan.data_target_ip)}, "local exception must resolve on RU entry only")
        require(MN_CASE_ID, _doh_clients_for_domain(evs_42, d_nl_ru) == {str(host.plan.data_node_ip)} and _doh_groups_for_domain(evs_42, d_nl_ru) == {"international"}, f"RU->NL must resolve only on NL via international: {_doh_queries_for_domain(evs_42, d_nl_ru)}")
        require(MN_CASE_ID, _doh_clients_for_domain(evs_42, d_cn_cn) == {sec_data_ip} and _doh_groups_for_domain(evs_42, d_cn_cn) == {"CN"}, f"RU->CN .cn must resolve only on CN via CN group: {_doh_queries_for_domain(evs_42, d_cn_cn)}")
        require(MN_CASE_ID, _doh_clients_for_domain(evs_42, d_cn_intl) == {sec_data_ip} and _doh_groups_for_domain(evs_42, d_cn_intl) == {"international"}, "RU->CN non-CN must resolve only on CN via international")

        evidence["cascade_4_2_window"] = [round(t_42_start, 3), round(t_42_end, 3)]
        evidence["cascade_4_2_group_counts"] = _count_doh_by_group(evs_42)

        # 2.5 Domain-addressed trunk connects while Entry local RU DoH group is completely blocked!
        p_ru1, p_ru2 = doh["ports"]["ru-primary"], doh["ports"]["ru-secondary"]
        p_in1, p_in2 = doh["ports"]["intl-primary"], doh["ports"]["intl-secondary"]
        trunk_dom_test = f"trunkok-{tag}.example.test"
        _set_doh_zone(host, ttl=30, records={trunk_dom_test: {"A": [str(host.plan.data_echo_ip)]}})
        with _doh_port_outage(host, host.target_name, doh_ip, [(p_ru1, True), (p_ru2, True)], [(p_in1, False), (p_in2, False)], MN_CASE_ID):
            t_tr = time.time() - 0.1
            r_tr = _probe_via_subscription(host, sub_cas, mode="tcp", dest_host=trunk_dom_test, dest_port=topology.ECHO_HTTP_PORT, remark_tokens=("→", topology.NODE_NODE_NAME, "VLESS-REALITY"))
            require(MN_CASE_ID, r_tr.get("ok") and r_tr.get("source_ip") == str(host.plan.data_node_ip), f"cascade trunk failed during Entry local DoH outage: {r_tr}")
            evs_tr = host.read_doh_queries(since_ts=t_tr)
            require(MN_CASE_ID, len(_doh_queries_for_domain(evs_tr, host.node_domain)) == 0, "trunk hostname queried user DoH group")
        evidence["domain_trunk_independent_of_local_doh"] = True

        # 3.5 Node-scope backup & restore on Node 1 does not alter Panel state.json
        node_bkp = f"/tmp/node-sdns-{tag}.tar.gz"
        st_before_nb = _read_panel_state(host)
        nb_cmd = (
            f"bash {topology.REPO_IN_CONTAINER}/assets/backup/gowave-backup.sh backup --type node {shlex.quote(node_bkp)} && "
            f"bash {topology.REPO_IN_CONTAINER}/assets/backup/gowave-backup.sh restore {shlex.quote(node_bkp)} --type node && "
            f"rm -f {shlex.quote(node_bkp)}"
        )
        nb_proc = host.podman.exec_bash(host.node_name, nb_cmd, check=False, timeout=180)
        require(MN_CASE_ID, nb_proc.returncode == 0, f"node-scope backup/restore failed: {nb_proc.stderr}")
        require(MN_CASE_ID, _read_panel_state(host) == st_before_nb, "node-scope restore altered Panel state.json")
        evidence["node_scope_backup_isolated"] = True
    finally:
        for cid in reversed(added_cascades):
            host.podman.exec_bash(
                host.target_name,
                f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh cascade remove {shlex.quote(cid)} --yes || true",
                check=False,
                timeout=240,
            )
        if sec_added:
            _delete_panel_node_records(host, sec_name, sec_ip, sec_domain, sec_reality)
        host.podman.remove(sec_container)
        host.podman.remove(cn_echo_name)
        host.podman.exec_bash(host.target_name, f"rm -f {shlex.quote(rules_p)}", check=False, timeout=30)
        _restore_profile_config_snapshot(host, orig_panel_profile)
        if node1_profile_uuid:
            _restore_profile_config_snapshot(host, orig_node1_profile)
        _write_panel_state(host, orig_state)
    return evidence


def case_mn_server_dns_neg(product: Any) -> Dict[str, Any]:
    """Negative Multi-Node acceptance: forbidden vlessRoute mark, down trunk, remote DNS rollback at message, new-node install with unreachable DoH group (rejected + reapply does not retry)."""
    host = product.require_installed()
    evidence: Dict[str, Any] = {}
    doh = host.ensure_doh_fixture(trust_containers=[host.target_name, host.node_name])
    doh_ip = doh["doh_ip"]
    cat_path = doh["catalog_in_container"]
    orig_state = _read_panel_state(host)
    panel_uuid = str(orig_state.get("localNodeUuid") or "")
    node1_uuid = next(
        (str(n.get("uuid")) for n in orig_state.get("nodes") or [] if isinstance(n, dict) and n.get("address") == host.plan.node_ip),
        "",
    )
    tag = uuid.uuid4().hex[:8]
    neg_panel_profile = f"/tmp/mn-sdns-neg-panel-{tag}.json"
    neg_node1_profile = f"/tmp/mn-sdns-neg-node1-{tag}.json"
    _snapshot_profile_config(host, str(orig_state.get("profileUuid") or ""), neg_panel_profile)
    neg_node1_profile_uuid = next(
        (str(n.get("profileUuid")) for n in orig_state.get("nodes") or []
         if isinstance(n, dict) and n.get("uuid") == node1_uuid),
        "",
    )
    if neg_node1_profile_uuid:
        _snapshot_profile_config(host, neg_node1_profile_uuid, neg_node1_profile)
    cas_id = f"sdns-neg-{tag}"
    cas_added = False
    rej_container = host.context.resource_name("node-cn-rej")
    rej_name = "cn-rej-node"
    rej_domain = "cn-rej.testbed.internal"
    rej_reality = "cn-rej-reality.testbed.internal"
    rej_ip = str(host.plan.second_node_ip)
    rej_data_ip = str(host.plan.data_second_node_ip)
    rej_added = False
    try:
        require(MN_NEG_CASE_ID, _run_dns_cli(host, ["set", panel_uuid, "regional", "RU", "--yes"], catalog_path=cat_path).returncode == 0, "set Panel RU failed")
        require(MN_NEG_CASE_ID, _run_dns_cli(host, ["set", node1_uuid, "international", "--yes", "--ssh-key", SSH_KEY_IN_TARGET], catalog_path=cat_path).returncode == 0, "set Node1 intl failed")
        wait_local_user_resync_window(host, MN_NEG_CASE_ID, (panel_uuid, node1_uuid))

        default_user_id = str(orig_state.get("defaultUserId") or "")
        require(MN_NEG_CASE_ID, default_user_id.isdigit(), f"missing defaultUserId in state: {orig_state}")
        probe_prefix = _cascade_probe_env_prefix(host, orig_state)
        cas_cmd = (
            f"{probe_prefix} bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh cascade add --id {shlex.quote(cas_id)} "
            f"--entry {shlex.quote(panel_uuid)} --exit {shlex.quote(node1_uuid)} "
            f"--composition cascade-only --default-user-id {default_user_id} --yes"
        )
        c_proc = host.podman.exec_bash(host.target_name, cas_cmd, check=False, timeout=300)
        require(MN_NEG_CASE_ID, c_proc.returncode == 0, f"cascade add failed: {c_proc.stderr}")
        cas_added = True

        sub_cas = _fetch_default_user_v2ray_json(host)
        wait_local_user_resync_window(host, MN_NEG_CASE_ID, (panel_uuid, node1_uuid))

        # 1. Unauthorized vlessRoute mark (e.g. 5555) -> 0 DoH queries on Entry or Exit, 0 delivery (4.2)
        unauth_dom = f"unauth-{tag}.example.test"
        down_dom = f"trunkdown-{tag}.example.test"
        _set_doh_zone(host, ttl=30, records={
            unauth_dom: {"A": [str(host.plan.data_echo_ip)]},
            down_dom: {"A": [str(host.plan.data_echo_ip)]},
        })
        t_u = time.time() - 0.1
        r_u = _probe_via_subscription(
            host, sub_cas, mode="tcp", dest_host=unauth_dom, dest_port=topology.ECHO_HTTP_PORT,
            remark_tokens=("→", topology.NODE_NODE_NAME, "VLESS-REALITY"), force_vless_route_id=5555, timeout_s=8.0,
        )
        require(MN_NEG_CASE_ID, r_u.get("stage") == "delivery" and r_u.get("ok") is False,
                "unauthorized vlessRoute was not rejected during delivery")
        require(MN_NEG_CASE_ID, len(_doh_queries_for_domain(host.read_doh_queries(since_ts=t_u), unauth_dom)) == 0, "unauthorized vlessRoute triggered DoH query")
        evidence["unauthorized_route_no_doh"] = True

        # 2. Unavailable trunk (Exit gowave-node stopped) -> 0 Entry DoH queries, no fallback to Entry direct (4.2)
        live_node_before_stop = _read_live_node_config(host, host.node_name)
        host.podman.exec_bash(host.node_name, "systemctl stop gowave-node.service", check=False, timeout=30)
        try:
            t_d = time.time() - 0.1
            r_d = _probe_via_subscription(
                host, sub_cas, mode="tcp", dest_host=down_dom, dest_port=topology.ECHO_HTTP_PORT,
                remark_tokens=("→", topology.NODE_NODE_NAME, "VLESS-REALITY"), timeout_s=8.0,
            )
            require(MN_NEG_CASE_ID, not r_d.get("ok"), f"down trunk unexpectedly delivered traffic: {r_d}")
            require(MN_NEG_CASE_ID, len(_doh_queries_for_domain(host.read_doh_queries(since_ts=t_d), down_dom)) == 0, "down trunk triggered Entry DoH lookup")
        finally:
            host.podman.exec_bash(host.node_name, "systemctl start gowave-node.service", check=False, timeout=60)
            _wait_live_node_dns(host, host.node_name, live_node_before_stop.get("dns"), timeout_s=90.0)
        evidence["down_trunk_no_entry_doh"] = True

        # 3. Remote node failed DNS switch -> synchronous rollback verified live on remote node at message time (3.2)
        live_node_before = _read_live_node_config(host, host.node_name)
        p_cn1, p_cn2 = doh["ports"]["cn-primary"], doh["ports"]["cn-secondary"]
        p_in1 = doh["ports"]["intl-primary"]
        with _doh_port_outage(host, host.node_name, doh_ip, [(p_cn1, False), (p_cn2, False)], [(p_in1, False)], MN_NEG_CASE_ID):
            rb_proc = _run_dns_cli(
                host,
                ["set", node1_uuid, "regional", "CN", "--yes", "--ssh-key", SSH_KEY_IN_TARGET],
                catalog_path=cat_path,
            )
            rb_out = (rb_proc.stdout or "") + "\n" + (rb_proc.stderr or "")
            require(MN_NEG_CASE_ID, rb_proc.returncode != 0 and "restored and verified live" in rb_out, f"remote rollback failed: {rb_out}")
            live_node_after = _read_live_node_config(host, host.node_name)
            require(MN_NEG_CASE_ID, live_node_after.get("dns") == live_node_before.get("dns"), "remote node dns mismatched snapshot at rollback message")
        evidence["remote_rollback_verified_at_message"] = True

        # 4. New node install with unreachable required DoH group -> install succeeds with system DNS & status=rejected; reapply does NOT retry (3.6)
        host.add_dns_records({
            rej_domain: {"A": [rej_ip]},
            rej_reality: {"A": [rej_ip]},
        })
        host.start_secondary_node(rej_container, rej_ip, (rej_domain, rej_reality))
        host.podman.network_connect(rej_container, host.data_network, ip=rej_data_ip)
        host.install_doh_trust(rej_container)
        host.pin_secondary_trust(rej_container, rej_ip)

        add_rej_script = host.node_add_script(
            name=rej_name,
            address=rej_ip,
            node_domain=rej_domain,
            reality_domain=rej_reality,
            protocol_pack=1,
            environment={
                "GOWAVE_NODE_COUNTRY": "CN",
                "GOWAVE_SERVER_DNS_CATALOG_FILE": cat_path,
                "GOWAVE_ACME_SERVER": topology.acme_fixture.ACME_DIRECTORY_URL,
                "GOWAVE_ACME_TEST_MODE": "1",
                "GOWAVE_ACME_TEST_CA_FILE": f"{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}",
                "GOWAVE_TLS_CA_FILE": f"{topology.CA_MOUNT}/{topology.ISSUED_ROOT_NAME}",
                "GOWAVE_PODMAN_TEST_MODE": "1",
            },
        )
        with _doh_port_outage(
            host, rej_container, doh_ip, [(p_cn1, False), (p_cn2, False)], [(p_in1, False)],
            MN_NEG_CASE_ID, probe="tcp",
        ):
            add_rej_proc = host.podman.exec_bash(host.target_name, add_rej_script, check=False, timeout=1800)
            require(MN_NEG_CASE_ID, add_rej_proc.returncode == 0, f"node add with blocked CN DoH should succeed with system DNS, got rc={add_rej_proc.returncode}: {add_rej_proc.stderr or add_rej_proc.stdout}")
            rej_added = True

        st_rej = _read_panel_state(host)
        rej_uuid = next(
            (str(n.get("uuid")) for n in st_rej.get("nodes") or [] if isinstance(n, dict) and n.get("name") == rej_name),
            "",
        )
        require(MN_NEG_CASE_ID, bool(rej_uuid), "rejected CN node missing from state.json")
        rej_dns = (st_rej.get("serverDns") or {}).get(rej_uuid) or {}
        require(
            MN_NEG_CASE_ID,
            rej_dns.get("mode") == "auto" and rej_dns.get("status") == "rejected" and bool(rej_dns.get("reason")),
            f"expected mode=auto status=rejected with reason, got: {rej_dns}",
        )
        live_rej = _read_live_node_config(host, rej_container)
        require(MN_NEG_CASE_ID, not live_rej.get("dns"), f"rejected new node must keep system DNS without dns block: {live_rej.get('dns')}")

        # Now CN DoH is reachable again: `node reapply` MUST NOT retry activating CN DoH!
        reapply_env = {
            "GOWAVE_NODE_COUNTRY": "CN",
            "GOWAVE_SERVER_DNS_CATALOG_FILE": cat_path,
            "GOWAVE_ACME_SERVER": topology.acme_fixture.ACME_DIRECTORY_URL,
            "GOWAVE_ACME_TEST_MODE": "1",
            "GOWAVE_ACME_TEST_CA_FILE": f"{topology.CA_MOUNT}/{topology.ACME_CA_BUNDLE_NAME}",
            "GOWAVE_TLS_CA_FILE": f"{topology.CA_MOUNT}/{topology.ISSUED_ROOT_NAME}",
            "GOWAVE_PODMAN_TEST_MODE": "1",
        }
        reapply_prefix = " ".join(
            f"{key}={shlex.quote(value)}" for key, value in sorted(reapply_env.items())
        )
        reapply_script = (
            f"{reapply_prefix} GOWAVE_MIGRATE_EXISTING=yes "
            f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh node reapply {shlex.quote(rej_name)}"
        )
        reapply_proc = host.podman.exec_bash(host.target_name, reapply_script, check=False, timeout=1800)
        require(MN_NEG_CASE_ID, reapply_proc.returncode == 0, f"node reapply on rejected node failed: {reapply_proc.stderr or reapply_proc.stdout}")
        st_rej_after = _read_panel_state(host)
        rej_dns_after = (st_rej_after.get("serverDns") or {}).get(rej_uuid) or {}
        require(
            MN_NEG_CASE_ID,
            rej_dns_after.get("status") == "rejected",
            f"node reapply unexpectedly retried rejected serverDns: {rej_dns_after}",
        )
        live_rej_after = _read_live_node_config(host, rej_container)
        require(MN_NEG_CASE_ID, not live_rej_after.get("dns"), f"node reapply added dns block on rejected node: {live_rej_after.get('dns')}")
        evidence["new_node_rejected_and_reapply_stable"] = rej_dns_after.get("reason")
    finally:
        if rej_added:
            _delete_panel_node_records(host, rej_name, rej_ip, rej_domain, rej_reality)
        host.podman.remove(rej_container)
        if cas_added:
            host.podman.exec_bash(
                host.target_name,
                f"bash {topology.REPO_IN_CONTAINER}/gowave-auto.sh cascade remove {shlex.quote(cas_id)} --yes || true",
                check=False,
                timeout=240,
            )
        _restore_profile_config_snapshot(host, neg_panel_profile)
        if neg_node1_profile_uuid:
            _restore_profile_config_snapshot(host, neg_node1_profile)
        _write_panel_state(host, orig_state)
    return evidence
