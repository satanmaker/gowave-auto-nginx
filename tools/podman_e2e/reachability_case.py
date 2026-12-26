#!/usr/bin/env python3
"""REACH-OPT-IN / REACH-PROVIDER: external reachability is opt-in and real.

``REACH-OPT-IN`` drives the shipped shell gate on a real pseudo-terminal against
a local HTTPS server that stands in for the public measurement provider. A
disabled or declined check, a run without a terminal and an unassigned country
send no request at all; an accepted check sends the documented pre or post
measurements with the chosen country and reports individual probes without
claiming country-wide coverage.

``REACH-PROVIDER`` drives the shipped client as a separate process against the
same real HTTPS endpoint: measured, partial loss, unreachable, DNS-only,
absent coverage and provider failure are distinguished by output and exit code.
The provider is reached through a real TLS handshake, a real HTTP exchange and
the process's own exit status; no opener, probe function or python3 is replaced.
"""
from __future__ import annotations

import json
import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict

from tools.podman_e2e.runner import require
from tools.podman_e2e.worktree_copy import copy_worktree, install_packages

CASE_ID = "REACH-OPT-IN"
PROVIDER_CASE_ID = "REACH-PROVIDER"

FIXTURE_DIR = "/tmp/gowave-reach"
PRODUCT_DIR = "/tmp/gowave-product"
HOSTS_FILE = "/etc/hosts"
HOSTS_MARKER = "gowave-reach-fixture"
PROVIDER_HOST = "api.globalping.io"

_SERVER_SCRIPT = r'''#!/usr/bin/env python3
import json
import os
import ssl
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DIRECTORY = sys.argv[1]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 443
DNS_SERVER = sys.argv[3] if len(sys.argv) > 3 else "127.0.0.1"
MODE_FILE = os.path.join(DIRECTORY, "mode")
REQUEST_LOG = os.path.join(DIRECTORY, "requests.jsonl")
EVENT_LOG = os.path.join(DIRECTORY, "events.jsonl")
PROBE_HELPER = os.path.join(DIRECTORY, "probe.py")
SUPPORTED_COUNTRIES = {"DE", "IR", "RU"}
LOCK = threading.Lock()
STATE = {"next": 0, "stores": {}, "results": {}}


def current_mode():
    try:
        with open(MODE_FILE, encoding="utf-8") as handle:
            return handle.read().strip() or "measured"
    except OSError:
        return "measured"


def append_json(path, entry):
    with LOCK:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")
            handle.flush()


def log_event(entry):
    append_json(EVENT_LOG, entry)


def log_request(entry):
    append_json(REQUEST_LOG, entry)


def measure(body):
    env = dict(os.environ)
    env["GOWAVE_REACH_DNS"] = DNS_SERVER
    try:
        finished = subprocess.run(
            [sys.executable, PROBE_HELPER], input=json.dumps(body), text=True,
            capture_output=True, timeout=30, env=env,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return None, "probe_helper_failed: %s: %s" % (type(error).__name__, error)
    if finished.returncode != 0:
        detail = (finished.stderr or finished.stdout or "").strip()[-300:]
        return None, "probe_helper_failed: exit %s: %s" % (finished.returncode, detail)
    try:
        payload = json.loads(finished.stdout.strip().splitlines()[-1])
    except (ValueError, IndexError) as error:
        return None, "probe_helper_failed: unreadable probe output: %s" % error
    return payload, ""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):
        pass

    def send_json(self, status, payload):
        data = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def read_json(self):
        length = int(self.headers.get("Content-Length") or 0)
        raw = self.rfile.read(length) if length else b"{}"
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return {}

    def do_POST(self):
        body = self.read_json()
        mode_name = current_mode()
        log_request({"method": "POST", "path": self.path, "mode": mode_name, "body": body})
        if mode_name == "provider-error":
            log_event({"event": "service_unavailable", "method": "POST", "path": self.path})
            self.send_json(503, {"error": "fixture provider outage"})
            return
        locations = body.get("locations") or [{}]
        country = str(locations[0].get("country") or "DE")
        if country not in SUPPORTED_COUNTRIES:
            log_event({"event": "coverage_denied", "country": country,
                       "type": body.get("type"), "target": body.get("target")})
            self.send_json(201, {"id": "unsupported", "probesCount": 0,
                                 "coverage": {"country": country,
                                              "supported": sorted(SUPPORTED_COUNTRIES)}})
            return
        with LOCK:
            STATE["next"] += 1
            ident = "m%d" % STATE["next"]
            STATE["stores"][ident] = body
        log_event({"event": "accepted", "id": ident, "country": country,
                   "type": body.get("type"), "target": body.get("target")})
        self.send_json(201, {"id": ident, "probesCount": 1})

    def do_GET(self):
        mode_name = current_mode()
        log_request({"method": "GET", "path": self.path, "mode": mode_name, "body": {}})
        if mode_name == "provider-error":
            log_event({"event": "service_unavailable", "method": "GET", "path": self.path})
            self.send_json(503, {"error": "fixture provider outage"})
            return
        ident = self.path.rstrip("/").split("/")[-1]
        with LOCK:
            body = STATE["stores"].get(ident)
            cached = STATE["results"].get(ident)
        if body is None:
            self.send_json(404, {"error": "unknown measurement"})
            return
        if cached is None:
            document, error = measure(body)
            if error:
                log_event({"event": "probe_helper_failed", "id": ident, "error": error,
                           "type": body.get("type"), "target": body.get("target")})
                cached = {"id": ident, "status": "finished", "results": []}
            else:
                log_event({"event": "measurement", "id": ident, "kind": body.get("type"),
                           "target": body.get("target"),
                           "result": document.get("result"), "probe": document.get("probe")})
                cached = {"id": ident, "status": "finished", "results": [document]}
            with LOCK:
                STATE["results"][ident] = cached
        self.send_json(200, cached)


def main():
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(os.path.join(DIRECTORY, "server.pem"), os.path.join(DIRECTORY, "server.key"))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
'''

_PROBE_SCRIPT = r'''#!/usr/bin/env python3
import ipaddress
import json
import os
import socket
import ssl
import struct
import sys
import time

DNS_SERVER = os.environ.get("GOWAVE_REACH_DNS", "127.0.0.1")
PROBE = {"country": "LOCAL", "city": "Isolated test stand", "network": "AS64500"}


def skip_name(data, offset):
    while True:
        length = data[offset]
        if length & 0xC0 == 0xC0:
            return offset + 2
        if length == 0:
            return offset + 1
        offset += 1 + length


def dns_query(name, server=DNS_SERVER, timeout=2.0):
    ident = os.getpid() & 0xFFFF
    header = struct.pack("!HHHHHH", ident, 0x0100, 1, 0, 0, 0)
    encoded = b"".join(
        bytes([len(label)]) + label.encode("ascii") for label in name.rstrip(".").split(".")
    ) + b"\x00"
    packet = header + encoded + struct.pack("!HH", 1, 1)
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (server, 53))
        response, _ = sock.recvfrom(4096)
    if len(response) < 12:
        raise ValueError("short DNS response")
    answered = struct.unpack("!HHHHHH", response[:12])
    rcode = answered[1] & 0x000F
    questions = answered[2]
    answers = answered[3]
    offset = 12
    for _ in range(questions):
        offset = skip_name(response, offset) + 4
    addresses = []
    for _ in range(answers):
        offset = skip_name(response, offset)
        rtype, rclass, ttl, rdlength = struct.unpack("!HHIH", response[offset:offset + 10])
        offset += 10
        rdata = response[offset:offset + rdlength]
        offset += rdlength
        if rtype == 1 and rclass == 1 and rdlength == 4:
            addresses.append(socket.inet_ntoa(rdata))
    return {"rcode": rcode, "addresses": addresses}


def resolve_ip(target):
    try:
        ipaddress.ip_address(target)
        return target
    except ValueError:
        pass
    try:
        answer = dns_query(target)
    except (OSError, ValueError):
        return None
    return answer["addresses"][0] if answer["addresses"] else None


def checksum(data):
    if len(data) % 2:
        data += b"\x00"
    total = 0
    for index in range(0, len(data), 2):
        total += (data[index] << 8) + data[index + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def ping(target, count=3, timeout=1.2):
    address = resolve_ip(target)
    if address is None:
        return {"status": "finished", "stats": {"loss": count, "total": count},
                "rawOutput": "name resolution failed"}
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
    except OSError as error:
        return {"status": "failed", "rawOutput": "raw ICMP unavailable: %s" % error}
    ident = os.getpid() & 0xFFFF
    replies = {}
    try:
        sock.settimeout(0.15)
        for sequence in range(count):
            payload = b"gowave-reach"
            header = struct.pack("!BBHHH", 8, 0, 0, ident, sequence)
            packet = struct.pack("!BBHHH", 8, 0, checksum(header + payload), ident, sequence) + payload
            try:
                sock.sendto(packet, (address, 0))
            except OSError:
                pass
            time.sleep(0.05)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and len(replies) < count:
            try:
                data, sender = sock.recvfrom(2048)
            except socket.timeout:
                continue
            except OSError:
                break
            if len(data) < 28:
                continue
            ihl = (data[0] & 0x0F) * 4
            if len(data) < ihl + 8 or data[ihl] != 0:
                continue
            reply_ident, reply_seq = struct.unpack("!HH", data[ihl + 4:ihl + 8])
            if reply_ident == ident and sender[0] == address:
                replies[reply_seq] = sender[0]
    finally:
        sock.close()
    received = len(replies)
    return {"status": "finished", "stats": {"loss": count - received, "total": count},
            "rawOutput": "%d packets transmitted, %d received" % (count, received)}


def http_probe(target, options):
    port = int((options or {}).get("port") or 443)
    method = ((options or {}).get("request") or {}).get("method") or "GET"
    address = resolve_ip(target)
    if address is None:
        return {"status": "finished", "rawOutput": "name resolution failed"}
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE
    try:
        with socket.create_connection((address, port), timeout=2.0) as raw:
            with context.wrap_socket(raw, server_hostname=target) as tls:
                tls.settimeout(2.0)
                request = (
                    "%s / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n"
                    % (method, target)
                ).encode("ascii")
                tls.sendall(request)
                reply = tls.recv(1024).decode("latin1", "replace")
    except (OSError, ssl.SSLError) as error:
        return {"status": "finished", "rawOutput": "%s: %s" % (type(error).__name__, error)}
    first = reply.splitlines()[0] if reply.splitlines() else ""
    parts = first.split()
    status_code = int(parts[1]) if len(parts) >= 2 and parts[1].isdigit() else None
    outcome = {"status": "finished", "rawOutput": first}
    if status_code is not None:
        outcome["statusCode"] = status_code
    return outcome


def main():
    body = json.loads(sys.stdin.read() or "{}")
    kind = body.get("type")
    target = body.get("target")
    options = body.get("measurementOptions") or {}
    if kind == "dns":
        try:
            answer = dns_query(target)
        except (OSError, ValueError) as error:
            result = {"status": "finished", "rawOutput": "dns query failed: %s" % error}
        else:
            addresses = answer["addresses"]
            if addresses:
                raw = "".join(
                    "%s. 60 IN A %s\n" % (target.rstrip("."), address) for address in addresses
                )
                result = {"status": "finished", "resolvedAddress": addresses[0], "rawOutput": raw}
            else:
                names = {0: "NOERROR", 2: "SERVFAIL", 3: "NXDOMAIN", 5: "REFUSED"}
                result = {"status": "finished", "rawOutput": "Status: %s\n" % names.get(answer["rcode"], answer["rcode"])}
    elif kind == "ping":
        result = ping(target)
    elif kind == "http":
        result = http_probe(target, options)
    else:
        result = {"status": "failed", "rawOutput": "unsupported measurement type %r" % kind}
    print(json.dumps({"probe": PROBE, "result": result}, sort_keys=True))


if __name__ == "__main__":
    main()
'''

_DRIVER_SCRIPT = r'''#!/usr/bin/env python3
import json
import os
import socket
import subprocess
import sys
import time

CASE = sys.argv[1]
DIRECTORY = sys.argv[2]
PRODUCT = sys.argv[3]
HOSTS_FILE = sys.argv[4]
HOSTS_MARKER = sys.argv[5]
PROVIDER_HOST = sys.argv[6]
DNS_SERVER = sys.argv[7]
TARGET_HOST = sys.argv[8]
TARGET_IP = sys.argv[9]
BLACKHOLE_HOST = sys.argv[10]
BLACKHOLE_IP = sys.argv[11]
NODE2_HOST = "node2.testbed.internal"
MISSING_HOST = "reach-missing.testbed.internal"
sys.path.insert(0, os.path.join(PRODUCT, "tools", "podman_e2e"))
from terminal_driver import TerminalDriver, TerminalDriverError, Prompt  # noqa: E402

MODE_FILE = os.path.join(DIRECTORY, "mode")
REQUEST_LOG = os.path.join(DIRECTORY, "requests.jsonl")
EVENT_LOG = os.path.join(DIRECTORY, "events.jsonl")
CA_FILE = os.path.join(DIRECTORY, "ca.pem")
SERVER = os.path.join(DIRECTORY, "server.py")
PROBE_HELPER = os.path.join(DIRECTORY, "probe.py")
SERVER_LOG = os.path.join(DIRECTORY, "server.log")


def write_mode(name):
    with open(MODE_FILE, "w", encoding="utf-8") as handle:
        handle.write(name)


def clear_requests():
    open(REQUEST_LOG, "w", encoding="utf-8").close()


def clear_events():
    open(EVENT_LOG, "w", encoding="utf-8").close()


def requests():
    items = []
    try:
        with open(REQUEST_LOG, encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    items.append(json.loads(line))
    except OSError:
        pass
    return items


def events():
    items = []
    try:
        with open(EVENT_LOG, encoding="utf-8") as handle:
            for line in handle:
                if line.strip():
                    items.append(json.loads(line))
    except OSError:
        pass
    return items


def measurement_events(kind=None, target=None):
    return [
        item for item in events()
        if item.get("event") == "measurement"
        and (kind is None or item.get("kind") == kind)
        and (target is None or item.get("target") == target)
    ]


def base_env(mode):
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": "/root",
        "LANG": "C.UTF-8",
        "GOWAVE_WIZARD_LANG": "en",
        "GOWAVE_REACHABILITY": mode,
        "SSL_CERT_FILE": CA_FILE,
        "SCRIPT_DIR": PRODUCT,
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    return env


PRELUDE = (
    "set -Eeuo pipefail\n"
    "source %s/modules/i18n.sh\n"
    "source %s/modules/geoip.sh\n"
    "source %s/modules/wizard.sh\n" % (PRODUCT, PRODUCT, PRODUCT)
)

CONSENT = r"will be sent to api\.globalping\.io.*\[y/N\]: "
COUNTRY = r"Country for the check .*4\) another ISO 3166-1 code: "
MENU = r"3\) stop the installation\n> "


def run_pty(script, mode, exchanges, timeout=120.0):
    argv = ["bash", "-c", PRELUDE + script]
    with TerminalDriver(argv, env=base_env(mode), timeout=timeout) as terminal:
        for pattern, answer, name in exchanges:
            terminal.expect(pattern, timeout_seconds=40.0, name=name)
            terminal.send(answer)
        code = terminal.finish(timeout_seconds=60.0)
        return code, terminal.transcript()


def run_pipe(script, mode, timeout=120.0):
    finished = subprocess.run(
        ["bash", "-c", PRELUDE + script], input="", text=True,
        capture_output=True, env=base_env(mode), timeout=timeout,
    )
    return finished.returncode, finished.stdout + finished.stderr


PROBE_SCRIPT = (
    "rc=0\n"
    "reachability_prepare \"%s (%s)\"\n"
    "reachability_probe pre %s %s || rc=$?\n"
    "printf 'PROBE_RC=%%s\\n' \"$rc\"\n"
) % (TARGET_HOST, TARGET_IP, TARGET_HOST, TARGET_IP)


def probe_script(host, ip, stage="pre"):
    return (
        "rc=0\n"
        "reachability_prepare \"%s (%s)\"\n"
        "reachability_probe %s %s %s || rc=$?\n"
        "printf 'PROBE_RC=%%s\\n' \"$rc\"\n"
    ) % (host, ip, stage, host, ip)


def shell_legs(facts):
    write_mode("measured")

    clear_requests()
    code, transcript = run_pty(PROBE_SCRIPT, "never", [])
    facts["never_sent_nothing"] = (
        code == 0 and not requests() and "Check reachability" not in transcript
    )

    clear_requests()
    code, transcript = run_pipe(PROBE_SCRIPT, "ask")
    facts["no_terminal_no_consent"] = (
        code == 0 and not requests() and "Check reachability" not in transcript
    )

    clear_requests()
    code, transcript = run_pty(PROBE_SCRIPT, "ask", [(CONSENT, "n", "consent")])
    facts["declined_sent_nothing"] = (
        code == 0 and not requests() and "External reachability check skipped." in transcript
    )

    clear_requests()
    code, transcript = run_pty(PROBE_SCRIPT, "yes", [(COUNTRY, "UK", "country")])
    facts["invalid_country_sent_nothing"] = code == 0 and not requests()

    clear_requests()
    code, transcript = run_pty(
        PROBE_SCRIPT, "ask", [(CONSENT, "y", "consent"), (COUNTRY, "1", "country")]
    )
    posts = [item for item in requests() if item["method"] == "POST"]
    bodies = [item["body"] for item in posts]
    types = [body.get("type") for body in bodies]
    targets = {body.get("target") for body in bodies}
    facts["preset_pre_measured"] = (
        code == 0
        and "country: RU" in transcript
        and "reachability: measured from individual probes; this is not country-wide coverage"
        in transcript
        and "PROBE_RC=0" in transcript
    )
    facts["preset_pre_country"] = bool(bodies) and all(
        (body.get("locations") or [{}])[0].get("country") == "RU" for body in bodies
    )
    facts["preset_pre_dns_ping_only"] = types == ["dns", "ping", "ping"]
    facts["preset_pre_both_targets"] = targets == {TARGET_HOST, TARGET_IP}
    facts["consent_asked_once"] = transcript.count("will be sent") == 1

    clear_requests()
    post_script = probe_script(TARGET_HOST, TARGET_IP, "post")
    code, transcript = run_pty(
        post_script, "yes", [(COUNTRY, "3", "country")]
    )
    bodies = [item["body"] for item in requests() if item["method"] == "POST"]
    types = [body.get("type") for body in bodies]
    http_bodies = [body for body in bodies if body.get("type") == "http"]
    facts["post_stage_forwarded"] = (
        code == 0
        and "country: IR" in transcript
        and ("https %s:443" % TARGET_IP) in transcript
        and ("https %s:443" % TARGET_HOST) in transcript
        and types == ["dns", "ping", "ping", "http", "http"]
        and len(http_bodies) == 2
        and all(
            (body.get("measurementOptions") or {}).get("port") == 443
            and (body.get("measurementOptions") or {}).get("protocol") == "HTTPS"
            and ((body.get("measurementOptions") or {}).get("request") or {}).get("method") == "HEAD"
            for body in http_bodies
        )
    )

    clear_requests()
    two_nodes = (
        probe_script(TARGET_HOST, TARGET_IP)
        + probe_script(NODE2_HOST, TARGET_IP)
    )
    code, transcript = run_pty(
        two_nodes, "ask", [(CONSENT, "y", "consent"), (COUNTRY, "DE", "country")]
    )
    bodies = [item["body"] for item in requests() if item["method"] == "POST"]
    targets = {body.get("target") for body in bodies}
    facts["two_nodes_consent_once"] = transcript.count("will be sent") == 1
    facts["two_nodes_country_once"] = transcript.count("Country for the check") == 1
    facts["two_nodes_both_probed"] = (
        code == 0
        and {TARGET_HOST, TARGET_IP, NODE2_HOST}.issubset(targets)
        and all(
            (body.get("locations") or [{}])[0].get("country") == "DE" for body in bodies
        )
    )

    clear_requests()
    decide = (
        "rc=0\n"
        "reachability_decide node.example.com DE || rc=$?\n"
        "printf 'verdict=%s\\n' \"$rc\"\n"
    )
    code, transcript = run_pty(decide, "never", [(MENU, "2", "menu")])
    facts["decide_skip"] = (
        code == 0 and "verdict=2" in transcript and "did not answer probes from DE" in transcript
    )

    code, transcript = run_pty(decide, "never", [(MENU, "3", "menu")])
    facts["decide_stop"] = code == 0 and "verdict=3" in transcript

    code, transcript = run_pty(
        decide, "never",
        [(MENU, "x", "menu"), (r"Answer 1, 2 or 3\.\n> ", "1", "menu-again")],
    )
    facts["decide_invalid_reasked"] = (
        code == 0
        and "Answer 1, 2 or 3." in transcript
        and "verdict=0" in transcript
    )

    code, transcript = run_pipe(decide + "reachability_decide node.example.com DE < /dev/null || rc=$?\nprintf 'verdict=%s\\n' \"$rc\"\n", "never")
    facts["decide_no_terminal_keeps"] = (
        code == 0 and "verdict=0" in transcript and not requests()
    )


def client(command, mode):
    write_mode(mode)
    clear_requests()
    env = {"PATH": os.environ["PATH"], "LANG": "C.UTF-8", "SSL_CERT_FILE": CA_FILE}
    finished = subprocess.run(
        [sys.executable, os.path.join(PRODUCT, "modules", "reachability.py"), *command],
        text=True, capture_output=True, env=env, timeout=60,
    )
    return finished.returncode, finished.stdout + finished.stderr


def provider_legs(facts):
    pre = ["--country", "DE", "--host", TARGET_HOST, "--ip", TARGET_IP, "--stage", "pre"]
    write_mode("measured")
    clear_requests()
    clear_events()
    code, output = client(pre, "measured")
    posts = [item for item in requests() if item["method"] == "POST"]
    bodies = [item["body"] for item in posts]
    types = [body.get("type") for body in bodies]
    targets = {body.get("target") for body in bodies}
    measured_events = events()
    facts["measured_rc_zero"] = (
        code == 0
        and any(
            item.get("kind") == "dns" and item.get("target") == TARGET_HOST
            and (item.get("result") or {}).get("resolvedAddress") == TARGET_IP
            for item in measured_events
        )
        and any(
            item.get("kind") == "ping" and item.get("target") == TARGET_IP
            and (item.get("result") or {}).get("stats") == {"loss": 0, "total": 3}
            for item in measured_events
        )
    )
    facts["measured_reports_provider_and_country"] = (
        "provider: api.globalping.io" in output
        and "country: DE" in output
        and "LOCAL, Isolated test stand" in output
    )
    facts["measured_individual_probes_not_countrywide"] = (
        "not country-wide coverage" in output
        and ("ping %s:" % TARGET_IP) in output
        and ("ping %s:" % TARGET_HOST) in output
    )
    facts["pre_only_dns_and_ping"] = (
        types == ["dns", "ping", "ping"]
        and "http" not in types
        and "443" not in json.dumps(bodies)
    )
    facts["pre_probes_both_targets"] = targets == {TARGET_HOST, TARGET_IP}
    facts["requests_carry_selected_country"] = bool(bodies) and all(
        (body.get("locations") or [{}])[0].get("country") == "DE" for body in bodies
    )

    post = ["--country", "IR", "--host", TARGET_HOST, "--ip", TARGET_IP, "--stage", "post"]
    clear_requests()
    clear_events()
    code, output = client(post, "measured")
    bodies = [item["body"] for item in requests() if item["method"] == "POST"]
    types = [body.get("type") for body in bodies]
    http_bodies = [body for body in bodies if body.get("type") == "http"]
    http_events = [
        item for item in events()
        if item.get("kind") == "http"
        and isinstance((item.get("result") or {}).get("statusCode"), int)
    ]
    facts["post_probes_https_443_after_serving"] = (
        code == 0
        and types == ["dns", "ping", "ping", "http", "http"]
        and len(http_bodies) == 2
        and len(http_events) >= 2
        and all(
            (body.get("measurementOptions") or {}).get("port") == 443
            and (body.get("measurementOptions") or {}).get("protocol") == "HTTPS"
            and ((body.get("measurementOptions") or {}).get("request") or {}).get("method") == "HEAD"
            for body in http_bodies
        )
        and ("https %s:443" % TARGET_IP) in output
        and ("https %s:443" % TARGET_HOST) in output
        and "country: IR" in output
    )

    partial = ["--country", "DE", "--host", TARGET_HOST, "--ip", BLACKHOLE_IP, "--stage", "pre"]
    clear_requests()
    clear_events()
    code, output = client(partial, "measured")
    ping_lines = [line for line in output.splitlines() if line.startswith("ping ")]
    partial_events = events()
    facts["partial_loss_still_measured"] = (
        code == 0
        and "not country-wide coverage" in output
        and any(BLACKHOLE_IP in line and "loss 3/3" in line for line in ping_lines)
        and any(TARGET_HOST in line and "loss 0/3" in line for line in ping_lines)
        and any(
            item.get("kind") == "ping" and item.get("target") == BLACKHOLE_IP
            and (item.get("result") or {}).get("stats") == {"loss": 3, "total": 3}
            for item in partial_events
        )
        and any(
            item.get("kind") == "ping" and item.get("target") == TARGET_HOST
            and (item.get("result") or {}).get("stats") == {"loss": 0, "total": 3}
            for item in partial_events
        )
    )
    facts["diverging_results_stay_separate"] = len(ping_lines) == 2

    unreachable = ["--country", "DE", "--host", MISSING_HOST, "--ip", BLACKHOLE_IP, "--stage", "pre"]
    clear_requests()
    clear_events()
    code, output = client(unreachable, "measured")
    unreachable_events = events()
    facts["unreachable_rc_four"] = (
        code == 4
        and ("unreachable — no probe from DE reached %s" % MISSING_HOST) in output
        and "provider unavailable" not in output
        and any(
            item.get("kind") == "dns" and item.get("target") == MISSING_HOST
            and not (item.get("result") or {}).get("resolvedAddress")
            for item in unreachable_events
        )
        and any(
            item.get("kind") == "ping" and item.get("target") == BLACKHOLE_IP
            and (item.get("result") or {}).get("stats") == {"loss": 3, "total": 3}
            for item in unreachable_events
        )
    )

    dns_only = ["--country", "DE", "--host", BLACKHOLE_HOST, "--ip", BLACKHOLE_IP, "--stage", "pre"]
    clear_requests()
    clear_events()
    code, output = client(dns_only, "measured")
    dns_events = events()
    facts["dns_answer_alone_not_reachability"] = (
        code == 4
        and BLACKHOLE_IP in output
        and "unreachable" in output
        and any(
            item.get("kind") == "dns" and item.get("target") == BLACKHOLE_HOST
            and (item.get("result") or {}).get("resolvedAddress") == BLACKHOLE_IP
            for item in dns_events
        )
        and any(
            item.get("kind") == "ping" and item.get("target") == BLACKHOLE_HOST
            and (item.get("result") or {}).get("stats") == {"loss": 3, "total": 3}
            for item in dns_events
        )
    )

    clear_requests()
    clear_events()
    hidden_helper = PROBE_HELPER + ".absent"
    os.replace(PROBE_HELPER, hidden_helper)
    try:
        code, output = client(pre, "measured")
    finally:
        os.replace(hidden_helper, PROBE_HELPER)
    no_result_events = events()
    facts["finished_without_results_not_determined"] = (
        code == 3
        and "not determined" in output
        and "returned no result" in output
        and "unreachable" not in output
        and "provider unavailable" not in output
        and any(item.get("event") == "probe_helper_failed" for item in no_result_events)
        and not any(item.get("event") == "measurement" for item in no_result_events)
    )

    clear_requests()
    clear_events()
    code, output = client(
        ["--country", "CN", "--host", TARGET_HOST, "--ip", TARGET_IP, "--stage", "pre"],
        "measured",
    )
    coverage_events = events()
    facts["absent_probe_not_measured"] = (
        code == 3
        and "not measured" in output
        and "no probe in CN" in output
        and "not country-wide coverage" not in output
        and any(
            item.get("event") == "coverage_denied" and item.get("country") == "CN"
            for item in coverage_events
        )
        and not any(item.get("event") == "measurement" for item in coverage_events)
    )

    clear_requests()
    clear_events()
    code, output = client(pre, "provider-error")
    outage_events = events()
    facts["provider_http_error_distinct"] = (
        code == 2
        and "provider unavailable" in output
        and "HTTP 503" in output
        and "unreachable" not in output
        and any(item.get("event") == "service_unavailable" for item in outage_events)
    )
    write_mode("measured")


def start_server():
    log = open(SERVER_LOG, "w", encoding="utf-8")
    process = subprocess.Popen(
        [sys.executable, SERVER, DIRECTORY, "443", DNS_SERVER],
        stdout=log, stderr=subprocess.STDOUT,
    )
    deadline = time.monotonic() + 15
    while time.monotonic() < deadline:
        if process.poll() is not None:
            raise RuntimeError("provider fixture exited: %s" % open(SERVER_LOG, encoding="utf-8").read()[-800:])
        try:
            with socket.create_connection(("127.0.0.1", 443), timeout=0.5):
                return process, log
        except OSError:
            time.sleep(0.1)
    process.terminate()
    raise RuntimeError("provider fixture did not listen on 443")


def install_hosts():
    try:
        lines = open(HOSTS_FILE, encoding="utf-8").read().splitlines()
    except OSError:
        lines = []
    lines = [line for line in lines if HOSTS_MARKER not in line]
    lines.append("127.0.0.1 %s  # %s" % (PROVIDER_HOST, HOSTS_MARKER))
    with open(HOSTS_FILE, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def remove_hosts():
    try:
        lines = open(HOSTS_FILE, encoding="utf-8").read().splitlines()
    except OSError:
        return
    lines = [line for line in lines if HOSTS_MARKER not in line]
    with open(HOSTS_FILE, "w", encoding="utf-8") as handle:
        handle.write("\n".join(lines) + "\n")
        handle.flush()
        os.fsync(handle.fileno())


def main():
    facts = {}
    process = None
    log = None
    install_hosts()
    try:
        process, log = start_server()
        if CASE == "opt-in":
            shell_legs(facts)
        else:
            provider_legs(facts)
            process.terminate()
            process.wait(timeout=10)
            log.close()
            code, output = client(
                ["--country", "DE", "--host", TARGET_HOST, "--ip", TARGET_IP, "--stage", "pre"],
                "measured",
            )
            facts["provider_network_error_distinct"] = (
                code == 2
                and "provider unavailable" in output
                and "unreachable" not in output
                and "refused" in output.lower()
            )
    finally:
        if process is not None and process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()
        if log is not None:
            log.close()
        remove_hosts()
    print(json.dumps(facts, sort_keys=True))


if __name__ == "__main__":
    main()
'''


def _generate_certificates(directory: Path) -> Dict[str, Path]:
    """A private CA and a server certificate for the provider hostname."""
    ca_key = directory / "ca.key"
    ca_pem = directory / "ca.pem"
    server_key = directory / "server.key"
    server_csr = directory / "server.csr"
    server_pem = directory / "server.pem"
    extensions = directory / "server.ext"
    extensions.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        f"subjectAltName=DNS:{PROVIDER_HOST}\n"
        "authorityKeyIdentifier=keyid,issuer\n"
        "subjectKeyIdentifier=hash\n",
        encoding="utf-8",
    )
    subprocess.run(
        [
            "openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(ca_key), "-out", str(ca_pem), "-days", "2",
            "-subj", "/CN=GOWAVE Reachability Fixture CA",
            "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign",
            "-addext", "subjectKeyIdentifier=hash",
        ],
        check=True, capture_output=True, timeout=120,
    )
    subprocess.run(
        [
            "openssl", "req", "-newkey", "rsa:2048", "-nodes",
            "-keyout", str(server_key), "-out", str(server_csr),
            "-subj", f"/CN={PROVIDER_HOST}",
        ],
        check=True, capture_output=True, timeout=120,
    )
    subprocess.run(
        [
            "openssl", "x509", "-req", "-in", str(server_csr),
            "-CA", str(ca_pem), "-CAkey", str(ca_key), "-CAcreateserial",
            "-out", str(server_pem), "-days", "2", "-extfile", str(extensions),
        ],
        check=True, capture_output=True, timeout=120,
    )
    server_key.chmod(0o600)
    return {"ca": ca_pem, "server.pem": server_pem, "server.key": server_key}


def _facts(result: Any, case_id: str) -> Dict[str, Any]:
    require(case_id, result.returncode == 0,
            f"the reachability probe exited {result.returncode}: "
            f"{(result.stderr or '').strip()[-800:]}")
    try:
        return json.loads((result.stdout or "").strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError) as error:
        raise AssertionError(
            f"{case_id}: the reachability probe answered no JSON report: {error}; "
            f"stdout={result.stdout[-800:]!r}, stderr={result.stderr[-800:]!r}"
        ) from None


def _evidence(facts: Dict[str, Any], case_id: str) -> Dict[str, Any]:
    failed = [key for key, value in facts.items() if not value]
    if failed:
        raise AssertionError(f"{case_id}: reachability behaviour failed: {', '.join(failed)}")
    return facts


def _run_case(product: Any, case_id: str, label: str, mode: str) -> Dict[str, Any]:
    from tools.podman_e2e import environment_gate, topology as topology_module

    host = environment_gate._host_of(product, case_id)
    plan = host.plan
    dns_ip = str(plan.dns_ip)
    target_ip = str(plan.target_ip)
    target_host = topology_module.PANEL_DOMAIN
    original_zone = json.loads(host.dns_zone_file().read_text(encoding="utf-8"))
    host.add_dns_records({
        "reach-blackhole.testbed.internal": {"A": ["203.0.113.9"]},
        "node2.testbed.internal": {"A": [target_ip]},
    })
    try:
        with environment_gate._gate_host(product, case_id, label) as gate:
            install_packages(gate, case_id, ("python3",))
            copy_worktree(gate, case_id)
            with tempfile.TemporaryDirectory(prefix="gowave-reach-certs-") as directory:
                certs = _generate_certificates(Path(directory))
                gate.ssh.run(
                    f"set -Eeuo pipefail; rm -rf {FIXTURE_DIR}; mkdir -p {FIXTURE_DIR}; chmod 0700 {FIXTURE_DIR}",
                    timeout=60,
                )
                for name, local in (
                    ("ca.pem", certs["ca"]),
                    ("server.pem", certs["server.pem"]),
                    ("server.key", certs["server.key"]),
                ):
                    copied = gate.ssh.copy_to_remote(local, f"{FIXTURE_DIR}/{name}", timeout=120)
                    require(case_id, copied.returncode == 0,
                            f"the certificate could not be copied: "
                            f"{(copied.stderr or copied.stdout or '')[-400:]}")
            prepared = gate.ssh.run(
                "set -Eeuo pipefail; "
                f"chmod 0600 {FIXTURE_DIR}/server.key; "
                f"cat > {FIXTURE_DIR}/server.py <<'GOWAVE_REACH_SERVER'\n{_SERVER_SCRIPT}\nGOWAVE_REACH_SERVER\n"
                f"cat > {FIXTURE_DIR}/probe.py <<'GOWAVE_REACH_PROBE'\n{_PROBE_SCRIPT}\nGOWAVE_REACH_PROBE\n"
                f"cat > {FIXTURE_DIR}/driver.py <<'GOWAVE_REACH_DRIVER'\n{_DRIVER_SCRIPT}\nGOWAVE_REACH_DRIVER\n"
                "python3 -m py_compile "
                f"{FIXTURE_DIR}/server.py {FIXTURE_DIR}/probe.py {FIXTURE_DIR}/driver.py",
                timeout=120,
            )
            require(case_id, prepared.returncode == 0,
                    f"the reachability fixture could not be prepared: "
                    f"{(prepared.stderr or prepared.stdout or '')[-800:]}")
            result = gate.ssh.run(
                f"python3 {FIXTURE_DIR}/driver.py {mode} {FIXTURE_DIR} {PRODUCT_DIR} "
                f"{HOSTS_FILE} {HOSTS_MARKER} {PROVIDER_HOST} {dns_ip} {target_host} {target_ip} "
                "reach-blackhole.testbed.internal 203.0.113.9",
                timeout=600,
            )
        return _evidence(_facts(result, case_id), case_id)
    finally:
        host.write_dns_zone(original_zone)


def case_reachability_opt_in(product: Any, context: Any = None) -> Dict[str, Any]:
    facts = _run_case(product, CASE_ID, "reach-opt", "opt-in")
    return {
        "never_sent_nothing": facts["never_sent_nothing"],
        "no_terminal_no_consent": facts["no_terminal_no_consent"],
        "declined_sent_nothing": facts["declined_sent_nothing"],
        "invalid_country_sent_nothing": facts["invalid_country_sent_nothing"],
        "preset_pre_measured": facts["preset_pre_measured"],
        "preset_pre_country": facts["preset_pre_country"],
        "preset_pre_dns_ping_only": facts["preset_pre_dns_ping_only"],
        "preset_pre_both_targets": facts["preset_pre_both_targets"],
        "consent_asked_once": facts["consent_asked_once"],
        "post_stage_forwarded": facts["post_stage_forwarded"],
        "two_nodes_consent_once": facts["two_nodes_consent_once"],
        "two_nodes_country_once": facts["two_nodes_country_once"],
        "two_nodes_both_probed": facts["two_nodes_both_probed"],
        "decide_skip": facts["decide_skip"],
        "decide_stop": facts["decide_stop"],
        "decide_invalid_reasked": facts["decide_invalid_reasked"],
        "decide_no_terminal_keeps": facts["decide_no_terminal_keeps"],
    }


def case_reachability_provider(product: Any, context: Any = None) -> Dict[str, Any]:
    facts = _run_case(product, PROVIDER_CASE_ID, "reach-provider", "provider")
    return {
        "measured_rc_zero": facts["measured_rc_zero"],
        "measured_reports_provider_and_country": facts["measured_reports_provider_and_country"],
        "measured_individual_probes_not_countrywide": facts["measured_individual_probes_not_countrywide"],
        "pre_only_dns_and_ping": facts["pre_only_dns_and_ping"],
        "pre_probes_both_targets": facts["pre_probes_both_targets"],
        "requests_carry_selected_country": facts["requests_carry_selected_country"],
        "post_probes_https_443_after_serving": facts["post_probes_https_443_after_serving"],
        "partial_loss_still_measured": facts["partial_loss_still_measured"],
        "diverging_results_stay_separate": facts["diverging_results_stay_separate"],
        "unreachable_rc_four": facts["unreachable_rc_four"],
        "dns_answer_alone_not_reachability": facts["dns_answer_alone_not_reachability"],
        "finished_without_results_not_determined": facts["finished_without_results_not_determined"],
        "absent_probe_not_measured": facts["absent_probe_not_measured"],
        "provider_http_error_distinct": facts["provider_http_error_distinct"],
        "provider_network_error_distinct": facts["provider_network_error_distinct"],
    }
