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
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

DIRECTORY = sys.argv[1]
PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 443
MODE_FILE = os.path.join(DIRECTORY, "mode")
REQUEST_LOG = os.path.join(DIRECTORY, "requests.jsonl")
LOCK = threading.Lock()
STATE = {"next": 0, "stores": {}}


def current_mode():
    try:
        with open(MODE_FILE, encoding="utf-8") as handle:
            return handle.read().strip() or "measured"
    except OSError:
        return "measured"


def append_log(entry):
    with LOCK:
        with open(REQUEST_LOG, "a", encoding="utf-8") as handle:
            handle.write(json.dumps(entry, sort_keys=True) + "\n")
            handle.flush()


def finished_result(body, mode_name):
    kind = body.get("type")
    target = body.get("target")
    locations = body.get("locations") or [{}]
    country = locations[0].get("country", "DE")
    probe = {"country": country, "city": "Fixture City", "network": "AS64500"}
    outcome = {"status": "finished", "rawOutput": ""}
    if kind == "dns":
        outcome["resolvedAddress"] = "203.0.113.9"
        outcome["rawOutput"] = "%s. 60 IN A 203.0.113.9\n" % target
    elif kind == "ping":
        loss = 0
        if mode_name in ("unreachable", "dns-alone"):
            loss = 3
        elif mode_name == "partial":
            loss = 3 if target == "203.0.113.9" else 0
        outcome["stats"] = {"loss": loss, "total": 3}
    elif kind == "http":
        if mode_name not in ("unreachable", "dns-alone"):
            outcome["statusCode"] = 204
    return {"probe": probe, "result": outcome}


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
        append_log({"method": "POST", "path": self.path, "mode": mode_name, "body": body})
        if mode_name == "provider-error":
            self.send_json(503, {"error": "fixture provider outage"})
            return
        with LOCK:
            STATE["next"] += 1
            ident = "m%d" % STATE["next"]
            STATE["stores"][ident] = body
        probes = 0 if mode_name == "no-coverage" else 1
        self.send_json(201, {"id": ident, "probesCount": probes})

    def do_GET(self):
        mode_name = current_mode()
        append_log({"method": "GET", "path": self.path, "mode": mode_name, "body": {}})
        if mode_name == "provider-error":
            self.send_json(503, {"error": "fixture provider outage"})
            return
        ident = self.path.rstrip("/").split("/")[-1]
        body = STATE["stores"].get(ident, {"type": "ping", "target": ""})
        results = [] if mode_name == "no-result" else [finished_result(body, mode_name)]
        self.send_json(200, {"id": ident, "status": "finished", "results": results})


def main():
    server = ThreadingHTTPServer(("127.0.0.1", PORT), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(os.path.join(DIRECTORY, "server.pem"), os.path.join(DIRECTORY, "server.key"))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    server.serve_forever()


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
sys.path.insert(0, os.path.join(PRODUCT, "tools", "podman_e2e"))
from terminal_driver import TerminalDriver, TerminalDriverError, Prompt  # noqa: E402

MODE_FILE = os.path.join(DIRECTORY, "mode")
REQUEST_LOG = os.path.join(DIRECTORY, "requests.jsonl")
CA_FILE = os.path.join(DIRECTORY, "ca.pem")
SERVER = os.path.join(DIRECTORY, "server.py")
SERVER_LOG = os.path.join(DIRECTORY, "server.log")


def write_mode(name):
    with open(MODE_FILE, "w", encoding="utf-8") as handle:
        handle.write(name)


def clear_requests():
    open(REQUEST_LOG, "w", encoding="utf-8").close()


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
    "reachability_prepare \"a.example.com (203.0.113.1)\"\n"
    "reachability_probe pre a.example.com 203.0.113.1 || rc=$?\n"
    "printf 'PROBE_RC=%s\\n' \"$rc\"\n"
)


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
    facts["preset_pre_both_targets"] = targets == {"a.example.com", "203.0.113.1"}
    facts["consent_asked_once"] = transcript.count("will be sent") == 1

    clear_requests()
    post_script = (
        "reachability_prepare \"a.example.com (203.0.113.1)\"\n"
        "reachability_probe post a.example.com 203.0.113.1\n"
    )
    code, transcript = run_pty(
        post_script, "yes", [(COUNTRY, "3", "country")]
    )
    bodies = [item["body"] for item in requests() if item["method"] == "POST"]
    types = [body.get("type") for body in bodies]
    http_bodies = [body for body in bodies if body.get("type") == "http"]
    facts["post_stage_forwarded"] = (
        code == 0
        and "country: IR" in transcript
        and "https 203.0.113.1:443" in transcript
        and "https a.example.com:443" in transcript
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
        "reachability_prepare \"a.example.com (203.0.113.1)\" \"b.example.com (203.0.113.2)\"\n"
        "reachability_prepare \"a.example.com (203.0.113.1)\" \"b.example.com (203.0.113.2)\"\n"
        "reachability_probe pre a.example.com 203.0.113.1\n"
        "reachability_probe pre b.example.com 203.0.113.2\n"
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
        and {"a.example.com", "203.0.113.1", "b.example.com", "203.0.113.2"}.issubset(targets)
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
    pre = ["--country", "DE", "--host", "panel.example.com", "--ip", "203.0.113.9", "--stage", "pre"]
    code, output = client(pre, "measured")
    posts = [item for item in requests() if item["method"] == "POST"]
    bodies = [item["body"] for item in posts]
    types = [body.get("type") for body in bodies]
    targets = {body.get("target") for body in bodies}
    facts["measured_rc_zero"] = code == 0
    facts["measured_reports_provider_and_country"] = (
        "provider: api.globalping.io" in output
        and "country: DE" in output
        and "DE, Fixture City" in output
    )
    facts["measured_individual_probes_not_countrywide"] = (
        "not country-wide coverage" in output
        and "ping 203.0.113.9:" in output
        and "ping panel.example.com:" in output
    )
    facts["pre_only_dns_and_ping"] = (
        types == ["dns", "ping", "ping"]
        and "http" not in types
        and "443" not in json.dumps(bodies)
    )
    facts["pre_probes_both_targets"] = targets == {"panel.example.com", "203.0.113.9"}
    facts["requests_carry_selected_country"] = bool(bodies) and all(
        (body.get("locations") or [{}])[0].get("country") == "DE" for body in bodies
    )

    post = ["--country", "IR", "--host", "panel.example.com", "--ip", "203.0.113.9", "--stage", "post"]
    code, output = client(post, "measured")
    bodies = [item["body"] for item in requests() if item["method"] == "POST"]
    types = [body.get("type") for body in bodies]
    http_bodies = [body for body in bodies if body.get("type") == "http"]
    facts["post_probes_https_443_after_serving"] = (
        code == 0
        and types == ["dns", "ping", "ping", "http", "http"]
        and len(http_bodies) == 2
        and all(
            (body.get("measurementOptions") or {}).get("port") == 443
            and (body.get("measurementOptions") or {}).get("protocol") == "HTTPS"
            and ((body.get("measurementOptions") or {}).get("request") or {}).get("method") == "HEAD"
            for body in http_bodies
        )
        and "https 203.0.113.9:443" in output
        and "https panel.example.com:443" in output
        and "country: IR" in output
    )

    code, output = client(pre, "partial")
    ping_lines = [line for line in output.splitlines() if line.startswith("ping ")]
    facts["partial_loss_still_measured"] = (
        code == 0
        and "not country-wide coverage" in output
        and any("203.0.113.9" in line and "loss 3/3" in line for line in ping_lines)
        and any("panel.example.com" in line and "loss 0/3" in line for line in ping_lines)
    )
    facts["diverging_results_stay_separate"] = len(ping_lines) == 2

    code, output = client(pre, "unreachable")
    facts["unreachable_rc_four"] = (
        code == 4
        and "unreachable — no probe from DE reached panel.example.com" in output
        and "provider unavailable" not in output
    )

    code, output = client(pre, "dns-alone")
    facts["dns_answer_alone_not_reachability"] = (
        code == 4
        and "203.0.113.9" in output
        and "unreachable" in output
    )

    code, output = client(pre, "no-result")
    facts["finished_without_results_not_determined"] = (
        code == 3
        and "not determined" in output
        and "returned no result" in output
        and "unreachable" not in output
        and "provider unavailable" not in output
    )

    code, output = client(
        ["--country", "CN", "--host", "panel.example.com", "--ip", "203.0.113.9", "--stage", "pre"],
        "no-coverage",
    )
    facts["absent_probe_not_measured"] = (
        code == 3
        and "not measured" in output
        and "no probe in CN" in output
        and "not country-wide coverage" not in output
    )

    code, output = client(pre, "provider-error")
    facts["provider_http_error_distinct"] = (
        code == 2
        and "provider unavailable" in output
        and "HTTP 503" in output
        and "unreachable" not in output
    )


def start_server():
    log = open(SERVER_LOG, "w", encoding="utf-8")
    process = subprocess.Popen(
        [sys.executable, SERVER, DIRECTORY, "443"],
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
                ["--country", "DE", "--host", "panel.example.com", "--ip", "203.0.113.9", "--stage", "pre"],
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
    from tools.podman_e2e import environment_gate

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
            f"cat > {FIXTURE_DIR}/driver.py <<'GOWAVE_REACH_DRIVER'\n{_DRIVER_SCRIPT}\nGOWAVE_REACH_DRIVER\n"
            "python3 -m py_compile "
            f"{FIXTURE_DIR}/server.py {FIXTURE_DIR}/driver.py",
            timeout=120,
        )
        require(case_id, prepared.returncode == 0,
                f"the reachability fixture could not be prepared: "
                f"{(prepared.stderr or prepared.stdout or '')[-800:]}")
        result = gate.ssh.run(
            f"python3 {FIXTURE_DIR}/driver.py {mode} {FIXTURE_DIR} {PRODUCT_DIR} "
            f"{HOSTS_FILE} {HOSTS_MARKER} {PROVIDER_HOST}",
            timeout=600,
        )
    return _evidence(_facts(result, case_id), case_id)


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
