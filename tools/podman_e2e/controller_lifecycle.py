#!/usr/bin/env python3
"""A real-controller lab on disposable sshd/systemd targets.

``tools/live_vps/operator.py`` is driven on a disposable controller container
whose only network is the run's internal data network: it has no default route,
no inherited ``SSH_AUTH_SOCK`` and an empty ``HOME``. Two independent local DNS
servers answer on ``1.1.1.1`` and ``8.8.8.8`` inside that namespace, the targets
carry global addresses from the stand's data subnet, and their real sshd and
systemd hold the password login, the temporary ``authorized_keys`` entry and the
expiry timer the controller installs and revokes.

The product functions are called unchanged: ``load_config``,
``verify_all_domains`` (``dig`` over the wire), ``_bootstrap_one`` (paramiko
against real sshd), ``_revoke_all``/``_cleanup_access`` and the report writers.
The test scripts only answer the fingerprint and password prompts over a real
pty and record what the targets actually hold afterwards.
"""
from __future__ import annotations

import contextlib
import ipaddress
import json
import os
import platform
import secrets
import tempfile
from pathlib import Path
from typing import Any, Dict, Iterator, List, Optional

from modules import cascade_live_probe as live_probe
from tools.podman_e2e import environment_gate, target_image
from tools.podman_e2e.runner import CaseBlocked, require
from tools.podman_e2e.worktree_copy import copy_worktree, install_packages

PRODUCT_DIR = "/tmp/gowave-product"
HOME_DIR = "/tmp/gowave-controller-home"
RUNTIME_DIR = "/tmp/gowave-controller-runtime"
OUT_DIR = "/tmp/gowave-controller-out"
DRIVER = "/tmp/gowave-controller-driver.py"
CHILD = "/tmp/gowave-controller-bootstrap.py"
SUFFIX = "testbed.internal"
DOMAINS = {
    "panel": f"panel.controller.{SUFFIX}",
    "panel_reality": f"panel-reality.controller.{SUFFIX}",
    "node": f"node.controller.{SUFFIX}",
    "node_reality": f"node-reality.controller.{SUFFIX}",
}

CONTROLLER_PACKAGES = (
    "python3", "python3-paramiko", "python3-yaml", "openssh-client",
    "bind9-dnsutils", "iproute2", "curl", "openssl",
)
TARGET_PACKAGES = ("iproute2",)

ALLOWED_ENV = {
    "PATH", "HOME", "LANG", "LC_ALL", "PYTHONDONTWRITEBYTECODE",
    "PYTHONPATH", "TMPDIR",
}

_CHILD_SCRIPT = r'''#!/usr/bin/env python3
import json
import sys
from pathlib import Path

PRODUCT = Path("/tmp/gowave-product")
sys.path.insert(0, str(PRODUCT))
sys.path.insert(0, str(PRODUCT / "tools"))
from tools.live_vps import operator  # noqa: E402

params = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
result_path = Path(sys.argv[2])
targets = []
cleanup = None
outcome = "ok"
error = ""
try:
    for entry in params["targets"]:
        targets.append(operator._bootstrap_one(
            label=entry["label"],
            host=entry["host"],
            port=int(entry["port"]),
            username=entry["username"],
            run_id=params["run_id"],
            runtime_dir=Path(params["runtime_dir"]),
        ))
except BaseException as exc:
    outcome = "error"
    error = f"{type(exc).__name__}: {exc}"
    if params.get("cleanup_on_error") and targets:
        results, ok = operator._revoke_all(targets)
        cleanup = {
            "results": results,
            "ok": ok,
            "message": operator._cleanup_summary_message({
                "status": "PASS" if ok else "INCOMPLETE", "targets": results,
            }),
        }
payload = {"outcome": outcome, "error": error, "targets": targets, "cleanup": cleanup}
result_path.write_text(json.dumps(payload, sort_keys=True, default=str), encoding="utf-8")
result_path.chmod(0o600)
sys.exit(0 if outcome == "ok" else 1)
'''

_DRIVER_SCRIPT = r'''#!/usr/bin/env python3
import fcntl
import ipaddress
import json
import os
import pty
import re
import select
import shutil
import signal
import subprocess
import sys
import termios
import threading
import time
from pathlib import Path

PRODUCT = Path("/tmp/gowave-product")
sys.path.insert(0, str(PRODUCT))
sys.path.insert(0, str(PRODUCT / "tools"))
from tools.live_vps import operator  # noqa: E402

DNS_FIXTURE = PRODUCT / "tests" / "fixtures" / "dns_server.py"
CHILD = Path("/tmp/gowave-controller-bootstrap.py")
RUNTIME = Path("/tmp/gowave-controller-runtime")
OUT = Path("/tmp/gowave-controller-out")
TARGETS_FILE = RUNTIME / "targets.json"


def environment_facts():
    forbidden = sorted(
        key for key in os.environ
        if key.startswith(("GOWAVE_", "VPS_", "AWS_", "GITHUB_TOKEN"))
        or key == "SSH_AUTH_SOCK"
    )
    home = Path(os.environ.get("HOME", ""))
    return {
        "home_empty_at_start": home.is_dir() and not any(home.iterdir()),
        "environment_scrubbed": not forbidden,
        "forbidden_environment": forbidden,
        "ssh_agent_absent": "SSH_AUTH_SOCK" not in os.environ,
    }


def ensure_loopback_addresses():
    for address in ("1.1.1.1", "8.8.8.8"):
        subprocess.run(
            ["ip", "addr", "add", address + "/32", "dev", "lo"],
            capture_output=True, text=True, check=False,
        )


def write_zone(path, records):
    data = {"ttl": 30, "records": records, "behavior": {"mode": "answer", "delay_ms": 0}}
    path.write_text(json.dumps(data, sort_keys=True), encoding="utf-8")


def start_dns(payload):
    RUNTIME.mkdir(parents=True, exist_ok=True, mode=0o700)
    ensure_loopback_addresses()
    panel_ip = payload["panel_ip"]
    node_ip = payload["node_ip"]
    base_records = {
        payload["domains"]["panel"]: {"A": [panel_ip]},
        payload["domains"]["panel_reality"]: {"A": [panel_ip]},
        payload["domains"]["node"]: {"A": [node_ip]},
        payload["domains"]["node_reality"]: {"A": [node_ip]},
    }
    zone_a = RUNTIME / "dns-a.json"
    zone_b = RUNTIME / "dns-b.json"
    write_zone(zone_a, base_records)
    if payload.get("dns_mode") == "wrong-node":
        wrong = dict(base_records)
        wrong[payload["domains"]["node"]] = {"A": [payload["wrong_ip"]]}
        write_zone(zone_b, wrong)
    else:
        write_zone(zone_b, base_records)
    logs = {
        "1.1.1.1": RUNTIME / "dns-a.queries.jsonl",
        "8.8.8.8": RUNTIME / "dns-b.queries.jsonl",
    }
    for log in logs.values():
        log.write_text("", encoding="utf-8")
    processes = []
    for address, zone, log in (
        ("1.1.1.1", zone_a, logs["1.1.1.1"]),
        ("8.8.8.8", zone_b, logs["8.8.8.8"]),
    ):
        log.open("w", encoding="utf-8").close()
        process = subprocess.Popen(
            [
                sys.executable, str(DNS_FIXTURE),
                "--listen", address, "--port", "53",
                "--zone", str(zone), "--log", str(log),
                "--suffix", "testbed.internal", "--out-of-zone", "refused",
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        processes.append((address, process, log))
    time.sleep(0.5)
    for address, process, _log in processes:
        if process.poll() is not None:
            raise RuntimeError(f"DNS fixture on {address} exited with {process.returncode}")
    return processes


def stop_dns(processes):
    for _address, process, _log in processes:
        if process.poll() is None:
            process.terminate()
            try:
                process.wait(timeout=5)
            except subprocess.TimeoutExpired:
                process.kill()


def dns_query_facts(logs):
    summary = {}
    for address, path in logs.items():
        names = []
        try:
            for line in path.read_text(encoding="utf-8").splitlines():
                if not line.strip():
                    continue
                entry = json.loads(line)
                name = entry.get("name") or entry.get("qname") or (entry.get("question") or {}).get("name")
                if name:
                    names.append(str(name).rstrip("."))
        except OSError:
            pass
        summary[address] = {"answered": len(names), "names": sorted(set(names))}
    return summary


def write_config(payload, name="live_vps_config.env", panel_override=None):
    RUNTIME.mkdir(parents=True, exist_ok=True, mode=0o700)
    key = RUNTIME / "placeholder_id_ed25519"
    known = RUNTIME / "placeholder_known_hosts"
    if not key.exists():
        key.write_text("placeholder-key\n", encoding="utf-8")
        key.chmod(0o600)
    if not known.exists():
        known.write_text("placeholder host key\n", encoding="utf-8")
        known.chmod(0o600)
    panel_ip = panel_override if panel_override is not None else payload["panel_ip"]
    values = {
        "PANEL_IP": panel_ip,
        "PANEL_DOMAIN": payload["domains"]["panel"],
        "PANEL_REALITY_DOMAIN": payload["domains"]["panel_reality"],
        "PANEL_SSH_PORT": "22",
        "PANEL_SSH_USER": "root",
        "NODE_IP": payload["node_ip"],
        "NODE_DOMAIN": payload["domains"]["node"],
        "NODE_REALITY_DOMAIN": payload["domains"]["node_reality"],
        "NODE_SSH_PORT": "22",
        "NODE_SSH_USER": "root",
        "SSH_KEY_PATH": str(key),
        "SSH_KNOWN_HOSTS": str(known),
        "PANEL_SSH_KEY_PATH": str(key),
        "NODE_SSH_KEY_PATH": str(key),
        "PANEL_KNOWN_HOSTS_PATH": str(known),
        "NODE_KNOWN_HOSTS_PATH": str(known),
        "GOWAVE_PANEL_VERSION": "latest",
        "GOWAVE_NODE_VERSION": "latest",
        "GOWAVE_NODE_INSTALLER_COMMIT": "0" * 40,
        "GOWAVE_NODE_INSTALLER_SHA256": "0" * 64,
        "XRAY_SERVER_VERSION": "latest",
        "XRAY_CLIENT_VERSION": "latest",
        "MIHOMO_CLIENT_VERSION": "latest",
        "ACME_MODE": "staging",
        "INSTALL_MODE": "all-in-one",
        "ADMIN_EMAIL": "ops@example.test",
        "ENABLE_IPV6": "false",
    }
    template = PRODUCT / "tools" / "live_vps_config.env.example"
    output = RUNTIME / name
    operator._build_config(template, output, values)
    return output


def config_addresses_only_allowed(config_path, payload):
    active = "\n".join(
        line for line in config_path.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    )
    found = set(re.findall(r"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])", active))
    allowed = {payload["panel_ip"], payload["node_ip"]}
    return found.issubset(allowed), sorted(found)


def validation(payload, panel_override=None):
    facts = environment_facts()
    facts["bootstrap_attempted"] = False
    facts["bootstrap_outcome"] = ""
    facts["bootstrap_error"] = ""
    config_path = write_config(payload, panel_override=panel_override)
    allowed, found = config_addresses_only_allowed(config_path, payload)
    facts["config_contains_only_allowed_addresses"] = allowed
    facts["config_addresses_found"] = found
    try:
        config = operator.load_config(config_path)
        facts["config_parsed"] = True
    except Exception as exc:
        facts["config_parsed"] = False
        facts["config_error"] = f"{type(exc).__name__}: {exc}"
        facts["dns_preflight_passed"] = False
        facts["dns_failures"] = []
        facts["dns_resolvers"] = {}
        return facts
    processes = start_dns(payload)
    try:
        dns_checks = operator.verify_all_domains(config)
        failures = [
            f"{name}: {check.error}"
            for name, check in dns_checks.items() if not check.ok
        ]
        facts["dns_preflight_passed"] = not failures
        facts["dns_failures"] = failures
        facts["dns_check_count"] = len(dns_checks)
    finally:
        logs = {"1.1.1.1": RUNTIME / "dns-a.queries.jsonl",
                "8.8.8.8": RUNTIME / "dns-b.queries.jsonl"}
        stop_dns(processes)
    facts["dns_resolvers"] = dns_query_facts(logs)
    configured = [
        payload["domains"]["panel"], payload["domains"]["panel_reality"],
        payload["domains"]["node"], payload["domains"]["node_reality"],
    ]
    facts["both_resolvers_answered"] = all(
        facts["dns_resolvers"].get(address, {}).get("answered", 0) > 0
        and set(configured).issubset(set(facts["dns_resolvers"][address]["names"]))
        for address in ("1.1.1.1", "8.8.8.8")
    )
    return facts


def run_pty_child(params_path, result_path, answers, timeout=120.0):
    parent_fd, child_fd = pty.openpty()
    def set_ctty():
        os.setsid()
        fcntl.ioctl(child_fd, termios.TIOCSCTTY, 0)
    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": os.environ["HOME"],
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    process = subprocess.Popen(
        [sys.executable, str(CHILD), str(params_path), str(result_path)],
        stdin=child_fd, stdout=child_fd, stderr=child_fd, env=env,
        preexec_fn=set_ctty, close_fds=True,
    )
    os.close(child_fd)
    transcript = b""
    full_transcript = b""
    prompt_index = 0
    prompts_seen = []
    deadline = time.monotonic() + timeout
    try:
        while True:
            if time.monotonic() > deadline:
                process.kill()
                raise TimeoutError("bootstrap child did not finish in time")
            ready, _, _ = select.select([parent_fd], [], [], 0.2)
            if ready:
                try:
                    chunk = os.read(parent_fd, 4096)
                except OSError:
                    chunk = b""
                if chunk:
                    transcript += chunk
                    full_transcript += chunk
                    text = transcript.decode("utf-8", "replace")
                    if prompt_index < len(answers):
                        prompt = answers[prompt_index]
                        if prompt["pattern"] in text:
                            prompts_seen.append(prompt["name"])
                            os.write(parent_fd, (prompt["value"] + "\n").encode("utf-8"))
                            prompt_index += 1
                            transcript = b""
            if process.poll() is not None:
                while True:
                    ready, _, _ = select.select([parent_fd], [], [], 0.05)
                    if not ready:
                        break
                    try:
                        chunk = os.read(parent_fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    transcript += chunk
                    full_transcript += chunk
                break
        os.close(parent_fd)
        returncode = process.wait(timeout=10)
    except BaseException:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        try:
            os.close(parent_fd)
        except OSError:
            pass
        raise
    result = None
    if result_path.is_file():
        result = json.loads(result_path.read_text(encoding="utf-8"))
    return returncode, prompts_seen, full_transcript.decode("utf-8", "replace"), result


def bootstrap_answers(payload, override=None):
    answers = []
    override = override or {}
    for target in payload["targets"]:
        label = target["label"]
        fingerprint = override.get(label, target["fingerprint"])
        answers.append({
            "pattern": "Type the complete fingerprint to confirm this host: ",
            "name": f"{label}-fingerprint",
            "value": fingerprint,
        })
        answers.append({
            "pattern": "root SSH password (hidden): ",
            "name": f"{label}-password",
            "value": target["password"],
        })
    return answers


def _operator_answers(payload, overrides=None):
    values = {
        "panel_ip": payload["panel_ip"],
        "panel_port": "22",
        "panel_user": "root",
        "panel_domain": payload["domains"]["panel"],
        "panel_reality": payload["domains"]["panel_reality"],
        "panel_vision": "",
        "node_ip": payload["node_ip"],
        "node_port": "22",
        "node_user": "root",
        "node_domain": payload["domains"]["node"],
        "node_reality": payload["domains"]["node_reality"],
        "node_vision": "",
        "admin_email": "ops@example.test",
    }
    values.update(overrides or {})
    return [
        ("Panel public IPv4: ", values["panel_ip"]),
        ("Panel SSH port [22]: ", values["panel_port"]),
        ("Panel SSH login [root]: ", values["panel_user"]),
        ("Panel subdomain: ", values["panel_domain"]),
        ("Panel REALITY subdomain: ", values["panel_reality"]),
        ("Panel Vision domain (optional; Enter to disable): ", values["panel_vision"]),
        ("Node public IPv4: ", values["node_ip"]),
        ("Node SSH port [22]: ", values["node_port"]),
        ("Node SSH login [root]: ", values["node_user"]),
        ("Node NGINX subdomain: ", values["node_domain"]),
        ("Node REALITY subdomain: ", values["node_reality"]),
        ("Node Vision domain (optional; Enter to disable): ", values["node_vision"]),
        ("ACME registration email (optional for preflight): ", values["admin_email"]),
    ]


def run_operator_pty(answers, timeout=120.0):
    parent_fd, child_fd = pty.openpty()

    def set_ctty():
        os.setsid()
        fcntl.ioctl(child_fd, termios.TIOCSCTTY, 0)

    env = {
        "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
        "HOME": os.environ["HOME"],
        "LANG": os.environ.get("LANG", "C.UTF-8"),
        "PYTHONDONTWRITEBYTECODE": "1",
    }
    process = subprocess.Popen(
        [
            sys.executable, str(PRODUCT / "tools" / "run_live_vps.py"),
            "--acme-mode", "staging", "--mode", "preflight",
        ],
        stdin=child_fd, stdout=child_fd, stderr=child_fd, env=env,
        cwd=str(PRODUCT), preexec_fn=set_ctty, close_fds=True,
    )
    os.close(child_fd)
    transcript = b""
    index = 0
    deadline = time.monotonic() + timeout
    try:
        while True:
            if time.monotonic() > deadline:
                process.kill()
                raise TimeoutError("interactive operator did not finish in time")
            ready, _, _ = select.select([parent_fd], [], [], 0.2)
            if ready:
                try:
                    chunk = os.read(parent_fd, 4096)
                except OSError:
                    chunk = b""
                if chunk:
                    transcript += chunk
                    text = transcript.decode("utf-8", "replace")
                    while index < len(answers) and answers[index][0] in text:
                        os.write(parent_fd, (answers[index][1] + "\n").encode("utf-8"))
                        index += 1
            if process.poll() is not None:
                while True:
                    ready, _, _ = select.select([parent_fd], [], [], 0.05)
                    if not ready:
                        break
                    try:
                        chunk = os.read(parent_fd, 4096)
                    except OSError:
                        break
                    if not chunk:
                        break
                    transcript += chunk
                break
        returncode = process.wait(timeout=10)
    except BaseException:
        if process.poll() is None:
            process.kill()
            process.wait(timeout=5)
        try:
            os.close(parent_fd)
        except OSError:
            pass
        raise
    os.close(parent_fd)
    return returncode, transcript.decode("utf-8", "replace")


def interactive_invalid(payload):
    cases = (
        ("invalid-ip", {"panel_ip": "999.1.1.1"}, "Invalid IP address for PANEL_IP"),
        (
            "duplicate-domains",
            {"panel_reality": payload["domains"]["panel"]},
            "PANEL_DOMAIN and PANEL_REALITY_DOMAIN must be different.",
        ),
        ("malformed-fqdn", {"panel_domain": "bad_domain"}, "Invalid domain format for PANEL_DOMAIN"),
        (
            "unsupported-ssh-user",
            {"panel_user": "ubuntu"},
            "E2E v1 requires PANEL_SSH_USER=root",
        ),
    )
    runs = []
    for name, overrides, expected in cases:
        returncode, output = run_operator_pty(_operator_answers(payload, overrides))
        runs.append({
            "name": name,
            "returncode": returncode,
            "expected": expected,
            "matched": expected in output,
            "output": output[-1200:],
        })
    return {
        "runs": runs,
        "scripted_answers": len(_operator_answers(payload)),
        "all_refused": all(
            run["returncode"] == 1 and run["matched"] for run in runs
        ),
    }


def bootstrap(payload, override_fingerprint=None, cleanup_on_error=False):
    facts = validation(payload)
    if not facts["config_parsed"] or not facts["dns_preflight_passed"]:
        return facts
    facts["bootstrap_attempted"] = True
    run_runtime = RUNTIME / payload["run_id"]
    if run_runtime.exists():
        shutil.rmtree(run_runtime)
    run_runtime.mkdir(parents=True, mode=0o700)
    params = {
        "targets": [
            {"label": target["label"], "host": target["host"],
             "port": target["port"], "username": target["username"]}
            for target in payload["targets"]
        ],
        "run_id": payload["run_id"],
        "runtime_dir": str(run_runtime),
        "cleanup_on_error": cleanup_on_error,
    }
    params_path = RUNTIME / "bootstrap-params.json"
    result_path = RUNTIME / "bootstrap-result.json"
    params_path.write_text(json.dumps(params), encoding="utf-8")
    params_path.chmod(0o600)
    result_path.unlink(missing_ok=True)
    answers = bootstrap_answers(payload, override_fingerprint)
    code, prompts_seen, transcript, child_result = run_pty_child(
        params_path, result_path, answers,
    )
    passwords = [target["password"] for target in payload["targets"]]
    facts["password_echoed"] = any(password in transcript for password in passwords)
    facts["prompts_seen"] = prompts_seen
    facts["password_prompted"] = any(
        name.endswith("-password") for name in prompts_seen
    )
    facts["child_exit"] = code
    if child_result is None:
        facts["bootstrap_outcome"] = "error"
        facts["bootstrap_error"] = "bootstrap child produced no result"
        return facts
    facts["bootstrap_outcome"] = child_result["outcome"]
    facts["bootstrap_error"] = child_result.get("error", "")
    facts["targets"] = child_result.get("targets", [])
    facts["cleanup_on_error"] = child_result.get("cleanup")
    if child_result["outcome"] == "ok":
        TARGETS_FILE.write_text(json.dumps(facts["targets"], sort_keys=True), encoding="utf-8")
        TARGETS_FILE.chmod(0o600)
    return facts


def revoke(payload):
    facts = environment_facts()
    targets = json.loads(TARGETS_FILE.read_text(encoding="utf-8"))
    signal_facts = {}
    if payload.get("signal_during_revocation"):
        sent = {"during": False}
        done = threading.Event()

        def sender():
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline and not done.is_set():
                if (signal.getsignal(signal.SIGINT) == signal.SIG_IGN
                        and signal.getsignal(signal.SIGTERM) == signal.SIG_IGN):
                    os.kill(os.getpid(), signal.SIGINT)
                    os.kill(os.getpid(), signal.SIGTERM)
                    sent["during"] = True
                    break
                time.sleep(0.01)

        thread = threading.Thread(target=sender, daemon=True)
        thread.start()
    results, ok = operator._revoke_all(targets)
    if payload.get("signal_during_revocation"):
        done.set()
        thread.join(timeout=2)
        signal_facts = {
            "signal_sent_during_revocation": sent["during"],
            "signal_handlers_restored": (
                signal.getsignal(signal.SIGINT) != signal.SIG_IGN
                and signal.getsignal(signal.SIGTERM) != signal.SIG_IGN
            ),
        }
    run_dir = OUT / payload["run_id"]
    operator._write_operator_only_report(run_dir, {
        "status": "PASS" if ok else "INCOMPLETE",
        "targets": results,
        "ttl_hours": operator.TEMP_ACCESS_TTL_HOURS,
    })
    report_path = run_dir / "operator-access.json"
    report_text = report_path.read_text(encoding="utf-8")
    message = operator._cleanup_summary_message({
        "status": "PASS" if ok else "INCOMPLETE", "targets": results,
    })
    facts.update({
        "revocation_passed": ok,
        "revocation_results": results,
        "cleanup_message": message,
        "report_mode": oct(report_path.stat().st_mode & 0o777),
        "report_directory_mode": oct(run_dir.stat().st_mode & 0o777),
        "report_records_cleanup": "operator_access_cleanup" in report_text,
        "report_contains_private_key": "PRIVATE KEY" in report_text,
        "report_status": "PASS" if ok else "INCOMPLETE",
        "report_text": report_text,
    })
    facts.update(signal_facts)
    return facts


def main():
    mode = sys.argv[1]
    payload = json.loads(sys.stdin.read())
    RUNTIME.mkdir(parents=True, exist_ok=True, mode=0o700)
    OUT.mkdir(parents=True, exist_ok=True, mode=0o700)
    if mode == "validate-private":
        facts = validation(payload, panel_override=payload.get("panel_override"))
    elif mode == "validate-dns":
        facts = validation(payload)
    elif mode == "bootstrap":
        facts = bootstrap(payload)
    elif mode == "wrong-fingerprint":
        facts = bootstrap(
            payload,
            override_fingerprint={payload["targets"][0]["label"]:
                                  payload.get("wrong_fingerprint", "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")},
        )
    elif mode == "error-second-host":
        facts = bootstrap(
            payload,
            override_fingerprint={payload["targets"][1]["label"]:
                                  payload.get("wrong_fingerprint", "SHA256:AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=")},
            cleanup_on_error=True,
        )
    elif mode == "revoke":
        facts = revoke(payload)
    elif mode == "signal-revoke":
        payload["signal_during_revocation"] = True
        facts = revoke(payload)
    elif mode == "interactive-invalid":
        facts = interactive_invalid(payload)
    else:
        raise SystemExit(f"unknown driver mode: {mode}")
    print(json.dumps(facts, sort_keys=True))


if __name__ == "__main__":
    main()
'''


class Target:
    """One disposable target with a global data-network address and host SSH."""

    def __init__(self, label: str, gate: Any, global_ip: str, password: str,
                 fingerprint: str, baseline: Dict[str, Any]) -> None:
        self.label = label
        self.gate = gate
        self.global_ip = global_ip
        self.password = password
        self.fingerprint = fingerprint
        self.baseline = baseline

    def run(self, command: str, timeout: int = 60) -> Any:
        return self.gate.ssh.run(command, timeout=timeout)

    def read(self, command: str, timeout: int = 60) -> str:
        result = self.run(command, timeout=timeout)
        require(f"target-{self.label}", result.returncode == 0,
                f"target command failed: {command}: {(result.stderr or '')[-400:]}")
        return (result.stdout or "").strip()

    def facts(self, marker: str = "", timer: str = "") -> Dict[str, Any]:
        auth = self.run("test -f /root/.ssh/authorized_keys && cat /root/.ssh/authorized_keys || true")
        mode = self.run("stat -c '%a' /root/.ssh/authorized_keys 2>/dev/null || true")
        digest = self.run("sha256sum /root/.ssh/authorized_keys 2>/dev/null || true")
        facts = {
            "authorized_keys": auth.stdout or "",
            "authorized_mode": (mode.stdout or "").strip(),
            "authorized_digest": (digest.stdout or "").strip().split()[0] if digest.stdout.strip() else "",
            "timer_files": sorted((self.run(
                "find /etc/systemd/system /usr/local/sbin -maxdepth 1 "
                "-name 'gowave-e2e-key-expiry-*' -print 2>/dev/null || true"
            ).stdout or "").split()),
            "ssh_log_from_controller": (self.run(
                "journalctl -u ssh -u sshd --no-pager -o cat 2>/dev/null "
                f"| grep -Fc '{self._controller_ip}' || true"
            ).stdout or "").strip(),
        }
        if marker:
            facts["marker_lines"] = (self.run(
                f"grep -Fc -- '{marker}' /root/.ssh/authorized_keys 2>/dev/null || true"
            ).stdout or "").strip()
            facts["marker_restricted"] = self.run(
                f"grep -F -- '{marker}' /root/.ssh/authorized_keys 2>/dev/null | grep -q '^restrict ' "
            ).returncode == 0
        if timer:
            active = self.run(f"systemctl is-active --quiet '{timer}.timer'")
            facts["timer_active"] = active.returncode == 0
            facts["timer_unit"] = self.read(f"cat /etc/systemd/system/{timer}.timer 2>/dev/null || true")
            facts["timer_service"] = self.read(f"cat /etc/systemd/system/{timer}.service 2>/dev/null || true")
            facts["revoke_script"] = self.read(f"cat /usr/local/sbin/{timer}.sh 2>/dev/null || true")
            facts["revoke_script_mode"] = self.read(f"stat -c '%a' /usr/local/sbin/{timer}.sh 2>/dev/null || true")
        return facts

    _controller_ip = ""


class ControllerLab:
    def __init__(self, targets: List[Target], controller_gate: Any,
                 controller_ip: str, run_id: str) -> None:
        self.targets = targets
        self.controller = controller_gate
        self.controller_ip = controller_ip
        self.run_id = run_id
        self.network_isolation: Dict[str, Any] = {}
        for target in targets:
            target._controller_ip = controller_ip

    def target(self, label: str) -> Target:
        for target in self.targets:
            if target.label == label:
                return target
        raise KeyError(label)

    def run_driver(self, mode: str, payload: Dict[str, Any], timeout: int = 300) -> Dict[str, Any]:
        proc = self.controller.podman.exec(
            self.controller.name,
            [
                "env", "-i",
                "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
                f"HOME={HOME_DIR}",
                "LANG=C.UTF-8",
                "PYTHONDONTWRITEBYTECODE=1",
                "python3", DRIVER, mode,
            ],
            input_text=json.dumps(payload), timeout=timeout, check=False,
        )
        require(mode.upper(), proc.returncode == 0,
                f"controller driver {mode} exited {proc.returncode}: "
                f"{(proc.stderr or proc.stdout or '')[-1500:]}")
        lines = [line for line in (proc.stdout or "").splitlines() if line.strip()]
        if not lines:
            raise AssertionError(f"controller driver {mode} printed nothing: {proc.stderr[-800:]}")
        try:
            return json.loads(lines[-1])
        except json.JSONDecodeError as error:
            raise AssertionError(
                f"controller driver {mode} answered no JSON: {error}; "
                f"stdout={proc.stdout[-800:]!r} stderr={proc.stderr[-800:]!r}"
            ) from None

    def target_global_addresses(self) -> Dict[str, str]:
        return {target.label: target.global_ip for target in self.targets}


def payload_for(lab: ControllerLab, *, dns_mode: str = "answer",
                wrong_ip: str = "203.0.114.61",
                include_passwords: bool = True) -> Dict[str, Any]:
    targets = []
    for target in lab.targets:
        entry = {
            "label": target.label.upper(),
            "host": target.global_ip,
            "port": 22,
            "username": "root",
            "fingerprint": target.fingerprint,
        }
        if include_passwords:
            entry["password"] = target.password
        targets.append(entry)
    node_target = lab.target("node") if any(t.label == "node" for t in lab.targets) else lab.targets[-1]
    panel_target = lab.target("panel") if any(t.label == "panel" for t in lab.targets) else lab.targets[0]
    return {
        "targets": targets,
        "panel_ip": panel_target.global_ip,
        "node_ip": node_target.global_ip,
        "domains": dict(DOMAINS),
        "dns_mode": dns_mode,
        "wrong_ip": wrong_ip,
        "run_id": lab.run_id,
        "runtime_dir": RUNTIME_DIR,
        "out_dir": OUT_DIR,
    }


def _fingerprint(gate: Any) -> str:
    proc = gate.podman.exec(
        gate.name,
        ["ssh-keygen", "-lf", "/etc/ssh/ssh_host_ed25519_key.pub"],
        timeout=60,
    )
    fields = (proc.stdout or "").split()
    require("fingerprint", len(fields) >= 2 and fields[1].startswith("SHA256:"),
            f"target published no ed25519 fingerprint: {proc.stdout!r} {proc.stderr!r}")
    return fields[1]


def _configure_target(gate: Any, password: str, data_network: str, global_ip: str) -> None:
    gate.podman.network_connect(gate.name, data_network, ip=global_ip)
    script = (
        "set -Eeuo pipefail; "
        "install -d -m 0755 /etc/ssh/sshd_config.d; "
        "printf 'PermitRootLogin yes\\nPasswordAuthentication yes\\n"
        "KbdInteractiveAuthentication no\\nUsePAM no\\n' "
        "> /etc/ssh/sshd_config.d/90-gowave-controller.conf; "
        "systemctl restart ssh.service 2>/dev/null || systemctl restart sshd.service; "
        "systemctl is-active --quiet ssh.service || systemctl is-active --quiet sshd.service; "
        "ip -4 -o addr show | grep -F '" + global_ip + "/' >/dev/null"
    )
    result = gate.podman.exec_bash(gate.name, script, check=False, timeout=120)
    require("target-network", result.returncode == 0,
            f"target could not be prepared for password SSH on its global address: "
            f"{(result.stderr or result.stdout or '')[-800:]}")
    changed = gate.podman.exec(
        gate.name, ["chpasswd"], input_text=f"root:{password}\n", timeout=60,
    )
    require("target-password", changed.returncode == 0,
            f"target root password could not be set: {(changed.stderr or '')[-400:]}")


def _baseline(target: Target, controller_ip: str) -> Dict[str, Any]:
    target._controller_ip = controller_ip
    return target.facts()


def _install_controller_client_tools(host: Any, controller_gate: Any, case_id: str) -> None:
    engine = host.engine_client()
    for name in ("xray", "mihomo"):
        host.podman.copy(
            f"{engine}:/usr/local/bin/{name}",
            f"{controller_gate.name}:/usr/local/bin/{name}",
            timeout=180,
        )
    host.podman.exec_bash(
        controller_gate.name,
        "chmod 0755 /usr/local/bin/xray /usr/local/bin/mihomo",
        timeout=60,
    )
    machine = platform.machine().lower()
    arch = {"amd64": "x86_64", "x86_64": "x86_64",
            "arm64": "aarch64", "aarch64": "aarch64"}.get(machine)
    pins = live_probe.PINNED_CLIENT_SHA256.get(arch or "", {})
    require(case_id, bool(pins.get("xray") and pins.get("mihomo")),
            f"client binaries are not pinned for architecture {machine!r}")
    digest = controller_gate.podman.exec(
        controller_gate.name,
        ["sha256sum", "/usr/local/bin/xray", "/usr/local/bin/mihomo"],
        timeout=60,
    )
    observed = {
        path.rsplit("/", 1)[-1]: value
        for value, path in (
            line.split(None, 1) for line in (digest.stdout or "").splitlines() if line.strip()
        )
    }
    require(case_id, observed == pins,
            f"controller client binaries differ from the pinned digests: {observed!r}")


@contextlib.contextmanager
def controller_lab(product: Any, case_id: str, label: str,
                   *, target_labels: List[str] = None,
                   client_tools: bool = False) -> Iterator[ControllerLab]:
    host = environment_gate._host_of(product, case_id)
    podman = host.podman
    data_network = getattr(host, "data_network", None)
    if not data_network:
        raise CaseBlocked(f"{case_id}: the topology has no internal data network")
    network = ipaddress.ip_network(str(host.plan.data_subnet), strict=False)
    labels = list(target_labels or ["panel", "node"])
    offsets = [50 + index for index in range(len(labels))]
    controller_offset = 58
    addresses = [str(network.network_address + offset) for offset in offsets]
    controller_ip = str(network.network_address + controller_offset)
    for address in [*addresses, controller_ip]:
        require(case_id, ipaddress.ip_address(address) in network,
                f"{address} is outside the stand data subnet {network}")
    passwords = {name: secrets.token_hex(12) for name in labels}
    run_id = f"run-controller-{secrets.token_hex(4)}"
    with contextlib.ExitStack() as stack:
        controller_gate = stack.enter_context(
            environment_gate._gate_host(product, case_id, f"{label}-controller"))
        target_gates = [
            stack.enter_context(
                environment_gate._gate_host(product, case_id, f"{label}-{name}"))
            for name in labels
        ]
        install_packages(controller_gate, case_id, CONTROLLER_PACKAGES)
        if TARGET_PACKAGES:
            for gate in target_gates:
                install_packages(gate, case_id, TARGET_PACKAGES)
        copy_worktree(controller_gate, case_id, PRODUCT_DIR)
        for script_path, content in ((DRIVER, _DRIVER_SCRIPT), (CHILD, _CHILD_SCRIPT)):
            written = controller_gate.podman.exec(
                controller_gate.name, ["bash", "-c", f"cat > {script_path}"],
                input_text=content, timeout=120,
            )
            require(case_id, written.returncode == 0,
                    f"controller lab script {script_path} could not be written: "
                    f"{(written.stderr or '')[-400:]}")
        controller_gate.podman.exec_bash(
            controller_gate.name,
            f"rm -rf {HOME_DIR} {RUNTIME_DIR} {OUT_DIR}; "
            f"install -d -m 0755 {HOME_DIR}; install -d -m 0700 {RUNTIME_DIR} {OUT_DIR}",
            timeout=60,
        )
        targets = []
        for index, (name, gate, global_ip) in enumerate(zip(labels, target_gates, addresses)):
            _configure_target(gate, passwords[name], data_network, global_ip)
            fingerprint = _fingerprint(gate)
            target = Target(name, gate, global_ip, passwords[name], fingerprint, {})
            target._controller_ip = controller_ip
            target.baseline = _baseline(target, controller_ip)
            targets.append(target)
        if client_tools:
            _install_controller_client_tools(host, controller_gate, case_id)
        controller_gate.podman.network_connect(
            controller_gate.name, data_network, ip=controller_ip,
        )
        disconnected = controller_gate.podman._run(
            ["network", "disconnect", host.network, controller_gate.name], check=False,
        )
        require(case_id, disconnected.returncode == 0,
                f"the controller container kept its external network: "
                f"{(disconnected.stderr or disconnected.stdout or '')[-400:]}")
        routes = controller_gate.podman.exec(
            controller_gate.name, ["bash", "-c", "ip route show default; ip -4 -o addr show"],
            timeout=30,
        )
        require(case_id, routes.returncode == 0 and "default" not in (routes.stdout or ""),
                f"the controller container still has an external route: {routes.stdout!r}")
        lab = ControllerLab(targets, controller_gate, controller_ip, run_id)
        lab.network_isolation = {
            "no_default_route": "default" not in (routes.stdout or ""),
            "controller_ip_present": controller_ip in (routes.stdout or ""),
            "control_address_absent": all(
                target.gate.address not in (routes.stdout or "") for target in targets
            ),
            "routes": (routes.stdout or "").strip(),
        }
        yield lab


LIFECYCLE_CASE_ID = "LOCAL-03"


def stop_target_ssh(target: Target) -> None:
    """Close port 22 on both sshd service and Ubuntu's ssh.socket activation."""
    target.gate.podman.exec_bash(
        target.gate.name,
        "systemctl stop ssh.socket 2>/dev/null; "
        "systemctl stop ssh.service 2>/dev/null; true",
        timeout=60,
    )


def start_target_ssh(target: Target) -> None:
    target.gate.podman.exec_bash(
        target.gate.name,
        "systemctl start ssh.socket 2>/dev/null; "
        "systemctl start ssh.service 2>/dev/null; true",
        timeout=60,
    )


def _podman_target_facts(target: Target, marker: str, timer: str) -> Dict[str, Any]:
    script = (
        "set +e; "
        f"printf 'marker_lines=%s\\n' \"$(grep -Fc -- '{marker}' /root/.ssh/authorized_keys 2>/dev/null || true)\"; "
        f"printf 'timer_file=%s\\n' \"$(test -e /etc/systemd/system/{timer}.timer && echo 1 || echo 0)\"; "
        f"printf 'script_file=%s\\n' \"$(test -e /usr/local/sbin/{timer}.sh && echo 1 || echo 0)\"; "
        f"printf 'timer_active=%s\\n' \"$(systemctl is-active --quiet '{timer}.timer' && echo 1 || echo 0)\""
    )
    proc = target.gate.podman.exec_bash(target.gate.name, script, check=False, timeout=60)
    values = {}
    for line in (proc.stdout or "").splitlines():
        key, sep, value = line.partition("=")
        if sep:
            values[key] = value.strip()
    return {
        "marker_lines": values.get("marker_lines", ""),
        "timer_file": values.get("timer_file") == "1",
        "script_file": values.get("script_file") == "1",
        "timer_active": values.get("timer_active") == "1",
    }


def case_controller_access_lifecycle(product: Any, context: Any = None) -> Dict[str, Any]:
    """``LOCAL-03``: real sshd/systemd prove the controller access lifecycle."""
    with controller_lab(product, LIFECYCLE_CASE_ID, "local03", client_tools=True) as lab:
        payload = payload_for(lab)
        boot = lab.run_driver("bootstrap", payload)
        targets = boot.get("targets") or []
        installed = {}
        for target, record in zip(lab.targets, targets):
            installed[target.label] = {
                "marker": record.get("marker", ""),
                "timer": record.get("timer", ""),
                "expiry": record.get("expiry_deadline_utc", ""),
                "facts": target.facts(
                    marker=record.get("marker", ""), timer=record.get("timer", ""),
                ),
            }
        success_ok = (
            boot.get("bootstrap_outcome") == "ok"
            and boot.get("home_empty_at_start") is True
            and boot.get("environment_scrubbed") is True
            and boot.get("ssh_agent_absent") is True
            and boot.get("password_echoed") is False
            and boot.get("password_prompted") is True
            and len(targets) == 2
            and all(
                record["facts"]["marker_lines"] == "1"
                and record["facts"]["marker_restricted"] is True
                and record["facts"]["timer_active"] is True
                and len(record["facts"]["timer_files"]) == 3
                and record["facts"]["revoke_script_mode"] == "700"
                and record["facts"]["authorized_mode"] == "600"
                and target.baseline["authorized_keys"].strip()
                in record["facts"]["authorized_keys"]
                and f"OnActiveSec=2h" in record["facts"]["timer_unit"]
                and f"OnCalendar={record['expiry']}" in record["facts"]["timer_unit"]
                and "Persistent=true" in record["facts"]["timer_unit"]
                and f"Unit={record['timer']}.service" in record["facts"]["timer_unit"]
                for target in lab.targets
                for record in [installed[target.label]]
            )
        )
        addresses = [target.global_ip for target in lab.targets]
        data_network = ipaddress.ip_network(
            str(environment_gate._host_of(product, LIFECYCLE_CASE_ID).plan.data_subnet), strict=False,
        )
        address_limits_ok = (
            len(set(addresses)) == 2
            and all(ipaddress.ip_address(address) in data_network for address in addresses)
            and lab.network_isolation.get("no_default_route") is True
            and lab.network_isolation.get("control_address_absent") is True
            and boot.get("config_contains_only_allowed_addresses") is True
            and set(boot.get("config_addresses_found") or []) == set(addresses)
        )

        signal_revoke = lab.run_driver("signal-revoke", {"run_id": lab.run_id})
        after_signal = {
            target.label: target.facts(
                marker=installed[target.label]["marker"],
                timer=installed[target.label]["timer"],
            )
            for target in lab.targets
        }
        signal_ok = (
            signal_revoke.get("revocation_passed") is True
            and signal_revoke.get("signal_sent_during_revocation") is True
            and signal_revoke.get("signal_handlers_restored") is True
            and signal_revoke.get("report_status") == "PASS"
            and signal_revoke.get("report_mode") == "0o600"
            and signal_revoke.get("report_directory_mode") == "0o700"
            and signal_revoke.get("report_records_cleanup") is True
            and signal_revoke.get("report_contains_private_key") is False
            and all(
                facts["marker_lines"] == "0"
                and facts["timer_active"] is False
                and facts["timer_files"] == []
                and facts["authorized_keys"] == target.baseline["authorized_keys"]
                for target in lab.targets
                for facts in [after_signal[target.label]]
            )
        )
        report_clean = all(
            target.password not in (signal_revoke.get("report_text") or "")
            for target in lab.targets
        )

        before_interactive = {
            target.label: target.facts() for target in lab.targets
        }
        interactive = lab.run_driver("interactive-invalid", payload)
        after_interactive = {target.label: target.facts() for target in lab.targets}
        interactive_runs = interactive.get("runs") or []
        interactive_ok = (
            interactive.get("all_refused") is True
            and interactive.get("scripted_answers") == 13
            and len(interactive_runs) == 4
            and all(
                run.get("returncode") == 1 and run.get("matched") is True
                for run in interactive_runs
            )
            and all(
                after_interactive[target.label]["ssh_log_from_controller"]
                == before_interactive[target.label]["ssh_log_from_controller"]
                and after_interactive[target.label]["authorized_digest"]
                == target.baseline["authorized_digest"]
                and after_interactive[target.label]["timer_files"] == []
                for target in lab.targets
            )
        )
        require(
            LIFECYCLE_CASE_ID,
            interactive_ok,
            "interactive operator invalid inputs were not refused before SSH: "
            + json.dumps({
                "all_refused": interactive.get("all_refused"),
                "scripted_answers": interactive.get("scripted_answers"),
                "runs": [
                    {key: run.get(key) for key in ("name", "returncode", "expected", "matched", "output")}
                    for run in interactive_runs
                ],
                "targets": {
                    target.label: {
                        "ssh_before": before_interactive[target.label]["ssh_log_from_controller"],
                        "ssh_after": after_interactive[target.label]["ssh_log_from_controller"],
                        "auth_before": before_interactive[target.label]["authorized_digest"],
                        "auth_after": after_interactive[target.label]["authorized_digest"],
                        "baseline": target.baseline["authorized_digest"],
                        "timers": after_interactive[target.label]["timer_files"],
                    }
                    for target in lab.targets
                },
            }, ensure_ascii=False)[:6000],
        )

        before_wrong = {target.label: target.facts()["ssh_log_from_controller"] for target in lab.targets}
        wrong = lab.run_driver("wrong-fingerprint", payload)
        after_wrong = {target.label: target.facts() for target in lab.targets}
        wrong_ok = (
            wrong.get("bootstrap_outcome") == "error"
            and "host-key fingerprint was not confirmed; no password was sent."
            in (wrong.get("bootstrap_error") or "")
            and wrong.get("prompts_seen") == ["PANEL-fingerprint"]
            and wrong.get("password_prompted") is False
            and wrong.get("password_echoed") is False
            and after_wrong[lab.targets[0].label]["ssh_log_from_controller"]
            != before_wrong[lab.targets[0].label]
            and all(
                after_wrong[target.label]["authorized_digest"] == target.baseline["authorized_digest"]
                and after_wrong[target.label]["timer_files"] == []
                for target in lab.targets
            )
        )

        error = lab.run_driver("error-second-host", payload)
        error_cleanup = error.get("cleanup_on_error") or {}
        error_targets = (error_cleanup.get("results") or {}).values()
        after_error = {target.label: target.facts() for target in lab.targets}
        error_ok = (
            error.get("bootstrap_outcome") == "error"
            and "NODE: host-key fingerprint was not confirmed; no password was sent."
            in (error.get("bootstrap_error") or "")
            and error_cleanup.get("ok") is True
            and error_targets
            and all(entry.get("status") == "PASS" for entry in error_targets)
            and "temporary SSH access removed on every target; expiry timers disabled"
            in (error_cleanup.get("message") or "")
            and error.get("password_echoed") is False
            and all(
                after_error[target.label]["authorized_digest"] == target.baseline["authorized_digest"]
                and after_error[target.label]["timer_files"] == []
                for target in lab.targets
            )
        )

        reboot = lab.run_driver("bootstrap", payload)
        reboot_targets = reboot.get("targets") or []
        node = lab.target("node")
        node_marker = next(
            (record.get("marker", "") for record in reboot_targets
             if record.get("host") == node.global_ip), "",
        )
        node_timer = next(
            (record.get("timer", "") for record in reboot_targets
             if record.get("host") == node.global_ip), "",
        )
        stop_target_ssh(node)
        unverified = lab.run_driver("revoke", {"run_id": lab.run_id})
        results = unverified.get("revocation_results") or {}
        panel_label = "root@" + lab.targets[0].global_ip
        node_label = "root@" + node.global_ip
        node_residue = _podman_target_facts(node, node_marker, node_timer)
        reboot_by_host = {
            str(record.get("host")): record for record in reboot_targets
        }
        panel_after = {
            target.label: target.facts(
                marker=str(reboot_by_host[target.global_ip]["marker"]),
                timer=str(reboot_by_host[target.global_ip]["timer"]),
            )
            for target in lab.targets if target.label != "node"
        }
        unverifiable_ok = (
            unverified.get("revocation_passed") is False
            and unverified.get("report_status") == "INCOMPLETE"
            and unverified.get("report_mode") == "0o600"
            and unverified.get("report_directory_mode") == "0o700"
            and unverified.get("report_contains_private_key") is False
            and node.global_ip in (unverified.get("cleanup_message") or "")
            and "cleanup could not be verified" in (unverified.get("cleanup_message") or "")
            and (results.get(panel_label) or {}).get("status") == "PASS"
            and (results.get(node_label) or {}).get("status") == "INCOMPLETE"
            and all(
                facts["marker_lines"] == "0" and facts["timer_files"] == []
                for facts in panel_after.values()
            )
            and node_residue["marker_lines"] == "1"
            and node_residue["timer_file"] is True
            and node_residue["script_file"] is True
            and node_residue["timer_active"] is True
        )
        start_target_ssh(node)
        node.gate.podman.exec_bash(
            node.gate.name,
            "for script in /usr/local/sbin/gowave-e2e-key-expiry-*.sh; do "
            "[ -x \"$script\" ] && /bin/sh \"$script\" || true; done; "
            "systemctl daemon-reload || true",
            timeout=120,
        )

        evidence = {
            "home_empty_and_environment_scrubbed": (
                boot.get("home_empty_at_start") is True
                and boot.get("environment_scrubbed") is True
                and boot.get("ssh_agent_absent") is True
            ),
            "bootstrap_succeeded_on_real_sshd": success_ok,
            "expiry_timer_bounded_and_active": success_ok,
            "signals_during_revocation_cleaned_both_hosts": signal_ok,
            "signal_handlers_restored": signal_revoke.get("signal_handlers_restored") is True,
            "interactive_invalid_inputs_refused_before_ssh": interactive_ok,
            "real_handshake_but_wrong_fingerprint_refused": wrong_ok,
            "second_host_error_revoked_first_host": error_ok,
            "unverifiable_revocation_is_incomplete": unverifiable_ok,
            "unverifiable_kept_expiry_fallback": (
                node_residue["marker_lines"] == "1" and node_residue["timer_active"] is True
            ),
            "addresses_stay_in_allowed_isolated_topology": address_limits_ok,
            "reports_carry_no_private_key_or_password": (
                signal_revoke.get("report_contains_private_key") is False
                and report_clean
                and boot.get("password_echoed") is False
                and error.get("password_echoed") is False
                and wrong.get("password_echoed") is False
            ),
        }
        failed = [key for key, value in evidence.items() if not value]
        if failed:
            raise AssertionError(f"{LIFECYCLE_CASE_ID}: controller lifecycle failed: {', '.join(failed)}")
        return evidence
