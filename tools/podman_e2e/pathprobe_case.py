#!/usr/bin/env python3
"""PROBE-CAPTURE / PROBE-DEGRADED: the UDP path verdict comes from real captures.

The two cases start a disposable control host and a disposable target host on
the run's own network. The control host connects over real SSH, starts real
``tcpdump`` captures on the target through the shipped capture helpers, sends
real QUIC-shaped UDP datagrams and one real TCP control, and reads the verdict
from the target's packet counts.

``PROBE-CAPTURE`` produces ``arrived/direct``, ``arrived/relayed`` (a source
rewritten by a real NAT rule), ``blocked`` (a real egress drop of UDP while TCP
still arrives), and ``arrived/undetermined`` (a real loopback SSH session whose
target cannot report a control address).

``PROBE-DEGRADED`` shows that an incomplete measurement is never reported as a
drop: the SSH port skips the TCP capture, an absent ``tcpdump`` produces no
capture at all, a foreign TCP control alone is ``unknown`` and not ``blocked``,
a real unresolvable send fails without claiming a blocked path, and a missing
summary stays ``unknown``.
"""
from __future__ import annotations

import json
from typing import Any, Dict

from tools.podman_e2e.runner import require
from tools.podman_e2e.worktree_copy import copy_worktree, install_packages

CASE_ID = "PROBE-CAPTURE"
DEGRADED_CASE_ID = "PROBE-DEGRADED"
PRODUCT_DIR = "/tmp/gowave-probe"

_DRIVER = r'''#!/usr/bin/env python3
import ipaddress
import json
import os
import shlex
import socket
import subprocess
import sys
import threading
import time

MEASUREMENTS = []
MODE = sys.argv[1]
TARGET = sys.argv[2]
PRODUCT = "/tmp/gowave-probe"
KEY = os.path.join(PRODUCT, "id_ed25519")
KNOWN_HOSTS = os.path.join(PRODUCT, "known_hosts")
sys.path.insert(0, PRODUCT)
from tools.live_vps.ssh import SSHClient  # noqa: E402
from tools.live_vps import pathprobe  # noqa: E402
from tools.live_vps.traffic import get_control_ingress_ip  # noqa: E402


def run(argv, check=True, timeout=60):
    finished = subprocess.run(argv, text=True, capture_output=True, timeout=timeout)
    if check and finished.returncode != 0:
        raise RuntimeError(
            "%s exited %s: %s" % (" ".join(argv), finished.returncode,
                                 (finished.stderr or finished.stdout).strip()[-500:])
        )
    return finished


def ssh_to(host):
    return SSHClient(
        host=host, port=22, user="root", key_path=KEY, known_hosts=KNOWN_HOSTS,
        multiplex=False, connect_timeout=10,
    )


def control_address():
    output = run(["ip", "-4", "-o", "addr", "show", "scope", "global"]).stdout
    for line in output.splitlines():
        parts = line.split()
        if len(parts) >= 4 and parts[2] == "inet":
            return parts[1].split("@")[0], parts[3]
    raise RuntimeError("control host has no global IPv4 address")


def add_foreign_alias(interface, cidr, avoid):
    network = ipaddress.ip_interface(cidr).network
    candidates = [str(host) for host in reversed(list(network.hosts())) if str(host) not in avoid]
    for candidate in candidates:
        result = run(["ip", "addr", "add", candidate + "/32", "dev", "lo"], check=False)
        if result.returncode == 0:
            return candidate
        if "File exists" not in (result.stderr or ""):
            raise RuntimeError("cannot add foreign alias: " + (result.stderr or result.stdout))
    raise RuntimeError("no free address in %s for the foreign alias" % cidr)


def remove_foreign_alias(alias):
    if alias:
        run(["ip", "addr", "del", alias + "/32", "dev", "lo"], check=False)


def sabotage_capture(target_ssh, port, protocol):
    """End one real capture after it listens, without a completed summary.

    Under AppArmor ``tcpdump`` runs in its own profile: its cmdline cannot be
    read and signals cannot be delivered from the container profile. The
    capture controller (``python3``) stays in the container profile, and its
    command line carries the exact filter; killing it releases the PTY, so the
    real tcpdump exits on SIGHUP without the controller printing its terminal
    markers. In the timeout mode there is no PTY, so the real ``tcpdump`` child
    is killed directly instead. The probe observes an incomplete capture with
    no accepted summary instead of zero packets. Nothing in the product or
    capture helper is replaced.
    """
    needle = "%s and dst port %s" % (protocol, port)
    script = r"""
import glob, os, signal, time
needle = %r
deadline = time.time() + 8
while time.time() < deadline:
    for pid_path in glob.glob("/run/gowave-e2e-ingress-*.pid"):
        log_path = pid_path[:-4] + ".log"
        try:
            with open(pid_path) as stream:
                wrapper = int(stream.read().strip())
            with open(log_path) as stream:
                if "listening on" not in stream.read():
                    continue
            cmdline = open("/proc/%%d/cmdline" %% wrapper, "rb").read().split(b"\0")
        except (OSError, ValueError):
            continue
        argv = [part.decode(errors="ignore") for part in cmdline if part]
        if not any(needle in arg for arg in argv):
            continue
        if argv and os.path.basename(argv[0]) == "timeout":
            try:
                children = [int(child) for child in
                            open("/proc/%%d/task/%%d/children" %% (wrapper, wrapper)).read().split()
                            if child.isdigit()]
            except OSError:
                children = []
            for child in children:
                try:
                    child_argv = [part.decode(errors="ignore") for part in
                                  open("/proc/%%d/cmdline" %% child, "rb").read().split(b"\0") if part]
                except OSError:
                    continue
                if (child_argv and os.path.basename(child_argv[0]) == "tcpdump"
                        and any(needle in arg for arg in child_argv)):
                    try:
                        os.kill(child, signal.SIGKILL)
                    except OSError:
                        pass
        try:
            os.kill(wrapper, signal.SIGKILL)
        except OSError:
            pass
        raise SystemExit(0)
    time.sleep(0.01)
raise SystemExit(1)
""" % needle
    started = target_ssh.run(
        "nohup python3 -c " + shlex.quote(script) + " >/tmp/gowave-capture-sabotage.log 2>&1 & echo $!",
        timeout=20,
    )
    if not started.ok or not started.stdout.strip().isdigit():
        raise RuntimeError("could not start the real capture fault process: " + (started.stderr or ""))


def send_foreign_until(alias, host, port, stop):
    payload = pathprobe.build_quic_datagram()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind((alias, 0))
        while not stop.is_set():
            try:
                sock.sendto(payload, (host, port))
            except OSError:
                pass
            stop.wait(0.05)


def iptables(*args, check=True):
    return run(["iptables", *args], check=check)


def tc_drop_udp(interface, port):
    # A local OUTPUT DROP makes sendto() fail with EPERM, which the probe would
    # rightly report as send_failed instead of a blocked path. A qdisc filter on
    # the control's egress lets the datagrams leave and drops them on the wire,
    # while TCP to the same target is untouched and still reaches the capture.
    run(["tc", "qdisc", "add", "dev", interface, "root", "handle", "1:", "prio"])
    run(["tc", "filter", "add", "dev", interface, "parent", "1:", "protocol", "ip",
         "prio", "1", "u32", "match", "ip", "protocol", "17", "0xff",
         "match", "ip", "dport", str(port), "0xffff", "action", "drop"])


def tc_clear(interface):
    run(["tc", "qdisc", "del", "dev", interface, "root"], check=False)


def capture_legs(facts, target_ssh, expected_source):
    verdict = pathprobe.probe_udp_path(
        target_ssh, 4443, role="panel", datagram_count=5, measurements=MEASUREMENTS, settle_seconds=1.0,
    )
    facts["direct_verdict"] = (
        verdict.verdict == pathprobe.ARRIVED
        and verdict.attribution == pathprobe.DIRECT
        and verdict.is_direct
    )
    facts["direct_counted"] = (
        verdict.datagrams_sent == 5
        and verdict.datagrams_received >= 1
        and verdict.observed_sources.get(expected_source, 0) >= 1
    )
    facts["direct_control_matches_ssh_source"] = verdict.expected_source == expected_source

    verdicts = pathprobe.probe_udp_paths(
        [("panel", target_ssh)], [4445, 4446], measurements=MEASUREMENTS, settle_seconds=1.0,
    )
    keys = set(verdicts)
    facts["two_ports_independent"] = (
        keys == {"%s:4445" % TARGET, "%s:4446" % TARGET}
        and verdicts["%s:4445" % TARGET]["port"] == 4445
        and verdicts["%s:4446" % TARGET]["port"] == 4446
        and all(record.get("attribution") == "direct" for record in verdicts.values())
        and pathprobe.lookup_path(verdicts, TARGET, 4446)["port"] == 4446
        and pathprobe.lookup_path(verdicts, TARGET, 9999) is None
    )

    interface, cidr = control_address()
    alias = None
    try:
        alias = add_foreign_alias(interface, cidr, {TARGET, expected_source})
        iptables(
            "-t", "nat", "-A", "POSTROUTING", "-p", "udp", "-d", TARGET,
            "--dport", "4444", "-j", "SNAT", "--to-source", alias,
        )
        try:
            relayed = pathprobe.probe_udp_path(
                target_ssh, 4444, role="panel", datagram_count=5, measurements=MEASUREMENTS, settle_seconds=1.0,
            )
        finally:
            iptables(
                "-t", "nat", "-D", "POSTROUTING", "-p", "udp", "-d", TARGET,
                "--dport", "4444", "-j", "SNAT", "--to-source", alias, check=False,
            )
    finally:
        remove_foreign_alias(alias)
    facts["relayed_verdict"] = (
        relayed.verdict == pathprobe.ARRIVED
        and relayed.attribution == pathprobe.RELAYED
        and relayed.case_reason == "udp_path_relayed"
    )
    facts["relayed_source_recorded"] = (
        bool(alias)
        and alias in relayed.observed_sources
        and expected_source not in relayed.observed_sources
        and relayed.datagrams_received >= 1
    )

    tc_drop_udp(interface, 4447)
    try:
        blocked = pathprobe.probe_udp_path(
            target_ssh, 4447, role="panel", datagram_count=5, measurements=MEASUREMENTS, settle_seconds=1.0,
        )
    finally:
        tc_clear(interface)
    facts["blocked_verdict"] = (
        blocked.verdict == pathprobe.BLOCKED
        and blocked.attribution is None
        and blocked.case_reason == "udp_path_blocked"
    )
    facts["blocked_control_counted"] = (
        blocked.control_packets >= 1
        and blocked.datagrams_sent == 5
        and blocked.udp_captured == 0
    )

    self_ssh = ssh_to("127.0.0.1")
    try:
        self_source = get_control_ingress_ip(self_ssh)
        self_verdict = pathprobe.probe_udp_path(
            self_ssh, 4448, role="same-host", datagram_count=5, measurements=MEASUREMENTS, settle_seconds=1.0,
        )
    finally:
        self_ssh.close()
    facts["undetermined_target_reports_no_address"] = self_source is None
    facts["undetermined_verdict"] = (
        self_verdict.verdict == pathprobe.ARRIVED
        and self_verdict.attribution == pathprobe.UNDETERMINED
        and self_verdict.case_reason == "udp_path_undetermined"
        and self_verdict.expected_source is None
    )


def degraded_legs(facts, target_ssh, expected_source):
    ssh_port = pathprobe.probe_udp_path(target_ssh, 22, measurements=MEASUREMENTS, settle_seconds=0.5)
    facts["ssh_port_unknown_capture_missing"] = (
        ssh_port.verdict == pathprobe.UNKNOWN
        and ssh_port.unknown_reason == pathprobe.CAPTURE_MISSING
    )

    tcpdump = target_ssh.run("command -v tcpdump", timeout=20).stdout.strip()
    hidden = tcpdump + ".gowave-hidden"
    target_ssh.run("mv " + tcpdump + " " + hidden, timeout=20)
    try:
        missing = pathprobe.probe_udp_path(
            target_ssh, 4449, role="panel", datagram_count=1, measurements=MEASUREMENTS, settle_seconds=0.2,
        )
    finally:
        target_ssh.run("mv " + hidden + " " + tcpdump, timeout=20)
    leftovers = target_ssh.run(
        "find /run -maxdepth 1 -name 'gowave-e2e-ingress-*' -print",
        timeout=20,
    ).stdout.strip()
    facts["missing_tcpdump_unknown"] = (
        missing.verdict == pathprobe.UNKNOWN
        and missing.unknown_reason == pathprobe.CAPTURE_MISSING
    )
    facts["failed_start_left_no_capture"] = leftovers == ""

    interface, cidr = control_address()
    alias = None
    try:
        alias = add_foreign_alias(interface, cidr, {TARGET, expected_source})
        iptables(
            "-t", "nat", "-A", "POSTROUTING", "-p", "tcp", "-d", TARGET,
            "--dport", "4450", "-j", "SNAT", "--to-source", alias,
        )
        tc_drop_udp(interface, 4450)
        try:
            foreign_tcp = pathprobe.probe_udp_path(
                target_ssh, 4450, role="panel", datagram_count=5, measurements=MEASUREMENTS, settle_seconds=1.0,
            )
        finally:
            tc_clear(interface)
            iptables(
                "-t", "nat", "-D", "POSTROUTING", "-p", "tcp", "-d", TARGET,
                "--dport", "4450", "-j", "SNAT", "--to-source", alias, check=False,
            )
    finally:
        remove_foreign_alias(alias)
    facts["foreign_tcp_without_udp_unknown"] = (
        foreign_tcp.verdict == pathprobe.UNKNOWN
        and foreign_tcp.unknown_reason == pathprobe.CONTROL_NOT_FROM_CONTROL_ADDRESS
        and foreign_tcp.case_reason == "udp_path_unknown"
    )
    facts["foreign_tcp_not_blocked"] = foreign_tcp.verdict != pathprobe.BLOCKED

    sent, error = pathprobe.send_quic_datagrams("no-such-host.invalid", 443, count=2)
    failed_send = pathprobe.evaluate_path(
        expected_source=expected_source,
        datagrams_sent=sent,
        udp_evidence=None,
        tcp_evidence=None,
        send_error=error,
    )
    MEASUREMENTS.append(dict(port=443, stage="send", sent=sent, source="unknown",
                             udp=None, tcp=None, verdict=failed_send.verdict,
                             unknown_reason=failed_send.unknown_reason))
    facts["real_send_failure_unknown"] = (
        sent == 0
        and bool(error)
        and failed_send.verdict == pathprobe.UNKNOWN
        and failed_send.unknown_reason == pathprobe.SEND_FAILED
    )

    sabotage_capture(target_ssh, 4451, "udp")
    missing_udp = pathprobe.probe_udp_path(
        target_ssh, 4451, role="panel", datagram_count=5, measurements=MEASUREMENTS, settle_seconds=0.5,
    )
    sabotage_capture(target_ssh, 4452, "tcp")
    half_read = pathprobe.probe_udp_path(
        target_ssh, 4452, role="panel", datagram_count=5, measurements=MEASUREMENTS, settle_seconds=0.5,
    )
    interface, cidr = control_address()
    beside = None
    alias = None
    stop = threading.Event()
    sender = None
    try:
        alias = add_foreign_alias(interface, cidr, {TARGET, expected_source})
        sender = threading.Thread(target=send_foreign_until, args=(alias, TARGET, 4453, stop), daemon=True)
        sender.start()
        beside = pathprobe.probe_udp_path(
            target_ssh, 4453, role="panel", datagram_count=5, measurements=MEASUREMENTS, settle_seconds=1.0,
        )
    finally:
        stop.set()
        if sender is not None:
            sender.join(timeout=10)
        remove_foreign_alias(alias)
    alias = add_foreign_alias(interface, cidr, {TARGET, expected_source})
    iptables(
        "-t", "nat", "-A", "POSTROUTING", "-p", "udp", "-d", TARGET,
        "--dport", "4454", "-j", "SNAT", "--to-source", alias,
    )
    try:
        relayed_only = pathprobe.probe_udp_path(
            target_ssh, 4454, role="panel", datagram_count=5, measurements=MEASUREMENTS, settle_seconds=1.0,
        )
    finally:
        iptables(
            "-t", "nat", "-D", "POSTROUTING", "-p", "udp", "-d", TARGET,
            "--dport", "4454", "-j", "SNAT", "--to-source", alias, check=False,
        )
        remove_foreign_alias(alias)
    facts["missing_udp_summary_unknown"] = (
        missing_udp.verdict == pathprobe.UNKNOWN
        and missing_udp.unknown_reason == pathprobe.CAPTURE_MISSING
    )
    facts["missing_tcp_summary_unknown"] = (
        half_read.verdict == pathprobe.UNKNOWN
        and half_read.unknown_reason == pathprobe.CAPTURE_MISSING
    )
    facts["foreign_datagram_beside_ours_direct"] = (
        beside is not None
        and beside.verdict == pathprobe.ARRIVED
        and beside.attribution == pathprobe.DIRECT
        and expected_source in beside.observed_sources
        and bool(alias)
        and alias in beside.observed_sources
        and beside.observed_sources.get(alias, 0) >= 1
        and beside.datagrams_received == beside.observed_sources.get(expected_source)
    )
    facts["foreign_source_only_never_direct"] = (
        relayed_only.verdict == pathprobe.ARRIVED
        and relayed_only.attribution == pathprobe.RELAYED
        and bool(relayed_only.observed_sources)
        and expected_source not in relayed_only.observed_sources
    )


def main():
    target_ssh = ssh_to(TARGET)
    try:
        expected_source = get_control_ingress_ip(target_ssh)
        if expected_source is None:
            raise RuntimeError("target did not report the control machine's SSH source address")
        facts = {}
        if MODE == "capture":
            capture_legs(facts, target_ssh, expected_source)
        else:
            degraded_legs(facts, target_ssh, expected_source)
    finally:
        target_ssh.close()
    return facts


if __name__ == "__main__":
    facts = {}
    try:
        facts = main()
    finally:
        print(json.dumps({"facts": facts, "measurements": MEASUREMENTS}, sort_keys=True))
'''


_EXPECTED = {
    4443: ("direct", "arrived/direct"), 4445: ("first_port", "arrived/direct"),
    4446: ("second_port", "arrived/direct"), 4444: ("snat", "arrived/relayed"),
    4447: ("drop", "blocked"), 4448: ("loopback", "arrived/undetermined"),
    22: ("ssh_port", "unknown/capture_missing"), 4449: ("no_tcpdump", "unknown/capture_missing"),
    4450: ("foreign_tcp", "unknown/control_not_from_control_address"),
    4451: ("killed_udp_capture", "unknown/capture_missing"),
    4452: ("killed_tcp_capture", "unknown/capture_missing"),
    4453: ("foreign_beside", "arrived/direct"),
    4454: ("foreign_only", "arrived/relayed"),
    443: ("failed_send", "unknown/send_failed"),
}


def _facts(result: Any, case_id: str, context: Any) -> Dict[str, Any]:
    try:
        report = json.loads((result.stdout or "").strip().splitlines()[-1])
    except (json.JSONDecodeError, IndexError):
        raise AssertionError(f"{case_id}: missing probe report (exit {result.returncode})") from None
    facts = report["facts"]
    try:
        samples = report["measurements"]
        for sample in samples:
            sample["variant"], sample["expected"] = _EXPECTED[sample["port"]]
        context.evidence_text(f"{case_id}.json", json.dumps({
            "run_id": context.run_id, "case": case_id, "measurements": samples,
        }, sort_keys=True))
    except (OSError, KeyError, TypeError, ValueError) as error:
        if result.returncode == 0 and facts and all(facts.values()):
            raise AssertionError(f"{case_id}: measurement report: {type(error).__name__}") from None
    require(case_id, result.returncode == 0 and bool(facts),
            f"the UDP path probe exited {result.returncode} without completing")
    return _evidence(facts, case_id)


def _evidence(facts: Dict[str, Any], case_id: str) -> Dict[str, Any]:
    failed = [key for key, value in facts.items() if not value]
    if failed:
        raise AssertionError(f"{case_id}: UDP path probe failed: {', '.join(failed)}")
    return facts


def _run_case(product: Any, context: Any, case_id: str, label: str, mode: str) -> Dict[str, Any]:
    from tools.podman_e2e import environment_gate

    with environment_gate._gate_host(product, case_id, f"{label}-control") as control, \
            environment_gate._gate_host(product, case_id, f"{label}-target") as target:
        install_packages(control, case_id, ("python3", "python3-yaml", "tcpdump", "iptables", "iproute2", "openssh-client"))
        install_packages(target, case_id, ("python3", "tcpdump", "iproute2"))
        copy_worktree(control, case_id, PRODUCT_DIR)
        key = f"{PRODUCT_DIR}/id_ed25519"
        prepared = control.ssh.run(
            f"set -Eeuo pipefail; rm -f {key} {key}.pub; "
            f"ssh-keygen -q -t ed25519 -N '' -f {key}; chmod 0600 {key}; "
            f"cat {key}.pub",
            timeout=60,
        )
        require(case_id, prepared.returncode == 0 and "ssh-ed25519" in (prepared.stdout or ""),
                f"the control key could not be generated: {(prepared.stderr or '')[-400:]}")
        public_key = (prepared.stdout or "").strip().splitlines()[-1].strip() + "\n"
        for host in (target, control):
            added = host.ssh.run(
                "umask 077; cat >> /root/.ssh/authorized_keys; chmod 0600 /root/.ssh/authorized_keys",
                input_data=public_key, timeout=30,
            )
            require(case_id, added.returncode == 0,
                    f"the control key could not be authorised: {(added.stderr or '')[-400:]}")
        target_key = target.ssh.run("cat /etc/ssh/ssh_host_ed25519_key.pub", timeout=30)
        control_key = control.ssh.run("cat /etc/ssh/ssh_host_ed25519_key.pub", timeout=60)
        require(case_id, target_key.returncode == 0 and control_key.returncode == 0,
                "a disposable host published no ed25519 host key")
        known_hosts = (
            f"{target.address} {target_key.stdout.strip().splitlines()[-1].strip()}\n"
            f"127.0.0.1 {control_key.stdout.strip().splitlines()[-1].strip()}\n"
        )
        written = control.ssh.run(
            f"cat > {PRODUCT_DIR}/known_hosts; chmod 0600 {PRODUCT_DIR}/known_hosts",
            input_data=known_hosts, timeout=30,
        )
        require(case_id, written.returncode == 0,
                f"known_hosts could not be written: {(written.stderr or '')[-400:]}")
        driver = control.ssh.run(
            f"cat > {PRODUCT_DIR}/probe_driver.py <<'GOWAVE_PROBE_DRIVER'\n{_DRIVER}\nGOWAVE_PROBE_DRIVER\n"
            f"python3 -m py_compile {PRODUCT_DIR}/probe_driver.py",
            timeout=60,
        )
        require(case_id, driver.returncode == 0,
                f"the probe driver could not be written: {(driver.stderr or '')[-800:]}")
        result = control.ssh.run(
            f"cd {PRODUCT_DIR} && PYTHONPATH={PRODUCT_DIR} python3 probe_driver.py {mode} {target.address}",
            timeout=600,
        )
        return _facts(result, case_id, context)


def case_probe_capture(product: Any, context: Any = None) -> Dict[str, Any]:
    facts = _run_case(product, context, CASE_ID, "probe-capture", "capture")
    return {
        "direct_verdict": facts["direct_verdict"],
        "direct_counted": facts["direct_counted"],
        "direct_control_matches_ssh_source": facts["direct_control_matches_ssh_source"],
        "two_ports_independent": facts["two_ports_independent"],
        "relayed_verdict": facts["relayed_verdict"],
        "relayed_source_recorded": facts["relayed_source_recorded"],
        "blocked_verdict": facts["blocked_verdict"],
        "blocked_control_counted": facts["blocked_control_counted"],
        "undetermined_target_reports_no_address": facts["undetermined_target_reports_no_address"],
        "undetermined_verdict": facts["undetermined_verdict"],
    }


def case_probe_degraded(product: Any, context: Any = None) -> Dict[str, Any]:
    facts = _run_case(product, context, DEGRADED_CASE_ID, "probe-degraded", "degraded")
    return {
        "ssh_port_unknown_capture_missing": facts["ssh_port_unknown_capture_missing"],
        "missing_tcpdump_unknown": facts["missing_tcpdump_unknown"],
        "failed_start_left_no_capture": facts["failed_start_left_no_capture"],
        "foreign_tcp_without_udp_unknown": facts["foreign_tcp_without_udp_unknown"],
        "foreign_tcp_not_blocked": facts["foreign_tcp_not_blocked"],
        "real_send_failure_unknown": facts["real_send_failure_unknown"],
        "missing_udp_summary_unknown": facts["missing_udp_summary_unknown"],
        "missing_tcp_summary_unknown": facts["missing_tcp_summary_unknown"],
        "foreign_datagram_beside_ours_direct": facts["foreign_datagram_beside_ours_direct"],
        "foreign_source_only_never_direct": facts["foreign_source_only_never_direct"],
    }
