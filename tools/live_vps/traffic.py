"""Data plane traffic testing with Xray and Mihomo clients.
Performs sequential endpoint verification with simultaneous per-case tcpdump
captures on both VPS, isolated local proxy processes, and egress IP matching.
"""
from __future__ import annotations

import json
import os
import ipaddress
import re
import shlex
import socket
import subprocess
import tempfile
import time
import urllib.request
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import yaml

from .ssh import SSHClient
from .config import LiveVPSConfig
from .tls import verify_staging_roots

# A capture RPC must outlive its connection setup: the control channel stalls
# occasionally on VPN/carrier-NAT paths, and a budget equal to ConnectTimeout
# leaves no room for the kill/wait work that produces the packet summary.
CAPTURE_RPC_TIMEOUT = 20
CAPTURE_PATH_PREFIX = "/run/gowave-e2e-ingress-"
BACKGROUND_SAMPLE_SECONDS = 2.5


def find_free_port() -> int:
    """Find an available local TCP port on loopback."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def get_control_ingress_ip(ssh: SSHClient) -> Optional[str]:
    """Return the control machine's IPv4 as this target itself observes it.

    A public echo service is not authoritative: carrier-grade NAT pools hand out a
    different public address per destination, so a filter built from the address that
    api.ipify.org reports can match none of the packets that actually arrive here.
    """
    result = ssh.run('printf "%s\n%s\n" "$SSH_CONNECTION" "$SSH_CLIENT"', timeout=15)
    if not result.ok:
        return None
    for line in result.stdout.splitlines():
        fields = line.split()
        if not fields:
            continue
        try:
            address = ipaddress.ip_address(fields[0])
        except ValueError:
            continue
        if address.version == 4 and not address.is_loopback:
            return str(address)
    return None


def resolve_attribution_sources(
    panel_ssh: SSHClient, node_ssh: SSHClient,
) -> Tuple[Optional[str], Optional[str], str]:
    """The control-machine IPv4 each target reports, one per side.

    A shared address is not required and must not be demanded: each host
    attributes the packets its own capture counted, so a target that reports
    nothing leaves only its own side unmeasured instead of erasing what the other
    host saw — three packets from our address on the neighbouring VPS are proof
    of a leak even when the target itself said nothing.

    The third value names the sides that reported nothing, for the operator.
    """
    panel_source = get_control_ingress_ip(panel_ssh)
    node_source = get_control_ingress_ip(node_ssh)
    missing = [
        name for name, value in (("Panel", panel_source), ("Node", node_source))
        if not value
    ]
    if not missing:
        return panel_source, node_source, ""
    return panel_source, node_source, (
        f"{' and '.join(missing)} did not report the control machine's IPv4 "
        "for the SSH session"
    )


# AppArmor can refuse SIGINT from crun to tcpdump. Give the capture its own
# controlling terminal so both an explicit stop and the deadline use Ctrl-C.
_TERMINAL_CAPTURE = r'''
import fcntl, os, pty, signal, subprocess, sys, termios, threading

stop = threading.Event()
signal.signal(signal.SIGINT, lambda *_: stop.set())
control_fd, slave = pty.openpty()

def attach_terminal():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)

process = subprocess.Popen(sys.argv[1:], stdin=slave, preexec_fn=attach_terminal)
os.close(slave)
try:
    requested = stop.wait(45)
    if process.poll() is None:
        os.write(control_fd, b'\x03')
        # The markers share a log with tcpdump's multi-write summary.
        rc = process.wait(timeout=4)
        print('TERMINAL_STOP' if requested else 'TERMINAL_DEADLINE', flush=True)
        print('TERMINAL_EXIT', rc, flush=True)
finally:
    os.close(control_fd)
'''


def start_ingress_capture(
    ssh: SSHClient, target_port: int, protocol: str = "tcp",
) -> Optional[Dict[str, str]]:
    """Start header-only capture of inbound TCP or UDP to the tested proxy service port.

    The filter deliberately does not name a source address: a VPN or carrier NAT can
    present a different public address per flow, and a filter built from any of them
    would silently capture nothing. Attribution happens after the fact from the
    addresses tcpdump actually saw.
    """
    if type(target_port) is not int or not 1 <= target_port <= 65535:
        return None
    if protocol not in ("tcp", "udp"):
        return None
    if protocol == "tcp" and target_port == ssh.port:
        return None
    token = uuid.uuid4().hex
    base = CAPTURE_PATH_PREFIX + token
    log_path, pid_path = base + ".log", base + ".pid"
    if protocol == "udp":
        capture_filter = "udp and dst port " + str(target_port)
    else:
        capture_filter = "tcp and dst port " + str(target_port) + " and not dst port " + str(ssh.port)
    command = (
        "set -eu; umask 077; command -v tcpdump >/dev/null 2>&1 || exit 127; command -v timeout >/dev/null 2>&1 || exit 127; "
        # Keep timeout and tcpdump under the same uid: otherwise signalling the
        # capture after tcpdump drops privileges can require CAP_KILL.
        "set --; if command -v setpriv >/dev/null && id tcpdump >/dev/null 2>&1; then "
        "set -- setpriv --reuid=tcpdump --regid=\"$(id -g tcpdump)\" --clear-groups "
        "--inh-caps=+net_raw --ambient-caps=+net_raw; fi; "
        "launcher=${1:-direct}; mode=timeout; "
        "if [ -r /proc/self/attr/current ] && command -v python3 >/dev/null && "
        "grep -qE '^(crun|runc) ' /proc/self/attr/current 2>/dev/null; then "
        "mode=terminal; set -- \"$@\" python3 -I -c " + shlex.quote(_TERMINAL_CAPTURE) + "; "
        "else set -- \"$@\" timeout --signal=INT 45s; fi; "
        "nohup \"$@\" tcpdump -nn -i any -Q in -l " + shlex.quote(capture_filter) +
        " > " + shlex.quote(log_path) + " 2>&1 </dev/null & "
        "echo $! > " + shlex.quote(pid_path) + "; "
        "printf 'MODE %s\\nLAUNCH %s ' \"$mode\" \"$launcher\"; cut -d' ' -f1 /proc/uptime || true; "
        "for i in $(seq 1 30); do "
        "if grep -q 'listening on' " + shlex.quote(log_path) + " 2>/dev/null; then "
        "printf 'READY '; cut -d' ' -f1 /proc/uptime || true; exit 0; fi; "
        "kill -0 \"$(cat " + shlex.quote(pid_path) + ")\" 2>/dev/null || "
        "{ cat " + shlex.quote(log_path) + " 2>/dev/null || true; exit 1; }; "
        "sleep 0.1; done; cat " + shlex.quote(log_path) + " 2>/dev/null || true; exit 1"
    )
    result = ssh.run(command, timeout=CAPTURE_RPC_TIMEOUT)
    if not result.ok:
        ssh.run(
            "if [ -f " + shlex.quote(pid_path) + " ]; then kill -INT \"$(cat " +
            shlex.quote(pid_path) + ")\" 2>/dev/null || true; fi; rm -f " +
            shlex.quote(log_path) + " " + shlex.quote(pid_path),
            timeout=10,
        )
        return None
    capture = {"log_path": log_path, "pid_path": pid_path,
               "mode": "terminal" if "MODE terminal" in result.stdout.splitlines() else "timeout"}
    launch = re.search(r"^LAUNCH (setpriv|direct) (\d+\.\d+)$", result.stdout, re.MULTILINE)
    ready = re.search(r"^READY (\d+\.\d+)$", result.stdout, re.MULTILINE)
    if launch:
        capture.update(launcher=launch[1], launched_at=launch[2])
    if ready:
        capture["ready_at"] = ready[1]
    return capture


def _endpoint_source_ip(endpoint: str) -> Optional[str]:
    host, separator, port = endpoint.rpartition(".")
    if not separator or not port.isdigit():
        return None
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return None
    return str(address) if address.version == 4 else None


def sample_ingress_endpoints(
    ssh: SSHClient, capture: Dict[str, Any],
) -> List[str]:
    """Flows already active before the request, from their source ip:port."""
    log_path = shlex.quote(capture["log_path"])
    command = (
        "sed -n 's/.* IP6\\{0,1\\} \\([^ ]*\\) > .*/\\1/p' "
        + log_path + " 2>/dev/null | sort -u || true"
    )
    result = ssh.run(command, timeout=10)
    if not result.ok:
        return []
    endpoints = []
    for line in result.stdout.splitlines():
        endpoint = line.strip()
        if _endpoint_source_ip(endpoint) is not None:
            endpoints.append(endpoint)
    return endpoints


def parse_ingress_evidence(output: str) -> Optional[Dict[str, Any]]:
    """Parse the stop-capture report into a total count and per-source packet counts."""
    summary = re.search(r"^SUMMARY (\d+) packets? captured$", output, re.MULTILINE)
    if summary is None:
        return None
    sources: Dict[str, int] = {}
    for match in re.finditer(r"^SOURCE (\S+) (\d+)$", output, re.MULTILINE):
        count = int(match.group(2))
        if count > 0:
            sources[match.group(1)] = sources.get(match.group(1), 0) + count
    endpoints: Dict[str, int] = {}
    for match in re.finditer(r"^ENDPOINT (\S+) (\d+)$", output, re.MULTILINE):
        count = int(match.group(2))
        if count > 0:
            endpoints[match.group(1)] = endpoints.get(match.group(1), 0) + count
    return {"captured": int(summary.group(1)), "sources": sources, "endpoints": endpoints}


def stop_ingress_capture(
    ssh: SSHClient, capture: Dict[str, str], *, diagnostic: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """Stop capture and return its summary count plus per-source packet counts.

    An absent tcpdump summary is not evidence, so a capture that never completed is
    reported as missing rather than as zero traffic.
    """
    log_path, pid_path = shlex.quote(capture["log_path"]), shlex.quote(capture["pid_path"])
    terminal = capture.get("mode") == "terminal"
    finished = '^TERMINAL_EXIT ' if terminal else '[0-9]+ packets? captured'
    command = (
        "set -eu; parent=; child=; "
        "snapshot() { printf '%s ' \"$1\"; cut -d' ' -f1 /proc/uptime || true; "
        "for p in \"$parent\" \"$child\"; do [ -n \"$p\" ] || continue; "
        "awk -v phase=\"$1\" '/^Name:/ {n=$2} /^State:/ {s=$2} /^Uid:/ {u=$3} "
        "/^CapEff:/ {c=$2} /^SigIgn:/ {i=$2} /^SigCgt:/ {g=$2} "
        "END {print phase,n,s,u,c,i,g}' 2>/dev/null /proc/\"$p\"/status || true; done; }; "
        "if [ -f " + pid_path + " ]; then parent=$(cat " + pid_path + ") || parent=; "
        "child=$(cut -d' ' -f1 2>/dev/null /proc/\"$parent\"/task/\"$parent\"/children || true); "
        "snapshot BEFORE; kill -INT \"$parent\" 2>/dev/null && printf 'SIGNALLED\\n' || true; fi; "
        "for i in $(seq 1 50); do "
        "grep -qE " + shlex.quote(finished) + " " + log_path + " 2>/dev/null && break; "
        "sleep 0.1; done; "
        "grep -E '^TERMINAL_(STOP|DEADLINE|EXIT -?[0-9]+)$' " + log_path + " 2>/dev/null || true; "
        "summary=$(grep -E '^[0-9]+ packets? captured$' " + log_path + " 2>/dev/null | tail -n 1 || true); "
        "snapshot READ; printf 'SUMMARY %s\\n' \"${summary:-absent}\"; "
        "sed -n 's/.* IP6\\{0,1\\} \\([^ ]*\\) > .*/\\1/p' " + log_path + " 2>/dev/null "
        "| sed -E 's/\\.[0-9]+$//' | sort | uniq -c "
        "| sed -E 's/^ *([0-9]+) (.+)$/SOURCE \\2 \\1/' || true; "
        "sed -n 's/.* IP6\\{0,1\\} \\([^ ]*\\) > .*/\\1/p' " + log_path + " 2>/dev/null "
        "| sort | uniq -c "
        "| sed -E 's/^ *([0-9]+) (.+)$/ENDPOINT \\2 \\1/' || true; "
        "rm -f " + log_path + " " + pid_path
    )
    result = ssh.run(command, timeout=CAPTURE_RPC_TIMEOUT)
    lines = result.stdout.splitlines()
    completed = not terminal or ("TERMINAL_STOP" in lines and "TERMINAL_EXIT 0" in lines)
    evidence = parse_ingress_evidence(result.stdout) if result.ok and completed else None
    if diagnostic is not None:
        diagnostic.update(signalled="SIGNALLED" in lines, captured=None, source_count=None,
                          launcher=capture.get("launcher"), signal_received=None,
                          mode=capture["mode"], terminal_completed=completed if terminal else None)
        for phase in ("BEFORE", "READ"):
            stamp = re.search(rf"^{phase} (\d+\.\d+)$", result.stdout, re.MULTILINE)
            snapshot = {"at": stamp[1] if stamp else None, "timeout": None, "tcpdump": None, "python3": None}
            for line in lines:
                match = re.fullmatch(rf"{phase} (timeout|tcpdump|python3) ([A-Z]) (\d+) "
                                     r"([0-9a-f]+) ([0-9a-f]+) ([0-9a-f]+)", line)
                if match:
                    snapshot[match[1]] = dict(state=match[2], euid=int(match[3]),
                                              can_kill=bool(int(match[4], 16) & 32),
                                              ignores_int=bool(int(match[5], 16) & 2),
                                              handles_int=bool(int(match[6], 16) & 2))
            diagnostic[phase.lower()] = snapshot
        target = "python3" if terminal else "timeout"
        diagnostic.update(launched_at=capture.get("launched_at"), ready_at=capture.get("ready_at"),
                          signal_target=target if diagnostic["before"][target] else None)
        if not result.ok:
            diagnostic["stage"] = "read"
        elif not completed:
            diagnostic["stage"] = "stop"
        elif evidence is None:
            diagnostic["stage"] = "summary_missing" if "SUMMARY absent" in lines else "parse"
        else:
            diagnostic.update(stage="complete", captured=evidence["captured"],
                              source_count=sum(evidence["sources"].values()))
    return evidence


def sweep_stale_captures(ssh: SSHClient) -> None:
    """Remove capture logs and pid files an interrupted earlier case left behind.

    Only this suite's own prefix is touched; a leaked capture would otherwise keep
    recording later cases' packets and make any recovered summary ambiguous.
    """
    ssh.run(
        "rm -f " + CAPTURE_PATH_PREFIX + "*.log " + CAPTURE_PATH_PREFIX + "*.pid",
        timeout=10,
    )


def capture_pair_ingress(
    panel_ssh: SSHClient, node_ssh: SSHClient, target_port: int, protocol: str = "tcp",
) -> Optional[Tuple[Dict[str, str], Dict[str, str]]]:
    """Start both target captures before one request to the exact proxy service port."""
    panel_capture = start_ingress_capture(panel_ssh, target_port, protocol=protocol)
    if panel_capture is None:
        return None
    node_capture = start_ingress_capture(node_ssh, target_port, protocol=protocol)
    if node_capture is None:
        stop_ingress_capture(panel_ssh, panel_capture)
        return None
    # Another device behind the same NAT can hold its own flow to the proxy port.
    # A flow already sending before this request cannot be the request's leak.
    time.sleep(BACKGROUND_SAMPLE_SECONDS)
    panel_capture["background_endpoints"] = sample_ingress_endpoints(panel_ssh, panel_capture)
    node_capture["background_endpoints"] = sample_ingress_endpoints(node_ssh, node_capture)
    return panel_capture, node_capture


def finish_pair_ingress(
    panel_ssh: SSHClient, node_ssh: SSHClient,
    captures: Tuple[Dict[str, str], Dict[str, str]], is_node_endpoint: bool,
    panel_source: Optional[str], node_source: Optional[str], protocol: str = "tcp",
) -> Optional[Dict[str, Any]]:
    """Stop both captures and attribute each side against its own control address.

    A side that produced no summary is recorded as missing while the completed
    side keeps its counts: a dead tcpdump on Node must not erase the packets
    Panel already counted. A count that was never measured stays ``None`` rather
    than becoming zero, so the classifier can tell "nothing arrived here" from
    "nobody looked".

    Attribution is per side. The address the target reports answers "did our
    request reach it"; the address the neighbouring host reports answers "did
    anything leak there". One unknown side must not cancel the other, so a
    missing address only blanks the count it belongs to.
    """
    panel = stop_ingress_capture(panel_ssh, captures[0])
    node = stop_ingress_capture(node_ssh, captures[1])
    if panel is None and node is None:
        return None
    panel_side = _side_evidence(
        panel, panel_source, set(captures[0].get("background_endpoints", ())))
    node_side = _side_evidence(
        node, node_source, set(captures[1].get("background_endpoints", ())))
    if is_node_endpoint:
        target_side, target_source = node_side, node_source
        offload_side, offload_source = panel_side, panel_source
    else:
        target_side, target_source = panel_side, panel_source
        offload_side, offload_source = node_side, node_source
    target_packets = target_side["packets_from_control"]
    offload_packets = offload_side["packets_from_control"]
    target_other = _foreign_sources(target_side, target_source)
    offload_other = _foreign_sources(offload_side, offload_source)
    observed: Dict[str, int] = {}
    for sources in (target_other, offload_other):
        for address, count in sources.items():
            observed[address] = observed.get(address, 0) + count
    proto_label = "UDP" if protocol == "udp" else "TCP"
    return {
        "panel_packets": panel_side["packets_from_control"],
        "node_packets": node_side["packets_from_control"],
        "panel_captured": panel_side["captured"],
        "node_captured": node_side["captured"],
        "observed_other_sources": dict(
            sorted(observed.items(), key=lambda item: -item[1])[:5]
        ),
        "target_other_sources": target_other,
        "offload_other_sources": offload_other,
        "expected_source_ip": target_source or "",
        "target_packets": target_packets,
        "offload_packets": offload_packets,
        "target_ingress_ok": None if target_packets is None else target_packets > 0,
        "offload_ok": None if offload_packets is None else offload_packets == 0,
        "target_unmeasured_reason": _count_reason(target_side, target_source),
        "offload_unmeasured_reason": _count_reason(offload_side, offload_source),
        "panel_evidence": panel_side,
        "node_evidence": node_side,
        "evidence_method": (
            f"tcpdump inbound {proto_label} by destination port, attributed to the "
            "control IPv4 each target reports; flows active before the request excluded"
        ),
    }


def _side_evidence(
    evidence: Optional[Dict[str, Any]], expected_source: Optional[str],
    background_endpoints: Optional[set] = None,
) -> Dict[str, Any]:
    """One capture side as the report keeps it, with its own counts or its absence.

    ``packets_from_control`` is ``None``, never ``0``, when the side produced no
    summary or its own control address is unknown: an absent measurement is not a
    count, and a zero would read as "nothing reached this host" and let a case
    with a dead tcpdump pass. Each side carries the address it was attributed
    against, because the two hosts may see us differently.

    A control public address can be shared by another machine behind the same
    NAT. Flows from that address already active before the request are
    background and excluded by endpoint; only a flow present during the request
    and absent from the baseline counts.
    """
    if evidence is None:
        return {
            "status": "missing",
            "captured": None,
            "sources": {},
            "packets_from_control": None,
            "expected_source": expected_source or "",
            "background_excluded_packets": 0,
        }
    sources = dict(sorted(evidence["sources"].items(), key=lambda item: (-item[1], item[0])))
    background = set(background_endpoints or ())
    excluded = 0
    if expected_source and evidence.get("endpoints"):
        count = 0
        for endpoint, packets in evidence["endpoints"].items():
            if _endpoint_source_ip(endpoint) != expected_source:
                continue
            if endpoint in background:
                excluded += packets
            else:
                count += packets
        packets_from_control: Optional[int] = count
    else:
        packets_from_control = (
            evidence["sources"].get(expected_source, 0) if expected_source else None
        )
    return {
        "status": "ok",
        "captured": evidence["captured"],
        "sources": sources,
        "packets_from_control": packets_from_control,
        "expected_source": expected_source or "",
        "background_excluded_packets": excluded,
    }


def _foreign_sources(
    side: Dict[str, Any], expected_source: Optional[str],
) -> Dict[str, int]:
    """The addresses this side saw that are not the control machine's own."""
    if not expected_source:
        return {}
    return {
        address: count
        for address, count in side["sources"].items()
        if address != expected_source
    }


#: Subscription transports that carry Hysteria2, in either client's spelling.
UDP_TRANSPORTS = ("hysteria", "hysteria2")


def case_transport(case: Dict[str, Any]) -> Tuple[str, int]:
    """The transport and destination port of one subscription case.

    Xray outbounds name the protocol at the top and keep the port under
    ``settings``; Mihomo proxies name it ``type`` and keep ``port`` beside it.
    One reader for both keeps the pre-gate and the case's own capture from
    disagreeing about whether a case is UDP.
    """
    if not isinstance(case, dict):
        return "tcp", 0
    protocol = str(case.get("protocol") or case.get("type") or "").strip().lower()
    port: Optional[int] = None
    if case.get("protocol"):
        port = get_xray_server_port(case)
    if port is None:
        try:
            candidate = int(case.get("port"))
        except (TypeError, ValueError):
            candidate = 0
        port = candidate if 1 <= candidate <= 65535 else 0
    return ("udp" if protocol in UDP_TRANSPORTS else "tcp"), port


def udp_ports_from_cases(cases: Any) -> List[int]:
    """The destination ports of the UDP cases in an inventory, without duplicates."""
    ports = set()
    for case in cases or []:
        transport, port = case_transport(case)
        if transport == "udp" and port:
            ports.add(port)
    return sorted(ports)


def udp_ports_from_subscriptions(
    xray_outbounds: Any, mihomo_yaml_str: str = "",
) -> List[int]:
    """Every UDP port the two subscriptions deliver, read from the cases themselves.

    The measurement is keyed by port, so the port has to come from the inventory
    the run is about to exercise rather than from a constant that may have drifted.
    """
    cases: List[Dict[str, Any]] = [case for case in (xray_outbounds or []) if isinstance(case, dict)]
    if mihomo_yaml_str:
        try:
            parsed = yaml.safe_load(mihomo_yaml_str) or {}
        except Exception:
            parsed = {}
        if isinstance(parsed, dict):
            cases.extend(case for case in parsed.get("proxies") or [] if isinstance(case, dict))
    return udp_ports_from_cases(cases)


def path_reason(path_verdict: Optional[Dict[str, Any]]) -> str:
    """Why a UDP case on this measured path cannot be measured, or ``""`` when it can.

    A verdict the run never took is `unknown`, not `direct`: a partial run must not
    look like a clean one.
    """
    if not isinstance(path_verdict, dict):
        return "udp_path_unknown"
    if path_verdict.get("verdict") == "blocked":
        return "udp_path_blocked"
    attribution = path_verdict.get("attribution")
    if path_verdict.get("verdict") == "arrived" and attribution == "direct":
        return ""
    if attribution == "relayed":
        return "udp_path_relayed"
    if attribution == "undetermined":
        return "udp_path_undetermined"
    return "udp_path_unknown"


@dataclass(frozen=True)
class CaseVerdict:
    """One case's status and, when it is unmeasured, the reason it is."""

    status: str
    unmeasured_reason: str = ""


#: The reason a case carries when a capture it depends on produced no summary.
CAPTURE_MISSING = "capture_missing"

#: The reason a case carries when the summary arrived but the host never said
#: which address the control machine had, so the packets cannot be attributed.
#: Naming this `capture_missing` would send the operator to look for a tcpdump
#: that in fact worked.
ATTRIBUTION_MISSING = "attribution_missing"


def missing_attribution_sides(
    panel_source: Optional[str], node_source: Optional[str],
) -> List[str]:
    """The hosts that did not report the control machine's IPv4."""
    return [
        name for name, value in (("Panel", panel_source), ("Node", node_source))
        if not value
    ]


def unattributed_note(sides: List[str]) -> str:
    """Why a case could not attribute its packets, naming only the silent hosts."""
    return (
        f"{' and '.join(sides)} did not report the control machine's IPv4; "
        "packet evidence cannot be attributed"
    )


def _count_reason(side: Dict[str, Any], expected_source: Optional[str]) -> str:
    """Why this side has no packet count, or ``""`` when it has one.

    A summary that never arrived and a summary that cannot be attributed are
    different gaps with different repairs, so they keep different reasons.
    """
    if side["status"] == "missing":
        return CAPTURE_MISSING
    if not expected_source:
        return ATTRIBUTION_MISSING
    return ""


def classify_case_status(
    egress_matches: Any,
    ingress_evidence: Dict[str, Any],
    *,
    transport: str,
    path_verdict: Optional[Dict[str, Any]],
) -> CaseVerdict:
    """Decide one traffic case from egress, packet evidence and the measured path.

    Both keyword arguments are required so a forgotten hand-off is a `TypeError`
    rather than a `PASS` through a relay. The order is the design's (D3): packets
    on the other host are a topology defect on any path and are read first; a
    measured path that is not ours makes a UDP case unmeasured whatever the
    request did; a failed TCP request is a concrete failure and is reported as
    one even when a capture died; and only then does the case's own capture
    decide. An absent measurement is not a zero, and an empty target with foreign
    sources is a relayed path rather than a product failure.
    """
    offload_packets = ingress_evidence.get("offload_packets")
    if type(offload_packets) is int and offload_packets > 0:
        return CaseVerdict("FAIL")

    if transport == "udp":
        reason = path_reason(path_verdict)
        if reason:
            return CaseVerdict("INCOMPLETE", reason)
    elif egress_matches is not True:
        return CaseVerdict("FAIL")

    if offload_packets is None:
        # The other host's count is unknown, so "nothing reached it" was never
        # measured; a PASS here would be a guess about a missing side. The reason
        # names which gap it is: a summary that never arrived or an address that
        # never arrived with it.
        return CaseVerdict(
            "INCOMPLETE",
            ingress_evidence.get("offload_unmeasured_reason") or CAPTURE_MISSING,
        )

    target_packets = ingress_evidence.get("target_packets")
    if target_packets is None:
        return CaseVerdict(
            "INCOMPLETE",
            ingress_evidence.get("target_unmeasured_reason") or CAPTURE_MISSING,
        )

    if transport == "udp" and target_packets == 0:
        # Read from the case's own capture rather than the phase's verdict: a
        # path that changed after the measurement shows up here first. Only the
        # target's own foreign sources make it `relayed`; background traffic on
        # the neighbouring host says nothing about the path to this target.
        other = ingress_evidence.get("target_other_sources")
        if other is None:
            other = ingress_evidence.get("observed_other_sources")
        if other:
            return CaseVerdict("INCOMPLETE", "udp_path_relayed")
        return CaseVerdict("INCOMPLETE", "udp_path_unknown")

    if egress_matches is not True:
        return CaseVerdict("FAIL")
    if target_packets <= 0:
        return CaseVerdict("INCOMPLETE", "target_ingress_unobserved")
    return CaseVerdict("PASS")


def classify_without_capture(
    *,
    transport: str,
    request_failed: bool,
    path_verdict: Optional[Dict[str, Any]],
) -> CaseVerdict:
    """A case whose captures both returned no summary.

    The client's own outcome is the only evidence left. On TCP a failed request is
    a concrete failure and keeps its client error; on UDP the path reason is kept
    when there is one, and anything else is unmeasured rather than green.
    """
    if transport == "udp":
        return CaseVerdict("INCOMPLETE", path_reason(path_verdict) or CAPTURE_MISSING)
    if request_failed:
        return CaseVerdict("FAIL")
    return CaseVerdict("INCOMPLETE", CAPTURE_MISSING)


def get_remote_egress_ip(ssh: SSHClient) -> Optional[str]:
    """Discover the VPS's actual IPv4 egress address (not its inbound target IP)."""
    result = ssh.run(
        "curl --noproxy '*' -4fsS --connect-timeout 5 --max-time 10 https://api.ipify.org "
        "|| curl --noproxy '*' -4fsS --connect-timeout 5 --max-time 10 https://ifconfig.me",
        timeout=15,
    )
    if not result.ok:
        return None
    value = result.stdout.strip()
    try:
        parsed = ipaddress.ip_address(value)
    except ValueError:
        return None
    return value if parsed.version == 4 else None


def classify_xray_outbound(outbound: Dict[str, Any], config: LiveVPSConfig) -> Optional[bool]:
    """Return True for Node, False for Panel; unknown endpoints fail closed."""
    settings = outbound.get("settings") or {}
    if isinstance(settings, dict) and settings.get("address"):
        return classify_server_host(settings.get("address"), config)
    servers = settings.get("vnext") or settings.get("servers") or []
    host = servers[0].get("address") if servers and isinstance(servers[0], dict) else None
    return classify_server_host(host, config)


def classify_server_host(host: Optional[str], config: LiveVPSConfig) -> Optional[bool]:
    if not isinstance(host, str) or not host:
        return None
    panel_hosts = {
        config.panel_ip, config.panel_domain, config.panel_reality_domain,
        config.panel_vision_domain, config.panel_ipv6,
    }
    node_hosts = {
        config.node_ip, config.node_domain, config.node_reality_domain,
        config.node_vision_domain, config.node_ipv6,
    }
    if host in node_hosts:
        return True
    if host in panel_hosts:
        return False
    return None


def apply_xray_trust_anchors(outbound: Dict[str, Any], acme_mode: str) -> Dict[str, Any]:
    """Declare Staging trust anchors inside Xray tlsSettings.

    Xray builds its certificate pool from a hardcoded system path list and ignores
    SSL_CERT_FILE, so a Staging leaf chain cannot be verified via the environment.
    tlsSettings.certificates with usage=verify is Xray's supported trust-anchor input.
    """
    if acme_mode.lower() != "staging":
        return outbound
    if (outbound.get("streamSettings") or {}).get("security") != "tls":
        return outbound

    anchors = [str(pem_path) for pem_path, _meta in verify_staging_roots()]
    if not anchors:
        return outbound

    result = json.loads(json.dumps(outbound))
    tls_settings = result.setdefault("streamSettings", {}).setdefault("tlsSettings", {})
    existing = tls_settings.get("certificates") or []
    tls_settings["certificates"] = existing + [
        {"usage": "verify", "certificateFile": path} for path in anchors
    ]
    return result


def get_xray_server_port(outbound: Dict[str, Any]) -> Optional[int]:
    """Return the configured destination port for the first Xray server."""
    settings = outbound.get("settings") or {}
    if not isinstance(settings, dict):
        return None
    if settings.get("port") is not None:
        try:
            port = int(settings.get("port"))
        except (TypeError, ValueError):
            return None
        return port if 1 <= port <= 65535 else None
    for key in ("vnext", "servers"):
        servers = settings.get(key) or []
        if isinstance(servers, list) and servers and isinstance(servers[0], dict):
            try:
                port = int(servers[0].get("port"))
            except (TypeError, ValueError):
                return None
            return port if 1 <= port <= 65535 else None
    return None


def build_traffic_curl_cmd(proxy_url: str, timeout: int) -> List[str]:
    """Curl command for one tunneled egress request.

    The connect budget must survive one cold resolver stall: Go and Xray cache
    no DNS answers and a single dropped UDP query costs a full 5 seconds before
    the resolver falls through to the next server.
    """
    return [
        "curl",
        "-fsS",
        "--connect-timeout", str(max(10, timeout // 2)),
        "--max-time", str(timeout),
        "-x", proxy_url,
        "https://api.ipify.org",
    ]


def run_xray_endpoint_test(
    outbound: Dict[str, Any],
    ca_bundle_path: Path,
    expected_egress_ip: str,
    panel_ssh: SSHClient,
    node_ssh: SSHClient,
    is_node_endpoint: bool,
    timeout: int = 30,
    acme_mode: str = "production",
    panel_source: Optional[str] = None,
    node_source: Optional[str] = None,
    target_host: str = "",
    path_verdicts: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Execute a single tunnel test through Xray client for one active outbound."""
    # Imported here rather than at module scope: pathprobe reuses this module's
    # capture helpers, so a top-level import would close a cycle.
    from .pathprobe import verdict_for_case

    socks_port = find_free_port()
    tag = outbound.get("tag", "proxy")
    transport, server_port = case_transport(outbound)
    target_source = node_source if is_node_endpoint else panel_source
    silent = missing_attribution_sides(panel_source, node_source)
    path_verdict = verdict_for_case(path_verdicts, target_host, server_port) if transport == "udp" else None
    if transport == "udp" and (path_verdict or {}).get("verdict") == "blocked":
        # The datagrams do not reach this target at all: running the client would
        # only produce a timeout that says nothing about the product.
        return {
            "status": "INCOMPLETE",
            "tag": tag,
            "unmeasured_reason": "udp_path_blocked",
            "error": (
                f"UDP path to {target_host}:{server_port} is blocked; "
                "the case was not started"
            ),
            "path_verdict": path_verdict,
        }
    if transport != "udp":
        if silent:
            # A TCP verdict rests on both hosts: the target's packets show the
            # request arrived, the neighbour's show it did not leak. Without
            # either address, a timeout would blame the product for a gap in the
            # measurement. UDP keeps running: its own capture still says what
            # happened to the datagrams.
            return {
                "status": "INCOMPLETE",
                "tag": tag,
                "unmeasured_reason": ATTRIBUTION_MISSING,
                "error": unattributed_note(silent),
            }
    full_outbound = apply_xray_trust_anchors(outbound, acme_mode)

    full_config = {
        "log": {"loglevel": "warning"},
        "inbounds": [
            {
                "port": socks_port,
                "listen": "127.0.0.1",
                "protocol": "socks",
                "settings": {"auth": "noauth", "udp": False},
            }
        ],
        "outbounds": [full_outbound, {"protocol": "freedom", "tag": "direct"}],
    }

    # Write temporary mode-0600 config
    fd, tmp_config_path = tempfile.mkstemp(prefix="gowave-e2e-xray-", suffix=".json")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        json.dump(full_config, f)
    os.chmod(tmp_config_path, 0o600)

    env = os.environ.copy()
    env["SSL_CERT_FILE"] = str(ca_bundle_path)

    proc: Optional[subprocess.Popen] = None
    # The client's own account of a failed bind, kept in a file: pipes can fill
    # and block the child, and DISCARDING them left every failure with the same
    # cause-free sentence.
    client_log_fd, client_log_path = tempfile.mkstemp(prefix="gowave-e2e-xray-log-")
    os.chmod(client_log_path, 0o600)
    client_log = os.fdopen(client_log_fd, "w", encoding="utf-8")
    try:
        proc = subprocess.Popen(
            ["xray", "run", "-config", tmp_config_path],
            stdout=subprocess.DEVNULL,
            stderr=client_log,
            env=env,
        )

        # Wait for socks_port ready
        ready = False
        deadline = time.time() + 3.0
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", socks_port), timeout=0.2):
                    ready = True
                    break
            except Exception:
                time.sleep(0.05)

        if not ready:
            # INCOMPLETE, with the client's words: a client that never bound says
            # nothing about the tunnel the case is about.
            detail = xray_client_detail(client_log_path)
            return {
                "status": "INCOMPLETE",
                "tag": tag,
                "error": f"Xray client failed to bind SOCKS port: {detail}",
                "client_exit": proc.poll(),
            }

        captures = capture_pair_ingress(panel_ssh, node_ssh, server_port, protocol=transport)
        if captures is None:
            # The request is not sent without the captures it would be judged
            # by, but the measured path still explains why nothing was measured.
            reason = (
                (path_reason(path_verdict) or CAPTURE_MISSING)
                if transport == "udp" else CAPTURE_MISSING
            )
            record = {
                "status": "INCOMPLETE", "tag": tag,
                "error": "Cannot start per-case tcpdump capture on both VPS",
                "unmeasured_reason": reason,
            }
            if path_verdict is not None:
                record["path_verdict"] = path_verdict
            return record

        # Execute exactly one request while both VPS captures are active.
        curl_cmd = build_traffic_curl_cmd(f"socks5h://127.0.0.1:{socks_port}", timeout)
        try:
            curl_res = subprocess.run(curl_cmd, capture_output=True, text=True)
        finally:
            ingress_evidence = finish_pair_ingress(
                panel_ssh, node_ssh, captures, is_node_endpoint,
                panel_source, node_source, protocol=transport,
            )

        if ingress_evidence is None:
            verdict = classify_without_capture(
                transport=transport,
                request_failed=curl_res.returncode != 0,
                path_verdict=path_verdict,
            )
            record: Dict[str, Any] = {
                "status": verdict.status, "tag": tag,
                "error": "Per-case tcpdump capture did not return packet summaries",
                "ingress_evidence": None,
            }
            if verdict.unmeasured_reason:
                record["unmeasured_reason"] = verdict.unmeasured_reason
            if path_verdict is not None:
                record["path_verdict"] = path_verdict
            if silent:
                record["attribution_error"] = unattributed_note(silent)
            if curl_res.returncode != 0:
                record["error"] = f"Tunnel request failed: {curl_res.stderr.strip()}"
                record["capture_error"] = (
                    "Per-case tcpdump capture did not return packet summaries"
                )
            return record

        observed_egress = curl_res.stdout.strip() if curl_res.returncode == 0 else None
        egress_matches = (
            observed_egress == expected_egress_ip if curl_res.returncode == 0 else None
        )
        verdict = classify_case_status(
            egress_matches, ingress_evidence,
            transport=transport, path_verdict=path_verdict,
        )
        record = {"status": verdict.status, "tag": tag, **ingress_evidence}
        if verdict.unmeasured_reason:
            record["unmeasured_reason"] = verdict.unmeasured_reason
        if path_verdict is not None:
            record["path_verdict"] = path_verdict
        if silent:
            record["attribution_error"] = unattributed_note(silent)
        if curl_res.returncode != 0:
            record["error"] = f"Tunnel request failed: {curl_res.stderr.strip()}"
        else:
            record["observed_egress"] = observed_egress
            record["expected_egress"] = expected_egress_ip
            record["egress_matches"] = egress_matches
        return record
    finally:
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
        try:
            client_log.close()
        except Exception:
            pass
        for path in (tmp_config_path, client_log_path):
            if os.path.exists(path):
                try:
                    os.remove(path)
                except Exception:
                    pass


def xray_client_detail(log_path: str, limit: int = 600) -> str:
    """The last words the Xray client wrote, for a failure that has no cause yet."""
    try:
        with open(log_path, "r", encoding="utf-8", errors="replace") as handle:
            text = handle.read().strip()
    except OSError as error:
        return f"(the client log could not be read: {error})"
    if not text:
        return "(the client wrote nothing)"
    return text[-limit:]


def run_mihomo_traffic_suite(
    subscription_yaml_str: str,
    ca_bundle_path: Path,
    config: LiveVPSConfig,
    panel_ssh: SSHClient,
    node_ssh: SSHClient,
    panel_source: Optional[str] = None,
    node_source: Optional[str] = None,
    timeout: int = 30,
    path_verdicts: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Execute Mihomo data plane verification across all subscription proxies."""
    # Same cycle as in run_xray_endpoint_test: pathprobe imports this module.
    from .pathprobe import verdict_for_case
    if not config.test_mihomo_traffic:
        return {
            "status": "INCOMPLETE",
            "skipped": True,
            "reason": "TEST_MIHOMO_TRAFFIC=false",
            "results": [],
        }

    try:
        parsed_yaml = yaml.safe_load(subscription_yaml_str)
    except Exception as e:
        return {"status": "FAIL", "error": f"Malformed subscription YAML: {e}"}

    proxies = parsed_yaml.get("proxies", [])
    if not proxies:
        return {"status": "FAIL", "error": "No proxies in subscription YAML"}

    # Mihomo only keeps the X25519MLKEM768 key share while the proxy carries
    # reality-opts.support-x25519mlkem768; without it REALITY authentication
    # fails. This is a client-side requirement, not a server-side one.
    reality_without_hybrid = [
        proxy.get("name")
        for proxy in proxies
        if isinstance(proxy, dict)
        and isinstance(proxy.get("reality-opts"), dict)
        and proxy["reality-opts"].get("support-x25519mlkem768") is not True
    ]
    if reality_without_hybrid:
        return {
            "status": "FAIL",
            "error": (
                "REALITY proxies are missing reality-opts.support-x25519mlkem768; "
                "Xray >= 26.9.9 server cores reject non-hybrid ClientHellos"
            ),
            "proxies": reality_without_hybrid,
            "results": [],
        }

    mixed_port = find_free_port()
    ctrl_port = find_free_port()

    # Re-bind all listeners to loopback only and assign free ports
    parsed_yaml["mixed-port"] = mixed_port
    parsed_yaml["allow-lan"] = False
    parsed_yaml["bind-address"] = "127.0.0.1"
    parsed_yaml["external-controller"] = f"127.0.0.1:{ctrl_port}"
    parsed_yaml["secret"] = ""

    # Preserve subscription proxy-groups and rules. Replacing them can break
    # rules that reference existing groups and no longer tests the real profile.
    groups = parsed_yaml.get("proxy-groups") or []
    global_group = next(
        (group for group in groups if isinstance(group, dict)
         and (group.get("name") in ("GLOBAL", "→ GoWave") or group.get("type") == "select")),
        None,
    )
    if global_group is None:
        return {
            "status": "INCOMPLETE",
            "error": "Subscription has no existing select group; refusing to rewrite proxy-groups/rules",
            "results": [],
        }
    group_members = global_group.get("proxies")
    if not isinstance(group_members, list):
        return {"status": "FAIL", "error": "GLOBAL proxy group has an invalid proxies list", "results": []}
    for proxy in proxies:
        proxy_name = proxy.get("name") if isinstance(proxy, dict) else None
        if not proxy_name:
            return {"status": "FAIL", "error": "Subscription contains a proxy without a name", "results": []}
        if proxy_name not in group_members:
            group_members.append(proxy_name)

    # Rebind enabled listeners to fresh loopback ports to avoid collisions.
    for listener_key in ("socks-port", "redir-port", "tproxy-port"):
        if parsed_yaml.get(listener_key):
            parsed_yaml[listener_key] = find_free_port()

    td = tempfile.TemporaryDirectory(prefix="gowave-e2e-mihomo-")
    tmp_config_path = Path(td.name) / "config.yaml"
    tmp_config_path.write_text(yaml.dump(parsed_yaml), encoding="utf-8")
    tmp_config_path.chmod(0o600)

    env = os.environ.copy()
    env["SSL_CERT_FILE"] = str(ca_bundle_path)

    proc: Optional[subprocess.Popen] = None
    mihomo_log = None
    mihomo_log_path = Path(td.name) / "mihomo.log"
    case_results: List[Dict[str, Any]] = []

    def mihomo_log_tail() -> str:
        try:
            return mihomo_log_path.read_text(encoding="utf-8", errors="replace")[-4000:].strip()
        except OSError:
            return ""

    try:
        mihomo_log = mihomo_log_path.open("w", encoding="utf-8")
        proc = subprocess.Popen(
            ["mihomo", "-d", td.name, "-f", str(tmp_config_path)],
            stdout=mihomo_log,
            stderr=subprocess.STDOUT,
            env=env,
        )

        # Wait for controller and mixed_port
        ready = False
        deadline = time.time() + 4.0
        while time.time() < deadline:
            try:
                with socket.create_connection(("127.0.0.1", mixed_port), timeout=0.2):
                    ready = True
                    break
            except Exception:
                time.sleep(0.05)

        if not ready:
            return {
                "status": "FAIL",
                "error": "Mihomo client failed to start",
                "mihomo_log_tail": mihomo_log_tail(),
            }

        for p in proxies:
            p_name = p.get("name", "proxy")
            is_node = classify_server_host(p.get("server"), config)
            if is_node is None:
                case_results.append({
                    "status": "INCOMPLETE", "proxy": p_name,
                    "error": "Cannot identify Panel/Node endpoint from subscription server address",
                })
                continue
            transport, target_port = case_transport(p)
            target_host = config.node_ip if is_node else config.panel_ip
            target_source = node_source if is_node else panel_source
            path_verdict = (
                verdict_for_case(path_verdicts, target_host, target_port)
                if transport == "udp" else None
            )
            if transport == "udp" and (path_verdict or {}).get("verdict") == "blocked":
                # No datagram reaches this target: the client is not started, and
                # the case stays in the matrix as unmeasured rather than failing.
                case_results.append({
                    "status": "INCOMPLETE", "proxy": p_name,
                    "unmeasured_reason": "udp_path_blocked",
                    "error": (
                        f"UDP path to {target_host}:{target_port} is blocked; "
                        "the case was not started"
                    ),
                    "path_verdict": path_verdict,
                })
                continue
            silent = missing_attribution_sides(panel_source, node_source)
            if transport != "udp" and silent:
                # A TCP verdict rests on both hosts, so either missing address
                # makes a timeout unreadable as a product defect. UDP keeps
                # running: its capture still says what happened to the datagrams.
                case_results.append({
                    "status": "INCOMPLETE", "proxy": p_name,
                    "unmeasured_reason": ATTRIBUTION_MISSING,
                    "error": unattributed_note(silent),
                })
                continue
            expected_egress = (
                config.expected_node_egress_ip or get_remote_egress_ip(node_ssh)
                if is_node else
                config.expected_panel_egress_ip or get_remote_egress_ip(panel_ssh)
            )
            if not expected_egress:
                case_results.append({
                    "status": "INCOMPLETE", "proxy": p_name,
                    "error": "Could not determine actual target VPS egress IP",
                })
                continue

            # Select proxy in Mihomo controller
            group_name = urllib.parse.quote(global_group.get("name", "GLOBAL"))
            try:
                # If running in mode: global and group is not GLOBAL, route GLOBAL to the group first
                if global_group.get("name") != "GLOBAL":
                    sel_global = urllib.request.Request(
                        f"http://127.0.0.1:{ctrl_port}/proxies/GLOBAL",
                        data=json.dumps({"name": global_group.get("name")}).encode("utf-8"),
                        headers={"Content-Type": "application/json"},
                        method="PUT",
                    )
                    with urllib.request.urlopen(sel_global, timeout=3):
                        pass

                sel_req = urllib.request.Request(
                    f"http://127.0.0.1:{ctrl_port}/proxies/{group_name}",
                    data=json.dumps({"name": p_name}).encode("utf-8"),
                    headers={"Content-Type": "application/json"},
                    method="PUT",
                )
                with urllib.request.urlopen(sel_req, timeout=3):
                    pass
            except Exception as e:
                case_results.append({
                    "status": "FAIL",
                    "proxy": p_name,
                    "error": f"Failed selecting proxy: {e}",
                    "mihomo_log_tail": mihomo_log_tail(),
                })
                continue

            captures = capture_pair_ingress(panel_ssh, node_ssh, target_port, protocol=transport)
            if captures is None:
                # The request is not sent without the captures it would be judged
                # by, but the measured path still explains why nothing was measured.
                reason = (
                    (path_reason(path_verdict) or CAPTURE_MISSING)
                    if transport == "udp" else CAPTURE_MISSING
                )
                record: Dict[str, Any] = {
                    "status": "INCOMPLETE", "proxy": p_name,
                    "error": "Cannot start per-case tcpdump capture on both VPS",
                    "unmeasured_reason": reason,
                }
                if path_verdict is not None:
                    record["path_verdict"] = path_verdict
                case_results.append(record)
                continue

            # Execute exactly one request while both VPS captures are active.
            curl_cmd = build_traffic_curl_cmd(f"http://127.0.0.1:{mixed_port}", timeout)
            try:
                curl_res = subprocess.run(curl_cmd, capture_output=True, text=True)
            finally:
                ingress_evidence = finish_pair_ingress(
                    panel_ssh, node_ssh, captures, is_node,
                    panel_source, node_source, protocol=transport,
                )

            if ingress_evidence is None:
                verdict = classify_without_capture(
                    transport=transport,
                    request_failed=curl_res.returncode != 0,
                    path_verdict=path_verdict,
                )
                record: Dict[str, Any] = {
                    "status": verdict.status, "proxy": p_name,
                    "error": "Per-case tcpdump capture did not return packet summaries",
                    "ingress_evidence": None,
                }
                if verdict.unmeasured_reason:
                    record["unmeasured_reason"] = verdict.unmeasured_reason
                if path_verdict is not None:
                    record["path_verdict"] = path_verdict
                if silent:
                    record["attribution_error"] = unattributed_note(silent)
                if curl_res.returncode != 0:
                    record["error"] = f"Mihomo tunnel failed: {curl_res.stderr.strip()}"
                    record["capture_error"] = (
                        "Per-case tcpdump capture did not return packet summaries"
                    )
                case_results.append(record)
                continue

            observed_egress = curl_res.stdout.strip() if curl_res.returncode == 0 else None
            egress_matches = (
                observed_egress == expected_egress if curl_res.returncode == 0 else None
            )
            verdict = classify_case_status(
                egress_matches, ingress_evidence,
                transport=transport, path_verdict=path_verdict,
            )
            record = {"status": verdict.status, "proxy": p_name, **ingress_evidence}
            if verdict.unmeasured_reason:
                record["unmeasured_reason"] = verdict.unmeasured_reason
            if path_verdict is not None:
                record["path_verdict"] = path_verdict
            if silent:
                record["attribution_error"] = unattributed_note(silent)
            if curl_res.returncode != 0:
                record["error"] = f"Mihomo tunnel failed: {curl_res.stderr.strip()}"
                # The endpoint the client was actually handed: a handshake
                # failure at the wrong UDP port reads as TLS EOF on the
                # server and as a timeout on the way, so name the target.
                record["proxy_endpoint"] = {
                    key: p.get(key)
                    for key in ("type", "server", "port", "sni", "alpn")
                }
                record["mihomo_log_tail"] = mihomo_log_tail()
            else:
                record["observed_egress"] = observed_egress
                record["expected_egress"] = expected_egress
                record["egress_matches"] = egress_matches
            case_results.append(record)

    finally:
        if proc:
            proc.terminate()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait()
        if mihomo_log:
            mihomo_log.close()
        td.cleanup()

    if any(case.get("status") == "FAIL" for case in case_results):
        suite_status = "FAIL"
    elif not case_results or any(case.get("status") in ("INCOMPLETE", "SKIP") for case in case_results):
        suite_status = "INCOMPLETE"
    else:
        suite_status = "PASS"
    return {
        "status": suite_status,
        "client": "mihomo",
        "results": case_results,
    }


def evaluate_traffic_suite_status(
    test_traffic_verification: bool,
    xray_results: List[Dict[str, Any]],
    mihomo_results: Optional[Dict[str, Any]] = None,
    expected_case_count: Optional[int] = None,
) -> str:
    """Evaluate overall status for traffic suite.
    Enforces that disabling traffic verification or Mihomo traffic forces INCOMPLETE, not PASS.
    Enforces the expected active case count per client: 6, 7 or 8 for the
    basic packs 1/2 and 10, 11 or 12 for the compatibility packs 3/4,
    depending on the independently configured Vision domains.
    """
    if test_traffic_verification is not True:
        return "INCOMPLETE"
    if not isinstance(xray_results, list) or not isinstance(mihomo_results, dict):
        return "INCOMPLETE"
    if expected_case_count is not None and (
        type(expected_case_count) is not int or expected_case_count <= 0
    ):
        return "INCOMPLETE"

    mihomo_cases = mihomo_results.get("results")
    if not isinstance(mihomo_cases, list):
        mihomo_cases = []

    # A concrete failing case takes precedence over missing evidence in another case.
    all_cases = [*xray_results, *mihomo_cases]
    if (
        mihomo_results.get("status") == "FAIL"
        or any(isinstance(case, dict) and case.get("status") == "FAIL" for case in all_cases)
    ):
        return "FAIL"

    # Packets that reached the other host are a topology defect on any path, so
    # an "unmeasured" label must not hide them from the aggregate verdict.
    if any(
        isinstance(case, dict)
        and type(case.get("offload_packets")) is int
        and case["offload_packets"] > 0
        for case in all_cases
    ):
        return "FAIL"

    # A PASS requires a complete, well-formed case matrix from both clients.
    if not xray_results or not mihomo_cases:
        return "INCOMPLETE"
    if mihomo_results.get("status") != "PASS":
        return "INCOMPLETE"
    if expected_case_count is not None and (
        len(xray_results) != expected_case_count
        or len(mihomo_cases) != expected_case_count
    ):
        return "INCOMPLETE"

    def case_evidence_status(result: Dict[str, Any]) -> str:
        if not isinstance(result, dict):
            return "INCOMPLETE"
        if result.get("status") == "INCOMPLETE":
            return "INCOMPLETE"
        if result.get("status") == "FAIL":
            return "FAIL"
        if result.get("status") != "PASS":
            return "INCOMPLETE"

        # bool is a subclass of int in Python; packet counters must be actual integers.
        target_packets = result.get("target_packets")
        offload_packets = result.get("offload_packets")
        if type(target_packets) is not int or target_packets <= 0:
            return "INCOMPLETE"
        if type(offload_packets) is not int:
            return "INCOMPLETE"
        if offload_packets != 0:
            return "FAIL"

        # Do not trust a precomputed PASS status if its constituent evidence disagrees.
        if result.get("target_ingress_ok") is not True:
            return "INCOMPLETE"
        if result.get("offload_ok") is not True:
            return "FAIL" if result.get("offload_ok") is False else "INCOMPLETE"
        if result.get("egress_matches") is not True:
            return "FAIL" if result.get("egress_matches") is False else "INCOMPLETE"

        evidence_method = result.get("evidence_method")
        if not isinstance(evidence_method, str) or not evidence_method.startswith("tcpdump "):
            return "INCOMPLETE"
        return "PASS"

    for result in xray_results:
        evidence_status = case_evidence_status(result)
        if evidence_status != "PASS":
            return evidence_status

    for result in mihomo_cases:
        evidence_status = case_evidence_status(result)
        if evidence_status != "PASS":
            return evidence_status

    return "PASS"
