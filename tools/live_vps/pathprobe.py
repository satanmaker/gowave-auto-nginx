"""Positive-control measurement of the Control Machine's UDP path to a target.

The runner may not call a Hysteria2 failure a product defect when the path itself
is not the operator's own: measured on 2026-12-09, UDP/443 to the live pair went
through an in-network relay that presented a foreign source address and dropped
packets, while TCP and other UDP ports went direct. This module answers one
question per (target, port) — did our datagrams arrive, and from which address —
and it answers it with a TCP control in the same capture window, because an empty
UDP capture on its own proves nothing: the packets may never have left, and a
foreign SYN on the public port would otherwise read as "we did not get through"
where in fact only we did not.

The verdict is a value, not a branch: ``evaluate_path`` is pure and takes the
counts the captures produced, so the table in the change's design (D2) is the
only thing that decides, and a case can read the same value the banner prints.
"""
from __future__ import annotations

import os
import socket
import time
from dataclasses import dataclass, field, replace
from typing import Any, Dict, Iterable, List, Optional, Tuple

from .traffic import (
    get_control_ingress_ip,
    start_ingress_capture,
    stop_ingress_capture,
)

#: The port Hysteria2 is delivered on when the subscription does not say
#: otherwise. Preflight runs before a subscription exists, so its measurement is
#: this port; the traffic phase takes the port from the UDP cases it is about to
#: run.
DEFAULT_HYSTERIA2_PORT = 443

#: Five datagrams, not one: a single lost packet would otherwise read as a
#: blocked path. The number is recorded, and no arrival threshold is invented —
#: a partial arrival is named in the advisory and stays visible in the case.
DATAGRAMS_PER_PROBE = 5

#: A QUIC long-header datagram, so the probe travels the shape Hysteria2 travels
#: (QUIC over UDP) instead of arbitrary UDP that a middlebox may treat differently.
QUIC_LONG_HEADER_FIRST_BYTE = 0xC0
DATAGRAM_SIZE = 1200

#: The control connection is a liveness check, not a request: a curl-sized budget
#: would eat the capture window and turn `blocked` into `unknown`.
CONTROL_CONNECT_TIMEOUT = 5.0

ARRIVED = "arrived"
BLOCKED = "blocked"
UNKNOWN = "unknown"

DIRECT = "direct"
RELAYED = "relayed"
UNDETERMINED = "undetermined"

CAPTURE_MISSING = "capture_missing"
SEND_FAILED = "send_failed"
CONTROL_NOT_FROM_CONTROL_ADDRESS = "control_not_from_control_address"


@dataclass(frozen=True)
class PathVerdict:
    """What the probe saw, and what it is allowed to conclude from it."""

    verdict: str
    attribution: Optional[str] = None
    unknown_reason: str = ""
    expected_source: Optional[str] = None
    observed_sources: Dict[str, int] = field(default_factory=dict)
    datagrams_sent: int = 0
    datagrams_received: int = 0
    control_packets: int = 0
    udp_captured: int = 0
    tcp_captured: int = 0
    host: str = ""
    port: int = 0
    role: str = ""

    @property
    def is_direct(self) -> bool:
        return self.verdict == ARRIVED and self.attribution == DIRECT

    @property
    def case_reason(self) -> str:
        """The reason a case on this path is unmeasured, in the runner's vocabulary."""
        if self.verdict == BLOCKED:
            return "udp_path_blocked"
        if self.verdict == UNKNOWN:
            return "udp_path_unknown"
        if self.attribution == RELAYED:
            return "udp_path_relayed"
        if self.attribution == UNDETERMINED:
            return "udp_path_undetermined"
        return ""

    def to_record(self) -> Dict[str, Any]:
        record: Dict[str, Any] = {
            "verdict": self.verdict,
            "datagrams_sent": self.datagrams_sent,
            "datagrams_received": self.datagrams_received,
            "control_packets": self.control_packets,
            "udp_captured": self.udp_captured,
            "tcp_captured": self.tcp_captured,
            "observed_sources": dict(self.observed_sources),
        }
        if self.attribution:
            record["attribution"] = self.attribution
        if self.unknown_reason:
            record["unknown_reason"] = self.unknown_reason
        if self.expected_source:
            record["expected_source"] = self.expected_source
        if self.host:
            record["host"] = self.host
        if self.port:
            record["port"] = self.port
        if self.role:
            record["role"] = self.role
        return record


def evaluate_path(
    *,
    expected_source: Optional[str],
    datagrams_sent: int,
    udp_evidence: Optional[Dict[str, Any]],
    tcp_evidence: Optional[Dict[str, Any]],
    send_error: str = "",
) -> PathVerdict:
    """Decide the path verdict from what the two captures counted.

    The order of the table matters and is the design's (D2). A failed send and a
    capture without a summary are both `unknown` before any attribution is
    attempted: neither says anything about the path. A target that does not
    report our SSH address cannot be attributed at all, so it is `undetermined`
    even when datagrams arrived — and it is gated like `relayed`, never `direct`.
    `blocked` needs the positive control: zero datagrams from our address *and*
    at least one TCP packet from that same address. Anything else is `unknown`.
    """
    if send_error or datagrams_sent <= 0:
        return PathVerdict(
            verdict=UNKNOWN,
            unknown_reason=SEND_FAILED,
            expected_source=expected_source,
        )
    if udp_evidence is None:
        return PathVerdict(
            verdict=UNKNOWN,
            unknown_reason=CAPTURE_MISSING,
            expected_source=expected_source,
            datagrams_sent=datagrams_sent,
        )
    if tcp_evidence is None:
        # The control capture returned no summary, so the window is only half
        # read: an arrival cannot be attributed to a path that could not also be
        # shown to carry TCP. A summary that completed with zero packets is a
        # different measurement and still reaches the table below.
        return PathVerdict(
            verdict=UNKNOWN,
            unknown_reason=CAPTURE_MISSING,
            expected_source=expected_source,
            datagrams_sent=datagrams_sent,
        )

    udp_sources: Dict[str, int] = dict(udp_evidence.get("sources") or {})
    tcp_sources: Dict[str, int] = dict((tcp_evidence or {}).get("sources") or {})
    udp_captured = int(udp_evidence.get("captured") or 0)
    tcp_captured = int((tcp_evidence or {}).get("captured") or 0)
    common = {
        "expected_source": expected_source,
        "observed_sources": udp_sources,
        "datagrams_sent": datagrams_sent,
        "udp_captured": udp_captured,
        "tcp_captured": tcp_captured,
    }

    if expected_source is None:
        return PathVerdict(
            verdict=ARRIVED,
            attribution=UNDETERMINED,
            datagrams_received=sum(udp_sources.values()),
            **common,
        )

    if expected_source in udp_sources:
        # A foreign datagram beside ours does not make the path relayed: noise in
        # a two-second window must not cost Hysteria2 forever. It stays recorded.
        return PathVerdict(
            verdict=ARRIVED,
            attribution=DIRECT,
            datagrams_received=udp_sources[expected_source],
            **common,
        )

    if udp_sources:
        return PathVerdict(
            verdict=ARRIVED,
            attribution=RELAYED,
            datagrams_received=sum(udp_sources.values()),
            **common,
        )

    control_packets = tcp_sources.get(expected_source, 0)
    if control_packets >= 1:
        return PathVerdict(
            verdict=BLOCKED,
            control_packets=control_packets,
            **common,
        )
    return PathVerdict(
        verdict=UNKNOWN,
        unknown_reason=CONTROL_NOT_FROM_CONTROL_ADDRESS,
        control_packets=control_packets,
        **common,
    )


def build_quic_datagram() -> bytes:
    """One 1200-byte QUIC long-header datagram, for the probe to send."""
    header = (
        bytes([QUIC_LONG_HEADER_FIRST_BYTE])
        + b"\x00\x00\x00\x01"  # version 1
        + b"\x08" + os.urandom(8)  # destination connection id
        + b"\x08" + os.urandom(8)  # source connection id
    )
    return header + os.urandom(DATAGRAM_SIZE - len(header))


def send_quic_datagrams(host: str, port: int, count: int = DATAGRAMS_PER_PROBE) -> Tuple[int, str]:
    """Send the burst and report how many left and why it stopped, if it did."""
    sent = 0
    payload = build_quic_datagram()
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(1.0)
            for _ in range(count):
                sock.sendto(payload, (host, port))
                sent += 1
    except OSError as error:
        return sent, f"{type(error).__name__}: {error}"
    return sent, ""


def attempt_tcp_control(host: str, port: int, timeout: float = CONTROL_CONNECT_TIMEOUT) -> str:
    """One TCP attempt to the same port; its result is not the measurement."""
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return ""
    except OSError as error:
        return f"{type(error).__name__}: {error}"


def probe_udp_path(
    ssh,
    port: int,
    *,
    role: str = "",
    datagram_count: int = DATAGRAMS_PER_PROBE,
    control_timeout: float = CONTROL_CONNECT_TIMEOUT,
    settle_seconds: float = 0.5,
    measurements: Optional[List[dict]] = None,
) -> PathVerdict:
    """Measure one (target, port): two captures, one burst, one TCP control.

    Both captures run on the same port so the two halves describe one window, and
    both are stopped in ``finally``: a probe that raised between start and stop
    would leave a live tcpdump recording later cases.
    """
    host = str(getattr(ssh, "host", "") or "")
    expected_source = get_control_ingress_ip(ssh)
    sample = {"port": port, "sent": None, "stage": "start_udp", "source": "unknown",
              "verdict": None, "attribution": None, "unknown_reason": None,
              "udp": {"stage": "start", "captured": None},
              "tcp": {"stage": "not_started", "captured": None}}
    if measurements is not None:
        measurements.append(sample)
    udp_capture = start_ingress_capture(ssh, port, protocol="udp")
    tcp_capture = None
    datagrams_sent = 0
    send_error = ""
    udp_evidence: Optional[Dict[str, Any]] = None
    tcp_evidence: Optional[Dict[str, Any]] = None
    try:
        if udp_capture is not None:
            sample["stage"] = "start_tcp"
            sample["tcp"]["stage"] = "start"
            tcp_capture = start_ingress_capture(ssh, port, protocol="tcp")
        if tcp_capture is not None:
            sample["stage"] = "send"
            datagrams_sent, send_error = send_quic_datagrams(host, port, datagram_count)
            sample["sent"] = datagrams_sent
            if not send_error:
                sample["stage"] = "control"
                attempt_tcp_control(host, port, control_timeout)
                if settle_seconds > 0:
                    time.sleep(settle_seconds)
                sample["stage"] = "read"
    finally:
        try:
            if udp_capture is not None:
                udp_evidence = stop_ingress_capture(ssh, udp_capture, diagnostic=sample["udp"])
        finally:
            if tcp_capture is not None:
                tcp_evidence = stop_ingress_capture(ssh, tcp_capture, diagnostic=sample["tcp"])
    for protocol, evidence in (("udp", udp_evidence), ("tcp", tcp_evidence)):
        sources = evidence["sources"] if evidence else {}
        category = "unknown"
        if expected_source and sources:
            category = "expected" if expected_source in sources else "foreign"
        sample[protocol]["source"] = category
    sample["source"] = sample["udp"]["source"]
    if sample["stage"] == "read":
        sample["stage"] = next((sample[p]["stage"] for p in ("udp", "tcp")
                                if sample[p]["stage"] != "complete"), "complete")

    verdict = evaluate_path(
        expected_source=expected_source,
        datagrams_sent=datagrams_sent,
        udp_evidence=udp_evidence,
        tcp_evidence=tcp_evidence,
        send_error=send_error,
    )
    if udp_capture is None or tcp_capture is None:
        # Without both captures there is no window to read: the probe says it did
        # not measure, rather than reporting an empty capture as a blocked path.
        verdict = PathVerdict(verdict=UNKNOWN, unknown_reason=CAPTURE_MISSING,
                              expected_source=expected_source)
    sample.update(verdict=verdict.verdict, attribution=verdict.attribution,
                  unknown_reason=verdict.unknown_reason or None)
    return replace(verdict, host=host, port=port, role=role)


def topology_roles(install_mode: str) -> Tuple[str, ...]:
    """The traffic planes a topology deploys, by role.

    A Panel-only install deploys none on the Panel, so naming it would state a
    verdict about a listener that does not exist.
    """
    return ("node",) if install_mode == "panel-only" else ("panel", "node")


def probe_udp_paths(
    targets: Iterable[Tuple[str, Any]],
    ports: Iterable[int],
    *,
    datagram_count: int = DATAGRAMS_PER_PROBE,
    control_timeout: float = CONTROL_CONNECT_TIMEOUT,
    settle_seconds: float = 0.5,
    measurements: Optional[List[dict]] = None,
) -> Dict[str, Any]:
    """Measure every (target, port) and key the verdicts by host and port."""
    wanted: List[int] = sorted({int(port) for port in ports if int(port) > 0})
    verdicts: Dict[str, Any] = {}
    for role, ssh in targets:
        for port in wanted:
            verdict = probe_udp_path(
                ssh,
                port,
                role=role,
                datagram_count=datagram_count,
                control_timeout=control_timeout,
                settle_seconds=settle_seconds,
                measurements=measurements,
            )
            record = verdict.to_record()
            verdicts[f"{verdict.host}:{port}"] = record
    return verdicts


def lookup_path(verdicts: Optional[Dict[str, Any]], host: str, port: int) -> Optional[Dict[str, Any]]:
    """The verdict measured for this host and port, or ``None`` when none was."""
    if not isinstance(verdicts, dict) or not host or not port:
        return None
    return verdicts.get(f"{host}:{int(port)}")


def verdict_for_case(
    verdicts: Optional[Dict[str, Any]], host: str, port: int,
) -> Dict[str, Any]:
    """The verdict a case may read, normalised so a missing measurement is `unknown`."""
    record = lookup_path(verdicts, host, port)
    if record is not None:
        return record
    return {
        "verdict": UNKNOWN,
        "unknown_reason": CAPTURE_MISSING,
        "host": host,
        "port": port,
    }


def compare_path_measurements(
    before: Optional[Dict[str, Any]], after: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """What changed between two measurements of the same targets.

    The verdict is what a case reads, so it is what "the path changed" means:
    ``4 of 5`` datagrams instead of ``5 of 5`` is a loss worth printing, but the
    path is still ``arrived/direct`` and calling it changed would send the
    operator after a measurement artefact. A target that appeared or disappeared
    is reported separately, because a set that is not the same cannot be
    compared verdict by verdict.
    """
    before_map = before if isinstance(before, dict) else {}
    after_map = after if isinstance(after, dict) else {}
    shared = sorted(set(before_map) & set(after_map))
    changed = [
        key for key in shared
        if (before_map[key].get("verdict"), before_map[key].get("attribution"))
        != (after_map[key].get("verdict"), after_map[key].get("attribution"))
    ]
    return {
        "path_changed_since_preflight": bool(changed),
        "path_changed_targets": changed,
        "path_targets_lost": sorted(set(before_map) - set(after_map)),
        "path_targets_added": sorted(set(after_map) - set(before_map)),
    }
