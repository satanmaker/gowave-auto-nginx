#!/usr/bin/env python3
"""Suite nonroot: the UDP path probe decides from evidence, not from absence.

``openspec/changes/live-vps-unmeasured-hysteria2/specs/live-vps-e2e/spec.md``
promises a verdict per target and port — ``arrived/direct``, ``arrived/relayed``,
``arrived/undetermined``, ``blocked`` or ``unknown`` with a reason — where
``blocked`` needs a TCP control from our own address and a missing capture is
never reported as a blocked path. The table is read as values here, and the probe
is driven against a fake SSH that answers the same commands the real capture
helpers send.
"""
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.live_vps import pathprobe  # noqa: E402
from tools.live_vps.traffic import resolve_attribution_sources  # noqa: E402

CONTROL = "192.0.2.71"
OTHER = "144.31.182.17"


class FakeProbeSSH:
    """A host that answers the capture helpers' own commands."""

    def __init__(self, host, control_address=CONTROL, udp_summary=None, tcp_summary=None):
        self.host = host
        self.port = 22
        self.control_address = control_address
        self.udp_summary = udp_summary or "SUMMARY 0 packets captured\n"
        self.tcp_summary = tcp_summary or "SUMMARY 0 packets captured\n"
        self.start_commands = []
        self.stop_commands = []

    def run(self, command, timeout=30):
        if "SSH_CONNECTION" in command:
            return SimpleNamespace(
                ok=True, returncode=0, stderr="",
                stdout=f"{self.control_address} 51944 203.0.113.5 22\n",
            )
        if "listening on" in command:
            self.start_commands.append(command)
            return SimpleNamespace(ok=True, returncode=0, stdout="listening on any\n", stderr="")
        if "packets captured" in command:
            self.stop_commands.append(command)
            summary = (
                self.udp_summary if len(self.stop_commands) % 2 == 1 else self.tcp_summary
            )
            return SimpleNamespace(ok=True, returncode=0, stdout=summary, stderr="")
        return SimpleNamespace(ok=True, returncode=0, stdout="", stderr="")


def source_lines(**counts):
    body = "".join(f"SOURCE {address} {count}\n" for address, count in counts.items())
    total = sum(counts.values())
    return f"SUMMARY {total} packets captured\n" + body


def summary(packets):
    return f"SUMMARY {packets} packets captured\n"


class TestTheVerdictTable(unittest.TestCase):
    """The six rows of D2, each one read as a value."""

    def verdict(self, **kwargs):
        defaults = dict(
            expected_source=CONTROL,
            datagrams_sent=5,
            udp_evidence={"captured": 0, "sources": {}},
            tcp_evidence={"captured": 1, "sources": {CONTROL: 1}},
        )
        defaults.update(kwargs)
        return pathprobe.evaluate_path(**defaults)

    def test_datagrams_from_the_control_address_are_direct(self):
        verdict = self.verdict(udp_evidence={"captured": 5, "sources": {CONTROL: 5}})
        self.assertEqual((verdict.verdict, verdict.attribution), ("arrived", "direct"))
        self.assertEqual(verdict.datagrams_received, 5)
        self.assertTrue(verdict.is_direct)
        self.assertEqual(verdict.case_reason, "")

    def test_datagrams_from_another_address_only_are_relayed(self):
        verdict = self.verdict(udp_evidence={"captured": 3, "sources": {OTHER: 3}})
        self.assertEqual((verdict.verdict, verdict.attribution), ("arrived", "relayed"))
        self.assertEqual(verdict.observed_sources, {OTHER: 3})
        self.assertEqual(verdict.datagrams_received, 3)
        self.assertEqual(verdict.case_reason, "udp_path_relayed")

    def test_a_foreign_datagram_beside_ours_keeps_the_path_direct(self):
        verdict = self.verdict(
            udp_evidence={"captured": 7, "sources": {CONTROL: 5, OTHER: 2}},
        )
        self.assertEqual(verdict.attribution, "direct")
        self.assertEqual(verdict.datagrams_received, 5)
        self.assertEqual(verdict.observed_sources, {CONTROL: 5, OTHER: 2},
                         "the foreign source is recorded beside the verdict")

    def test_a_target_that_reports_no_control_address_is_undetermined(self):
        verdict = self.verdict(
            expected_source=None,
            udp_evidence={"captured": 3, "sources": {OTHER: 3}},
        )
        self.assertEqual((verdict.verdict, verdict.attribution), ("arrived", "undetermined"))
        self.assertEqual(verdict.case_reason, "udp_path_undetermined")

    def test_no_datagrams_with_our_control_is_blocked(self):
        verdict = self.verdict()
        self.assertEqual(verdict.verdict, "blocked")
        self.assertIsNone(verdict.attribution)
        self.assertEqual(verdict.control_packets, 1)
        self.assertEqual(verdict.case_reason, "udp_path_blocked")

    def test_a_foreign_syn_without_our_control_is_unknown(self):
        verdict = self.verdict(tcp_evidence={"captured": 1, "sources": {"198.51.100.9": 1}})
        self.assertEqual(verdict.verdict, "unknown")
        self.assertEqual(verdict.unknown_reason, "control_not_from_control_address")
        self.assertEqual(verdict.case_reason, "udp_path_unknown")

    def test_a_missing_udp_summary_is_unknown_not_blocked(self):
        verdict = self.verdict(udp_evidence=None)
        self.assertEqual(verdict.verdict, "unknown")
        self.assertEqual(verdict.unknown_reason, "capture_missing")

    def test_a_missing_tcp_summary_makes_the_window_half_read(self):
        arrived = {"captured": 5, "sources": {CONTROL: 5}}
        verdict = self.verdict(udp_evidence=arrived, tcp_evidence=None)
        self.assertEqual(verdict.verdict, "unknown")
        self.assertEqual(verdict.unknown_reason, "capture_missing",
                         "an arrival alone cannot be trusted without the control")

    def test_a_valid_tcp_summary_with_zero_packets_still_reads_direct(self):
        # A capture that completed and counted nothing is a measurement, not an
        # absence, so the table still decides from the datagrams that arrived.
        verdict = self.verdict(
            udp_evidence={"captured": 5, "sources": {CONTROL: 5}},
            tcp_evidence={"captured": 0, "sources": {}},
        )
        self.assertEqual((verdict.verdict, verdict.attribution), ("arrived", "direct"))

    def test_a_failed_send_is_unknown_and_says_so(self):
        verdict = self.verdict(datagrams_sent=0, send_error="OSError: network unreachable")
        self.assertEqual(verdict.verdict, "unknown")
        self.assertEqual(verdict.unknown_reason, "send_failed")

    def test_the_verdict_is_immutable(self):
        verdict = self.verdict()
        with self.assertRaises(Exception):
            verdict.verdict = "arrived"


class TestTheProbeDrivesBothCaptures(unittest.TestCase):
    """Two captures on one port, both stopped, and the counts recorded."""

    def probe(self, ssh, **kwargs):
        kwargs.setdefault("settle_seconds", 0)
        with mock.patch.object(pathprobe, "send_quic_datagrams", return_value=(5, "")), \
             mock.patch.object(pathprobe, "attempt_tcp_control", return_value=""):
            return pathprobe.probe_udp_path(ssh, 443, **kwargs)

    def test_both_captures_start_on_the_same_port_and_both_are_stopped(self):
        ssh = FakeProbeSSH("203.0.113.10")
        self.probe(ssh)
        ports = [
            command.split("dst port ", 1)[1].split()[0].strip("'\"")
            for command in ssh.start_commands
        ]
        self.assertEqual(ports, ["443", "443"], "one UDP and one TCP capture, same port")
        self.assertEqual(len(ssh.stop_commands), 2, "both captures are stopped")

    def test_the_record_carries_sent_and_received(self):
        ssh = FakeProbeSSH(
            "203.0.113.10",
            udp_summary=source_lines(**{CONTROL: 5}),
            tcp_summary=source_lines(**{CONTROL: 1}),
        )
        verdict = self.probe(ssh, role="panel")
        self.assertEqual(verdict.datagrams_sent, 5)
        self.assertEqual(verdict.datagrams_received, 5)
        self.assertEqual(verdict.role, "panel")
        self.assertEqual(verdict.host, "203.0.113.10")

    def test_a_failed_send_is_unknown_and_the_captures_are_still_stopped(self):
        ssh = FakeProbeSSH("203.0.113.10")
        with mock.patch.object(pathprobe, "send_quic_datagrams",
                               return_value=(0, "OSError: network unreachable")), \
             mock.patch.object(pathprobe, "attempt_tcp_control", return_value=""):
            verdict = pathprobe.probe_udp_path(ssh, 443, settle_seconds=0)
        self.assertEqual(verdict.verdict, "unknown")
        self.assertEqual(verdict.unknown_reason, "send_failed")
        self.assertEqual(len(ssh.stop_commands), 2)

    def test_a_failed_start_leaves_no_capture_behind(self):
        ssh = FakeProbeSSH("203.0.113.10")
        with mock.patch.object(pathprobe, "start_ingress_capture", return_value=None):
            verdict = pathprobe.probe_udp_path(ssh, 443, settle_seconds=0)
        self.assertEqual(verdict.verdict, "unknown")
        self.assertEqual(verdict.unknown_reason, "capture_missing",
                         "a capture that never started is not a blocked path")


class TestTheVerdictIsKeyedByHostAndPort(unittest.TestCase):
    def test_two_ports_give_two_independent_records(self):
        ssh = FakeProbeSSH("203.0.113.10", udp_summary=source_lines(**{CONTROL: 5}))
        with mock.patch.object(pathprobe, "send_quic_datagrams", return_value=(5, "")), \
             mock.patch.object(pathprobe, "attempt_tcp_control", return_value=""):
            verdicts = pathprobe.probe_udp_paths(
                [("panel", ssh)], [443, 8443], settle_seconds=0,
            )
        self.assertEqual(sorted(verdicts), ["203.0.113.10:443", "203.0.113.10:8443"])
        self.assertEqual(verdicts["203.0.113.10:443"]["port"], 443)
        self.assertEqual(verdicts["203.0.113.10:8443"]["port"], 8443)
        self.assertEqual(pathprobe.lookup_path(verdicts, "203.0.113.10", 8443)["port"], 8443)
        self.assertIsNone(pathprobe.lookup_path(verdicts, "203.0.113.10", 9999))

    def test_a_case_without_a_measurement_reads_unknown(self):
        record = pathprobe.verdict_for_case({}, "203.0.113.10", 443)
        self.assertEqual(record["verdict"], "unknown")
        self.assertEqual(record["unknown_reason"], "capture_missing")


class TestTwoTargetsAreMeasuredIndependently(unittest.TestCase):
    """Panel and Node may report different control addresses; each keeps its own verdict."""

    def test_a_relayed_node_names_the_address_it_saw(self):
        panel = FakeProbeSSH(
            "203.0.113.10", control_address=CONTROL, udp_summary=source_lines(**{CONTROL: 5}),
        )
        node = FakeProbeSSH(
            "203.0.113.11", control_address="198.51.100.7",
            udp_summary=source_lines(**{OTHER: 3}),
        )
        with mock.patch.object(pathprobe, "send_quic_datagrams", return_value=(5, "")), \
             mock.patch.object(pathprobe, "attempt_tcp_control", return_value=""):
            verdicts = pathprobe.probe_udp_paths(
                [("panel", panel), ("node", node)], [443], settle_seconds=0,
            )
        self.assertEqual(verdicts["203.0.113.10:443"]["attribution"], "direct")
        self.assertEqual(verdicts["203.0.113.11:443"]["attribution"], "relayed")
        self.assertEqual(verdicts["203.0.113.11:443"]["observed_sources"], {OTHER: 3})

        panel_source, node_source, error = resolve_attribution_sources(panel, node)
        self.assertEqual(panel_source, CONTROL)
        self.assertEqual(node_source, "198.51.100.7",
                         "each host keeps the address it reports")
        self.assertEqual(error, "")


class TestTwoMeasurementsAreComparedByVerdict(unittest.TestCase):
    """What a case reads is the verdict, so counters alone are not a changed path."""

    def record(self, state, received=5, port=443):
        if state == "direct":
            base = {"verdict": "arrived", "attribution": "direct", "datagrams_received": received}
        elif state == "relayed":
            base = {"verdict": "arrived", "attribution": "relayed",
                    "observed_sources": {OTHER: received}}
        else:
            base = {"verdict": "blocked", "control_packets": 1}
        return dict(base, port=port)

    def test_fewer_datagrams_with_the_same_verdict_are_not_a_changed_path(self):
        before = {"203.0.113.10:443": self.record("direct", received=5)}
        after = {"203.0.113.10:443": self.record("direct", received=4)}
        comparison = pathprobe.compare_path_measurements(before, after)
        self.assertFalse(comparison["path_changed_since_preflight"])
        self.assertEqual(comparison["path_changed_targets"], [])

    def test_a_changed_verdict_is_a_changed_path(self):
        before = {"203.0.113.10:443": self.record("direct")}
        after = {"203.0.113.10:443": self.record("relayed")}
        comparison = pathprobe.compare_path_measurements(before, after)
        self.assertTrue(comparison["path_changed_since_preflight"])
        self.assertEqual(comparison["path_changed_targets"], ["203.0.113.10:443"])

    def test_a_target_that_disappeared_is_reported_separately(self):
        before = {
            "203.0.113.10:443": self.record("direct"),
            "203.0.113.11:443": self.record("direct"),
        }
        after = {"203.0.113.10:443": self.record("direct")}
        comparison = pathprobe.compare_path_measurements(before, after)
        self.assertFalse(
            comparison["path_changed_since_preflight"],
            "a set that is not the same cannot be compared verdict by verdict",
        )
        self.assertEqual(comparison["path_targets_lost"], ["203.0.113.11:443"])
        self.assertEqual(comparison["path_targets_added"], [])


if __name__ == "__main__":
    unittest.main()
