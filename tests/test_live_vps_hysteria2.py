#!/usr/bin/env python3
"""Suite nonroot: a Hysteria2 case on a path that is not ours is unmeasured, not red.

``openspec/changes/live-vps-unmeasured-hysteria2/specs/live-vps-e2e/spec.md``
promises that a UDP case is `INCOMPLETE` with its own reason on a `blocked`,
`relayed`, `undetermined` or `unknown` path, that a `blocked` case never starts
its client, that a case whose packets reached the other host is `FAIL` on any
path, and that a non-`PASS` case carries what each capture produced. The table is
read as values here, and the pre-gate is driven through the product's own
``run_xray_endpoint_test`` with the client and the captures replaced.
"""
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.live_vps import traffic  # noqa: E402

DIRECT = {"verdict": "arrived", "attribution": "direct"}
RELAYED = {"verdict": "arrived", "attribution": "relayed"}
UNDETERMINED = {"verdict": "arrived", "attribution": "undetermined"}
UNKNOWN = {"verdict": "unknown", "unknown_reason": "capture_missing"}
BLOCKED = {"verdict": "blocked", "control_packets": 1}


def evidence(target=5, offload=0, other=None):
    return {
        "target_packets": target,
        "offload_packets": offload,
        "target_ingress_ok": target > 0,
        "offload_ok": offload == 0,
        "observed_other_sources": other or {},
    }


class TestTheTransportIsReadOnce(unittest.TestCase):
    """Both subscription shapes, and a port that is not 443."""

    def test_an_xray_hysteria_outbound_is_udp_at_its_own_port(self):
        outbound = {"protocol": "hysteria", "settings": {"port": 8443}}
        self.assertEqual(traffic.case_transport(outbound), ("udp", 8443))

    def test_an_xray_vnext_outbound_is_tcp(self):
        outbound = {"protocol": "vless", "settings": {"vnext": [{"port": 443}]}}
        self.assertEqual(traffic.case_transport(outbound), ("tcp", 443))

    def test_both_mihomo_spellings_are_udp(self):
        for spelling in ("hysteria2", "hysteria"):
            with self.subTest(spelling=spelling):
                self.assertEqual(
                    traffic.case_transport({"type": spelling, "port": 443}), ("udp", 443),
                )

    def test_a_mihomo_tcp_proxy_is_tcp(self):
        self.assertEqual(
            traffic.case_transport({"type": "trojan", "port": 443}), ("tcp", 443),
        )

    def test_an_unreadable_port_is_zero_and_keeps_the_transport(self):
        self.assertEqual(traffic.case_transport({"type": "hysteria2", "port": "x"}), ("udp", 0))


class TestThePathVerdictIsMandatory(unittest.TestCase):
    def test_a_call_without_the_verdict_raises(self):
        with self.assertRaises(TypeError):
            traffic.classify_case_status(True, evidence())

    def test_a_relayed_path_never_passes(self):
        verdict = traffic.classify_case_status(
            True, evidence(), transport="udp", path_verdict=RELAYED,
        )
        self.assertEqual(verdict.status, "INCOMPLETE")
        self.assertEqual(verdict.unmeasured_reason, "udp_path_relayed")


class TestClassificationByPathAndEvidence(unittest.TestCase):
    def classify(self, egress, path, transport="udp", **kwargs):
        return traffic.classify_case_status(
            egress, evidence(**kwargs), transport=transport, path_verdict=path,
        )

    def test_a_direct_path_that_succeeds_passes(self):
        self.assertEqual(self.classify(True, DIRECT).status, "PASS")

    def test_a_direct_path_that_fails_is_a_failure(self):
        self.assertEqual(self.classify(None, DIRECT).status, "FAIL")

    def test_relayed_is_incomplete_whether_the_request_succeeded_or_failed(self):
        for egress in (True, None):
            with self.subTest(egress=egress):
                verdict = self.classify(egress, RELAYED)
                self.assertEqual(verdict.status, "INCOMPLETE")
                self.assertEqual(verdict.unmeasured_reason, "udp_path_relayed")

    def test_undetermined_has_its_own_reason(self):
        verdict = self.classify(True, UNDETERMINED)
        self.assertEqual(verdict.status, "INCOMPLETE")
        self.assertEqual(verdict.unmeasured_reason, "udp_path_undetermined")

    def test_unknown_has_its_own_reason(self):
        verdict = self.classify(None, UNKNOWN)
        self.assertEqual(verdict.status, "INCOMPLETE")
        self.assertEqual(verdict.unmeasured_reason, "udp_path_unknown")

    def test_a_missing_measurement_is_unknown_not_direct(self):
        verdict = self.classify(True, None)
        self.assertEqual(verdict.status, "INCOMPLETE")
        self.assertEqual(verdict.unmeasured_reason, "udp_path_unknown")

    def test_an_empty_target_with_foreign_sources_is_relayed(self):
        verdict = self.classify(True, DIRECT, target=0, other={"144.31.182.17": 3})
        self.assertEqual(verdict.status, "INCOMPLETE")
        self.assertEqual(verdict.unmeasured_reason, "udp_path_relayed")

    def test_an_empty_target_without_foreign_sources_is_unknown(self):
        verdict = self.classify(True, DIRECT, target=0)
        self.assertEqual(verdict.status, "INCOMPLETE")
        self.assertEqual(verdict.unmeasured_reason, "udp_path_unknown")

    def test_offload_packets_fail_before_the_path_verdict(self):
        for path in (RELAYED, UNKNOWN, None):
            with self.subTest(path=path):
                self.assertEqual(self.classify(True, path, offload=3).status, "FAIL")

    def test_a_tcp_case_is_not_gated_by_the_udp_path(self):
        self.assertEqual(self.classify(True, None, transport="tcp").status, "PASS")


class TestTheBlockedCaseIsNotStarted(unittest.TestCase):
    def test_a_blocked_udp_case_returns_before_the_client_runs(self):
        outbound = {"protocol": "hysteria", "tag": "HY2", "settings": {"port": 443}}
        verdicts = {f"203.0.113.11:443": dict(BLOCKED, host="203.0.113.11", port=443)}
        with mock.patch.object(traffic.subprocess, "Popen", side_effect=AssertionError("client started")), \
             mock.patch.object(traffic.subprocess, "run", side_effect=AssertionError("request sent")):
            result = traffic.run_xray_endpoint_test(
                outbound=outbound,
                ca_bundle_path=Path("/dev/null"),
                expected_egress_ip="198.51.100.9",
                panel_ssh=mock.MagicMock(),
                node_ssh=mock.MagicMock(),
                is_node_endpoint=True,
                source_ip="192.0.2.71",
                target_host="203.0.113.11",
                path_verdicts=verdicts,
            )
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertEqual(result["unmeasured_reason"], "udp_path_blocked")
        self.assertEqual(result["tag"], "HY2", "the case stays in the matrix")

    def test_a_blocked_path_does_not_stop_a_tcp_case(self):
        outbound = {"protocol": "vless", "tag": "TCP", "settings": {"vnext": [{"port": 443}]}}
        verdicts = {f"203.0.113.11:443": dict(BLOCKED, host="203.0.113.11", port=443)}
        fake_proc = SimpleNamespace(
            poll=lambda: None, terminate=lambda: None,
            wait=lambda timeout=None: 0, kill=lambda: None,
        )
        # The TCP case proceeds past the pre-gate to the capture step, which is
        # where this stub stops it; a blocked UDP verdict is not consulted.
        with mock.patch.object(traffic.subprocess, "Popen", return_value=fake_proc), \
             mock.patch.object(traffic.socket, "create_connection", return_value=mock.MagicMock()), \
             mock.patch.object(traffic, "capture_pair_ingress", return_value=None):
            result = traffic.run_xray_endpoint_test(
                outbound=outbound,
                ca_bundle_path=Path("/dev/null"),
                expected_egress_ip="198.51.100.9",
                panel_ssh=mock.MagicMock(),
                node_ssh=mock.MagicMock(),
                is_node_endpoint=True,
                source_ip="192.0.2.71",
                target_host="203.0.113.11",
                path_verdicts=verdicts,
            )
        self.assertNotEqual(result.get("unmeasured_reason"), "udp_path_blocked")
        self.assertIn("tcpdump", result.get("error", ""))


class TestOffloadReachesTheAggregate(unittest.TestCase):
    def test_an_unmeasured_case_with_offload_packets_fails_the_suite(self):
        case = {
            "status": "INCOMPLETE", "offload_packets": 3,
            "target_packets": 0, "target_ingress_ok": False, "offload_ok": False,
        }
        status = traffic.evaluate_traffic_suite_status(
            test_traffic_verification=True,
            xray_results=[case],
            mihomo_results={"status": "INCOMPLETE", "results": []},
            expected_case_count=1,
        )
        self.assertEqual(status, "FAIL")


class TestEvidenceIsKeptPerSide(unittest.TestCase):
    def captures(self):
        return ({"log_path": "/m.log", "pid_path": "/m.pid"},
                {"log_path": "/w.log", "pid_path": "/w.pid"})

    def test_a_completed_side_keeps_its_counts_when_the_other_is_missing(self):
        panel = mock.MagicMock()
        node = mock.MagicMock()
        panel.run.return_value = SimpleNamespace(
            ok=True, returncode=0, stderr="",
            stdout="SUMMARY 15 packets captured\nSOURCE 192.0.2.71 15\n",
        )
        node.run.return_value = SimpleNamespace(ok=False, returncode=1, stderr="tcpdump died", stdout="")
        evidence_record = traffic.finish_pair_ingress(
            panel, node, self.captures(), is_node_endpoint=False,
            expected_source="192.0.2.71", protocol="udp",
        )
        self.assertIsNotNone(evidence_record, "one side answered, so the case has evidence")
        self.assertEqual(evidence_record["panel_evidence"]["captured"], 15)
        self.assertEqual(evidence_record["panel_evidence"]["packets_from_control"], 15)
        self.assertEqual(evidence_record["node_evidence"]["status"], "missing")
        self.assertEqual(evidence_record["target_packets"], 15)

    def test_no_side_answering_is_the_only_missing_evidence(self):
        panel = mock.MagicMock()
        node = mock.MagicMock()
        for ssh in (panel, node):
            ssh.run.return_value = SimpleNamespace(ok=False, returncode=1, stderr="died", stdout="")
        self.assertIsNone(traffic.finish_pair_ingress(
            panel, node, self.captures(), is_node_endpoint=True,
            expected_source="192.0.2.71", protocol="udp",
        ))


if __name__ == "__main__":
    unittest.main()
