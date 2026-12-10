#!/usr/bin/env python3
"""Suite nonroot: a Hysteria2 case on a path that is not ours is unmeasured, not red.

``openspec/changes/live-vps-unmeasured-hysteria2/specs/live-vps-e2e/spec.md``
promises that a UDP case is `INCOMPLETE` with its own reason on a `blocked`,
`relayed`, `undetermined` or `unknown` path, that a `blocked` case never starts
its client, that a case whose packets reached the other host is `FAIL` on any
path, and that a non-`PASS` case carries what each capture produced. The table is
read as values here, and the pre-gate is driven through the product's own
``run_xray_endpoint_test`` and ``run_mihomo_traffic_suite`` with the client and
the captures replaced, so a rule that only one client honours shows up.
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


def evidence(target=5, offload=0, other=None, other_side=None):
    return {
        "target_packets": target,
        "offload_packets": offload,
        "target_ingress_ok": target > 0,
        "offload_ok": offload == 0,
        "target_other_sources": other or {},
        "observed_other_sources": {**(other or {}), **(other_side or {})},
    }


#: What ``finish_pair_ingress`` returns when the target never reported the
#: control address: both sides answered, neither count can be attributed.
UNATTRIBUTED = {
    "target_packets": None,
    "offload_packets": None,
    "target_ingress_ok": None,
    "offload_ok": None,
    "observed_other_sources": {},
    "target_other_sources": {},
    "panel_evidence": {"status": "ok", "captured": 4, "sources": {"198.51.100.7": 4},
                       "packets_from_control": None},
    "node_evidence": {"status": "ok", "captured": 0, "sources": {},
                      "packets_from_control": None},
    "evidence_method": "tcpdump inbound UDP by destination port, attributed to the "
                       "control IPv4 the target reports",
}

OK_CURL = SimpleNamespace(returncode=0, stdout="198.51.100.9\n", stderr="")

NODE_HOST = "203.0.113.11"

MIHOMO_SUBSCRIPTION = (
    "proxies:\n"
    "  - name: hy2\n"
    "    type: hysteria2\n"
    f"    server: {NODE_HOST}\n"
    "    port: 443\n"
    "proxy-groups:\n"
    "  - name: GLOBAL\n"
    "    type: select\n"
    "    proxies:\n"
    "      - hy2\n"
)


def mihomo_config():
    return SimpleNamespace(
        test_mihomo_traffic=True,
        panel_ip="203.0.113.10", node_ip=NODE_HOST,
        panel_domain=None, panel_reality_domain=None, panel_vision_domain=None,
        panel_ipv6=None, node_domain=None, node_reality_domain=None,
        node_vision_domain=None, node_ipv6=None,
        expected_node_egress_ip="198.51.100.9", expected_panel_egress_ip="198.51.100.10",
    )


class BothClients:
    """Drives both clients through their own entry points with the client replaced."""

    def fake_process(self):
        return SimpleNamespace(
            poll=lambda: None, terminate=lambda: None,
            wait=lambda timeout=None: 0, kill=lambda: None,
        )

    def xray(self, outbound, *, panel_source, node_source, path_verdicts,
             evidence_record, curl, captures=("m", "w")):
        with mock.patch.object(traffic.subprocess, "Popen", return_value=self.fake_process()), \
             mock.patch.object(traffic.socket, "create_connection", return_value=mock.MagicMock()), \
             mock.patch.object(traffic, "capture_pair_ingress", return_value=captures), \
             mock.patch.object(traffic, "finish_pair_ingress", return_value=evidence_record), \
             mock.patch.object(traffic.subprocess, "run", return_value=curl) as request:
            result = traffic.run_xray_endpoint_test(
                outbound=outbound,
                ca_bundle_path=Path("/dev/null"),
                expected_egress_ip="198.51.100.9",
                panel_ssh=mock.MagicMock(),
                node_ssh=mock.MagicMock(),
                is_node_endpoint=True,
                panel_source=panel_source,
                node_source=node_source,
                target_host=NODE_HOST,
                path_verdicts=path_verdicts,
            )
        return result, request.call_count

    def mihomo(self, subscription, *, panel_source, node_source, path_verdicts,
               evidence_record, curl, captures=("m", "w")):
        with mock.patch.object(traffic, "find_free_port", side_effect=[1111, 2222]), \
             mock.patch.object(traffic.subprocess, "Popen", return_value=self.fake_process()), \
             mock.patch.object(traffic.socket, "create_connection", return_value=mock.MagicMock()), \
             mock.patch.object(traffic.urllib.request, "urlopen", return_value=mock.MagicMock()), \
             mock.patch.object(traffic, "capture_pair_ingress", return_value=captures), \
             mock.patch.object(traffic, "finish_pair_ingress", return_value=evidence_record), \
             mock.patch.object(traffic.subprocess, "run", return_value=curl) as request:
            result = traffic.run_mihomo_traffic_suite(
                subscription_yaml_str=subscription,
                ca_bundle_path=Path("/dev/null"),
                config=mihomo_config(),
                panel_ssh=mock.MagicMock(),
                node_ssh=mock.MagicMock(),
                panel_source=panel_source,
                node_source=node_source,
                path_verdicts=path_verdicts,
            )
        return result, request.call_count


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

    def test_tcp_with_a_completed_capture_and_no_matching_target_packets(self):
        verdict = self.classify(True, None, transport="tcp", target=0)
        self.assertEqual(verdict.status, "INCOMPLETE")
        self.assertEqual(verdict.unmeasured_reason, "target_ingress_unobserved")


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
                panel_source="192.0.2.71",
            node_source="192.0.2.71",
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
                panel_source="192.0.2.71",
            node_source="192.0.2.71",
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
            panel_source="192.0.2.71", node_source="192.0.2.71", protocol="udp",
        )
        self.assertIsNotNone(evidence_record, "one side answered, so the case has evidence")
        self.assertEqual(evidence_record["panel_evidence"]["captured"], 15)
        self.assertEqual(evidence_record["panel_evidence"]["packets_from_control"], 15)
        self.assertEqual(evidence_record["node_evidence"]["status"], "missing")
        self.assertEqual(evidence_record["target_packets"], 15)
        self.assertIsNone(evidence_record["offload_packets"])

    def test_no_side_answering_is_the_only_missing_evidence(self):
        panel = mock.MagicMock()
        node = mock.MagicMock()
        for ssh in (panel, node):
            ssh.run.return_value = SimpleNamespace(ok=False, returncode=1, stderr="died", stdout="")
        self.assertIsNone(traffic.finish_pair_ingress(
            panel, node, self.captures(), is_node_endpoint=True,
            panel_source="192.0.2.71", node_source="192.0.2.71", protocol="udp",
        ))


class TestAMissingSideIsNotAZero(unittest.TestCase):
    """A capture that produced no summary is unmeasured, never "nothing arrived"."""

    def captures(self):
        return ({"log_path": "/m.log", "pid_path": "/m.pid"},
                {"log_path": "/w.log", "pid_path": "/w.pid"})

    def pair(self, *, panel_answered, node_answered, is_node_endpoint):
        answered = SimpleNamespace(
            ok=True, returncode=0, stderr="",
            stdout="SUMMARY 15 packets captured\nSOURCE 192.0.2.71 15\n",
        )
        died = SimpleNamespace(ok=False, returncode=1, stderr="tcpdump died", stdout="")
        panel, node = mock.MagicMock(), mock.MagicMock()
        panel.run.return_value = answered if panel_answered else died
        node.run.return_value = answered if node_answered else died
        return traffic.finish_pair_ingress(
            panel, node, self.captures(), is_node_endpoint,
            panel_source="192.0.2.71", node_source="192.0.2.71", protocol="tcp",
        )

    def test_the_missing_side_is_unknown_and_never_passes(self):
        for is_node_endpoint in (False, True):
            for transport in ("tcp", "udp"):
                with self.subTest(endpoint="node" if is_node_endpoint else "panel",
                                  transport=transport):
                    record = self.pair(
                        panel_answered=not is_node_endpoint,
                        node_answered=is_node_endpoint,
                        is_node_endpoint=is_node_endpoint,
                    )
                    self.assertIsNone(
                        record["offload_packets"],
                        "the host that was never measured has no packet count",
                    )
                    self.assertIsNone(record["offload_ok"])
                    verdict = traffic.classify_case_status(
                        True, record, transport=transport, path_verdict=DIRECT,
                    )
                    self.assertEqual(verdict.status, "INCOMPLETE")
                    self.assertEqual(verdict.unmeasured_reason, "capture_missing")

    def test_offload_packets_with_a_missing_target_still_fail(self):
        # Panel is the target here; Node answered with our packets and Panel died.
        record = self.pair(panel_answered=False, node_answered=True, is_node_endpoint=False)
        self.assertEqual(record["offload_packets"], 15)
        self.assertIsNone(record["target_packets"])
        for transport in ("tcp", "udp"):
            with self.subTest(transport=transport):
                verdict = traffic.classify_case_status(
                    True, record, transport=transport, path_verdict=DIRECT,
                )
                self.assertEqual(verdict.status, "FAIL")

    def test_an_unattributable_pair_passes_nothing(self):
        for transport in ("tcp", "udp"):
            with self.subTest(transport=transport):
                verdict = traffic.classify_case_status(
                    True, UNATTRIBUTED, transport=transport, path_verdict=DIRECT,
                )
                self.assertEqual(verdict.status, "INCOMPLETE")


class TestTheCaseCaptureDecidesBeforeEgress(unittest.TestCase):
    """D3: the case's own packets decide, so a timeout is not automatically red."""

    def test_a_timeout_with_an_empty_target_is_relayed(self):
        verdict = traffic.classify_case_status(
            None, evidence(target=0, other={"144.31.182.17": 3}),
            transport="udp", path_verdict=DIRECT,
        )
        self.assertEqual(verdict.status, "INCOMPLETE")
        self.assertEqual(verdict.unmeasured_reason, "udp_path_relayed")

    def test_a_timeout_with_an_empty_target_and_no_foreign_source_is_unknown(self):
        verdict = traffic.classify_case_status(
            None, evidence(target=0), transport="udp", path_verdict=DIRECT,
        )
        self.assertEqual((verdict.status, verdict.unmeasured_reason),
                         ("INCOMPLETE", "udp_path_unknown"))

    def test_a_timeout_with_confirmed_target_ingress_is_a_failure(self):
        verdict = traffic.classify_case_status(
            None, evidence(target=5), transport="udp", path_verdict=DIRECT,
        )
        self.assertEqual(verdict.status, "FAIL")


class TestTheRequestRunsWithoutAttribution(BothClients, unittest.TestCase):
    """An unattributable path still runs the case, keeps its reason and never passes."""

    def test_xray_runs_exactly_one_request_and_keeps_the_reason(self):
        outbound = {"protocol": "hysteria", "tag": "HY2", "settings": {"port": 443}}
        result, requests = self.xray(
            outbound,
            panel_source=None,
            node_source=None,
            path_verdicts={f"{NODE_HOST}:443": UNDETERMINED},
            evidence_record=UNATTRIBUTED,
            curl=OK_CURL,
        )
        self.assertEqual(requests, 1, "the request is not skipped for a missing attribution")
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertEqual(result["unmeasured_reason"], "udp_path_undetermined")
        self.assertEqual(result["path_verdict"]["attribution"], "undetermined")
        self.assertEqual(result["panel_evidence"]["status"], "ok",
                         "both sides' summaries are kept")
        self.assertIn("cannot be attributed", result["attribution_error"])

    def test_mihomo_runs_exactly_one_request_and_keeps_the_reason(self):
        result, requests = self.mihomo(
            MIHOMO_SUBSCRIPTION,
            panel_source=None,
            node_source=None,
            path_verdicts={f"{NODE_HOST}:443": UNDETERMINED},
            evidence_record=UNATTRIBUTED,
            curl=OK_CURL,
        )
        self.assertEqual(requests, 1)
        case = result["results"][0]
        self.assertEqual(case["status"], "INCOMPLETE")
        self.assertEqual(case["unmeasured_reason"], "udp_path_undetermined")
        self.assertEqual(case["path_verdict"]["attribution"], "undetermined")
        self.assertIn("cannot be attributed", case["attribution_error"])
        self.assertNotEqual(result["status"], "PASS")


class TestAFailedTcpRequestKeepsItsError(BothClients, unittest.TestCase):
    """The UDP gate does not change what a failed TCP request reports."""

    CURL = SimpleNamespace(
        returncode=35, stdout="", stderr="Recv failure: Connection reset by peer",
    )

    def test_xray_tcp_with_dead_captures_stays_a_failure(self):
        outbound = {"protocol": "vless", "tag": "TCP",
                    "settings": {"vnext": [{"address": NODE_HOST, "port": 443}]}}
        result, requests = self.xray(
            outbound,
            panel_source="192.0.2.71",
            node_source="192.0.2.71",
            path_verdicts={},
            evidence_record=None,
            curl=self.CURL,
        )
        self.assertEqual(requests, 1)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("Connection reset by peer", result["error"])
        self.assertIn("tcpdump", result["capture_error"])

    def test_mihomo_tcp_with_dead_captures_stays_a_failure(self):
        subscription = MIHOMO_SUBSCRIPTION.replace("hysteria2", "trojan")
        result, requests = self.mihomo(
            subscription,
            panel_source="192.0.2.71",
            node_source="192.0.2.71",
            path_verdicts={},
            evidence_record=None,
            curl=self.CURL,
        )
        self.assertEqual(requests, 1)
        case = result["results"][0]
        self.assertEqual(case["status"], "FAIL")
        self.assertIn("Connection reset by peer", case["error"])
        self.assertEqual(result["status"], "FAIL")


class TestAttributionIsPerSide(unittest.TestCase):
    """A silent target must not erase what the neighbouring host counted."""

    def captures(self):
        return ({"log_path": "/m.log", "pid_path": "/m.pid"},
                {"log_path": "/w.log", "pid_path": "/w.pid"})

    def record(self):
        panel, node = mock.MagicMock(), mock.MagicMock()
        panel.run.return_value = SimpleNamespace(
            ok=True, returncode=0, stderr="",
            stdout="SUMMARY 3 packets captured\nSOURCE 192.0.2.71 3\n",
        )
        # Node is the target and reports no address of ours at all.
        node.run.return_value = SimpleNamespace(
            ok=True, returncode=0, stderr="", stdout="SUMMARY 0 packets captured\n",
        )
        return traffic.finish_pair_ingress(
            panel, node, self.captures(), is_node_endpoint=True,
            panel_source="192.0.2.71", node_source=None, protocol="udp",
        )

    def test_the_neighbouring_hosts_packets_still_fail_the_case(self):
        record = self.record()
        self.assertEqual(record["offload_packets"], 3)
        self.assertIsNone(record["target_packets"], "the target side was never attributed")
        verdict = traffic.classify_case_status(
            True, record, transport="udp", path_verdict=UNDETERMINED,
        )
        self.assertEqual(
            verdict.status, "FAIL",
            "a leak is a leak even when the target reports no address",
        )

    def test_the_two_sides_keep_their_own_addresses(self):
        panel, node = mock.MagicMock(), mock.MagicMock()
        panel.run.return_value = SimpleNamespace(
            ok=True, returncode=0, stderr="",
            stdout="SUMMARY 3 packets captured\nSOURCE 192.0.2.71 3\n",
        )
        node.run.return_value = SimpleNamespace(
            ok=True, returncode=0, stderr="",
            stdout="SUMMARY 5 packets captured\nSOURCE 198.51.100.7 5\n",
        )
        record = traffic.finish_pair_ingress(
            panel, node, self.captures(), is_node_endpoint=True,
            panel_source="192.0.2.71", node_source="198.51.100.7", protocol="udp",
        )
        self.assertEqual(record["node_evidence"]["expected_source"], "198.51.100.7")
        self.assertEqual(record["panel_evidence"]["expected_source"], "192.0.2.71")
        self.assertEqual(record["target_packets"], 5)
        self.assertEqual(record["offload_packets"], 3)


class TestOnlyTheTargetDecidesRelayed(unittest.TestCase):
    """Background traffic on the neighbouring host says nothing about this path."""

    def test_foreign_packets_on_the_neighbouring_host_are_not_relayed(self):
        verdict = traffic.classify_case_status(
            True, evidence(target=0, other_side={"144.31.182.17": 3}),
            transport="udp", path_verdict=DIRECT,
        )
        self.assertEqual(verdict.status, "INCOMPLETE")
        self.assertEqual(verdict.unmeasured_reason, "udp_path_unknown")

    def test_foreign_packets_on_the_target_are_relayed(self):
        verdict = traffic.classify_case_status(
            True, evidence(target=0, other={"144.31.182.17": 3}),
            transport="udp", path_verdict=DIRECT,
        )
        self.assertEqual(verdict.unmeasured_reason, "udp_path_relayed")


class TestTcpWithoutAttributionIsNotAVerdict(BothClients, unittest.TestCase):
    """A TCP request that cannot be attributed is unmeasured, not red."""

    def test_xray_tcp_does_not_run_without_the_target_address(self):
        outbound = {"protocol": "vless", "tag": "TCP",
                    "settings": {"vnext": [{"address": NODE_HOST, "port": 443}]}}
        result, requests = self.xray(
            outbound, panel_source=None, node_source=None,
            path_verdicts={}, evidence_record=evidence(), curl=OK_CURL,
        )
        self.assertEqual(requests, 0, "no verdict without the address the target reports")
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertIn("cannot be attributed", result["error"])

    def test_mihomo_tcp_does_not_run_without_the_target_address(self):
        subscription = MIHOMO_SUBSCRIPTION.replace("hysteria2", "trojan")
        result, requests = self.mihomo(
            subscription, panel_source=None, node_source=None,
            path_verdicts={}, evidence_record=evidence(), curl=OK_CURL,
        )
        self.assertEqual(requests, 0)
        case = result["results"][0]
        self.assertEqual(case["status"], "INCOMPLETE")
        self.assertIn("cannot be attributed", case["error"])


class TestACaptureThatNeverStartedKeepsThePath(BothClients, unittest.TestCase):
    """No request without its captures, but the measured path still explains it."""

    def test_xray_keeps_the_verdict_and_the_reason(self):
        outbound = {"protocol": "hysteria", "tag": "HY2", "settings": {"port": 443}}
        result, requests = self.xray(
            outbound, panel_source=None, node_source=None,
            path_verdicts={f"{NODE_HOST}:443": UNDETERMINED},
            evidence_record=evidence(), curl=OK_CURL, captures=None,
        )
        self.assertEqual(requests, 0, "the request is not sent without its captures")
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertEqual(result["unmeasured_reason"], "udp_path_undetermined")
        self.assertEqual(result["path_verdict"]["attribution"], "undetermined")

    def test_mihomo_keeps_the_verdict_and_the_reason(self):
        result, requests = self.mihomo(
            MIHOMO_SUBSCRIPTION, panel_source=None, node_source=None,
            path_verdicts={f"{NODE_HOST}:443": UNDETERMINED},
            evidence_record=evidence(), curl=OK_CURL, captures=None,
        )
        self.assertEqual(requests, 0)
        case = result["results"][0]
        self.assertEqual(case["status"], "INCOMPLETE")
        self.assertEqual(case["unmeasured_reason"], "udp_path_undetermined")
        self.assertEqual(case["path_verdict"]["attribution"], "undetermined")


class TestTcpNeedsBothAddresses(BothClients, unittest.TestCase):
    """A TCP verdict rests on both hosts, so one address is not enough."""

    def test_xray_tcp_waits_for_the_neighbouring_address(self):
        outbound = {"protocol": "vless", "tag": "TCP",
                    "settings": {"vnext": [{"address": NODE_HOST, "port": 443}]}}
        # Node is the target and reports us; Panel, the neighbour, does not.
        result, requests = self.xray(
            outbound, panel_source=None, node_source="192.0.2.71",
            path_verdicts={}, evidence_record=evidence(), curl=OK_CURL,
        )
        self.assertEqual(
            requests, 0,
            "a timeout on an unattributable path would blame the product",
        )
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertIn("Panel did not report", result["error"])
        self.assertEqual(result["unmeasured_reason"], "attribution_missing")

    def test_mihomo_tcp_waits_for_the_neighbouring_address(self):
        subscription = MIHOMO_SUBSCRIPTION.replace("hysteria2", "trojan")
        result, requests = self.mihomo(
            subscription, panel_source=None, node_source="192.0.2.71",
            path_verdicts={}, evidence_record=evidence(), curl=OK_CURL,
        )
        self.assertEqual(requests, 0)
        case = result["results"][0]
        self.assertEqual(case["status"], "INCOMPLETE")
        self.assertIn("Panel did not report", case["error"])
        self.assertEqual(case["unmeasured_reason"], "attribution_missing")

    def test_a_tcp_failure_with_both_addresses_is_still_a_failure(self):
        # The gate must not swallow a real failure: both addresses known, both
        # summaries lost, the client's error stands.
        curl = SimpleNamespace(returncode=35, stdout="", stderr="Connection reset")
        outbound = {"protocol": "vless", "tag": "TCP",
                    "settings": {"vnext": [{"address": NODE_HOST, "port": 443}]}}
        result, requests = self.xray(
            outbound, panel_source="192.0.2.71", node_source="192.0.2.71",
            path_verdicts={}, evidence_record=None, curl=curl,
        )
        self.assertEqual(requests, 1)
        self.assertEqual(result["status"], "FAIL")
        self.assertIn("Connection reset", result["error"])


class TestAMissingAddressIsNotAMissingSummary(unittest.TestCase):
    """Two different gaps, two different reasons: the capture itself worked."""

    def captures(self):
        return ({"log_path": "/m.log", "pid_path": "/m.pid"},
                {"log_path": "/w.log", "pid_path": "/w.pid"})

    def pair(self, *, panel_answered, node_answered, panel_source, node_source):
        answered = SimpleNamespace(
            ok=True, returncode=0, stderr="",
            stdout="SUMMARY 4 packets captured\nSOURCE 192.0.2.71 4\n",
        )
        died = SimpleNamespace(ok=False, returncode=1, stderr="tcpdump died", stdout="")
        panel, node = mock.MagicMock(), mock.MagicMock()
        panel.run.return_value = answered if panel_answered else died
        node.run.return_value = answered if node_answered else died
        return traffic.finish_pair_ingress(
            panel, node, self.captures(), is_node_endpoint=True,
            panel_source=panel_source, node_source=node_source, protocol="udp",
        )

    def test_both_summaries_without_the_neighbouring_address_say_attribution(self):
        record = self.pair(
            panel_answered=True, node_answered=True,
            panel_source=None, node_source="192.0.2.71",
        )
        self.assertEqual(record["panel_evidence"]["status"], "ok")
        self.assertEqual(record["offload_unmeasured_reason"], "attribution_missing")
        verdict = traffic.classify_case_status(
            True, record, transport="udp", path_verdict=DIRECT,
        )
        self.assertEqual(verdict.status, "INCOMPLETE")
        self.assertEqual(
            verdict.unmeasured_reason, "attribution_missing",
            "the summary arrived, so capture_missing would send the wrong repair",
        )

    def test_a_side_that_never_answered_still_says_capture(self):
        record = self.pair(
            panel_answered=False, node_answered=True,
            panel_source="192.0.2.71", node_source="192.0.2.71",
        )
        verdict = traffic.classify_case_status(
            True, record, transport="udp", path_verdict=DIRECT,
        )
        self.assertEqual(verdict.unmeasured_reason, "capture_missing")


if __name__ == "__main__":
    unittest.main()
