#!/usr/bin/env python3
"""Unit tests for bounded egress IPv4 detection and Node result markers."""
import json
import os
from pathlib import Path
import ssl
import sys
import tempfile
import unittest

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from modules import egress  # noqa: E402
from modules.api_client import atomic_write_state, record_node_in_state  # noqa: E402
from modules.cascade_cli import load_state_strict  # noqa: E402

STAGING_CA = REPO_ROOT / "tools" / "certs" / "letsencrypt-staging" / "pretend-pear-x1.pem"


class TestEgressParsing(unittest.TestCase):
    def test_default_urls_are_https_and_override_accepts_commas_and_spaces(self):
        defaults = egress.parse_echo_urls("")
        self.assertEqual(list(defaults), list(egress.DEFAULT_IP_ECHO_URLS))
        urls = egress.parse_echo_urls(
            "https://echo.testbed.internal:18443/a, https://example.test/b"
        )
        self.assertEqual(
            urls,
            ["https://echo.testbed.internal:18443/a", "https://example.test/b"],
        )

    def test_non_https_entry_is_refused(self):
        with self.assertRaises(ValueError):
            egress.parse_echo_urls("http://example.test/ip")

    def test_echo_body_contract_accepts_json_trace_and_bare_ipv4(self):
        self.assertEqual(egress.parse_echo_body('{"ip":"198.51.100.10"}'), "198.51.100.10")
        self.assertEqual(egress.parse_echo_body('{"source_ip":"198.51.100.11","ok":true}'), "198.51.100.11")
        self.assertEqual(
            egress.parse_echo_body("fl=1\nip=198.51.100.12\nts=1\n"),
            "198.51.100.12",
        )
        self.assertEqual(egress.parse_echo_body("198.51.100.13\n"), "198.51.100.13")

    def test_loopback_and_unspecified_answers_are_rejected(self):
        self.assertIsNone(egress.parse_echo_body('{"ip":"127.0.0.1"}'))
        self.assertIsNone(egress.parse_echo_body("0.0.0.0"))
        self.assertIsNone(egress.parse_echo_body("not-an-address"))
        self.assertIsNone(egress.parse_echo_body(""))

    def test_ca_file_prefers_probe_variable_then_tls_variable(self):
        self.assertEqual(
            egress.resolve_ca_file({
                "GOWAVE_PROBE_CA_FILE": "/probe.pem",
                "GOWAVE_TLS_CA_FILE": "/tls.pem",
            }),
            "/probe.pem",
        )
        self.assertEqual(
            egress.resolve_ca_file({"GOWAVE_TLS_CA_FILE": "/tls.pem"}),
            "/tls.pem",
        )
        self.assertIsNone(egress.resolve_ca_file({}))

    def test_ca_file_is_added_to_system_roots(self):
        baseline = len(egress.build_ssl_context(None).get_ca_certs())
        with_ca = egress.build_ssl_context(str(STAGING_CA))
        self.assertGreater(len(with_ca.get_ca_certs()), baseline)

    def test_node_result_marker_round_trips_and_ignores_noise(self):
        marker = egress.format_node_result("198.51.100.20")
        self.assertTrue(marker.startswith(egress.NODE_RESULT_PREFIX))
        captured = "deployment complete\n" + marker + "\ntrailing line\n"
        self.assertEqual(egress.parse_node_result(captured), "198.51.100.20")
        self.assertIsNone(egress.parse_node_result("deployment complete\n"))
        self.assertIsNone(
            egress.parse_node_result('GOWAVE_NODE_RESULT {"egressIp":"127.0.0.1"}')
        )


class TestEgressMeasurement(unittest.TestCase):
    def test_measurement_records_observed_nat_address_not_registered_address(self):
        calls = []

        def fetcher(url, context):
            calls.append(url)
            return 200, json.dumps({"source_ip": "198.51.100.77"})

        observed = egress.measure_egress_ipv4(
            {"GOWAVE_IP_ECHO_URLS": "https://echo.testbed.internal:18443/"},
            fetcher=fetcher,
        )
        self.assertEqual(observed, "198.51.100.77")
        self.assertEqual(calls, ["https://echo.testbed.internal:18443/"])

    def test_first_failing_service_falls_through_and_first_working_is_kept(self):
        calls = []

        def fetcher(url, context):
            calls.append(url)
            if "first" in url:
                raise OSError("network unreachable")
            if "second" in url:
                return 200, '{"ip":"198.51.100.30"}'
            return 200, '{"ip":"198.51.100.31"}'

        observed = egress.measure_egress_ipv4(
            {"GOWAVE_IP_ECHO_URLS": "https://first.test https://second.test https://third.test"},
            fetcher=fetcher,
        )
        self.assertEqual(observed, "198.51.100.30")
        self.assertEqual(len(calls), 2)

    def test_network_failure_returns_none_without_raising(self):
        def fetcher(url, context):
            raise TimeoutError("timed out")

        observed = egress.measure_egress_ipv4(
            {"GOWAVE_IP_ECHO_URLS": "https://one.test https://two.test"},
            fetcher=fetcher,
        )
        self.assertIsNone(observed)

    def test_http_error_skips_service_and_keeps_looking(self):
        responses = iter([(503, "unavailable"), (200, "198.51.100.40")])

        def fetcher(url, context):
            return next(responses)

        observed = egress.measure_egress_ipv4(
            {"GOWAVE_IP_ECHO_URLS": "https://one.test https://two.test"},
            fetcher=fetcher,
        )
        self.assertEqual(observed, "198.51.100.40")

    def test_missing_ca_file_returns_none_without_raising(self):
        observed = egress.measure_egress_ipv4(
            {
                "GOWAVE_IP_ECHO_URLS": "https://one.test",
                "GOWAVE_TLS_CA_FILE": "/nonexistent/ca.pem",
            },
            fetcher=lambda url, context: (200, '{"ip":"198.51.100.50"}'),
        )
        self.assertIsNone(observed)


class TestEgressStateCompatibility(unittest.TestCase):
    def test_state_without_egress_fields_loads_and_writes_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            legacy = {
                "schemaVersion": 2,
                "installationMode": "all-in-one",
                "nodes": [{"name": "local-node", "address": "127.0.0.1", "uuid": "u-1"}],
            }
            path.write_text(json.dumps(legacy), encoding="utf-8")
            loaded = load_state_strict(path)
            self.assertNotIn("localEgressIp", loaded)
            self.assertNotIn("egressIp", loaded["nodes"][0])
            atomic_write_state(loaded, str(path))
            written = json.loads(path.read_text(encoding="utf-8"))
            self.assertNotIn("localEgressIp", written)
            self.assertNotIn("egressIp", written["nodes"][0])

    def test_state_with_egress_fields_survives_round_trip_and_node_retry(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "state.json"
            state = {
                "schemaVersion": 2,
                "localEgressIp": "198.51.100.60",
                "nodes": [
                    {"name": "local-node", "address": "127.0.0.1", "uuid": "u-1", "egressIp": "198.51.100.60"}
                ],
            }
            atomic_write_state(state, str(path))
            loaded = load_state_strict(path)
            self.assertEqual(loaded["localEgressIp"], "198.51.100.60")
            self.assertEqual(loaded["nodes"][0]["egressIp"], "198.51.100.60")
            record_node_in_state(
                loaded,
                {"name": "local-node", "address": "127.0.0.1", "uuid": "u-1", "country": "NL"},
                existing_index=0,
            )
            self.assertEqual(loaded["nodes"][0]["egressIp"], "198.51.100.60")
            self.assertEqual(loaded["nodes"][0]["country"], "NL")

    def test_remote_marker_is_recorded_only_after_deployment_phases(self):
        source = (REPO_ROOT / "gowave-auto.sh").read_text(encoding="utf-8")
        branch = source.split("        add)", 1)[1].split("        list)", 1)[0]
        self.assertLess(branch.index("remote_payload"), branch.index("parse_node_result"))
        self.assertLess(branch.index("converge_node_standard_profile"), branch.index("parse_node_result"))
        self.assertLess(branch.index("parse_node_result"), branch.index("NODE_ADD_COMMITTED"))
        for variable in ("GOWAVE_IP_ECHO_URLS", "GOWAVE_TLS_CA_FILE", "GOWAVE_PROBE_CA_FILE"):
            self.assertIn(variable, branch)
        node_source = (REPO_ROOT / "gowave-node-auto.sh").read_text(encoding="utf-8")
        self.assertIn("GOWAVE_EGRESS_HELPER_B64", node_source)
        self.assertIn("node-result", node_source)
        self.assertIn("GOWAVE_NODE_RESULT", (REPO_ROOT / "modules" / "egress.py").read_text(encoding="utf-8"))
        # The local install records the measured address under localEgressIp.
        self.assertIn("measure_egress_ipv4()", source)
        self.assertIn('"localEgressIp"', source)


if __name__ == "__main__":
    unittest.main()
