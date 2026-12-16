#!/usr/bin/env python3
"""Unit tests for 3-/4-server Podman E2E Cascade topology, UDP/443 echo fixture, and catalog wiring (Task 7.1)."""
from __future__ import annotations

import http.client
import json
import os
from pathlib import Path
import socket
import tempfile
import threading
import time
import unittest
from types import SimpleNamespace
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent

from tests.fixtures import echo_server  # noqa: E402
from tools.podman_e2e import catalog, cascade_e2e, multi_node, panel_only, topology  # noqa: E402
from tools.podman_e2e.runner import RunContext  # noqa: E402


class TestPodmanCascade(unittest.TestCase):
    def test_echo_server_udp_allowlist_and_diagnostics(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            log_file = root / "echo.jsonl"
            ctrl_file = root / "ctrl.json"
            old_allowed = echo_server.ALLOWED_SOURCES
            old_log = echo_server.LOG_PATH
            old_ctrl = echo_server.CONTROL_PATH
            echo_server.RECENT.clear()
            echo_server.RECENT_UDP.clear()
            echo_server.ALLOWED_SOURCES = frozenset({"127.0.0.1"})
            echo_server.LOG_PATH = log_file
            echo_server.CONTROL_PATH = ctrl_file

            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s_http:
                s_http.bind(("127.0.0.1", 0))
                http_port = s_http.getsockname()[1]
            with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s_udp:
                s_udp.bind(("127.0.0.1", 0))
                udp_port = s_udp.getsockname()[1]

            srv = echo_server.DualStackServer("127.0.0.1", http_port, 0, None, None, udp_port=udp_port)
            srv.start()
            try:
                cli = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                cli.settimeout(3.0)
                try:
                    cli.sendto(b"cascade-udp-marker-443", ("127.0.0.1", udp_port))
                    reply_bytes, _ = cli.recvfrom(4096)
                finally:
                    cli.close()
                reply = json.loads(reply_bytes.decode("utf-8"))
                self.assertTrue(reply["ok"])
                self.assertEqual(reply["source_ip"], "127.0.0.1")
                self.assertEqual(reply["marker"], "cascade-udp-marker-443")

                # Flip allowlist to reject 127.0.0.1 and confirm udp_denied is recorded
                echo_server.ALLOWED_SOURCES = frozenset({"203.0.114.10"})
                cli2 = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                cli2.settimeout(0.3)
                try:
                    cli2.sendto(b"denied-udp-marker", ("127.0.0.1", udp_port))
                    with self.assertRaises(socket.timeout):
                        cli2.recvfrom(4096)
                finally:
                    cli2.close()

                conn = http.client.HTTPConnection("127.0.0.1", http_port, timeout=3)
                try:
                    conn.request("GET", "/diagnostics")
                    diag = json.loads(conn.getresponse().read().decode("utf-8"))
                finally:
                    conn.close()
                self.assertEqual(len(diag["udp_requests"]), 1)
                self.assertEqual(diag["udp_requests"][0]["payload_text"], "cascade-udp-marker-443")
                self.assertEqual(len(diag["udp_denied"]), 1)
                self.assertEqual(diag["udp_denied"][0]["reason"], "source-not-allowed")
            finally:
                srv.close()
                echo_server.ALLOWED_SOURCES = old_allowed
                echo_server.LOG_PATH = old_log
                echo_server.CONTROL_PATH = old_ctrl

    def test_four_server_network_plan_offsets_allow_sources_and_dns_merge(self):
        plan = topology.NetworkPlan(subnet="10.89.0.0/24", data_subnet="203.0.114.0/24")
        self.assertEqual(plan.node_ip, "10.89.0.11")
        self.assertEqual(plan.second_node_ip, "10.89.0.12")
        self.assertEqual(plan.third_node_ip, "10.89.0.13")
        self.assertEqual(plan.data_target_ip, "203.0.114.10")
        self.assertEqual(plan.data_node_ip, "203.0.114.11")
        self.assertEqual(plan.data_second_node_ip, "203.0.114.12")
        self.assertEqual(plan.data_third_node_ip, "203.0.114.13")

        with tempfile.TemporaryDirectory() as tmp:
            podman = SimpleNamespace(
                context=RunContext("panel-only", Path(tmp), budget_seconds=60),
                network_subnets=lambda: [],
            )
            topo = topology.PanelOnlyTopology(podman, plan=plan, egress_resolvers=["1.1.1.1"])
            self.assertEqual(
                topo.echo_allow_sources(),
                ["203.0.114.10", "203.0.114.11", "203.0.114.12", "203.0.114.13"],
            )
            dns_dir = Path(tmp) / "dns"
            dns_dir.mkdir(parents=True)
            (dns_dir / topology.DNS_ZONE_NAME).write_text(json.dumps(topo.zone()), encoding="utf-8")
            topo.dns_dir = dns_dir
            topo.add_dns_records({topology.NODE3_DOMAIN: {"A": [plan.third_node_ip]}})
            updated = json.loads((dns_dir / topology.DNS_ZONE_NAME).read_text(encoding="utf-8"))
            self.assertEqual(updated["records"][topology.NODE3_DOMAIN], {"A": ["10.89.0.13"]})

    def test_cascade_acceptance_cases_registered_across_suites_and_catalog(self):
        with tempfile.TemporaryDirectory() as tmp:
            podman = SimpleNamespace(
                context=RunContext("panel-only", Path(tmp), budget_seconds=60),
                network_subnets=lambda: [],
            )
            po_ids = {c.id for c in panel_only.cases(podman, "debian-13")}
            mn_ids = {c.id for c in multi_node.cases(podman, "debian-13")}

        self.assertTrue({
            cascade_e2e.PO_PAIR_CASE_ID,
            cascade_e2e.PO_PAIR_NEG_CASE_ID,
            cascade_e2e.PO_FANOUT_CASE_ID,
            cascade_e2e.PO_FANOUT_NEG_CASE_ID,
        } <= po_ids)
        self.assertTrue({
            cascade_e2e.MN_2SERVER_CASE_ID,
            cascade_e2e.MN_2SERVER_NEG_CASE_ID,
        } <= mn_ids)
        cat = catalog.load_catalog()
        by_id = {c["id"]: c for c in cat["cases"]}
        for cid in (
            "PO-CASCADE-PAIR",
            "PO-CASCADE-PAIR-NEG",
            "PO-CASCADE-FANOUT",
            "PO-CASCADE-FANOUT-NEG",
            "MN-CASCADE-2SERVER",
            "MN-CASCADE-2SERVER-NEG",
        ):
            self.assertIn(cid, by_id)
            self.assertEqual(by_id[cid]["driver_status"], "implemented")

    def test_wait_for_node_sync_unwraps_list_and_nodes_shapes_strictly(self):
        responses = [
            (200, {"response": {"nodes": []}}),
            (200, {"response": {"nodes": [{"isConnected": True, "isXrayRunning": False}]}}),
            (200, {"response": [{"isConnected": False, "isXrayRunning": True}]}),
            (200, {"response": {"nodes": [{"isConnected": True, "isXrayRunning": True}]}}),
        ]
        seen = []

        def fake_api(_product, _method, _path):
            seen.append(len(seen))
            return responses.pop(0)

        with mock.patch.object(cascade_e2e, "_panel_api", side_effect=fake_api), \
                mock.patch.object(cascade_e2e.time, "sleep"):
            cascade_e2e.wait_for_node_sync(SimpleNamespace(), timeout_s=30)
        self.assertEqual(len(seen), 4)

    def test_case_mn_cascade_2server_restores_reality_domain_in_finally_on_probe_failure(self):
        cli_calls = []
        state_docs = [
            {"localNodeUuid": "u-local", "nodes": [{"uuid": "u-local", "name": "local-node"}, {"uuid": "u-remote", "name": "node-1"}]},
            {"cascades": {"mn-a": {"client_squad_uuid": "sq-a"}}},
            {"cascades": {"mn-b": {"client_squad_uuid": "sq-b"}}},
            {"cascades": {"mn-b": {"trunk": {"exit_reality_sni": "rel2-rel.example.com"}}}},
        ]
        probe_calls = {"n": 0}

        def fake_cli(_product, cmd, **_kwargs):
            cli_calls.append(cmd)
            if "cascade add" in cmd:
                return (0, "Warning: local entry", "")
            return (0, "ok", "")

        def fake_probe(_product, **kwargs):
            probe_calls["n"] += 1
            if probe_calls["n"] <= 2:
                return {"http": {"source_ip": "203.0.114.11" if probe_calls["n"] == 1 else "203.0.114.10"}}
            raise AssertionError(f"Simulated probe timeout={kwargs.get('timeout_s')}")

        host = SimpleNamespace(
            target_name="panel-host",
            panel_domain="panel.example.com",
            reality_domain="rel.example.com",
            node_domain="node.example.com",
            podman=SimpleNamespace(exec_bash=lambda *_a, **_kw: SimpleNamespace(returncode=0, stdout="Warning\n", stderr="")),
            plan=SimpleNamespace(target_ip="10.89.0.10", data_target_ip="203.0.114.10", data_node_ip="203.0.114.11"),
            add_dns_records=lambda _rec: None,
            install_environment=lambda: {},
        )
        with mock.patch.object(cascade_e2e, "_host", return_value=host), \
                mock.patch.object(cascade_e2e, "_panel_state", side_effect=lambda _p: state_docs.pop(0)), \
                mock.patch.object(cascade_e2e, "_create_user_with_squads", return_value={"shortUuid": "u1"}), \
                mock.patch.object(cascade_e2e, "_run_gowave_cli", side_effect=fake_cli), \
                mock.patch.object(cascade_e2e, "wait_for_node_sync") as sync_mock, \
                mock.patch.object(cascade_e2e, "wait_for_probe_ok", side_effect=fake_probe):
            with self.assertRaisesRegex(AssertionError, "timeout=60"):
                cascade_e2e.case_mn_cascade_2server(SimpleNamespace())

        self.assertIn("domain-change panel.example.com rel2-rel.example.com", cli_calls)
        self.assertIn("domain-change panel.example.com rel.example.com", cli_calls)
        self.assertGreaterEqual(sync_mock.call_count, 4)

    def test_case_mn_cascade_2server_neg_cleans_mn_b_on_early_failure(self):
        cli_calls = []

        def fake_cli(_product, cmd, **_kwargs):
            cli_calls.append(cmd)
            return (0, "ok", "")  # faulted domain-change unexpectedly returns 0 -> early failure!

        fake_podman = SimpleNamespace(
            exec=lambda *_args, **_kwargs: SimpleNamespace(returncode=0, stdout="1234\n", stderr=""),
            exec_bash=lambda *_args, **_kwargs: SimpleNamespace(returncode=0, stdout="", stderr=""),
        )
        host = SimpleNamespace(
            target_name="panel-host",
            panel_domain="panel.example.com",
            reality_domain="rel.example.com",
            plan=SimpleNamespace(target_ip="10.89.0.10"),
            podman=fake_podman,
            add_dns_records=lambda _rec: None,
            install_environment=lambda: {},
        )
        with mock.patch.object(cascade_e2e, "_host", return_value=host), \
                mock.patch.object(cascade_e2e, "_panel_state", return_value={"cascades": {"mn-b": {}}}), \
                mock.patch.object(cascade_e2e, "_run_gowave_cli", side_effect=fake_cli), \
                mock.patch.object(cascade_e2e, "wait_for_node_sync"):
            with self.assertRaisesRegex(AssertionError, "unexpectedly succeeded"):
                cascade_e2e.case_mn_cascade_2server_neg(SimpleNamespace())

        self.assertIn("cascade remove mn-b --yes", cli_calls)


if __name__ == "__main__":
    unittest.main()
