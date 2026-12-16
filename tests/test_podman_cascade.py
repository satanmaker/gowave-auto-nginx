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


if __name__ == "__main__":
    unittest.main()
