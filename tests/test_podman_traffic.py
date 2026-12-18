#!/usr/bin/env python3
"""Suite nonroot: the data plane is proven by what the endpoint records.

The traffic probe is only as good as its evidence: a request id the endpoint
echoes, the digest of the body it received, and the source address it observed.
These tests hold the probe, the case that reads its facts, and the topology that
gives it somewhere to send the payload to.
"""
import contextlib
import hashlib
import io
import json
import socket
import subprocess
import sys
import tempfile
import threading
import time
import http.server
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from unittest import mock

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.podman_e2e import (  # noqa: E402
    acme_fixture,
    aio,
    client_image,
    client_trust,
    ingress,
    matrix,
    subscription_probe,
    target_image,
    topology,
    traffic_probe,
)
from tools.podman_e2e.runner import CaseBlocked, CaseIncomplete, RunContext  # noqa: E402

PEM = "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n"
CLIENT_SECRET = "client-subscription-payload-do-not-print"

PLAN = topology.NetworkPlan(subnet="203.0.114.0/24")
MATRIX = matrix.load()


def served_sni(inbound):
    """The domain the matrix inbound is issued for, as the testbed names it."""
    if inbound.get("id") == matrix.VISION_INBOUND:
        return topology.VISION_DOMAIN
    if inbound.get("security") == "reality":
        return topology.REALITY_DOMAIN
    return topology.PANEL_DOMAIN


def core_tuples():
    """(network, security, sni) for every non-optional matrix inbound."""
    return [
        (str(inbound["transport"]), str(inbound["security"]), served_sni(inbound))
        for inbound in matrix.inbounds(MATRIX, vision=False)
    ]


XRAY_CONFIG = {
    "inbounds": [
        {"tag": "socks-in", "protocol": "socks", "port": 10808},
        {"tag": "http-in", "protocol": "http", "port": 10809},
    ],
    "outbounds": [
        {"tag": "proxy", "protocol": "vless",
         "settings": {"vnext": [{"address": topology.PANEL_DOMAIN, "port": 443}]},
         "streamSettings": {
             "network": "tcp", "security": "reality",
             "realitySettings": {"serverName": topology.REALITY_DOMAIN},
         }},
        {"tag": "direct", "protocol": "freedom"},
        {"tag": "block", "protocol": "blackhole"},
    ],
}

SERVED_MIHOMO = "\n".join([
    "mixed-port: 7890",
    "proxies:",
    "  - name: vless-reality",
    "    type: vless",
    "    server: reality.testbed.internal",
    "    network: tcp",
    "    servername: reality.testbed.internal",
    "    reality-opts:",
    "      public-key: public-key-value",
    "  - name: vless-ws",
    "    type: vless",
    "    server: panel.testbed.internal",
    "    network: ws",
    "    servername: panel.testbed.internal",
    "    tls: true",
    "proxy-groups:",
    "  - name: \u2192 GoWave",
    "    type: select",
    "    proxies:",
    "      - vless-reality",
    "rules:",
    "  - MATCH,\u2192 GoWave",
    "",
])


def traffic_transfers():
    transfers = []
    for engine in aio.TRAFFIC_ENGINES:
        for network, security, sni in core_tuples():
            transfers.append({
                "engine": engine,
                "tag": f"{engine}-{network}",
                "protocol": "vless",
                "network": network,
                "security": security,
                "sni": sni,
                "request_id": f"{engine}-{network}-0123456789ab",
                "status": 200,
                "request_id_match": True,
                "body_match": True,
                "source_ip": PLAN.target_ip,
                "connect_budget_seconds": traffic_probe.connect_budget_seconds(),
                "transfer_budget_seconds": traffic_probe.REQUEST_TIMEOUT_SECONDS,
            })
    return transfers


def traffic_facts():
    transfers = traffic_transfers()
    return {
        "transfers": transfers,
        "transfer_count": len(transfers),
        "engines": sorted({item["engine"] for item in transfers}),
        "networks": sorted({item["network"] for item in transfers}),
        "source_ips": [PLAN.target_ip],
        "direct_source_ip": PLAN.engine_client_ip,
        "echo_records": len(transfers),
        "missing_request_ids": 0,
    }


class TestMihomoSelectionIsTheOneThatCarries(unittest.TestCase):
    """The engine is put in global mode and the choice is read back."""

    def controller(self, *, mode="global", now="node-a", refuse_mode=False,
                   refuse_select=False):
        state = {"mode": mode, "now": now}
        recorded: List[tuple] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def _answer(self, payload):
                body = json.dumps(payload).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_PUT(self):  # noqa: N802 - stdlib signature
                length = int(self.headers.get("Content-Length") or 0)
                value = json.loads(self.rfile.read(length) or b"{}")
                recorded.append((self.path, value))
                if self.path == "/configs" and not refuse_mode:
                    state["mode"] = value.get("mode", state["mode"])
                if self.path.startswith("/proxies/") and not refuse_select:
                    state["now"] = value.get("name", state["now"])
                self._answer({})

            def do_GET(self):  # noqa: N802 - stdlib signature
                if self.path == "/configs":
                    self._answer({"mode": state["mode"]})
                else:
                    self._answer({"now": state["now"], "type": "Selector"})

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(server.server_close)
        self.addCleanup(server.shutdown)
        return server.server_address[1], state, recorded

    def test_the_launched_copy_is_pinned_to_global(self):
        """A served document that decides the route by rules cannot be switched.

        mihomo 1.19.34 answers `204` to `PUT /configs {"mode":"global"}` and keeps
        `rule`, measured on the pinned binary, so the copy the probe launches is
        pinned before `mihomo -f`; the rules themselves are asserted by
        `SUB-SERVED`.
        """
        served = "mode: rule\nproxies:\n  - name: n\nrules:\n  - MATCH,GLOBAL\n"
        pinned = traffic_probe.force_global_mode(served)
        self.assertTrue(pinned.startswith("mode: global\n"), pinned)
        self.assertNotIn("mode: rule", pinned)
        self.assertIn("proxies:", pinned)
        self.assertIn("rules:", pinned)

    def test_a_document_without_a_mode_gets_one(self):
        pinned = traffic_probe.force_global_mode("proxies:\n  - name: n\n")
        self.assertTrue(pinned.startswith("mode: global\n"), pinned)
        self.assertIn("proxies:", pinned)

    def test_an_indented_mode_is_left_alone(self):
        served = "proxies:\n  - name: n\n    mode: something\n"
        self.assertIn("    mode: something", traffic_probe.force_global_mode(served))

    def test_the_mode_is_set_and_read_back(self):
        port, state, recorded = self.controller(mode="rule")
        observed = traffic_probe.set_mihomo_mode(port)
        self.assertEqual(observed, "global")
        self.assertEqual(state["mode"], "global")
        self.assertIn(("/configs", {"mode": "global"}), recorded)

    def test_a_controller_that_keeps_its_mode_is_refused(self):
        port, state, _ = self.controller(mode="rule", refuse_mode=True)
        with self.assertRaises(SystemExit) as caught:
            traffic_probe.set_mihomo_mode(port)
        self.assertIn("kept mode", str(caught.exception))

    def test_the_selection_is_read_back(self):
        port, state, _ = self.controller(now="other")
        traffic_probe.select_mihomo_proxy("node-a", port)
        self.assertEqual(state["now"], "node-a")

    def test_a_selection_the_engine_did_not_take_is_refused(self):
        port, _state, _ = self.controller(now="other", refuse_select=True)
        with self.assertRaises(SystemExit) as caught:
            traffic_probe.select_mihomo_proxy("node-a", port)
        self.assertIn("not 'node-a'", str(caught.exception))


class TestRevokedLogs(unittest.TestCase):
    """A revoked request the endpoint denied is still a request it saw."""

    def test_the_denied_log_counts_as_a_recorded_request(self):
        ids = traffic_probe.recorded_request_ids(
            {"requests": [], "denied": [{"request_id": "rev-1", "source_ip": "10.0.0.9"}]}
        )
        self.assertIn("rev-1", ids)

    def test_both_logs_are_read_and_non_dicts_ignored(self):
        ids = traffic_probe.recorded_request_ids(
            {"requests": [{"request_id": "ok-1"}], "denied": ["junk", {"request_id": "rev-2"}]}
        )
        self.assertEqual(ids, {"ok-1", "rev-2"})

    def test_a_report_without_logs_yields_nothing(self):
        self.assertEqual(traffic_probe.recorded_request_ids({}), set())


class TestTrafficProbeHelpers(unittest.TestCase):
    """What the probe reads out of a served profile, without a network."""

    def test_the_http_inbound_is_the_one_the_probe_can_drive(self):
        self.assertEqual(traffic_probe.http_proxy_port(XRAY_CONFIG), 10809)
        with self.assertRaises(SystemExit) as caught:
            traffic_probe.http_proxy_port({"inbounds": [{"protocol": "socks", "port": 10808}]})
        self.assertIn("no HTTP inbound", str(caught.exception))

    def test_the_proxy_outbound_is_not_the_direct_or_block_one(self):
        self.assertEqual(traffic_probe.proxy_outbound(XRAY_CONFIG)["tag"], "proxy")
        with self.assertRaises(SystemExit):
            traffic_probe.proxy_outbound({"outbounds": [{"tag": "direct", "protocol": "freedom"}]})
        with self.assertRaises(SystemExit):
            traffic_probe.proxy_outbound({"outbounds": {}})

    def test_the_xray_label_reads_the_transport_from_the_served_stream(self):
        label = traffic_probe.xray_label(XRAY_CONFIG)
        self.assertEqual(label["network"], "tcp")
        self.assertEqual(label["security"], "reality")
        self.assertEqual(label["sni"], topology.REALITY_DOMAIN)
        self.assertEqual(label["protocol"], "vless")
        self.assertEqual(label["server"], topology.PANEL_DOMAIN)

    def test_the_xray_label_reads_the_server_from_every_shape_the_templates_use(self):
        vless = traffic_probe.xray_label(XRAY_CONFIG)
        self.assertEqual(vless["server"], topology.PANEL_DOMAIN)
        trojan = traffic_probe.xray_label({"outbounds": [
            {"tag": "proxy", "protocol": "trojan",
             "settings": {"servers": [{"address": topology.NODE_DOMAIN, "port": 443}]}},
        ]})
        self.assertEqual(trojan["server"], topology.NODE_DOMAIN)
        self.assertEqual(
            traffic_probe.xray_label({"outbounds": [{"tag": "proxy", "protocol": "trojan"}]})["server"],
            "",
            "an outbound that dials nothing must not be reported as naming a host",
        )

    def test_the_xray_label_falls_back_to_the_tls_and_tcp_defaults(self):
        config = {"outbounds": [{"tag": "proxy", "protocol": "trojan", "streamSettings": {
            "security": "tls", "tlsSettings": {"serverName": topology.PANEL_DOMAIN},
        }}]}
        label = traffic_probe.xray_label(config)
        self.assertEqual(label["network"], "tcp")
        self.assertEqual(label["security"], "tls")
        self.assertEqual(label["sni"], topology.PANEL_DOMAIN)

    def test_the_mihomo_label_marks_reality_by_key_presence(self):
        proxies = subscription_probe.scan_mihomo(SERVED_MIHOMO)["proxy_endpoints"]
        self.assertEqual(len(proxies), 2)
        reality = traffic_probe.mihomo_label(proxies[0])
        self.assertEqual(reality["tag"], "vless-reality")
        self.assertEqual(reality["security"], "reality")
        self.assertEqual(reality["sni"], topology.REALITY_DOMAIN)
        self.assertEqual(reality["server"], topology.REALITY_DOMAIN)
        plain = traffic_probe.mihomo_label(proxies[1])
        self.assertEqual(plain["network"], "ws")
        self.assertEqual(plain["security"], "tls")
        self.assertEqual(plain["sni"], topology.PANEL_DOMAIN)
        self.assertEqual(plain["server"], topology.PANEL_DOMAIN)

    def test_the_fixture_anchor_is_appended_as_pem_without_editing_the_served_yaml(self):
        with tempfile.TemporaryDirectory(prefix="gowave-traffic-ca-") as directory:
            ca_file = Path(directory) / "issued-root.pem"
            ca_file.write_text(PEM, encoding="utf-8")
            config, planned = traffic_probe.mihomo_config(SERVED_MIHOMO, str(ca_file))
            body = SERVED_MIHOMO[SERVED_MIHOMO.index("proxies:"):].rstrip("\n")
            self.assertIn(body, config, "the served proxies, groups and rules are copied through")
            anchor = yaml.safe_load(config)["tls"][client_trust.MIHOMO_CA_KEY]
            self.assertEqual(len(anchor), 1)
            self.assertIn("BEGIN CERTIFICATE", anchor[0])
            self.assertEqual(anchor[0].strip(), PEM.strip())
            self.assertNotIn(str(ca_file), config, "the key takes PEM documents, not paths")
            served = subscription_probe.scan_mihomo(SERVED_MIHOMO)
            self.assertEqual(planned["proxies"], served["proxies"])
            self.assertEqual(planned["rules"], served["rules"])
            self.assertEqual(planned["groups"], served["groups"])

    def test_a_served_yaml_that_already_declares_tls_is_rejected_not_rewritten(self):
        with self.assertRaises(SystemExit) as caught:
            traffic_probe.mihomo_config("tls:\n  insecure: true\n", "/fixtures/ca/issued-root.pem")
        self.assertIn("already declares 'tls'", str(caught.exception))

    def test_the_request_budget_is_split_into_a_handshake_and_a_transfer(self):
        self.assertEqual(traffic_probe.connect_budget_seconds(30), 15)
        self.assertEqual(traffic_probe.connect_budget_seconds(900), 450)
        self.assertEqual(traffic_probe.connect_budget_seconds(10), 10)
        self.assertEqual(
            traffic_probe.connect_budget_seconds(4), traffic_probe.MIN_CONNECT_BUDGET_SECONDS,
            "a transfer budget under the floor still leaves the handshake the floor",
        )

    def test_the_dial_spends_the_connect_budget_then_the_transfer_budget(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            connection = traffic_probe.dial("127.0.0.1", listener.getsockname()[1], timeout=900)
            try:
                self.assertEqual(
                    connection.sock.gettimeout(), 900,
                    "an established connection carries the transfer budget, not the handshake one",
                )
            finally:
                connection.close()

    def test_the_launched_config_binds_collision_free_loopback_listeners(self):
        served = "\n".join([
            "mixed-port: 7890",
            "socks-port: 7891",
            "redir-port: 7892",
            "allow-lan: true",
            "external-controller: 0.0.0.0:9090",
            "proxies:",
            "  - name: vless-reality",
            "    type: vless",
            "rules:",
            "  - MATCH,DIRECT",
            "",
        ])
        with tempfile.TemporaryDirectory(prefix="gowave-traffic-ca-") as directory:
            ca_file = Path(directory) / "issued-root.pem"
            ca_file.write_text(PEM, encoding="utf-8")
            config, planned = traffic_probe.mihomo_config(served, str(ca_file))
            path = Path(directory) / "prepared.yaml"
            path.write_text(config, encoding="utf-8")
            bound = traffic_probe.read_mihomo_config(path, subscription_probe.scan_mihomo(served))
        self.assertNotEqual(planned["mixed_port"], 7890, "the port the Panel names is not reused")
        self.assertNotEqual(planned["socks_port"], 7891)
        self.assertNotEqual(planned["redir_port"], 7892)
        self.assertIsNone(planned["tproxy_port"],
                          "a listener the served document does not declare is not invented")
        self.assertEqual(
            len({planned["mixed_port"], planned["socks_port"], planned["redir_port"],
                 planned["controller_port"]}), 4,
            "no two listeners share a port",
        )
        self.assertEqual(bound["mixed_port"], planned["mixed_port"])
        self.assertEqual(bound["allow_lan"], "false")
        self.assertEqual(bound["bind_address"], "127.0.0.1")
        self.assertEqual(bound["controller"], f"127.0.0.1:{planned['controller_port']}")
        self.assertTrue(bound["preserved"])

    def test_a_control_endpoint_outside_loopback_stops_the_run(self):
        served = "proxies:\n  - name: vless-reality\n    type: vless\n"
        text = served + "external-controller: 0.0.0.0:9090\n"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "served.yaml"
            path.write_text(text, encoding="utf-8")
            with self.assertRaises(SystemExit) as caught:
                traffic_probe.read_mihomo_config(path, subscription_probe.scan_mihomo(served))
        self.assertIn("would bind outside loopback", str(caught.exception))
        self.assertIn("external-controller=0.0.0.0:9090", str(caught.exception))

    def test_one_port_for_two_listeners_stops_the_run(self):
        served = "proxies:\n  - name: vless-reality\n    type: vless\n"
        text = served + "mixed-port: 9000\nsocks-port: 9000\n"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "served.yaml"
            path.write_text(text, encoding="utf-8")
            with self.assertRaises(SystemExit) as caught:
                traffic_probe.read_mihomo_config(path, subscription_probe.scan_mihomo(served))
        self.assertIn("assigns one port to two listeners", str(caught.exception))
        self.assertIn("mixed-port=9000", str(caught.exception))

    def test_a_document_the_preparation_rewrote_is_not_what_preservation_means(self):
        served = "proxies:\n  - name: vless-reality\n    type: vless\nrules:\n  - MATCH,DIRECT\n"
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "served.yaml"
            path.write_text(served + "mixed-port: 7890\nrules:\n  - MATCH,PROXY\n", encoding="utf-8")
            bound = traffic_probe.read_mihomo_config(path, subscription_probe.scan_mihomo(served))
        self.assertFalse(bound["preserved"], "a rule the Panel never issued is not a preserved rule")

    def test_the_matrix_reports_the_tuples_the_transfers_covered(self):
        transfers = traffic_transfers()
        matrix = traffic_probe.transfer_matrix(
            transfers,
            {"requests": [{"request_id": item["request_id"]} for item in transfers]},
            PLAN.engine_client_ip,
        )
        self.assertEqual(matrix["transfer_count"], 10)
        self.assertEqual(matrix["engines"], sorted(aio.TRAFFIC_ENGINES))
        self.assertEqual(matrix["networks"], sorted({network for network, _security, _sni in core_tuples()}))
        self.assertEqual(matrix["source_ips"], [PLAN.target_ip])
        self.assertEqual(matrix["direct_source_ip"], PLAN.engine_client_ip)
        self.assertEqual(matrix["missing_request_ids"], 0)

    def test_the_matrix_names_the_request_ids_the_endpoint_never_saw(self):
        transfers = traffic_transfers()
        recorded = [{"request_id": item["request_id"]} for item in transfers[1:]]
        matrix = traffic_probe.transfer_matrix(transfers, {"requests": recorded}, PLAN.engine_client_ip)
        self.assertEqual(matrix["missing_request_ids"], 1)
        self.assertEqual(matrix["echo_records"], len(transfers) - 1)

    def test_the_matrix_tuple_is_the_transport_and_security_pair(self):
        reality = {"network": "tcp", "security": "reality"}
        vision = {"network": "tcp", "security": "tls"}
        self.assertTrue(traffic_probe.matches_tuple(reality, "tcp", "reality"))
        self.assertFalse(traffic_probe.matches_tuple(reality, "tcp", "tls"))
        self.assertFalse(traffic_probe.matches_tuple(vision, "tcp", "reality"))
        self.assertTrue(traffic_probe.matches_tuple(vision, "tcp", "tls"))
        self.assertFalse(traffic_probe.matches_tuple({}, "tcp", "tls"),
                         "an unlabelled outbound must not match a tuple")

    def test_the_probe_refuses_to_run_without_a_destination(self):
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(SystemExit) as caught:
                traffic_probe.traffic("/secrets", "/fixtures/ca/root.pem", "", Path(workdir))
        self.assertIn("destination address is required", str(caught.exception))


class TestTrafficEngine(unittest.TestCase):
    """A supervised engine is started under a deadline and stopped under one."""

    def setUp(self):
        self.workdir = Path(tempfile.mkdtemp(prefix="gowave-traffic-engine-"))
        self.addCleanup(self._remove, self.workdir)
        self.log_path = self.workdir / "engine.log"
        self.pid_path = self.workdir / "engine.pid"

    def _remove(self, path):
        for pid_file in path.glob("*.pid"):
            pid_file.unlink(missing_ok=True)
        for item in sorted(path.rglob("*"), reverse=True):
            item.unlink(missing_ok=True)
        path.rmdir()

    def test_a_started_engine_is_recorded_and_stopped(self):
        process = traffic_probe.launch_engine(["sleep", "30"], self.log_path, self.pid_path, "sleep")
        self.assertGreater(process.pid, 0)
        self.assertEqual(int(self.pid_path.read_text(encoding="utf-8").strip()), process.pid)
        self.assertTrue(traffic_probe.process_alive(process))
        traffic_probe.wait_engine_exit(process, 5, "sleep", self.log_path)
        self.assertFalse(traffic_probe.process_alive(process))

    def test_the_engine_context_manager_cleans_up_its_pid_file(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        listener = (
            "import socket, time\n"
            "listener = socket.socket()\n"
            f"listener.bind(('127.0.0.1', {port}))\n"
            "listener.listen(1)\n"
            "time.sleep(60)\n"
        )
        with traffic_probe.Engine(
            [sys.executable, "-c", listener], self.log_path, self.pid_path, port, "the test listener",
        ) as engine:
            self.assertTrue(traffic_probe.process_alive(engine.process))
            self.assertTrue(self.pid_path.exists())
        self.assertFalse(traffic_probe.process_alive(engine.process))
        self.assertFalse(self.pid_path.exists())

    def test_an_engine_that_died_on_its_own_fails_the_case(self):
        process = traffic_probe.launch_engine(["sleep", "0.05"], self.log_path, self.pid_path, "sleep")
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and traffic_probe.process_alive(process):
            time.sleep(0.05)
        with self.assertRaises(SystemExit) as caught:
            traffic_probe.wait_engine_exit(process, 1, "sleep", self.log_path)
        self.assertIn("exited on its own", str(caught.exception))

    def test_a_recycled_pid_reads_as_the_engine_having_exited(self):
        """A number the kernel handed out again is not the engine that was launched.

        This is the failure the liveness check exists for: the engine exits, its
        pid is reaped and reused, and a bare ``kill -0`` would report a live
        process. The recorded start tick has to tell them apart, and the process
        that inherited the number must be left alone rather than signalled.
        """
        process = traffic_probe.launch_engine(["sleep", "30"], self.log_path, self.pid_path, "sleep")
        self.assertIsNotNone(process.started)
        other_owner = traffic_probe.EngineProcess(process.pid, str(int(process.started) + 1))
        self.assertFalse(traffic_probe.process_alive(other_owner))
        self.assertTrue(traffic_probe.process_alive(process))
        with self.assertRaises(SystemExit) as caught:
            traffic_probe.wait_engine_exit(other_owner, 1, "sleep", self.log_path)
        self.assertIn("exited on its own", str(caught.exception))
        self.assertTrue(
            traffic_probe.process_alive(process),
            "a pid the kernel handed to another process must not be signalled",
        )
        traffic_probe.stop_engine(process)

    def test_an_engine_that_never_starts_fails_with_its_log(self):
        with self.assertRaises(SystemExit) as caught:
            traffic_probe.launch_engine(
                ["gowave-no-such-engine-binary"], self.log_path, self.pid_path, "the test engine",
            )
        self.assertIn("cannot start the test engine", str(caught.exception))
        self.assertIn("gowave-no-such-engine-binary", str(caught.exception))

    def test_stopping_a_process_that_is_gone_is_not_an_error(self):
        process = traffic_probe.launch_engine(["sleep", "0.05"], self.log_path, self.pid_path, "sleep")
        deadline = time.monotonic() + 10
        while time.monotonic() < deadline and traffic_probe.process_alive(process):
            time.sleep(0.05)
        traffic_probe.stop_engine(process)

    def test_readiness_is_bounded_when_nothing_listens(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        started = time.monotonic()
        with self.assertRaises(SystemExit) as caught:
            traffic_probe.wait_port(port, 0, "the test engine", self.log_path)
        self.assertIn("did not listen", str(caught.exception))
        self.assertLess(time.monotonic() - started, 5)

    def test_readiness_returns_when_the_listener_appears(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]
            traffic_probe.wait_port(port, 5, "the test engine", self.log_path)


class EchoStub(BaseHTTPRequestHandler):
    """A stand-in for the controlled endpoint: it reports what it received."""

    response = {"match": True}
    body = None
    status = None
    allow_sources = ()
    record_denials = True
    received = []
    denied = []

    def _send_json(self, status, payload):
        body = json.dumps(payload)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body.encode("utf-8"))))
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def do_GET(self):  # noqa: N802 - the standard library names it this way
        if self.path != "/diagnostics":
            self._send_json(404, {"error": "not-found"})
            return
        self._send_json(200, {
            "ok": True,
            "requests": [
                {"request_id": request_id, "path": path, "source_ip": "203.0.114.10"}
                for path, request_id in type(self).received
            ],
            "denied": list(type(self).denied),
            "allowed_sources": sorted(type(self).allow_sources),
            "control": {},
        })

    def do_POST(self):  # noqa: N802 - the standard library names it this way
        length = int(self.headers.get("Content-Length") or 0)
        payload = self.rfile.read(length)
        digest = hashlib.sha256(payload).hexdigest()
        source_ip = self.client_address[0]
        request_id = self.headers.get("X-Request-Id")
        if type(self).allow_sources and source_ip not in type(self).allow_sources:
            if type(self).record_denials:
                type(self).denied.append({"request_id": request_id, "source_ip": source_ip,
                                          "reason": "source-not-allowed"})
            self._send_json(403, {"error": "source-not-allowed", "request_id": request_id,
                                  "source_ip": source_ip,
                                  "allowed_sources": sorted(type(self).allow_sources)})
            return
        type(self).received.append((self.path, request_id))
        recorded = {
            "request_id": request_id,
            "body_sha256": digest,
            "match": self.headers.get("X-Expect-SHA256") == digest,
            "source_ip": source_ip,
        }
        recorded.update(type(self).response)
        body = type(self).body if type(self).body is not None else json.dumps(recorded)
        status = type(self).status or (200 if type(self).response.get("match", True) else 500)
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body.encode("utf-8"))))
        self.end_headers()
        self.wfile.write(body.encode("utf-8"))

    def log_message(self, *_args):
        return


def echo_stub_server(case, allow_sources=(), record_denials=True, status=None):
    """Start the stub endpoint for one test and reset its recorded state."""
    EchoStub.response = {"match": True}
    EchoStub.body = None
    EchoStub.status = status
    EchoStub.allow_sources = tuple(allow_sources)
    EchoStub.record_denials = record_denials
    EchoStub.received = []
    EchoStub.denied = []
    server = ThreadingHTTPServer(("127.0.0.1", 0), EchoStub)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    case.addCleanup(server.server_close)
    case.addCleanup(server.shutdown)
    return f"127.0.0.1:{server.server_address[1]}"


class TestTrafficProbeTransfer(unittest.TestCase):
    """One transfer proves itself with the endpoint's echo, not with a status."""

    def setUp(self):
        self.destination = echo_stub_server(self)
        self.label = {"tag": "vless-ws", "network": "ws"}

    def test_a_recorded_request_id_and_digest_is_what_proves_the_transfer(self):
        report = traffic_probe.transfer(None, self.destination, self.label, "xray")
        self.assertEqual(report["status"], 200)
        self.assertTrue(report["request_id_match"])
        self.assertTrue(report["body_match"])
        self.assertEqual(report["source_ip"], "127.0.0.1")
        self.assertEqual(report["engine"], "xray")
        self.assertEqual(report["network"], "ws")
        self.assertEqual(EchoStub.received, [("/traffic", report["request_id"])])

    def test_the_reported_source_address_is_the_connecting_one(self):
        # Bound to 127.0.0.3, so the answer can only be the address the request
        # came from: the stub used to reply with a constant and the test then
        # asserted the value the stub itself had written.
        import http.client

        host, port = self.destination.split(":")
        connection = http.client.HTTPConnection(
            host, int(port), timeout=5, source_address=("127.0.0.3", 0))
        self.addCleanup(connection.close)
        connection.request("POST", "/traffic", body=json.dumps({"probe": True}),
                           headers={"Content-Type": "application/json"})
        recorded = json.loads(connection.getresponse().read())
        self.assertEqual(recorded["source_ip"], "127.0.0.3")

    def test_every_transfer_carries_its_own_request_id(self):
        first = traffic_probe.transfer(None, self.destination, self.label, "xray")
        second = traffic_probe.transfer(None, self.destination, self.label, "xray")
        self.assertNotEqual(first["request_id"], second["request_id"])

    def test_a_delivered_transfer_states_the_budget_each_phase_had(self):
        report = traffic_probe.transfer(None, self.destination, self.label, "xray", timeout=900)
        self.assertEqual(report["connect_budget_seconds"], 450)
        self.assertEqual(report["transfer_budget_seconds"], 900)

    def test_a_body_the_endpoint_did_not_receive_is_reported_as_a_mismatch(self):
        EchoStub.response = {"match": True, "body_sha256": "0" * 64}
        report = traffic_probe.transfer(None, self.destination, self.label, "xray")
        self.assertFalse(report["body_match"])

    def test_a_request_id_the_endpoint_did_not_echo_is_a_mismatch(self):
        EchoStub.response = {"match": True, "request_id": "someone-else"}
        report = traffic_probe.transfer(None, self.destination, self.label, "xray")
        self.assertFalse(report["request_id_match"])

    def test_a_response_without_an_endpoint_report_fails_the_case(self):
        EchoStub.body = "not json"
        with self.assertRaises(SystemExit) as caught:
            traffic_probe.transfer(None, self.destination, self.label, "xray")
        self.assertIn("without an endpoint report", str(caught.exception))

    def test_an_unreachable_endpoint_fails_the_case(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            closed = probe.getsockname()[1]
        with self.assertRaises(SystemExit) as caught:
            traffic_probe.transfer(None, f"127.0.0.1:{closed}", self.label, "xray")
        self.assertIn("did not reach the endpoint", str(caught.exception))

    def test_a_refused_transfer_is_a_result_when_refusal_is_expected(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            closed = probe.getsockname()[1]
        report = traffic_probe.transfer(
            None, f"127.0.0.1:{closed}", self.label, "xray", expect_refusal=True,
        )
        self.assertFalse(report["delivered"])
        self.assertIsNone(report["status"])
        self.assertEqual(report["engine"], "xray")
        self.assertTrue(report["reason"])
        self.assertEqual(EchoStub.received, [])

    def test_a_refusal_states_the_budget_the_handshake_had(self):
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as probe:
            probe.bind(("127.0.0.1", 0))
            closed = probe.getsockname()[1]
        report = traffic_probe.transfer(
            None, f"127.0.0.1:{closed}", self.label, "xray", expect_refusal=True, timeout=900,
        )
        self.assertEqual(report["connect_budget_seconds"], 450)
        self.assertEqual(report["transfer_budget_seconds"], 900)

    def test_a_transfer_the_endpoint_answered_is_delivered_even_when_refusal_is_expected(self):
        report = traffic_probe.transfer(
            None, self.destination, self.label, "xray", expect_refusal=True,
        )
        self.assertTrue(report["delivered"])
        self.assertEqual(report["status"], 200)
        self.assertNotIn("reason", report)

    def test_a_refusal_never_claims_an_endpoint_report(self):
        report = traffic_probe.refusal("mihomo", self.label, "req-1", None, "ECONNREFUSED")
        self.assertEqual(report["delivered"], False)
        self.assertEqual(report["request_id"], "req-1")
        self.assertEqual(report["reason"], "ECONNREFUSED")

    def test_a_payload_the_endpoint_refused_is_a_refusal_not_a_delivery(self):
        # The endpoint answered, but it refused the source: counting that as a
        # delivered payload would let a direct client attempt look like product
        # traffic on the strength of an HTTP status.
        EchoStub.allow_sources = ("203.0.114.10",)
        report = traffic_probe.transfer(None, self.destination, self.label, "xray")
        self.assertFalse(report["delivered"])
        self.assertEqual(report["status"], 403)
        self.assertIn("source-not-allowed", report["reason"])
        self.assertEqual(report["source_ip"], "127.0.0.1")


class TestTrafficProbeDirect(unittest.TestCase):
    """The direct scope: a client role cannot deliver a payload to the endpoint."""

    def setUp(self):
        self.destination = echo_stub_server(self, allow_sources=("203.0.114.10",))

    def test_a_direct_attempt_is_refused_and_recorded_as_a_denial(self):
        facts = traffic_probe.direct(self.destination)
        self.assertFalse(facts["accepted"])
        self.assertEqual(facts["status"], 403)
        self.assertIn("source-not-allowed", facts["reason"])
        self.assertFalse(facts["recorded"])
        self.assertTrue(facts["denied_recorded"])
        self.assertEqual(facts["denied_source_ip"], "127.0.0.1")
        self.assertEqual(facts["denied_sources"], ["127.0.0.1"])
        self.assertEqual(facts["payload_sources"], [])
        self.assertEqual(facts["allowed_sources"], ["203.0.114.10"])

    def test_a_direct_endpoint_that_accepts_the_source_is_not_attribution(self):
        EchoStub.allow_sources = ("127.0.0.1",)
        facts = traffic_probe.direct(self.destination)
        self.assertTrue(facts["accepted"])
        self.assertEqual(facts["status"], 200)
        self.assertEqual(facts["payload_sources"], ["203.0.114.10"])

    def test_a_refusal_the_endpoint_did_not_log_is_not_a_denial(self):
        EchoStub.record_denials = False
        facts = traffic_probe.direct(self.destination)
        self.assertEqual(facts["status"], 403)
        self.assertFalse(facts["denied_recorded"])
        self.assertEqual(facts["denied_sources"], [])


class TestTrafficProbeTransferOne(unittest.TestCase):
    """The transfer scope runs one matrix tuple and rejects an ambiguous match."""

    def labels(self):
        return [
            {"engine": "xray", "tag": "proxy", "network": "tcp", "security": "reality",
             "server": topology.PANEL_DOMAIN,
             "sni": topology.REALITY_DOMAIN, "status": 200, "delivered": True,
             "request_id_match": True, "body_match": True, "source_ip": PLAN.data_target_ip,
             "connect_budget_seconds": 15, "transfer_budget_seconds": 30},
            {"engine": "xray", "tag": "proxy", "network": "ws", "security": "tls",
             "server": topology.PANEL_DOMAIN,
             "sni": topology.PANEL_DOMAIN, "status": 200, "delivered": True,
             "request_id_match": True, "body_match": True, "source_ip": PLAN.data_target_ip,
             "connect_budget_seconds": 15, "transfer_budget_seconds": 30},
        ]

    def fake(self, labels, calls=None):
        def transfers(payload_dir, ca_file, destination, workdir, match=None, **_kwargs):
            selected = [item for item in labels if match is None or match(item)]
            if calls is not None:
                calls.append(selected)
            return selected
        return transfers

    def run_one(self, labels, network="tcp", security="reality", calls=None, host=""):
        with tempfile.TemporaryDirectory() as workdir:
            with mock.patch.object(traffic_probe, "xray_transfers",
                                   self.fake(labels, calls)):
                return traffic_probe.transfer_one(
                    "/secrets", "/fixtures/ca/root.pem", "203.0.114.30:18080", Path(workdir),
                    "xray", network, security, host=host,
                )

    def test_the_scope_sends_through_the_one_outbound_the_tuple_names(self):
        calls = []
        facts = self.run_one(self.labels(), network="ws", security="tls", calls=calls)
        self.assertEqual([item["tag"] for item in calls[0]], ["proxy"])
        self.assertEqual(calls[0][0]["network"], "ws")
        self.assertEqual(facts["outbounds"], 1)
        self.assertEqual(facts["network"], "ws")
        self.assertEqual(facts["security"], "tls")
        self.assertEqual(facts["sni"], topology.PANEL_DOMAIN)
        self.assertTrue(facts["delivered"])
        self.assertEqual(facts["source_ip"], PLAN.data_target_ip)
        self.assertEqual(facts["reason"], "")
        self.assertEqual(facts["connect_budget_seconds"], 15,
                         "the scope reports the budget the transfer ran under")
        self.assertEqual(facts["transfer_budget_seconds"], 30)

    def test_a_tuple_no_outbound_matches_is_a_missing_case_not_a_free_pass(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_one(self.labels(), network="grpc", security="tls")
        self.assertIn("declares 0 grpc/tls outbound(s)", str(caught.exception))

    def test_two_outbounds_matching_one_tuple_is_unexplained_representation(self):
        labels = self.labels()
        labels.append(dict(labels[0], tag="second"))
        with self.assertRaises(SystemExit) as caught:
            self.run_one(labels)
        self.assertIn("declares 2 tcp/reality outbound(s)", str(caught.exception))

    def test_the_scope_narrows_the_tuple_to_the_node_that_was_named(self):
        labels = self.labels()
        labels.append(dict(labels[0], tag="node", server=topology.NODE_DOMAIN,
                           sni=topology.NODE_REALITY_DOMAIN))
        facts = self.run_one(labels, host=topology.NODE_DOMAIN)
        self.assertEqual(facts["tag"], "node")
        self.assertEqual(facts["server"], topology.NODE_DOMAIN)
        self.assertEqual(facts["sni"], topology.NODE_REALITY_DOMAIN)

    def test_a_node_that_serves_no_such_tuple_is_a_missing_case(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_one(self.labels(), host=topology.NODE_DOMAIN)
        self.assertIn(
            f"declares 0 tcp/reality outbound(s) on {topology.NODE_DOMAIN}",
            str(caught.exception),
        )

    def test_the_host_argument_reaches_the_scope_from_the_command_line(self):
        with tempfile.TemporaryDirectory() as workdir:
            with mock.patch.object(traffic_probe, "transfer_one",
                                   return_value={"outbounds": 1}) as probe, \
                    contextlib.redirect_stdout(io.StringIO()):
                traffic_probe.main([
                    "--scope", "transfer",
                    "--ca", "/fixtures/ca/root.pem",
                    "--destination", "203.0.114.30:18080",
                    "--engine", "xray",
                    "--network", "tcp",
                    "--security", "reality",
                    "--host", topology.NODE_DOMAIN,
                    "--workdir", workdir,
                ])
        self.assertEqual(probe.call_args.kwargs["host"], topology.NODE_DOMAIN)

    def test_the_refusal_tolerance_reaches_the_scope_from_the_command_line(self):
        with tempfile.TemporaryDirectory() as workdir:
            with mock.patch.object(traffic_probe, "transfer_one",
                                   return_value={"outbounds": 1}) as probe, \
                    contextlib.redirect_stdout(io.StringIO()):
                traffic_probe.main([
                    "--scope", "transfer",
                    "--ca", "/fixtures/ca/root.pem",
                    "--destination", "203.0.114.30:18080",
                    "--engine", "xray",
                    "--network", "tcp",
                    "--security", "reality",
                    "--expect-refusal",
                    "--workdir", workdir,
                ])
        self.assertIs(probe.call_args.kwargs["expect_refusal"], True)

    def test_the_refusal_tolerance_reaches_the_engine(self):
        calls = []

        def transfers(*_args, **kwargs):
            calls.append(kwargs)
            return [self.labels()[0]]

        with tempfile.TemporaryDirectory() as workdir:
            with mock.patch.object(traffic_probe, "xray_transfers", transfers):
                traffic_probe.transfer_one(
                    "/secrets", "/fixtures/ca/root.pem", "203.0.114.30:18080", Path(workdir),
                    "xray", "tcp", "reality", expect_refusal=True,
                )
        self.assertIs(calls[0]["expect_refusal"], True)

    def test_the_scope_refuses_an_engine_the_matrix_does_not_pin(self):
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(SystemExit) as caught:
                traffic_probe.transfer_one(
                    "/secrets", "/fixtures/ca/root.pem", "203.0.114.30:18080", Path(workdir),
                    "sing-box", "tcp", "tls",
                )
        self.assertIn("unknown matrix client 'sing-box'", str(caught.exception))

    def test_the_scope_needs_a_destination_like_every_other_scope(self):
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(SystemExit) as caught:
                traffic_probe.transfer_one(
                    "/secrets", "/fixtures/ca/root.pem", "", Path(workdir),
                    "xray", "tcp", "reality",
                )
        self.assertIn("destination address is required", str(caught.exception))


class TestTrafficProbeRevocation(unittest.TestCase):
    """The revoked scope retries propagation and never trusts an error message."""

    def refused(self, engine):
        return traffic_probe.refusal(
            engine, {"tag": f"{engine}-tcp", "network": "tcp"}, f"{engine}-req", None, "ECONNRESET",
        )

    def delivered(self, engine):
        return {
            "engine": engine, "tag": f"{engine}-tcp", "network": "tcp",
            "request_id": f"{engine}-req", "delivered": True, "status": 200,
            "request_id_match": True, "body_match": True, "source_ip": PLAN.target_ip,
        }

    def run_scope(self, rounds, diagnostics=None, monkey=None):
        queue = list(monkey) if monkey is not None else [
            [self.delivered("xray"), self.delivered("mihomo")],
            [self.refused("xray"), self.refused("mihomo")],
        ]

        def transfers(*_args, **_kwargs):
            return list(queue.pop(0)) if queue else [self.refused("xray")]

        with tempfile.TemporaryDirectory() as workdir:
            with mock.patch.object(traffic_probe, "xray_transfers", transfers), \
                    mock.patch.object(traffic_probe, "mihomo_transfers", lambda *a, **k: []), \
                    mock.patch.object(traffic_probe, "echo_diagnostics",
                                      lambda *a, **k: diagnostics or {"requests": []}), \
                    mock.patch.object(traffic_probe.time, "sleep") as sleep:
                facts = traffic_probe.revoked(
                    "/secrets/revoke", "/fixtures/ca/root.pem", "203.0.114.30:18080",
                    Path(workdir), rounds=rounds,
                )
        return facts, sleep

    def test_propagation_is_retried_until_every_transport_refuses(self):
        facts, sleep = self.run_scope(rounds=3)
        self.assertEqual(facts["rounds"], 2)
        self.assertEqual(facts["delivered"], 0)
        self.assertEqual(facts["refused"], 2)
        self.assertEqual(facts["attempt_count"], 2)
        self.assertEqual(facts["recorded_request_ids"], 0)
        sleep.assert_called_once_with(traffic_probe.REVOCATION_ROUND_PAUSE_SECONDS)

    def test_the_scope_fails_when_a_revoked_transport_still_delivers(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_scope(rounds=2, monkey=[[self.delivered("xray")], [self.delivered("xray")]])
        self.assertIn("still reached the endpoint after 2 rounds", str(caught.exception))

    def test_the_scope_fails_when_the_endpoint_recorded_a_revoked_request(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_scope(rounds=1, monkey=[[self.refused("xray")]],
                           diagnostics={"requests": [{"request_id": "xray-req"}]})
        self.assertIn("recorded a request from revoked access", str(caught.exception))

    def test_the_scope_fails_when_no_outbound_could_be_attempted(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_scope(rounds=1, monkey=[[]])
        self.assertIn("no outbound was exercised", str(caught.exception))

    def test_the_scope_refuses_to_run_without_a_destination(self):
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(SystemExit) as caught:
                traffic_probe.revoked("/secrets", "/fixtures/ca/root.pem", "", Path(workdir))
        self.assertIn("destination address is required", str(caught.exception))


class TestTrafficProbeProhibited(unittest.TestCase):
    """The policy scope: a denial counts only after the permitted control arrived."""

    PROHIBITED = "10.89.0.30:18080"
    PERMITTED = "203.0.114.30:18080"

    def delivered(self):
        return {
            "engine": "xray", "tag": "vless-reality-tcp", "network": "tcp",
            "request_id": "xray-control", "delivered": True, "status": 200,
            "request_id_match": True, "body_match": True, "source_ip": PLAN.data_target_ip,
        }

    def refused(self):
        return traffic_probe.refusal(
            "xray", {"tag": "vless-reality-tcp", "network": "tcp"},
            "xray-prohibited", None, "HTTP 503 without an endpoint report",
        )

    def run_scope(self, control, attempt, recorded=("xray-control",), denied=(), destination=None):
        sequence = [control, attempt]
        with tempfile.TemporaryDirectory() as workdir:
            with mock.patch.object(traffic_probe, "xray_transfers",
                                   lambda *a, **k: list(sequence.pop(0))), \
                    mock.patch.object(
                        traffic_probe, "echo_diagnostics",
                        lambda *a, **k: {
                            "requests": [{"request_id": rid} for rid in recorded],
                            "denied": [{"request_id": rid} for rid in denied],
                        },
                    ):
                return traffic_probe.prohibited(
                    "/secrets", "/fixtures/ca/root.pem",
                    destination if destination is not None else self.PROHIBITED,
                    Path(workdir), report_destination=self.PERMITTED,
                )

    def test_a_refused_prohibited_destination_is_a_result_when_the_control_arrived(self):
        facts = self.run_scope([self.delivered()], [self.refused()])
        self.assertTrue(facts["control_delivered"])
        self.assertFalse(facts["delivered"])
        self.assertEqual(facts["recorded_request_ids"], 0)
        self.assertIn("503", facts["reason"])

    def test_a_control_that_never_reached_the_endpoint_proves_nothing(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_scope([self.refused()], [self.refused()], recorded=())
        self.assertIn("would prove nothing", str(caught.exception))

    def test_the_scope_fails_when_the_endpoint_recorded_a_prohibited_request(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_scope([self.delivered()], [self.refused()],
                           recorded=("xray-control", "xray-prohibited"))
        self.assertIn("recorded a payload sent to a destination", str(caught.exception))

    def test_a_prohibited_payload_the_fixture_refused_on_source_is_still_a_leak(self):
        # The endpoint sits behind a source allowlist, so a leak shows up as a
        # recorded denial rather than an accepted request. The product's routing
        # rule is not proven by the fixture's own policy refusing the payload.
        with self.assertRaises(SystemExit) as caught:
            self.run_scope([self.delivered()], [self.refused()],
                           denied=("xray-prohibited",))
        self.assertIn("recorded a payload sent to a destination", str(caught.exception))

    def test_the_scope_refuses_to_run_without_a_destination(self):
        with self.assertRaises(SystemExit) as caught:
            self.run_scope([self.delivered()], [self.refused()], destination="")
        self.assertIn("prohibited destination is required", str(caught.exception))


class TestTrafficProbeReadiness(unittest.TestCase):
    """The readiness scope: every served outbound, judged by what the endpoint recorded."""

    def run_scope(self, attempts, mihomo_attempts=None, diagnostics=None,
                  destination="203.0.114.30:18080"):
        calls = []

        def xray(*_args, **kwargs):
            calls.append(("xray", kwargs.get("limit"), kwargs.get("expect_refusal")))
            return list(attempts)

        def mihomo(*_args, **kwargs):
            calls.append(("mihomo", kwargs.get("limit"), kwargs.get("expect_refusal")))
            return list(mihomo_attempts or [])

        with tempfile.TemporaryDirectory() as workdir:
            with mock.patch.object(traffic_probe, "xray_transfers", xray), \
                    mock.patch.object(traffic_probe, "mihomo_transfers", mihomo), \
                    mock.patch.object(traffic_probe, "echo_diagnostics",
                                      lambda *a, **k: diagnostics or {"requests": []}):
                facts = traffic_probe.warmup(
                    "/secrets", "/fixtures/ca/root.pem", destination, Path(workdir),
                )
        return facts, calls

    def delivered(self, request_id="xray-req"):
        return {
            "engine": "xray", "tag": "xray-tcp", "network": "tcp",
            "request_id": request_id, "delivered": True, "status": 200,
            "request_id_match": True, "body_match": True, "source_ip": PLAN.target_ip,
        }

    def delivered_mihomo(self, request_id="mihomo-req"):
        return {
            "engine": "mihomo", "tag": "mihomo-xhttp", "network": "xhttp",
            "security": "tls", "request_id": request_id, "delivered": True,
            "status": 200, "request_id_match": True, "body_match": True,
            "source_ip": PLAN.target_ip,
        }

    def test_every_served_outbound_is_warmed_up_and_the_endpoint_must_record_it(self):
        facts, calls = self.run_scope(
            [self.delivered()], [self.delivered_mihomo()],
            diagnostics={"requests": [{"request_id": "xray-req"},
                                      {"request_id": "mihomo-req"}]},
        )
        self.assertTrue(facts["delivered"])
        self.assertEqual(facts["network"], "tcp")
        self.assertEqual(facts["attempt_count"], 2)
        self.assertEqual(facts["pending"], [])
        # Both engines, and no profile limit: the cases that follow assert the
        # whole matrix, so the gate has to wait for the whole matrix.
        self.assertEqual(calls, [("xray", None, True), ("mihomo", None, True)])

    def test_one_outbound_that_never_carried_keeps_the_scope_not_ready(self):
        refused = traffic_probe.refusal(
            "mihomo", {"tag": "mihomo-xhttp", "network": "xhttp", "security": "tls"},
            "mihomo-req", 503, "HTTP 503 without an endpoint report",
        )
        facts, _ = self.run_scope(
            [self.delivered()], [refused],
            diagnostics={"requests": [{"request_id": "xray-req"}]},
        )
        self.assertFalse(facts["delivered"])
        self.assertEqual(facts["pending"], ["mihomo:xhttp/tls"])
        self.assertIn("HTTP 503", facts["reason"])

    def test_a_proxy_that_answers_without_carrying_the_payload_is_not_ready(self):
        facts, _ = self.run_scope([self.delivered()], diagnostics={"requests": []})
        self.assertFalse(facts["delivered"])
        self.assertFalse(facts["recorded"])

    def test_a_refusal_is_reported_as_not_ready_instead_of_an_error(self):
        refused = traffic_probe.refusal(
            "xray", {"tag": "xray-tcp", "network": "tcp"}, "xray-req", None,
            "HTTP 503 without an endpoint report",
        )
        facts, _ = self.run_scope([refused])
        self.assertFalse(facts["delivered"])
        self.assertIn("HTTP 503", facts["reason"])

    def test_the_scope_refuses_to_run_without_a_destination(self):
        with tempfile.TemporaryDirectory() as workdir:
            with self.assertRaises(SystemExit) as caught:
                traffic_probe.warmup("/secrets", "/fixtures/ca/root.pem", "", Path(workdir))
        self.assertIn("destination address is required", str(caught.exception))

    def test_unavailable_receiver_diagnostics_exits_as_probe_error(self):
        with tempfile.TemporaryDirectory() as workdir:
            with mock.patch.object(traffic_probe, "xray_transfers",
                                   lambda *_a, **_k: [self.delivered()]), \
                    mock.patch.object(traffic_probe, "mihomo_transfers",
                                      lambda *_a, **_k: [self.delivered_mihomo()]), \
                    mock.patch.object(
                        traffic_probe, "echo_diagnostics",
                        side_effect=SystemExit("cannot read the endpoint diagnostics"),
                    ):
                with self.assertRaises(SystemExit) as caught:
                    traffic_probe.warmup(
                        "/secrets", "/fixtures/ca/root.pem", "203.0.114.30:18080", Path(workdir),
                    )
        self.assertIn("cannot read the endpoint diagnostics", str(caught.exception))

    def test_malformed_receiver_diagnostics_exits_instead_of_reporting_unready(self):
        for bad_diagnostics in ({}, {"requests": None}, {"requests": "broken"}, []):
            with self.subTest(diagnostics=bad_diagnostics):
                with tempfile.TemporaryDirectory() as workdir:
                    with mock.patch.object(traffic_probe, "xray_transfers",
                                           lambda *_a, **_k: [self.delivered()]), \
                            mock.patch.object(traffic_probe, "mihomo_transfers",
                                              lambda *_a, **_k: [self.delivered_mihomo()]), \
                            mock.patch.object(
                                traffic_probe, "echo_diagnostics",
                                lambda *_a, **_k: bad_diagnostics,
                            ):
                        with self.assertRaises(SystemExit) as caught:
                            traffic_probe.warmup(
                                "/secrets", "/fixtures/ca/root.pem",
                                "203.0.114.30:18080", Path(workdir),
                            )
                self.assertIn("requests list", str(caught.exception))


class LaunchedEngine:
    """The Mihomo process, stood in for by the facts the launch would produce."""

    commands = []

    def __init__(self, command, log_path, pid_path, port, label):
        LaunchedEngine.commands.append((command, port, label))

    def __enter__(self):
        return self

    def __exit__(self, *exception):
        return False


class TestMihomoLaunch(unittest.TestCase):
    """The config Mihomo is started with is the one the preparation wrote."""

    def launched(self, served=SERVED_MIHOMO, destination="203.0.114.30:18080"):
        self.calls: List[tuple] = []
        with tempfile.TemporaryDirectory() as directory:
            workdir = Path(directory)
            ca_file = workdir / "issued-root.pem"
            ca_file.write_text(PEM, encoding="utf-8")
            with contextlib.ExitStack() as stack:
                stack.enter_context(mock.patch.object(
                    traffic_probe.subscription_probe, "read_payload",
                    lambda _payload_dir, _name: served,
                ))
                stack.enter_context(mock.patch.object(traffic_probe, "Engine", LaunchedEngine))
                stack.enter_context(mock.patch.object(
                    traffic_probe, "wait_port", lambda *args, **kwargs: None))
                stack.enter_context(mock.patch.object(
                    traffic_probe, "select_mihomo_proxy",
                    lambda name, port, **kwargs: self.calls.append(("select", name))))
                stack.enter_context(mock.patch.object(
                    traffic_probe, "set_mihomo_mode",
                    lambda port, **kwargs: self.calls.append(("mode", port)) or "global"))
                stack.enter_context(mock.patch.object(
                    traffic_probe, "transfer",
                    lambda port, target, label, engine, *args, **kwargs: {
                        "engine": engine, **label, "request_id": "req-1",
                        "delivered": True, "status": 200,
                        "request_id_match": True, "body_match": True,
                        "source_ip": PLAN.target_ip,
                    },
                ))
                return traffic_probe.mihomo_transfers(
                    "/payload", str(ca_file), destination, workdir,
                )

    def test_the_launched_document_is_read_back_not_trusted_from_the_plan(self):
        transfers = self.launched()
        self.assertEqual(len(transfers), 2, "one transfer per served proxy")
        facts = transfers[0]
        self.assertEqual(facts["mihomo_allow_lan"], "false",
                         "the fact is the scalar the document spells, not a verdict")
        self.assertTrue(str(facts["mihomo_controller"]).startswith("127.0.0.1:"))
        self.assertEqual(facts["mihomo_proxies"], 2)
        self.assertEqual(facts["mihomo_rules"], 1)
        self.assertTrue(facts["mihomo_preserved"])
        listeners = [
            facts[f"mihomo_{name}_port"] for name in ("mixed", "socks", "redir")
            if facts.get(f"mihomo_{name}_port") is not None
        ]
        self.assertEqual(len(set(listeners)), len(listeners))
        self.assertNotIn(7890, listeners, "the Panel's mixed-port is not reused")
        command, port, label = LaunchedEngine.commands[-1]
        self.assertEqual(label, "mihomo")
        self.assertEqual(port, facts["mihomo_mixed_port"],
                         "the engine is waited for on the port it actually bound")
        self.assertEqual(command[0], traffic_probe.MIHOMO_BINARY)
        self.assertIn("-f", command, "the engine is started on the prepared file")

    def test_global_mode_is_set_before_the_first_selection(self):
        # A `mode: rule` document ignores GLOBAL, so a selection made without the
        # mode switch measured whatever outbound the rules chose.
        self.launched()
        kinds = [kind for kind, _value in self.calls]
        self.assertIn("mode", kinds)
        self.assertEqual(kinds[0], "mode", "the first controller call was a selection")
        self.assertEqual(kinds.count("mode"), 1, "the mode was set more than once")
        selected = [value for kind, value in self.calls if kind == "select"]
        self.assertEqual(selected, ["vless-reality", "vless-ws"])

    def test_a_served_document_with_no_proxy_is_refused_before_anything_starts(self):
        with self.assertRaises(SystemExit) as caught:
            self.launched(served="rules:\n  - MATCH,DIRECT\n")
        self.assertIn("declares no proxy", str(caught.exception))


class ScriptedPodman:
    """Podman stub that answers the host-side fetch and the engine's own version."""

    def __init__(self, context, result=None):
        self.context = context
        self.scripts = []
        self.execs = []
        self.result = result or (json.dumps({"subscriptions": {}}), 0)

    def exec_bash(self, name, script, check=True, input_text=None, timeout=300):
        self.scripts.append(script)
        stdout, returncode = self.result
        return subprocess.CompletedProcess(["bash", "-lc", script], returncode, stdout, "")

    def exec(self, name, argv, check=True, input_text=None, timeout=300):
        """The engine container printing the version the matrix pinned for it.

        The case reads the version of the binary that carried the payload, so the
        stub has to answer that read from the manifest rather than from a literal:
        a matrix whose client pin moved would otherwise leave the fake naming the
        build the case no longer expects.
        """
        self.execs.append((name, list(argv)))
        binary = list(argv)[0]
        pinned = next(
            (item["contains"] for item in client_image.engine_list(MATRIX)
             if item["binary"] == binary),
            "",
        )
        return subprocess.CompletedProcess(list(argv), 0, f"{binary} {pinned} (fixture)\n", "")


class StubEngineHost:
    """The installed host, without containers, plus the engine-side probes."""

    def __init__(self, facts=None, returncode=0, stdout=None, bodies=None, vision=False):
        self.target_name = "aio-1"
        self.panel_domain = aio.PANEL_DOMAIN
        self.reality_domain = aio.REALITY_DOMAIN
        self.vision_domain = topology.VISION_DOMAIN if vision else None
        self.plan = PLAN
        self.scopes = []
        self.payload_dirs = []
        self.transfers = []
        self.transfer_hosts = []
        self.transfer_refusals = []
        self.facts = facts
        self.returncode = returncode
        self.stdout = stdout
        self.bodies = bodies or {}

    def engine_client(self):
        return "aio-engines"

    def _probe(self, body, returncode):
        return subprocess.CompletedProcess(
            ["python3", "traffic_probe.py"], returncode, body,
            "" if returncode == 0 else "the endpoint never answered",
        )

    def traffic_facts(self, scope, timeout=900, payload_dir=None):
        self.scopes.append(scope)
        self.payload_dirs.append(payload_dir)
        if scope in self.bodies:
            return self._probe(json.dumps(self.bodies[scope]), 0)
        body = self.stdout if self.stdout is not None else json.dumps(self.facts or {})
        return self._probe(body, self.returncode)

    def node_names(self, node=""):
        if node not in ("", "local"):
            raise topology.TopologyError(f"the test host has one node, not {node!r}")
        return {"dial": self.panel_domain, "reality": self.reality_domain,
                "vision": self.vision_domain or ""}

    def node_data_ip(self, node=""):
        if node not in ("", "local"):
            raise topology.TopologyError(f"the test host has one node, not {node!r}")
        return str(self.plan.data_target_ip)

    def transfer_facts(self, engine, network, security, timeout=300, host="", expect_refusal=False):
        self.transfers.append((engine, network, security))
        self.transfer_hosts.append(host)
        self.transfer_refusals.append(expect_refusal)
        body = self.stdout if self.stdout is not None else json.dumps(self.facts or {})
        return self._probe(body, self.returncode)


def data_plane_facts(**overrides):
    """What the transfer scope prints for one fully recorded matrix tuple."""
    facts = {
        "outbounds": 1,
        "engine": "xray",
        "tag": "proxy",
        "server": topology.PANEL_DOMAIN,
        "network": "tcp",
        "security": "reality",
        "sni": topology.REALITY_DOMAIN,
        "status": 200,
        "delivered": True,
        "request_id_match": True,
        "body_match": True,
        "source_ip": PLAN.data_target_ip,
        "connect_budget_seconds": traffic_probe.connect_budget_seconds(),
        "transfer_budget_seconds": traffic_probe.REQUEST_TIMEOUT_SECONDS,
        "reason": "",
    }
    facts.update(overrides)
    if facts["engine"] == "mihomo":
        for key, value in {
            "mihomo_allow_lan": "false",
            "mihomo_controller": "127.0.0.1:39090",
            "mihomo_mixed_port": 7890,
            "mihomo_socks_port": 7891,
            "mihomo_redir_port": 7892,
            "mihomo_proxies": 2,
            "mihomo_rules": 1,
            "mihomo_preserved": True,
        }.items():
            facts.setdefault(key, value)
    return facts


CLIENT_ADDRESS = "198.51.100.77"


class StubIngress:
    """The packet bracket as these cases see it, without containers.

    The container plumbing — the probe, the pipes, the verdict branches — is held
    by ``tests/test_podman_ingress.py``. What a case here depends on is that the
    request is bracketed at all, so the stub runs the request and answers with one
    host that saw it from the address that host reports.
    """

    @staticmethod
    def bracket(request, inbound, node="", window=0):
        return ingress.Measurement(
            port=ingress.listener_port(inbound),
            intended="local",
            client=CLIENT_ADDRESS,
            captures={"local": {
                "captured": 3, "sources": {CLIENT_ADDRESS: 3},
                "stopped_by": "harness", "drops": 0,
            }},
            request=request(),
        )

    @staticmethod
    def empty(request, inbound, node="", window=0):
        """The same bracket with a capture that started and counted no segment."""
        return ingress.Measurement(
            port=ingress.listener_port(inbound),
            intended="local",
            client=CLIENT_ADDRESS,
            addresses={"local": CLIENT_ADDRESS},
            captures={"local": {
                "captured": 0, "sources": {}, "stopped_by": "harness", "drops": 0,
            }},
            request=request(),
        )


def installed_product(context, facts=None, returncode=0, stdout=None, bodies=None, vision=False):
    podman = ScriptedPodman(context)
    product = aio.AioProduct(podman, vision=vision)
    product.host = StubEngineHost(
        facts=facts, returncode=returncode, stdout=stdout, bodies=bodies, vision=vision,
    )
    product.outcome = topology.InstallOutcome(0, "", "", 1.0, "install")
    # What the install read out of `rw-core version`: the tuple compares the client
    # core with the core its node deployed, so the fake has to name that core.
    product.server_core_version = matrix.product(MATRIX).get("xray_version", "")
    product.bracket_request = StubIngress.bracket
    return product, podman


class TestDataPlaneCase(unittest.TestCase):
    """AIO-DP-<inbound>-<client>: one matrix tuple, proven by the endpoint."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.context = RunContext(
            topology="aio",
            artifact_root=Path(self.tmp.name),
            budget_seconds=900,
            run_id="podman-data-plane-test-000000",
        )
        self.addCleanup(self.context.run_cleanup)

    def inbound(self, inbound_id):
        return matrix.inbound(MATRIX, inbound_id)

    def run_case(self, inbound_id="REALITY", client="xray", facts=None, **product_kwargs):
        inbound = self.inbound(inbound_id)
        if facts is None:
            facts = data_plane_facts(
                engine=client,
                network=str(inbound["transport"]),
                security=str(inbound["security"]),
                sni=served_sni(inbound),
            )
        product, podman = installed_product(self.context, facts=facts, **product_kwargs)
        evidence = aio.case_data_plane(product, inbound, client)
        return evidence, product, podman

    def reject(self, expected, inbound_id="REALITY", client="xray", facts=None, **kwargs):
        inbound = self.inbound(inbound_id)
        defaults = {
            "engine": client,
            "network": str(inbound["transport"]),
            "security": str(inbound["security"]),
            "sni": served_sni(inbound),
        }
        defaults.update(kwargs)
        data = data_plane_facts(**defaults)
        if facts is not None:
            data = facts
        product, _ = installed_product(self.context, facts=data)
        with self.assertRaises(AssertionError) as caught:
            aio.case_data_plane(product, self.inbound(inbound_id), client)
        self.assertIn(expected, str(caught.exception))

    def test_the_case_accepts_a_tuple_the_endpoint_fully_recorded(self):
        evidence, product, podman = self.run_case()
        self.assertEqual(evidence["inbound"], "REALITY")
        self.assertEqual(evidence["client"], "xray")
        self.assertEqual(evidence["transport"], "tcp/reality")
        self.assertEqual(evidence["tag"], "proxy")
        self.assertEqual(evidence["sni"], topology.REALITY_DOMAIN)
        self.assertEqual(evidence["status"], 200)
        self.assertEqual(evidence["source_ip"], PLAN.data_target_ip)
        self.assertEqual(evidence["server"], topology.PANEL_DOMAIN)
        self.assertEqual(evidence["outbounds"], 1)
        self.assertNotIn("node", evidence, "a single-node run has no node to name")
        self.assertEqual(product.host.transfers, [("xray", "tcp", "reality")])
        self.assertEqual(product.host.transfer_hosts, [topology.PANEL_DOMAIN],
                         "the probe is narrowed to the one node's own dial name")
        self.assertIn("--scope subscriptions", podman.scripts[0])
        for value in evidence.values():
            self.assertIsInstance(
                value, (str, int, float, bool, type(None)),
                "evidence is flattened to strings by the runner, so it must hold primitives",
            )

    def test_the_matrix_decides_the_transport_and_security_the_probe_runs(self):
        evidence, product, _ = self.run_case(inbound_id="XHTTP", client="mihomo")
        self.assertEqual(product.host.transfers, [("mihomo", "xhttp", "tls")])
        self.assertEqual(evidence["transport"], "xhttp/tls")
        self.assertEqual(evidence["sni"], topology.PANEL_DOMAIN)

    def test_the_vision_tuple_is_served_under_the_vision_domain(self):
        facts = data_plane_facts(
            engine="mihomo", network="tcp", security="tls", sni=topology.VISION_DOMAIN,
            server=topology.VISION_DOMAIN,
        )
        evidence, product, _ = self.run_case(
            inbound_id="VISION", client="mihomo", facts=facts, vision=True,
        )
        self.assertEqual(product.inbound_count, 6)
        self.assertEqual(product.host.transfers, [("mihomo", "tcp", "tls")])
        self.assertEqual(product.host.transfer_hosts, [topology.VISION_DOMAIN],
                         "the Vision inbound is dialled by its own name")
        self.assertEqual(evidence["sni"], topology.VISION_DOMAIN)

    def test_the_case_fails_when_the_tuple_matches_more_than_one_outbound(self):
        self.reject("expected exactly one", outbounds=2)

    def test_a_capture_that_saw_nothing_leaves_its_account_beside_the_verdict(self):
        # The runner attaches evidence only to a passing case, so an empty capture
        # would reach a reader as one sentence and no account of what each probe
        # printed — which is the state a red run cannot be diagnosed from.
        product, _ = installed_product(self.context, facts=data_plane_facts(
            engine="xray", network="tcp", security="reality", sni=served_sni(self.inbound("REALITY")),
        ))
        product.bracket_request = StubIngress.empty
        with self.assertRaises(CaseIncomplete) as caught:
            aio.case_data_plane(product, self.inbound("REALITY"), "xray")
        self.assertIn("captured nothing on port 443", str(caught.exception))
        name = "evidence/aio-dp-reality-xray-ingress.txt"
        self.assertIn(name, self.context.evidence_files,
                      "the file a red case wrote has to be listed on the case")
        account = (self.context.artifact_dir / name).read_text(encoding="utf-8")
        self.assertIn("verdict: INCOMPLETE", account)
        self.assertIn("captured nothing on port 443", account)
        self.assertIn(f"client: {CLIENT_ADDRESS}", account)
        self.assertIn('"captured": 0', account, "the probe's own summary is what a reader needs")
        self.assertIn('"stopped_by": "harness"', account)
        self.assertIn(f"request.source_ip: {PLAN.data_target_ip}", account)

    def test_a_passing_tuple_leaves_no_account_file(self):
        self.run_case()
        self.assertEqual(
            [name for name in self.context.evidence_files if name.endswith("-ingress.txt")], [],
            "a passing tuple's measurement is its evidence, not a file",
        )

    def test_a_client_core_that_differs_from_the_deployed_core_fails_the_tuple(self):
        # The node that served the tuple names its core; a client running another
        # build is the mismatch this comparison exists for, so the drift is made
        # impossible to confuse with the pin rather than merely different.
        product, _ = installed_product(self.context, facts=data_plane_facts(
            engine="xray", network="tcp", security="reality", sni=served_sni(self.inbound("REALITY")),
        ))
        drifted = f"{matrix.product(MATRIX)['xray_version']}-drifted"
        with self.assertRaises(AssertionError) as caught:
            aio.case_data_plane(product, self.inbound("REALITY"), "xray", deployed_core=drifted)
        self.assertIn("ran an unmatched core", str(caught.exception))

    def test_a_tuple_whose_node_core_was_never_read_fails_before_the_payload(self):
        product, _ = installed_product(self.context, facts=data_plane_facts(
            engine="xray", network="tcp", security="reality", sni=served_sni(self.inbound("REALITY")),
        ))
        product.server_core_version = ""
        with self.assertRaises(AssertionError) as caught:
            aio.case_data_plane(product, self.inbound("REALITY"), "xray")
        self.assertIn("was never read", str(caught.exception))

    def test_the_case_fails_when_the_payload_never_reached_the_endpoint(self):
        self.reject("never reached the controlled endpoint: connection refused",
                    delivered=False, status=None, reason="connection refused")

    def test_the_case_fails_when_the_endpoint_rejected_the_transfer(self):
        self.reject("instead of 200", status=502)

    def test_the_case_fails_when_the_request_id_was_not_echoed(self):
        self.reject("did not echo the REALITY request id", request_id_match=False)

    def test_the_case_fails_when_the_payload_digest_did_not_match(self):
        self.reject("did not receive the exact REALITY payload", body_match=False)

    def test_the_case_fails_when_the_transfer_left_from_the_client(self):
        self.reject("did not traverse the product", source_ip=PLAN.engine_client_ip)

    def test_the_case_fails_when_the_outbound_carries_another_inbounds_sni(self):
        self.reject(
            f"carries SNI {topology.PANEL_DOMAIN!r} instead of the {topology.REALITY_DOMAIN!r}",
            sni=topology.PANEL_DOMAIN,
        )

    def test_the_case_fails_when_the_outbound_dials_another_nodes_name(self):
        self.reject(
            f"dials {topology.NODE_DOMAIN!r} instead of {topology.PANEL_DOMAIN!r}",
            server=topology.NODE_DOMAIN,
        )

    def test_the_case_records_the_budgets_it_ran_under(self):
        evidence, _product, _podman = self.run_case()
        self.assertEqual(evidence["connect_budget_seconds"], 15)
        self.assertEqual(evidence["transfer_budget_seconds"], 30)
        self.assertNotIn("mihomo_allow_lan", evidence,
                         "an xray tuple has no Mihomo config to report")

    def test_the_case_fails_when_the_handshake_budget_is_below_the_resolver_floor(self):
        self.reject("below the 10s a resolver stall needs", connect_budget_seconds=5)

    def test_the_case_fails_when_the_handshake_gets_less_than_half_the_request(self):
        self.reject("less than half of it", connect_budget_seconds=15, transfer_budget_seconds=60)

    def test_the_mihomo_case_records_the_listeners_it_launched(self):
        evidence, _product, _podman = self.run_case(inbound_id="XHTTP", client="mihomo")
        self.assertEqual(evidence["mihomo_allow_lan"], "false")
        self.assertEqual(evidence["mihomo_controller"], "127.0.0.1:39090")
        self.assertEqual(evidence["mihomo_mixed_port"], 7890)
        self.assertEqual(evidence["mihomo_proxies"], 2)
        self.assertEqual(evidence["mihomo_rules"], 1)

    def test_the_mihomo_case_fails_when_the_launched_config_allows_lan(self):
        self.reject("declares allow-lan 'true'", inbound_id="XHTTP", client="mihomo",
                    engine="mihomo", mihomo_allow_lan="true")

    def test_the_mihomo_case_fails_when_the_controller_is_not_on_loopback(self):
        self.reject("instead of 127.0.0.1", inbound_id="XHTTP", client="mihomo",
                    engine="mihomo", mihomo_controller="0.0.0.0:9090")

    def test_the_mihomo_case_fails_when_the_served_rules_were_not_preserved(self):
        self.reject("does not preserve every served proxy, group and rule",
                    inbound_id="XHTTP", client="mihomo", engine="mihomo", mihomo_preserved=False)

    def test_the_mihomo_case_fails_when_two_listeners_share_a_port(self):
        self.reject("share a port", inbound_id="XHTTP", client="mihomo",
                    engine="mihomo", mihomo_socks_port=7890)

    def test_the_case_fails_when_it_names_a_node_the_topology_does_not_have(self):
        product, _ = installed_product(self.context, facts=data_plane_facts())
        with self.assertRaises(topology.TopologyError) as caught:
            aio.case_data_plane(product, self.inbound("REALITY"), "xray", node="node")
        self.assertIn("has one node, not 'node'", str(caught.exception))

    def test_the_case_fails_when_the_probe_exits_non_zero(self):
        product, _ = installed_product(self.context, returncode=1)
        with self.assertRaises(AssertionError) as caught:
            aio.case_data_plane(product, self.inbound("REALITY"), "xray")
        self.assertIn("transfer probe exited 1", str(caught.exception))
        self.assertIn("the endpoint never answered", str(caught.exception))

    def test_the_case_fails_when_the_probe_prints_no_json(self):
        product, _ = installed_product(self.context, stdout="outbounds: 1")
        with self.assertRaises(AssertionError) as caught:
            aio.case_data_plane(product, self.inbound("REALITY"), "xray")
        self.assertIn("did not print JSON", str(caught.exception))

    def test_the_case_is_blocked_when_the_payloads_were_never_fetched(self):
        product, podman = installed_product(self.context, facts=data_plane_facts())
        product._subscription_error = "the subscription probe exited 1"
        with self.assertRaises(CaseBlocked) as caught:
            aio.case_data_plane(product, self.inbound("REALITY"), "xray")
        self.assertIn("SUB-SERVED", str(caught.exception))
        self.assertEqual(podman.scripts, [])
        self.assertEqual(product.host.transfers, [])

    def test_the_case_records_its_own_verdict_for_the_count_case(self):
        product, _ = installed_product(self.context, facts=data_plane_facts())
        aio._data_plane_case(product, self.inbound("REALITY"), "xray")
        self.assertEqual(product.data_plane_results["AIO-DP-REALITY-xray"], "PASS")

        failing, _ = installed_product(self.context, facts=data_plane_facts(outbounds=2))
        with self.assertRaises(AssertionError):
            aio._data_plane_case(failing, self.inbound("REALITY"), "xray")
        self.assertEqual(failing.data_plane_results["AIO-DP-REALITY-xray"], "FAIL")


class TestMatrixCase(unittest.TestCase):
    """AIO-MATRIX: the positive cases are exactly the matrix tuples for the run."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.context = RunContext(
            topology="aio",
            artifact_root=Path(self.tmp.name),
            budget_seconds=900,
            run_id="podman-matrix-test-000000",
        )
        self.addCleanup(self.context.run_cleanup)

    def expected_ids(self, product):
        return [
            matrix.case_id(product.matrix, "aio", str(inbound["id"]), client)
            for inbound, client in matrix.tuples(product.matrix, product.vision)
        ]

    def product(self, vision=False, declared=None, results=None):
        product, _ = installed_product(self.context, vision=vision)
        expected = self.expected_ids(product)
        product.declare_data_plane(expected if declared is None else declared)
        product.data_plane_results = dict(
            results if results is not None else {case_id: "PASS" for case_id in expected}
        )
        return product, expected

    def reject(self, expected_text, vision=False, declared=None, results=None):
        product, _ = self.product(vision=vision, declared=declared, results=results)
        with self.assertRaises(AssertionError) as caught:
            aio.case_matrix(product)
        self.assertIn(expected_text, str(caught.exception))

    def test_the_vision_less_run_owes_the_ten_non_optional_tuples(self):
        product, expected = self.product()
        evidence = aio.case_matrix(product)
        self.assertEqual(len(expected), 10)
        self.assertEqual(evidence["vision"], "disabled")
        self.assertEqual(evidence["inbounds"], 5)
        self.assertEqual(evidence["clients"], 2)
        self.assertEqual(evidence["expected_positive_cases"], 10)
        self.assertEqual(evidence["declared_cases"], 10)
        self.assertEqual(evidence["executed_cases"], 10)
        self.assertEqual(evidence["passed_cases"], 10)

    def test_the_vision_run_owes_twelve_tuples(self):
        product, expected = self.product(vision=True)
        evidence = aio.case_matrix(product)
        self.assertEqual(len(expected), 12)
        self.assertIn("AIO-DP-VISION-xray", expected)
        self.assertIn("AIO-DP-VISION-mihomo", expected)
        self.assertEqual(evidence["vision"], "enabled")
        self.assertEqual(evidence["inbounds"], 6)
        self.assertEqual(evidence["expected_positive_cases"], 12)

    def test_a_declared_case_the_matrix_never_enumerates_fails_the_run(self):
        _, expected = self.product()
        self.reject("unexplained ['AIO-DP-REALITY-singbox']",
                    declared=expected + ["AIO-DP-REALITY-singbox"])

    def test_a_matrix_tuple_the_suite_never_declared_fails_the_run(self):
        _, expected = self.product()
        self.reject("missing ['AIO-DP-WS-mihomo']", declared=[case_id for case_id in expected
                                                             if case_id != "AIO-DP-WS-mihomo"])

    def test_a_declared_case_that_produced_no_result_fails_the_run(self):
        results = {case_id: "PASS" for case_id in self.expected_ids(self.product()[0])}
        del results["AIO-DP-XHTTP-xray"]
        self.reject("produced no result: AIO-DP-XHTTP-xray", results=results)

    def test_a_failed_tuple_fails_the_run_even_when_the_count_matches(self):
        results = {case_id: "PASS" for case_id in self.expected_ids(self.product()[0])}
        results["AIO-DP-REALITY-mihomo"] = "FAIL"
        self.reject("did not pass: AIO-DP-REALITY-mihomo", results=results)

    def test_a_case_outside_the_matrix_is_not_counted_as_a_green_one(self):
        _, expected = self.product()
        results = {case_id: "PASS" for case_id in expected}
        results["AIO-DP-EXTRA-xray"] = "PASS"
        self.reject("but the matrix declares 10", results=results)

    def test_a_matrix_count_its_own_inbounds_do_not_produce_fails_the_run(self):
        product, _ = self.product()
        product.matrix["topologies"]["aio"]["positive_case_counts"]["disabled"] = 9
        with self.assertRaises(AssertionError) as caught:
            aio.case_matrix(product)
        self.assertIn("declares 9 positive case(s)", str(caught.exception))

    def test_the_suite_declares_one_case_per_matrix_tuple_and_the_count_case(self):
        cases = {case.id: case for case in aio.cases(ScriptedPodman(self.context))}
        expected = {
            matrix.case_id(MATRIX, "aio", str(inbound["id"]), client)
            for inbound, client in matrix.tuples(MATRIX, vision=False)
        }
        data_plane = {case_id for case_id in cases if case_id.startswith("AIO-DP-")}
        self.assertEqual(data_plane, expected)
        self.assertNotIn("AIO-TRAFFIC", cases)
        self.assertIn("AIO-MATRIX", cases)
        self.assertEqual(cases["AIO-MATRIX"].timeout_seconds, 120)
        for case_id in data_plane:
            self.assertEqual(cases[case_id].timeout_seconds, aio.DATA_PLANE_TIMEOUT_SECONDS)

    def test_the_suite_declares_the_vision_tuples_only_when_vision_is_selected(self):
        cases = {case.id: case for case in aio.cases(ScriptedPodman(self.context), vision=True)}
        expected = {
            matrix.case_id(MATRIX, "aio", str(inbound["id"]), client)
            for inbound, client in matrix.tuples(MATRIX, vision=True)
        }
        self.assertEqual(len(expected), 12)
        self.assertEqual({case_id for case_id in cases if case_id.startswith("AIO-DP-")}, expected)



class InterruptedTrafficHost(StubEngineHost):
    """The positive matrix once interrupted, as a lost race against the Panel leaves it.

    The probe exits without facts the way it does when the Panel re-pushes the
    node's users between the send and the endpoint report, so a case that read the
    first attempt as a verdict would call access it had not revoked yet a refusal.
    """

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.traffic_calls = 0

    def traffic_facts(self, scope, timeout=900, payload_dir=None):
        self.scopes.append(scope)
        self.payload_dirs.append(payload_dir)
        if scope == "traffic":
            self.traffic_calls += 1
            if self.traffic_calls == 1:
                return self._probe("", 1)
        return self._probe(json.dumps(self.bodies[scope]), 0)


class TestRevocationCase(unittest.TestCase):
    """AIO-REVOKE judges revocation by what the endpoint refused to record."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.context = RunContext(
            topology="aio",
            artifact_root=Path(self.tmp.name),
            budget_seconds=900,
            run_id="podman-revoke-test-000000",
        )
        self.addCleanup(self.context.run_cleanup)

    def issue(self):
        return {
            "squad_requested": True,
            "create_status": 201,
            "created_id_present": True,
            "created_short_uuid_length": 16,
            "patch_status": 200,
            "patch_visible": True,
            "representations": {name: {"status": 200, "bytes": 512} for name in aio.REPRESENTATIONS},
            "credential_digest": "a" * 64,
        }

    def applied(self):
        return {
            "revoke_status": 200,
            "revoked_at_present": True,
            "short_uuid_length": 16,
            "short_uuid_rotated": True,
            "status_field": "revoked",
            "readback_status": 200,
            "old_subscription_status": 404,
            "new_subscription_status": 200,
            "credential_digest": "b" * 64,
            "credential_digest_changed": True,
        }

    def cleanup_facts(self):
        return {"delete_status": 204, "after_delete_status": 404}

    def revoked_facts(self):
        inbounds = matrix.inbounds(MATRIX, vision=False)
        attempts = [{"engine": engine, "tag": f"{engine}-tcp", "network": "tcp",
                     "request_id": f"{engine}-req", "delivered": False, "status": None,
                     "reason": "ConnectionRefusedError"}
                    for engine in aio.TRAFFIC_ENGINES for _ in inbounds]
        return {
            "attempts": attempts,
            "attempt_count": len(attempts),
            "engines": sorted(aio.TRAFFIC_ENGINES),
            "networks": sorted({str(inbound["transport"]) for inbound in inbounds}),
            "refused": len(attempts),
            "delivered": 0,
            "rounds": 2,
            "endpoint_records": 0,
            "recorded_request_ids": 0,
        }

    def run_case(self, positive=None, negative=None, steps=None, calls=None, readiness=None,
                 expected_sources=None, host_class=None):
        overrides = steps or {}
        bodies = {
            "warmup": readiness or {
                "delivered": True, "engine": "xray", "network": "tcp",
                "status": 200, "reason": "", "recorded": True,
            },
            "traffic": traffic_facts() if positive is None else positive,
            "revoked": self.revoked_facts() if negative is None else negative,
        }
        product, _ = installed_product(self.context, bodies=bodies)
        if host_class is not None:
            product.host = host_class(bodies=bodies)
        answers = {
            "issue": self.issue(),
            "apply": self.applied(),
            "cleanup": self.cleanup_facts(),
        }
        if calls is None:
            calls = []

        def probe(_product, _case_id, _scope, extra=""):
            step = extra.split("--step ")[1].split()[0]
            calls.append(step)
            return {"revocation": dict(answers[step], **overrides.get(step, {}))}

        with mock.patch.object(aio, "panel_probe", probe):
            return aio.case_revocation(
                product, expected_sources=expected_sources,
            ), calls, product

    def reject(self, expected, **kwargs):
        # A counter-example is judged on the matrix the probe reported, so the
        # retry deadline is spent in one attempt here: what the case says about a
        # wrong transfer count must not wait two minutes to be said.
        with mock.patch.object(aio, "REVOCATION_TRANSFER_TIMEOUT_SECONDS", 0):
            with self.assertRaises(AssertionError) as caught:
                self.run_case(**kwargs)
        self.assertIn(expected, str(caught.exception))

    def test_the_case_accepts_access_the_endpoint_refused_to_record(self):
        facts, calls, product = self.run_case()
        self.assertEqual(calls, ["issue", "apply", "cleanup"])
        self.assertEqual(product.host.scopes, ["warmup", "traffic", "revoked"])
        self.assertEqual(
            product.host.payload_dirs, [f"{topology.SECRETS_MOUNT}/revoke"] * 3,
            "every traffic scope replays the payload captured before the revocation, "
            "through the mount the engine client actually sees",
        )
        self.assertEqual(facts["revoke_status"], 200)
        self.assertEqual(facts["old_subscription_status"], 404)
        self.assertEqual(facts["revoked_delivered"], 0)
        self.assertEqual(facts["recorded_request_ids"], 0)
        self.assertTrue(facts["credential_digest_changed"])

    def test_the_case_waits_for_the_issued_client_before_transferring(self):
        readiness = {"delivered": False, "engine": "xray", "network": "tcp",
                     "status": None, "reason": "HTTP 503 without an endpoint report",
                     "recorded": False}
        with mock.patch.object(aio, "wait_until", lambda predicate, *args, **kwargs: predicate()):
            with self.assertRaises(AssertionError) as caught:
                self.run_case(readiness=readiness)
        message = str(caught.exception)
        self.assertIn("not every served outbound carried a payload", message)
        self.assertIn("HTTP 503 without an endpoint report", message)

    def test_the_positive_matrix_is_re_run_when_the_probe_reported_nothing(self):
        with mock.patch.object(aio, "REVOCATION_TRANSFER_INTERVAL_SECONDS", 0):
            facts, calls, product = self.run_case(host_class=InterruptedTrafficHost)
        self.assertEqual(
            product.host.scopes, ["warmup", "traffic", "traffic", "revoked"],
            "the interrupted matrix is taken again before anything is revoked",
        )
        self.assertEqual(facts["positive_attempts"], 2)
        self.assertEqual(facts["positive_transfer_count"], len(traffic_facts()["transfers"]))
        self.assertEqual(calls, ["issue", "apply", "cleanup"])
        self.assertEqual(facts["revoked_delivered"], 0)

    def test_the_case_fails_when_the_client_could_not_be_created(self):
        self.reject("instead of 201", steps={"issue": {"create_status": 409}})

    def test_the_case_fails_when_the_client_got_no_squad(self):
        self.reject("no 'Default MVP Squad'", steps={"issue": {"squad_requested": False}})

    def test_the_case_fails_when_the_traffic_limit_was_not_updated(self):
        self.reject("PATCH /api/users/{id} returned 500", steps={"issue": {"patch_status": 500}})

    def test_the_case_fails_when_a_representation_was_not_served(self):
        representations = {name: {"status": 200} for name in aio.REPRESENTATIONS}
        representations["mihomo"] = {"status": 500}
        self.reject("not served: mihomo", steps={"issue": {"representations": representations}})

    def test_the_case_fails_when_the_issued_client_could_not_transfer(self):
        data = traffic_facts()
        data["transfer_count"] = 4
        self.reject("transferred through 4 transports", positive=data)

    def test_the_case_fails_when_the_issued_payload_left_from_the_client(self):
        data = traffic_facts()
        data["source_ips"] = [PLAN.engine_client_ip]
        self.reject("instead of the node egress addresses", positive=data)

    def test_the_case_fails_when_the_payload_left_from_a_node_outside_the_cluster(self):
        data = traffic_facts()
        self.reject("instead of the node egress addresses",
                    positive=data, expected_sources=[PLAN.data_node_ip])

    def test_the_case_fails_when_the_revoke_action_was_refused(self):
        self.reject("actions/revoke returned 500", steps={"apply": {"revoke_status": 500}})

    def test_the_case_fails_when_no_revocation_was_recorded(self):
        self.reject("no subRevokedAt", steps={"apply": {"revoked_at_present": False}})

    def test_the_case_fails_when_the_old_subscription_still_answers(self):
        self.reject("still answers with 200", steps={"apply": {"old_subscription_status": 200}})

    def test_the_case_fails_when_the_credentials_were_not_rotated(self):
        self.reject("same credentials as before", steps={"apply": {"credential_digest_changed": False}})

    def test_the_case_fails_when_revoked_access_still_delivered(self):
        data = self.revoked_facts()
        data["delivered"] = 1
        data["refused"] = data["attempt_count"] - 1
        self.reject("still delivered a payload", negative=data)

    def test_the_case_fails_when_the_endpoint_recorded_a_revoked_request(self):
        data = self.revoked_facts()
        data["recorded_request_ids"] = 1
        self.reject("recorded a request sent with revoked access", negative=data)

    def test_the_case_fails_when_the_revoked_scope_attempted_fewer_transports(self):
        data = self.revoked_facts()
        data["attempt_count"] = 4
        data["refused"] = 4
        self.reject("exercised 4 transports", negative=data)

    def test_the_case_fails_when_the_client_was_not_deleted(self):
        self.reject("instead of 204", steps={"cleanup": {"delete_status": 500}})

    def test_the_client_is_deleted_even_when_the_positive_run_failed(self):
        data = traffic_facts()
        data["transfer_count"] = 0
        calls = []
        # The retry window is spent in a single attempt here; this test is about
        # the cleanup, not about how long the case waits before it gives up.
        with mock.patch.object(aio, "REVOCATION_TRANSFER_TIMEOUT_SECONDS", 0):
            with self.assertRaises(AssertionError) as caught:
                self.run_case(positive=data, calls=calls)
        self.assertIn("transferred through 0 transports", str(caught.exception))
        self.assertEqual(calls, ["issue", "cleanup"],
                         "the failed run must still delete the client it created")

    def test_the_case_is_part_of_the_aio_suite_with_its_own_budget(self):
        podman = ScriptedPodman(self.context)
        cases = {case.id: case for case in aio.cases(podman)}
        self.assertIn("AIO-REVOKE", cases)
        self.assertEqual(cases["AIO-REVOKE"].topology, "aio")
        self.assertEqual(cases["AIO-REVOKE"].timeout_seconds,
                         aio.TUNNEL_READY_TIMEOUT_SECONDS + 2 * aio.TRAFFIC_TIMEOUT_SECONDS
                         + aio.REVOCATION_TRANSFER_TIMEOUT_SECONDS)


class RecordingPodman:
    """Podman stub for the topology wiring: no container is really created."""

    def __init__(self):
        self.artifacts = Path(tempfile.mkdtemp(prefix="gowave-traffic-topology-"))
        self.context = RunContext(topology="aio", artifact_root=self.artifacts, budget_seconds=3600)
        self.networks = []
        self.connects = []
        self.volumes = []
        self.runs = []
        self.builds = []
        self.execs = []
        self.waits = []

    def network_subnets(self):
        return []

    def network_create(self, name, subnet=None, disable_dns=False, internal=False):
        self.networks.append((name, subnet, disable_dns, internal))
        return name

    def network_connect(self, name, network, ip=None):
        self.connects.append((name, network, ip))
        return name

    def volume_create(self, name):
        self.volumes.append(name)
        return name

    def volume_mountpoint(self, name):
        mountpoint = self.context.secret_dir / "volumes" / name
        mountpoint.mkdir(parents=True, exist_ok=True)
        return mountpoint

    def run(self, **kwargs):
        self.runs.append(kwargs)
        return kwargs["name"]

    def build(self, tag, base_alias, containerfile, context_dir=None, build_args=None):
        self.builds.append({
            "tag": tag,
            "base_alias": base_alias,
            "containerfile": Path(containerfile),
            "context_dir": Path(context_dir),
            "build_args": dict(build_args or {}),
        })
        return tag

    def wait_tcp(self, name, host, port, timeout_seconds=60):
        self.waits.append((name, host, port))

    def wait_systemd(self, name, timeout_seconds=90):
        self.waits.append((name, "systemd"))
        return "running"

    def exec(self, name, argv, check=True, input_text=None, timeout=300):
        self.execs.append((name, list(argv)))
        if len(argv) == 3 and argv[2] == target_image.cleanliness_probe():
            return subprocess.CompletedProcess(
                argv, 0, "init=systemd\nsystemd=systemd 255\nsshd=active\nstand=dbus\nstand=openssh-server\nstand=systemd\nstand=systemd-sysv\n", ""
            )
        return subprocess.CompletedProcess(argv, 0, "{}", "")

    def exec_bash(self, name, script, check=True, input_text=None, timeout=300):
        return subprocess.CompletedProcess(["bash", "-lc", script], 0, "install ok", "")


def run_for(runs, name):
    for kwargs in runs:
        if kwargs["name"] == name:
            return kwargs
    raise AssertionError(f"{name} was not started: {[item['name'] for item in runs]}")


class TestTrafficTopology(unittest.TestCase):
    """The endpoint the payloads must reach, and the client that sends them."""

    def setUp(self):
        self.podman = RecordingPodman()
        self.addCleanup(self.podman.context.run_cleanup)
        self.instance = topology.AioTopology(self.podman, egress_resolvers=["192.0.2.53"])
        self.leaf_dir = Path(tempfile.mkdtemp(prefix="gowave-traffic-leaf-"))
        self.addCleanup(self._remove_leaf)
        leaf = {}
        for name in (topology.ECHO_CERT_NAME, topology.ECHO_KEY_NAME):
            path = self.leaf_dir / name
            path.write_text(f"leaf {name}", encoding="utf-8")
            leaf[name] = path
        self.leaf = {"cert": leaf[topology.ECHO_CERT_NAME], "key": leaf[topology.ECHO_KEY_NAME]}
        for target, value in (
            (acme_fixture.AcmeFixture, "issued_root"),
            (acme_fixture.AcmeFixture, "wait_ready"),
            (acme_fixture, "generate_leaf"),
        ):
            patcher = mock.patch.object(target, value, return_value=self._stub_value(value))
            patcher.start()
            self.addCleanup(patcher.stop)
        with mock.patch.object(topology, "NETWORK_RESERVATION_LOCK", self.leaf_dir / "networks.lock"):
            self.instance.create()

    def _stub_value(self, name):
        if name == "issued_root":
            return PEM
        if name == "wait_ready":
            return None
        return self.leaf

    def _remove_leaf(self):
        for item in sorted(self.leaf_dir.rglob("*"), reverse=True):
            item.unlink(missing_ok=True)
        self.leaf_dir.rmdir()

    def test_the_endpoint_is_a_controlled_fixture_on_the_run_network(self):
        echo = run_for(self.podman.runs, self.instance.echo_name)
        self.assertEqual(echo["image_alias"], topology.FIXTURE_IMAGE)
        self.assertFalse(echo["privileged"])
        self.assertEqual(echo["systemd"], "false")
        self.assertEqual(echo["aliases"], (topology.ECHO_HOST,))
        self.assertIn(f"{self.instance._ca_dir}:{topology.CA_MOUNT}:ro,Z", echo["volumes"])
        self.assertIn(f"{self.instance.echo_dir}:{topology.ECHO_MOUNT}:Z", echo["volumes"])
        command = echo["command"]
        self.assertEqual(command[:2], ("python3", topology.ECHO_FIXTURE_SCRIPT))
        self.assertEqual(command[command.index("--http-port") + 1], str(topology.ECHO_HTTP_PORT))
        self.assertEqual(command[command.index("--https-port") + 1], str(topology.ECHO_HTTPS_PORT))
        self.assertEqual(command[command.index("--control") + 1], f"{topology.ECHO_MOUNT}/control.json")
        self.assertEqual(command[command.index("--log") + 1], f"{topology.ECHO_MOUNT}/requests.jsonl")
        self.assertEqual(command[command.index("--cert") + 1],
                         f"{topology.CA_MOUNT}/{topology.ECHO_CERT_NAME}")
        self.assertEqual(command[command.index("--key") + 1],
                         f"{topology.CA_MOUNT}/{topology.ECHO_KEY_NAME}")
        extra = echo["extra_args"]
        self.assertEqual(extra[extra.index("--ip") + 1], self.instance.plan.echo_ip)
        self.assertEqual(extra[extra.index("--dns") + 1], self.instance.plan.dns_ip)
        self.assertIn(
            (self.instance.echo_name, "127.0.0.1", topology.ECHO_HTTP_PORT),
            self.podman.waits,
        )

    def test_the_endpoint_leaf_is_issued_by_the_fixture_ca(self):
        for leaf_name, copied_name, mode in (
            ("cert", topology.ECHO_CERT_NAME, 0o644),
            ("key", topology.ECHO_KEY_NAME, 0o600),
        ):
            path = self.instance._ca_dir / copied_name
            self.assertTrue(path.exists())
            self.assertEqual(path.read_text(encoding="utf-8"),
                             self.leaf[leaf_name].read_text(encoding="utf-8"))
            self.assertEqual(
                path.stat().st_mode & 0o777, mode,
                f"{copied_name} carries mode {oct(path.stat().st_mode & 0o777)}; the fixture's "
                f"private key must not be readable by anyone but its owner",
            )
        self.assertEqual(
            self.instance._ca_dir.stat().st_mode & 0o777, 0o700,
            "the directory holding the fixture key is not private",
        )

    def test_the_endpoint_accepts_payloads_only_from_the_node_egress_identity(self):
        echo = run_for(self.podman.runs, self.instance.echo_name)
        command = list(echo["command"])
        sources = [command[index + 1] for index, item in enumerate(command)
                   if item == "--allow-source"]
        self.assertEqual(sources, [self.instance.plan.data_target_ip],
                         "the fixture has to refuse a payload that did not leave from the node")

    def test_the_direct_egress_probe_runs_from_the_client_role_it_names(self):
        self.instance.direct_egress_facts("control")
        name, argv = self.podman.execs[-1]
        self.assertEqual(name, self.instance.client_name)
        self.assertEqual(argv[:2], ["python3", topology.TRAFFIC_PROBE_SCRIPT])
        self.assertEqual(argv[argv.index("--scope") + 1], "direct")
        self.assertEqual(argv[argv.index("--destination") + 1],
                         f"{self.instance.plan.echo_ip}:{topology.ECHO_HTTP_PORT}")
        self.instance.direct_egress_facts("engine")
        self.assertEqual(self.podman.execs[-1][0], self.instance.engine_client_name)
        with self.assertRaises(topology.TopologyError) as caught:
            self.instance.direct_egress_facts("node")
        self.assertIn("no client vantage", str(caught.exception))

    def test_the_endpoint_record_directory_is_run_scoped_and_private(self):
        self.assertEqual(self.instance.echo_dir.parent, self.instance.context.secret_dir)
        self.assertEqual(self.instance.echo_dir.stat().st_mode & 0o777, 0o700)
        self.assertNotIn(str(self.podman.artifacts), str(self.instance.echo_dir))

    def test_the_fixture_zone_answers_for_the_endpoint(self):
        records = topology.zone(self.instance.plan)["records"]
        self.assertEqual(records[topology.ECHO_HOST], {"A": [self.instance.plan.echo_ip]})

    def test_the_traffic_probe_reads_the_payloads_and_targets_the_endpoint(self):
        self.instance.traffic_facts("traffic")
        name, argv = self.podman.execs[-1]
        self.assertEqual(name, self.instance.engine_client_name)
        self.assertEqual(argv[:2], ["python3", topology.TRAFFIC_PROBE_SCRIPT])
        self.assertEqual(argv[argv.index("--scope") + 1], "traffic")
        self.assertEqual(argv[argv.index("--payload-dir") + 1], topology.SECRETS_MOUNT)
        self.assertEqual(argv[argv.index("--ca") + 1], f"{topology.CA_MOUNT}/{topology.ISSUED_ROOT_NAME}")
        self.assertEqual(argv[argv.index("--destination") + 1],
                         f"{self.instance.plan.data_echo_ip}:{topology.ECHO_HTTP_PORT}")
        self.assertNotIn(CLIENT_SECRET, " ".join(argv))

    def test_the_transfer_scope_names_exactly_one_matrix_tuple(self):
        self.instance.transfer_facts("xray", "tcp", "reality")
        name, argv = self.podman.execs[-1]
        self.assertEqual(name, self.instance.engine_client_name)
        self.assertEqual(argv[:2], ["python3", topology.TRAFFIC_PROBE_SCRIPT])
        self.assertEqual(argv[argv.index("--scope") + 1], "transfer")
        self.assertEqual(argv[argv.index("--engine") + 1], "xray")
        self.assertEqual(argv[argv.index("--network") + 1], "tcp")
        self.assertEqual(argv[argv.index("--security") + 1], "reality")
        self.assertEqual(argv[argv.index("--payload-dir") + 1], topology.SECRETS_MOUNT)
        self.assertEqual(argv[argv.index("--ca") + 1], f"{topology.CA_MOUNT}/{topology.ISSUED_ROOT_NAME}")
        self.assertEqual(argv[argv.index("--destination") + 1],
                         f"{self.instance.plan.data_echo_ip}:{topology.ECHO_HTTP_PORT}")

    def test_the_transfer_scope_names_the_node_only_when_one_is_given(self):
        self.instance.transfer_facts("xray", "tcp", "reality")
        self.assertNotIn("--host", self.podman.execs[-1][1],
                         "a single-node run has no second node to disambiguate")
        self.instance.transfer_facts("xray", "tcp", "reality", host=topology.NODE_DOMAIN)
        argv = self.podman.execs[-1][1]
        self.assertEqual(argv[argv.index("--host") + 1], topology.NODE_DOMAIN)

    def test_the_transfer_scope_carries_the_refusal_tolerance_only_when_asked(self):
        self.instance.transfer_facts("xray", "tcp", "reality")
        self.assertNotIn("--expect-refusal", self.podman.execs[-1][1],
                         "a transfer that must deliver has to fail the probe, not report a refusal")
        self.instance.transfer_facts("xray", "tcp", "reality", expect_refusal=True)
        self.assertIn("--expect-refusal", self.podman.execs[-1][1])

    def test_the_engine_client_reaches_both_the_control_plane_and_the_endpoint(self):
        self.instance.engine_client()
        self.assertIn(
            (self.instance.engine_client_name, self.instance.data_network,
             self.instance.plan.data_engine_client_ip),
            self.podman.connects,
            "the control transfer has to address the same literal the tunnel does",
        )

    def test_the_engine_client_pins_the_names_the_served_templates_resolve(self):
        self.instance.engine_client()
        engine = run_for(self.podman.runs, self.instance.engine_client_name)
        extra = list(engine["extra_args"])
        self.assertIn(f"{aio.PANEL_DOMAIN}:{self.instance.plan.target_ip}", extra)
        self.assertIn(f"{aio.REALITY_DOMAIN}:{self.instance.plan.target_ip}", extra)
        self.assertIn(self.instance.plan.engine_client_ip, extra)
        self.assertNotIn(self.instance.plan.echo_ip, extra)


if __name__ == "__main__":
    unittest.main()
