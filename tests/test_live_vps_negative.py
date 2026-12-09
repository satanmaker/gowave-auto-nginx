#!/usr/bin/env python3
"""Suite nonroot: the live-vps negative probes judge only what they observed.

NEG-11 and NEG-12 ask whether a restore refusal left ``gowave.service`` running.
The probe reads the service before and after, and a service that was already
down makes "kept active" unobservable: the conjunction is false either way, so
the unobservable premise used to be reported as a product FAIL. These cases
drive the shipped probes against a host whose Panel is down.
"""
import os
import sys
import socket
import threading
import http.server
import ssl
import tempfile
import subprocess
import unittest
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.live_vps import (
    firewall, mtls, negative, preflight, ssh, subscriptions, traffic, versions,
)  # noqa: E402


class _Reply:
    def __init__(self, ok, stdout="", stderr=""):
        self.ok = ok
        self.stdout = stdout
        self.stderr = stderr


class _PanelDownSSH:
    """A Panel server whose Panel service is not running and whose commands succeed."""

    def __init__(self):
        self.commands = []

    def run(self, command, **_kwargs):
        self.commands.append(command)
        if "systemctl is-active" in command:
            return _Reply(False)
        if "sha256sum" in command:
            return _Reply(True, "0" * 64 + "  -\n")
        return _Reply(True)


class TestNegativeProbesRefuseUnobservablePremises(unittest.TestCase):
    CONFIG = SimpleNamespace(restore_timeout=30, backup_timeout=30)

    def setUp(self):
        # One self-signed pair for every HTTPS response in this class.
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        directory = Path(self.tmp.name)
        self.cert = directory / "panel.crt"
        self.key = directory / "panel.key"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
             "-keyout", str(self.key), "-out", str(self.cert), "-days", "1",
             "-subj", "/CN=127.0.0.1"],
            capture_output=True, check=True,
        )

    def test_neg_11_reports_incomplete_when_the_panel_was_already_down(self):
        ssh = _PanelDownSSH()
        facts = negative.run_neg_11_backup_corrupted_tar(ssh, self.CONFIG)
        self.assertEqual(facts["status"], "INCOMPLETE", facts)
        self.assertIn("inactive before the probe", facts["message"])
        self.assertFalse(facts["service_kept_active"])
        self.assertTrue(
            any("systemctl is-active" in command for command in ssh.commands),
            "the probe never read the service state",
        )

    def test_a_target_without_a_listener_tool_fails_port_hygiene(self):
        # Neither ss nor netstat: the empty listener list is not evidence, and
        # the gate used to read it as a host carrying no listeners.
        manifest = {
            "listener_tool": "absent",
            "listening_ports": [],
            "running_services": [],
            "required_tools": {"tcpdump": "ok", "timeout": "ok"},
        }
        disposable, reasons = preflight.check_disposable_gate(manifest)
        self.assertFalse(disposable)
        self.assertTrue(
            any("port hygiene cannot be observed" in reason for reason in reasons), reasons
        )

    def test_a_target_with_a_listener_tool_and_no_conflicts_passes_port_hygiene(self):
        manifest = {
            "listener_tool": "ss",
            "listening_ports": [],
            "running_services": [],
            "required_tools": {"tcpdump": "ok", "timeout": "ok"},
        }
        disposable, reasons = preflight.check_disposable_gate(manifest)
        self.assertTrue(disposable, reasons)

    def serve(self, path, body, headers):
        """One HTTPS response, so the fetchers read the header the case sets."""
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(certfile=str(self.cert), keyfile=str(self.key))
        server = http.server.BaseHTTPRequestHandler
        captured = {}

        class Handler(server):
            def log_message(self, *_args):
                return

            def do_GET(self):  # noqa: N802 - stdlib signature
                captured["path"] = self.path
                self.send_response(200)
                for name, value in headers.items():
                    self.send_header(name, value)
                payload = body.encode("utf-8")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)

        listener = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        listener.socket = context.wrap_socket(listener.socket, server_side=True)
        thread = threading.Thread(target=listener.serve_forever, daemon=True)
        thread.start()
        self.addCleanup(listener.server_close)
        self.addCleanup(listener.shutdown)
        client = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        client.check_hostname = False
        client.verify_mode = ssl.CERT_NONE
        return listener.server_address[1], client, captured

    def fetch(self, text):
        """Both representations against the response `prepare` describes."""
        verdicts = {}
        for name, fetch in (
            ("xray", subscriptions.fetch_and_validate_xray_subscription),
            ("mihomo", subscriptions.fetch_and_validate_mihomo_subscription),
        ):
            port, client, _captured = text()
            ok, facts = fetch(f"127.0.0.1:{port}", "uuid", client)
            verdicts[name] = (ok, facts)
        return verdicts

    def test_a_subscription_without_no_store_is_refused_in_both_representations(self):
        def response():
            return self.serve("/", "", {"Cache-Control": "public, max-age=60"})

        for name, (ok, facts) in self.fetch(response).items():
            with self.subTest(representation=name):
                self.assertFalse(ok, f"{name} accepted a cacheable subscription")
                self.assertIn("no-store", facts["error"])

    def test_no_store_passes_the_header_and_the_body_is_read_next(self):
        def response():
            return self.serve("/", "not-a-document", {"Cache-Control": "no-store"})

        for name, (ok, facts) in self.fetch(response).items():
            with self.subTest(representation=name):
                self.assertFalse(ok)
                self.assertNotIn("no-store", facts["error"],
                                 "a subscription that promised no-store was refused for it")

    def test_the_probe_reads_no_store_as_a_directive(self):
        self.assertTrue(subscriptions.serves_no_store("no-store"))
        self.assertTrue(subscriptions.serves_no_store("public, No-Store, max-age=0"))
        self.assertFalse(subscriptions.serves_no_store(""))
        self.assertFalse(subscriptions.serves_no_store("x-no-store-cache"))

    def test_a_missing_ssh_binary_is_an_environment_failure_not_a_remote_exit(self):
        # With `ssh` absent the spawn raises, and folding that into a plain
        # `returncode=1` made it indistinguishable from a command that ran and
        # exited 1 on the host.
        with tempfile.TemporaryDirectory() as directory:
            empty_path = directory
            original = os.environ.get("PATH")
            os.environ["PATH"] = empty_path
            try:
                client = ssh.SSHClient("127.0.0.1", port=22, user="root",
                                       key_path="/nonexistent/key")
                result = client.run("true")
            finally:
                if original is None:
                    os.environ.pop("PATH", None)
                else:
                    os.environ["PATH"] = original
        self.assertTrue(result.transport_failed, result)
        self.assertFalse(result.ok)
        self.assertIn("ssh", result.environment_error)

    def test_a_remote_exit_one_is_not_a_transport_failure(self):
        result = ssh.SSHResult(returncode=1, stdout="", stderr="permission denied")
        self.assertFalse(result.ok)
        self.assertFalse(result.transport_failed)

    def test_a_client_that_never_bound_reports_its_own_words(self):
        # The client was spawned with both streams on DEVNULL, so a bind failure
        # read as a bare FAIL with no cause kept.
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "client.log"
            log.write_text("failed to listen TCP on 127.0.0.1:10808 > address already in use\n",
                           encoding="utf-8")
            detail = traffic.xray_client_detail(str(log))
        self.assertIn("address already in use", detail)

    def test_an_empty_or_missing_client_log_is_named(self):
        self.assertEqual(traffic.xray_client_detail("/nonexistent/log"), 
                         "(the client log could not be read: [Errno 2] No such file or directory: '/nonexistent/log')")
        with tempfile.TemporaryDirectory() as directory:
            empty = Path(directory) / "client.log"
            empty.write_text("", encoding="utf-8")
            self.assertEqual(traffic.xray_client_detail(str(empty)), "(the client wrote nothing)")

    def test_the_pinned_version_is_a_whole_token(self):
        # The boundaries were letters and digits only, so `26.11` matched inside
        # `26.11.99` although the docstring promises an exact token.
        self.assertFalse(versions.output_matches_expected_version("26.11.99", "26.11"))
        self.assertFalse(versions.output_matches_expected_version("26.118", "26.11"))
        self.assertFalse(versions.output_matches_expected_version("v1.19.34-beta", "v1.19.34"))
        self.assertTrue(versions.output_matches_expected_version("Xray 26.11.9 (Xray)", "26.11.9"))
        self.assertTrue(versions.output_matches_expected_version("Mihomo Meta v1.19.34 linux", "1.19.34"))
        self.assertTrue(versions.output_matches_expected_version("xray 26.11.9", "v26.11.9"))

    def test_a_channel_pin_needs_only_a_version_at_all(self):
        self.assertTrue(versions.output_matches_expected_version("Xray 26.11.9", "latest"))
        self.assertFalse(versions.output_matches_expected_version("Xray", "latest"))

    def test_the_node_health_flag_follows_the_verifiers_verdict(self):
        # A substring search read an unrelated `200 OK` in a failed run as health,
        # and called the 401 the verifier accepts a failure.
        authenticated = ("Handshake SUCCESS: TLSv1.3 negotiated.\n"
                         "Node response: HTTP/1.1 200 OK\n"
                         "mTLS 1.3 control plane verification PASSED.")
        mtls_only = ("Handshake SUCCESS: TLSv1.3 negotiated.\n"
                     "Node response: HTTP/1.1 401 Unauthorized\n"
                     "mTLS 1.3 control plane verification PASSED.")
        failed = ("Node response: HTTP/1.1 200 OK via a proxy\n"
                  "Error: mTLS 1.3 handshake failed")
        self.assertEqual(mtls.mtls_http_verdict(authenticated, True), "authenticated")
        self.assertEqual(mtls.mtls_http_verdict(mtls_only, True), "mtls_only")
        self.assertEqual(mtls.mtls_http_verdict(failed, False), "failed")
        # Only the authenticated read counts as health; a `failed` run that
        # mentions `200 OK` does not.
        self.assertTrue(mtls.mtls_http_verdict(authenticated, True) == "authenticated")
        self.assertFalse(mtls.mtls_http_verdict(failed, False) == "authenticated")

    def test_a_port_that_accepts_and_then_closes_is_reachable(self):
        # The handshake completed, so the port answered: counting that as
        # REFUSED made an open port read as externally blocked.
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        self.addCleanup(listener.close)
        port = listener.getsockname()[1]

        def answer_once():
            connection, _ = listener.accept()
            connection.close()

        thread = threading.Thread(target=answer_once, daemon=True)
        thread.start()
        ok, reason = firewall.probe_tcp_port("127.0.0.1", port, timeout=3.0)
        thread.join(timeout=5)
        self.assertFalse(ok)
        self.assertEqual(reason, "CONNECTED_NO_DATA")
        self.assertTrue(firewall.reachable(reason))
        self.assertFalse(firewall.blocked(reason))

    def test_a_closed_port_is_blocked(self):
        probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
        probe.close()
        ok, reason = firewall.probe_tcp_port("127.0.0.1", port, timeout=2.0)
        self.assertFalse(ok)
        self.assertEqual(reason, "REFUSED")
        self.assertTrue(firewall.blocked(reason))
        self.assertFalse(firewall.reachable(reason))

    def test_a_client_cli_check_that_never_ran_is_not_a_pass(self):
        # Neither field may claim a validation: the binaries are optional on the
        # Control Machine, and `xray_cli_ok` started True.
        self.assertEqual(subscriptions.cli_validation(False, True), (False, False))
        self.assertEqual(subscriptions.cli_validation(True, True), (True, True))
        self.assertEqual(subscriptions.cli_validation(True, False), (False, True))

    def test_both_subscription_validators_publish_the_checked_flag(self):
        source = (REPO_ROOT / "tools" / "live_vps" / "subscriptions.py").read_text(encoding="utf-8")
        for engine in ("xray", "mihomo"):
            with self.subTest(engine=engine):
                self.assertIn(f'"{engine}_cli_validated": cli_validation(', source)
                self.assertIn(f'"{engine}_cli_checked": cli_validation(', source)

    def test_the_baseline_records_which_tool_answered(self):
        class _ToolSSH:
            def __init__(self, reply):
                self.reply = reply

            def run(self, command, **_kwargs):
                if "command -v ss" in command:
                    return _Reply(True, self.reply)
                return _Reply(True, "")

        manifest = preflight.collect_remote_baseline(_ToolSSH("TOOL=absent\n"))
        self.assertEqual(manifest["listener_tool"], "absent")
        self.assertEqual(manifest["listening_ports"], [])
        manifest = preflight.collect_remote_baseline(_ToolSSH("TOOL=ss\nLISTEN 0 4096 0.0.0.0:443 0.0.0.0:*\n"))
        self.assertEqual(manifest["listener_tool"], "ss")
        self.assertEqual(manifest["listening_ports"], [443])

    def test_neg_12_reports_incomplete_when_the_panel_was_already_down(self):
        ssh = _PanelDownSSH()
        facts = negative.run_neg_12_backup_corrupted_sqlite(ssh, self.CONFIG)
        self.assertEqual(facts["status"], "INCOMPLETE", facts)
        self.assertIn("inactive before the probe", facts["message"])


if __name__ == "__main__":
    unittest.main()
