#!/usr/bin/env python3
"""Suite nonroot: the live-vps negative probes judge only what they observed.

NEG-11 and NEG-12 ask whether a restore refusal left ``gowave.service`` running.
The probe reads the service before and after, and a service that was already
down makes "kept active" unobservable: the conjunction is false either way, so
the unobservable premise used to be reported as a product FAIL. These cases
drive the shipped probes against a host whose Panel is down.
"""
import sys
import socket
import threading
import unittest
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.live_vps import firewall, negative, preflight, subscriptions  # noqa: E402


class _Reply:
    def __init__(self, ok, stdout="", stderr=""):
        self.ok = ok
        self.stdout = stdout
        self.stderr = stderr


class _PanelDownSSH:
    """A Master whose Panel service is not running and whose commands succeed."""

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
