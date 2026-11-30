#!/usr/bin/env python3
"""Suite nonroot: the live-vps negative probes judge only what they observed.

NEG-11 and NEG-12 ask whether a restore refusal left ``gowave.service`` running.
The probe reads the service before and after, and a service that was already
down makes "kept active" unobservable: the conjunction is false either way, so
the unobservable premise used to be reported as a product FAIL. These cases
drive the shipped probes against a host whose Panel is down.
"""
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.live_vps import negative  # noqa: E402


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

    def test_neg_12_reports_incomplete_when_the_panel_was_already_down(self):
        ssh = _PanelDownSSH()
        facts = negative.run_neg_12_backup_corrupted_sqlite(ssh, self.CONFIG)
        self.assertEqual(facts["status"], "INCOMPLETE", facts)
        self.assertIn("inactive before the probe", facts["message"])


if __name__ == "__main__":
    unittest.main()
