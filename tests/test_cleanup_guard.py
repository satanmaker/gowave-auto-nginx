#!/usr/bin/env python3
"""Suite nonroot: the cleanup script refuses a target outside the tree it owns.

``gowave-cleanup.sh`` deletes ``GOWAVE_DIR``, ``NODE_DIR``, ``STATE_DIR``, both
www trees and the credentials file with ``rm -rf``, and every one of them is an
environment override. Before the guard, exporting ``GOWAVE_DIR=/srv/data`` was a
request to delete that tree: the banner showed the defaults while the run used
the export, and nothing resolved the path.

The script is driven with its destructive boundary replaced — ``rm``, ``rmdir``,
``shred``, ``systemctl``, ``crontab``, ``sysctl`` and ``ufw`` are shims that only
record their argv — so a refused path is proven by the absence of that argv, not
by trusting a message. The positive half of the rule (an override below an owned
root reaches the removal) runs in the root suite, where a directory below ``/opt``
can exist.
"""
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "gowave-cleanup.sh"

ID_SHIM = """#!/usr/bin/env bash
if [ "${1:-}" = "-u" ]; then
  echo 0
  exit 0
fi
exec /usr/bin/id "$@"
"""

RECORDER = """#!/usr/bin/env bash
printf '%s %s\\n' "$(basename "$0")" "$*" >> "$CLEANUP_CALL_LOG"
exit 0
"""


class TestCleanupRefusesForeignTargets(unittest.TestCase):
    """A destructive target has to be strictly below the root this script owns."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.log = self.root / "calls.log"
        binary = self.root / "bin"
        binary.mkdir()
        for name in ("rm", "rmdir", "shred", "systemctl", "crontab", "sysctl", "ufw",
                     "fail2ban-client", "nginx", "timedatectl"):
            path = binary / name
            path.write_text(RECORDER, encoding="utf-8")
            path.chmod(0o755)
        path = binary / "id"
        path.write_text(ID_SHIM, encoding="utf-8")
        path.chmod(0o755)
        self.binary = binary

    def run_cleanup(self, **overrides):
        env = {
            **os.environ,
            "PATH": f"{self.binary}:{os.environ['PATH']}",
            "HOME": str(self.root / "home"),
            "CLEANUP_CALL_LOG": str(self.log),
        }
        env.pop("TMPDIR", None)
        for name, value in overrides.items():
            env[name] = value
        return subprocess.run(
            ["bash", str(SCRIPT)],
            input="YES\n", capture_output=True, text=True, timeout=120, env=env,
        )

    def calls(self):
        return self.log.read_text(encoding="utf-8") if self.log.exists() else ""

    def assert_refused(self, finished, variable, value):
        output = finished.stdout + finished.stderr
        self.assertEqual(finished.returncode, 1, output)
        self.assertIn(f"Refusing to clean {variable}={value}", output)
        self.assertNotIn("rm ", self.calls(),
                         f"a refused {variable} still reached the removal")
        self.assertNotIn("systemctl stop", self.calls(),
                         "a refused run still stopped a service")

    def test_a_foreign_application_directory_is_refused_before_anything_runs(self):
        """The finding's own example: an export outside the tree it owns."""
        foreign = self.root / "srv" / "data"
        foreign.mkdir(parents=True)
        marker = foreign / "keep-me"
        marker.write_text("data", encoding="utf-8")
        finished = self.run_cleanup(GOWAVE_DIR="/srv/data")
        self.assert_refused(finished, "GOWAVE_DIR", "/srv/data")
        self.assertTrue(marker.exists(), "the guard refused only after deleting")

    def test_a_foreign_target_that_exists_is_left_untouched(self):
        foreign = self.root / "foreign"
        foreign.mkdir()
        marker = foreign / "keep-me"
        marker.write_text("data", encoding="utf-8")
        finished = self.run_cleanup(GOWAVE_DIR=str(foreign))
        self.assert_refused(finished, "GOWAVE_DIR", str(foreign))
        self.assertTrue(marker.exists())
        self.assertEqual(self.calls(), "")

    def test_the_credentials_file_may_not_point_at_another_users_file(self):
        finished = self.run_cleanup(CREDENTIALS_FILE="/etc/passwd")
        self.assert_refused(finished, "CREDENTIALS_FILE", "/etc/passwd")

    def test_the_owned_root_itself_is_not_a_target(self):
        """`/opt` is the boundary, not a directory this script may delete."""
        finished = self.run_cleanup(GOWAVE_DIR="/opt")
        self.assert_refused(finished, "GOWAVE_DIR", "/opt")

    def test_a_traversal_back_to_the_root_is_refused(self):
        finished = self.run_cleanup(GOWAVE_DIR="/opt/gowave/../../srv")
        output = finished.stdout + finished.stderr
        self.assertEqual(finished.returncode, 1, output)
        self.assertIn("Refusing to clean GOWAVE_DIR=", output)
        self.assertNotIn("rm ", self.calls())

    def test_the_effective_targets_are_printed_rather_than_the_defaults(self):
        """The banner has to show what will be deleted, not what the defaults are."""
        finished = self.run_cleanup(GOWAVE_DIR="/opt/gowave-override")
        output = finished.stdout + finished.stderr
        self.assertEqual(finished.returncode, 0, output)
        self.assertIn("GOWAVE_DIR=/opt/gowave-override", output)
        self.assertIn("NODE_DIR=/opt/gowave-node", output)
        self.assertIn("STATE_DIR=/var/lib/gowave-auto-nginx", output)
        self.assertIn("WWW_GOWAVE=/var/www/gowave-auto-nginx", output)
        self.assertIn("WWW_ACME=/var/www/gowave-acme", output)
        self.assertIn("CREDENTIALS_FILE=/root/gowave-credentials.txt", output)
        self.assertNotIn("Refusing to clean", output)

    def test_a_declined_confirmation_removes_nothing(self):
        finished = subprocess.run(
            ["bash", str(SCRIPT)],
            input="no\n", capture_output=True, text=True, timeout=120,
            env={
                **os.environ,
                "PATH": f"{self.binary}:{os.environ['PATH']}",
                "CLEANUP_CALL_LOG": str(self.log),
            },
        )
        self.assertEqual(finished.returncode, 0, finished.stdout + finished.stderr)
        self.assertIn("Aborted.", finished.stdout)
        self.assertEqual(self.calls(), "")


if __name__ == "__main__":
    unittest.main()
