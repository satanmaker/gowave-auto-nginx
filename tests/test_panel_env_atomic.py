#!/usr/bin/env python3
"""Suite nonroot: the Panel's .env is replaced by a rename, never truncated.

``generate_panel_env`` used ``cat > "$env_file"``, so an interruption mid-write
left a truncated file: the running Panel's APP_SECRET — the key every stored
credential is encrypted under — was gone, and with it ``PANEL_BASE_PATH``. The
new bytes now go to a sibling that takes the owner and mode there, and the
rename publishes them; a failed write leaves the previous file exactly as it was.
"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SOURCE = (
    f'source "{REPO_ROOT / "modules" / "panel.sh"}"\n'
    # The function's only privilege dependency; the case runs unprivileged.
    "ensure_gowave_user() { :; }\n"
)
OLD = "APP_SECRET=0123456789abcdef0123456789abcdef\nPANEL_BASE_PATH=abcdefghijklmnopqrst\n"


class TestPanelEnvIsPublishedAtomically(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.target = Path(self.tmp.name) / "opt" / "gowave"
        self.target.mkdir(parents=True)
        self.env = self.target / ".env"
        self.env.write_text(OLD, encoding="utf-8")
        os.chmod(self.env, 0o640)

    def generate(self):
        return subprocess.run(
            ["bash", "-c",
             SOURCE
             + f'rc=0\n'
             + f'generate_panel_env "{self.target}" panel.example.com || rc=$?\n'
             + 'printf "RC=%s\\n" "$rc"\n'],
            capture_output=True, text=True, timeout=120,
        )

    def test_a_failed_write_leaves_the_previous_file_unchanged(self):
        os.chmod(self.target, 0o500)
        self.addCleanup(os.chmod, self.target, 0o700)
        finished = self.generate()
        output = finished.stdout + finished.stderr
        self.assertNotIn("RC=0", output, output[-3000:])
        self.assertEqual(self.env.read_text(encoding="utf-8"), OLD,
                         "the live .env was modified by a failed run")

    def test_a_completed_run_keeps_the_secret_and_publishes_at_0640(self):
        finished = self.generate()
        output = finished.stdout + finished.stderr
        self.assertIn("RC=0", output, output[-3000:])
        text = self.env.read_text(encoding="utf-8")
        self.assertIn("APP_SECRET=0123456789abcdef0123456789abcdef", text,
                      "the repeated install replaced the secret the Panel encrypts with")
        self.assertIn("PANEL_BASE_PATH=abcdefghijklmnopqrst", text)
        self.assertIn("GOWAVE_PROXY=external", text)
        self.assertEqual(self.env.stat().st_mode & 0o777, 0o640)
        self.assertEqual(sorted(p.name for p in self.target.iterdir()), [".env"],
                         "a temporary sibling survived a completed run")


if __name__ == "__main__":
    unittest.main()
