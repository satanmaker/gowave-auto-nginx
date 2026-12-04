#!/usr/bin/env python3
"""Suite root: an override below an owned root is the target that gets removed.

The nonroot case proves the refusal; this one proves the other half of the same
rule, which needs a directory that can exist below ``/opt``. The script runs as
root with every host path it would otherwise touch neutralised by a shim —
``python3`` cannot rewrite ``/etc/nginx/nginx.conf``, ``shred`` and ``systemctl``
do nothing, and ``rm`` forwards only the argv that names this case's own
directory. That directory is deleted by the real ``rm``, so the assertion is
about a file system that changed, not about a message.
"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "gowave-cleanup.sh"

#: `rm` runs for real only when the argv is this case's own tree. Everything
#: else (the nginx drop-ins, the sysctl file, the credentials) is recorded and
#: left alone: this case is about the target the guard admits.
RM_SHIM = """#!/usr/bin/env bash
printf 'rm %s\\n' "$*" >> "$CLEANUP_CALL_LOG"
for argument in "$@"; do
  case "$argument" in
    "$CLEANUP_REAL_TARGET") exec /usr/bin/rm "$@" ;;
  esac
done
exit 0
"""

RECORDER = """#!/usr/bin/env bash
printf '%s %s\\n' "$(basename "$0")" "$*" >> "$CLEANUP_CALL_LOG"
exit 0
"""


@unittest.skipUnless(os.geteuid() == 0, "the removal half needs a writable /opt")
class TestCleanupRemovesAnOwnedOverride(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.log = self.root / "calls.log"
        self.target = Path(f"/opt/gowave-cleanup-case-{os.getpid()}")
        self.target.mkdir()
        (self.target / "payload.txt").write_text("owned", encoding="utf-8")
        self.addCleanup(self._remove_target)

        binary = self.root / "bin"
        binary.mkdir()
        for name in ("rmdir", "shred", "systemctl", "crontab", "sysctl", "ufw",
                     "fail2ban-client", "nginx", "python3"):
            path = binary / name
            path.write_text(RECORDER, encoding="utf-8")
            path.chmod(0o755)
        path = binary / "rm"
        path.write_text(RM_SHIM, encoding="utf-8")
        path.chmod(0o755)
        self.binary = binary

    def _remove_target(self):
        if self.target.exists():
            subprocess.run(["/usr/bin/rm", "-rf", "--", str(self.target)], check=False)

    def test_an_override_below_opt_is_printed_and_removed(self):
        finished = subprocess.run(
            ["bash", str(SCRIPT)],
            input="YES\n", capture_output=True, text=True, timeout=120,
            env={
                **os.environ,
                "PATH": f"{self.binary}:{os.environ['PATH']}",
                "CLEANUP_CALL_LOG": str(self.log),
                "CLEANUP_REAL_TARGET": str(self.target),
                "GOWAVE_DIR": str(self.target),
            },
        )
        output = finished.stdout + finished.stderr
        self.assertEqual(finished.returncode, 0, output)
        self.assertIn(f"GOWAVE_DIR={self.target}", output)
        self.assertIn(f"rm -rf -- {self.target}", self.log.read_text(encoding="utf-8"))
        self.assertFalse(self.target.exists(),
                         "the guard accepted the override but nothing was removed")


if __name__ == "__main__":
    unittest.main()
