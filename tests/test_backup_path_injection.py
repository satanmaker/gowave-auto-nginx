#!/usr/bin/env python3
"""Suite nonroot: a backup path is an argument, not Python source.

``create_panel_backup`` used to interpolate ``$gowave_dir`` and
``$RECOVERY_STORE`` into the ``python3 -c`` source inside single-quoted literals.
A directory named with an apostrophe closed the literal, and the text after it
ran as Python; a newline split the literal and the backup died with a
``SyntaxError``. The script takes the database directory as its third positional,
so both names are operator input.

The case drives the shipped CLI, not a copy of its code, and replaces only the
``cp`` calls that would read this host's ``/etc``: the finding is about how a
path reaches ``python3``, and the assertion is that the payload's marker never
appears.
"""
import os
import sqlite3
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "assets" / "backup" / "gowave-backup.sh"

#: Forwards `cp` only for paths inside the case's own tree; the panel backup also
#: copies `/etc/nginx` and `/etc/letsencrypt` when the host has them, and this
#: case must not depend on what the running host happens to hold.
CP_SHIM = """#!/usr/bin/env bash
for argument in "$@"; do
  case "$argument" in
    /*) case "$argument" in
          "$CLEANUP_TREE"/*) ;;
          *) exit 0 ;;
        esac ;;
  esac
done
exec /usr/bin/cp "$@"
"""


class TestBackupPathsAreArguments(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.marker = self.root / "PWNED"
        binary = self.root / "bin"
        binary.mkdir()
        path = binary / "cp"
        path.write_text(CP_SHIM, encoding="utf-8")
        path.chmod(0o755)
        self.binary = binary

    def backup(self, directory):
        output = self.root / "case.tar.gz"
        finished = subprocess.run(
            ["bash", str(SCRIPT), "backup", "--type", "panel", str(output), str(directory)],
            capture_output=True, text=True, timeout=180,
            env={
                **os.environ,
                "PATH": f"{self.binary}:{os.environ['PATH']}",
                "CLEANUP_TREE": str(self.root),
                "HOME": str(self.root),
                "BACKUP_STORE": str(self.root / "store"),
                "RECOVERY_STORE": str(self.root / "recovery"),
                "JOURNAL_FILE": str(self.root / "journal.json"),
            },
        )
        return finished, output

    def make_database(self, directory):
        directory.mkdir(parents=True, exist_ok=True)
        connection = sqlite3.connect(str(directory / "gowave.db"))
        connection.execute("CREATE TABLE t (value TEXT)")
        connection.execute("INSERT INTO t VALUES ('row')")
        connection.commit()
        connection.close()

    def test_a_quote_in_the_directory_cannot_run_as_code(self):
        payload = f"'+open({str(self.marker)!r},'w').write('x')+'"
        directory = self.root / f"panel{payload}"
        self.make_database(directory)
        finished, output = self.backup(directory)
        combined = finished.stdout + finished.stderr
        self.assertFalse(self.marker.exists(),
                         f"the path ran as Python and wrote the marker:\n{combined[-3000:]}")
        self.assertEqual(finished.returncode, 0, combined[-3000:])
        self.assertTrue(output.exists(), "the backup did not produce an archive")

    def test_a_newline_in_the_directory_is_a_path_not_a_line_break(self):
        directory = self.root / "panel\nsecond line"
        self.make_database(directory)
        finished, output = self.backup(directory)
        combined = finished.stdout + finished.stderr
        self.assertEqual(finished.returncode, 0, combined[-3000:])
        self.assertNotIn("SyntaxError", combined)
        self.assertTrue(output.exists(), "the backup did not produce an archive")


if __name__ == "__main__":
    unittest.main()
