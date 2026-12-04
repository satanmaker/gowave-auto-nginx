#!/usr/bin/env python3
"""Suite nonroot: a backup is refused when its required member is missing.

`create_panel_backup` and `create_node_backup` skipped a missing `gowave.db` or
`.env`, printed ``… created successfully`` and published the archive; the
`PANEL_REQUIRED_MEMBERS`/`NODE_REQUIRED_MEMBERS` preflight rejected that archive
only when an operator tried to restore it.

The restore side has the mirror-image defect: it deleted
`/etc/nginx/conf.d/00-bootstrap-acme.conf`, a file Format v1 can neither carry
nor restore, so a restore reported as completed stopped HTTP-01 for the next
certificate.
"""
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SCRIPT = REPO_ROOT / "assets" / "backup" / "gowave-backup.sh"
SOURCE_TEXT = SCRIPT.read_text(encoding="utf-8")


class TestBackupRefusesAMissingRequiredMember(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def backup(self, backup_type, directory):
        output = self.root / f"{backup_type}.tar.gz"
        finished = subprocess.run(
            ["bash", str(SCRIPT), "backup", "--type", backup_type, str(output), str(directory)],
            capture_output=True, text=True, timeout=120,
            env={
                **{k: v for k, v in __import__("os").environ.items()},
                "HOME": str(self.root),
                "BACKUP_STORE": str(self.root / "store"),
                "RECOVERY_STORE": str(self.root / "recovery"),
                "JOURNAL_FILE": str(self.root / "journal.json"),
            },
        )
        return finished, output

    def test_a_panel_directory_without_its_database_publishes_nothing(self):
        directory = self.root / "panel"
        directory.mkdir()
        (directory / ".env").write_text("APP_SECRET=x\n", encoding="utf-8")
        finished, output = self.backup("panel", directory)
        text = finished.stdout + finished.stderr
        self.assertNotEqual(finished.returncode, 0, text[-3000:])
        self.assertIn("gowave.db is missing", text)
        self.assertNotIn("created successfully", text)
        self.assertFalse(output.exists(), "an unrestorable archive was published")

    def test_a_worker_directory_without_its_environment_publishes_nothing(self):
        directory = self.root / "worker"
        directory.mkdir()
        finished, output = self.backup("node", directory)
        text = finished.stdout + finished.stderr
        self.assertNotEqual(finished.returncode, 0, text[-3000:])
        self.assertIn(".env is missing", text)
        self.assertNotIn("created successfully", text)
        self.assertFalse(output.exists(), "an unrestorable archive was published")


class TestRestoreKeepsTheBootstrapVhost(unittest.TestCase):
    def test_the_restore_path_does_not_delete_a_file_it_cannot_restore(self):
        restore = SOURCE_TEXT[SOURCE_TEXT.index("APPLYING"):]
        self.assertNotIn(
            "rm -f /etc/nginx/conf.d/gowave-*.conf /etc/nginx/conf.d/00-bootstrap-acme.conf",
            restore,
            "the restore deletes the bootstrap vhost Format v1 cannot carry",
        )
        self.assertIn(
            "Preserved /etc/nginx/conf.d/00-bootstrap-acme.conf: it serves HTTP-01",
            restore,
            "the restore does not say it kept the vhost",
        )


if __name__ == "__main__":
    unittest.main()
