#!/usr/bin/env python3
"""Suite nonroot: rollback deletes what the failed transaction created.

``execute_file_rollback`` overlaid the NGINX and ACME snapshots with
``cp -a src/. dest/`` and never removed a file the interrupted transaction had
created, yet marked the journal ``ROLLED_BACK`` and printed that the rollback was
complete. A failed domain change therefore left ``00-bootstrap-acme.conf`` and a
partial lineage behind while reporting a restored host.

``remove_created_since_snapshot`` compares the live tree with the snapshot taken
immediately before the change — the pair lock keeps every other writer out — and
removes what the snapshot does not hold, naming each path.
"""
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SOURCE = f'source "{REPO_ROOT / "modules" / "recovery.sh"}"\n'


class TestRollbackRemovesWhatTheTransactionCreated(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root = Path(self.tmp.name)
        self.snapshot = root / "snapshot"
        self.live = root / "live"
        for tree in (self.snapshot, self.live):
            (tree / "conf.d").mkdir(parents=True)
            (tree / "live" / "old.example.com").mkdir(parents=True)

    def prune(self):
        return subprocess.run(
            ["bash", "-c",
             SOURCE
             + f'rc=0\nremove_created_since_snapshot "{self.snapshot}" "{self.live}" NGINX || rc=$?\n'
             + 'printf "RC=%s\\n" "$rc"\n'],
            capture_output=True, text=True, timeout=120,
        )

    def test_a_created_file_is_removed_and_a_preexisting_one_survives(self):
        (self.snapshot / "conf.d/keep.conf").write_text("keep\n", encoding="utf-8")
        (self.live / "conf.d/keep.conf").write_text("keep\n", encoding="utf-8")
        (self.live / "conf.d/00-bootstrap-acme.conf").write_text("new\n", encoding="utf-8")
        (self.live / "live/new.example.com").mkdir()
        (self.live / "live/new.example.com/cert.pem").write_text("partial\n", encoding="utf-8")
        finished = self.prune()
        output = finished.stdout + finished.stderr
        self.assertIn("RC=0", output, output[-3000:])
        self.assertFalse((self.live / "conf.d/00-bootstrap-acme.conf").exists(),
                         "the bootstrap vhost the failed change created survived")
        self.assertFalse((self.live / "live/new.example.com").exists(),
                         "the partial lineage the failed change created survived")
        self.assertTrue((self.live / "conf.d/keep.conf").exists(),
                        "a pre-existing file was deleted")
        self.assertTrue((self.live / "live/old.example.com").is_dir(),
                        "a pre-existing lineage was deleted")
        self.assertIn("00-bootstrap-acme.conf", output, "the removal was not reported")
        self.assertIn("NGINX path(s) the failed transaction created", output)

    def test_a_tree_the_snapshot_does_not_cover_is_left_alone(self):
        finished = subprocess.run(
            ["bash", "-c",
             SOURCE
             + f'rc=0\nremove_created_since_snapshot "{self.snapshot}/absent" "{self.live}" NGINX || rc=$?\n'
             + 'printf "RC=%s\\n" "$rc"\n'],
            capture_output=True, text=True, timeout=120,
        )
        output = finished.stdout + finished.stderr
        self.assertIn("RC=0", output, output[-3000:])
        self.assertTrue((self.live / "conf.d").is_dir(), "an uncovered tree was touched")


if __name__ == "__main__":
    unittest.main()
