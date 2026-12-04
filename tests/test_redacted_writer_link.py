#!/usr/bin/env python3
"""Suite nonroot: the redacted writer refuses a link planted at its temp path.

``write_redacted_text`` composed a predictable ``.<name>.tmp`` beside its
destination and created it with ``Path.write_text``: a symlink standing at that
name received the content, and the ``0600`` was applied only after the bytes
were already on disk. The writer now creates the file with
``O_CREAT | O_EXCL | O_NOFOLLOW`` at the caller's mode, writes through that
descriptor, syncs it and renames.
"""
import os
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.live_vps import redaction  # noqa: E402


class TestRedactedWriterRefusesALink(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
        self.destination = self.root / "run.log"
        self.temporary = self.root / ".run.log.tmp"
        self.target = self.root / "elsewhere.txt"

    def test_a_symlink_at_the_temporary_path_is_refused_and_left_alone(self):
        self.target.write_text("untouched", encoding="utf-8")
        self.temporary.symlink_to(self.target)
        with self.assertRaises(OSError) as caught:
            redaction.write_redacted_text(self.destination, "secret material\n")
        self.assertIn("symlink", str(caught.exception))
        self.assertEqual(self.target.read_text(encoding="utf-8"), "untouched",
                         "the content was written through the link")
        self.assertFalse(self.destination.exists(),
                         "the destination was published after a refused write")
        self.assertTrue(self.temporary.is_symlink(), "the planted link was replaced")

    def test_the_written_file_is_private_and_the_temporary_is_gone(self):
        redaction.register_secret("s3cret-value")
        redaction.write_redacted_text(self.destination, "token s3cret-value\n")
        text = self.destination.read_text(encoding="utf-8")
        self.assertNotIn("s3cret-value", text)
        self.assertEqual(self.destination.stat().st_mode & 0o777, 0o600)
        self.assertFalse(self.temporary.exists(), "the temporary sibling survived")
        self.assertFalse(self.temporary.is_symlink())

    def test_a_stale_regular_temporary_is_replaced(self):
        self.temporary.write_text("stale", encoding="utf-8")
        redaction.write_redacted_text(self.destination, "fresh\n")
        self.assertEqual(self.destination.read_text(encoding="utf-8"), "fresh\n")
        self.assertFalse(self.temporary.exists())


if __name__ == "__main__":
    unittest.main()
