#!/usr/bin/env python3
"""Suite nonroot: the ignore rules name reports, not every file with a word in it.

`.gitignore` carried unanchored `*review*` and `*audit*`, so a new module or test
whose name contained either word was silently kept out of the tree and CI while
`git check-ignore` answered with the rule that hid it. The rules are now anchored
to the report files they were written for.
"""
import subprocess
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent


class TestIgnoreRulesAreNarrow(unittest.TestCase):
    def ignored(self, path):
        finished = subprocess.run(
            ["git", "check-ignore", "-q", path], cwd=REPO_ROOT, check=False,
        )
        return finished.returncode == 0

    def test_a_test_named_after_a_review_is_not_ignored(self):
        self.assertFalse(self.ignored("tests/test_review_helper.py"),
                         "an unanchored rule still hides a test by name")
        self.assertFalse(self.ignored("modules/audit_helper.py"))

    def test_the_review_directory_and_the_report_artifacts_stay_ignored(self):
        self.assertTrue(self.ignored(".qwen/reviews/2026-12-01.md"))
        self.assertTrue(self.ignored("artifacts/review-unified-interactive-deployment-20261121.md"))
        self.assertTrue(self.ignored("REMEDIATION_REPORT.md"))


if __name__ == "__main__":
    unittest.main()
