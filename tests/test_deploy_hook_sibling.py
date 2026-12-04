#!/usr/bin/env python3
"""Suite nonroot: the deploy-hook sibling is never executable, and a leftover is swept.

Certbot runs every executable file in ``renewal-hooks/deploy`` at each renewal.
``install_managed_deploy_hook`` wrote its hook to ``<hook>.tmp.$$``, made that
sibling ``0755`` and only then renamed it, so a hard kill in that window left an
executable hook nothing in the product swept — compensation, the remote rollback
script and the journal reconcile all ignored it.

The sibling is now written ``0600``, the rename publishes it, and only the
published name is made executable; a leftover from an earlier crash is removed
before the run writes its own. The case drives the shipped function against a
fixture hooks directory and asserts both halves.
"""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SOURCE = f'source "{REPO_ROOT / "modules" / "nginx.sh"}"\n'


class TestDeployHookSiblingIsNeverExecutable(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.hooks = self.root / "renewal-hooks" / "deploy"
        self.hooks.mkdir(parents=True)
        os.chmod(self.hooks, 0o755)
        self.recovery = self.root / "recovery"
        self.hook = self.hooks / "gowave-nginx.sh"

    def install(self):
        return subprocess.run(
            ["bash", "-c",
             SOURCE
             + f'install_managed_deploy_hook tx-case "{self.hook}" "{self.recovery}"\n'
             + 'printf "RC=%s\\n" "$?"\n'],
            capture_output=True, text=True, timeout=120,
        )

    def siblings(self):
        return sorted(path for path in self.hooks.iterdir() if ".tmp." in path.name)

    def test_a_planted_executable_sibling_is_swept_before_the_write(self):
        planted = self.hooks / "gowave-nginx.sh.tmp.99999"
        planted.write_text("#!/bin/sh\ntrue\n", encoding="utf-8")
        os.chmod(planted, 0o755)
        finished = self.install()
        output = finished.stdout + finished.stderr
        self.assertIn("RC=0", output, output[-3000:])
        self.assertEqual(self.siblings(), [], "an old sibling survived the next run")
        self.assertTrue(self.hook.exists())
        self.assertEqual(self.hook.stat().st_mode & 0o777, 0o755,
                         "the published hook is not executable")

    def test_the_temporary_is_never_made_executable(self):
        """A kill between the write and the rename must leave nothing certbot runs."""
        source = (REPO_ROOT / "modules" / "nginx.sh").read_text(encoding="utf-8")
        body = source[source.index("install_managed_deploy_hook() {"):]
        body = body[:body.index("\n}\n")]
        self.assertNotIn('chmod 0755 -- "$tmp_file"', body,
                         "the temporary sibling is made executable in the hooks directory")
        self.assertIn('chmod 0600 -- "$tmp_file"', body)
        published = body.index('mv -f -- "$tmp_file" "$hook_file"')
        executable = body.index('chmod 0755 -- "$hook_file"')
        self.assertGreater(executable, published,
                           "the hook is made executable before it is published")

if __name__ == "__main__":
    unittest.main()
