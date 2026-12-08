"""Runtime selection and reproducibility against real Git repositories."""
import hashlib
import json
import os
import tarfile
import unittest
from unittest import mock

from tests.test_release_artifacts import ReleaseCase, git
from tools import prepare_release


class TestRuntimeDistribution(ReleaseCase, unittest.TestCase):
    def setUp(self):
        super().setUp()
        (self.repo / "packaging").mkdir()
        self.selection = self.repo / "packaging/runtime-files.txt"
        self.selection.write_text("LICENSE\nREADME.md\nmodules/run.sh\nassets/site.html\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "runtime selection")
        self.commit = git(self.repo, "rev-parse", "HEAD")

    def build(self, output=None, tag="v1.2.3", commit=None):
        return prepare_release.prepare_runtime_release(tag, commit or self.commit, output or self.out)

    def archive(self, output=None):
        return next((output or self.out).glob("*.tar.gz"))

    def test_checked_in_selection_lists_every_current_runtime_file(self):
        from pathlib import Path
        root = Path(__file__).resolve().parent.parent
        paths = [line for line in (root / 'packaging/runtime-files.txt').read_text().splitlines()
                 if line and not line.startswith('#')]
        expected = set(prepare_release.RUNTIME_ROOT_FILES)
        for directory in ('modules', 'assets'):
            expected.update(git(root, 'ls-files', directory).splitlines())
        self.assertEqual(len(paths), len(set(paths)))
        self.assertEqual(set(paths), expected)
        for path in paths:
            self.assertTrue((root / path).is_file(), path)
            prepare_release.runtime_path(path)

    def test_gitlink_payload_is_refused(self):
        git(self.repo, 'update-index', '--add', '--cacheinfo', '160000,' + self.commit + ',modules/vendor')
        self.selection.write_text('modules/vendor\n')
        git(self.repo, 'add', 'packaging/runtime-files.txt')
        git(self.repo, 'commit', '-qm', 'gitlink fixture')
        with self.assertRaises(prepare_release.ReleaseRefused):
            self.build(commit=git(self.repo, 'rev-parse', 'HEAD'))

    def test_inventory_and_reproducibility(self):
        first = self.build()
        old_umask = os.umask(0o077)
        try:
            second = self.build(self.root / "other")
        finally:
            os.umask(old_umask)
        self.assertEqual(first, second)
        self.assertEqual(self.archive().read_bytes(), self.archive(self.root / "other").read_bytes())
        with tarfile.open(self.archive()) as archive:
            manifest_bytes = archive.extractfile("distribution.json").read()
            manifest = json.loads(manifest_bytes)
            self.assertEqual(manifest["commit"], self.commit)
            self.assertEqual(manifest["selection_sha256"], hashlib.sha256(self.selection.read_bytes()).hexdigest())
            self.assertNotIn("runtime_manifest_sha256", manifest)
            self.assertEqual(manifest_bytes, (json.dumps(manifest, sort_keys=True, indent=2) + "\n").encode())
            self.assertEqual({row["path"] for row in manifest["files"]}, set(self.selection.read_text().splitlines()))
            for row in manifest["files"]:
                self.assertEqual(row["sha256"], hashlib.sha256(archive.extractfile(row["path"]).read()).hexdigest())
                self.assertEqual(row["size"], archive.getmember(row["path"]).size)
                self.assertEqual(int(row["mode"], 8), archive.getmember(row["path"]).mode)
            self.assertNotIn(".gitignore", archive.getnames())
        self.assertEqual(self.build(), first)

    def test_target_commit_controls_selection(self):
        (self.repo / "modules/new.sh").write_text("new\n")
        self.selection.write_text("modules/new.sh\n")
        git(self.repo, "add", ".")
        git(self.repo, "commit", "-qm", "new selection")
        self.build()
        with tarfile.open(self.archive()) as archive:
            self.assertIn("modules/run.sh", archive.getnames())
            self.assertNotIn("modules/new.sh", archive.getnames())

    def test_dirty_and_missing_selection_are_refused(self):
        self.selection.write_text("LICENSE\n")
        with self.assertRaises(prepare_release.ReleaseRefused):
            self.build()
        self.assertFalse(self.out.exists())
        git(self.repo, "checkout", "--", "packaging/runtime-files.txt")
        parent = git(self.repo, "rev-parse", "HEAD^")
        with self.assertRaisesRegex(prepare_release.ReleaseRefused, "no packaging"):
            self.build(commit=parent)

    def test_invalid_selection_records_are_refused(self):
        for path in ("../LICENSE", "/LICENSE", "modules/../run.sh", "modules/*.sh", "tests/file.py",
                     "modules/__pycache__/x.pyc", "assets/private.key", "modules/.env", "LICENSE\nLICENSE"):
            with self.subTest(path=path):
                self.selection.write_text(path + "\n")
                git(self.repo, "add", ".")
                git(self.repo, "commit", "-qm", "invalid selection")
                with self.assertRaises(prepare_release.ReleaseRefused):
                    self.build(commit=git(self.repo, "rev-parse", "HEAD"))
        self.assertFalse(self.out.exists())

    def test_missing_and_linked_payload_are_refused(self):
        link = self.repo / "modules/link.sh"
        link.symlink_to("run.sh")
        for path in ("modules/absent.sh", "modules/link.sh"):
            self.selection.write_text(path + "\n")
            git(self.repo, "add", ".")
            git(self.repo, "commit", "-qm", "missing or link")
            with self.assertRaises(prepare_release.ReleaseRefused):
                self.build(commit=git(self.repo, "rev-parse", "HEAD"))

    def test_release_identity_and_no_overwrite(self):
        with self.assertRaises(ValueError):
            self.build(tag="installer-dev-" + "f" * 40)
        with self.assertRaises(ValueError):
            self.build(tag="develop")
        self.build(tag="installer-dev-" + self.commit)
        archive = self.archive()
        archive.write_bytes(b"foreign data")
        with self.assertRaises(prepare_release.ReleaseRefused):
            self.build(tag="installer-dev-" + self.commit)
        self.assertEqual(archive.read_bytes(), b"foreign data")

    def test_source_date_epoch_override(self):
        with mock.patch.dict(os.environ, {"SOURCE_DATE_EPOCH": "1234567890"}):
            self.build()
        with tarfile.open(self.archive()) as archive:
            self.assertTrue(all(info.mtime == 1234567890 for info in archive.getmembers()))
