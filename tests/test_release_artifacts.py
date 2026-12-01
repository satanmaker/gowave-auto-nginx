#!/usr/bin/env python3
"""Suite nonroot: the release archive is bound to a commit and rebuilds equal.

``openspec/specs/release-artifacts/spec.md`` makes two promises: the tool refuses
a dirty working tree and exports the commit it was given, and two builds of one
commit are byte-identical. Both are held here against a throwaway repository —
the real ``git``, a real commit with fixed dates, and the product's own
``prepare_release`` — so a working tree that drifts from the commit, or a writer
that lets metadata through, is what the case goes red on.
"""
import hashlib
import io
import os
import subprocess
import sys
import tarfile
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools import prepare_release  # noqa: E402

TAG = "v1.2.3"
#: A fixed commit date, so a member's normalised time is a value the case can
#: name rather than a number that moves with the calendar.
COMMIT_DATE = "2021-02-03T04:05:06+0000"
COMMIT_EPOCH = 1612325106  # 2021-02-03T04:05:06Z


def fixture_env(**extra: str) -> dict:
    """A git environment whose commit identity and dates are fixed."""
    env = os.environ.copy()
    env.update({
        "GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
        "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
        "GIT_AUTHOR_DATE": COMMIT_DATE, "GIT_COMMITTER_DATE": COMMIT_DATE,
        "GIT_CONFIG_NOSYSTEM": "1",
    })
    env.update(extra)
    return env


def make_repository(root: Path) -> Path:
    """A small committed tree with an executable file, a decoy and a README."""
    repo = root / "repo"
    (repo / "modules").mkdir(parents=True)
    (repo / "assets").mkdir()
    (repo / "modules" / "run.sh").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
    (repo / "modules" / "run.sh").chmod(0o755)
    (repo / "assets" / "site.html").write_text("<html>decoy</html>\n", encoding="utf-8")
    # A path outside the directories the old writer listed: what proves the
    # archive is the commit's tree and not a hand-picked list of folders.
    (repo / "README.md").write_text("# fixture\n", encoding="utf-8")
    (repo / "LICENSE").write_text("license\n", encoding="utf-8")
    (repo / ".gitignore").write_text("dist/\n", encoding="utf-8")
    for command in (["init", "-q", "-b", "main"], ["add", "."],
                    ["commit", "-qm", "fixture"]):
        subprocess.run(["git", *command], cwd=repo, env=fixture_env(), check=True,
                       capture_output=True, text=True)
    return repo


def git(repo: Path, *args: str) -> str:
    return subprocess.run(["git", *args], cwd=repo, env=fixture_env(), check=True,
                          capture_output=True, text=True).stdout.strip()


def members(archive: Path) -> list[tarfile.TarInfo]:
    with tarfile.open(archive, "r:gz") as bundle:
        return bundle.getmembers()


class ReleaseCase:
    """One throwaway repository per case, and the product pointed at it.

    A mixin rather than a TestCase: it holds no assertions of its own, and a
    TestCase base here would register a class the suites cannot assign.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.repo = make_repository(self.root)
        self.commit = git(self.repo, "rev-parse", "HEAD")
        self.tree = git(self.repo, "rev-parse", "HEAD^{tree}")
        self.out = self.root / "dist"
        for name, value in (("REPO_ROOT", self.repo),):
            patcher = mock.patch.object(prepare_release, name, value)
            patcher.start()
            self.addCleanup(patcher.stop)

    def build(self, output: Path = None, tag: str = TAG, commit: str = None):
        return prepare_release.prepare_release(tag, commit or self.commit, str(output or self.out))

    def archives(self, directory: Path = None) -> list[Path]:
        directory = directory or self.out
        return sorted(directory.glob("*.tar.gz")) if directory.is_dir() else []


class TestReleaseIsBoundToACleanCommit(ReleaseCase, unittest.TestCase):
    """A dirty tree is refused, and a clean build names the commit it came from."""

    def test_a_dirty_tree_is_refused_and_writes_no_archive(self):
        edited = self.repo / "modules" / "run.sh"
        edited.write_text("#!/bin/sh\necho unpushed\n", encoding="utf-8")

        with self.assertRaises(prepare_release.ReleaseRefused) as caught:
            self.build()

        self.assertIn("modules/run.sh", str(caught.exception),
                      "the refusal has to name the path a suite would be judging")
        self.assertIn("uncommitted changes", str(caught.exception))
        self.assertEqual(self.archives(), [], "a refused build must leave no archive")

    def test_an_untracked_file_also_blocks_the_build(self):
        (self.repo / "modules" / "extra.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        with self.assertRaises(prepare_release.ReleaseRefused) as caught:
            self.build()
        self.assertIn("modules/extra.sh", str(caught.exception))
        self.assertEqual(self.archives(), [])

    def test_a_commit_this_repository_does_not_hold_is_refused(self):
        with self.assertRaises(prepare_release.ReleaseRefused) as caught:
            self.build(commit="f" * 40)
        self.assertIn("has no commit", str(caught.exception))
        self.assertEqual(self.archives(), [])

    def test_the_artifact_names_its_commit_and_tree(self):
        self.build()

        archive = self.archives()[0]
        self.assertIn(self.commit[:12], archive.name)
        sidecar = archive.with_name(archive.name + ".sha256")
        body = sidecar.read_text(encoding="utf-8")
        digest = hashlib.sha256(archive.read_bytes()).hexdigest()
        self.assertIn(f"{digest}  {archive.name}", body)
        self.assertIn(f"# commit {self.commit}", body)
        self.assertIn(f"# tree {self.tree}", body)
        check = subprocess.run(["sha256sum", "-c", sidecar.name], cwd=sidecar.parent,
                               capture_output=True, text=True)
        self.assertEqual(check.returncode, 0, check.stderr)

    def test_the_archive_is_the_commit_tree_not_the_listed_folders(self):
        self.build()
        archive = self.archives()[0]

        exported = subprocess.run(["git", "archive", "--format=tar", self.commit],
                                  cwd=self.repo, env=fixture_env(), check=True,
                                  capture_output=True).stdout
        with tarfile.open(fileobj=io.BytesIO(exported), mode="r:") as source:
            expected = sorted(source.getnames())
        self.assertEqual(sorted(member.name for member in members(archive)), expected)
        self.assertIn("README.md", expected, "the fixture proves a path outside modules/ is archived")

        with tarfile.open(archive, "r:gz") as bundle:
            archived = bundle.extractfile("README.md").read()
        self.assertEqual(archived, b"# fixture\n", "the archived bytes are the commit's blob")


class TestReleaseArchiveIsReproducible(ReleaseCase, unittest.TestCase):
    """Two builds of one commit are the same bytes, whoever runs them and when."""

    def test_two_builds_of_one_commit_are_byte_identical(self):
        first_dir = self.root / "dist-a"
        second_dir = self.root / "dist-b"
        first = self.build(first_dir)
        time.sleep(1.2)
        second = self.build(second_dir)

        self.assertEqual(first, second, "the same commit rebuilt must not change its digest")
        self.assertEqual(self.archives(first_dir)[0].read_bytes(),
                         self.archives(second_dir)[0].read_bytes())

    def test_member_metadata_is_normalised(self):
        self.build()
        archive = self.archives()[0]

        listed = members(archive)
        self.assertEqual([member.name for member in listed],
                         sorted(member.name for member in listed), "names are sorted")
        for member in listed:
            with self.subTest(member=member.name):
                self.assertEqual(member.mtime, COMMIT_EPOCH,
                                 "a member keeps the commit's time, not the build's")
                self.assertEqual((member.uid, member.gid), (0, 0))
                self.assertEqual((member.uname, member.gname), ("root", "root"))

    def test_the_gzip_header_carries_no_build_time(self):
        self.build()
        header = self.archives()[0].read_bytes()[:10]
        self.assertEqual(header[:2], b"\x1f\x8b")
        self.assertEqual(int.from_bytes(header[4:8], "little"), 0,
                         "the gzip mtime is what made two rebuilds differ")

    def test_source_date_epoch_replaces_the_commit_time(self):
        with mock.patch.dict(os.environ, {"SOURCE_DATE_EPOCH": "1700000000"}):
            self.build()
        self.assertTrue(all(member.mtime == 1700000000 for member in members(self.archives()[0])))

    def test_the_writer_is_what_makes_two_builds_equal(self):
        """The case is falsifiable: an unnormalised writer makes the pair differ."""

        def naive_writer(archive_path, tree_tar, _epoch):
            with tarfile.open(archive_path, "w:gz") as target:
                with tarfile.open(fileobj=io.BytesIO(tree_tar), mode="r:") as source:
                    for member in source.getmembers():
                        member.mtime = int(time.time())
                        target.addfile(member, source.extractfile(member))

        first_dir = self.root / "dist-a"
        second_dir = self.root / "dist-b"
        with mock.patch.object(prepare_release, "write_archive", naive_writer):
            first = self.build(first_dir)
            time.sleep(1.2)
            second = self.build(second_dir)
        self.assertNotEqual(first, second)


if __name__ == "__main__":
    unittest.main()
