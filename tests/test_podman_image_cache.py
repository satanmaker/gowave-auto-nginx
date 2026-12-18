"""The image cache carries exactly what the lock file pins, and nothing else."""

from __future__ import annotations

import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from typing import List

from tools.podman_e2e import images, image_cache

LOCK = {
    "version": 1,
    "images": {
        "python": {"reference": "docker.io/library/python:3.12-slim", "digest": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"},
        "ubuntu-24.04": {"reference": "docker.io/library/ubuntu:24.04", "digest": "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"},
    },
}


class Recorder:
    def __init__(self, fail: str = "", reported: List[str] = None):
        self.calls: List[List[str]] = []
        self.fail = fail
        self.reported = reported

    def __call__(self, argv: List[str]) -> "subprocess.CompletedProcess[str]":
        self.calls.append(list(argv))
        failed = bool(self.fail) and self.fail in " ".join(argv)
        stdout = ""
        if len(argv) > 1 and argv[1:3] == ["image", "inspect"]:
            stdout = json.dumps(self.reported if self.reported is not None else [argv[-1]])
        return subprocess.CompletedProcess(argv, 1 if failed else 0, stdout, "boom" if failed else "")


class TestPinnedReferences(unittest.TestCase):
    def test_every_locked_image_is_named_by_its_digest(self):
        self.assertEqual(
            image_cache.pinned_references(LOCK),
            ["docker.io/library/python@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", "docker.io/library/ubuntu@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"],
        )

    def test_a_lock_without_images_is_refused(self):
        with self.assertRaises(images.ImageLockError):
            image_cache.pinned_references({"images": {}})

    def test_an_entry_without_a_digest_is_refused(self):
        with self.assertRaises(images.ImageLockError):
            image_cache.pinned_references({"images": {"x": {"reference": "docker.io/library/x"}}})

    def test_the_checked_in_lock_resolves_every_alias_it_names(self):
        # The cache is only worth its key if the lock the CI hashes is the lock
        # the harness resolves aliases from: every alias must answer with the
        # same reference@digest the cache would carry.
        lock = images.load_lock()
        aliases = sorted(lock.get("images") or {})
        self.assertTrue(aliases, "the checked-in lock names no image")
        resolved = images.resolve_all(aliases, lock)
        # One digest may sit behind two aliases (the client base and the echo
        # fixture both pin python:3.12-slim), and the cache carries it once.
        self.assertEqual(image_cache.pinned_references(lock), list(dict.fromkeys(resolved)))


class TestSaveAndLoad(unittest.TestCase):
    def test_save_pulls_and_writes_one_tarball_per_digest(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = Recorder()
            written = image_cache.save(Path(directory), runner=runner, lock=LOCK)
            self.assertEqual(len(written), 2)
            self.assertEqual(
                [call[:2] for call in runner.calls],
                [["podman", "pull"], ["podman", "save"], ["podman", "pull"], ["podman", "save"]],
            )
            pulls = [call[-1] for call in runner.calls if call[1] == "pull"]
            saves = [call[-1] for call in runner.calls if call[1] == "save"]
            self.assertEqual(pulls, [
                "docker.io/library/python@sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
                "docker.io/library/ubuntu@sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            ])
            self.assertEqual(saves, pulls, "each pulled digest is saved by its own reference")

    def test_a_failed_pull_stops_before_saving_anything(self):
        with tempfile.TemporaryDirectory() as directory:
            runner = Recorder(fail="pull")
            with self.assertRaises(RuntimeError):
                image_cache.save(Path(directory), runner=runner, lock=LOCK)
            self.assertFalse(any(call[1] == "save" for call in runner.calls))

    def test_load_reads_every_tarball_it_finds(self):
        with tempfile.TemporaryDirectory() as directory:
            for name in ("a.tar", "b.tar", "notes.txt"):
                (Path(directory) / name).write_bytes(b"x")
            runner = Recorder()
            loaded = image_cache.load(Path(directory), runner=runner)
            self.assertEqual([path.name for path in loaded], ["a.tar", "b.tar"])
            self.assertEqual(runner.calls[0], ["podman", "load", "-i", str(Path(directory) / "a.tar")])

    def test_a_failed_load_is_an_error_rather_than_a_silent_skip(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "a.tar").write_bytes(b"x")
            with self.assertRaises(RuntimeError):
                image_cache.load(Path(directory), runner=Recorder(fail="load"))

    def test_a_loaded_cache_with_a_wrong_digest_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            (Path(directory) / "a.tar").write_bytes(b"x")
            with self.assertRaises(RuntimeError) as caught:
                image_cache.load(
                    Path(directory),
                    runner=Recorder(reported=["docker.io/library/python@sha256:" + "f" * 64]),
                    lock=LOCK,
                )
            self.assertIn("unverified cache", str(caught.exception))


if __name__ == "__main__":
    unittest.main()
