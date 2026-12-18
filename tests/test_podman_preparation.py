#!/usr/bin/env python3
"""Prepare pinned client engines and receiver identity before any history runs."""
from __future__ import annotations

import contextlib
import functools
import hashlib
import http.server
import io
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import threading
import unittest
import zipfile
import gzip
from pathlib import Path
from types import SimpleNamespace
from unittest import mock

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools import run_podman_e2e  # noqa: E402
from tools.podman_e2e import client_image, preparation, result_v2  # noqa: E402
from tools.podman_e2e.runner import Case  # noqa: E402

XRAY_BANNER = "Xray 26.11.9 (Xray, Penetrates Everything.)"
MIHOMO_BANNER = "v1.19.34 MetaCubeX mihomo linux/amd64"
SINGBOX_BANNER = "sing-box version 1.14.6"


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def write_script(path: Path, banner: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(f"#!/bin/sh\necho '{banner}'\n", encoding="utf-8")
    path.chmod(0o755)
    return path


class _QuietHandler(http.server.SimpleHTTPRequestHandler):
    def log_message(self, format, *args):
        return


class FixtureMatrix:
    """Three tiny real artifacts pinned exactly as matrix.yaml pins the engines."""

    def __init__(self, root: Path):
        self.root = root
        self.sources = root / "sources"
        self.sources.mkdir(parents=True, exist_ok=True)
        self.cache = root / "cache"
        self.server = http.server.ThreadingHTTPServer(
            ("127.0.0.1", 0),
            functools.partial(_QuietHandler, directory=str(self.sources)),
        )
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        port = self.server.server_address[1]
        xray_source = write_script(root / "bin-xray", XRAY_BANNER)
        mihomo_source = write_script(root / "bin-mihomo", MIHOMO_BANNER)
        singbox_source = write_script(root / "bin-singbox", SINGBOX_BANNER)
        xray_zip = self.sources / "Xray-linux-64-v26.11.9.zip"
        with zipfile.ZipFile(xray_zip, "w") as bundle:
            bundle.writestr("Xray-linux-64/xray", xray_source.read_bytes())
        mihomo_gz = self.sources / "mihomo-linux-amd64-v1.19.34.gz"
        with gzip.open(mihomo_gz, "wb") as bundle:
            bundle.write(mihomo_source.read_bytes())
        singbox_tar = self.sources / "sing-box-1.14.6-linux-amd64.tar.gz"
        with tarfile.open(singbox_tar, "w:gz") as bundle:
            bundle.add(singbox_source, arcname="sing-box-1.14.6-linux-amd64/sing-box")
        self.paths = {
            "xray": xray_zip,
            "mihomo": mihomo_gz,
            "singbox": singbox_tar,
        }
        self.urls = {
            client_id: f"http://127.0.0.1:{port}/{path.name}"
            for client_id, path in self.paths.items()
        }
        self.matrix = {
            "version": 1,
            "product": {
                "xray_client_version": "26.11.9",
                "mihomo_client_version": "1.19.34",
                "singbox_client_version": "1.14.6",
            },
            "clients": [
                {
                    "id": "xray",
                    "binary": "xray",
                    "version_key": "xray_client_version",
                    "artifact": {
                        "url": self.urls["xray"],
                        "sha256": sha256_of(xray_zip),
                        "archive": "zip",
                        "member": "xray",
                    },
                    "version_check": {"argument": "version", "contains": "Xray 26.11.9"},
                },
                {
                    "id": "mihomo",
                    "binary": "mihomo",
                    "version_key": "mihomo_client_version",
                    "artifact": {
                        "url": self.urls["mihomo"],
                        "sha256": sha256_of(mihomo_gz),
                        "archive": "gz",
                        "member": "",
                    },
                    "version_check": {"argument": "-v", "contains": "v1.19.34"},
                },
                {
                    "id": "singbox",
                    "binary": "sing-box",
                    "version_key": "singbox_client_version",
                    "artifact": {
                        "url": self.urls["singbox"],
                        "sha256": sha256_of(singbox_tar),
                        "archive": "tar.gz",
                        "member": "sing-box-1.14.6-linux-amd64/sing-box",
                    },
                    "version_check": {
                        "argument": "version",
                        "contains": "sing-box version 1.14.6",
                    },
                },
            ],
        }
        self.matrix_path = root / "matrix.yaml"
        self.write_matrix()

    def close(self):
        self.server.shutdown()
        self.server.server_close()
        self.thread.join(timeout=5)

    def write_matrix(self):
        self.matrix_path.write_text(yaml.safe_dump(self.matrix), encoding="utf-8")

    def run_cli(self, cache: Path = None, matrix: Path = None):
        return subprocess.run(
            [
                sys.executable, "-m", "tools.podman_e2e.preparation",
                "--matrix", str(matrix or self.matrix_path),
                "--cache", str(cache or self.cache),
            ],
            cwd=REPO_ROOT, capture_output=True, text=True, timeout=120,
        )


class TestPreparation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.fixture = FixtureMatrix(self.root)
        self.addCleanup(self.fixture.close)

    def test_the_real_cli_prepares_every_pinned_client_and_reuses_its_cache(self):
        completed = self.fixture.run_cli()
        self.assertEqual(completed.returncode, 0, completed.stderr)
        payload = json.loads(completed.stdout)
        pins = {entry["id"]: entry for entry in payload["pins"]}
        self.assertEqual(set(pins), {"xray", "mihomo", "singbox"})
        self.assertEqual(pins["xray"]["version"], "26.11.9")
        self.assertEqual(pins["mihomo"]["version"], "1.19.34")
        self.assertEqual(pins["singbox"]["version"], "1.14.6")
        self.assertEqual(
            [fact["id"] for fact in payload["facts"]],
            ["mihomo", "singbox", "xray"],
        )
        for client_id, source in self.fixture.paths.items():
            cached = self.fixture.cache / client_id / source.name
            self.assertTrue(cached.is_file(), cached)
            self.assertEqual(sha256_of(cached), sha256_of(source))

        # A cached artifact is verified and used even when the source vanished.
        for source in self.fixture.paths.values():
            source.unlink()
        repeated = self.fixture.run_cli()
        self.assertEqual(repeated.returncode, 0, repeated.stderr)
        self.assertEqual(json.loads(repeated.stdout)["pins"], payload["pins"])

    def test_the_real_cli_refuses_a_wrong_sha256_before_any_history(self):
        self.fixture.matrix["clients"][0]["artifact"]["sha256"] = "0" * 64
        self.fixture.write_matrix()
        completed = self.fixture.run_cli()
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("preparation refused", completed.stderr)
        self.assertIn("SHA-256", completed.stderr)
        self.assertIn("matrix pins", completed.stderr)
        xray_cache = self.fixture.cache / "xray"
        self.assertFalse(
            [path for path in xray_cache.rglob("*") if path.is_file()]
            if xray_cache.exists() else []
        )

    def test_a_corrupted_cached_artifact_is_refused_not_redownloaded(self):
        self.assertEqual(self.fixture.run_cli().returncode, 0)
        cached = self.fixture.cache / "xray" / self.fixture.paths["xray"].name
        cached.write_bytes(cached.read_bytes() + b"corrupt")
        completed = self.fixture.run_cli()
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("cached artifact", completed.stderr)
        self.assertIn("SHA-256", completed.stderr)

    def test_a_cached_artifact_with_the_wrong_reported_version_is_refused(self):
        self.assertEqual(self.fixture.run_cli().returncode, 0)
        cached = self.fixture.cache / "xray" / self.fixture.paths["xray"].name
        wrong = write_script(self.root / "wrong-xray", "Xray 25.1.1")
        replacement = self.root / "wrong.zip"
        with zipfile.ZipFile(replacement, "w") as bundle:
            bundle.writestr("xray", wrong.read_bytes())
        # Keep the pinned hash so only the version probe can catch the swap.
        self.fixture.matrix["clients"][0]["artifact"]["sha256"] = sha256_of(replacement)
        self.fixture.write_matrix()
        cached.write_bytes(replacement.read_bytes())
        completed = self.fixture.run_cli()
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("which is not the pinned", completed.stderr)

    def test_prepare_cell_materializes_context_and_checks_receiver_and_images(self):
        context = SimpleNamespace(
            topology="aio",
            distribution="debian-13",
            harness_root=None,
            secret_dir=self.root / "secret",
            client_build_context=None,
            prepared_tools=None,
            prepared_clients=[],
            client_cache_dir=self.fixture.cache,
        )
        context.secret_dir.mkdir()
        ensured = []

        class FakePodman:
            def ensure_image(self, alias):
                ensured.append(alias)
                return alias

        tools = preparation.prepare_cell(
            context, FakePodman(), matrix_path=self.fixture.matrix_path, harness_commit="a" * 40
        )
        self.assertEqual(ensured, ["debian-13", "acme-pebble", "fixture-echo", "client-base"])
        self.assertEqual(context.prepared_tools, tools)
        self.assertEqual(tools["clients"], result_v2.client_pins(self.fixture.matrix))
        self.assertEqual(tools["receiver"]["kind"], "harness")
        self.assertEqual(
            tools["receiver"]["files_sha256"]["tests/fixtures/echo_server.py"],
            result_v2.sha256_file(REPO_ROOT / "tests/fixtures/echo_server.py"),
        )
        build_context = context.client_build_context
        self.assertTrue((build_context / "install_client_artifact.py").is_file())
        for client_id, source in self.fixture.paths.items():
            materialized = build_context / "client-artifacts" / f"{client_id}.artifact"
            self.assertTrue(materialized.is_file())
            self.assertEqual(materialized.read_bytes(), source.read_bytes())

    def test_prepare_cell_refuses_a_missing_receiver_file(self):
        harness = self.root / "harness"
        harness.mkdir()
        context = SimpleNamespace(
            topology="aio",
            distribution="debian-13",
            harness_root=harness,
            secret_dir=self.root / "secret",
            client_build_context=None,
            prepared_tools=None,
            prepared_clients=[],
            client_cache_dir=self.fixture.cache,
        )
        context.secret_dir.mkdir()
        with self.assertRaises(preparation.PreparationError) as caught:
            preparation.prepare_cell(
                context, None, matrix_path=self.fixture.matrix_path, harness_commit="a" * 40
            )
        self.assertIn("receiver file is missing", str(caught.exception))

    def test_prepare_cell_refuses_an_unverified_required_image(self):
        context = SimpleNamespace(
            topology="aio",
            distribution="debian-13",
            harness_root=None,
            secret_dir=self.root / "secret",
            client_build_context=None,
            prepared_tools=None,
            prepared_clients=[],
            client_cache_dir=self.fixture.cache,
        )
        context.secret_dir.mkdir()

        class BrokenPodman:
            def ensure_image(self, alias):
                raise client_image.ClientImageError(f"{alias}: bad digest")

        with self.assertRaises(preparation.PreparationError) as caught:
            preparation.prepare_cell(
                context, BrokenPodman(), matrix_path=self.fixture.matrix_path, harness_commit="a" * 40
            )
        self.assertIn("cannot be verified before the first history", str(caught.exception))

    def test_an_image_or_archive_receiver_identity_uses_its_digest(self):
        digest = "d" * 64
        for kind in ("image", "archive"):
            tools = result_v2.build_tools_identity(
                "a" * 40, receiver_kind=kind, receiver_digest=digest
            )
            self.assertEqual(tools["receiver"], {"kind": kind, "digest": digest})
        with self.assertRaises(ValueError):
            result_v2.build_tools_identity("a" * 40, receiver_kind="image")


class TestEntrypointPreparation(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.fixture = FixtureMatrix(self.root / "fixture")
        self.addCleanup(self.fixture.close)
        self.artifact_root = self.root / "artifacts"

    def run_entrypoint(self):
        started = []
        added = []

        class FakePodman:
            def __init__(self, context):
                self.context = context

            def ensure_image(self, alias):
                return alias

            def remove_stale_runs(self):
                return []

            def register_cleanup(self):
                pass

        class FakeRunner:
            def __init__(self, context):
                self.context = context

            def require_group(self, group):
                pass

            def add(self, case):
                added.append(case.id)

            def on_failure(self, hook):
                pass

            def execute(self):
                started.append(True)
                return 0

        def suite(*args, **kwargs):
            return [Case("AIO-INSTALL", "aio", lambda context: {})]

        stderr = io.StringIO()
        with mock.patch.object(preparation, "MATRIX_PATH", self.fixture.matrix_path), \
                mock.patch.object(run_podman_e2e, "Podman", FakePodman), \
                mock.patch.object(run_podman_e2e, "Runner", FakeRunner), \
                mock.patch.object(run_podman_e2e, "build_suite", suite), \
                mock.patch.object(run_podman_e2e.catalog, "require_executable", lambda cases: None), \
                mock.patch.dict(os.environ, {preparation.CLIENT_CACHE_ENV: str(self.fixture.cache)}), \
                contextlib.redirect_stdout(io.StringIO()), \
                contextlib.redirect_stderr(stderr):
            status = run_podman_e2e.main([
                "--topology", "aio", "--distribution", "debian-13",
                "--artifact-root", str(self.artifact_root),
            ])
        return status, started, added, stderr.getvalue()

    def test_a_bad_digest_stops_the_entrypoint_before_the_first_history(self):
        self.fixture.matrix["clients"][0]["artifact"]["sha256"] = "f" * 64
        self.fixture.write_matrix()
        status, started, added, stderr = self.run_entrypoint()
        self.assertEqual(status, 1)
        self.assertEqual(started, [], "no history may start on an unverified client")
        self.assertEqual(added, [])
        self.assertIn("preparation refused", stderr)
        self.assertEqual(list(self.artifact_root.glob("*")) if self.artifact_root.exists() else [], [])

    def test_a_good_preparation_lets_the_entrypoint_reach_its_runner(self):
        status, started, added, stderr = self.run_entrypoint()
        self.assertEqual(status, 0, stderr)
        self.assertEqual(started, [True])
        self.assertEqual(added, ["AIO-INSTALL"])
        self.assertEqual(stderr, "")
        for client_id, source in self.fixture.paths.items():
            cached = self.fixture.cache / client_id / source.name
            self.assertTrue(cached.is_file())


if __name__ == "__main__":
    unittest.main()
