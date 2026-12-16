#!/usr/bin/env python3
"""Suite nonroot: parallel execution and deterministic sharding in tests/run_ci.py."""
import contextlib
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

TESTS_DIR = Path(__file__).resolve().parent
if str(TESTS_DIR) not in sys.path:
    sys.path.insert(0, str(TESTS_DIR))

import run_ci  # noqa: E402


class TestRunCiParallel(unittest.TestCase):
    """Validate --workers, --shard, privilege boundaries, and isolated shard execution."""

    def test_parse_shard_accepts_valid_specs(self):
        self.assertEqual(run_ci.parse_shard("1/1"), (1, 1))
        self.assertEqual(run_ci.parse_shard("1/4"), (1, 4))
        self.assertEqual(run_ci.parse_shard("4/4"), (4, 4))
        self.assertEqual(run_ci.parse_shard("2/5"), (2, 5))

    def test_parse_shard_rejects_invalid_specs(self):
        invalid = ("", "0/2", "3/2", "1/0", "-1/2", "1/-2", "1/2/3", "abc", "1/", "/2", "1 / 2", "١/٢", "²/³")
        for spec in invalid:
            with self.subTest(spec=spec):
                with self.assertRaises(ValueError):
                    run_ci.parse_shard(spec)

    def test_partition_classes_is_disjoint_complete_and_deterministic_for_all_suites(self):
        for suite_name, class_names in run_ci.SUITES.items():
            weighted = [(name, (idx % 7) + 1) for idx, name in enumerate(sorted(class_names))]
            expected = set(class_names)
            for shard_count in (1, 2, 3, 4, 8):
                with self.subTest(suite=suite_name, shards=shard_count):
                    seen = []
                    for shard_index in range(1, shard_count + 1):
                        part = run_ci.partition_classes(weighted, shard_index, shard_count)
                        self.assertEqual(
                            part,
                            run_ci.partition_classes(weighted, shard_index, shard_count),
                            "sharding must be deterministic across calls",
                        )
                        seen.extend(part)
                    self.assertEqual(len(seen), len(set(seen)), "shards must never overlap")
                    self.assertEqual(set(seen), expected, "union of shards must equal full suite")

    def test_partition_classes_rejects_invalid_bounds_and_duplicates(self):
        sample = [("mod.TestA", 2), ("mod.TestB", 3)]
        with self.assertRaises(ValueError):
            run_ci.partition_classes(sample, 0, 2)
        with self.assertRaises(ValueError):
            run_ci.partition_classes(sample, 3, 2)
        with self.assertRaises(ValueError):
            run_ci.partition_classes(sample, 1, 0)
        with self.assertRaises(ValueError):
            run_ci.partition_classes([("mod.TestA", 1), ("mod.TestA", 2)], 1, 2)
        with self.assertRaises(ValueError):
            run_ci.partition_classes(sample, True, 2)
        with self.assertRaises(ValueError):
            run_ci.partition_classes(sample, 1, True)

    def test_cli_invalid_arguments_and_privilege_fail_closed_before_collect(self):
        for argv in (
            ["--suite", "nonroot", "--workers", "0"],
            ["--suite", "nonroot", "--workers", "-2"],
            ["--suite", "nonroot", "--shard", "0/2"],
            ["--suite", "nonroot", "--shard", "3/2"],
            ["--suite", "nonroot", "--shard", "bad"],
        ):
            with self.subTest(argv=argv):
                stderr = io.StringIO()
                with mock.patch.object(run_ci, "collect_classes") as collect_mock, \
                        contextlib.redirect_stderr(stderr):
                    rc = run_ci.main(argv)
                self.assertNotEqual(rc, 0)
                self.assertIn("ARGUMENTS: FAIL", stderr.getvalue())
                collect_mock.assert_not_called()

        # Wrong EUID must fail closed before collecting or spawning workers.
        wrong_suite = "nonroot" if os.geteuid() == 0 else "root"
        stderr = io.StringIO()
        with mock.patch.object(run_ci, "collect_classes") as collect_mock, \
                contextlib.redirect_stderr(stderr):
            rc = run_ci.main(["--suite", wrong_suite, "--workers", "2"])
        self.assertEqual(rc, 1)
        self.assertIn("PRIVILEGE: FAIL", stderr.getvalue())
        collect_mock.assert_not_called()

    def test_parallel_workers_propagate_pass_failure_crash_and_isolation(self):
        suite_name = "root" if os.geteuid() == 0 else "nonroot"
        with tempfile.TemporaryDirectory(prefix="gowave-run-ci-test-") as tmp:
            tmp_path = Path(tmp)
            (tmp_path / "test_synthetic_alpha.py").write_text(
                "import os, unittest\n"
                "class TestAlpha(unittest.TestCase):\n"
                "    def test_one(self):\n"
                "        os.environ['GOWAVE_LEAK_SENTINEL'] = 'leaked'\n"
                "        self.assertEqual(1 + 1, 2)\n"
                "    def test_two(self):\n"
                "        self.assertTrue(True)\n",
                encoding="utf-8",
            )
            (tmp_path / "test_synthetic_beta.py").write_text(
                "import os, unittest\n"
                "class TestBeta(unittest.TestCase):\n"
                "    def test_isolated_env(self):\n"
                "        self.assertNotIn('GOWAVE_LEAK_SENTINEL', os.environ)\n",
                encoding="utf-8",
            )
            (tmp_path / "test_synthetic_fail.py").write_text(
                "import unittest\n"
                "class TestBroken(unittest.TestCase):\n"
                "    def test_boom(self):\n"
                "        self.fail('intentional worker failure')\n",
                encoding="utf-8",
            )
            (tmp_path / "test_synthetic_crash.py").write_text(
                "import os, unittest\n"
                "class TestCrash(unittest.TestCase):\n"
                "    def test_hard_exit(self):\n"
                "        os._exit(42)\n",
                encoding="utf-8",
            )

            # 1. Passing isolated workers
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = run_ci.run_parallel_classes(
                    [("test_synthetic_alpha.TestAlpha", 2), ("test_synthetic_beta.TestBeta", 1)],
                    suite_name=suite_name,
                    workers=2,
                    tests_dir=tmp_path,
                )
            self.assertEqual(rc, 0, f"stdout={out.getvalue()}\nstderr={err.getvalue()}")
            self.assertIn("Ran 3 tests across 2 classes", out.getvalue())
            self.assertIn("OK", out.getvalue())

            # 2. Failing test class propagates non-zero and names failing class
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = run_ci.run_parallel_classes(
                    [("test_synthetic_alpha.TestAlpha", 2), ("test_synthetic_fail.TestBroken", 1)],
                    suite_name=suite_name,
                    workers=2,
                    tests_dir=tmp_path,
                )
            self.assertEqual(rc, 1)
            self.assertIn("test_synthetic_fail.TestBroken", err.getvalue())
            self.assertIn("intentional worker failure", err.getvalue())

            # 3. Crashing worker subprocess propagates non-zero and names crashing class
            out, err = io.StringIO(), io.StringIO()
            with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                rc = run_ci.run_parallel_classes(
                    [("test_synthetic_crash.TestCrash", 1)],
                    suite_name=suite_name,
                    workers=2,
                    tests_dir=tmp_path,
                )
            self.assertEqual(rc, 1)
            self.assertIn("test_synthetic_crash.TestCrash", err.getvalue())
            self.assertIn("exit 42", err.getvalue())

    def test_cli_subprocess_rejects_zero_workers_and_bad_shard(self):
        for extra in (["--workers", "0"], ["--shard", "0/2"], ["--shard", "3/2"]):
            with self.subTest(extra=extra):
                completed = subprocess.run(
                    [sys.executable, str(TESTS_DIR / "run_ci.py"), "--suite", "nonroot", *extra],
                    capture_output=True,
                    text=True,
                    timeout=30,
                    check=False,
                )
                self.assertNotEqual(completed.returncode, 0)
                self.assertIn("ARGUMENTS: FAIL", completed.stderr)

    def test_ci_nonroot_rejects_missing_xray_path(self):
        stderr = io.StringIO()
        with mock.patch.dict(os.environ, GITHUB_ACTIONS="true"), \
                mock.patch.object(run_ci, "_check_privilege", return_value=True), \
                mock.patch.object(run_ci, "collect_classes"), contextlib.redirect_stderr(stderr):
            os.environ.pop("GOWAVE_TEST_XRAY_BIN", None)
            self.assertEqual(run_ci.main(["--suite", "nonroot", "--workers", "4"]), 1)
        self.assertIn("GOWAVE_TEST_XRAY_BIN must name an absolute executable file", stderr.getvalue())

    def test_parallel_ci_requires_success_of_each_exact_test_id(self):
        required = sorted(run_ci.REQUIRED_NONROOT_TESTS)
        for missing in (None, *required):
            for skipped in (False, True):
                with self.subTest(missing=missing, skipped=skipped):
                    payload = {
                        "class_name": "synthetic", "tests_run": 3, "elapsed_seconds": 0,
                        "failures": [], "errors": [], "unexpected_successes": [],
                        "skipped": [(missing if missing and skipped else "other.test", "not available")],
                        "required_successes": [test for test in required if test != missing],
                        "was_successful": True,
                    }
                    out, err = io.StringIO(), io.StringIO()
                    with mock.patch.object(run_ci, "_execute_class_subprocess", return_value=payload), \
                            contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
                        rc = run_ci.run_parallel_classes(
                            [("synthetic", 3)], "nonroot", 2, required=run_ci.REQUIRED_NONROOT_TESTS,
                        )
                    self.assertEqual(rc, int(missing is not None))
                    if missing:
                        self.assertIn(missing, err.getvalue())
                    else:
                        self.assertIn("OK (skipped=1)", out.getvalue())

    def test_worker_timeout_decodes_bytes_stderr_cleanly(self):
        exc = subprocess.TimeoutExpired(cmd=["python3"], timeout=1, stderr=b"timed-out-detail\n")
        with tempfile.TemporaryDirectory(prefix="gowave-run-ci-timeout-") as tmp:
            with mock.patch.object(run_ci.subprocess, "run", side_effect=exc):
                payload = run_ci._execute_class_subprocess("mod.TestSlow", "nonroot", tmp)
        self.assertFalse(payload["was_successful"])
        self.assertEqual(len(payload["errors"]), 1)
        message = payload["errors"][0][1]
        self.assertIn("timed-out-detail", message)
        self.assertNotIn("b'timed-out-detail", message)


if __name__ == "__main__":
    unittest.main()
