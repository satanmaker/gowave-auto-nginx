#!/usr/bin/env python3
"""Suite nonroot: result v2, independent expected-execution and real process bounds."""
import json
import os
import signal
import subprocess
import sys
import tempfile
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.podman_e2e import matrix, result_v2  # noqa: E402
from tools.podman_e2e.runner import (  # noqa: E402
    BLOCKED,
    FAIL,
    INCOMPLETE,
    PASS,
    Case,
    RunContext,
    Runner,
)


class TestResultV2(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def context(self, **kwargs):
        return RunContext(
            "aio", self.root, budget_seconds=30,
            run_id="podman-aio-resultv2-abcdef12", **kwargs,
        )

    def read(self, directory, name):
        return json.loads((directory / name).read_text(encoding="utf-8"))

    def test_expected_is_published_before_the_first_case_and_result_is_v2(self):
        context = self.context(options={"vision": False, "node_vision": False})
        observed = {}

        def inspects_expected(ctx):
            expected_path = ctx.artifact_dir / result_v2.EXPECTED_FILE_NAME
            observed["expected_during_case"] = json.loads(
                expected_path.read_text(encoding="utf-8")
            )
            return {"note": "ok"}

        runner = Runner(context)
        runner.add(Case("AIO-INSTALL", "aio", inspects_expected))
        self.assertEqual(runner.execute(), 0)
        result = self.read(context.artifact_dir, "result.json")
        expected = self.read(context.artifact_dir, result_v2.EXPECTED_FILE_NAME)
        self.assertEqual(result["schema"], result_v2.RESULT_SCHEMA)
        self.assertEqual(result["version"], result_v2.RESULT_VERSION)
        self.assertEqual(expected["schema"], result_v2.EXPECTED_SCHEMA)
        self.assertEqual(observed["expected_during_case"], expected)
        for field in ("execution", "candidate", "plan", "tools", "journeys"):
            self.assertIn(field, expected)
        for field in ("execution", "candidate", "plan", "tools", "journeys", "overall"):
            self.assertIn(field, result)
        execution = result["execution"]
        self.assertEqual(execution["campaign_id"], expected["execution"]["campaign_id"])
        self.assertEqual(execution["cell_id"], expected["execution"]["cell_id"])
        self.assertIsNone(execution["ci_run_id"])
        self.assertTrue(execution["completed"])
        self.assertRegex(execution["started_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertRegex(execution["finished_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")
        self.assertGreaterEqual(execution["started_at"], expected["execution"]["window"]["not_before"])
        self.assertLessEqual(execution["finished_at"], expected["execution"]["window"]["not_after"])
        self.assertEqual(result["plan"], expected["plan"])
        self.assertEqual(result["plan"]["selection_mode"], "full")
        self.assertEqual(result["plan"]["filters"], [])
        self.assertFalse(result["plan"]["reused"])
        self.assertIsNone(result["plan"]["reused_from"])
        self.assertEqual(result["candidate"], expected["candidate"])
        self.assertEqual(result["tools"], expected["tools"])
        journey = result["journeys"][0]
        self.assertEqual(journey["id"], "AIO-INSTALL")
        self.assertEqual(journey["status"], PASS)
        self.assertTrue(journey["executed"])
        step = journey["steps"][0]
        self.assertEqual(step["id"], "aio-install")
        self.assertEqual(step["status"], PASS)
        self.assertTrue(step["executed"])
        self.assertEqual(step["depends_on"], [])
        self.assertRegex(step["started_at"], r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")

    def test_expected_catalog_journeys_follow_matrix_options_and_applicability(self):
        disabled = result_v2.catalog_journeys("aio", {"vision": False, "node_vision": False})
        enabled = result_v2.catalog_journeys("aio", {"vision": True, "node_vision": False})
        self.assertEqual(len(disabled), 137)
        self.assertEqual(len(enabled), 139)
        self.assertNotIn("AIO-DP-VISION-xray", [entry["id"] for entry in disabled])
        vision = next(entry for entry in enabled if entry["id"] == "AIO-DP-VISION-xray")
        self.assertEqual(
            vision["steps"][0]["tuples"][0],
            {
                "inbound": "VISION", "node": None, "client": "xray",
                "transport": "tcp", "path": "direct", "security": "tls",
                "control": "positive",
            },
        )
        panel = result_v2.catalog_journeys(
            "multi-node", {"vision": True, "node_vision": False}
        )
        both = result_v2.catalog_journeys(
            "multi-node", {"vision": True, "node_vision": True}
        )
        self.assertEqual(len(both), len(panel) + 2)
        self.assertIn("MN-DP-panel-VISION-xray", [entry["id"] for entry in panel])
        self.assertNotIn("MN-DP-node-VISION-xray", [entry["id"] for entry in panel])
        self.assertIn("MN-DP-node-VISION-xray", [entry["id"] for entry in both])

    def test_tools_and_catalog_hashes_are_pinned_from_the_current_manifest(self):
        tools = result_v2.build_tools_identity("a" * 40)
        pins = {entry["id"]: entry for entry in tools["clients"]}
        self.assertEqual(set(pins), set(matrix.clients(matrix.load())))
        self.assertEqual(pins["xray"]["version"], "26.11.9")
        self.assertEqual(len(pins["xray"]["sha256"]), 64)
        receiver = tools["receiver"]
        self.assertEqual(receiver["kind"], "harness")
        self.assertEqual(receiver["harness_commit"], "a" * 40)
        self.assertEqual(
            receiver["files_sha256"]["tests/fixtures/echo_server.py"],
            result_v2.sha256_file(REPO_ROOT / "tests/fixtures/echo_server.py"),
        )

    def test_candidate_reflects_the_verified_runtime_identity(self):
        context = self.context()
        product = {
            "product_source_kind": "runtime",
            "product_commit": "b" * 40,
            "runtime_archive_sha256": "c" * 64,
            "runtime_manifest_sha256": "d" * 64,
        }
        context.environment["product"] = product
        runner = Runner(context)
        runner.add(Case("AIO-INSTALL", "aio", lambda ctx: {}))
        self.assertEqual(runner.execute(), 0)
        result = self.read(context.artifact_dir, "result.json")
        expected = self.read(context.artifact_dir, result_v2.EXPECTED_FILE_NAME)
        self.assertEqual(result["candidate"], expected["candidate"])
        self.assertEqual(result["candidate"]["product_commit"], "b" * 40)
        self.assertEqual(result["candidate"]["runtime_archive_sha256"], "c" * 64)
        self.assertEqual(result["candidate"]["runtime_manifest_sha256"], "d" * 64)
        self.assertRegex(result["candidate"]["harness_commit"], r"^[0-9a-f]{40}$")
        self.assertEqual(result["plan"]["catalog_sha256"], result_v2.catalog_sha256())

    def test_missing_expected_journey_keeps_overall_from_passing(self):
        context = self.context()
        candidate = result_v2.candidate_identity({"commit": "a" * 40}, {})
        expected = result_v2.build_expected_execution(
            topology="aio", distribution="debian-13",
            options={"vision": False, "node_vision": False},
            campaign_id="campaign-1", cell_id="cell-1",
            candidate=candidate, tools=result_v2.build_tools_identity("a" * 40),
            budget_seconds=30,
            journeys=[
                {"id": "A", "steps": [{"id": "a", "depends_on": [], "tuples": []}]},
                {"id": "B", "steps": [{"id": "b", "depends_on": [], "tuples": []}]},
            ],
        )
        context.expected_execution = expected
        runner = Runner(context)
        runner.add(Case("A", "aio", lambda ctx: {}))
        self.assertEqual(runner.execute(), 1)
        result = self.read(context.artifact_dir, "result.json")
        self.assertEqual(result["overall"], INCOMPLETE)
        self.assertFalse(result["execution"]["completed"])
        by_id = {entry["id"]: entry for entry in result["journeys"]}
        self.assertEqual(by_id["A"]["status"], PASS)
        self.assertEqual(by_id["B"]["status"], INCOMPLETE)
        self.assertFalse(by_id["B"]["executed"])
        self.assertEqual(by_id["B"]["steps"][0]["status"], INCOMPLETE)

    def test_data_plane_journey_carries_its_explicit_tuple_result(self):
        context = self.context(options={"vision": False, "node_vision": False})
        runner = Runner(context)
        runner.add(Case("AIO-DP-REALITY-xray", "aio", lambda ctx: {}))
        self.assertEqual(runner.execute(), 0)
        result = self.read(context.artifact_dir, "result.json")
        expected = self.read(context.artifact_dir, result_v2.EXPECTED_FILE_NAME)
        expected_tuple = expected["journeys"][0]["steps"][0]["tuples"][0]
        self.assertEqual(
            expected_tuple,
            {
                "inbound": "REALITY", "node": None, "client": "xray",
                "transport": "tcp", "path": "direct", "security": "reality",
                "control": "positive",
            },
        )
        observed = result["journeys"][0]["steps"][0]["tuples"][0]
        self.assertEqual(
            {key: observed[key] for key in result_v2.TUPLE_FIELDS},
            expected_tuple,
        )
        self.assertEqual(observed["status"], PASS)
        self.assertTrue(observed["executed"])

    def test_a_step_whose_dependency_failed_is_recorded_blocked(self):
        context = self.context()
        candidate = result_v2.candidate_identity({"commit": "a" * 40}, {})
        context.expected_execution = result_v2.build_expected_execution(
            topology="aio", distribution="debian-13",
            options={"vision": False, "node_vision": False},
            campaign_id="campaign-2", cell_id="cell-2",
            candidate=candidate, tools=result_v2.build_tools_identity("a" * 40),
            budget_seconds=30,
            journeys=[{
                "id": "J",
                "steps": [
                    {"id": "first", "depends_on": [], "tuples": []},
                    {"id": "second", "depends_on": ["first"], "tuples": []},
                ],
            }],
        )

        def fails(ctx):
            raise AssertionError("J: first step failed")

        runner = Runner(context)
        runner.add(Case("J", "aio", fails))
        self.assertEqual(runner.execute(), 1)
        result = self.read(context.artifact_dir, "result.json")
        steps = result["journeys"][0]["steps"]
        self.assertEqual([step["status"] for step in steps], [FAIL, BLOCKED])
        self.assertEqual([step["executed"] for step in steps], [True, False])
        self.assertIsNone(steps[1]["started_at"])

    def test_secrets_stay_out_of_both_serialized_documents(self):
        context = self.context()
        secret = "result-v2-private-token-1234567890"

        def leaks(ctx):
            ctx.write_secret("private-token", secret)
            return {"echo": secret}

        runner = Runner(context)
        runner.add(Case("AIO-INSTALL", "aio", leaks))
        runner.execute()
        raw_result = (context.artifact_dir / "result.json").read_text(encoding="utf-8")
        raw_expected = (context.artifact_dir / result_v2.EXPECTED_FILE_NAME).read_text(
            encoding="utf-8"
        )
        self.assertNotIn(secret, raw_result)
        self.assertNotIn(secret, raw_expected)
        self.assertIn("[REDACTED]", raw_result)
        self.assertEqual(
            (context.artifact_dir / "result.json").stat().st_mode & 0o777, 0o600
        )
        self.assertEqual(
            (context.artifact_dir / result_v2.EXPECTED_FILE_NAME).stat().st_mode & 0o777,
            0o600,
        )
        self.assertFalse(
            [path.name for path in context.artifact_dir.iterdir() if path.name.endswith(".tmp")]
        )

    def test_timeout_terminates_a_real_child_tree_and_is_fail_not_pass(self):
        context = self.context()
        pidfile = self.root / "sleep.pid"

        def hangs(ctx):
            script = f"sleep 30 & echo $! > {pidfile}; wait"
            subprocess.run(["bash", "-c", script], check=True)

        runner = Runner(context)
        runner.add(Case("AIO-SLOW", "aio", hangs, timeout_seconds=1))
        started = time.monotonic()
        self.assertEqual(runner.execute(), 1)
        self.assertLess(time.monotonic() - started, 5.0)
        result = self.read(context.artifact_dir, "result.json")
        case = result["cases"][0]
        self.assertEqual(case["status"], FAIL)
        self.assertIn("case timed out after 1s", case["message"])
        self.assertEqual(result["overall"], FAIL)
        self.assertTrue(result["execution"]["completed"])
        child = int(pidfile.read_text(encoding="utf-8").strip())
        deadline = time.monotonic() + 1.0
        alive = True
        while time.monotonic() < deadline:
            try:
                os.kill(child, 0)
            except ProcessLookupError:
                alive = False
                break
            time.sleep(0.05)
        if alive:
            try:
                os.kill(child, signal.SIGKILL)
            except ProcessLookupError:
                alive = False
        self.assertFalse(alive, f"descendant process {child} survived the case timeout")

    def test_real_process_blocked_descendants_are_not_executed(self):
        context = self.context()
        marker = self.root / "descendant-ran"

        def failing(ctx):
            subprocess.run(["bash", "-c", "exit 7"], check=False)
            raise AssertionError("AIO-FAIL: the install exited non-zero")

        def descendant(ctx):
            subprocess.run(["bash", "-c", f"printf ran > {marker}"], check=True)
            return {}

        runner = Runner(context)
        runner.add(Case("AIO-FAIL", "aio", failing))
        runner.add(Case("AIO-CHILD", "aio", descendant, depends_on=["AIO-FAIL"]))
        runner.add(Case("AIO-GRANDCHILD", "aio", descendant, depends_on=["AIO-CHILD"]))
        self.assertEqual(runner.execute(), 1)
        result = self.read(context.artifact_dir, "result.json")
        by_id = {entry["id"]: entry for entry in result["cases"]}
        self.assertEqual(by_id["AIO-FAIL"]["status"], FAIL)
        self.assertEqual(by_id["AIO-CHILD"]["status"], BLOCKED)
        self.assertEqual(by_id["AIO-GRANDCHILD"]["status"], BLOCKED)
        self.assertIn("AIO-FAIL", by_id["AIO-CHILD"]["message"])
        self.assertIn("AIO-CHILD", by_id["AIO-GRANDCHILD"]["message"])
        self.assertFalse(marker.exists(), "a blocked descendant must not execute")
        journeys = {entry["id"]: entry for entry in result["journeys"]}
        self.assertFalse(journeys["AIO-CHILD"]["executed"])
        self.assertEqual(journeys["AIO-GRANDCHILD"]["status"], BLOCKED)
        self.assertEqual(result["overall"], FAIL)

    def test_budget_cap_is_incomplete_and_not_completed(self):
        context = self.context()
        context.budget_seconds = 1

        def slow(ctx):
            time.sleep(5)

        runner = Runner(context)
        runner.add(Case("AIO-SLOW", "aio", slow, timeout_seconds=30))
        runner.add(Case("AIO-NEVER", "aio", lambda ctx: None))
        self.assertEqual(runner.execute(), 1)
        result = self.read(context.artifact_dir, "result.json")
        self.assertEqual(result["overall"], INCOMPLETE)
        self.assertFalse(result["execution"]["completed"])
        statuses = {case["id"]: case["status"] for case in result["cases"]}
        self.assertEqual(statuses, {"AIO-SLOW": INCOMPLETE, "AIO-NEVER": INCOMPLETE})


if __name__ == "__main__":
    unittest.main()
