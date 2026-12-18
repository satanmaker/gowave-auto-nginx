#!/usr/bin/env python3
"""Suite nonroot: the traceability table is an audit, not a document.

`tests/cases/traceability.yaml` maps every scenario of the podman-e2e spec to
catalog journeys with explicit steps and standalone static audits, plus the CI
jobs that run them. The real `tools.podman_e2e.trace` CLI is exercised on copies
of that table: the valid table passes `--check`, an open gap is refused by
`--strict`, and an unknown journey, step, audit or job, an old unittest class
field, an invalid gap or a journey without an executable driver is refused.
"""
import copy
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from tools.podman_e2e import catalog as catalog_module  # noqa: E402
from tools.podman_e2e import result_v2  # noqa: E402
from tools.podman_e2e import trace  # noqa: E402

TABLE = ROOT / "tests" / "cases" / "traceability.yaml"
CATALOG = ROOT / "tests" / "cases" / "catalog.yaml"


def run_trace(arguments):
    return subprocess.run(
        [sys.executable, "-m", "tools.podman_e2e.trace", *arguments],
        cwd=ROOT,
        capture_output=True,
        text=True,
        timeout=120,
    )


class TestTraceabilityTable(unittest.TestCase):
    def setUp(self):
        self.table = yaml.safe_load(TABLE.read_text(encoding="utf-8"))
        self.catalog = catalog_module.load_catalog()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.table_path = Path(self.tmp.name) / "traceability.yaml"
        self.catalog_path = Path(self.tmp.name) / "catalog.yaml"

    def write_table(self):
        self.table_path.write_text(
            yaml.safe_dump(self.table, sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )
        return self.table_path

    def write_catalog(self):
        self.catalog_path.write_text(
            yaml.safe_dump(self.catalog, sort_keys=False, allow_unicode=True),
            encoding="utf-8",
        )
        return self.catalog_path

    def first_row(self):
        return self.table["requirements"][0]["scenarios"][0]

    def assert_cli_refuses(self, expected, with_catalog=False):
        arguments = ["--table", str(self.write_table())]
        if with_catalog:
            arguments += ["--catalog", str(self.write_catalog())]
        result = run_trace(arguments)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn(expected, result.stdout + result.stderr)
        return result

    def test_the_checked_in_table_passes_check_and_refuses_strict_with_open_gaps(self):
        checked = run_trace(["--check"])
        self.assertEqual(checked.returncode, 0, checked.stdout + checked.stderr)
        self.assertIn("127 scenarios, 127 rows", checked.stdout)
        strict = run_trace(["--strict"])
        self.assertNotEqual(strict.returncode, 0)
        self.assertIn("--strict refuses a mapping that still has gaps", strict.stdout)

    def test_the_report_is_what_the_table_renders_to(self):
        self.assertEqual(trace.report_problems(self.table), [])

    def test_a_valid_table_copy_passes_the_cli(self):
        result = run_trace(["--table", str(self.write_table())])
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_an_unknown_journey_id_is_refused(self):
        self.first_row()["journeys"].append(
            {"id": "AIO-NOT-A-JOURNEY", "steps": ["aio-not-a-journey"], "topologies": ["aio"]}
        )
        self.assert_cli_refuses("unknown journey id 'AIO-NOT-A-JOURNEY'")

    def test_an_unknown_step_is_refused(self):
        self.first_row()["journeys"][0]["steps"].append("no-such-step")
        self.assert_cli_refuses("unknown step 'no-such-step'")

    def test_steps_out_of_catalog_order_are_refused(self):
        entry = next(case for case in self.catalog["cases"] if case["id"] == "AIO-INSTALL")
        entry["steps"].append(
            {"id": "verify-installed", "depends_on": [entry["steps"][0]["id"]], "matrix_tuples": []}
        )
        ref = self.first_row()["journeys"][0]
        ref["steps"] = ["verify-installed", ref["steps"][0]]
        self.assert_cli_refuses("steps are not in catalog order", with_catalog=True)

    def test_an_unknown_topology_is_refused(self):
        self.first_row()["journeys"][0]["topologies"] = ["nowhere"]
        self.assert_cli_refuses("unknown topology 'nowhere'")

    def test_an_unknown_audit_is_refused(self):
        self.first_row()["audits"] = ["no-such-audit"]
        self.assert_cli_refuses("unknown audit 'no-such-audit'")

    def test_an_unknown_job_is_refused(self):
        self.first_row()["jobs"].append("No Such Job")
        self.assert_cli_refuses("no workflow declares the job 'No Such Job'")

    def test_an_old_test_class_id_is_refused(self):
        self.first_row()["tests"] = ["tests.test_podman_aio.TestAioSuite"]
        self.assert_cli_refuses("legacy field 'tests' is not accepted")

    def test_the_old_cases_field_is_refused(self):
        self.first_row()["cases"] = ["AIO-INSTALL"]
        self.assert_cli_refuses("legacy field 'cases' is not accepted")

    def test_a_legacy_behaviour_test_list_is_refused(self):
        self.table["behaviours"][0]["tests"] = ["tests.test_podman_aio.TestAioSuite"]
        self.assert_cli_refuses("legacy field 'tests' is not accepted")

    def test_a_gap_owned_by_a_closed_task_is_refused(self):
        self.first_row()["gap"] = "1.1 — closed ledger task"
        self.assert_cli_refuses("whose box is already closed")

    def test_a_gap_naming_no_task_is_refused(self):
        self.first_row()["gap"] = "99.9 — missing ledger task"
        self.assert_cli_refuses("names no task of the ledger")

    def test_a_journey_without_an_executable_driver_is_refused(self):
        entry = next(case for case in self.catalog["cases"] if case["id"] == "AIO-INSTALL")
        entry["drivers"] = {}
        result = self.assert_cli_refuses(
            "missing executable driver for topology", with_catalog=True
        )
        self.assertIn("AIO-INSTALL", result.stdout + result.stderr)

    def test_a_journey_without_steps_is_refused(self):
        self.first_row()["journeys"][0]["steps"] = []
        self.assert_cli_refuses("names no step of the journey")

    def test_a_row_with_only_old_fixture_fields_proves_nothing(self):
        row = self.first_row()
        for field in ("journeys", "audits"):
            row.pop(field, None)
        self.assert_cli_refuses("has no journey, no audit, and no gap")

    def test_a_journey_already_mapped_in_journeys_by_requirement_is_refused(self):
        entry = self.table["journeys_by_requirement"][0]
        row_ref = copy.deepcopy(self.first_row()["journeys"][0])
        entry["journeys"].append(row_ref)
        self.assert_cli_refuses("is already mapped to a scenario")


class TestMatrixAndCounts(unittest.TestCase):
    def setUp(self):
        self.table = yaml.safe_load(TABLE.read_text(encoding="utf-8"))
        self.catalog = catalog_module.load_catalog()

    def test_positive_counts_match_the_catalog_and_matrix(self):
        self.assertEqual(trace.positive_counts(self.catalog), [])

    def test_a_changed_catalog_count_is_refused(self):
        document = copy.deepcopy(self.catalog)
        document["expected_positive_case_counts"]["aio"]["vision_disabled"] = 11
        problems = trace.positive_counts(document)
        self.assertTrue(
            any("aio/vision_disabled" in problem and "declares 11" in problem
                for problem in problems)
        )

    def test_the_required_matrix_rows_are_named_by_scenarios(self):
        self.assertEqual(trace.matrix_problems(self.table, self.catalog), [])

    def test_missing_a_matrix_row_is_refused(self):
        document = copy.deepcopy(self.table)
        for group in document["requirements"]:
            for row in group["scenarios"]:
                row["journeys"] = [
                    ref for ref in row.get("journeys") or []
                    if not (ref["id"].startswith("AIO-DP-") or ref["id"].startswith("MN-DP-"))
                ]
        problems = trace.matrix_problems(document, self.catalog)
        self.assertTrue(any("no scenario names the matrix row" in problem for problem in problems))

    def test_declared_cases_come_from_catalog_and_matrix_applicability(self):
        base = trace.declared_cases(catalogue=self.catalog)
        self.assertNotIn("AIO-DP-VISION-xray", base["aio"])
        enabled = trace.declared_cases(vision=True, catalogue=self.catalog)
        self.assertIn("AIO-DP-VISION-xray", enabled["aio"])
        self.assertIn("MN-DP-panel-VISION-xray", enabled["multi-node"])
        self.assertNotIn("MN-DP-node-VISION-xray", enabled["multi-node"])


class TestRunVerification(unittest.TestCase):
    def setUp(self):
        self.catalog = catalog_module.load_catalog()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def run_dir(self, name, data):
        directory = Path(self.tmp.name) / name
        directory.mkdir(parents=True)
        (directory / "result.json").write_text(json.dumps(data), encoding="utf-8")
        return directory

    def test_an_aio_run_with_every_expected_positive_case_passes(self):
        cases = [
            {"id": case_id, "status": "PASS"}
            for case_id in sorted(trace._expected_positive_ids("aio", "disabled", self.catalog))
        ]
        directory = self.run_dir(
            "ok",
            {"topology": "aio", "environment": {"vision": "disabled"}, "cases": cases},
        )
        self.assertEqual(trace.run_count_problems(directory), [])

    def test_a_missing_positive_case_is_refused(self):
        cases = [
            {"id": case_id, "status": "PASS"}
            for case_id in sorted(trace._expected_positive_ids("aio", "disabled", self.catalog))[1:]
        ]
        directory = self.run_dir(
            "missing",
            {"topology": "aio", "environment": {"vision": "disabled"}, "cases": cases},
        )
        problems = trace.run_count_problems(directory)
        self.assertTrue(any("the manifest owes 10 positive cases" in problem for problem in problems))

    def test_a_non_pass_positive_case_is_refused(self):
        ids = sorted(trace._expected_positive_ids("aio", "disabled", self.catalog))
        cases = [{"id": case_id, "status": "PASS"} for case_id in ids]
        cases[0]["status"] = "FAIL"
        directory = self.run_dir(
            "failed",
            {"topology": "aio", "environment": {"vision": "disabled"}, "cases": cases},
        )
        problems = trace.run_count_problems(directory)
        self.assertTrue(any("is FAIL, so it is not a positive case" in problem for problem in problems))

    def test_an_unknown_journey_id_in_a_result_is_refused(self):
        ids = sorted(trace._expected_positive_ids("aio", "disabled", self.catalog))
        cases = [{"id": case_id, "status": "PASS"} for case_id in ids]
        cases.append({"id": "AIO-NOT-A-JOURNEY", "status": "PASS"})
        directory = self.run_dir(
            "unknown",
            {"topology": "aio", "environment": {"vision": "disabled"}, "cases": cases},
        )
        problems = trace.run_count_problems(directory)
        self.assertTrue(any("unknown journey id 'AIO-NOT-A-JOURNEY'" in problem for problem in problems))

    def test_a_panel_only_run_must_execute_its_declared_journeys(self):
        declared = trace.declared_cases(catalogue=self.catalog)["panel-only"]
        cases = [{"id": case_id, "status": "PASS"} for case_id in declared]
        directory = self.run_dir("panel-ok", {"topology": "panel-only", "cases": cases})
        self.assertEqual(trace.run_count_problems(directory), [])
        directory = self.run_dir("panel-short", {"topology": "panel-only", "cases": cases[:-1]})
        problems = trace.run_count_problems(directory)
        self.assertTrue(any("did not run" in problem for problem in problems))

    def write_v2_cell(self, name):
        directory = Path(self.tmp.name) / name
        directory.mkdir()
        options = {"vision": False, "node_vision": False}
        cell_id = f"cell-{name}"
        candidate = {
            "product_commit": "a" * 40,
            "harness_commit": "a" * 40,
            "runtime_archive_sha256": "b" * 64,
            "runtime_manifest_sha256": "c" * 64,
        }
        tools = result_v2.build_tools_identity(candidate["harness_commit"])
        expected = result_v2.build_expected_execution(
            topology="aio",
            distribution="debian-13",
            options=options,
            campaign_id="campaign-1",
            cell_id=cell_id,
            candidate=candidate,
            tools=tools,
            budget_seconds=600,
        )
        window = expected["execution"]["window"]
        journeys = [
            {
                "id": entry["id"],
                "status": "PASS",
                "executed": True,
                "steps": [
                    {
                        "id": step["id"],
                        "status": "PASS",
                        "executed": True,
                        "depends_on": list(step["depends_on"]),
                        "started_at": window["not_before"],
                        "finished_at": window["not_after"],
                        "tuples": [
                            {**tuple_entry, "status": "PASS", "executed": True}
                            for tuple_entry in step["tuples"]
                        ],
                    }
                    for step in entry["steps"]
                ],
            }
            for entry in expected["journeys"]
        ]
        result = {
            "schema": result_v2.RESULT_SCHEMA,
            "result_version": result_v2.RESULT_VERSION,
            "topology": "aio",
            "distribution": "debian-13",
            "execution": {
                "campaign_id": "campaign-1",
                "ci_run_id": None,
                "ci_run_attempt": None,
                "cell_id": cell_id,
                "started_at": window["not_before"],
                "finished_at": window["not_after"],
                "completed": True,
            },
            "candidate": candidate,
            "plan": copy.deepcopy(expected["plan"]),
            "tools": tools,
            "journeys": journeys,
            "overall": "PASS",
        }
        (directory / "result.json").write_text(json.dumps(result), encoding="utf-8")
        (directory / result_v2.EXPECTED_FILE_NAME).write_text(
            json.dumps(expected), encoding="utf-8"
        )
        return directory

    def run_verify(self, directory):
        environment = {
            key: value
            for key, value in os.environ.items()
            if key not in (
                "GITHUB_ACTIONS", "GITHUB_RUN_ID", "GITHUB_RUN_ATTEMPT",
                "GOWAVE_E2E_CAMPAIGN_ID",
            )
        }
        return subprocess.run(
            [
                sys.executable, "-m", "tools.podman_e2e.trace",
                "--verify-run", str(directory),
            ],
            cwd=ROOT, capture_output=True, text=True, timeout=120, env=environment,
        )

    def test_the_real_cli_verifies_a_complete_v2_run(self):
        directory = self.write_v2_cell("complete")
        completed = self.run_verify(directory)
        self.assertEqual(completed.returncode, 0, completed.stdout + completed.stderr)
        self.assertIn("passed result/v2 validation against its expected plan", completed.stdout)

    def test_the_real_cli_refuses_a_v1_or_incomplete_v2_run(self):
        directory = self.write_v2_cell("v1")
        path = directory / "result.json"
        record = json.loads(path.read_text(encoding="utf-8"))
        record["schema"] = "gowave-podman-e2e-result/v1"
        path.write_text(json.dumps(record), encoding="utf-8")
        completed = self.run_verify(directory)
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("gowave-podman-e2e-result/v2", completed.stdout + completed.stderr)

        incomplete = self.write_v2_cell("incomplete")
        (incomplete / result_v2.EXPECTED_FILE_NAME).unlink()
        completed = self.run_verify(incomplete)
        self.assertNotEqual(completed.returncode, 0)
        self.assertIn("expected-execution.json cannot be read back", completed.stdout + completed.stderr)


if __name__ == "__main__":
    unittest.main()
