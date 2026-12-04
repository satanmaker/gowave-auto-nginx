#!/usr/bin/env python3
"""Suite nonroot: the required checks, the workflow and the ruleset are one name.

`tests/test_ci_workflows.py` already pins the four job names and their commands.
This suite holds the other two copies: the checked-in gate contract
(`tests/cases/gates.yaml`) and, through a stubbed API payload, the live ruleset.
Every refusal is driven by damaging a document the audit just read, so a rule
that stops being enforced fails here rather than in a review of a workflow diff.
The aggregate is judged the same way: one passing run of each topology at one
commit is PASS, and anything less is refused by name.
"""
import contextlib
import copy
import io
import json
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.podman_e2e import gate, matrix, trace  # noqa: E402


def live_payload(contract):
    """The ruleset 27258177 as the API returns it, built from the contract."""
    ruleset = contract["ruleset"]
    return {
        "id": ruleset["id"],
        "name": ruleset["name"],
        "target": "branch",
        "enforcement": ruleset["enforcement"],
        "conditions": {"ref_name": {"include": list(ruleset["include"]), "exclude": []}},
        "bypass_actors": [dict(actor) for actor in ruleset["bypass_actors"]],
        "rules": [
            {
                "type": "required_status_checks",
                "parameters": {
                    "do_not_enforce_on_create": ruleset["do_not_enforce_on_create"],
                    "strict_required_status_checks_policy": ruleset[
                        "strict_required_status_checks_policy"
                    ],
                    "required_status_checks": [
                        {"context": name} for name in ruleset["required_status_checks"]
                    ],
                },
            }
        ],
    }


class TestPodmanGateContract(unittest.TestCase):
    """The gate as three documents, judged against each other."""

    def setUp(self):
        self.contract = gate.load_contract()
        self.document = gate.load_workflow(self.contract)

    def problems(self, contract=None, document=None):
        return gate.contract_problems(
            contract if contract is not None else self.contract,
            document if document is not None else self.document,
        )

    def job(self, document, name):
        for job in (document.get("jobs") or {}).values():
            if (job or {}).get("name") == name:
                return document["jobs"][job["needs"]] if "needs" in job else job
        raise AssertionError(f"no job named {name!r}")

    def test_missing_distribution_and_failure_masking_are_refused(self):
        document = copy.deepcopy(self.document)
        name = "Multi-Node Podman Acceptance"
        self.job(document, name)["strategy"]["matrix"]["distribution"].remove("debian-12")
        document["jobs"]["multi-node-required"]["steps"][0]["run"] = "true"
        problems = self.problems(document=document)
        self.assertTrue(any("must run all four distributions" in problem for problem in problems), problems)
        self.assertTrue(any("must require success from its complete matrix" in problem for problem in problems), problems)

    def test_the_contract_agrees_with_the_workflow(self):
        self.assertEqual(
            self.problems(), [],
            "the gate that ships with the repository must hold on its own tree",
        )

    def test_the_contract_requires_every_topology_at_full_width(self):
        pairs = {(check["topology"], check["group"]) for check in self.contract["checks"]}
        self.assertEqual(
            pairs,
            {("aio", None), ("multi-node", None), ("panel-only", None),
             ("aio", "recovery"), ("multi-node", "recovery")},
            "an aggregate that omits one topology would read green from the other's run",
        )
        self.assertEqual(
            sorted(self.contract["ruleset"]["required_status_checks"]),
            sorted(check["name"] for check in self.contract["checks"]),
        )

    def test_a_recovery_check_is_required_only_where_the_group_has_cases(self):
        # Panel-only deploys no traffic plane, so it owns no case that takes one
        # down and brings it back. Requiring an empty group would be a check that
        # passes by having nothing to run, so the contract carries none — and the
        # audit refuses one that is added.
        panel = [check for check in self.contract["checks"]
                 if check["topology"] == "panel-only"]
        self.assertEqual([check["group"] for check in panel], [None])
        contract = copy.deepcopy(self.contract)
        contract["checks"].append({
            "name": "Panel-only Lifecycle and Recovery Acceptance",
            "topology": "panel-only",
            "group": "recovery",
            "events": ["pull_request", "workflow_dispatch"],
            "timeout_minutes": 90,
            "artifact_prefix": "podman-panel-only-recovery-",
        })
        contract["ruleset"]["required_status_checks"].append(
            "Panel-only Lifecycle and Recovery Acceptance"
        )
        problems = self.problems(contract)
        self.assertTrue(
            any("Panel-only Lifecycle and Recovery Acceptance" in problem
                and "declares no cases for topology 'panel-only'" in problem
                for problem in problems),
            problems,
        )

    def test_a_required_check_no_job_publishes_is_refused(self):
        contract = copy.deepcopy(self.contract)
        contract["checks"][1]["name"] = "Multi-Node Podman Acceptance (renamed)"
        contract["ruleset"]["required_status_checks"][1] = "Multi-Node Podman Acceptance (renamed)"
        problems = self.problems(contract)
        self.assertTrue(
            any("(renamed)" in problem and "runs the acceptance suite" in problem
                for problem in problems),
            problems,
        )

    def test_a_job_that_runs_the_other_topology_is_refused(self):
        document = copy.deepcopy(self.document)
        job = self.job(document, "Multi-Node Podman Acceptance")
        for step in job["steps"]:
            if "--topology multi-node" in str(step.get("run") or ""):
                step["run"] = str(step["run"]).replace("--topology multi-node", "--topology aio")
        problems = self.problems(document=document)
        self.assertTrue(
            any("required for multi-node but the job runs ['aio']" in problem
                for problem in problems),
            problems,
        )

    def test_a_job_that_runs_both_topologies_is_refused(self):
        document = copy.deepcopy(self.document)
        job = self.job(document, "Multi-Node Podman Acceptance")
        job["steps"].append({"name": "And the other one", "run": (
            "sudo python3 -m tools.run_podman_e2e --topology aio"
        )})
        problems = self.problems(document=document)
        self.assertTrue(
            any("required for multi-node but the job runs" in problem for problem in problems),
            problems,
        )

    def test_a_recovery_job_that_also_runs_on_push_is_refused(self):
        document = copy.deepcopy(self.document)
        job = self.job(document, "All-in-One Lifecycle and Recovery Acceptance")
        job["if"] = f"{job['if']} || github.event_name == 'push'"
        problems = self.problems(document=document)
        self.assertTrue(
            any("runs on push although the contract does not promise it" in problem
                for problem in problems),
            problems,
        )

    def test_a_recovery_check_without_the_group_is_refused(self):
        contract = copy.deepcopy(self.contract)
        check = next(
            entry for entry in contract["checks"]
            if entry["name"] == "All-in-One Lifecycle and Recovery Acceptance"
        )
        check["group"] = None
        problems = self.problems(contract)
        self.assertTrue(
            any("the job runs" in problem or "no required check runs the aio recovery" in problem
                for problem in problems),
            problems,
        )

    def test_a_raised_timeout_is_refused(self):
        name = "Multi-Node Podman Acceptance"
        declared = next(
            check["timeout_minutes"] for check in self.contract["checks"]
            if check["name"] == name
        )
        document = copy.deepcopy(self.document)
        self.job(document, name)["timeout-minutes"] = declared + 30
        problems = self.problems(document=document)
        self.assertTrue(
            any(f"declares {declared} minutes, the job allows {declared + 30}" in problem
                for problem in problems),
            problems,
        )

    def test_a_timeout_that_does_not_outlive_the_declared_budget_is_refused(self):
        # Both copies at the same minute count agree with each other, so only the
        # budget rule can catch it: a job allowed exactly the suite's own deadline
        # leaves the setup and the artifact upload outside the ceiling.
        declared = matrix.runtime_budget_seconds(gate.matrix.load(), "aio")
        minutes = declared // 60
        self.assertEqual(minutes * 60, declared, "the doctor needs whole minutes")
        contract = copy.deepcopy(self.contract)
        document = copy.deepcopy(self.document)
        name = "All-in-One Podman Acceptance"
        for check in contract["checks"]:
            if check["name"] == name:
                check["timeout_minutes"] = minutes
        self.job(document, name)["timeout-minutes"] = minutes
        problems = self.problems(contract=contract, document=document)
        self.assertTrue(
            any(f"{name!r} allows {minutes} minutes" in problem
                and f"declared budget is {declared}s" in problem
                for problem in problems),
            problems,
        )

    def budget_problems(self, doctor):
        manifest = copy.deepcopy(gate.matrix.load())
        doctor(manifest)
        with unittest.mock.patch.object(gate.matrix, "load", return_value=manifest):
            return gate._budget_problems(self.contract)

    def test_a_topology_budget_that_breaks_the_pre_push_total_is_refused(self):
        manifest = gate.matrix.load()
        total = matrix.tier_budget_seconds(manifest, "pre_push")
        gated = [
            name for name, entry in manifest["topologies"].items()
            if "pre-push" in (entry.get("gate") or [])
        ]
        others = sum(matrix.runtime_budget_seconds(manifest, name)
                     for name in gated if name != "aio")
        raised = total - others + 1
        self.assertGreater(
            raised, matrix.runtime_budget_seconds(manifest, "aio"),
            "the doctored value has to raise the topology, not cut it",
        )
        problems = self.budget_problems(
            lambda doctored: doctored["topologies"]["aio"].__setitem__(
                "runtime_budget_seconds", raised
            )
        )
        self.assertTrue(
            any(f"declares {others + raised}s of budget, past "
                f"runtime_budget.pre_push_total_seconds = {total}s" in problem
                for problem in problems),
            problems,
        )

    def test_a_topology_budget_that_breaks_the_pull_request_wave_is_refused(self):
        manifest = gate.matrix.load()
        total = matrix.tier_budget_seconds(manifest, "pr")
        raised = total // 2 + 1
        self.assertGreater(
            raised, matrix.runtime_budget_seconds(manifest, "multi-node"),
            "the doctored value has to raise the topology, not cut it",
        )
        self.assertGreater(
            raised,
            max(matrix.runtime_budget_seconds(manifest, name)
                for name in manifest["topologies"] if name != "multi-node"),
            "the wave is the larger of the two overlapping budgets, so the doctored one "
            "has to be the larger",
        )
        problems = self.budget_problems(
            lambda doctored: doctored["topologies"]["multi-node"].__setitem__(
                "runtime_budget_seconds", raised
            )
        )
        self.assertTrue(
            any(f"one full wave plus one recovery wave declares {2 * raised}s" in problem
                and f"pr_total_seconds = {total}s" in problem
                for problem in problems),
            problems,
        )

    def test_a_topology_budget_that_breaks_the_nightly_total_is_refused(self):
        # The nightly tier is the one that runs every topology at its own
        # budget, so a topology raised without raising the total would make the
        # third tier a bound the manifest cannot keep. Every topology counts,
        # including the one no `--artifacts` aggregate judges.
        manifest = gate.matrix.load()
        total = matrix.tier_budget_seconds(manifest, "nightly")
        others = sum(matrix.runtime_budget_seconds(manifest, name)
                     for name in manifest["topologies"] if name != "multi-node")
        raised = total + 1 - others
        self.assertGreater(
            raised, matrix.runtime_budget_seconds(manifest, "multi-node"),
            "the doctored value has to raise the topology, not cut it",
        )
        problems = self.budget_problems(
            lambda doctored: doctored["topologies"]["multi-node"].__setitem__(
                "runtime_budget_seconds", raised
            )
        )
        self.assertTrue(
            any(f"every topology at its own budget declares {others + raised}s" in problem
                and f"nightly_total_seconds = {total}s" in problem
                for problem in problems),
            problems,
        )

    def test_a_manifest_without_a_declared_budget_is_refused(self):
        problems = self.budget_problems(
            lambda manifest: manifest["topologies"]["aio"].pop("runtime_budget_seconds")
        )
        self.assertTrue(
            any("no runtime_budget_seconds for 'aio'" in problem for problem in problems),
            problems,
        )

    def test_a_suite_job_the_ruleset_does_not_require_is_refused(self):
        document = copy.deepcopy(self.document)
        document["jobs"]["nightly-only"] = {
            "name": "Nightly Podman Acceptance",
            "runs-on": "ubuntu-24.04",
            "steps": [{"run": "sudo python3 -m tools.run_podman_e2e --topology aio"}],
        }
        problems = self.problems(document=document)
        self.assertTrue(
            any("Nightly Podman Acceptance" in problem and "does not require it" in problem
                for problem in problems),
            problems,
        )

    def test_a_report_uploaded_under_another_name_is_refused(self):
        document = copy.deepcopy(self.document)
        job = self.job(document, "All-in-One Podman Acceptance")
        for step in job["steps"]:
            if str(step.get("uses") or "").startswith("actions/upload-artifact"):
                step["with"]["name"] = "podman-run-${{ github.run_id }}"
        problems = self.problems(document=document)
        self.assertTrue(
            any("promises report podman-aio-*" in problem for problem in problems), problems
        )

    def test_a_bare_pull_request_trigger_is_a_trigger(self):
        # `pull_request:` with no options parses to `{pull_request: None}`, and
        # reading only a mapping called that a missing trigger.
        document = copy.deepcopy(self.document)
        document["on"] = {"push": {"branches": ["develop"]}, "pull_request": None}
        problems = self.problems(document=document)
        self.assertFalse(
            any("no pull_request trigger" in problem for problem in problems), problems
        )

    def test_an_absent_pull_request_trigger_is_still_refused(self):
        document = copy.deepcopy(self.document)
        document["on"] = {"push": {"branches": ["develop"]}}
        problems = self.problems(document=document)
        self.assertTrue(
            any("no pull_request trigger" in problem for problem in problems), problems
        )

    def test_a_path_filter_on_the_pull_request_trigger_is_refused(self):
        document = copy.deepcopy(self.document)
        block = gate.triggers(document)
        block["pull_request"] = {"branches": ["main"], "paths": ["gowave-auto.sh"]}
        document["on"] = block
        problems = self.problems(document=document)
        self.assertTrue(
            any("pull_request trigger filters paths" in problem for problem in problems),
            problems,
        )

    def test_a_lifecycle_path_the_tree_does_not_hold_is_refused(self):
        contract = copy.deepcopy(self.contract)
        contract["lifecycle_paths"].append("config/nonexistent.service")
        problems = self.problems(contract)
        self.assertTrue(
            any("config/nonexistent.service: no such path" in problem for problem in problems),
            problems,
        )

    def test_a_contract_without_lifecycle_paths_is_refused(self):
        contract = copy.deepcopy(self.contract)
        contract["lifecycle_paths"] = []
        problems = self.problems(contract)
        self.assertTrue(
            any("names no lifecycle path" in problem for problem in problems), problems
        )

    def test_the_live_ruleset_is_the_contract(self):
        self.assertEqual(gate.live_problems(self.contract, live_payload(self.contract)), [])

    def test_a_live_ruleset_missing_one_context_is_refused(self):
        payload = live_payload(self.contract)
        payload["rules"][0]["parameters"]["required_status_checks"].pop()
        problems = gate.live_problems(self.contract, payload)
        self.assertTrue(
            any("the live ruleset requires" in problem and "contract records" in problem
                for problem in problems),
            problems,
        )

    def test_a_disabled_live_ruleset_is_refused(self):
        payload = live_payload(self.contract)
        payload["enforcement"] = "evaluate"
        problems = gate.live_problems(self.contract, payload)
        self.assertTrue(
            any("enforcement 'evaluate'" in problem for problem in problems), problems
        )

    def test_a_live_ruleset_on_another_ref_is_refused(self):
        payload = live_payload(self.contract)
        payload["conditions"]["ref_name"]["include"].append("refs/heads/topic")
        problems = gate.live_problems(self.contract, payload)
        self.assertTrue(
            any("refs/heads/topic" in problem for problem in problems), problems
        )

    def test_a_changed_bypass_actor_is_refused(self):
        payload = live_payload(self.contract)
        payload["bypass_actors"][0]["bypass_mode"] = "pull_request"
        problems = gate.live_problems(self.contract, payload)
        self.assertTrue(
            any("the live ruleset bypasses" in problem for problem in problems), problems
        )

    def make_run(self, root, topology, count=None, status="PASS", overall="PASS",
                 commit="a" * 40, drop=()):
        """A finished run of ``topology`` with the shape ``result.json`` has."""
        declared = trace.declared_cases()[topology]
        if (matrix.load()["topologies"][topology].get("positive_case_counts") or {}):
            vision = "disabled" if topology == "aio" else "neither"
            ids = [case for case in declared if "-DP-" in case]
        else:
            # A topology with no traffic plane owes its declared case list.
            vision = "none"
            ids = list(declared)
        ids = [case for case in ids if case not in drop]
        if count is not None:
            ids = ids[:count]
        result = {
            "schema": "gowave-podman-e2e-result/v1",
            "run_id": f"podman-{topology}-stub",
            "topology": topology,
            "environment": {
                "vision": vision,
                "repository": {"commit": commit, "tree": "clean"},
            },
            "cases": [{"id": case_id, "status": status} for case_id in ids],
            "overall": overall,
        }
        run = Path(root) / f"podman-{topology}-stub"
        run.mkdir(parents=True, exist_ok=True)
        (run / "result.json").write_text(json.dumps(result), encoding="utf-8")
        return run

    def test_the_aggregate_accepts_one_passing_run_of_each_topology(self):
        with tempfile.TemporaryDirectory() as directory:
            for topology in gate.TOPOLOGIES:
                self.make_run(directory, topology)
            self.assertEqual(gate.aggregate_problems(Path(directory)), [])

    def test_the_aggregate_refuses_a_missing_topology(self):
        with tempfile.TemporaryDirectory() as directory:
            self.make_run(directory, "aio")
            problems = gate.aggregate_problems(Path(directory))
        self.assertTrue(
            any("no multi-node run finished" in problem for problem in problems), problems
        )

    def test_the_aggregate_refuses_a_topology_that_did_not_pass(self):
        with tempfile.TemporaryDirectory() as directory:
            self.make_run(directory, "aio")
            self.make_run(directory, "multi-node", overall="FAIL")
            problems = gate.aggregate_problems(Path(directory))
        self.assertTrue(
            any("overall is 'FAIL'" in problem for problem in problems), problems
        )

    def test_the_aggregate_refuses_two_commits(self):
        with tempfile.TemporaryDirectory() as directory:
            self.make_run(directory, "aio", commit="a" * 40)
            self.make_run(directory, "multi-node", commit="b" * 40)
            problems = gate.aggregate_problems(Path(directory))
        self.assertTrue(
            any("measured different commits" in problem for problem in problems), problems
        )

    def test_the_aggregate_refuses_a_short_suite(self):
        with tempfile.TemporaryDirectory() as directory:
            self.make_run(directory, "aio", count=7)
            self.make_run(directory, "multi-node")
            problems = gate.aggregate_problems(Path(directory))
        self.assertTrue(
            any("owes 8 positive cases for aio/disabled" in problem for problem in problems),
            problems,
        )

    def test_the_aggregate_covers_every_topology_a_check_proves(self):
        from tools import run_podman_e2e

        self.assertEqual(gate.TOPOLOGIES, gate.required_topologies())
        self.assertEqual(gate.TOPOLOGIES, run_podman_e2e.TOPOLOGIES,
                         "every topology the entrypoint can run has a required check")

    def test_the_aggregate_refuses_a_missing_panel_only_run(self):
        with tempfile.TemporaryDirectory() as directory:
            self.make_run(directory, "aio")
            self.make_run(directory, "multi-node")
            problems = gate.aggregate_problems(Path(directory))
        self.assertTrue(
            any("no panel-only run finished" in problem for problem in problems), problems
        )

    def test_the_aggregate_refuses_a_panel_only_run_short_of_its_declared_cases(self):
        with tempfile.TemporaryDirectory() as directory:
            for topology in gate.TOPOLOGIES:
                self.make_run(directory, topology)
            self.make_run(directory, "panel-only", drop=("PO-SQUAD-REFUSED",))
            problems = gate.aggregate_problems(Path(directory))
        self.assertTrue(
            any("PO-SQUAD-REFUSED did not run" in problem for problem in problems), problems
        )

    def test_the_aggregate_refuses_a_topology_no_check_proves(self):
        with tempfile.TemporaryDirectory() as directory:
            for topology in gate.TOPOLOGIES:
                self.make_run(directory, topology)
            (Path(directory) / "podman-nightly-stub").mkdir()
            (Path(directory) / "podman-nightly-stub" / "result.json").write_text(
                json.dumps({
                    "schema": "gowave-podman-e2e-result/v1",
                    "topology": "nightly",
                    "environment": {"repository": {"commit": "a" * 40}},
                    "cases": [],
                    "overall": "PASS",
                }),
                encoding="utf-8",
            )
            problems = gate.aggregate_problems(Path(directory))
        self.assertTrue(
            any("records topology 'nightly', which no gate requires" in problem for problem in problems),
            problems,
        )

    def test_a_root_with_no_finished_run_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            problems = gate.aggregate_problems(Path(directory))
        self.assertTrue(any("holds no finished run" in problem for problem in problems), problems)

    def test_the_entrypoint_judges_the_contract_and_needs_a_mode(self):
        with contextlib.redirect_stdout(io.StringIO()) as printed:
            self.assertEqual(gate.main(["--check"]), 0)
        self.assertIn("5 required checks agree with the workflow", printed.getvalue())
        with contextlib.redirect_stderr(io.StringIO()):
            with self.assertRaises(SystemExit) as raised:
                gate.main([])
        self.assertEqual(raised.exception.code, 2)

    def test_the_entrypoint_judges_an_artifact_root(self):
        with tempfile.TemporaryDirectory() as directory:
            for topology in gate.TOPOLOGIES:
                self.make_run(directory, topology)
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                self.assertEqual(gate.main(["--artifacts", directory]), 0)
            self.assertIn("every required topology passed at one commit", printed.getvalue())
            self.make_run(directory, "multi-node", overall="FAIL")
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                self.assertEqual(gate.main(["--artifacts", directory]), 1)
            self.assertIn("overall is 'FAIL'", printed.getvalue())


if __name__ == "__main__":
    unittest.main()
