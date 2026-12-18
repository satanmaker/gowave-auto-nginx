#!/usr/bin/env python3
"""Suite nonroot: the required checks, the workflow and the ruleset are one name.

`tests/test_ci_workflows.py` already pins the five required check names and their commands.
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
import os
import sys
import tempfile
import unittest
import unittest.mock
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.podman_e2e import gate, groups, matrix, result_v2, target_image, trace  # noqa: E402


def live_payload(contract):
    """The ruleset 28304491 as the API returns it, built from the contract."""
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


def cell_pair(topology, distribution, *, options=None, campaign_id="campaign-1",
              cell_id=None, statuses=None, drop=(), overall="PASS",
              commit="a" * 40, product_commit=None, harness_commit=None,
              runtime_archive_sha256="b" * 64, runtime_manifest_sha256="c" * 64):
    """A v2 result paired with the expected-execution document it answers."""
    options = dict(options or {"vision": False, "node_vision": False})
    cell = cell_id or f"cell-{topology}-{distribution}"
    product = product_commit or commit
    harness = harness_commit or (result_v2.repository_commit() or commit)
    candidate = {
        "product_commit": product,
        "harness_commit": harness,
        "runtime_archive_sha256": runtime_archive_sha256,
        "runtime_manifest_sha256": runtime_manifest_sha256,
    }
    tools = result_v2.build_tools_identity(harness)
    ci_run_id = os.environ.get("GITHUB_RUN_ID")
    ci_run_attempt = os.environ.get("GITHUB_RUN_ATTEMPT")
    expected = result_v2.build_expected_execution(
        topology=topology,
        distribution=distribution,
        options=options,
        campaign_id=campaign_id,
        cell_id=cell,
        candidate=candidate,
        tools=tools,
        ci_run_id=ci_run_id,
        ci_run_attempt=ci_run_attempt,
        budget_seconds=3600,
    )
    window = expected["execution"]["window"]
    started_at = window["not_before"]
    finished_at = window["not_after"]
    status_map = dict(statuses or {})
    dropped = set(drop)
    journeys = []
    for entry in expected["journeys"]:
        journey_id = entry["id"]
        if journey_id in dropped:
            continue
        status = status_map.get(journey_id, "PASS")
        steps = []
        for step in entry["steps"]:
            steps.append({
                "id": step["id"],
                "status": status,
                "executed": True,
                "depends_on": list(step["depends_on"]),
                "started_at": started_at,
                "finished_at": finished_at,
                "tuples": [
                    {**tuple_entry, "status": status, "executed": True}
                    for tuple_entry in step["tuples"]
                ],
            })
        journeys.append({
            "id": journey_id,
            "status": status,
            "executed": True,
            "steps": steps,
        })
    result = {
        "schema": result_v2.RESULT_SCHEMA,
        "result_version": result_v2.RESULT_VERSION,
        "run_id": f"podman-{topology}-{distribution}-stub",
        "topology": topology,
        "distribution": distribution,
        "execution": {
            "campaign_id": campaign_id,
            "ci_run_id": ci_run_id,
            "ci_run_attempt": ci_run_attempt,
            "cell_id": cell,
            "started_at": started_at,
            "finished_at": finished_at,
            "completed": True,
        },
        "candidate": dict(candidate),
        "plan": copy.deepcopy(expected["plan"]),
        "tools": tools,
        "journeys": journeys,
        "overall": overall,
    }
    return expected, result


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

    def direct_job(self, document, name):
        for job in (document.get("jobs") or {}).values():
            if (job or {}).get("name") == name:
                return job
        raise AssertionError(f"no job named {name!r}")

    def job(self, document, name):
        target = self.direct_job(document, name)
        if "needs" in target and target.get("steps") and len(target["steps"]) == 1:
            return document["jobs"][target["needs"]]
        return target

    def test_missing_distribution_and_failure_masking_are_refused(self):
        document = copy.deepcopy(self.document)
        name = "Multi-Node Podman Acceptance"
        self.job(document, name)["strategy"]["matrix"]["distribution"].remove("debian-12")
        document["jobs"]["multi-node-required"]["steps"][0]["run"] = "true"
        problems = self.problems(document=document)
        self.assertTrue(any("must run all four distributions" in problem for problem in problems), problems)
        self.assertTrue(any("must require success from its complete matrix" in problem for problem in problems), problems)

    def test_runtime_evidence_requires_the_same_product_identity(self):
        identity = {
            "product_source_kind": "runtime", "product_commit": "a" * 40,
            "runtime_archive_sha256": "b" * 64, "runtime_manifest_sha256": "c" * 64,
        }
        record = {"environment": {"product": identity}}
        self.assertEqual(gate.product_identity_problems([record, copy.deepcopy(record)]), [])
        self.assertEqual(gate.product_identity_problems([{}, {}]), [])
        self.assertTrue(gate.product_identity_problems([record, {}]))
        for field in ("product_commit", "runtime_archive_sha256", "runtime_manifest_sha256"):
            with self.subTest(field=field):
                changed = copy.deepcopy(record)
                changed["environment"]["product"][field] = "d" * len(identity[field])
                self.assertTrue(gate.product_identity_problems([record, changed]))
                changed["environment"]["product"][field] = ""
                self.assertTrue(gate.product_identity_problems([changed]))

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
            if str(step.get("uses") or "").startswith("./.github/actions/"):
                step["with"]["topology"] = "aio"
            elif "--topology multi-node" in str(step.get("run") or ""):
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
        job = self.direct_job(document, "All-in-One Lifecycle and Recovery Acceptance")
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
            any("declares no group" in problem or "no required check runs the aio recovery" in problem
                for problem in problems),
            problems,
        )

    def test_omitting_require_group_recovery_on_traffic_matrix_is_refused(self):
        document = copy.deepcopy(self.document)
        job = self.job(document, "All-in-One Podman Acceptance")
        for step in job["steps"]:
            if str(step.get("uses") or "").startswith("./.github/actions/"):
                step["with"].pop("require-group", None)
        problems = self.problems(document=document)
        self.assertTrue(
            any("does not run --require-group recovery" in problem for problem in problems),
            problems,
        )

    def test_recovery_audit_job_omitting_download_or_verify_group_is_refused(self):
        document = copy.deepcopy(self.document)
        job = self.direct_job(document, "All-in-One Lifecycle and Recovery Acceptance")
        job["steps"] = [
            step for step in job["steps"]
            if not str(step.get("uses") or "").startswith("actions/download-artifact")
        ]
        problems = self.problems(document=document)
        self.assertTrue(
            any("does not download primary matrix artifacts" in problem for problem in problems),
            problems,
        )

        document2 = copy.deepcopy(self.document)
        job2 = self.direct_job(document2, "Multi-Node Lifecycle and Recovery Acceptance")
        for step in job2["steps"]:
            if "tools.podman_e2e.gate" in str(step.get("run") or ""):
                step["run"] = "echo skipped"
        problems2 = self.problems(document=document2)
        self.assertTrue(
            any("does not run tools.podman_e2e.gate --verify-group" in problem for problem in problems2),
            problems2,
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

    def test_panel_only_timeout_requires_900s_headroom_over_3600s_budget(self):
        name = "Panel-only Podman Acceptance"
        declared = matrix.runtime_budget_seconds(gate.matrix.load(), "panel-only")
        self.assertEqual(declared, 3600)
        panel_check = next(check for check in self.contract["checks"] if check["name"] == name)
        self.assertEqual(panel_check["timeout_minutes"], 75)
        self.assertEqual(self.job(self.document, name)["timeout-minutes"], 75)

        contract = copy.deepcopy(self.contract)
        document = copy.deepcopy(self.document)
        for check in contract["checks"]:
            if check["name"] == name:
                check["timeout_minutes"] = 60
        self.job(document, name)["timeout-minutes"] = 60
        problems = self.problems(contract=contract, document=document)
        self.assertTrue(
            any(f"{name!r} allows 60 minutes" in problem
                and "declared budget is 3600s" in problem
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
        audit_seconds = max(
            int(check["timeout_minutes"]) * 60
            for check in self.contract["checks"]
            if check.get("mode") == "recovery-audit"
        )
        raised = total - audit_seconds + 1
        self.assertGreater(
            raised, matrix.runtime_budget_seconds(manifest, "multi-node"),
            "the doctored value has to raise the topology, not cut it",
        )
        self.assertGreater(
            raised,
            max(matrix.runtime_budget_seconds(manifest, name)
                for name in manifest["topologies"] if name != "multi-node"),
            "the wave is the larger full topology budget plus audit headroom",
        )
        problems = self.budget_problems(
            lambda doctored: doctored["topologies"]["multi-node"].__setitem__(
                "runtime_budget_seconds", raised
            )
        )
        self.assertTrue(
            any(f"one full wave plus recovery audit headroom declares {raised + audit_seconds}s" in problem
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
            if str(step.get("uses") or "").startswith("./.github/actions/"):
                step["with"]["artifact-prefix"] = "podman-run-"
            elif str(step.get("uses") or "").startswith("actions/upload-artifact"):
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
        """A finished v2 run of ``topology`` with its published expected plan."""
        options = {"vision": False, "node_vision": False}
        journeys = result_v2.catalog_journeys(topology, options)
        ids = [entry["id"] for entry in journeys]
        dropped = set(drop)
        if count is not None:
            dropped.update(ids[count:])
        statuses = {case_id: status for case_id in ids if status != "PASS"}
        expected, result = cell_pair(
            topology, "debian-13", options=options,
            cell_id=f"cell-{topology}", statuses=statuses, drop=dropped,
            overall=overall, commit=commit,
        )
        run = Path(root) / f"podman-{topology}-stub"
        run.mkdir(parents=True, exist_ok=True)
        (run / "result.json").write_text(json.dumps(result), encoding="utf-8")
        (run / result_v2.EXPECTED_FILE_NAME).write_text(json.dumps(expected), encoding="utf-8")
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
            any("different product or harness commits" in problem for problem in problems), problems
        )

    def test_the_aggregate_refuses_a_short_suite(self):
        self.assertTrue(result_v2.catalog_journeys("aio", {"vision": False, "node_vision": False}))
        with tempfile.TemporaryDirectory() as directory:
            self.make_run(directory, "aio", count=7)
            self.make_run(directory, "multi-node")
            problems = gate.aggregate_problems(Path(directory))
        self.assertTrue(
            any("is missing from the result" in problem for problem in problems),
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
            any("PO-SQUAD-REFUSED" in problem and "is missing from the result" in problem
                for problem in problems), problems
        )

    def test_the_aggregate_refuses_a_topology_no_check_proves(self):
        with tempfile.TemporaryDirectory() as directory:
            for topology in gate.TOPOLOGIES:
                self.make_run(directory, topology)
            (Path(directory) / "podman-nightly-stub").mkdir()
            (Path(directory) / "podman-nightly-stub" / "result.json").write_text(
                json.dumps({
                    "schema": result_v2.RESULT_SCHEMA,
                    "plan": {"topology": "nightly"},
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


    def make_distro_run(self, root, topology, distribution, overall="PASS",
                        commit="a" * 40, drop=(), fail_cases=(), with_evidence_result=False,
                        cell_id=None, campaign_id="campaign-1"):
        options = {"vision": False, "node_vision": False}
        statuses = {case_id: "FAIL" for case_id in fail_cases}
        expected, result = cell_pair(
            topology, distribution, options=options,
            campaign_id=campaign_id,
            cell_id=cell_id or f"cell-{topology}-{distribution}",
            statuses=statuses, drop=set(drop), overall=overall, commit=commit,
        )
        run = Path(root) / f"podman-{topology}-{distribution}-123-1" / f"podman-{topology}-stub"
        run.mkdir(parents=True, exist_ok=True)
        (run / "result.json").write_text(json.dumps(result), encoding="utf-8")
        (run / result_v2.EXPECTED_FILE_NAME).write_text(json.dumps(expected), encoding="utf-8")
        if with_evidence_result:
            ev = run / "evidence" / "RED-03"
            ev.mkdir(parents=True, exist_ok=True)
            (ev / "result.json").write_text(json.dumps({"overall": "UNKNOWN"}), encoding="utf-8")
        return run

    def test_verify_group_accepts_all_four_passing_distributions_and_ignores_evidence_json(self):
        with tempfile.TemporaryDirectory() as directory:
            for distro in target_image.DISTRIBUTIONS:
                self.make_distro_run(directory, "aio", distro, with_evidence_result=True)
            self.assertEqual(gate.verify_group_problems(Path(directory), "recovery", "aio"), [])
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                rc = gate.main(["--verify-group", "recovery", "--topology", "aio", "--artifacts", directory])
            self.assertEqual(rc, 0)
            self.assertIn("recovery/aio passed across all 4 distributions", printed.getvalue())

    def test_verify_group_refuses_missing_distribution(self):
        with tempfile.TemporaryDirectory() as directory:
            for distro in list(target_image.DISTRIBUTIONS)[:-1]:
                self.make_distro_run(directory, "aio", distro)
            missing_distro = list(target_image.DISTRIBUTIONS)[-1]
            problems = gate.verify_group_problems(Path(directory), "recovery", "aio")
        self.assertTrue(
            any(f"missing distribution {missing_distro!r}" in problem for problem in problems),
            problems,
        )

    def test_verify_group_refuses_deleted_or_failing_recovery_case(self):
        first_case = groups.required_ids("recovery", "aio")[0]
        with tempfile.TemporaryDirectory() as directory:
            for distro in target_image.DISTRIBUTIONS:
                drop = (first_case,) if distro == "debian-12" else ()
                fail = (first_case,) if distro == "ubuntu-24.04" else ()
                self.make_distro_run(directory, "aio", distro, drop=drop, fail_cases=fail)
            problems = gate.verify_group_problems(Path(directory), "recovery", "aio")
        self.assertTrue(
            any(
                "debian-12" in p
                and f"expected journey {first_case!r} is missing from the result" in p
                for p in problems
            ),
            problems,
        )
        self.assertTrue(
            any(
                "ubuntu-24.04" in p
                and f"required journey {first_case!r} has status 'FAIL'" in p
                for p in problems
            ),
            problems,
        )

    def test_verify_group_refuses_non_pass_overall_and_commit_mismatch(self):
        with tempfile.TemporaryDirectory() as directory:
            for distro in target_image.DISTRIBUTIONS:
                commit = "b" * 40 if distro == "debian-13" else "a" * 40
                overall = "FAIL" if distro == "ubuntu-26.04" else "PASS"
                self.make_distro_run(directory, "multi-node", distro, overall=overall, commit=commit)
            with contextlib.redirect_stdout(io.StringIO()) as printed:
                rc = gate.main(["--verify-group", "recovery", "--topology", "multi-node", "--artifacts", directory])
        self.assertEqual(rc, 1)
        output = printed.getvalue()
        self.assertIn("ubuntu-26.04", output)
        self.assertIn("overall is 'FAIL'", output)
        self.assertIn("measured different product or harness commits", output)

    def test_verify_group_refuses_duplicate_distribution_runs_and_mixed_campaigns(self):
        with tempfile.TemporaryDirectory() as directory:
            for distro in target_image.DISTRIBUTIONS:
                self.make_distro_run(directory, "aio", distro)
            self.make_distro_run(Path(directory) / "00-duplicate", "aio", "debian-12")
            problems = gate.verify_group_problems(Path(directory), "recovery", "aio")
        self.assertTrue(any("debian-12: multiple runs found" in p for p in problems), problems)
        self.assertTrue(any("duplicate cell_id" in p for p in problems), problems)

        with tempfile.TemporaryDirectory() as directory:
            for distro in target_image.DISTRIBUTIONS:
                campaign = "campaign-2" if distro == "debian-13" else "campaign-1"
                self.make_distro_run(directory, "aio", distro, campaign_id=campaign)
            problems2 = gate.verify_group_problems(Path(directory), "recovery", "aio")
        self.assertTrue(any("different campaigns" in p for p in problems2), problems2)

    def test_composite_action_expression_conditions_and_env_backslashes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            act_dir = root / ".github" / "actions" / "probe"
            act_dir.mkdir(parents=True)
            (act_dir / "action.yml").write_text(
                "name: probe\n"
                "inputs:\n"
                "  require-group:\n"
                "    default: ''\n"
                "runs:\n"
                "  using: composite\n"
                "  steps:\n"
                "    - if: ${{ inputs.require-group != '' }}\n"
                "      shell: bash\n"
                "      run: echo with-group\n"
                "    - if: ${{ inputs.require-group == '' }}\n"
                "      shell: bash\n"
                "      run: echo without-group\n"
                "    - if: ${{ false }}\n"
                "      shell: bash\n"
                "      run: echo disabled\n",
                encoding="utf-8",
            )
            empty_job = {"steps": [{"uses": "./.github/actions/probe", "with": {}}]}
            self.assertEqual(
                [s.get("run") for s in gate.resolved_steps(empty_job, root=root)],
                ["echo without-group"],
            )
            group_job = {"steps": [{"uses": "./.github/actions/probe", "with": {"require-group": "recovery"}}]}
            self.assertEqual(
                [s.get("run") for s in gate.resolved_steps(group_job, root=root)],
                ["echo with-group"],
            )
        expanded = gate._expand_env_in_run({"env": {"X": r"\1\g<foo>"}, "run": "echo $X"})
        self.assertEqual(expanded, r"echo \1\g<foo>")

    def test_recovery_audit_refuses_single_distro_pattern_or_failure_masking_or_disjunctive_always(self):
        # Single-distribution download pattern must be refused
        doc1 = copy.deepcopy(self.document)
        for step in self.direct_job(doc1, "All-in-One Lifecycle and Recovery Acceptance")["steps"]:
            if str(step.get("uses") or "").startswith("actions/download-artifact"):
                step["with"]["pattern"] = "podman-aio-debian-12-${{ github.run_id }}"
        problems1 = self.problems(document=doc1)
        self.assertTrue(any("does not match all distributions" in p for p in problems1), problems1)

        # An attempt-scoped pattern must be refused: a partial rerun reuses the
        # artifacts the first attempt uploaded
        doc1b = copy.deepcopy(self.document)
        for step in self.direct_job(doc1b, "All-in-One Lifecycle and Recovery Acceptance")["steps"]:
            if str(step.get("uses") or "").startswith("actions/download-artifact"):
                step["with"]["pattern"] = "podman-aio-*-${{ github.run_id }}-${{ github.run_attempt }}"
        problems1b = self.problems(document=doc1b)
        self.assertTrue(any("run_id alone" in p for p in problems1b), problems1b)

        # continue-on-error on recovery audit steps must be refused
        doc2 = copy.deepcopy(self.document)
        for step in self.direct_job(doc2, "All-in-One Lifecycle and Recovery Acceptance")["steps"]:
            if "MATRIX_RESULT" in str(step.get("env") or ""):
                step["continue-on-error"] = True
            if str(step.get("uses") or "").startswith("actions/download-artifact"):
                step["continue-on-error"] = True
            if "tools.podman_e2e.gate" in str(step.get("run") or ""):
                step["continue-on-error"] = True
        problems2 = self.problems(document=doc2)
        self.assertTrue(any("must require success from its source matrix" in p for p in problems2), problems2)
        self.assertTrue(any("must not mask download-artifact failures" in p for p in problems2), problems2)
        self.assertTrue(any("must not mask tools.podman_e2e.gate failures" in p for p in problems2), problems2)

        # always() || ... must be refused
        doc3 = copy.deepcopy(self.document)
        self.direct_job(doc3, "All-in-One Lifecycle and Recovery Acceptance")["if"] = (
            "always() || (github.event_name == 'pull_request' || github.event_name == 'workflow_dispatch')"
        )
        problems3 = self.problems(document=doc3)
        self.assertTrue(any("must conjoin always()" in p for p in problems3), problems3)

        # continue-on-error on matrix composite step must be refused
        doc4 = copy.deepcopy(self.document)
        for step in self.job(doc4, "All-in-One Podman Acceptance")["steps"]:
            if str(step.get("uses") or "").startswith("./.github/actions/"):
                step["continue-on-error"] = True
        problems4 = self.problems(document=doc4)
        self.assertTrue(any("masks failures with continue-on-error" in p for p in problems4), problems4)

    def test_conditional_step_if_on_required_matrix_or_recovery_steps_is_refused(self):
        # if: failure() on recovery download & verify steps must be refused
        doc1 = copy.deepcopy(self.document)
        for step in self.direct_job(doc1, "All-in-One Lifecycle and Recovery Acceptance")["steps"]:
            if str(step.get("uses") or "").startswith("actions/download-artifact"):
                step["if"] = "failure()"
            if "tools.podman_e2e.gate" in str(step.get("run") or ""):
                step["if"] = "failure()"
        problems1 = self.problems(document=doc1)
        self.assertTrue(any("does not download primary matrix artifacts" in p for p in problems1), problems1)
        self.assertTrue(any("does not run tools.podman_e2e.gate" in p for p in problems1), problems1)

        # Arbitrary conditional if: on recovery download & verify steps must be refused
        doc2 = copy.deepcopy(self.document)
        for step in self.direct_job(doc2, "All-in-One Lifecycle and Recovery Acceptance")["steps"]:
            if str(step.get("uses") or "").startswith("actions/download-artifact"):
                step["if"] = "github.ref == 'refs/heads/never'"
            if "tools.podman_e2e.gate" in str(step.get("run") or ""):
                step["if"] = "github.ref == 'refs/heads/never'"
        problems2 = self.problems(document=doc2)
        self.assertTrue(any("must not gate download-artifact behind conditional if" in p for p in problems2), problems2)
        self.assertTrue(any("must not gate tools.podman_e2e.gate behind conditional if" in p for p in problems2), problems2)

        # if: failure() or arbitrary conditional if: on matrix composite step must be refused
        doc3 = copy.deepcopy(self.document)
        for step in self.job(doc3, "All-in-One Podman Acceptance")["steps"]:
            if str(step.get("uses") or "").startswith("./.github/actions/"):
                step["if"] = "failure()"
        problems3 = self.problems(document=doc3)
        self.assertTrue(any("no job named 'All-in-One Podman Acceptance' runs the acceptance suite" in p for p in problems3), problems3)

        doc4 = copy.deepcopy(self.document)
        for step in self.job(doc4, "All-in-One Podman Acceptance")["steps"]:
            if str(step.get("uses") or "").startswith("./.github/actions/"):
                step["if"] = "github.ref == 'refs/heads/never'"
        problems4 = self.problems(document=doc4)
        self.assertTrue(any("gates required step" in p and "behind conditional if" in p for p in problems4), problems4)


if __name__ == "__main__":
    unittest.main()
