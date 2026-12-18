#!/usr/bin/env python3
"""Suite nonroot: CI workflow contracts, single-wave Podman matrix, and independent gates.

The Podman product acceptance lives in its own workflow so a red case cannot
hide behind the fast lint contour, and runs a single four-distribution wave for
each topology with artifact-backed recovery audits instead of duplicate full
matrices. Meanwhile, the transport testbed and the QEMU cold-boot matrix keep
running independently on their own triggers and commands, every workflow bounds
its jobs with positive `timeout-minutes` and PR `concurrency` cancellation, and
privileged `sudo python3` jobs install `python3-yaml` explicitly.
"""
import re
import sys
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.podman_e2e import gate  # noqa: E402

WORKFLOWS = REPO_ROOT / ".github" / "workflows"

# Jobs the matrix depends on but which report no gate of their own: they pull
# and cache the bases so concurrent cells do not spend Docker Hub's anonymous
# budget, and an aggregate check never names them.
PREPARATION_JOBS = {"Pin and cache the acceptance base images"}

MATRIX_CHECK_JOBS = {
    "All-in-One Podman Acceptance",
    "Multi-Node Podman Acceptance",
    "Panel-only Podman Acceptance",
}

RECOVERY_AUDIT_JOBS = {
    "All-in-One Lifecycle and Recovery Acceptance",
    "Multi-Node Lifecycle and Recovery Acceptance",
}

REQUIRED_CHECK_JOBS = MATRIX_CHECK_JOBS | RECOVERY_AUDIT_JOBS


def load(name: str) -> dict:
    return yaml.safe_load((WORKFLOWS / name).read_text(encoding="utf-8"))


def all_workflow_paths():
    return sorted(set(WORKFLOWS.glob("*.yml")) | set(WORKFLOWS.glob("*.yaml")))


class TestIndependentAcceptanceWorkflows(unittest.TestCase):
    def test_cells_download_one_shared_runtime_candidate(self):
        workflow = load("podman-acceptance.yml")
        preparation = workflow["jobs"]["base-images"]["steps"]
        builds = [step["run"] for step in preparation if "--kind runtime" in step.get("run", "")]
        self.assertEqual(len(builds), 1)
        self.assertIn("git rev-parse HEAD", builds[0])
        uploads = [step for step in preparation if step.get("uses") == "actions/upload-artifact@v4"]
        self.assertEqual(len(uploads), 1)
        action = yaml.safe_load((REPO_ROOT / ".github/actions/podman-acceptance-cell/action.yml").read_text())
        steps = action["runs"]["steps"]
        downloads = [step for step in steps if step.get("uses") == "actions/download-artifact@v4"]
        self.assertEqual(len(downloads), 1)
        self.assertEqual(uploads[0]["with"]["name"], downloads[0]["with"]["name"])
        self.assertNotIn("run_attempt", uploads[0]["with"]["name"])
        self.assertIs(uploads[0]["with"].get("overwrite"), True)
        action_uploads = [step for step in steps if step.get("uses") == "actions/upload-artifact@v4"]
        self.assertEqual(len(action_uploads), 1)
        self.assertNotIn("run_attempt", action_uploads[0]["with"]["name"])
        self.assertIs(action_uploads[0]["with"].get("overwrite"), True)
        for job_id in ("aio-recovery-required", "multi-node-recovery-required"):
            with self.subTest(job=job_id):
                audit_downloads = [
                    step for step in workflow["jobs"][job_id]["steps"]
                    if step.get("uses") == "actions/download-artifact@v4"
                ]
                self.assertEqual(len(audit_downloads), 2)
                matrix_downloads = [
                    step for step in audit_downloads if "pattern" in (step.get("with") or {})
                ]
                self.assertEqual(len(matrix_downloads), 1)
                pattern = matrix_downloads[0]["with"]["pattern"]
                self.assertIn("${{ github.run_id }}", pattern)
                self.assertNotIn("run_attempt", pattern)
                runtime_downloads = [
                    step for step in audit_downloads if "name" in (step.get("with") or {})
                ]
                self.assertEqual(len(runtime_downloads), 1)
                self.assertEqual(
                    runtime_downloads[0]["with"]["name"],
                    "installer-runtime-${{ github.run_id }}",
                )
                audit_commands = [
                    step.get("run", "")
                    for step in workflow["jobs"][job_id]["steps"]
                    if "-m tools.podman_e2e.gate" in step.get("run", "")
                ]
                self.assertEqual(len(audit_commands), 1)
                self.assertIn('--runtime-archive "$runtime_archive"', audit_commands[0])
        commands = [step["run"] for step in steps if "-m tools.run_podman_e2e" in step.get("run", "")]
        self.assertEqual(len(commands), 2)
        for command in commands:
            self.assertIn('--runtime-archive "$GOWAVE_RUNTIME_ARCHIVE"', command)

    def test_the_transport_and_qemu_jobs_keep_their_own_commands(self):
        workflow = load("systemd-acceptance.yml")
        jobs = workflow["jobs"]
        transport = jobs["multi-node-podman"]
        transport_runs = [
            step["run"] for step in transport["steps"] if "run" in step
        ]
        self.assertTrue(
            any("tests/podman_testbed.sh multi-node" in command for command in transport_runs),
            "the transport gate must keep running the testbed, not the product suite",
        )
        qemu = jobs["qemu-cold-boot"]
        qemu_runs = [step["run"] for step in qemu["steps"] if "run" in step]
        self.assertTrue(
            any("tests/systemd/boot.sh" in command for command in qemu_runs),
            "the cold-boot gate must keep booting a real image",
        )
        self.assertIn("qemu-system-x86", "\n".join(qemu_runs))
        matrix = qemu["strategy"]["matrix"]["include"]
        self.assertEqual(
            [entry["distro"] for entry in matrix],
            [
                "docker.io/library/ubuntu:24.04",
                "docker.io/library/ubuntu:26.04",
                "docker.io/library/debian:12",
                "docker.io/library/debian:13",
            ],
            "the cold-boot matrix must keep covering all four supported systems",
        )

    def test_the_transport_gate_reports_on_the_develop_pull_request(self):
        workflow = load("systemd-acceptance.yml")
        triggers = workflow[True] if True in workflow else workflow["on"]
        self.assertEqual(
            set(triggers), {"pull_request", "workflow_dispatch"},
            "the independent gates must not run on a feature push",
        )
        self.assertEqual(
            triggers["pull_request"]["branches"], ["develop"],
            "the gate belongs to the pull request into the integration line",
        )

    def test_the_podman_workflow_uses_single_wave_matrices_and_artifact_audits(self):
        new = load("podman-acceptance.yml")
        old = load("systemd-acceptance.yml")
        new_names = {job["name"] for job in new["jobs"].values()} - PREPARATION_JOBS
        old_names = {job["name"] for job in old["jobs"].values()}
        expected_names = REQUIRED_CHECK_JOBS | {
            f"{name} (${{{{ matrix.distribution }}}})" for name in MATRIX_CHECK_JOBS
        }
        self.assertEqual(new_names, expected_names)
        self.assertEqual(
            new_names & old_names, set(),
            "a job name shared with the old workflow would mask which gate reported",
        )
        self.assertNotIn("multi-node-podman", new["jobs"])
        self.assertNotIn("qemu-cold-boot", new["jobs"])
        self.assertNotIn("aio-lifecycle-recovery", new["jobs"])
        self.assertNotIn("multi-node-lifecycle-recovery", new["jobs"])

        matrix_jobs = [job for job in new["jobs"].values() if "strategy" in job]
        self.assertEqual(len(matrix_jobs), 3, "single-wave execution must run 3 matrices (12 cells)")
        for job in matrix_jobs:
            self.assertEqual(len(job["strategy"]["matrix"]["distribution"]), 4)

    def test_every_required_job_is_a_real_job_with_a_runner(self):
        workflow = load("podman-acceptance.yml")
        by_name = {
            job["name"]: job
            for job in workflow["jobs"].values()
            if "strategy" not in job and job["name"] not in PREPARATION_JOBS
        }
        self.assertEqual(set(by_name), REQUIRED_CHECK_JOBS)
        for job_id, job in workflow["jobs"].items():
            if job["name"] in PREPARATION_JOBS:
                with self.subTest(job=job_id):
                    self.assertIn("runs-on", job)
                    self.assertTrue(job.get("timeout-minutes"))
        for name, job in by_name.items():
            with self.subTest(job=name):
                self.assertIn("runs-on", job)
                self.assertTrue(job.get("timeout-minutes"), "an unbounded job can hang a merge gate")

    def test_the_recovery_jobs_do_not_run_on_a_push(self):
        workflow = load("podman-acceptance.yml")
        for job_id in ("aio-recovery-required", "multi-node-recovery-required"):
            with self.subTest(job=job_id):
                job = workflow["jobs"][job_id]
                condition = job.get("if", "")
                self.assertIn("always()", condition)
                self.assertIn("pull_request", condition)
                self.assertIn("workflow_dispatch", condition)
                self.assertNotIn("strategy", job)

    def test_every_workflow_declares_concurrency_and_positive_job_timeouts(self):
        paths = all_workflow_paths()
        self.assertGreaterEqual(len(paths), 6)
        for path in paths:
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
            with self.subTest(workflow=path.name):
                self.assertIn("jobs", document)
                self.assertTrue(document["jobs"])
                concurrency = document.get("concurrency")
                self.assertIsInstance(concurrency, dict, f"{path.name} must declare concurrency")
                self.assertTrue(str(concurrency.get("group") or "").strip())
                cancel = concurrency.get("cancel-in-progress")
                self.assertTrue(
                    cancel is True or "pull_request" in str(cancel or ""),
                    f"{path.name} must enable PR cancel-in-progress concurrency",
                )
                for job_id, job in document["jobs"].items():
                    with self.subTest(workflow=path.name, job=job_id):
                        timeout = (job or {}).get("timeout-minutes")
                        self.assertIs(type(timeout), int, f"{path.name}:{job_id} missing integer timeout-minutes")
                        self.assertGreater(timeout, 0, f"{path.name}:{job_id} timeout-minutes must be > 0")

    def test_privileged_sudo_python_jobs_install_python3_yaml_via_apt(self):
        apt_yaml_re = re.compile(r"(?m)^[ \t]*(?!#).*apt-get\s+install\b[^\n]*\bpython3-yaml\b")
        sudo_py_re = re.compile(r"(?m)^[ \t]*(?!#).*sudo\s+(?:/usr/bin/)?python3\b")
        for path in all_workflow_paths():
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
            for job_id, job in (document.get("jobs") or {}).items():
                steps = gate.resolved_steps(job or {}, root=REPO_ROOT)
                commands = [str(step.get("run") or "") for step in steps]
                apt_pos = None
                sudo_py_pos = None
                for idx, cmd in enumerate(commands):
                    if apt_pos is None:
                        m = apt_yaml_re.search(cmd)
                        if m:
                            apt_pos = (idx, m.start())
                    if sudo_py_pos is None:
                        m = sudo_py_re.search(cmd)
                        if m:
                            sudo_py_pos = (idx, m.start())
                if sudo_py_pos is None:
                    continue
                with self.subTest(workflow=path.name, job=job_id):
                    self.assertIsNotNone(
                        apt_pos,
                        f"{path.name}:{job_id} runs `sudo python3` without installing `python3-yaml` via apt-get",
                    )
                    self.assertLess(
                        apt_pos,
                        sudo_py_pos,
                        f"{path.name}:{job_id} must install `python3-yaml` before invoking `sudo python3`",
                    )

    def test_no_workflow_triggers_on_feature_branch_push_and_live_vps_stays_single_job(self):
        for path in all_workflow_paths():
            document = yaml.safe_load(path.read_text(encoding="utf-8"))
            triggers = document[True] if True in document else document["on"]
            with self.subTest(workflow=path.name):
                if path.name == "podman-acceptance.yml":
                    self.assertEqual(triggers["push"]["branches"], ["develop"])
                else:
                    self.assertNotIn(
                        "push",
                        triggers,
                        f"{path.name} must not run on feature-branch pushes",
                    )

        live_unit = load("live-vps-unit.yml")
        self.assertEqual(
            len(live_unit["jobs"]),
            1,
            "live-vps-unit.yml must preserve its single-job LOCAL-01 contract",
        )
        self.assertEqual(live_unit.get("permissions"), {"contents": "read"})

    def test_lint_workflow_splits_static_gate_pins_openspec_and_lints_cleanup_script(self):
        workflow = load("lint-and-nonroot.yml")
        jobs = workflow["jobs"]
        self.assertIn("static-lint-and-contracts", jobs)
        self.assertIn("nonroot-suite", jobs)
        self.assertEqual(jobs["nonroot-suite"].get("needs"), "static-lint-and-contracts")

        static_text = "\n".join(step.get("run", "") for step in jobs["static-lint-and-contracts"]["steps"])
        self.assertIn("gowave-cleanup.sh", static_text)
        self.assertIn("openspec validate --all --strict", static_text)
        self.assertIn("tests/run_ci.py --check-completeness", static_text)
        self.assertIn("tools.podman_e2e.catalog check", static_text)
        self.assertIn("tools.podman_e2e.trace --strict", static_text)
        self.assertIn("tools.podman_e2e.gate --check", static_text)
        self.assertIn("tools.test_map check", static_text)

        nonroot_text = "\n".join(step.get("run", "") for step in jobs["nonroot-suite"]["steps"])
        self.assertIn("tests/run_ci.py --suite nonroot --workers 4", nonroot_text)
        steps = jobs["nonroot-suite"]["steps"]
        install = next(i for i, step in enumerate(steps) if "tests/install_client_artifact.py" in step.get("run", ""))
        run = next(i for i, step in enumerate(steps) if "tests/run_ci.py --suite nonroot" in step.get("run", ""))
        self.assertLess(install, run)
        self.assertEqual(steps[install]["run"],
                         'python3 tests/install_client_artifact.py --matrix-client xray --dest "$RUNNER_TEMP/gowave-test-xray"')
        self.assertFalse(steps[install].get("continue-on-error", False))
        self.assertEqual(steps[run]["env"]["GOWAVE_TEST_XRAY_BIN"], "${{ runner.temp }}/gowave-test-xray")

        for job_id in ("static-lint-and-contracts", "nonroot-suite"):
            text = "\n".join(step.get("run", "") for step in jobs[job_id]["steps"])
            matches = re.findall(r"@fission-ai/openspec(?:@\S+)?", text)
            self.assertTrue(matches, f"{job_id} should install pinned @fission-ai/openspec")
            for match in matches:
                self.assertRegex(
                    match,
                    r"^@fission-ai/openspec@\d+\.\d+\.\d+$",
                    f"{job_id} installed unpinned OpenSpec package: {match}",
                )

    def test_every_workflow_file_still_parses_and_declares_jobs(self):
        for path in all_workflow_paths():
            with self.subTest(workflow=path.name):
                document = yaml.safe_load(path.read_text(encoding="utf-8"))
                self.assertIn("jobs", document)
                self.assertTrue(document["jobs"])


if __name__ == "__main__":
    unittest.main()
