#!/usr/bin/env python3
"""Suite nonroot: normal CI cannot reach a live VPS and needs no live credential.

The live acceptance run is launched by the operator from their own workstation
(`docs/LIVE_VPS_TESTING.md`); repository CI runs unit tests and container gates
only. That is a property of the workflow files, not a habit: a step that shelled
out to `tools/run_live_vps.py`, or a `${{ secrets.* }}` that could carry a target
password, would make every push able to touch someone else's server. These tests
read the workflows back and refuse that shape.
"""
import ipaddress
import re
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
ci_isolation = sys.modules[__name__]
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
ACTIONS = REPO_ROOT / ".github" / "actions"

# Programs that would let a job act on a machine outside the runner. The list is
# about the shell a step gets, not about the products: the podman gates drive
# containers through podman, and the QEMU gate drives a local image.
REMOTE_PROGRAMS = ("ssh", "scp", "sftp", "rsync", "ansible", "paramiko", "sshpass")
DOCUMENTATION_NETS = (
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
)


#: What GitHub reads as a workflow. A `*.yaml` file is a workflow too, and a
#: glob for `*.yml` alone let a new one escape every gate in this module.
WORKFLOW_SUFFIXES = ("*.yml", "*.yaml")


def workflow_paths():
    """Every workflow file, in a stable order."""
    paths = []
    for pattern in WORKFLOW_SUFFIXES:
        paths.extend(WORKFLOWS.glob(pattern))
    return sorted(set(paths))


def action_paths():
    """Every local composite action file under .github/actions/, recursively."""
    if not ACTIONS.is_dir():
        return []
    paths = []
    for pattern in WORKFLOW_SUFFIXES:
        paths.extend(ACTIONS.rglob(pattern))
    return sorted(set(paths))


def documents():
    return {
        path.name: yaml.safe_load(path.read_text(encoding="utf-8"))
        for path in workflow_paths()
    }


def action_documents():
    return {
        str(path.relative_to(ACTIONS)): yaml.safe_load(path.read_text(encoding="utf-8"))
        for path in action_paths()
    }


def run_commands(document):
    for job in (document or {}).get("jobs", {}).values():
        for step in (job or {}).get("steps", []):
            if "run" in (step or {}):
                yield step["run"]


def action_run_commands(document):
    for step in ((document or {}).get("runs") or {}).get("steps", []):
        if "run" in (step or {}):
            yield step["run"]


def all_ci_documents():
    """Both workflows and local composite actions as (label, commands_iter) pairs."""
    for name, document in documents().items():
        yield name, list(run_commands(document))
    for rel_name, document in action_documents().items():
        yield f".github/actions/{rel_name}", list(action_run_commands(document))


def all_ci_paths():
    """Both workflow files and local composite action files as (label, path) pairs."""
    for path in workflow_paths():
        yield path.name, path
    for path in action_paths():
        yield f".github/actions/{path.relative_to(ACTIONS)}", path


class TestAWorkflowWithTheYamlSuffixIsReadToo(unittest.TestCase):
    """A `*.yaml` workflow reaches every gate, not only the `*.yml` ones."""

    def test_a_probe_workflow_named_yaml_turns_the_gate_red(self):
        workflow = {
            "name": "probe",
            "on": {"push": {}},
            "jobs": {
                "probe": {
                    "runs-on": "ubuntu-24.04",
                    "steps": [
                        {"name": "read a secret", "run": "echo ${{ secrets.GOWAVE_TOKEN }}"},
                        {"name": "drive live", "run": "python3 tools/run_live_vps.py"},
                    ],
                }
            },
        }
        with tempfile.TemporaryDirectory() as directory:
            workflows = Path(directory)
            (workflows / "probe.yaml").write_text(
                yaml.safe_dump(workflow, sort_keys=True), encoding="utf-8"
            )
            original = ci_isolation.WORKFLOWS
            try:
                ci_isolation.WORKFLOWS = workflows
                self.assertIn("probe.yaml", ci_isolation.documents())
                with self.assertRaises(AssertionError):
                    ci_isolation.TestNormalCiIsolation().test_no_job_invokes_the_live_vps_controller()
            finally:
                ci_isolation.WORKFLOWS = original

    def test_the_module_imports_itself_by_name(self):
        # The gate above is driven through the module, so the name has to resolve.
        self.assertIs(sys.modules[__name__], ci_isolation)

    def test_an_unsafe_composite_action_turns_the_isolation_gates_red(self):
        action = {
            "name": "probe-action",
            "runs": {
                "using": "composite",
                "steps": [
                    {"shell": "bash", "run": "echo ${{ secrets.GOWAVE_TOKEN }}"},
                    {"shell": "bash", "run": "ssh root@192.0.2.1 true"},
                    {"shell": "bash", "run": "python3 tools/run_live_vps.py"},
                ],
            },
        }
        with tempfile.TemporaryDirectory() as directory:
            actions_root = Path(directory)
            probe_dir = actions_root / "unsafe-probe"
            probe_dir.mkdir(parents=True)
            (probe_dir / "action.yml").write_text(
                yaml.safe_dump(action, sort_keys=True), encoding="utf-8"
            )
            original = ci_isolation.ACTIONS
            try:
                ci_isolation.ACTIONS = actions_root
                self.assertIn("unsafe-probe/action.yml", ci_isolation.action_documents())
                suite = ci_isolation.TestNormalCiIsolation()
                with self.assertRaises(AssertionError):
                    suite.test_no_workflow_reads_a_secret_or_a_repository_variable()
                with self.assertRaises(AssertionError):
                    suite.test_no_job_shells_out_to_a_remote_host()
                with self.assertRaises(AssertionError):
                    suite.test_no_job_invokes_the_live_vps_controller()
            finally:
                ci_isolation.ACTIONS = original

        vars_action = {
            "name": "probe-vars-action",
            "runs": {
                "using": "composite",
                "steps": [
                    {"shell": "bash", "run": "echo ${{ vars.TARGET_HOST }}"},
                ],
            },
        }
        with tempfile.TemporaryDirectory() as directory:
            actions_root = Path(directory)
            probe_dir = actions_root / "unsafe-vars"
            probe_dir.mkdir(parents=True)
            (probe_dir / "action.yaml").write_text(
                yaml.safe_dump(vars_action, sort_keys=True), encoding="utf-8"
            )
            original = ci_isolation.ACTIONS
            try:
                ci_isolation.ACTIONS = actions_root
                self.assertIn("unsafe-vars/action.yaml", ci_isolation.action_documents())
                with self.assertRaises(AssertionError):
                    ci_isolation.TestNormalCiIsolation().test_no_workflow_reads_a_secret_or_a_repository_variable()
            finally:
                ci_isolation.ACTIONS = original


class TestNormalCiIsolation(unittest.TestCase):
    def test_no_job_invokes_the_live_vps_controller(self):
        for name, commands in all_ci_documents():
            for command in commands:
                with self.subTest(source=name):
                    self.assertNotIn("run_live_vps", command)
                    self.assertNotIn("live_vps_config.env", command)

    def test_no_job_shells_out_to_a_remote_host(self):
        for name, commands in all_ci_documents():
            for command in commands:
                for program in REMOTE_PROGRAMS:
                    with self.subTest(source=name, program=program):
                        self.assertIsNone(
                            re.search(rf"(?<![\w-]){re.escape(program)}(?![\w-])", command),
                            f"{name} gives a step the {program} command",
                        )

    def test_no_workflow_reads_a_secret_or_a_repository_variable(self):
        for name, path in all_ci_paths():
            text = path.read_text(encoding="utf-8")
            with self.subTest(source=name):
                self.assertNotIn("secrets.", text)
                self.assertNotIn("secrets[", text)
                self.assertNotIn("vars.", text)
                self.assertNotIn("vars[", text)

    def test_every_workflow_asks_for_read_only_repository_access(self):
        for name, document in documents().items():
            with self.subTest(workflow=name):
                self.assertEqual(document.get("permissions"), {"contents": "read"})

    def test_the_live_runner_job_only_runs_unit_tests(self):
        document = documents()["live-vps-unit.yml"]
        allowed = (
            "python -m pip install --disable-pip-version-check -r tools/requirements-live-vps.txt",
            "python -m unittest discover -s tools/tests -p 'test_*.py' -v",
        )
        for command in run_commands(document):
            with self.subTest(command=command.strip()):
                self.assertIn(command.strip(), allowed)
        # The tests themselves are the only thing that runs; a mode flag or an
        # interpreter pointed at the controller would turn this into a live run.
        self.assertNotIn("--mode", "\n".join(run_commands(document)))

    def test_no_workflow_runs_on_a_schedule(self):
        # An unattended trigger would let a job act while nobody is watching;
        # today every gate answers a push, a pull request or an explicit dispatch.
        for name, document in documents().items():
            triggers = document[True] if True in document else document["on"]
            with self.subTest(workflow=name):
                self.assertLessEqual(set(triggers), {"push", "pull_request", "workflow_dispatch"})
                self.assertNotIn("schedule", triggers)

    def test_a_real_target_configuration_can_never_be_committed(self):
        ignored = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
        self.assertIn("tools/live_vps_config.env", ignored)
        tracked = subprocess.run(
            ["git", "-C", str(REPO_ROOT), "ls-files", "tools/live_vps_config*"],
            capture_output=True, text=True, check=True, timeout=120,
        ).stdout.split()
        self.assertEqual(tracked, ["tools/live_vps_config.env.example"])

    def test_the_tracked_example_holds_no_real_target(self):
        example = (REPO_ROOT / "tools" / "live_vps_config.env.example").read_text(encoding="utf-8")
        addresses = re.findall(r"^(?:MASTER_IP|WORKER_IP)=(\S+)$", example, re.MULTILINE)
        self.assertEqual(len(addresses), 2, "the template must name both targets explicitly")
        for address in addresses:
            with self.subTest(address=address):
                parsed = ipaddress.ip_address(address)
                self.assertTrue(
                    any(parsed in network for network in DOCUMENTATION_NETS),
                    f"{address} is not a documentation address; the template must not point at a real host",
                )

    def test_the_guide_still_states_the_same_ci_contract(self):
        guide = (REPO_ROOT / "docs" / "LIVE_VPS_TESTING.md").read_text(encoding="utf-8")
        self.assertIn(
            "GitHub Actions runs repository CI and automated tests only; "
            "it does not receive target VPS passwords, temporary private keys, or known-hosts secrets.",
            guide,
        )


if __name__ == "__main__":
    unittest.main()
