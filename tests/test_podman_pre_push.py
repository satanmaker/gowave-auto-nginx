#!/usr/bin/env python3
"""Suite nonroot: the pre-push gate is a contract, not a convenience.

`tools/pre_push_e2e.py` claims that the two full suites run before a push leaves
the machine, that a failing topology blocks the push and names what it did not
run, and that the hook it installs runs the gate. These tests hold those claims
by driving the entrypoint with the suites replaced: which topologies it runs
comes from the manifest's own `gate:` list, each run is the same full-suite
module the acceptance jobs invoke, the hook is written only where the gate owns
the file, and nothing in the path knows a live host or a credential.
"""
import contextlib
import io
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools import pre_push_e2e as gate  # noqa: E402

#: The deadline the manifest declares for this tier. The gate quotes it in its own
#: verdict, so a test that pinned the number failed the day the tier's budget was
#: raised while the gate went on being right.
budget = gate.load_matrix().get("runtime_budget", {}).get("pre_push_total_seconds")

COMMIT = "6be5a9a0c9626933f068ceafe06d24d64cb0db10"


class TestPrePushGate(unittest.TestCase):
    """What the gate runs, what it refuses, and what it writes."""

    def run_gate(self, *arguments, codes=None, euid=0, dirty=(), clock=None,
                 validator_problems=()):
        """Invoke ``main`` with the suites replaced by the exit codes given.

        Returns the status, both streams and the commands that were run, so a
        test can say which topology was invoked, in which order, and with what
        arguments rather than only that something exited non-zero. ``dirty`` is
        the list of uncommitted paths the gate is told the tree carries, and the
        run record is always written into a throwaway directory.
        """
        calls = []

        def fake_run(command, **_kwargs):
            calls.append(list(command))
            topology = command[command.index("--topology") + 1]
            code = (codes or {}).get(topology, 0)
            return subprocess.CompletedProcess(command, code, stdout="", stderr="")

        records = tempfile.TemporaryDirectory()
        self.addCleanup(records.cleanup)
        self.last_records = Path(records.name)

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(gate.os, "geteuid", return_value=euid))
            stack.enter_context(mock.patch.object(gate.subprocess, "run", side_effect=fake_run))
            stack.enter_context(
                mock.patch.object(gate, "repository_state",
                                  return_value=(COMMIT, list(dirty)))
            )
            stack.enter_context(
                mock.patch.object(gate, "ARTIFACT_ROOT", Path(records.name))
            )
            stack.enter_context(
                mock.patch.object(
                    gate, "build_runtime_archive",
                    return_value=Path(records.name) / "runtime.tar.gz",
                )
            )
            stack.enter_context(
                mock.patch.object(
                    gate, "validate_topology_result",
                    return_value=list(validator_problems),
                )
            )
            if clock is not None:
                stack.enter_context(mock.patch.object(gate.time, "monotonic", side_effect=clock))
            out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            err = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            status = gate.main(arguments)
        return status, out.getvalue(), err.getvalue(), calls

    def test_the_gate_runs_the_topologies_the_manifest_gates(self):
        self.assertEqual(gate.pre_push_topologies(gate.load_matrix()), ["aio", "multi-node"])
        matrix = gate.load_matrix()
        matrix["topologies"]["multi-node"]["gate"] = ["pr"]
        self.assertEqual(gate.pre_push_topologies(matrix), ["aio"])
        matrix["topologies"]["edge"] = {"gate": ["pre-push"]}
        self.assertEqual(gate.pre_push_topologies(matrix), ["aio", "edge"])

    def test_each_run_is_the_full_suite_entrypoint(self):
        status, _out, _err, calls = self.run_gate()
        self.assertEqual(status, 0)
        self.assertEqual(
            [command[command.index("--topology") + 1] for command in calls],
            ["aio", "multi-node"],
            "All-in-One runs first, and both gated topologies run",
        )
        for command in calls:
            with self.subTest(command=command):
                self.assertEqual(command[1:3], ["-m", "tools.run_podman_e2e"])
                self.assertIn("--runtime-archive", command)
                self.assertIn("--artifact-root", command)
                for forbidden in ("--require-group", "--vision", "--node-vision",
                                  "--distribution", "--budget-seconds"):
                    self.assertNotIn(forbidden, command)
                joined = " ".join(command).lower()
                for token in ("live", "secret", "token", "password", "--host"):
                    self.assertNotIn(token, joined)

    def test_an_unvalidated_result_blocks_the_push_and_names_the_rest_not_run(self):
        status, out, err, calls = self.run_gate(
            validator_problems=("aio: expected journey 'AIO-INSTALL' is missing from the result",)
        )
        self.assertEqual(status, 1)
        self.assertEqual(len(calls), 1)
        self.assertIn("result failed result/v2 validation; the push is blocked", err)
        self.assertIn("AIO-INSTALL", err)
        self.assertIn("not run: multi-node", err)
        self.assertNotIn("every gated suite passed", out)
        self.assertEqual(json.loads(self.record())["verdict"], "blocked-unproven-result")

    def test_a_failing_topology_blocks_the_gate_and_names_the_rest_not_run(self):
        status, out, err, calls = self.run_gate(codes={"aio": 1})
        self.assertEqual(status, 1)
        self.assertEqual(len(calls), 1, "a failed topology stops the gate")
        self.assertIn("aio FAILED (exit 1); the push is blocked", err)
        self.assertIn("not run: multi-node", err)
        self.assertNotIn("every gated suite passed", out)

    def test_a_green_pair_lets_the_push_continue(self):
        status, out, _err, calls = self.run_gate()
        self.assertEqual(status, 0)
        self.assertEqual(len(calls), 2)
        self.assertIn("aio passed", out)
        self.assertIn("multi-node passed", out)
        self.assertIn(
            f"both suites took 0.0s of the {budget}s tests/cases/matrix.yaml declares "
            "for the pre-push tier",
            out,
        )
        self.assertIn("every gated suite passed; the push may continue", out)

    def test_a_gate_that_outspends_the_declared_tier_budget_blocks_the_push(self):
        status, out, err, calls = self.run_gate(clock=[0.0, budget + 1.0])
        self.assertEqual(status, 1)
        self.assertEqual(len(calls), 2, "the pair ran; the total is judged afterwards")
        self.assertIn(f"past the {budget}s the matrix declares", err)
        self.assertIn("the push is blocked", err)
        self.assertNotIn("every gated suite passed", out)

    def test_a_gate_exactly_at_the_declared_total_is_not_over_it(self):
        status, _out, _err, _calls = self.run_gate(clock=[0.0, float(budget)])
        self.assertEqual(status, 0)

    def test_the_gate_refuses_to_run_without_root(self):
        status, _out, err, calls = self.run_gate(euid=1000)
        self.assertEqual(status, 2)
        self.assertEqual(calls, [], "nothing runs before the privilege check")
        self.assertIn("runs as root", err)
        self.assertIn("sudo python3 -m tools.pre_push_e2e", err)

    def test_the_gate_names_the_commit_and_tree_it_judged(self):
        _status, out, _err, _calls = self.run_gate()
        self.assertIn(f"judging {COMMIT} (tree: clean)", out)

    def test_a_dirty_tree_stops_the_gate_and_names_the_paths(self):
        status, out, err, calls = self.run_gate(dirty=["modules/node.sh", "tools/gate.py"])
        self.assertEqual(status, 1)
        self.assertEqual(calls, [], "no suite may judge code nobody is pushing")
        self.assertIn("tree: dirty", out)
        self.assertIn("uncommitted changes", err)
        for path in ("modules/node.sh", "tools/gate.py"):
            with self.subTest(path=path):
                self.assertIn(path, err)
        self.assertIn("--allow-dirty", err)
        self.assertNotIn("every gated suite passed", out)

    def test_the_override_runs_the_suites_and_records_itself(self):
        status, out, err, calls = self.run_gate("--allow-dirty", dirty=["modules/node.sh"])
        self.assertEqual(status, 0)
        self.assertEqual(len(calls), 2)
        self.assertIn("--allow-dirty: judging 1 uncommitted path(s)", err)
        self.assertIn("tree: dirty", out)
        record = json.loads(self.record())
        self.assertEqual(record["override"], "--allow-dirty")
        self.assertEqual(record["dirty_paths"], ["modules/node.sh"])
        self.assertEqual(record["tree"], "dirty")
        self.assertEqual(record["verdict"], "passed")
        self.assertEqual(record["commit"], COMMIT)

    def test_the_record_names_the_commit_and_tree_of_a_clean_run(self):
        self.run_gate()
        record = json.loads(self.record())
        self.assertEqual((record["commit"], record["tree"], record["dirty_paths"]),
                         (COMMIT, "clean", []))
        self.assertIsNone(record["override"])
        self.assertEqual(record["topologies"], ["aio", "multi-node"])

    def record(self) -> str:
        """The one run record the gate wrote, as the artifact it is."""
        records = sorted(self.last_records.glob("pre-push-*.json"))
        self.assertEqual(len(records), 1, f"the gate wrote {records}")
        return records[0].read_text(encoding="utf-8")

    def test_the_gate_lists_what_it_would_run_without_running_it(self):
        status, out, _err, calls = self.run_gate("--list", euid=1000)
        self.assertEqual(status, 0)
        self.assertEqual(calls, [])
        self.assertIn("-m tools.run_podman_e2e --topology aio", out)
        self.assertIn("-m tools.run_podman_e2e --topology multi-node", out)

    def test_the_installer_writes_an_executable_hook(self):
        with tempfile.TemporaryDirectory() as directory:
            target = gate.install_hook(Path(directory))
            body = target.read_text(encoding="utf-8")
            mode = target.stat().st_mode & 0o777
        self.assertEqual(target.name, "pre-push")
        self.assertTrue(body.startswith("#!/usr/bin/env bash\n"), body)
        self.assertIn(gate.HOOK_MARKER, body)
        self.assertIn("set -Eeuo pipefail", body)
        self.assertIn("exec sudo python3 -m tools.pre_push_e2e", body)
        self.assertEqual(mode, 0o755, "git refuses to run a hook it cannot execute")

    def test_the_hook_runs_a_module_the_tree_holds(self):
        self.assertTrue(
            (REPO_ROOT / "tools" / "pre_push_e2e.py").exists(),
            "the hook names tools.pre_push_e2e, so that module is the gate",
        )
        self.assertIn(
            f"exec sudo python3 -m {gate.GATE_MODULE}",
            gate.HOOK_BODY,
            "the hook runs the gate as root, because the suites provision containers",
        )

    def test_the_installer_refuses_to_replace_a_foreign_hook(self):
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / "pre-push"
            foreign = "#!/bin/sh\necho somebody else's hook\n"
            target.write_text(foreign, encoding="utf-8")
            with self.assertRaises(FileExistsError):
                gate.install_hook(Path(directory))
            self.assertEqual(target.read_text(encoding="utf-8"), foreign)
            with mock.patch.object(gate, "hooks_directory", return_value=Path(directory)):
                with contextlib.redirect_stdout(io.StringIO()), \
                        contextlib.redirect_stderr(io.StringIO()) as err:
                    status = gate.main(["--install-hook"])
        self.assertEqual(status, 2)
        self.assertIn("was not written by this gate", err.getvalue())

    def test_the_installer_is_idempotent_on_its_own_hook(self):
        with tempfile.TemporaryDirectory() as directory:
            first = gate.install_hook(Path(directory))
            body = first.read_text(encoding="utf-8")
            second = gate.install_hook(Path(directory))
            self.assertEqual(second.read_text(encoding="utf-8"), body)
            self.assertEqual(sorted(path.name for path in Path(directory).iterdir()),
                             ["pre-push"], "no temporary sibling survives the install")

    def test_the_gate_knows_no_live_target(self):
        source = (REPO_ROOT / "tools" / "pre_push_e2e.py").read_text(encoding="utf-8")
        for token in ("live_vps", "paramiko", "sshpass", "known_hosts", "--host"):
            with self.subTest(token=token):
                self.assertNotIn(token, source)


class TestTheGateRefusesARealDirtyTree(unittest.TestCase):
    """The refusal is read from `git status`, not from a patched predicate.

    A throwaway repository carries a real committed file; the case edits it and
    runs the gate with the suites replaced. What is real here is ``_git``, the
    paths it reports and the refusal that names them.
    """

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.directory = Path(self._tmp.name)
        self.repo = self.directory / "repo"
        self.repo.mkdir()
        (self.repo / "modules").mkdir()
        (self.repo / "modules" / "node.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        (self.repo / "README.md").write_text("# fixture\n", encoding="utf-8")
        environment = {
            "GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
        }
        self.saved = {key: os.environ.get(key) for key in environment}
        os.environ.update(environment)
        self.addCleanup(self.restore_environment)
        self.real_run = subprocess.run
        for command in (["init", "-q", "-b", "main"], ["add", "."], ["commit", "-qm", "fixture"]):
            subprocess.run(["git", *command], cwd=self.repo, check=True, capture_output=True)
        self.commit = subprocess.run(["git", "rev-parse", "HEAD"], cwd=self.repo, check=True,
                                     capture_output=True, text=True).stdout.strip()
        self.records = self.directory / "records"

    def restore_environment(self):
        for key, value in self.saved.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value

    def run_gate(self, *arguments):
        """Run the gate against the fixture repo, with only the suites replaced."""
        calls = []

        def delegating_run(command, **kwargs):
            if command and str(command[0]) == "git":
                return self.real_run(command, **kwargs)
            calls.append(list(command))
            return subprocess.CompletedProcess(command, 0, stdout="", stderr="")

        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(gate, "REPO_ROOT", self.repo))
            stack.enter_context(mock.patch.object(gate, "ARTIFACT_ROOT", self.records))
            stack.enter_context(mock.patch.object(gate.os, "geteuid", return_value=0))
            stack.enter_context(mock.patch.object(gate.subprocess, "run", side_effect=delegating_run))
            stack.enter_context(
                mock.patch.object(
                    gate, "build_runtime_archive",
                    return_value=self.records / "runtime.tar.gz",
                )
            )
            stack.enter_context(
                mock.patch.object(gate, "validate_topology_result", return_value=[])
            )
            out = stack.enter_context(contextlib.redirect_stdout(io.StringIO()))
            err = stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
            status = gate.main(arguments)
        return status, out.getvalue(), err.getvalue(), calls

    def record(self):
        records = sorted(self.records.glob("pre-push-*.json"))
        self.assertEqual(len(records), 1, f"the gate wrote {records}")
        return json.loads(records[0].read_text(encoding="utf-8"))

    def test_a_modified_tracked_file_stops_the_gate_and_is_named(self):
        (self.repo / "modules" / "node.sh").write_text("#!/bin/sh\necho unpushed\n",
                                                       encoding="utf-8")
        status, out, err, calls = self.run_gate()

        self.assertEqual(status, 1)
        self.assertEqual(calls, [], "no suite may run on code nobody is pushing")
        self.assertIn("modules/node.sh", err, "the refusal has to name the path")
        self.assertIn("tree: dirty", out)
        self.assertEqual(self.record()["verdict"], "blocked-dirty")
        self.assertEqual(self.record()["dirty_paths"], ["modules/node.sh"])
        self.assertEqual(self.record()["commit"], self.commit)

    def test_the_override_records_itself_and_the_paths(self):
        (self.repo / "modules" / "node.sh").write_text("#!/bin/sh\necho unpushed\n",
                                                       encoding="utf-8")
        status, _out, err, calls = self.run_gate("--allow-dirty")

        self.assertEqual(status, 0, err)
        self.assertEqual(len(calls), 2, "the override runs the gated suites anyway")
        self.assertEqual(self.record()["override"], "--allow-dirty")
        self.assertEqual(self.record()["dirty_paths"], ["modules/node.sh"])

    def test_a_clean_tree_runs_without_an_override(self):
        status, out, _err, calls = self.run_gate()

        self.assertEqual(status, 0)
        self.assertEqual(len(calls), 2)
        self.assertIn("tree: clean", out)
        self.assertIsNone(self.record()["override"])


if __name__ == "__main__":
    unittest.main()
