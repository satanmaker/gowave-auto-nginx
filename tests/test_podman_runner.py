#!/usr/bin/env python3
"""Suite nonroot: Podman E2E runner contract, result semantics, and run ownership."""
import json
import os
import signal
import sys
import tempfile
import time
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.podman_e2e import catalog  # noqa: E402
from tools.podman_e2e.runner import (  # noqa: E402
    BLOCKED,
    FAIL,
    INCOMPLETE,
    NOT_APPLICABLE,
    PASS,
    SKIP,
    BudgetExhausted,
    Case,
    CaseBlocked,
    CaseIncomplete,
    CaseNotApplicable,
    CaseResult,
    CaseTimeout,
    HarnessLimit,
    RunAborted,
    RunContext,
    Runner,
    overall_status,
    repository_state,
    write_junit,
)


class TestPodmanRunnerContract(unittest.TestCase):
    def context(self, budget_seconds: int = 60) -> RunContext:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        return RunContext("aio", Path(self.tmp.name), budget_seconds=budget_seconds, run_id="podman-aio-test-abcdef12")

    def test_passing_case_writes_json_and_junit(self):
        context = self.context()
        runner = Runner(context)
        runner.add(Case("AIO-SMOKE", "aio", lambda ctx: {"note": "ok"}))
        self.assertEqual(runner.execute(), 0)
        report = json.loads((context.artifact_dir / "result.json").read_text())
        self.assertEqual(report["overall"], PASS)
        self.assertEqual(report["cases"][0]["status"], PASS)
        self.assertEqual(report["cases"][0]["evidence"], {"note": "ok"})
        suite = ET.parse(context.artifact_dir / "junit.xml").getroot()
        self.assertEqual(suite.attrib["tests"], "1")
        self.assertEqual(suite.attrib["failures"], "0")

    def test_a_catalog_case_records_the_digest_of_the_sentence_it_ran(self):
        # The id says which case ran; the digest says which sentence it asserted,
        # which is what the divergence guard compares with the live suite's.
        context = self.context()
        runner = Runner(context)
        runner.add(Case("AIO-INSTALL", "aio", lambda ctx: {}))
        runner.add(Case("PROBE-NOT-IN-CATALOG", "aio", lambda ctx: {}))
        self.assertEqual(runner.execute(), 0)
        by_id = {
            case["id"]: case
            for case in json.loads((context.artifact_dir / "result.json").read_text())["cases"]
        }
        self.assertEqual(
            by_id["AIO-INSTALL"]["assertion_sha256"],
            catalog.assertion_digests()["AIO-INSTALL"],
        )
        self.assertNotIn("assertion_sha256", by_id["PROBE-NOT-IN-CATALOG"])

    def test_each_case_names_the_evidence_files_it_wrote(self):
        # The inline evidence dict cannot be grepped from a shell, so a case also
        # carries the paths of the files it produced — and only its own.
        context = self.context()
        runner = Runner(context)

        def with_logs(ctx):
            ctx.evidence_text("aio-install.stdout.log", "install output")
            ctx.evidence_text("aio-install.stderr.log", "install warning")
            return {"note": "ok"}

        runner.add(Case("AIO-ONE", "aio", with_logs))
        runner.add(Case("AIO-TWO", "aio", lambda ctx: {}))
        self.assertEqual(runner.execute(), 0)
        report = json.loads((context.artifact_dir / "result.json").read_text())
        self.assertEqual(
            report["cases"][0]["evidence_files"],
            ["evidence/aio-install.stdout.log", "evidence/aio-install.stderr.log"],
        )
        self.assertEqual(report["cases"][1]["evidence_files"], [])
        for named in report["cases"][0]["evidence_files"]:
            self.assertTrue((context.artifact_dir / named).is_file(), named)
        suite = ET.parse(context.artifact_dir / "junit.xml").getroot()
        cases = suite.findall("testcase")
        self.assertEqual(
            cases[0].findtext("system-out"),
            "evidence/aio-install.stdout.log\nevidence/aio-install.stderr.log",
        )
        self.assertIsNone(cases[1].find("system-out"))

    def test_rewriting_one_evidence_file_references_it_once(self):
        context = self.context()
        runner = Runner(context)

        def rewritten(ctx):
            ctx.evidence_text("same.log", "first")
            ctx.evidence_text("same.log", "second")
            return {}

        runner.add(Case("AIO-ONE", "aio", rewritten))
        self.assertEqual(runner.execute(), 0)
        report = json.loads((context.artifact_dir / "result.json").read_text())
        self.assertEqual(report["cases"][0]["evidence_files"], ["evidence/same.log"])
        self.assertEqual((context.artifact_dir / "evidence" / "same.log").read_text(), "second")

    def test_the_result_names_the_commit_it_measured(self):
        # A run is evidence only for the revision it started on, so the artifact
        # carries that revision instead of leaving it to a timestamp argument.
        context = self.context()
        runner = Runner(context)
        runner.add(Case("AIO-SMOKE", "aio", lambda ctx: {}))
        self.assertEqual(runner.execute(), 0)
        report = json.loads((context.artifact_dir / "result.json").read_text())
        repository = report["environment"]["repository"]
        self.assertRegex(repository["commit"], r"^[0-9a-f]{40}$")
        self.assertIn(repository["tree"], ("clean", "dirty"))

    def test_a_missing_revision_is_reported_instead_of_failing_the_run(self):
        with tempfile.TemporaryDirectory() as tmpdir:
            self.assertEqual(repository_state(Path(tmpdir)),
                             {"commit": "unknown", "tree": "unknown"})

    def test_assertion_failure_is_never_green(self):
        context = self.context()

        def failing(ctx):
            raise AssertionError("AIO-DP-REALITY: payload mismatch")

        runner = Runner(context)
        runner.add(Case("AIO-DP-REALITY", "aio", failing))
        self.assertEqual(runner.execute(), 1)
        report = json.loads((context.artifact_dir / "result.json").read_text())
        self.assertEqual(report["overall"], FAIL)
        self.assertIn("payload mismatch", report["cases"][0]["message"])

    def test_a_case_without_its_prerequisite_is_blocked_not_failed(self):
        context = self.context()

        def blocked(ctx):
            raise CaseBlocked("AIO-INSTALL: this case needs the AIO install")

        runner = Runner(context)
        runner.add(Case("AIO-04", "aio", blocked))
        self.assertEqual(runner.execute(), 1)
        report = json.loads((context.artifact_dir / "result.json").read_text())
        self.assertEqual(report["cases"][0]["status"], BLOCKED)
        self.assertEqual(report["overall"], BLOCKED)

    def test_declared_case_timeout_is_enforced(self):
        context = self.context()
        runner = Runner(context)
        runner.add(Case("AIO-SLOW", "aio", lambda ctx: time.sleep(5), timeout_seconds=1))
        started = time.monotonic()
        self.assertEqual(runner.execute(), 1)
        self.assertLess(time.monotonic() - started, 3.5)
        result = runner.results[0]
        self.assertEqual(result.status, FAIL)
        self.assertIn("timed out", result.message)

    def test_cascade_timeout_reports_the_limit_that_armed_the_timer(self):
        from unittest import mock

        def timed_out(ctx):
            raise CaseTimeout()

        for remaining, expected, message in (
            (1500, 1200, "case timed out after 1200s"),
            (450, 450, "runtime budget exhausted after 450s"),
        ):
            with self.subTest(remaining=remaining):
                context = self.context()
                runner = Runner(context)
                runner.add(Case("PO-CASCADE-PAIR", "panel-only", timed_out,
                                timeout_seconds=1200, incomplete_on_timeout=True))
                with mock.patch.object(context, "remaining", return_value=remaining), \
                        mock.patch.object(runner, "_arm_timeout") as arm:
                    self.assertEqual(runner.execute(), 1)
                arm.assert_called_once_with(expected)
                self.assertEqual(runner.results[0].status, INCOMPLETE)
                self.assertEqual(runner.results[0].message, message)
                report = json.loads((context.artifact_dir / "result.json").read_text())
                self.assertEqual(report["overall"], INCOMPLETE)

    def test_cascade_product_failure_is_not_an_incomplete_timeout(self):
        def failing(ctx):
            raise AssertionError("cascade payload mismatch")

        runner = Runner(self.context(budget_seconds=1500))
        runner.add(Case("PO-CASCADE-PAIR", "panel-only", failing,
                        timeout_seconds=1200, incomplete_on_timeout=True))
        self.assertEqual(runner.execute(), 1)
        self.assertEqual(runner.results[0].status, FAIL)
        self.assertEqual(runner.results[0].message, "cascade payload mismatch")

    def test_budget_overrun_marks_case_incomplete(self):
        context = self.context(budget_seconds=1)
        runner = Runner(context)
        runner.add(Case("AIO-SLOW", "aio", lambda ctx: time.sleep(5), timeout_seconds=30))
        self.assertEqual(runner.execute(), 1)
        self.assertEqual(runner.results[0].status, INCOMPLETE)
        self.assertIn("budget", runner.results[0].message)

    def test_a_deadline_raised_from_the_cleanup_block_is_still_incomplete(self):
        # NGX-05 restores the configuration from a ``finally``; a deadline that
        # fires there is raised through the helper rather than returned as a
        # restore report, and the runner — not the restore assertion — decides it.
        context = self.context(budget_seconds=1)

        def restore_ran_out(ctx):
            try:
                raise AssertionError("the primary finding")
            finally:
                raise CaseTimeout("case exceeded its declared timeout")

        runner = Runner(context)
        runner.add(Case("NGX-05", "aio", restore_ran_out, timeout_seconds=30))
        self.assertEqual(runner.execute(), 1)
        self.assertEqual(runner.results[0].status, INCOMPLETE)
        self.assertIn("budget", runner.results[0].message)

    def test_unexecuted_cases_are_incomplete(self):
        context = self.context(budget_seconds=1)
        runner = Runner(context)
        runner.add(Case("AIO-SLOW", "aio", lambda ctx: time.sleep(5), timeout_seconds=30))
        runner.add(Case("AIO-NEVER", "aio", lambda ctx: None))
        self.assertEqual(runner.execute(), 1)
        self.assertEqual(runner.results[1].status, INCOMPLETE)
        self.assertIn("before the case ran", runner.results[1].message)

    def test_explicit_budget_exhaustion_is_incomplete(self):
        context = self.context()

        def exhausted(ctx):
            raise BudgetExhausted("no time left")

        runner = Runner(context)
        runner.add(Case("AIO-BUDGET", "aio", exhausted))
        self.assertEqual(runner.execute(), 1)
        self.assertEqual(runner.results[0].status, INCOMPLETE)

    def test_evidence_that_cannot_decide_the_question_is_incomplete_not_failed(self):
        # A refusal with no working control beside it says nothing about the
        # policy, so calling it a product failure would invent a defect.
        context = self.context()

        def ambiguous(ctx):
            raise CaseIncomplete("FW-02: the refusal is not attributable to a policy")

        runner = Runner(context)
        runner.add(Case("FW-02", "aio", ambiguous))
        self.assertEqual(runner.execute(), 1)
        report = json.loads((context.artifact_dir / "result.json").read_text())
        self.assertEqual(report["cases"][0]["status"], INCOMPLETE)
        self.assertEqual(report["overall"], INCOMPLETE)
        self.assertIn("not attributable", report["cases"][0]["message"])

    def test_skip_never_passes_the_run(self):
        self.assertEqual(overall_status([CaseResult("X", "aio", SKIP)]), FAIL)
        self.assertEqual(overall_status([CaseResult("X", "aio", BLOCKED)]), BLOCKED)
        self.assertEqual(overall_status([]), INCOMPLETE)
        self.assertEqual(overall_status([CaseResult("X", "aio", PASS)]), PASS)

    def test_cleanup_failure_fails_the_run(self):
        context = self.context()
        context.add_cleanup(lambda: (_ for _ in ()).throw(RuntimeError("leftover network")))
        runner = Runner(context)
        runner.add(Case("AIO-OK", "aio", lambda ctx: None))
        self.assertEqual(runner.execute(), 1)
        cleanup = [result for result in runner.results if result.id == "CLEANUP"]
        self.assertEqual(len(cleanup), 1)
        self.assertEqual(cleanup[0].status, FAIL)
        self.assertIn("leftover network", cleanup[0].message)

    def test_abort_still_runs_cleanup_and_marks_remaining_incomplete(self):
        context = self.context()
        cleaned = []
        context.add_cleanup(lambda: cleaned.append("cleanup"))
        runner = Runner(context)
        runner.add(Case(
            "AIO-ABORT", "aio",
            lambda ctx: (_ for _ in ()).throw(RunAborted(signal.SIGTERM)),
        ))
        runner.add(Case("AIO-AFTER", "aio", lambda ctx: None))
        self.assertEqual(runner.execute(), 1)
        self.assertEqual([result.status for result in runner.results], [INCOMPLETE, INCOMPLETE])
        self.assertIn("SIGTERM", runner.results[0].message)
        self.assertIn("SIGTERM", runner.results[1].message)
        self.assertEqual(cleaned, ["cleanup"])
        self.assertTrue((context.artifact_dir / "result.json").exists())

    def test_sigterm_becomes_an_inband_abort(self):
        context = self.context()
        context.install_signal_handlers()
        try:
            with self.assertRaises(RunAborted):
                os.kill(os.getpid(), signal.SIGTERM)
                time.sleep(1)
        finally:
            context.restore_signal_handlers()


class TestResultSemantics(unittest.TestCase):
    """The six result states, and the verdict each of them can produce.

    The artifact is what the operator reads after the run, so a state that
    reaches it under a different name — or that JUnit silently promotes to a
    pass — is a lie about what happened. These tests pin the vocabulary to the
    constants and pin the verdict to what the run actually demonstrated.
    """

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)

    def context(self) -> RunContext:
        return RunContext("aio", self.root, budget_seconds=60, run_id="podman-aio-semantics-abcdef12")

    def report(self, context: RunContext):
        return json.loads((context.artifact_dir / "result.json").read_text())

    def test_each_state_is_recorded_under_its_own_name(self):
        # One case per state the runner can produce. SKIP is absent on purpose:
        # it is a verdict-level state for a declared case that never ran, and a
        # case body cannot put itself there.
        context = self.context()

        def failing(ctx):
            raise AssertionError("AIO-DP: the stream carried no payload")

        def blocked(ctx):
            raise CaseBlocked("AIO-TLS: no certificate was issued")

        def incomplete(ctx):
            raise CaseIncomplete("FW-02: the refusal is not attributable to a policy")

        def not_applicable(ctx):
            raise CaseNotApplicable("AIO-IPV6: the host has no IPv6 address")

        runner = Runner(context)
        runner.add(Case("AIO-PASS", "aio", lambda ctx: {}))
        runner.add(Case("AIO-FAIL", "aio", failing))
        runner.add(Case("AIO-BLOCKED", "aio", blocked))
        runner.add(Case("AIO-INCOMPLETE", "aio", incomplete))
        runner.add(Case("AIO-NA", "aio", not_applicable))
        self.assertEqual(runner.execute(), 1)

        cases = {case["id"]: case for case in self.report(context)["cases"]}
        self.assertEqual(cases["AIO-PASS"]["status"], PASS)
        self.assertEqual(cases["AIO-FAIL"]["status"], FAIL)
        self.assertEqual(cases["AIO-BLOCKED"]["status"], BLOCKED)
        self.assertEqual(cases["AIO-INCOMPLETE"]["status"], INCOMPLETE)
        self.assertEqual(cases["AIO-NA"]["status"], NOT_APPLICABLE)
        self.assertEqual(self.report(context)["overall"], FAIL)

    def test_junit_keeps_the_six_states_apart(self):
        # JUnit has three outcome channels, so four of the six states have to
        # share one. NOT_APPLICABLE shares <skipped> with SKIP, which is why the
        # message carries the state name: a reader must not mistake a case that
        # judged nothing for one that passed.
        artifact_dir = self.root / "semantics"
        artifact_dir.mkdir(parents=True)
        cases = [
            {"id": "AIO-PASS", "status": PASS, "message": "", "duration": 0},
            {"id": "AIO-FAIL", "status": FAIL, "message": "payload mismatch", "duration": 0},
            {"id": "AIO-BLOCKED", "status": BLOCKED, "message": "no certificate", "duration": 0},
            {"id": "AIO-INCOMPLETE", "status": INCOMPLETE, "message": "not attributable", "duration": 0},
            {"id": "AIO-SKIP", "status": SKIP, "message": "declared but not executed", "duration": 0},
            {"id": "AIO-NA", "status": NOT_APPLICABLE, "message": "no IPv6 address", "duration": 0},
        ]
        write_junit(artifact_dir, {"topology": "aio", "cases": cases})
        suite = ET.parse(artifact_dir / "junit.xml").getroot()
        self.assertEqual(
            (suite.attrib["tests"], suite.attrib["failures"], suite.attrib["errors"], suite.attrib["skipped"]),
            ("6", "1", "2", "2"),
        )
        by_name = {case.attrib["name"]: case for case in suite.findall("testcase")}
        self.assertIsNone(by_name["AIO-PASS"].find("failure"))
        self.assertIsNone(by_name["AIO-PASS"].find("error"))
        self.assertIsNone(by_name["AIO-PASS"].find("skipped"))
        self.assertEqual(by_name["AIO-FAIL"].find("failure").attrib["message"], "payload mismatch")
        self.assertIsNotNone(by_name["AIO-BLOCKED"].find("error"))
        self.assertIsNotNone(by_name["AIO-INCOMPLETE"].find("error"))
        self.assertEqual(by_name["AIO-SKIP"].find("skipped").attrib["message"], "SKIP: declared but not executed")
        self.assertEqual(
            by_name["AIO-NA"].find("skipped").attrib["message"],
            "NOT_APPLICABLE: no IPv6 address",
        )

    def test_a_case_without_a_subject_is_not_applicable_and_does_not_pass_the_run(self):
        context = self.context()
        runner = Runner(context)
        runner.add(Case(
            "AIO-IPV6", "aio",
            lambda ctx: (_ for _ in ()).throw(CaseNotApplicable("the host has no IPv6 address")),
        ))
        self.assertEqual(runner.execute(), 1)
        report = self.report(context)
        self.assertEqual(report["cases"][0]["status"], NOT_APPLICABLE)
        self.assertEqual(report["overall"], INCOMPLETE)
        self.assertIn("no IPv6 address", report["cases"][0]["message"])

    def test_a_verdict_needs_at_least_one_applicable_pass(self):
        self.assertEqual(overall_status([CaseResult("X", "aio", NOT_APPLICABLE)]), INCOMPLETE)
        self.assertEqual(
            overall_status([CaseResult("X", "aio", NOT_APPLICABLE), CaseResult("Y", "aio", NOT_APPLICABLE)]),
            INCOMPLETE,
        )
        # Not-applicable never softens a real failure into something greener.
        self.assertEqual(
            overall_status([CaseResult("X", "aio", NOT_APPLICABLE), CaseResult("Y", "aio", FAIL)]),
            FAIL,
        )

    def test_a_pass_beside_a_not_applicable_case_stays_green(self):
        context = self.context()
        runner = Runner(context)
        runner.add(Case("AIO-PASS", "aio", lambda ctx: {}))
        runner.add(Case(
            "AIO-IPV6", "aio",
            lambda ctx: (_ for _ in ()).throw(CaseNotApplicable("the host has no IPv6 address")),
        ))
        self.assertEqual(runner.execute(), 0)
        report = self.report(context)
        self.assertEqual(report["overall"], PASS)
        self.assertEqual([case["status"] for case in report["cases"]], [PASS, NOT_APPLICABLE])


class TestHarnessLimitVerdict(unittest.TestCase):
    """A ceiling the harness gave a command is a fact about the harness, not the product."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def context(self) -> RunContext:
        return RunContext(
            "aio", Path(self.tmp.name),
            budget_seconds=600, run_id="podman-aio-limit-abcdef12",
        )

    def report(self, context) -> dict:
        return json.loads((context.artifact_dir / "result.json").read_text())

    def test_a_fired_ceiling_is_incomplete_and_names_the_limit(self):
        context = self.context()

        def outlasted(ctx):
            raise HarnessLimit("podman build -t target:test", 1800)

        runner = Runner(context)
        runner.add(Case("AIO-INSTALL", "aio", outlasted))
        self.assertEqual(runner.execute(), 1)
        case = self.report(context)["cases"][0]
        self.assertEqual(case["status"], INCOMPLETE)
        self.assertIn("podman build -t target:test", case["message"])
        self.assertIn("1800s", case["message"])
        self.assertNotIn("Traceback", case["message"])

    def test_a_ceiling_that_fires_is_not_reported_as_a_product_failure(self):
        context = self.context()

        def outlasted(ctx):
            raise HarnessLimit("podman pull docker.io/library/ubuntu@sha256:" + "a" * 64, 600)

        runner = Runner(context)
        runner.add(Case("PO-INSTALL", "aio", outlasted))
        runner.execute()
        self.assertEqual(runner.results[0].status, INCOMPLETE)
        self.assertEqual(self.report(context)["overall"], INCOMPLETE)


class TestPodmanRunOwnership(unittest.TestCase):
    def test_resource_names_and_labels_are_run_scoped(self):
        with tempfile.TemporaryDirectory() as tmp:
            first = RunContext("aio", Path(tmp), budget_seconds=60, run_id="podman-aio-20260101T000000-aaaaaaaa")
            second = RunContext("aio", Path(tmp), budget_seconds=60, run_id="podman-aio-20260101T000000-bbbbbbbb")
            self.assertNotEqual(first.resource_name("panel"), second.resource_name("panel"))
            self.assertEqual(first.labels["gowave.e2e.run"], first.run_id)
            self.assertEqual(first.labels["gowave.e2e.topology"], "aio")

    def test_secret_files_are_private_outside_artifacts_and_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            context = RunContext("aio", Path(tmp), budget_seconds=60, run_id="podman-aio-secret-abcd1234")
            secret = "SuperSecretPassword12345"
            path = context.write_secret("admin-password", secret)
            self.assertEqual(path.stat().st_mode & 0o777, 0o600)
            self.assertNotIn(str(context.artifact_dir), str(path))
            context.evidence_text("probe.txt", f"login used {secret}")
            self.assertNotIn(secret, (context.artifact_dir / "evidence" / "probe.txt").read_text())
            self.assertEqual(context.run_cleanup(), [])
            self.assertFalse(path.exists())

    def test_secret_name_must_be_a_plain_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            context = RunContext("aio", Path(tmp), budget_seconds=60)
            with self.assertRaises(ValueError):
                context.write_secret("../escape", "value")

    def test_a_kept_run_leaves_its_secret_directory_for_the_adopter(self):
        # ``--keep`` promises a cell a later ``--reuse`` can attach to, and the
        # containers mount this directory: removing it at exit would delete the
        # payloads and the CA material the kept hosts are still reading.
        with tempfile.TemporaryDirectory() as tmp:
            context = RunContext(
                "aio", Path(tmp), budget_seconds=60,
                run_id="podman-aio-kept-abcd1234", keep=True,
            )
            secret = context.write_secret("admin-password", "SuperSecretPassword12345")
            self.assertEqual(context.secret_dir.stat().st_mode & 0o777, 0o700)
            self.assertEqual(context.run_cleanup(), [])
            self.assertTrue(secret.exists(), "a kept run may not remove what it just promised")
            self.assertTrue(context.keep_resources)

    def test_an_adopted_run_never_removes_the_directory_it_borrowed(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp) / "kept-secrets"
            source.mkdir(mode=0o700)
            context = RunContext(
                "aio", Path(tmp) / "artifacts", budget_seconds=60,
                run_id="podman-aio-adopted-abcd1234",
                reused_from="podman-aio-kept-abcd1234",
                keep=True, secret_dir=source,
            )
            self.assertEqual(context.secret_dir, source)
            self.assertEqual(context.run_cleanup(), [])
            self.assertTrue(source.is_dir(), "the directory belongs to the kept run")
            self.assertTrue(context.keep_resources)


class TestArtifactOwnership(unittest.TestCase):
    """A root run must leave artifacts the invoking operator can actually read."""

    def test_a_sudo_run_hands_the_evidence_back_to_the_invoking_user(self):
        from unittest import mock

        chowned = []
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(os.environ, {"SUDO_UID": "1000", "SUDO_GID": "1000"}), \
                mock.patch("os.geteuid", return_value=0), \
                mock.patch("os.chown",
                           side_effect=lambda path, uid, gid: chowned.append((Path(path), uid, gid))):
            context = RunContext("aio", Path(tmp), budget_seconds=60, run_id="podman-aio-owned-abcd1234")
            context.evidence_text("probe.txt", "evidence")
        targets = {path.name: (uid, gid) for path, uid, gid in chowned}
        self.assertEqual(targets[context.run_id], (1000, 1000))
        self.assertEqual(targets["probe.txt"], (1000, 1000))

    def test_a_non_root_run_never_touches_ownership(self):
        from unittest import mock

        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch.dict(os.environ, {"SUDO_UID": "1000", "SUDO_GID": "1000"}), \
                mock.patch("os.geteuid", return_value=1000), \
                mock.patch("os.chown") as chown:
            context = RunContext("aio", Path(tmp), budget_seconds=60, run_id="podman-aio-ownless-abcd1234")
            context.evidence_text("probe.txt", "evidence")
        chown.assert_not_called()

    def test_a_root_run_outside_sudo_still_hands_the_tree_to_its_owner(self):
        from unittest import mock

        chowned = []
        with tempfile.TemporaryDirectory() as tmp, \
                mock.patch("os.geteuid", return_value=0), \
                mock.patch("os.chown",
                           side_effect=lambda path, uid, gid: chowned.append((Path(path), uid, gid))), \
                mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SUDO_UID", None)
            os.environ.pop("SUDO_GID", None)
            owner = os.stat(tmp)
            context = RunContext("aio", Path(tmp), budget_seconds=60, run_id="podman-aio-nosudo-abcd1234")
            context.evidence_text("probe.txt", "evidence")
        self.assertTrue(chowned, "a root shell has no SUDO_UID, so the artifact owner is the only signal")
        self.assertEqual({(uid, gid) for _, uid, gid in chowned}, {(owner.st_uid, owner.st_gid)})

    def test_sudo_credentials_name_the_operator_before_any_stat(self):
        from unittest import mock

        from tools.podman_e2e.runner import operator_identity

        with mock.patch.dict(os.environ, {"SUDO_UID": "1234", "SUDO_GID": "5678"}):
            self.assertEqual(operator_identity(Path("/nonexistent")), (1234, 5678))

    def test_sudo_from_a_root_shell_falls_back_to_the_artifact_owner(self):
        from unittest import mock

        from tools.podman_e2e.runner import operator_identity

        # ``sudo`` run inside a root shell reports the invoker as root, which
        # would hand the evidence back to root and change nothing.
        artifact_root = mock.Mock()
        artifact_root.stat.return_value = mock.Mock(st_uid=1000, st_gid=1000)
        with mock.patch.dict(os.environ, {"SUDO_UID": "0", "SUDO_GID": "0"}):
            self.assertEqual(operator_identity(artifact_root), (1000, 1000))

    def test_an_artifact_root_owned_by_root_is_left_alone(self):
        from unittest import mock

        from tools.podman_e2e.runner import operator_identity

        root_owned = mock.Mock()
        root_owned.stat.return_value = mock.Mock(st_uid=0, st_gid=0)
        with mock.patch.dict(os.environ, {}, clear=False):
            os.environ.pop("SUDO_UID", None)
            os.environ.pop("SUDO_GID", None)
            self.assertIsNone(operator_identity(root_owned))


class TestFailureDiagnosticsHook(unittest.TestCase):
    """A red case leaves a bundle, and the bundle never becomes the verdict."""

    def context(self, budget_seconds: int = 60) -> RunContext:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        return RunContext("aio", Path(self.tmp.name), budget_seconds=budget_seconds, run_id="podman-aio-test-abcdef12")

    def test_only_a_non_green_case_collects(self):
        context = self.context()
        seen = []
        runner = Runner(context)
        runner.on_failure(lambda result: seen.append((result.id, result.status)))
        runner.add(Case("AIO-FAILED", "aio", lambda ctx: (_ for _ in ()).throw(AssertionError("mismatch"))))
        runner.add(Case("AIO-BLOCKED", "aio", lambda ctx: (_ for _ in ()).throw(CaseBlocked("no install"))))
        runner.add(Case("AIO-OK", "aio", lambda ctx: {}))
        self.assertEqual(runner.execute(), 1)
        # The blocked case is a consequence of the failed one: probing again for
        # every case behind one broken install would only re-record the machine.
        self.assertEqual(seen, [("AIO-FAILED", FAIL)])

    def test_a_run_whose_only_red_case_is_blocked_still_collects(self):
        context = self.context()
        seen = []
        runner = Runner(context)
        runner.on_failure(lambda result: seen.append(result.id))
        runner.add(Case("AIO-BLOCKED", "aio", lambda ctx: (_ for _ in ()).throw(CaseBlocked("no install"))))
        self.assertEqual(runner.execute(), 1)
        self.assertEqual(seen, ["AIO-BLOCKED"])

    def test_a_broken_collector_cannot_change_the_verdict(self):
        context = self.context()

        def broken(result):
            raise RuntimeError("podman ps timed out")

        runner = Runner(context)
        runner.on_failure(broken)
        runner.add(Case("AIO-BAD", "aio", lambda ctx: (_ for _ in ()).throw(AssertionError("mismatch"))))
        self.assertEqual(runner.execute(), 1)
        report = json.loads((context.artifact_dir / "result.json").read_text())
        self.assertEqual(report["cases"][0]["status"], FAIL)
        self.assertIn("mismatch", report["cases"][0]["message"])
        self.assertIn("failure diagnostics: collector failed", report["cases"][0]["message"])
        self.assertNotIn("podman ps timed out", report["cases"][0]["message"])
        self.assertEqual(report["overall"], FAIL)

    def test_the_bundle_is_named_by_the_case_that_failed(self):
        context = self.context()

        def collect(result):
            context.evidence_text(f"diagnostics/{result.id}/network.txt", "listeners: none")

        runner = Runner(context)
        runner.on_failure(collect)
        runner.add(Case("AIO-BAD", "aio", lambda ctx: (_ for _ in ()).throw(AssertionError("mismatch"))))
        runner.add(Case("AIO-AFTER", "aio", lambda ctx: {}))
        runner.execute()
        report = json.loads((context.artifact_dir / "result.json").read_text())
        self.assertEqual(report["cases"][0]["evidence_files"], ["evidence/diagnostics/AIO-BAD/network.txt"])
        self.assertEqual(report["cases"][1]["evidence_files"], [])

    def test_an_operator_abort_does_not_wait_for_diagnostics(self):
        context = self.context()
        called = []
        runner = Runner(context)
        runner.on_failure(lambda result: called.append(result.id))
        runner.add(Case(
            "AIO-ABORT", "aio",
            lambda ctx: (_ for _ in ()).throw(RunAborted(signal.SIGTERM)),
        ))
        runner.execute()
        self.assertEqual(called, [])

    def test_an_interrupt_during_the_bundle_stops_the_run(self):
        # A collector that swallowed the operator's interrupt would keep a run
        # alive that was asked to stop, so the case keeps its verdict and the
        # remaining cases are reported as never run.
        context = self.context()
        runner = Runner(context)
        runner.on_failure(lambda result: (_ for _ in ()).throw(RunAborted(signal.SIGINT)))
        runner.add(Case("AIO-BAD", "aio", lambda ctx: (_ for _ in ()).throw(AssertionError("mismatch"))))
        runner.add(Case("AIO-NEVER", "aio", lambda ctx: {}))
        self.assertEqual(runner.execute(), 1)
        report = json.loads((context.artifact_dir / "result.json").read_text())
        self.assertEqual([case["status"] for case in report["cases"]], [FAIL, INCOMPLETE])
        self.assertIn("mismatch", report["cases"][0]["message"])
        self.assertIn("SIGINT", report["cases"][1]["message"])


class FakePodman:
    """The two calls the collector makes, with the failures a real host produces."""

    def __init__(self, containers, output="probe output", raising=None, listing_error=None):
        self.containers = containers
        self.output = output
        self.raising = raising or {}
        self.listing_error = listing_error

    def run_containers(self):
        if self.listing_error:
            raise self.listing_error
        return list(self.containers)

    def exec_bash(self, name, script, check=False, timeout=0):
        import subprocess

        fault = self.raising.get(name)
        if fault is not None:
            raise fault
        return subprocess.CompletedProcess(
            args=["bash", "-lc", script], returncode=0,
            stdout=f"{self.output} on {name}", stderr="",
        )


class TestPodmanDiagnosticsBundle(unittest.TestCase):
    """The failure bundle names the eight areas and never hides a gap."""

    AREA_NAMES = {"operator", "service", "systemd", "network", "tls", "dns", "client", "endpoint"}

    def setUp(self):
        from tools.podman_e2e import diagnostics

        self.diagnostics = diagnostics
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.context = RunContext(
            "aio", Path(self.tmp.name), budget_seconds=60, run_id="podman-aio-diag-abcdef12",
        )
        self.result = CaseResult("AIO-05", "aio", FAIL, message="AIO-05: the panel route answered 502")

    def bundle(self, podman, **kwargs):
        return self.diagnostics.collect(self.context, podman, self.result, **kwargs)

    def read(self, relative):
        return (self.context.artifact_dir / relative).read_text()

    def test_every_area_of_the_ledger_is_written(self):
        self.assertEqual({area.name for area in self.diagnostics.AREAS}, self.AREA_NAMES)
        written = self.bundle(FakePodman([
            {"name": "aio-abcdef12", "state": "running", "status": "Up 4 minutes"},
            {"name": "node-abcdef12", "state": "exited", "status": "Exited (1) 2 minutes ago"},
        ]))
        self.assertEqual(len(written), len(self.AREA_NAMES) + 1)
        for area in sorted(self.AREA_NAMES):
            path = f"evidence/diagnostics/AIO-05/{area}.txt"
            self.assertIn(path, written)
            text = self.read(path)
            self.assertIn("container (running)", text)
            self.assertIn("container (exited)", text)
            self.assertIn("[bundle incomplete: 2 probe(s)]", text)
        index = self.read("evidence/diagnostics/AIO-05/index.txt")
        self.assertIn("AIO-05", index)
        self.assertNotIn("the panel route answered 502", index)
        self.assertIn("probes attempted: 16, incomplete: 16", index)

    def test_probe_exports_only_allowed_typed_facts(self):
        podman = FakePodman([{"name": "aio", "state": "running"}],
                            output="nginx=active\ntcp_443=yes\nnginx_config=yes\npanel_reachable=yes\nsecret=PRIVATE")
        self.bundle(podman)
        service = self.read("evidence/diagnostics/AIO-05/service.txt")
        network = self.read("evidence/diagnostics/AIO-05/network.txt")
        self.assertIn("nginx=active", service)
        self.assertIn("tcp_443=yes", network)
        endpoint = self.read("evidence/diagnostics/AIO-05/endpoint.txt")
        self.assertIn("panel_reachable=yes", endpoint)
        self.assertNotIn("PRIVATE", service + network + endpoint)

    def test_a_probe_that_cannot_run_is_reported_and_the_rest_still_runs(self):
        written = self.bundle(FakePodman(
            [{"name": "aio-abcdef12", "state": "running"},
             {"name": "echo-abcdef12", "state": "running"}],
            raising={"echo-abcdef12": TimeoutError("podman exec did not answer within 25s")},
        ))
        self.assertEqual(len(written), len(self.AREA_NAMES) + 1)
        text = self.read("evidence/diagnostics/AIO-05/network.txt")
        self.assertIn("[probe could not run]", text)
        self.assertIn("tcp_443=unknown", text)
        self.assertNotIn("podman exec did not answer", text)
        self.assertNotIn("probe output", text)
        index = self.read("evidence/diagnostics/AIO-05/index.txt")
        self.assertIn("probes attempted: 16, incomplete: 16", index)

    def test_an_exhausted_budget_is_visible_in_every_file(self):
        written = self.bundle(FakePodman([{"name": "aio-abcdef12", "state": "running"}]), budget_seconds=0)
        self.assertEqual(len(written), len(self.AREA_NAMES) + 1)
        text = self.read("evidence/diagnostics/AIO-05/systemd.txt")
        self.assertIn("the diagnostic bundle ran out of time", text)
        self.assertIn("[bundle incomplete: 1 probe(s)]", text)
        self.assertIn("probes attempted: 0, incomplete: 8", self.read("evidence/diagnostics/AIO-05/index.txt"))

    def test_the_bundle_is_redacted(self):
        secret = "SuperSecretPassword12345"
        self.context.write_secret("admin-password", secret)
        podman = FakePodman([{"name": "aio-abcdef12", "state": "running"}], output=f"password={secret}")
        self.bundle(podman)
        text = self.read("evidence/diagnostics/AIO-05/operator.txt")
        self.assertNotIn(secret, text)
        self.assertNotIn("password=", text)

    def test_the_operator_area_asks_for_the_hosts_own_identity(self):
        """RED-02 names OS/kernel/version and package versions; the probe asks."""
        scripts = []
        class RecordingPodman(FakePodman):
            def exec_bash(self, name, script, check=False, timeout=0):
                scripts.append(script)
                return super().exec_bash(name, script, check=check, timeout=timeout)

        self.bundle(RecordingPodman([{"name": "aio", "state": "running"}]))
        self.assertTrue(any("uname -r" in script and "/etc/os-release" in script
                            and "dpkg-query" in script for script in scripts))

    def test_no_area_reads_private_key_material(self):
        """RED-02 asks for certificate metadata without private keys; nobody asks for a key."""
        scripts = []
        class RecordingPodman(FakePodman):
            def exec_bash(self, name, script, check=False, timeout=0):
                scripts.append(script)
                return super().exec_bash(name, script, check=check, timeout=timeout)

        self.bundle(RecordingPodman([{"name": "aio", "state": "running"}]))
        self.assertEqual(len(scripts), len(self.diagnostics.AREAS))
        for script in scripts:
            self.assertNotIn("privkey", script)
            self.assertNotIn("PRIVATE KEY", script)

    def test_the_firewall_policy_falls_back_to_the_ufw_default(self):
        scripts = []
        class RecordingPodman(FakePodman):
            def exec_bash(self, name, script, check=False, timeout=0):
                scripts.append(script)
                return super().exec_bash(name, script, check=check, timeout=timeout)

        self.bundle(RecordingPodman([{"name": "aio", "state": "running"}]))
        network = next(script for script in scripts if "ufw status" in script)
        self.assertIn("ufw status verbose", network)
        self.assertIn("(incoming)", network)

    def test_tls_probe_reads_the_listener_not_a_certificate_file(self):
        scripts = []
        class RecordingPodman(FakePodman):
            def exec_bash(self, name, script, check=False, timeout=0):
                scripts.append(script)
                return super().exec_bash(name, script, check=check, timeout=timeout)

        self.bundle(RecordingPodman([{"name": "aio", "state": "running"}]))
        tls = next(script for script in scripts if "openssl s_client" in script)
        self.assertIn("127.0.0.1:443", tls)
        self.assertIn("-servername", tls)
        self.assertNotIn("fullchain.pem", tls)

    def test_no_container_still_leaves_an_index(self):
        written = self.bundle(FakePodman([]))
        self.assertEqual(len(written), len(self.AREA_NAMES) + 1)
        index = self.read("evidence/diagnostics/AIO-05/index.txt")
        self.assertIn("[none: the run owned no container when this case failed]", index)

    def test_a_listing_failure_is_reported_instead_of_raised(self):
        written = self.bundle(FakePodman([], listing_error=RuntimeError("podman is gone")))
        self.assertEqual(len(written), len(self.AREA_NAMES) + 1)
        index = self.read("evidence/diagnostics/AIO-05/index.txt")
        self.assertIn("container listing failed: unavailable", index)
        self.assertNotIn("podman is gone", index)

    def test_an_awkward_case_id_cannot_escape_the_evidence_directory(self):
        self.result.id = "../../etc/passwd"
        written = self.bundle(FakePodman([]))
        for relative in written:
            self.assertNotIn("..", relative)
            self.assertTrue(relative.startswith("evidence/diagnostics/"))

    def test_an_interrupt_while_probing_is_not_recorded_as_a_failed_probe(self):
        podman = FakePodman(
            [{"name": "aio-abcdef12", "state": "running"}],
            raising={"aio-abcdef12": RunAborted(signal.SIGINT)},
        )
        with self.assertRaises(RunAborted):
            self.bundle(podman)


class TestPodmanContainerDiscovery(unittest.TestCase):
    def test_names_state_and_labels_come_from_the_run_label(self):
        from unittest import mock

        from tools.podman_e2e.podman import Podman

        podman = object.__new__(Podman)
        podman.context = mock.Mock(run_id="podman-aio-x-abcd1234", topology="aio")
        listed = mock.Mock(returncode=0, stdout=json.dumps([
            {"Names": ["node-abcd1234"], "State": "exited", "Status": "Exited (1) 2 minutes ago"},
            {"Name": "aio-abcd1234", "State": "running", "Status": "Up 4 minutes"},
        ]), stderr="")
        with mock.patch.object(Podman, "_run", return_value=listed) as run:
            containers = podman.run_containers()
        self.assertEqual(
            containers,
            [
                {"name": "aio-abcd1234", "state": "running", "status": "Up 4 minutes"},
                {"name": "node-abcd1234", "state": "exited", "status": "Exited (1) 2 minutes ago"},
            ],
        )
        argv = run.call_args[0][0]
        self.assertEqual(argv[:3], ["ps", "-a", "--format"])
        self.assertIn("label=gowave.e2e.run=podman-aio-x-abcd1234", argv)

    def test_an_unreadable_listing_yields_no_containers(self):
        from unittest import mock

        from tools.podman_e2e.podman import Podman

        podman = object.__new__(Podman)
        podman.context = mock.Mock(run_id="podman-aio-x-abcd1234", topology="aio")
        for listed in (
            mock.Mock(returncode=1, stdout="", stderr="no such label"),
            mock.Mock(returncode=0, stdout="not json", stderr=""),
        ):
            with mock.patch.object(Podman, "_run", return_value=listed):
                self.assertEqual(podman.run_containers(), [])

    def test_an_adopted_run_discovers_the_kept_runs_containers_too(self):
        # A failure in an adopted run has to describe the hosts it was measuring,
        # and those carry the kept run's label rather than this one's.
        from unittest import mock

        from tools.podman_e2e.podman import Podman

        podman = object.__new__(Podman)
        podman.context = mock.Mock(
            run_id="podman-aio-new-11112222", topology="aio",
            reused_from="podman-aio-kept-abcdef12",
        )
        listings = {
            "podman-aio-new-11112222": [{"Names": ["engines-11112222"], "State": "running"}],
            "podman-aio-kept-abcdef12": [
                {"Names": ["aio-abcdef12"], "State": "running"},
                {"Names": ["engines-11112222"], "State": "running"},
            ],
        }
        seen = []

        def fake_run(args, **kwargs):
            label = [item for item in args if item.startswith("label=")][0]
            seen.append(label)
            run_id = label[len("label=gowave.e2e.run="):]
            return mock.Mock(returncode=0, stdout=json.dumps(listings.get(run_id, [])), stderr="")

        with mock.patch.object(Podman, "_run", side_effect=fake_run):
            containers = podman.run_containers()
        self.assertEqual(
            [entry["name"] for entry in containers], ["aio-abcdef12", "engines-11112222"],
        )
        self.assertIn("label=gowave.e2e.run=podman-aio-new-11112222", seen)
        self.assertIn("label=gowave.e2e.run=podman-aio-kept-abcdef12", seen)


if __name__ == "__main__":
    unittest.main()
