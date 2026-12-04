"""The opt-in reachability check and its prompt.

Two halves are covered: the client's own request shape against a fake provider,
and the shell gate that decides whether anything is sent at all. The provider is
never contacted here.
"""
from __future__ import annotations

import io
import json
import os
import pty
import subprocess
import time
import tempfile
import unittest
from pathlib import Path

from modules import reachability

REPO_ROOT = Path(__file__).resolve().parents[1]


class FakeResponse(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False


def _json(payload: dict) -> FakeResponse:
    return FakeResponse(json.dumps(payload).encode())


class Recorder:
    """Answers a POST/GET dialogue and keeps every request it was given."""

    def __init__(self, payloads):
        self.payloads = list(payloads)
        self.requests = []

    def __call__(self, request, timeout=None):
        self.requests.append(request)
        if not self.payloads:
            raise AssertionError("the client asked for more than the fixture provides")
        return _json(self.payloads.pop(0))


def _created(measurement_id="m1", probes=1):
    return {"id": measurement_id, "probesCount": probes}


def _finished(status_code=None, resolved=None, country="DE", stats=None):
    result = {"status": "finished", "rawOutput": ""}
    if status_code is not None:
        result["statusCode"] = status_code
    if resolved is not None:
        result["resolvedAddress"] = resolved
    # A finished ping that reached the host: every existing fixture describes a
    # measurable address, and 0/3 loss is what that looks like in the provider's
    # own vocabulary.
    result["stats"] = {"loss": 0, "total": 3} if stats is None else stats
    return {
        "status": "finished",
        "results": [{"probe": {"country": country, "city": "Berlin", "network": "AS1"},
                     "result": result}],
    }


class TestReachabilityStages(unittest.TestCase):
    def test_before_installation_only_dns_and_icmp_are_issued(self):
        bodies = reachability.checks("pre", "panel.example.com", "203.0.113.9")
        self.assertEqual([body["type"] for body in bodies], ["dns", "ping", "ping"])
        self.assertEqual({body["type"] for body in bodies}, {"dns", "ping"})
        self.assertNotIn("http", [body["type"] for body in bodies])
        self.assertNotIn("443", json.dumps(bodies))

    def test_after_installation_https_on_443_is_added(self):
        bodies = reachability.checks("post", "panel.example.com", "203.0.113.9")
        self.assertEqual([body["type"] for body in bodies],
                         ["dns", "ping", "ping", "http", "http"])
        for body in bodies:
            if body["type"] == "http":
                self.assertEqual(body["measurementOptions"]["port"], 443)
                self.assertEqual(body["measurementOptions"]["protocol"], "HTTPS")


class TestReachabilityClient(unittest.TestCase):
    def test_a_measured_country_reports_the_probe_and_its_context(self):
        recorder = Recorder([_created("a"), _finished(resolved="93.184.216.34"),
                             _created("b"), _finished(), _created("c"), _finished()])
        stream = io.StringIO()
        code = reachability.run("DE", "panel.example.com", "203.0.113.9", "pre",
                                opener=recorder, sleep=lambda _s: None, out=stream)
        self.assertEqual(code, reachability.EXIT_MEASURED)
        text = stream.getvalue()
        self.assertIn("provider: api.globalping.io", text)
        self.assertIn("country: DE", text)
        self.assertIn("DE, Berlin", text)
        self.assertIn("not country-wide coverage", text)

    def test_diverging_address_and_hostname_results_stay_separate(self):
        recorder = Recorder([_created("a"), _finished(resolved="93.184.216.34"),
                             _created("b"), _finished(),
                             _created("c"), _finished()])
        stream = io.StringIO()
        reachability.run("RU", "panel.example.com", "203.0.113.9", "pre",
                         opener=recorder, sleep=lambda _s: None, out=stream)
        lines = [line for line in stream.getvalue().splitlines() if line.startswith("ping ")]
        self.assertEqual(len(lines), 2)
        self.assertIn("203.0.113.9", lines[0])
        self.assertIn("panel.example.com", lines[1])

    def test_an_address_no_probe_reached_is_unreachable(self):
        lost = {"loss": 3, "total": 3}
        recorder = Recorder([_created("a"), _finished(),
                             _created("b"), _finished(stats=lost),
                             _created("c"), _finished(stats=lost)])
        stream = io.StringIO()
        code = reachability.run("DE", "node.example.com", "203.0.113.9", "pre",
                                opener=recorder, sleep=lambda _s: None, out=stream)
        self.assertEqual(code, reachability.EXIT_UNREACHABLE)
        self.assertIn("unreachable", stream.getvalue())
        self.assertIn("node.example.com", stream.getvalue())

    def test_a_dns_answer_alone_is_not_reachability(self):
        """The domain resolving says nothing about whether the node answers."""
        lost = {"loss": 3, "total": 3}
        recorder = Recorder([_created("a"), _finished(resolved="203.0.113.9"),
                             _created("b"), _finished(stats=lost),
                             _created("c"), _finished(stats=lost)])
        stream = io.StringIO()
        code = reachability.run("DE", "node.example.com", "203.0.113.9", "pre",
                                opener=recorder, sleep=lambda _s: None, out=stream)
        self.assertEqual(code, reachability.EXIT_UNREACHABLE)

    def test_a_partial_loss_is_still_reached(self):
        recorder = Recorder([_created("a"), _finished(),
                             _created("b"), _finished(stats={"loss": 1, "total": 3}),
                             _created("c"), _finished(stats={"loss": 3, "total": 3})])
        stream = io.StringIO()
        code = reachability.run("DE", "node.example.com", "203.0.113.9", "pre",
                                opener=recorder, sleep=lambda _s: None, out=stream)
        self.assertEqual(code, reachability.EXIT_MEASURED)

    def test_an_absent_probe_is_not_measured(self):
        recorder = Recorder([_created("a", probes=0), _created("b", probes=0),
                             _created("c", probes=0)])
        stream = io.StringIO()
        code = reachability.run("IR", "panel.example.com", "203.0.113.9", "pre",
                                opener=recorder, sleep=lambda _s: None, out=stream)
        self.assertEqual(code, reachability.EXIT_NO_COVERAGE)
        self.assertIn("not measured", stream.getvalue())

    def test_a_provider_failure_is_reported_distinctly(self):
        def failing(request, timeout=None):
            raise OSError("connection refused")

        stream = io.StringIO()
        code = reachability.run("CN", "panel.example.com", "203.0.113.9", "pre",
                                opener=failing, sleep=lambda _s: None, out=stream)
        self.assertEqual(code, reachability.EXIT_PROVIDER_UNAVAILABLE)
        self.assertIn("provider unavailable", stream.getvalue())


class TestReachabilityPrompt(unittest.TestCase):
    """The shell gate: nothing is sent without consent, and never when disabled."""

    @staticmethod
    def _harness(script: str, log: Path, mode: str) -> str:
        return f"""set -Eeuo pipefail
source "{REPO_ROOT / 'modules' / 'i18n.sh'}"
source "{REPO_ROOT / 'modules' / 'geoip.sh'}"
source "{REPO_ROOT / 'modules' / 'wizard.sh'}"
resolve_panel_ipv4() {{ echo 203.0.113.9; }}
python3() {{ printf '%s\n' "$*" >> "{log}"; }}
export GOWAVE_REACHABILITY="{mode}"
{script}
"""

    def _run(self, script: str, stdin: str, mode: str) -> str:
        with tempfile.TemporaryDirectory() as tmpdir:
            log = Path(tmpdir) / "calls.log"
            subprocess.run(["bash", "-c", self._harness(script, log, mode)],
                           input=stdin, text=True, capture_output=True,
                           check=False, timeout=60)
            return log.read_text() if log.exists() else ""

    def _run_pipe(self, script: str, stdin: str, mode: str):
        """Run without a terminal: no consent can be given, so nothing is sent."""
        with tempfile.TemporaryDirectory() as tmpdir:
            log = Path(tmpdir) / "calls.log"
            finished = subprocess.run(
                ["bash", "-c", self._harness(script, log, mode)], input=stdin,
                text=True, capture_output=True, check=False, timeout=60,
            )
            calls = log.read_text() if log.exists() else ""
            return calls, finished.returncode, finished.stdout + finished.stderr

    def _run_terminal(self, script: str, answers, mode: str = "ask"):
        """Run on a real terminal, feeding each answer when it is asked.

        The consent gate is `[[ -t 0 ]]`, so a pipe would refuse by construction
        and prove nothing about the prompt. Each answer waits for its turn
        instead of being pre-filled.
        """
        with tempfile.TemporaryDirectory() as tmpdir:
            log = Path(tmpdir) / "calls.log"
            master, slave = pty.openpty()
            process = subprocess.Popen(
                ["bash", "-c", self._harness(script, log, mode)], stdin=slave,
                stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
            )
            os.close(slave)
            try:
                # Sourcing the modules takes the first half second; a pty keeps
                # type-ahead, but answering before the shell reads is what made
                # a two-line fixture race with the first prompt.
                time.sleep(0.8)
                for answer in answers:
                    os.write(master, answer.encode())
                    time.sleep(0.5)
                stdout, stderr = process.communicate(timeout=60)
            finally:
                os.close(master)
            calls = log.read_text() if log.exists() else ""
            return calls, process.returncode, stdout + stderr

    def test_disabled_provider_sends_nothing(self):
        calls = self._run('reachability_offer pre panel.example.com', "y\nRU\n", "never")
        self.assertEqual(calls, "")

    def test_a_declined_prompt_sends_nothing(self):
        calls = self._run('reachability_offer pre panel.example.com', "n\n", "ask")
        self.assertEqual(calls, "")

    def test_no_terminal_means_no_consent(self):
        calls, rc, output = self._run_pipe(
            'reachability_offer pre panel.example.com < /dev/null', "", "ask")
        self.assertEqual(rc, 0, output)
        self.assertEqual(calls, "")
        self.assertNotIn("will be sent", output,
                         "a run without a terminal still asked for consent")

    def test_an_unassigned_code_is_refused_before_any_request(self):
        calls = self._run('reachability_offer pre panel.example.com', "UK\n", "yes")
        self.assertEqual(calls, "")

    def test_the_preset_choice_reaches_the_client(self):
        calls = self._run('reachability_offer pre panel.example.com', "1\n", "yes")
        self.assertIn("--country RU", calls)
        self.assertIn("--stage pre", calls)

    def test_the_post_stage_is_forwarded(self):
        calls = self._run('reachability_offer post panel.example.com', "3\n", "yes")
        self.assertIn("--country IR", calls)
        self.assertIn("--stage post", calls)

    def test_two_nodes_ask_consent_and_country_once_and_probe_twice(self):
        calls, rc, output = self._run_terminal(
            'reachability_prepare "panel.example.com (203.0.113.9)"\n'
            'reachability_prepare "a.example.com (203.0.113.1)" "b.example.com (203.0.113.2)"\n'
            'reachability_probe pre a.example.com 203.0.113.1\n'
            'reachability_probe pre b.example.com 203.0.113.2\n',
            ["y\n", "DE\n"],
        )
        self.assertEqual(rc, 0, output)
        self.assertEqual(output.count("will be sent"), 1,
                         "the consent was asked more than once")
        self.assertEqual(output.count("Country for the check"), 1,
                         "the country was asked more than once")
        probes = [line for line in calls.splitlines() if "--country DE" in line]
        self.assertEqual(len(probes), 2, calls)
        self.assertIn("a.example.com", probes[0])
        self.assertIn("b.example.com", probes[1])

    def test_a_declined_consent_on_a_terminal_sends_nothing(self):
        calls, rc, output = self._run_terminal(
            'reachability_prepare "a.example.com (203.0.113.1)"\n'
            'reachability_probe pre a.example.com 203.0.113.1\n',
            ["n\n"],
        )
        self.assertEqual(rc, 0, output)
        self.assertEqual(calls, "")
        self.assertIn("skipped", output)

    def test_never_sends_nothing_on_a_terminal_too(self):
        # An answer is offered so that a damaged build asks and finishes fast:
        # `never` must not even print the consent.
        calls, rc, output = self._run_terminal(
            'reachability_prepare "a.example.com (203.0.113.1)"\n'
            'reachability_probe pre a.example.com 203.0.113.1\n',
            ["n\n"], mode="never",
        )
        self.assertEqual(rc, 0, output)
        self.assertEqual(calls, "")
        self.assertNotIn("will be sent", output,
                         "GOWAVE_REACHABILITY=never still asked for consent")

    def test_the_unreachable_menu_returns_skip_and_stop(self):
        for answer, expected in (("2\n", 2), ("3\n", 3)):
            with self.subTest(answer=answer):
                _calls, rc, output = self._run_terminal(
                    'rc=0\n'
                    'reachability_decide node.example.com DE || rc=$?\n'
                    'printf "verdict=%s\\n" "$rc"\n',
                    [answer],
                )
                self.assertEqual(rc, 0, output)
                self.assertIn("verdict=%d" % expected, output)
                self.assertIn("did not answer probes from DE", output)

    def test_an_invalid_menu_answer_is_asked_again(self):
        _calls, rc, output = self._run_terminal(
            'rc=0\n'
            'reachability_decide node.example.com DE || rc=$?\n'
            'printf "verdict=%s\\n" "$rc"\n',
            ["x\n", "1\n"],
        )
        self.assertEqual(rc, 0, output)
        self.assertIn("Answer 1, 2 or 3.", output)
        self.assertIn("verdict=0", output)

    def test_a_run_without_a_terminal_keeps_the_node(self):
        calls, rc, output = self._run_terminal(
            'rc=0\n'
            'reachability_decide node.example.com DE < /dev/null || rc=$?\n'
            'printf "verdict=%s\\n" "$rc"\n',
            [],
        )
        self.assertEqual(rc, 0, output)
        self.assertIn("verdict=0", output)
        self.assertEqual(calls, "")


if __name__ == "__main__":
    unittest.main()
