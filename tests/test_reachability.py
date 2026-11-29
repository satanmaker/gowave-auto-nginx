"""The opt-in reachability check and its prompt.

Two halves are covered: the client's own request shape against a fake provider,
and the shell gate that decides whether anything is sent at all. The provider is
never contacted here.
"""
from __future__ import annotations

import io
import json
import os
import subprocess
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


def _finished(status_code=None, resolved=None, country="DE"):
    result = {"status": "finished", "rawOutput": ""}
    if status_code is not None:
        result["statusCode"] = status_code
    if resolved is not None:
        result["resolvedAddress"] = resolved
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

    def _run(self, script: str, stdin: str, mode: str) -> str:
        with tempfile.TemporaryDirectory() as tmpdir:
            log = Path(tmpdir) / "calls.log"
            harness = f"""set -Eeuo pipefail
source "{REPO_ROOT / 'modules' / 'i18n.sh'}"
source "{REPO_ROOT / 'modules' / 'geoip.sh'}"
source "{REPO_ROOT / 'modules' / 'wizard.sh'}"
resolve_panel_ipv4() {{ echo 203.0.113.9; }}
python3() {{ printf '%s\\n' "$*" >> "{log}"; }}
export GOWAVE_REACHABILITY="{mode}"
{script}
"""
            subprocess.run(["bash", "-c", harness], input=stdin, text=True,
                           capture_output=True, check=False, timeout=60)
            return log.read_text() if log.exists() else ""

    def test_disabled_provider_sends_nothing(self):
        calls = self._run('reachability_offer pre panel.example.com', "y\nRU\n", "never")
        self.assertEqual(calls, "")

    def test_a_declined_prompt_sends_nothing(self):
        calls = self._run('reachability_offer pre panel.example.com', "n\n", "ask")
        self.assertEqual(calls, "")

    def test_no_terminal_means_no_consent(self):
        calls = self._run('reachability_offer pre panel.example.com < /dev/null', "", "ask")
        self.assertEqual(calls, "")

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


if __name__ == "__main__":
    unittest.main()
