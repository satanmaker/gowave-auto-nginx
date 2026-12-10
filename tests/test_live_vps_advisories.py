#!/usr/bin/env python3
"""Suite nonroot: a run says what it cannot measure, in the console and in the artifact.

``openspec/changes/live-vps-unmeasured-hysteria2/specs/live-vps-e2e/spec.md``
promises that the ACME statement is printed before the first host contact, that
the path statement follows its measurement, that both lead ``summary.txt`` before
the phase breakdown, and that a production run with direct paths prints one
neutral line and no warning block. The text is built as values here and read back
from the files the runner writes.
"""
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools import test_live_vps  # noqa: E402
from tools.live_vps import advisories, reporting  # noqa: E402

PANEL = "203.0.113.10"
NODE = "203.0.113.11"


def blocked(role, host, port=443, sent=5, received=0, control=1):
    return {
        "verdict": "blocked", "role": role, "host": host, "port": port,
        "datagrams_sent": sent, "datagrams_received": received,
        "control_packets": control, "observed_sources": {},
    }


def relayed(role, host, port=443, sent=5, received=3):
    return {
        "verdict": "arrived", "attribution": "relayed", "role": role, "host": host,
        "port": port, "datagrams_sent": sent, "datagrams_received": received,
        "observed_sources": {"144.31.182.17": received},
    }


def direct(role, host, port=443, sent=5, received=5):
    return {
        "verdict": "arrived", "attribution": "direct", "role": role, "host": host,
        "port": port, "datagrams_sent": sent, "datagrams_received": received,
        "observed_sources": {"192.0.2.71": received},
    }


class TestTheStartupBanner(unittest.TestCase):
    def test_staging_states_that_ordinary_clients_reject_the_links(self):
        text = "\n".join(advisories.banner_lines("staging", {f"{PANEL}:443": direct("panel", PANEL)}))
        self.assertIn("ACME STAGING", text)
        self.assertIn("обычный клиент не примет", text)

    def test_production_with_direct_paths_is_one_neutral_line(self):
        lines = advisories.banner_lines(
            "production",
            {f"{PANEL}:443": direct("panel", PANEL), f"{NODE}:443": direct("node", NODE)},
        )
        self.assertEqual(len(lines), 1, "no warning block for a clean configuration")
        self.assertIn("ACME production", lines[0])
        self.assertIn("прямой на всех целях", lines[0])
        self.assertNotIn("+---", lines[0])

    def test_a_blocked_path_names_the_target_and_both_counters(self):
        text = "\n".join(advisories.banner_lines("production", {f"{NODE}:443": blocked("node", NODE)}))
        self.assertIn("Node", text)
        self.assertIn(NODE, text)
        self.assertIn("отправлено 5", text)
        self.assertIn("получено 0", text)

    def test_a_relayed_path_names_the_address_it_saw(self):
        text = "\n".join(advisories.banner_lines("production", {f"{PANEL}:443": relayed("panel", PANEL)}))
        self.assertIn("Panel", text)
        self.assertIn("144.31.182.17", text)
        self.assertIn("отправлено 5", text)
        self.assertIn("получено 3", text)

    def test_a_missing_measurement_is_not_silent(self):
        lines = advisories.banner_lines("production", None)
        self.assertTrue(any("не запускался" in line for line in lines))

    def test_no_colour_without_an_explicit_request(self):
        verdicts = {f"{NODE}:443": blocked("node", NODE)}
        plain = "\n".join(advisories.banner_lines("staging", verdicts, color=False))
        self.assertNotIn("\x1b", plain)
        coloured = "\n".join(advisories.banner_lines("staging", verdicts, color=True))
        self.assertIn("\x1b[", coloured)

    def test_a_direct_path_that_loses_datagrams_says_so_in_the_one_line(self):
        lines = advisories.banner_lines(
            "production", {f"{PANEL}:443": direct("panel", PANEL, received=3)},
        )
        self.assertEqual(len(lines), 1)
        self.assertIn("3 из 5", lines[0])


class TestTheSummaryLeadsWithTheAdvisory(unittest.TestCase):
    def write(self, data):
        directory = Path(self._tmp.name)
        reporting.write_summary_txt(directory, data)
        return (directory / "summary.txt").read_text(encoding="utf-8")

    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)

    def data(self, verdicts=None, cases=None):
        return {
            "overall": "INCOMPLETE",
            "test_run_id": "run-1",
            "repository_commit": "a" * 40,
            "trust": {"acme_mode": "staging"},
            "results": {
                "preflight": {"status": "PASS", **({"udp_path": verdicts} if verdicts else {})},
                "traffic": {
                    "status": "INCOMPLETE",
                    "xray_results": cases or [],
                    "mihomo_results": {"status": "INCOMPLETE", "results": []},
                },
            },
        }

    def test_both_statements_lead_the_phase_breakdown(self):
        text = self.write(self.data({f"{NODE}:443": blocked("node", NODE)}))
        self.assertLess(text.index("ACME STAGING"), text.index("Phases Breakdown"))
        self.assertLess(text.index("ПУТЬ UDP"), text.index("Phases Breakdown"))
        self.assertLess(text.index("Path probe"), text.index("Phases Breakdown"))

    def test_the_unmeasured_counter_names_the_reason(self):
        text = self.write(self.data(
            {f"{NODE}:443": blocked("node", NODE)},
            [{"status": "INCOMPLETE", "tag": "HY2-Node", "unmeasured_reason": "udp_path_blocked"}],
        ))
        self.assertIn("Unmeasured cases: 1", text)
        self.assertIn("udp_path_blocked: HY2-Node", text)

    def test_an_old_incomplete_case_lands_in_the_unclassified_bucket(self):
        text = self.write(self.data(
            {f"{NODE}:443": direct("node", NODE)},
            [{"status": "INCOMPLETE", "tag": "OLD-CASE"}],
        ))
        self.assertIn("unclassified: OLD-CASE", text)

    def test_the_report_carries_no_escape_codes(self):
        text = self.write(self.data({f"{NODE}:443": blocked("node", NODE)}))
        self.assertNotIn("\x1b", text)

    def test_an_unmeasured_run_says_not_run(self):
        text = self.write(self.data(None))
        self.assertIn("Path probe: not-run", text)

    def test_the_acme_line_is_no_longer_buried_in_the_footer(self):
        text = self.write(self.data({f"{NODE}:443": direct("node", NODE)}))
        self.assertNotIn("ACME Mode:", text)


class TestTheJUnitMessageKeepsTheReason(unittest.TestCase):
    def state(self, case):
        return {
            "results": {
                "traffic": {
                    "status": "INCOMPLETE",
                    "xray_results": [case],
                    "mihomo_results": {"status": "INCOMPLETE", "results": []},
                },
            },
        }

    def test_the_reason_reaches_the_case_message(self):
        cases = test_live_vps.build_test_cases_from_state(self.state(
            {"status": "INCOMPLETE", "tag": "HY2", "unmeasured_reason": "udp_path_blocked"},
        ))
        named = [case for case in cases if case["name"] == "traffic_xray_HY2"]
        self.assertEqual(len(named), 1)
        self.assertIn("udp_path_blocked", named[0]["message"])

    def test_the_reason_survives_into_the_written_xml(self):
        cases = test_live_vps.build_test_cases_from_state(self.state(
            {"status": "INCOMPLETE", "tag": "HY2", "unmeasured_reason": "udp_path_relayed",
             "error": "Tunnel request failed"},
        ))
        with tempfile.TemporaryDirectory() as directory:
            path = reporting.write_junit_report(Path(directory), cases)
            text = path.read_text(encoding="utf-8")
        self.assertIn("udp_path_relayed", text)
        self.assertIn("Tunnel request failed", text)


if __name__ == "__main__":
    unittest.main()
