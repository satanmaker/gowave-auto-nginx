#!/usr/bin/env python3
"""Resolver output that a slow server writes as a comment is not an answer."""
import io
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "tools"))

from live_vps import dns


class TestDigOutputWithoutDiagnostics(unittest.TestCase):
    def test_a_timed_out_resolver_line_is_not_an_address(self):
        # ``dig +short`` prints its own timeout notice beginning with ';'.
        completed = mock.Mock(returncode=0, stdout=(
            ";; communications error to 8.8.8.8#53: timed out\n"
            "2.27.249.171\n"))
        with mock.patch.object(dns.subprocess, "run", return_value=completed):
            self.assertEqual(dns.resolve_dig("panel.example.com"), ["2.27.249.171"])

    def test_a_timed_out_query_is_retried_before_a_mismatch(self):
        answers = {8: 0}

        def runner(cmd, **_kwargs):
            if "@8.8.8.8" in cmd:
                answers[8] += 1
                if answers[8] == 1:
                    return mock.Mock(returncode=0, stdout=(
                        ";; communications error to 8.8.8.8#53: timed out\n"))
            return mock.Mock(returncode=0, stdout="2.27.249.171\n")

        with mock.patch.object(dns.subprocess, "run", side_effect=runner):
            result = dns.verify_domain_dns("panel.example.com", "2.27.249.171")
        self.assertTrue(result.ok, result.error)
        self.assertEqual(answers[8], 2, "the empty answer must be retried once")

    def test_a_resolver_that_never_answers_still_refuses(self):
        def runner(cmd, **_kwargs):
            if "@8.8.8.8" in cmd:
                return mock.Mock(returncode=0, stdout="")
            return mock.Mock(returncode=0, stdout="2.27.249.171\n")

        with mock.patch.object(dns.subprocess, "run", side_effect=runner):
            result = dns.verify_domain_dns("panel.example.com", "2.27.249.171")
        self.assertFalse(result.ok)
        self.assertIn("8.8.8.8", result.error)


if __name__ == "__main__":
    unittest.main()
