#!/usr/bin/env python3
"""ACME failures: a rejected contact is corrected once, everything else stops.

Certbot's output can carry the account contact and the account identity, so the
product classifies a failure from a private log and never prints it. These
tests drive that classification and the retry decision: only `invalidContact`
in an interactive install may replace the contact, and only once — every other
failure, and the same rejection twice, keeps the original cause.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
ACME_SH = REPO_ROOT / "modules" / "acme.sh"


def bash(body: str, env=None) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["bash", "-c", body], capture_output=True, text=True,
        env={**os.environ, **(env or {})}, timeout=30,
    )


class TestAcmeFailureClassification(unittest.TestCase):
    def classify(self, text: str) -> str:
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "acme.log"
            log.write_text(text, encoding="utf-8")
            result = bash(f'source "{ACME_SH}"\nacme_failure_kind "{log}"\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout.strip()

    def test_a_rejected_contact_is_its_own_category(self):
        self.assertEqual(self.classify(
            "acme.messages.Error: urn:ietf:params:acme:error:invalidContact ::\n"
            "The provided contact URI was invalid :: contact email has invalid domain"),
            "invalid_contact")

    def test_a_rate_limit_is_not_the_contact(self):
        self.assertEqual(self.classify(
            "Error: urn:ietf:params:acme:error:rateLimited :: too many certificates"),
            "rate_limit")

    def test_an_unrelated_failure_keeps_its_own_category(self):
        self.assertEqual(self.classify("Challenge failed: connection refused"), "other")

    def test_a_missing_log_is_not_called_a_contact_failure(self):
        result = bash(f'source "{ACME_SH}"\nacme_failure_kind /nonexistent/acme.log\n')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "other")


class TestContactCorrectionDecision(unittest.TestCase):
    def decide(self, kind, interactive, attempt):
        return bash(
            f'source "{ACME_SH}"\n'
            f'if acme_should_correct_contact {kind} {interactive} {attempt}; then echo YES;'
            " else echo NO; fi\n"
        )

    def test_only_an_interactive_first_rejection_is_corrected(self):
        self.assertIn("YES", self.decide("invalid_contact", 1, 0).stdout)
        self.assertIn("NO", self.decide("invalid_contact", 0, 0).stdout)
        self.assertIn("NO", self.decide("invalid_contact", 1, 1).stdout)
        self.assertIn("NO", self.decide("rate_limit", 1, 0).stdout)


class TestContactCorrectionRetry(unittest.TestCase):
    def run_retry(self, outcome, interactive=1, read_email_ok=True):
        """Drive the wrapper with a scripted acquire that fails, then succeeds."""
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            calls = tmp / "calls"
            rollbacks = tmp / "rollbacks"
            prompts = tmp / "prompts"
            script = f'''set -Eeuo pipefail
source "{ACME_SH}"
ACME_LAST_ERROR=""
attempts=0
acquire() {{
    attempts=$((attempts + 1))
    printf '%s\\n' "$attempts" >> "{calls}"
    if (( attempts == 1 )); then
        ACME_LAST_ERROR="{outcome}"
        return 1
    fi
    return 0
}}
rollback() {{ printf 'rollback\\n' >> "{rollbacks}"; }}
read_email() {{ printf 'prompt\\n' >> "{prompts}"; printf 'new@example.com'; }}
email="old@example.com"
if acme_acquire_with_contact_correction acquire email {interactive} rollback read_email "[message:contact]"; then
    printf 'RESULT=ok\\n'
else
    printf 'RESULT=fail\\n'
fi
printf 'EMAIL=%s\\n' "$email"
printf 'ATTEMPTS=%s\\n' "$attempts"
'''
            result = bash(script)
            facts = dict(
                line.split("=", 1) for line in result.stdout.splitlines() if "=" in line
            )
            facts["calls"] = calls.read_text().split() if calls.exists() else []
            facts["rollbacks"] = rollbacks.read_text().split() if rollbacks.exists() else []
            facts["prompts"] = prompts.read_text().split() if prompts.exists() else []
        return result, facts

    def test_a_rejected_contact_is_replaced_and_the_order_retried(self):
        result, facts = self.run_retry("invalid_contact")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(facts.get("RESULT"), "ok")
        self.assertEqual(facts.get("EMAIL"), "new@example.com")
        self.assertEqual(facts.get("ATTEMPTS"), "2")
        self.assertEqual(facts["calls"], ["1", "2"])
        self.assertEqual(facts["rollbacks"], ["rollback"])
        self.assertEqual(facts["prompts"], ["prompt"])
        self.assertIn("[message:contact]", result.stderr)

    def test_a_non_contact_failure_is_not_blamed_on_the_contact(self):
        result, facts = self.run_retry("rate_limit")
        self.assertEqual(facts.get("RESULT"), "fail")
        self.assertEqual(facts.get("EMAIL"), "old@example.com")
        self.assertEqual(facts.get("ATTEMPTS"), "1")
        self.assertEqual(facts["prompts"], [], "a non-contact failure must not prompt")
        self.assertEqual(facts["rollbacks"], ["rollback"])
        self.assertIn("rate-limited", result.stderr)
        self.assertNotIn("not the Panel login", result.stderr)

    def test_a_non_interactive_run_refuses_without_prompting(self):
        result, facts = self.run_retry("invalid_contact", interactive=0)
        self.assertEqual(facts.get("RESULT"), "fail")
        self.assertEqual(facts.get("ATTEMPTS"), "1")
        self.assertEqual(facts["prompts"], [], "a positional install must not prompt")
        self.assertIn("not the Panel login", result.stderr)

    def test_a_second_rejection_is_not_retried_again(self):
        with tempfile.TemporaryDirectory() as directory:
            tmp = Path(directory)
            prompts = tmp / "prompts"
            script = f'''set -Eeuo pipefail
source "{ACME_SH}"
t() {{ :; }}
ACME_LAST_ERROR=""
attempts=0
acquire() {{
    attempts=$((attempts + 1))
    ACME_LAST_ERROR="invalid_contact"
    return 1
}}
read_email() {{ printf 'prompt\\n' >> "{prompts}"; printf 'new@example.com'; }}
email="old@example.com"
if acme_acquire_with_contact_correction acquire email 1 true read_email "[message:contact]"; then
    printf 'RESULT=ok\\n'
else
    printf 'RESULT=fail\\n'
fi
printf 'ATTEMPTS=%s\\n' "$attempts"
printf 'EMAIL=%s\\n' "$email"
'''
            result = bash(script)
            prompt_calls = prompts.read_text().split() if prompts.exists() else []
        self.assertIn("RESULT=fail", result.stdout)
        self.assertIn("ATTEMPTS=2", result.stdout)
        self.assertIn("EMAIL=new@example.com", result.stdout)
        self.assertEqual(prompt_calls, ["prompt"], "a second rejection must not prompt again")


if __name__ == "__main__":
    unittest.main()
