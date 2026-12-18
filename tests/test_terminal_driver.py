#!/usr/bin/env python3
"""Suite nonroot: the terminal driver is exercised through a real PTY child."""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from tools.podman_e2e import terminal_driver as terminal  # noqa: E402


class TestTerminalDriver(unittest.TestCase):
    """Every child below is a real process reading and writing a real PTY."""

    def test_a_declared_dialog_is_answered_and_the_secret_stays_private(self):
        script = (
            'read -r -p "Login: " user; '
            'printf "user=%s\\n" "$user"; '
            'read -r -s -p "Password: " password; '
            'printf "len=%s\\n" "${#password}"; '
            'printf "echoed=%s\\n" "$password"'
        )
        result = terminal.run_dialog(
            ["bash", "-c", script],
            [
                terminal.Prompt("login", r"Login:\s*", "alice"),
                terminal.Prompt("password", r"Password:\s*", "s3cr3t-value", secret=True),
            ],
        )
        exported = terminal.exported_json(result)
        self.assertEqual(result.exit_code, 0)
        self.assertEqual([step.name for step in result.steps], ["login", "password"])
        self.assertTrue(all(step.answered for step in result.steps))
        self.assertIn("user=alice", result.transcript)
        self.assertIn("len=12", result.transcript)
        self.assertNotIn("s3cr3t-value", exported)
        self.assertNotIn("s3cr3t-value", result.transcript)
        self.assertIn(terminal.REDACTED, result.transcript)
        parsed = json.loads(exported)
        self.assertEqual(parsed["schema"], terminal.SCHEMA)

    def test_eof_before_the_expected_prompt_is_refused(self):
        with self.assertRaises(terminal.TerminalEOFError) as caught:
            terminal.run_dialog(
                ["bash", "-c", 'printf "bye\\n"; exit 7'],
                [terminal.Prompt("login", r"Login:\s*", "alice")],
            )
        self.assertIn("EOF before prompt 'login'", str(caught.exception))
        self.assertIn("exit=7", str(caught.exception))

    def test_an_unexpected_question_is_refused(self):
        with self.assertRaises(terminal.TerminalUnexpectedPromptError) as caught:
            terminal.run_dialog(
                ["bash", "-c", 'read -r -p "Deployment scheme? " answer'],
                [terminal.Prompt("domain", r"Panel domain:\s*", "vpn.example.com")],
            )
        self.assertIn("unexpected prompt", str(caught.exception))
        self.assertIn("Deployment scheme?", str(caught.exception))

    def test_a_prompt_timeout_is_refused(self):
        with self.assertRaises(terminal.TerminalTimeoutError) as caught:
            terminal.run_dialog(
                ["bash", "-c", "sleep 5"],
                [terminal.Prompt("login", r"Login:\s*", "alice", timeout_seconds=0.3)],
            )
        self.assertIn("did not appear within 0.3s", str(caught.exception))

    def test_an_interruption_stops_the_real_process_group(self):
        driver = terminal.TerminalDriver(["bash", "-c", 'printf "Wait: "; sleep 60'])
        self.addCleanup(driver.close)
        driver.expect(r"Wait:\s*", name="wait")
        exit_code = driver.interrupt(grace_seconds=2)
        self.assertTrue(driver.interrupted)
        self.assertNotEqual(exit_code, 0)
        self.assertIn("Wait:", driver.transcript())

    def test_interruption_after_a_prompt_is_recorded_in_the_result(self):
        result = terminal.run_dialog(
            ["bash", "-c", 'read -r -p "Continue? [y/N]: " answer; sleep 60'],
            [terminal.Prompt("continue", r"Continue\? \[y/N\]:\s*", "n", timeout_seconds=5)],
            interrupt_after_steps=1,
            require_success=False,
        )
        self.assertTrue(result.interrupted)
        self.assertNotEqual(result.exit_code, 0)
        self.assertEqual(result.steps[0].name, "continue")
        self.assertTrue(json.loads(terminal.exported_json(result))["interrupted"])

    def test_the_environment_is_passed_without_exposing_it_in_the_result(self):
        result = terminal.run_dialog(
            ["bash", "-c", 'printf "env=%s\\n" "${GOWAVE_TERMINAL_TEST:-missing}"'],
            [],
            env={"PATH": "/usr/bin:/bin", "GOWAVE_TERMINAL_TEST": "private-marker"},
        )
        self.assertEqual(result.exit_code, 0)
        self.assertIn("env=private-marker", result.transcript)

    def test_the_driver_runs_from_an_isolated_harness_copy(self):
        from tools.podman_e2e import runtime_distribution

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            harness = root / "harness"
            runtime_distribution.prepare_support(REPO_ROOT, harness)
            driver = harness / "tools" / "podman_e2e" / "terminal_driver.py"
            self.assertTrue(driver.is_file())
            environment = {
                "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
                "PYTHONPATH": "",
                "PYTHONNOUSERSITE": "1",
                "HOME": str(root),
            }
            result = subprocess.run(
                [sys.executable, "-I", str(driver), "--self-check"],
                cwd=root,
                env=environment,
                capture_output=True,
                text=True,
                timeout=30,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            payload = json.loads(result.stdout)
            self.assertEqual(payload["self_check"], "PASS")
            self.assertTrue(payload["secret_redacted"])
            self.assertNotIn("terminal-self-check-secret", result.stdout)

    def test_a_missing_support_file_stops_the_harness_preparation(self):
        from tools.podman_e2e import runtime_distribution

        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            source = root / "source"
            harness = root / "harness"
            for name in runtime_distribution.SUPPORT_FILES:
                if name == "tools/podman_e2e/terminal_driver.py":
                    continue
                target = source / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes((REPO_ROOT / name).read_bytes())
            with self.assertRaisesRegex(
                ValueError, "missing or unsafe harness support file: tools/podman_e2e/terminal_driver.py"
            ):
                runtime_distribution.prepare_support(source, harness)


if __name__ == "__main__":
    unittest.main()
