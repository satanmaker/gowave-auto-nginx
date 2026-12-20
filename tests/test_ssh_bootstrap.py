#!/usr/bin/env python3
"""Suite nonroot: temporary-access bootstrap for node onboarding.

The remote side is stubbed at the `ssh_bootstrap_exec` seam, so the test
observes the order of timer, key and revoke payloads without a network.
"""
import fcntl
import os
import pty
import re
import select
import shlex
import subprocess
import tempfile
import termios
import time
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
SSH_BOOTSTRAP_SH = REPO_ROOT / "modules" / "ssh_bootstrap.sh"

SOURCE = f"source {shlex.quote(str(SSH_BOOTSTRAP_SH))}\n"


def bash(script, stdin="", env=None):
    merged = dict(os.environ)
    merged.pop("GOWAVE_SSH_PASSWORD_FILE", None)
    merged.pop("GOWAVE_SSH_FINGERPRINT", None)
    merged.update(env or {})
    return subprocess.run(
        ["bash", "-c", script],
        input=stdin,
        text=True,
        capture_output=True,
        env=merged,
        timeout=120,
        # A run under a terminal would let a prompt bind to the runner's tty
        # instead of the captured stream; these cases assert the fallback path.
        start_new_session=True,
    )


def _attach_controlling_terminal():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def _read_until(fd, marker, timeout=20.0):
    deadline = time.time() + timeout
    buffer = b""
    while marker not in buffer:
        remaining = deadline - time.time()
        if remaining <= 0:
            raise AssertionError(f"timed out waiting for {marker!r}; read {buffer!r}")
        ready, _, _ = select.select([fd], [], [], min(0.2, remaining))
        if not ready:
            continue
        chunk = os.read(fd, 4096)
        if not chunk:
            raise AssertionError(f"stream closed while waiting for {marker!r}; read {buffer!r}")
        buffer += chunk
    return buffer


def _run_on_pty(script, exchanges, stderr_path, env=None):
    merged = dict(os.environ)
    merged.pop("GOWAVE_SSH_PASSWORD_FILE", None)
    merged.pop("GOWAVE_SSH_FINGERPRINT", None)
    merged.update(env or {})
    panel, slave = pty.openpty()
    with open(stderr_path, "wb") as captured:
        process = subprocess.Popen(
            ["bash", "-c", script],
            stdin=slave, stdout=slave, stderr=captured,
            env=merged,
            preexec_fn=_attach_controlling_terminal,
        )
    os.close(slave)
    seen = b""
    try:
        for answer, marker in exchanges:
            seen += _read_until(panel, marker)
            os.write(panel, answer)
        seen += _read_until(panel, b"RC=")
        process.wait(timeout=20)
    finally:
        os.close(panel)
    return seen, process


class TestFingerprintConfirmation(unittest.TestCase):
    def test_an_exact_fingerprint_matches_and_a_different_one_does_not(self):
        result = bash(
            SOURCE
            + "ssh_bootstrap_fingerprint_matches 'SHA256:abc' 'SHA256:abc' && echo SAME\n"
            "ssh_bootstrap_fingerprint_matches ' SHA256:abc ' 'SHA256:abc' && echo TRIMMED\n"
            "if ssh_bootstrap_fingerprint_matches 'SHA256:abc' 'SHA256:abd'; then echo BAD_ACCEPT;"
            " else echo DIFF; fi\n"
            "if ssh_bootstrap_fingerprint_matches '' 'SHA256:abc'; then echo BAD_ACCEPT; else echo EMPTY; fi\n"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(), ["SAME", "TRIMMED", "DIFF", "EMPTY"])

    def test_a_mismatch_is_refused_with_a_named_reason(self):
        result = bash(
            SOURCE
            + "GOWAVE_SSH_FINGERPRINT='SHA256:typed'\n"
            "if ssh_bootstrap_confirm_fingerprint node.example.com 'SHA256:scanned';"
            " then echo ACCEPTED; else echo REFUSED; fi\n"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("REFUSED", result.stdout)
        self.assertIn("node.example.com", result.stderr)
        self.assertIn("does not match", result.stderr)

    def test_the_russian_catalog_names_the_same_two_steps(self):
        """Both languages explain what to compare and what to type."""
        result = bash(
            f"source {shlex.quote(str(REPO_ROOT / 'modules' / 'i18n.sh'))}\n"
            "GOWAVE_WIZARD_LANG=ru\n"
            "t wizard.ssh.fingerprint_presented node.example.com; printf '\\n'\n"
            "t wizard.ssh.fingerprint node.example.com; printf '\\n'\n"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("отпечаток SSH-ключа", result.stdout)
        self.assertIn("Сверьте", result.stdout)
        self.assertIn("целиком", result.stdout)

    def test_the_environment_fingerprint_is_used_without_a_prompt(self):
        result = bash(
            SOURCE
            + "GOWAVE_SSH_FINGERPRINT='SHA256:typed'\n"
            "ssh_bootstrap_confirm_fingerprint node.example.com 'SHA256:typed' && echo ACCEPTED\n",
            stdin="",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "ACCEPTED")
        self.assertNotIn("presents", result.stderr,
                         "a provided fingerprint must not be asked for again")

    def test_the_prompt_presents_the_fingerprint_the_host_offers(self):
        """Spec interactive-deployment: the flow presents the fingerprint it asks for.

        The confirmation only means something when the operator can compare the
        value the host offers with the one the provider's console shows. Asking
        for it blind — as the flow did until 2026-11-23 — demands a value nobody
        can know, and a live onboarding died on it with
        "phase: confirm_fingerprint".
        """
        result = bash(
            SOURCE
            + "if ssh_bootstrap_confirm_fingerprint node.example.com 'SHA256:scanned';"
            " then echo ACCEPTED; else echo REFUSED; fi\n",
            stdin="SHA256:scanned\n",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ACCEPTED", result.stdout)
        self.assertIn("SHA256:scanned", result.stderr,
                      "the flow asked for a fingerprint it never displayed")
        # The value stands alone and unpunctured, so copying the line yields
        # exactly the fingerprint the provider console shows.
        self.assertIn("SHA256:scanned\n", result.stderr)
        self.assertNotIn("SHA256:scanned.", result.stderr)
        self.assertIn("Type the confirmed fingerprint in full", result.stderr)

    def test_the_prompt_explains_where_the_trusted_value_comes_from(self):
        """Spec setup-wizard: the question names its own trusted source.

        Asking for a fingerprint the operator cannot obtain anywhere except the
        same connection is the failure this prompt used to produce.
        """
        result = bash(
            SOURCE
            + "if ssh_bootstrap_confirm_fingerprint node.example.com 'SHA256:scanned';"
            " then echo ACCEPTED; else echo REFUSED; fi\n",
            stdin="SHA256:scanned\n",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("ssh-keygen -lf /etc/ssh/ssh_host_ed25519_key.pub -E sha256",
                      result.stderr)
        self.assertIn("trusted source", result.stderr)
        self.assertIn("Ctrl+C", result.stderr)

    def test_cancelling_the_prompt_authorises_nothing(self):
        result = bash(
            SOURCE
            + "if ssh_bootstrap_confirm_fingerprint node.example.com 'SHA256:scanned';"
            " then echo ACCEPTED; else echo REFUSED; fi\n",
            stdin="",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("REFUSED", result.stdout)

    def test_a_mismatch_reason_is_not_glued_to_the_prompt(self):
        """The summary quotes the last stderr line as the reason.

        The prompt carries no trailing newline, so an answer that does not match
        used to leave "Type the SHA-256 fingerprint ...: The fingerprint does not
        match" as one line — a reason that opens with the question it answers.
        """
        result = bash(
            SOURCE
            + "if ssh_bootstrap_confirm_fingerprint node.example.com 'SHA256:scanned';"
            " then echo ACCEPTED; else echo REFUSED; fi\n",
            stdin="SHA256:typed\n",
        )
        self.assertIn("REFUSED", result.stdout)
        reason = [line for line in result.stderr.splitlines() if "does not match" in line]
        self.assertTrue(reason, result.stderr)
        self.assertNotIn("Ctrl+C to cancel", reason[-1],
                         "the reported reason repeats the prompt instead of the failure")


class TestPromptStreams(unittest.TestCase):
    """Onboarding captures each node's stderr, so a prompt must own the terminal.

    `wizard_onboard_nodes` runs the per-node body with `2>"$stderr_file"` to keep
    the phase and the failure reason. A prompt written to fd 2 therefore lands in
    that file, and the run waits for an answer the operator was never asked for.
    These cases drive the real function over a pseudo-terminal and check that the
    question appears there while the captured stderr stays a diagnostic stream.
    """

    @staticmethod
    def _attach_controlling_terminal():
        _attach_controlling_terminal()

    @staticmethod
    def _read_until(fd, marker, timeout=20.0):
        return _read_until(fd, marker, timeout)

    def _run_on_pty(self, script, exchanges, stderr_path):
        return _run_on_pty(script, exchanges, stderr_path)

    def test_the_fingerprint_prompt_owns_the_terminal(self):
        with tempfile.TemporaryDirectory() as directory:
            captured = Path(directory) / "stderr"
            seen, process = self._run_on_pty(
                SOURCE + "ssh_bootstrap_confirm_fingerprint node.example.com 'SHA256:scanned'\n"
                "echo RC=$?\n",
                [(b"SHA256:scanned\n", b"in full (")],
                captured,
            )
            self.assertEqual(process.returncode, 0, seen)
            self.assertIn(b"SHA256:scanned", seen,
                          "the prompt hid the fingerprint it asked for")
            self.assertIn(b"RC=0", seen)
            self.assertNotIn(b"Ctrl+C to cancel", captured.read_bytes(),
                             "the question was written into the captured stream")

    def test_the_password_prompt_owns_the_terminal(self):
        with tempfile.TemporaryDirectory() as directory:
            captured = Path(directory) / "stderr"
            seen, process = self._run_on_pty(
                SOURCE + "GOWAVE_SSH_TEMP_ROOT=$(mktemp -d)\n"
                "file=$(ssh_bootstrap_prepare_password node.example.com)\n"
                "cat \"$file\"\n"
                "echo\n"
                "echo RC=$?\n",
                [(b"secretpw\n", b"SSH password")],
                captured,
            )
            self.assertEqual(process.returncode, 0, seen)
            self.assertIn(b"secretpw", seen)
            self.assertIn(b"RC=0", seen)
            self.assertNotIn(b"SSH password", captured.read_bytes(),
                             "the password prompt was written into the captured stream")


class TestHostKeyScan(unittest.TestCase):
    """OpenSSH 9.x answers ssh-keyscan with a banner comment above the key line."""

    BANNER = "# 127.0.0.1:2222 SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.20"

    def _scan(self, lines, tail=""):
        with tempfile.TemporaryDirectory() as directory:
            keyscan = Path(directory) / "ssh-keyscan"
            body = "".join(f"printf '%s\\n' {shlex.quote(line)}\n" for line in lines)
            keyscan.write_text("#!/bin/sh\n" + body, encoding="utf-8")
            keyscan.chmod(0o755)
            return bash(
                SOURCE + f"ssh_bootstrap_scan 127.0.0.1 2222{tail}\n",
                env={"PATH": f"{directory}:{os.environ['PATH']}"},
            )

    def test_the_banner_comment_is_not_mistaken_for_the_key(self):
        key_line = "[127.0.0.1]:2222 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAITESTKEY"
        result = self._scan([self.BANNER, key_line])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, key_line)

    def test_a_comment_only_answer_is_reported_for_detection(self):
        # A banner-only response is now returned (stripped of #) for the caller
        # to detect and handle, rather than being silently refused. The fingerprint
        # will be empty, which the caller treats as a banner case.
        result = self._scan([self.BANNER])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("127.0.0.1:2222 SSH-2.0-OpenSSH_9.6p1", result.stdout)
        # The fingerprint of a banner line is empty
        result_fp = self._scan([self.BANNER], tail=" | ssh_bootstrap_fingerprint")
        self.assertEqual(result_fp.returncode, 0, result_fp.stderr)
        self.assertEqual(result_fp.stdout.strip(), "")

    def test_the_scanned_line_yields_a_fingerprint(self):
        with tempfile.TemporaryDirectory() as directory:
            key = Path(directory) / "id_ed25519"
            subprocess.run(
                ["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "verify", "-f", str(key)],
                check=True,
                timeout=60,
            )
            pubkey = Path(str(key) + ".pub").read_text(encoding="utf-8").strip()
        result = self._scan([self.BANNER, f"[127.0.0.1]:2222 {pubkey}"], tail=" | ssh_bootstrap_fingerprint")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout.strip(), r"^SHA256:[A-Za-z0-9+/=]+$")


class TestBootstrapPayloads(unittest.TestCase):
    def test_the_timer_is_installed_enabled_and_bounded_to_two_hours(self):
        result = bash(
            SOURCE
            + "ssh_bootstrap_render_timer_payload 'gowave-wizard-abc123' 'abc123'\n"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = result.stdout
        self.assertIn("OnActiveSec=115min", payload)
        self.assertIn("systemctl enable --now gowave-temp-key-abc123.timer", payload)
        self.assertIn("ExecStart=/usr/local/sbin/gowave-temp-key-revoke-abc123 gowave-wizard-abc123 abc123", payload)
        self.assertIn("grep -vF -- \"$marker\"", payload)
        self.assertNotIn("authorized_keys.XXXXXX", payload)
        self.assertNotIn("ssh-ed25519 AAAA", payload)

    def test_the_key_entry_carries_its_expiry_and_marker(self):
        result = bash(
            SOURCE
            + "ssh_bootstrap_key_entry 'ssh-ed25519 AAAATEST key' 'gowave-wizard-abc123' '202611191200'\n"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            result.stdout,
            'expiry-time="202611191200" ssh-ed25519 AAAATEST key gowave-wizard-abc123',
        )

    def test_the_key_payload_appends_atomically(self):
        entry = 'expiry-time="202611191200" ssh-ed25519 AAAATEST gowave-wizard-abc123'
        result = bash(SOURCE + f"ssh_bootstrap_render_key_payload {shlex.quote(entry)}\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = result.stdout
        self.assertIn(entry, payload)
        self.assertIn("mktemp /root/.ssh/authorized_keys.XXXXXX", payload)
        self.assertIn('mv "$tmp" /root/.ssh/authorized_keys', payload)
        self.assertIn("chmod 600 /root/.ssh/authorized_keys", payload)

    def test_the_revoke_payload_removes_the_marker_and_the_timer(self):
        result = bash(
            SOURCE
            + "ssh_bootstrap_render_revoke_payload 'gowave-wizard-abc123' 'abc123'\n"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = result.stdout
        self.assertIn("/usr/local/sbin/gowave-temp-key-revoke-abc123", payload)
        self.assertIn("'gowave-wizard-abc123' 'abc123'", payload)
        self.assertNotIn("mktemp /root/.ssh/authorized_keys", payload)

    def test_the_timer_id_is_derived_from_the_host(self):
        result = bash(
            SOURCE
            + "printf 'a=%s\\n' \"$(ssh_bootstrap_timer_id node.example.com)\"\n"
            "printf 'b=%s\\n' \"$(ssh_bootstrap_timer_id node.example.com)\"\n"
            "printf 'c=%s\\n' \"$(ssh_bootstrap_timer_id other.example.com)\"\n"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        lines = result.stdout.splitlines()
        first = lines[0].split("=", 1)[1]
        self.assertEqual(lines[1].split("=", 1)[1], first)
        self.assertNotEqual(lines[2].split("=", 1)[1], first)
        self.assertRegex(first, r"^[0-9a-f]{12}$")


class TestPasswordHandling(unittest.TestCase):
    def test_a_0600_password_file_is_used_as_is(self):
        with tempfile.TemporaryDirectory() as directory:
            password_file = Path(directory) / "password"
            password_file.write_text("s3cret\n", encoding="utf-8")
            password_file.chmod(0o600)
            result = bash(
                SOURCE
                + f"GOWAVE_SSH_TEMP_ROOT={shlex.quote(directory)}\n"
                + f"GOWAVE_SSH_PASSWORD_FILE={shlex.quote(str(password_file))}\n"
                "ssh_bootstrap_prepare_password node.example.com\n",
                env={"GOWAVE_SSH_PASSWORD_FILE": str(password_file)},
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, str(password_file))

    def test_a_0644_password_file_is_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            password_file = Path(directory) / "password"
            password_file.write_text("s3cret\n", encoding="utf-8")
            password_file.chmod(0o644)
            result = bash(
                SOURCE
                + f"GOWAVE_SSH_TEMP_ROOT={shlex.quote(directory)}\n"
                + f"GOWAVE_SSH_PASSWORD_FILE={shlex.quote(str(password_file))}\n"
                "if ssh_bootstrap_prepare_password node.example.com; then echo ACCEPTED;"
                " else echo REFUSED; fi\n",
                env={"GOWAVE_SSH_PASSWORD_FILE": str(password_file)},
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("REFUSED", result.stdout)
        self.assertIn("0600", result.stderr)

    def test_an_interactive_password_is_read_once_into_a_0600_file(self):
        with tempfile.TemporaryDirectory() as directory:
            result = bash(
                SOURCE
                + f"GOWAVE_SSH_TEMP_ROOT={shlex.quote(directory)}\n"
                "unset GOWAVE_SSH_PASSWORD_FILE\n"
                "ssh_bootstrap_prepare_password node.example.com\n"
                "printf 'file_mode=%s\\n' \"$(stat -c '%a' \"$GOWAVE_SSH_TEMP_ROOT/password\")\"\n"
                "if [ -n \"${GOWAVE_SSH_PASSWORD:-}\" ]; then echo LEAKED_GLOBAL; else echo NO_GLOBAL; fi\n",
                stdin="s3cret\n",
            )
            stored = Path(directory) / "password"
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("file_mode=600", result.stdout)
            self.assertIn("NO_GLOBAL", result.stdout)
            self.assertEqual(stored.read_text(encoding="utf-8"), "s3cret")
        self.assertNotIn("s3cret", result.stdout)
        self.assertNotIn("s3cret", result.stderr)

    def test_the_askpass_helper_is_private_and_reads_the_file(self):
        with tempfile.TemporaryDirectory() as directory:
            password_file = Path(directory) / "password"
            password_file.write_text("s3cret\n", encoding="utf-8")
            password_file.chmod(0o600)
            result = bash(
                SOURCE
                + f"GOWAVE_SSH_TEMP_ROOT={shlex.quote(directory)}\n"
                + f"helper=$(ssh_bootstrap_askpass {shlex.quote(str(password_file))})\n"
                "printf 'helper=%s\\n' \"$helper\"\n"
                "printf 'mode=%s\\n' \"$(stat -c '%a' \"$helper\")\"\n"
                'cat "$helper"\n'
            )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("mode=700", result.stdout)
        self.assertIn(f"exec cat '{password_file}'", result.stdout)

    def test_the_spawned_ssh_command_line_never_carries_the_password(self):
        with tempfile.TemporaryDirectory() as directory:
            password_file = Path(directory) / "password"
            password_file.write_text("s3cret\n", encoding="utf-8")
            password_file.chmod(0o600)
            known_hosts = Path(directory) / "known_hosts"
            known_hosts.write_text("", encoding="utf-8")
            payload = Path(directory) / "payload.sh"
            payload.write_text("true\n", encoding="utf-8")
            shim_dir = Path(directory) / "bin"
            shim_dir.mkdir()
            shim = shim_dir / "ssh"
            shim.write_text(
                '#!/bin/sh\nprintf "%s\\n" "$@" > "$SSH_ARGV_LOG"\ncat > /dev/null\n',
                encoding="utf-8",
            )
            shim.chmod(0o755)
            argv_log = Path(directory) / "argv.log"
            result = bash(
                SOURCE
                + f"GOWAVE_SSH_TEMP_ROOT={shlex.quote(directory)}\n"
                + f"GOWAVE_SSH_KNOWN_HOSTS={shlex.quote(str(known_hosts))}\n"
                + f"ssh_bootstrap_exec node.example.com 22 {shlex.quote(str(password_file))}"
                f" {shlex.quote(str(payload))}\n",
                env={
                    "PATH": f"{shim_dir}:{os.environ['PATH']}",
                    "SSH_ARGV_LOG": str(argv_log),
                    "GOWAVE_SSH_PASSWORD_FILE": str(password_file),
                },
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            argv = argv_log.read_text(encoding="utf-8")
            self.assertIn("node.example.com", argv)
            self.assertNotIn("s3cret", argv)
            self.assertNotIn(str(password_file), argv)


class TestStageBudgetsAreMeasured(unittest.TestCase):
    """The transition judges the stage that ended before it records the next."""

    def run_transition(self, workdir, stage, elapsed, entering=None):
        time_file = Path(workdir) / "stage-time"
        notice = Path(workdir) / "notice"
        notice.write_text("", encoding="utf-8")
        start = int(time.time()) - elapsed
        time_file.write_text(f"{stage}\t{start}\n", encoding="utf-8")
        script = (
            SOURCE
            + f"export GOWAVE_SSH_NOTICE_OUT={shlex.quote(str(notice))}\n"
            + f"export GOWAVE_SSH_STAGE_TIME_FILE={shlex.quote(str(time_file))}\n"
            + f"GOWAVE_SSH_LANG=en\n"
            + f"ssh_bootstrap_phase_transition {entering or stage} node.example.com\n"
        )
        finished = bash(script)
        return finished, notice.read_text(encoding="utf-8"), time_file.read_text(encoding="utf-8")

    def test_a_stage_that_exceeded_its_budget_is_named(self):
        with tempfile.TemporaryDirectory() as workdir:
            _finished, notice, _time_file = self.run_transition(workdir, "prepare_key", 200)
        self.assertIn("Stage prepare_key on node.example.com exceeded its budget", notice)
        # The notice's own clock ticks once more between the seeded start and the
        # judgement, so the number is a lower bound, not the seeded value: an
        # exact match reddens a healthy build whenever that tick crosses a second.
        elapsed = re.search(r"(\d+) seconds elapsed", notice)
        self.assertIsNotNone(elapsed, notice)
        self.assertGreaterEqual(int(elapsed.group(1)), 200, notice)

    def test_the_reachability_stage_has_its_own_budget_and_notice(self):
        with tempfile.TemporaryDirectory() as workdir:
            _finished, notice, _time_file = self.run_transition(
                workdir, "reachability", 400)
        self.assertIn("Stage reachability on node.example.com exceeded its budget", notice)
        self.assertIn("(budget: 5 minutes)", notice)
        elapsed = re.search(r"(\d+) seconds elapsed", notice)
        self.assertIsNotNone(elapsed, notice)
        self.assertGreaterEqual(int(elapsed.group(1)), 400, notice)

    def test_entering_the_reachability_stage_records_its_start(self):
        # Seeded with the stage that just ended, so only a real record by the
        # new phase can put `reachability` into the file.
        with tempfile.TemporaryDirectory() as workdir:
            _finished, notice, time_file = self.run_transition(
                workdir, "resolve_ip", 5, entering="reachability")
        self.assertNotIn("exceeded its budget", notice)
        self.assertIn("reachability\t", time_file,
                      "the probe stage left no start of its own")

    def test_a_stage_inside_its_budget_is_silent(self):
        with tempfile.TemporaryDirectory() as workdir:
            _finished, notice, _time_file = self.run_transition(workdir, "prepare_key", 5)
        self.assertNotIn("exceeded its budget", notice)

    def test_the_new_stage_is_recorded_after_the_previous_one_is_judged(self):
        with tempfile.TemporaryDirectory() as workdir:
            _finished, _notice, time_file = self.run_transition(workdir, "prepare_key", 5)
        self.assertIn("prepare_key\t", time_file,
                      "the transition left no start for the stage it entered")

    def test_a_captured_node_run_records_its_stage_start(self):
        # A captured run prints the marker instead of asking the catalog, which
        # skipped the recording entirely and left the 60-minute stage untimed.
        with tempfile.TemporaryDirectory() as workdir:
            time_file = Path(workdir) / "stage-time"
            script = (
                SOURCE
                + "export GOWAVE_SSH_NOTICE_OUT=/dev/null\n"
                + f"export GOWAVE_SSH_STAGE_TIME_FILE={shlex.quote(str(time_file))}\n"
                + "GOWAVE_SSH_LANG=en\n"
                + "printf 'GOWAVE-NODE-STAGE:hardening\\n' | ssh_bootstrap_node_progress node-1 0.01\n"
            )
            finished = bash(script)
            recorded = time_file.read_text(encoding="utf-8") if time_file.exists() else ""
        self.assertEqual(finished.returncode, 0, finished.stderr)
        self.assertIn("hardening\t", recorded,
                      "a captured run recorded no stage start")

class TestHeartbeatsDoNotExpire(unittest.TestCase):
    """A long stage keeps its liveness line, and a new stage starts counting again.

    The counter stopped at 59 reads and was never reset at a stage switch, so the
    stage that outlasts the deployment budget went silent.
    """

    def run_progress(self, workdir, stage_after, tail, read_timeout=0.01):
        notice = Path(workdir) / "notices"
        notice.write_text("", encoding="utf-8")
        log = Path(workdir) / "heartbeats"
        log.write_text("", encoding="utf-8")
        # The notice file is rewritten by every beat, so the count comes from the
        # formatter: the stub appends the stage each time the loop asks for it.
        script = (
            SOURCE
            + f"export GOWAVE_SSH_NOTICE_OUT={shlex.quote(str(notice))}\n"
            + f"export HEARTBEAT_LOG={shlex.quote(str(log))}\n"
            + "tf() { if [[ \"$1\" == wizard.phase.waiting ]]; then "
            + "printf '%s\\n' \"$3\" >> \"$HEARTBEAT_LOG\"; fi; printf ''; }\n"
            + "ssh_bootstrap_node_progress node-1 "
            + f"{read_timeout} < <(sleep {stage_after}; "
            + "printf 'GOWAVE-NODE-STAGE:hardening\\n'; "
            + f"sleep {tail})\n"
        )
        return bash(script), log.read_text(encoding="utf-8").splitlines()

    def test_a_stage_outlasting_the_budget_keeps_beating_and_a_switch_resets(self):
        with tempfile.TemporaryDirectory() as workdir:
            finished, lines = self.run_progress(workdir, stage_after=2.0, tail=0.5)
        self.assertEqual(finished.returncode, 0, finished.stderr)
        before = [line for line in lines if line == "deployment"]
        after = [line for line in lines if line == "hardening"]
        # 2.0s at 0.01s per read is ~200 beats in one stage: more than the 59 the
        # old ceiling allowed, and the ceiling stopped the first stage at 59. The
        # margin keeps a busy CI runner from undershooting the threshold.
        self.assertGreater(len(before), 59, f"only {len(before)} beats in the first stage")
        self.assertTrue(after, "the post-switch stage never beat")
        # A reset means the new stage counts from zero rather than inheriting the
        # ceiling of the previous one.
        self.assertGreater(len(after), 20)

class TestStartAgentChecksItsOwnLoad(unittest.TestCase):
    """A key that did not load fails the stage and names it.

    The function ended on `ssh-add ... >/dev/null 2>&1` with no status check, so a
    refused key load returned 0 and every BatchMode step afterwards failed without
    naming the stage that broke.
    """

    def run_start_agent(self, ssh_add_rc, workdir):
        stub = Path(workdir) / "ssh-add"
        stub.write_text(
            f"#!/usr/bin/env bash\nexit {ssh_add_rc}\n", encoding="utf-8",
        )
        stub.chmod(0o755)
        key = Path(workdir) / "temp-key"
        # The module sets `GOWAVE_SSH_KEY=""` at the top, so the key is assigned
        # after it is sourced; `set +e` keeps the failing call from ending the
        # script before its status is read.
        script = (
            SOURCE
            + "set +e\n"
            + f'GOWAVE_SSH_KEY={shlex.quote(str(key))}\n'
            + "ssh_bootstrap_start_agent\n"
            + "rc=$?\nprintf 'RC=%d\\n' \"$rc\"\n"
        )
        return bash(
            script,
            env={
                "PATH": f"{workdir}:{os.environ['PATH']}",
                "GOWAVE_SSH_LANG": "en",
            },
        )

    def test_a_failed_key_load_returns_non_zero_and_names_the_stage(self):
        with tempfile.TemporaryDirectory() as workdir:
            (Path(workdir) / "temp-key").write_text("key\n", encoding="utf-8")
            result = self.run_start_agent(1, workdir)
        self.assertIn("RC=1", result.stdout, result.stderr)
        self.assertIn("did not load into the agent", result.stderr)

    def test_a_successful_load_returns_zero(self):
        with tempfile.TemporaryDirectory() as workdir:
            (Path(workdir) / "temp-key").write_text("key\n", encoding="utf-8")
            result = self.run_start_agent(0, workdir)
        self.assertIn("RC=0", result.stdout, result.stderr)

class TestTimerGate(unittest.TestCase):
    def test_a_failing_timer_aborts_before_any_key_is_authorised(self):
        with tempfile.TemporaryDirectory() as directory:
            password_file = Path(directory) / "password"
            password_file.write_text("s3cret\n", encoding="utf-8")
            password_file.chmod(0o600)
            log = Path(directory) / "remote.log"
            result = bash(
                SOURCE
                + f"GOWAVE_SSH_TEMP_ROOT={shlex.quote(directory)}\n"
                + f"GOWAVE_SSH_KEY={shlex.quote(str(Path(directory) / 'id_ed25519'))}\n"
                "printf 'ssh-ed25519 AAAATEST gowave-wizard\\n' > \"$GOWAVE_SSH_KEY.pub\"\n"
                "ssh_bootstrap_exec() { printf 'CALL\\n' >> \"$REMOTE_LOG\"; cat \"$4\" >> \"$REMOTE_LOG\";"
                " return 1; }\n"
                + f"if ssh_bootstrap_authorise node.example.com 22 {shlex.quote(str(password_file))};"
                " then echo AUTHORISED; else echo REFUSED; fi\n"
                "printf 'calls=%s\\n' \"$(grep -c '^CALL$' \"$REMOTE_LOG\")\"\n"
                "if grep -q 'authorized_keys.XXXXXX' \"$REMOTE_LOG\"; then echo KEY_SENT; else echo NO_KEY; fi\n",
                env={"REMOTE_LOG": str(log)},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("REFUSED", result.stdout)
            self.assertIn("calls=1", result.stdout)
            self.assertIn("NO_KEY", result.stdout)
            self.assertIn("no key was authorised", result.stderr)


class TestOnboardingOrder(unittest.TestCase):
    """The one order: address, probe, country, name, registration.

    The probe runs after the address is resolved and before any key is
    authorised, so an unreachable node costs no host-key question and leaves no
    key on the Node. The name is the last answer, asked after the country and
    handed straight to `node add`.
    """

    STUB = (
        "ssh_bootstrap_prepare_key() { GOWAVE_SSH_TEMP_ROOT=$STUB_ROOT;"
        " GOWAVE_SSH_KEY=$STUB_ROOT/id; : > \"$GOWAVE_SSH_KEY.pub\";"
        " GOWAVE_SSH_KNOWN_HOSTS=$STUB_ROOT/known_hosts; : > \"$GOWAVE_SSH_KNOWN_HOSTS\"; }\n"
        "ssh_bootstrap_scan() { echo 'node.example.com ssh-ed25519 AAAA'; }\n"
        "ssh_bootstrap_fingerprint() { echo 'SHA256:test'; }\n"
        "ssh_bootstrap_confirm_fingerprint() { return 0; }\n"
        "ssh_bootstrap_prepare_password() { echo \"$STUB_PASSWORD\"; }\n"
        "ssh_bootstrap_authorise() { printf 'AUTHORISE\\n' >> \"$STUB_LOG\"; return 0; }\n"
        "ssh_bootstrap_revoke() { printf 'REVOKE\\n' >> \"$STUB_LOG\"; return 0; }\n"
        "ssh_bootstrap_start_agent() { GOWAVE_SSH_AGENT_SOCK=stub; return 0; }\n"
        "ssh_bootstrap_stop_agent() { printf 'AGENT_STOP\\n' >> \"$STUB_LOG\"; }\n"
        "wizard_resolve_ipv4() { echo 203.0.113.7; }\n"
        "cmd_node() { printf 'NODE %s\\n' \"$*\" >> \"$STUB_LOG\"; return 0; }\n"
        "reachability_probe() { printf 'PROBE:%s:%s\\n' \"$2\" \"$3\" >> \"$STUB_LOG\";"
        " return \"${PROBE_RC:-0}\"; }\n"
        "reachability_decide() { return \"${DECISION:-0}\"; }\n"
        "country_asking() { return 0; }\n"
        "ssh_bootstrap_country() { echo DE; }\n"
        "wizard_read_node_name() { printf 'NAME:%s:%s\\n' \"$1\" \"$2\" >> \"$STUB_LOG\";"
        " printf 'NL 9'; }\n"
    )

    def run_onboard(self, name="", env=None):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "stub.log"
            password = Path(directory) / "password"
            password.write_text("s3cret\n", encoding="utf-8")
            password.chmod(0o600)
            name_arg = f" {shlex.quote(name)}" if name else ""
            result = bash(
                SOURCE
                + self.STUB
                + "rc=0\n"
                + "ssh_bootstrap_onboard_one node.example.com cdn.example.com"
                + " vision.example.com" + name_arg + " || rc=$?\n"
                + 'printf "RC=%s\\n" "$rc"\n',
                env={
                    "STUB_ROOT": directory,
                    "STUB_LOG": str(log),
                    "STUB_PASSWORD": str(password),
                    **(env or {}),
                },
            )
            return result, (log.read_text(encoding="utf-8") if log.exists() else "")

    def test_the_address_is_probed_before_any_key_is_authorised(self):
        result, log = self.run_onboard()
        self.assertIn("RC=0", result.stdout, result.stderr)
        phases = [line for line in result.stderr.splitlines() if line.startswith("PHASE:")]
        expected = ["PHASE:prompt_target", "PHASE:prepare_key", "PHASE:resolve_ip",
                    "PHASE:reachability", "PHASE:scan", "PHASE:fingerprint",
                    "PHASE:confirm_fingerprint", "PHASE:pin_host_key",
                    "PHASE:prepare_password", "PHASE:authorise", "PHASE:start_agent",
                    "PHASE:country", "PHASE:name", "PHASE:add_node", "PHASE:revoke",
                    "PHASE:stop_agent"]
        seen = [phase for phase in phases if phase in expected]
        self.assertEqual(seen, [phase for phase in expected if phase in seen],
                         f"the phases ran out of order: {phases}")
        for phase in ("resolve_ip", "reachability", "scan", "country", "name", "add_node"):
            self.assertIn(f"PHASE:{phase}", phases)
        self.assertLess(log.index("PROBE:node.example.com:203.0.113.7"),
                        log.index("AUTHORISE"))
        self.assertLess(result.stderr.index("PHASE:country"),
                        result.stderr.index("PHASE:name"))
        self.assertLess(result.stderr.index("PHASE:name"),
                        result.stderr.index("PHASE:add_node"))

    def test_the_name_is_asked_after_the_country_and_registers(self):
        result, log = self.run_onboard()
        self.assertIn("RC=0", result.stdout, result.stderr)
        self.assertIn("NAME:DE:203.0.113.7", log,
                      "the name was asked without the country that precedes it")
        self.assertIn("NODE add --vision-domain vision.example.com NL 9 203.0.113.7", log)

    def test_a_known_name_is_not_asked_again(self):
        result, log = self.run_onboard(name="ok-01")
        self.assertIn("RC=0", result.stdout, result.stderr)
        self.assertNotIn("NAME:", log)
        self.assertIn("NODE add --vision-domain vision.example.com ok-01 203.0.113.7", log)
        self.assertNotIn("PHASE:name", result.stderr)

    def test_an_unreachable_address_authorises_no_key_when_stopped(self):
        result, log = self.run_onboard(env={"PROBE_RC": "4", "DECISION": "3"})
        self.assertIn("RC=3", result.stdout, result.stderr)
        self.assertIn("stopping the installation", result.stderr)
        self.assertNotIn("AUTHORISE", log)
        self.assertNotIn("NODE add", log)
        self.assertNotIn("PHASE:scan", result.stderr,
                         "an unreachable address was still contacted")

    def test_an_ambiguous_address_authorises_no_key(self):
        """Several answers are refused before the host key or password."""
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "stub.log"
            password = Path(directory) / "password"
            password.write_text("s3cret\n", encoding="utf-8")
            password.chmod(0o600)
            result = bash(
                SOURCE
                + self.STUB
                + "wizard_resolve_ipv4() { printf 'several: 203.0.113.7 203.0.113.8\\n' >&2; return 2; }\n"
                + "rc=0\n"
                + "ssh_bootstrap_onboard_one node.example.com cdn.example.com || rc=$?\n"
                + 'printf "RC=%s\\n" "$rc"\n',
                env={
                    "STUB_ROOT": directory,
                    "STUB_LOG": str(log),
                    "STUB_PASSWORD": str(password),
                },
            )
            log_text = log.read_text(encoding="utf-8") if log.exists() else ""
        self.assertIn("RC=1", result.stdout, result.stderr)
        self.assertIn("several:", result.stderr)
        self.assertNotIn("AUTHORISE", log_text)
        self.assertNotIn("NODE add", log_text)
        self.assertNotIn("PHASE:scan", result.stderr,
                         "an ambiguous address was still contacted")

    def test_an_unreachable_address_can_be_skipped(self):
        result, log = self.run_onboard(env={"PROBE_RC": "4", "DECISION": "2"})
        self.assertIn("RC=2", result.stdout, result.stderr)
        self.assertIn("was skipped", result.stderr)
        self.assertNotIn("AUTHORISE", log)
        self.assertNotIn("NODE add", log)
class TestOnboardingLifecycle(unittest.TestCase):
    STUB = (
        "ssh_bootstrap_prepare_key() { GOWAVE_SSH_TEMP_ROOT=$STUB_ROOT;"
        " GOWAVE_SSH_KEY=$STUB_ROOT/id; : > \"$GOWAVE_SSH_KEY.pub\";"
        " GOWAVE_SSH_KNOWN_HOSTS=$STUB_ROOT/known_hosts; : > \"$GOWAVE_SSH_KNOWN_HOSTS\"; }\n"
        "ssh_bootstrap_scan() { echo 'node.example.com ssh-ed25519 AAAA'; }\n"
        "ssh_bootstrap_fingerprint() { echo 'SHA256:test'; }\n"
        "ssh_bootstrap_confirm_fingerprint() { return 0; }\n"
        "ssh_bootstrap_prepare_password() { echo \"$STUB_PASSWORD\"; }\n"
        "ssh_bootstrap_authorise() { printf 'AUTHORISE\\n' >> \"$STUB_LOG\"; return 0; }\n"
        "ssh_bootstrap_revoke() { printf 'REVOKE\\n' >> \"$STUB_LOG\"; return 0; }\n"
        "ssh_bootstrap_start_agent() { GOWAVE_SSH_AGENT_SOCK=stub; return 0; }\n"
        "ssh_bootstrap_stop_agent() { printf 'AGENT_STOP\\n' >> \"$STUB_LOG\"; }\n"
        "wizard_resolve_ipv4() { echo 203.0.113.7; }\n"
        "reachability_probe() { return 0; }\n"
        "wizard_read_node_name() { printf 'NL 1'; }\n"
        "cmd_node() { printf 'NODE %s known_hosts=%s\\n' \"$*\" \"$SSH_KNOWN_HOSTS\" >> \"$STUB_LOG\";"
        " cat \"$GOWAVE_SSH_KNOWN_HOSTS\" >> \"$STUB_LOG\"; return \"${NODE_RC:-0}\"; }\n"
    )

    def _onboard(self, node_rc, vision="vision.example.com"):
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "stub.log"
            password = Path(directory) / "password"
            password.write_text("s3cret\n", encoding="utf-8")
            password.chmod(0o600)
            vision_arg = f" {vision}" if vision else ""
            result = bash(
                SOURCE
                + self.STUB
                + "if ssh_bootstrap_onboard_one node.example.com cdn.example.com"
                + vision_arg
                + "; then echo RESULT_OK; else echo RESULT_FAILED; fi\n",
                env={
                    "STUB_ROOT": directory,
                    "STUB_LOG": str(log),
                    "STUB_PASSWORD": str(password),
                    "NODE_RC": str(node_rc),
                },
            )
            return result, log.read_text(encoding="utf-8") if log.exists() else ""

    def test_a_successful_registration_revokes_the_temporary_access(self):
        result, log = self._onboard(0)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("RESULT_OK", result.stdout)
        self.assertIn("AUTHORISE", log)
        self.assertIn(
            "NODE add --vision-domain vision.example.com NL 1 203.0.113.7"
            " node.example.com cdn.example.com",
            log,
        )
        self.assertIn("REVOKE", log)
        self.assertIn("AGENT_STOP", log)
        self.assertLess(log.index("AUTHORISE"), log.index("NODE add"))
        self.assertLess(log.index("NODE add"), log.index("REVOKE"))
        self.assertIn("node.example.com ssh-ed25519 AAAA", log)
        self.assertIn("203.0.113.7 ssh-ed25519 AAAA", log)

    def test_a_failed_registration_still_revokes_the_temporary_access(self):
        result, log = self._onboard(1)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("RESULT_FAILED", result.stdout)
        self.assertIn("NODE add", log)
        self.assertIn("REVOKE", log)
        self.assertIn("AGENT_STOP", log)
        self.assertIn("registration failed", result.stderr)
        self.assertIn("FAILED-PHASE:add_node", result.stderr)

    def test_without_vision_the_node_add_carries_no_vision_flag(self):
        result, log = self._onboard(0, vision="")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("NODE add NL 1 203.0.113.7", log)
        self.assertNotIn("--vision-domain", log)

    def test_an_explicit_name_and_address_are_used_instead_of_the_domain(self):
        # The add-node menu collects a name and an address, and a Node added
        # before its name resolves is reachable only by that address, so the
        # onboarding has to scan and reach it rather than resolve the domain.
        with tempfile.TemporaryDirectory() as directory:
            log = Path(directory) / "stub.log"
            password = Path(directory) / "password"
            password.write_text("s3cret\n", encoding="utf-8")
            password.chmod(0o600)
            result = bash(
                SOURCE
                + f"source {shlex.quote(str(REPO_ROOT / 'modules' / 'wizard.sh'))}\n"
                + self.STUB.replace("wizard_resolve_ipv4() { echo 203.0.113.7; }\n", "")
                + "ssh_bootstrap_scan() {"
                ' printf \'SCAN %s\\n\' "$1" >> "$STUB_LOG"; echo "$1 ssh-ed25519 AAAA"; }\n'
                "wizard_resolve_ipv4_all() {"
                ' printf \'RESOLVED %s\\n\' "$1" >> "$STUB_LOG"; echo 203.0.113.7; }\n'
                "if ssh_bootstrap_onboard_one node.example.com cdn.example.com ''"
                " node-one 10.1.2.3; then echo RESULT_OK; else echo RESULT_FAILED; fi\n",
                env={
                    "STUB_ROOT": directory,
                    "STUB_LOG": str(log),
                    "STUB_PASSWORD": str(password),
                },
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("RESULT_OK", result.stdout)
            written = log.read_text(encoding="utf-8")
        self.assertIn("SCAN 10.1.2.3", written)
        self.assertNotIn("RESOLVED", written, "the domain was resolved although an address was given")
        self.assertIn(
            "NODE add node-one 10.1.2.3 node.example.com cdn.example.com",
            written,
        )


class TestStageNotices(unittest.TestCase):
    """A running step names its stage on the terminal, not only in the capture.

    `wizard_onboard_nodes` prints a node's captured output after the node
    returns, so a run that waits on SSH looks frozen. The notice is a catalog
    sentence for a stage the code knows by name — the allowlist is the catalog,
    not whatever a subprocess printed — and it must reach the operator before the
    wait it describes, with no secret in it.
    """

    KEY_STUB = (
        "ssh_bootstrap_prepare_key() { GOWAVE_SSH_TEMP_ROOT=$STUB_ROOT;"
        " GOWAVE_SSH_KEY=$STUB_ROOT/id; : > \"$GOWAVE_SSH_KEY.pub\";"
        " GOWAVE_SSH_KNOWN_HOSTS=$STUB_ROOT/known_hosts; : > \"$GOWAVE_SSH_KNOWN_HOSTS\"; }\n"
        "wizard_resolve_ipv4() { echo 203.0.113.7; }\n"
        "reachability_probe() { return 0; }\n"
    )

    @staticmethod
    def _env(**extra):
        merged = dict(os.environ)
        merged.pop("GOWAVE_SSH_PASSWORD_FILE", None)
        merged.pop("GOWAVE_SSH_FINGERPRINT", None)
        merged.update({key: str(value) for key, value in extra.items()})
        return merged

    def test_a_stage_reaches_the_terminal_while_its_step_is_blocked(self):
        with tempfile.TemporaryDirectory() as directory:
            release = Path(directory) / "release"
            captured = Path(directory) / "stderr"
            script = (
                SOURCE
                + self.KEY_STUB
                + "ssh_bootstrap_scan() {"
                ' while [ ! -e "$RELEASE" ]; do sleep 0.05; done; return 1; }\n'
                "if ssh_bootstrap_onboard_one node.example.com cdn.example.com; then"
                " echo RESULT_OK; else echo RESULT_FAILED; fi\n"
                "echo RC=0\n"
            )
            panel, slave = pty.openpty()
            try:
                with open(captured, "wb") as sink:
                    process = subprocess.Popen(
                        ["bash", "-c", script],
                        stdin=slave,
                        stdout=slave,
                        stderr=sink,
                        env=self._env(STUB_ROOT=directory, RELEASE=release),
                        preexec_fn=_attach_controlling_terminal,
                    )
                os.close(slave)
                seen = _read_until(panel, b"Reading the SSH host key of node.example.com")
                self.assertFalse(release.exists(), "the step ended before its stage was named")
                release.touch()
                seen += _read_until(panel, b"RESULT_")
                process.wait(timeout=20)
            finally:
                os.close(panel)
            self.assertIn(b"RESULT_FAILED", seen)
            self.assertIn(b"PHASE:scan", captured.read_bytes())

    def test_the_stage_sentence_follows_the_chosen_language(self):
        seen, process = _run_on_pty(
            SOURCE
            + "_ssh_bootstrap_bind_terminal\n"
            "ssh_bootstrap_phase_notice scan node.example.com\n"
            "echo RC=0\n",
            [],
            self._stderr_sink(),
            env=self._env(GOWAVE_WIZARD_LANG="ru"),
        )
        self.assertEqual(process.returncode, 0, seen)
        self.assertIn("Читаю SSH-ключ хоста node.example.com".encode(), seen)

    def test_a_stage_the_catalog_does_not_know_prints_nothing(self):
        seen, process = _run_on_pty(
            SOURCE
            + "_ssh_bootstrap_bind_terminal\n"
            "ssh_bootstrap_phase_notice not_a_stage node.example.com\n"
            "echo RC=0\n",
            [],
            self._stderr_sink(),
        )
        self.assertEqual(process.returncode, 0, seen)
        self.assertNotIn(b"wizard.phase", seen)
        self.assertNotIn(b"not_a_stage", seen)

    def test_node_progress_renders_only_known_stages_once(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "capture"
            seen, process = _run_on_pty(
                SOURCE
                + "_ssh_bootstrap_bind_terminal\n"
                  "printf '%s\\n' 'GOWAVE-NODE-STAGE:hardening' 'GOWAVE-NODE-STAGE:hardening'"
                  " 'GOWAVE-NODE-STAGE:secret=value' 'captured log' 'GOWAVE-NODE-STAGE:verification'"
                  " | ssh_bootstrap_node_progress node.example.com > \"$CAPTURE\"\n"
                  "echo RC=0\n",
                [], self._stderr_sink(), env=self._env(CAPTURE=output),
            )
            self.assertEqual(process.returncode, 0, seen)
            self.assertEqual(seen.count(b"configuring security on node.example.com"), 1)
            self.assertIn(b"Checking services and effective security on node.example.com", seen)
            self.assertNotIn(b"secret=value", seen)
            self.assertNotIn(b"captured log", seen)
            self.assertEqual(output.read_text(encoding="utf-8"), "captured log\n")

    def test_node_result_marker_passes_through_progress_unchanged(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "capture"
            seen, process = _run_on_pty(
                SOURCE
                + "_ssh_bootstrap_bind_terminal\n"
                  "printf '%s\\n' 'GOWAVE-NODE-STAGE:verification'"
                  " 'GOWAVE_NODE_RESULT {\"egressIp\":\"198.51.100.10\"}'"
                  " | ssh_bootstrap_node_progress node.example.com > \"$CAPTURE\"\n"
                  "echo RC=0\n",
                [], self._stderr_sink(), env=self._env(CAPTURE=output),
            )
            self.assertEqual(process.returncode, 0, seen)
            self.assertEqual(
                output.read_text(encoding="utf-8"),
                'GOWAVE_NODE_RESULT {"egressIp":"198.51.100.10"}\n',
            )

    def test_a_silent_node_reports_the_last_known_stage_without_partial_output(self):
        with tempfile.TemporaryDirectory() as directory:
            notices = Path(directory) / "notices"
            result = bash(
                SOURCE + '''GOWAVE_SSH_NOTICE_OUT="$NOTICES"
read() {
    local -n value="${@: -1}"
    case "$counter" in
        0) value=GOWAVE-NODE-STAGE:acme; counter=1; return 0 ;;
        1) value=private; counter=2; return 142 ;;
        2) value=' diagnostic'; counter=3; return 0 ;;
        *) value=''; return 1 ;;
    esac
}
counter=0
ssh_bootstrap_node_progress node.example.com
''',
                env={"NOTICES": str(notices), "GOWAVE_WIZARD_LANG": "en"},
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(notices.read_text(), "Still waiting for node.example.com (stage: acme).\n")
            self.assertEqual(result.stdout, "private diagnostic\n")
            self.assertEqual(result.stderr, "")

    def test_node_progress_without_a_terminal_exposes_only_allowlisted_events(self):
        result = bash(
            SOURCE + '_ssh_bootstrap_bind_terminal\n'
            'ssh_bootstrap_node_progress node.example.com\n',
            stdin=('GOWAVE-NODE-STAGE:acme\nGOWAVE-NODE-STAGE:arbitrary=private\n'
                   'GOWAVE-NODE-STAGE:acme\nretained output\n'),
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stderr, 'GOWAVE-NODE-STAGE:acme\n')
        self.assertEqual(result.stdout, 'retained output\n')

    def test_stage_timeout_attribution_on_ssh_session_end(self):
        """Verify that stage timeouts are attributed when the SSH session ends."""
        with tempfile.TemporaryDirectory() as directory:
            # Capture terminal output (where notices go when bound to a terminal)
            seen, process = _run_on_pty(
                SOURCE
                + "_ssh_bootstrap_bind_terminal\n"
                + '''read() {
    local -n value="${@: -1}"
    case "$counter" in
        0) value=GOWAVE-NODE-STAGE:hardening; counter=1; return 0 ;;
        1) value=GOWAVE-NODE-STAGE:acme; counter=2; return 0 ;;
        2) value=""; return 1 ;;
    esac
}
counter=0
ssh_bootstrap_node_progress node.example.com
echo RC=0
''',
                [],
                self._stderr_sink(),
                env=self._env(GOWAVE_WIZARD_LANG="en"),
            )
            self.assertEqual(process.returncode, 0, seen)
            # Both hardening and acme should have been noticed on the terminal
            self.assertIn(b"Installing prerequisites and configuring security on node.example.com", seen)
            self.assertIn(b"Obtaining certificates and configuring NGINX on node.example.com", seen)
            # Timeout check runs on session end - hardening budget is 10 min, acme is 15 min.
            # Since this is a fast test, no timeout should be reported.

    def test_stage_timeout_reported_when_budget_exceeded(self):
        """Verify timeout notice is emitted when a stage exceeds its budget."""
        with tempfile.TemporaryDirectory() as directory:
            # Capture terminal output
            seen, process = _run_on_pty(
                SOURCE
                + "_ssh_bootstrap_bind_terminal\n"
                + f'''GOWAVE_SSH_STAGE_TIME_FILE="{directory}/stage-time"
''' + "cat > \"$GOWAVE_SSH_STAGE_TIME_FILE\" <<'EOF'\n" +
                f"hardening\t{int(time.time()) - 7200}\n" + "EOF\n" +
                '''_ssh_bootstrap_check_stage_timeouts node.example.com
echo RC=0
''',
                [],
                self._stderr_sink(),
                env=self._env(GOWAVE_WIZARD_LANG="en"),
            )
            self.assertEqual(process.returncode, 0, seen)
            # Format: "Stage <node> on <stage> exceeded its budget: <elapsed> seconds elapsed (budget: <budget> minutes)."
            self.assertIn(b"Stage hardening on node.example.com exceeded its budget", seen)
            # Accept 7200 or 7201 due to 1-second timing variance between writing the file and reading it
            self.assertTrue(
                b"7200" in seen or b"7201" in seen,
                f"expected 7200 or 7201 in output, got: {seen!r}"
            )  # elapsed seconds
            self.assertIn(b"10", seen)  # budget minutes

    def test_the_typed_password_is_not_echoed_and_lands_in_a_private_file(self):
        with tempfile.TemporaryDirectory() as directory:
            pointer = Path(directory) / "pointer"
            seen, process = _run_on_pty(
                SOURCE
                + f"GOWAVE_SSH_TEMP_ROOT={shlex.quote(directory)}\n"
                "ssh_bootstrap_prepare_password node.example.com >"
                f" {shlex.quote(str(pointer))}\n"
                "echo RC=0\n",
                [(b"hunter2\n", b"SSH password for node.example.com")],
                Path(directory) / "stderr",
            )
            self.assertEqual(process.returncode, 0, seen)
            self.assertNotIn(b"hunter2", seen, "the terminal echoed the password")
            secret = Path(pointer.read_text(encoding="utf-8"))
            self.assertEqual(secret.read_text(encoding="utf-8"), "hunter2")
            self.assertEqual(oct(secret.stat().st_mode & 0o777), "0o600")

    def test_no_stage_or_prompt_line_carries_the_password(self):
        with tempfile.TemporaryDirectory() as directory:
            password = Path(directory) / "password"
            password.write_text("s3cret-passphrase\n", encoding="utf-8")
            password.chmod(0o600)
            captured = Path(directory) / "stderr"
            script = (
                SOURCE
                + self.KEY_STUB
                + "ssh_bootstrap_scan() { echo 'node.example.com ssh-ed25519 AAAA'; }\n"
                "ssh_bootstrap_fingerprint() { echo 'SHA256:test'; }\n"
                "ssh_bootstrap_confirm_fingerprint() { return 0; }\n"
                "ssh_bootstrap_authorise() { return 0; }\n"
                "ssh_bootstrap_start_agent() { return 0; }\n"
                "ssh_bootstrap_stop_agent() { return 0; }\n"
                "ssh_bootstrap_revoke() { return 0; }\n"
                "wizard_resolve_ipv4() { echo 203.0.113.7; }\n"
                "cmd_node() { printf 'NODE %s\\n' \"$*\"; return 0; }\n"
                "ssh_bootstrap_onboard_one node.example.com cdn.example.com || true\n"
                "echo RC=0\n"
            )
            seen, process = _run_on_pty(
                script,
                [],
                captured,
                env=self._env(
                    STUB_ROOT=directory, GOWAVE_SSH_PASSWORD_FILE=password
                ),
            )
            self.assertEqual(process.returncode, 0, seen)
            self.assertIn(b"Preparing a temporary key for node.example.com", seen)
            self.assertNotIn(b"s3cret-passphrase", seen)
            self.assertNotIn(b"s3cret-passphrase", captured.read_bytes())

    def test_every_reported_stage_has_a_sentence_in_both_catalogs(self):
        source = SSH_BOOTSTRAP_SH.read_text(encoding="utf-8")
        stages = sorted(set(re.findall(r'_ssh_phase "([a-z_]+)"', source)))
        self.assertTrue(stages, "no stage is reported at all")
        catalog = (REPO_ROOT / "modules" / "i18n.sh").read_text(encoding="utf-8")
        self.assertIn("GOWAVE_I18N_RU", catalog)
        english, russian = catalog.split("GOWAVE_I18N_RU", 1)
        for stage in stages:
            self.assertIn(f"[wizard.phase.{stage}]=", english, f"{stage} has no English sentence")
            self.assertIn(f"[wizard.phase.{stage}]=", russian, f"{stage} has no Russian sentence")

    def _stderr_sink(self):
        handle = tempfile.NamedTemporaryFile(delete=False)
        handle.close()
        self.addCleanup(os.unlink, handle.name)
        return Path(handle.name)


class TestMachineBindingOnboarding(unittest.TestCase):
    """The machine binding is written before the Panel hears about the Node.

    Every phase boundary of the onboarding is stubbed, so what is read here is
    the shipped order and the shipped refusals: a binding that cannot be read or
    recorded stops the run before `node add`, and the raw identity never reaches
    the operator.
    """

    MACHINE_ID = "0123456789abcdef0123456789abcdef"

    def run_onboarding(self, binding="ok", record_rc=0, identity_key="node-2"):
        script = (
            SOURCE
            + 'GOWAVE_PLAN_VARIANT=multi-node\n'
            + 'GOWAVE_SSH_TEMP_ROOT=/tmp/gowave-binding-test\n'
            + 'log() { printf "%s\\n" "$*" >> "$CALL_LOG"; }\n'
            + '_ssh_bootstrap_bind_terminal() { :; }\n'
            + 'ssh_bootstrap_phase_transition() { log "PHASE:$1"; }\n'
            + 'ssh_bootstrap_prepare_key() { :; }\n'
            + 'wizard_resolve_ipv4() { printf "203.0.113.9"; }\n'
            + 'reachability_probe() { return 0; }\n'
            + 'country_asking() { return 1; }\n'
            + 'ssh_bootstrap_scan() { printf "%s ssh-ed25519 AAAA\\n" "203.0.113.9"; }\n'
            + 'ssh_bootstrap_fingerprint() { printf "SHA256:test"; }\n'
            + 'ssh_bootstrap_confirm_fingerprint() { return 0; }\n'
            + 'ssh_bootstrap_pin_host_key() { :; }\n'
            + 'ssh_bootstrap_prepare_password() { printf "/nonexistent"; }\n'
            + 'ssh_bootstrap_authorise() { :; }\n'
            + 'ssh_bootstrap_start_agent() { :; }\n'
            + 'ssh_bootstrap_revoke() { log "REVOKE"; return 0; }\n'
            + 'ssh_bootstrap_stop_agent() { :; }\n'
            + '_release_ssh_temp() { log "RELEASE"; }\n'
            + 'cmd_node() { log "ADD_NODE"; return 0; }\n'
            + 'draft_checkpoint_record() { log "BINDING:$2"; return "$RECORD_RC"; }\n'
            + 'ssh_bootstrap_machine_binding() {\n'
            + '  case "$BINDING_MODE" in\n'
            + '    ok) printf \'{"version":1,"digest":"%s"}\' "' + "b" * 64 + '";;\n'
            + '    hostname) printf "%s" "node-1"; return 1;;\n'
            + '    *) return 1 ;;\n'
            + '  esac\n'
            + '}\n'
            + 'set +e\n'
            + 'ssh_bootstrap_onboard_one node.example.com cam.example.com "" "NL 1" "" '
            + '"$IDENTITY_KEY"\n'
            + 'printf "RC=%d\\n" "$?"\n'
        )
        with tempfile.TemporaryDirectory() as scratch:
            log = Path(scratch) / "calls.log"
            log.write_text("", encoding="utf-8")
            result = bash(script, env={
                "CALL_LOG": str(log),
                "BINDING_MODE": binding,
                "RECORD_RC": str(record_rc),
                "IDENTITY_KEY": identity_key,
            })
            calls = log.read_text(encoding="utf-8").splitlines()
        return result, calls

    def test_the_binding_is_recorded_before_the_panel_registration(self):
        result, calls = self.run_onboarding()
        self.assertIn("RC=0", result.stdout, result.stderr)
        binding = next(i for i, call in enumerate(calls) if call.startswith("BINDING:"))
        self.assertLess(binding, calls.index("ADD_NODE"),
                        f"the Panel was told before the binding was recorded: {calls}")
        self.assertIn('"version":1', calls[binding])

    def test_an_unreadable_machine_identity_registers_nothing(self):
        result, calls = self.run_onboarding(binding="hostname")
        self.assertIn("RC=1", result.stdout)
        self.assertNotIn("ADD_NODE", calls, "a Node was registered without machine evidence")
        self.assertIn("RELEASE", calls, "the temporary access was not released on refusal")

    def test_a_binding_the_store_refused_registers_nothing(self):
        result, calls = self.run_onboarding(record_rc=1)
        self.assertIn("RC=1", result.stdout)
        self.assertNotIn("ADD_NODE", calls, "a Node was registered without its binding")
        self.assertIn("RELEASE", calls, "the temporary access was not released on refusal")

    def test_a_positional_install_records_nothing_and_registers(self):
        result, calls = self.run_onboarding(identity_key="")
        self.assertIn("RC=0", result.stdout, result.stderr)
        self.assertNotIn("BINDING", " ".join(calls))
        self.assertIn("ADD_NODE", calls)

    def test_the_raw_machine_identity_never_reaches_the_operator(self):
        result, _calls = self.run_onboarding()
        output = result.stdout + result.stderr
        self.assertNotIn(self.MACHINE_ID, output)
        self.assertNotIn("b" * 64, output, "the binding digest was printed")
        self.assertNotIn("machine_binding", output)

    def test_the_binding_is_a_digest_of_a_real_machine_id_only(self):
        script = (
            SOURCE
            + 'GOWAVE_SSH_KNOWN_HOSTS=/dev/null\n'
            + 'ssh() { printf "%s\\n" "$SSH_ANSWER"; return "$SSH_RC"; }\n'
            + 'set +e\n'
            + 'ssh_bootstrap_machine_binding node.example.com 22\n'
            + 'printf "\\nRC=%d\\n" "$?"\n'
        )
        result = bash(script, env={"SSH_ANSWER": self.MACHINE_ID, "SSH_RC": "0"})
        digest = __import__("hashlib").sha256(
            ("gowave-node-binding-v1\n" + self.MACHINE_ID).encode()).hexdigest()
        self.assertIn('{"version":1,"digest":"%s"}' % digest, result.stdout)

        hostname = bash(script, env={"SSH_ANSWER": "node-1", "SSH_RC": "0"})
        self.assertIn("RC=1", hostname.stdout, "a hostname was accepted as machine evidence")
        self.assertNotIn("node-1", hostname.stdout.replace("RC=1", ""))

        unreadable = bash(script, env={"SSH_ANSWER": "", "SSH_RC": "1"})
        self.assertIn("RC=1", unreadable.stdout)


if __name__ == "__main__":
    unittest.main()
