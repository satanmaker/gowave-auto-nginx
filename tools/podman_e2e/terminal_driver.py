"""Drive a real interactive terminal for the bootstrap and setup wizard.

The driver owns a pseudo-terminal, starts the documented command inside it and
answers only the prompts it was explicitly told to expect. Every wait has a
deadline; an EOF, timeout or a prompt that matches nothing expected is an error
rather than a guessed answer. Input echo is disabled on the terminal and every
secret is redacted from the transcript and from every exported result, so a
private password never reaches a result file, a log or an error message.
"""
from __future__ import annotations

import argparse
import errno
import fcntl
import json
import os
import re
import select
import signal
import struct
import subprocess
import sys
import termios
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

SCHEMA = "gowave-terminal-dialog/v1"
REDACTED = "<redacted>"
ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07]*(?:\x07|\x1b\\)")
PROMPT_TAIL_RE = re.compile(r"[^\n]*[:?]\s*$")
DEFAULT_PROMPT_TIMEOUT = 120.0


class TerminalDriverError(RuntimeError):
    """The terminal dialogue did not follow the declared prompt sequence."""


class TerminalEOFError(TerminalDriverError):
    """The process ended before the expected prompt appeared."""


class TerminalTimeoutError(TerminalDriverError):
    """The expected prompt did not appear within its deadline."""


class TerminalUnexpectedPromptError(TerminalDriverError):
    """The process asked a prompt the dialogue does not expect."""


class TerminalExitError(TerminalDriverError):
    """The process finished with a nonzero exit status."""


@dataclass(frozen=True)
class Prompt:
    name: str
    pattern: str
    answer: str
    secret: bool = False
    timeout_seconds: float = DEFAULT_PROMPT_TIMEOUT


@dataclass
class DialogStep:
    name: str
    elapsed_seconds: float
    matched: str
    answered: bool


@dataclass
class DialogResult:
    schema: str
    command: List[str]
    exit_code: int
    duration_seconds: float
    interrupted: bool
    steps: List[DialogStep] = field(default_factory=list)
    transcript: str = ""

    def as_dict(self) -> Dict[str, Any]:
        return {
            "schema": self.schema,
            "command": list(self.command),
            "exit_code": self.exit_code,
            "duration_seconds": round(self.duration_seconds, 3),
            "interrupted": self.interrupted,
            "steps": [
                {
                    "name": step.name,
                    "elapsed_seconds": round(step.elapsed_seconds, 3),
                    "matched": step.matched,
                    "answered": step.answered,
                }
                for step in self.steps
            ],
            "transcript": self.transcript,
        }


def _strip_ansi(text: str) -> str:
    return ANSI_RE.sub("", text)


def _normalise(text: str) -> str:
    return _strip_ansi(text).replace("\r\n", "\n").replace("\r", "\n")


class TerminalDriver:
    """A real PTY session with one declared prompt expectation at a time."""

    def __init__(
        self,
        argv: Sequence[str],
        *,
        cwd: Optional[Path] = None,
        env: Optional[Dict[str, str]] = None,
        size: Tuple[int, int] = (24, 80),
        prompt_idle_seconds: float = 0.3,
        timeout: float = 1200.0,
    ) -> None:
        if not argv:
            raise TerminalDriverError("a terminal command needs an executable")
        self.command = [str(item) for item in argv]
        self.cwd = str(cwd) if cwd is not None else None
        self.prompt_idle_seconds = float(prompt_idle_seconds)
        self._controller, self._target = os.openpty()
        self._closed = False
        self._interrupted = False
        self._eof = False
        self._secrets: List[str] = []
        self._raw = ""
        self._text = ""
        self._cursor = 0
        self._last_data = time.monotonic()
        self._started = time.monotonic()
        self._configure_terminal(size)
        self.process = self.spawn_terminal_process(env, timeout)

    def spawn_terminal_process(self, env: Optional[Dict[str, str]], timeout: float) -> subprocess.Popen:
        self._deadline = self._started + timeout
        environment = dict(os.environ if env is None else env)
        environment.setdefault("TERM", "xterm-256color")
        try:
            return subprocess.Popen(
                self.command,
                cwd=self.cwd,
                env=environment,
                stdin=self._target,
                stdout=self._target,
                stderr=self._target,
                close_fds=True,
                preexec_fn=self._child_session,
            )
        except OSError as error:
            self.close()
            raise TerminalDriverError(
                f"cannot start the terminal command {self.command!r}: {error}"
            ) from error

    def _child_session(self) -> None:
        os.setsid()
        try:
            fcntl.ioctl(0, termios.TIOCSCTTY, 0)
        except OSError:
            pass

    def _configure_terminal(self, size: Tuple[int, int]) -> None:
        rows, columns = size
        fcntl.ioctl(self._target, termios.TIOCSWINSZ, struct.pack("HHHH", rows, columns, 0, 0))
        attributes = termios.tcgetattr(self._target)
        # Disable echo for the whole session: prompts stay visible, typed values
        # and private passwords never come back through the terminal output.
        attributes[3] &= ~(termios.ECHO | termios.ECHOE | termios.ECHOK | termios.ECHONL)
        termios.tcsetattr(self._target, termios.TCSANOW, attributes)

    def _redact(self, text: str) -> str:
        redacted = text
        for secret in sorted(self._secrets, key=len, reverse=True):
            if secret:
                redacted = redacted.replace(secret, REDACTED)
        return redacted

    def _register_secret(self, value: str) -> None:
        if value and value not in self._secrets:
            self._secrets.append(value)
            # If a program echoed a secret before the driver learned it, scrub
            # what is already retained as well.
            self._raw = self._redact(self._raw)
            self._text = self._redact(self._text)

    def _append(self, chunk: bytes) -> None:
        decoded = chunk.decode("utf-8", errors="replace")
        self._raw = self._redact(self._raw + decoded)
        self._text = _normalise(self._raw)
        self._last_data = time.monotonic()

    def _read_once(self, timeout: float) -> bool:
        ready, _, _ = select.select([self._controller], [], [], max(0.0, timeout))
        if not ready:
            return False
        try:
            chunk = os.read(self._controller, 8192)
        except OSError as error:
            if error.errno in (errno.EIO, errno.EBADF):
                self._eof = True
                return False
            raise
        if not chunk:
            self._eof = True
            return False
        self._append(chunk)
        return True

    def _drain(self) -> None:
        if self._closed:
            return
        deadline = min(self._deadline, time.monotonic() + 0.1)
        while time.monotonic() < deadline:
            try:
                ready, _, _ = select.select([self._controller], [], [], 0)
            except (OSError, ValueError):
                return
            if not ready:
                return
            try:
                chunk = os.read(self._controller, 8192)
            except OSError as error:
                if error.errno in (errno.EIO, errno.EBADF):
                    self._eof = True
                    return
                raise
            if not chunk:
                self._eof = True
                return
            self._append(chunk)

    def expect(
        self,
        pattern: str,
        *,
        timeout_seconds: float = DEFAULT_PROMPT_TIMEOUT,
        name: Optional[str] = None,
        detect_unexpected: bool = True,
    ) -> str:
        """Wait for ``pattern`` after the last consumed output within its deadline."""
        if self._closed:
            raise TerminalDriverError("the terminal session is closed")
        if timeout_seconds <= 0:
            raise TerminalTimeoutError(f"prompt {name or pattern!r} has no time left")
        regex = re.compile(pattern)
        started = time.monotonic()
        deadline = min(self._deadline, started + timeout_seconds)
        tail_since: Optional[float] = None
        while time.monotonic() < deadline:
            visible = self._text[self._cursor:]
            match = regex.search(visible)
            if match:
                self._cursor += match.end()
                return self._redact(_strip_ansi(match.group(0))).strip()
            if self.process.poll() is not None:
                self._drain()
                visible = self._text[self._cursor:]
                match = regex.search(visible)
                if match:
                    self._cursor += match.end()
                    return self._redact(_strip_ansi(match.group(0))).strip()
                raise TerminalEOFError(
                    f"EOF before prompt {name or pattern!r}; exit={self.process.returncode}; "
                    f"last output: {self._tail()!r}"
                )
            if detect_unexpected and self._looks_like_prompt(visible):
                if tail_since is None:
                    tail_since = time.monotonic()
                elif time.monotonic() - tail_since >= self.prompt_idle_seconds:
                    raise TerminalUnexpectedPromptError(
                        f"unexpected prompt while waiting for {name or pattern!r}: {self._tail()!r}"
                    )
            else:
                tail_since = None
            wait = min(0.05, deadline - time.monotonic())
            got_data = self._read_once(wait)
            if got_data:
                continue
            if self._eof:
                self._drain()
                visible = self._text[self._cursor:]
                match = regex.search(visible)
                if match:
                    self._cursor += match.end()
                    return self._redact(_strip_ansi(match.group(0))).strip()
                raise TerminalEOFError(
                    f"EOF before prompt {name or pattern!r}; exit={self.process.poll()}; "
                    f"last output: {self._tail()!r}"
                )
        raise TerminalTimeoutError(
            f"prompt {name or pattern!r} did not appear within {max(0.0, deadline - started):g}s; "
            f"last output: {self._tail()!r}"
        )

    def _looks_like_prompt(self, visible: str) -> bool:
        tail = visible.rsplit("\n", 1)[-1]
        if not tail.strip():
            return False
        return bool(PROMPT_TAIL_RE.match(tail))

    def _tail(self) -> str:
        output, failure, _ = self._text.partition('Error: step "')
        if failure:
            markers = ('gpg:', 'gpg-agent', 'curl:', 'dpkg:', 'Error:', 'E:', 'Warning:', 'Failed to fetch',
                       'Permission denied', 'No space left', 'No such file', 'not found', 'timed out',
                       'Could not resolve', 'Unable to', 'not signed', 'signature', 'NO_PUBKEY', 'lock',
                       'Temporary failure', 'not valid yet', 'expired', 'Invalid', 'certificate', 'unsupported',
                       'Hash Sum mismatch', 'not available', 'unavailable', 'authenticated', 'repository',
                       'nginx.org', 'nginx:', 'Unpacking nginx', 'Setting up nginx', 'vendor.list',
                       'vendor.asc', 'vendor.gpg', 'sandbox', 'Killed', 'denied', 'broken packages')
            return ', '.join(marker for marker in markers if marker in output[-8000:])
        return self._text[-400:]

    def send(self, answer: str, *, secret: bool = False) -> None:
        if self._closed:
            raise TerminalDriverError("the terminal session is closed")
        if self.process.poll() is not None:
            raise TerminalEOFError(f"the process ended before answer could be sent (exit={self.process.returncode})")
        if secret:
            self._register_secret(answer)
        payload = (answer + "\n").encode("utf-8", errors="replace")
        try:
            os.write(self._controller, payload)
        except OSError as error:
            raise TerminalEOFError(f"cannot write to the terminal: {error}") from error

    def finish(self, *, timeout_seconds: float = 30.0) -> int:
        deadline = min(self._deadline, time.monotonic() + timeout_seconds)
        while time.monotonic() < deadline:
            self._read_once(min(0.05, deadline - time.monotonic()))
            if self.process.poll() is not None:
                self._drain()
                return int(self.process.returncode)
        raise TerminalTimeoutError(f"deadline expired waiting for process exit; last output: {self._tail()!r}")

    def interrupt(self, *, grace_seconds: float = 3.0) -> int:
        """Send SIGINT to the process group, escalating only after the grace period."""
        if self._closed:
            return int(self.process.returncode or 0)
        self._interrupted = True
        try:
            os.killpg(self.process.pid, signal.SIGINT)
        except ProcessLookupError:
            pass
        deadline = time.monotonic() + grace_seconds
        while self.process.poll() is None and time.monotonic() < deadline:
            self._read_once(0.05)
        if self.process.poll() is None:
            try:
                os.killpg(self.process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            deadline = time.monotonic() + grace_seconds
            while self.process.poll() is None and time.monotonic() < deadline:
                self._read_once(0.05)
        if self.process.poll() is None:
            try:
                os.killpg(self.process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            self.process.wait(timeout=grace_seconds)
        self._drain()
        return int(self.process.returncode)

    def transcript(self) -> str:
        return self._redact(_normalise(self._raw))

    @property
    def interrupted(self) -> bool:
        return self._interrupted

    def close(self) -> None:
        if self._closed:
            return
        process = getattr(self, "process", None)
        if process is not None and process.poll() is None:
            try:
                os.killpg(process.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                process.wait(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(process.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                process.wait(timeout=2)
        for descriptor in (getattr(self, "_controller", None), getattr(self, "_target", None)):
            if descriptor is None:
                continue
            try:
                os.close(descriptor)
            except OSError:
                pass
        self._controller = self._target = -1  # type: ignore[assignment]
        self._closed = True

    def __enter__(self) -> "TerminalDriver":
        return self

    def __exit__(self, exc_type, exc, traceback) -> None:
        self.close()


def run_dialog(
    argv: Sequence[str],
    prompts: Sequence[Prompt],
    *,
    cwd: Optional[Path] = None,
    env: Optional[Dict[str, str]] = None,
    overall_timeout_seconds: float = 300.0,
    require_success: bool = True,
    interrupt_after_steps: Optional[int] = None,
) -> DialogResult:
    """Run one real command through a PTY and answer only the declared prompts."""
    started = time.monotonic()
    deadline = started + overall_timeout_seconds
    steps: List[DialogStep] = []
    driver = TerminalDriver(argv, cwd=cwd, env=env, timeout=overall_timeout_seconds)
    try:
        for index, prompt in enumerate(prompts):
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TerminalTimeoutError(
                    f"overall terminal deadline of {overall_timeout_seconds:g}s expired "
                    f"before prompt {prompt.name!r}"
                )
            step_started = time.monotonic()
            matched = driver.expect(
                prompt.pattern,
                timeout_seconds=min(prompt.timeout_seconds, remaining),
                name=prompt.name,
            )
            driver.send(prompt.answer, secret=prompt.secret)
            steps.append(DialogStep(
                name=prompt.name,
                elapsed_seconds=time.monotonic() - step_started,
                matched=matched,
                answered=True,
            ))
            if interrupt_after_steps is not None and index + 1 == interrupt_after_steps:
                driver.interrupt()
                break
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TerminalTimeoutError(
                f"overall terminal deadline of {overall_timeout_seconds:g}s expired before exit"
            )
        exit_code = driver.finish(timeout_seconds=remaining)
        if require_success and exit_code != 0 and not driver.interrupted:
            raise TerminalExitError(
                f"terminal command exited with {exit_code}; transcript tail: {driver._tail()!r}"
            )
        return DialogResult(
            schema=SCHEMA,
            command=list(argv),
            exit_code=exit_code,
            duration_seconds=time.monotonic() - started,
            interrupted=driver.interrupted,
            steps=steps,
            transcript=driver.transcript(),
        )
    finally:
        driver.close()


def exported_json(result: DialogResult) -> str:
    """Serialise the public result, guaranteed not to contain any secret."""
    return json.dumps(result.as_dict(), ensure_ascii=False, sort_keys=True)


def self_check() -> Dict[str, Any]:
    """Prove the driver works in an isolated harness copy with real processes only."""
    secret = "terminal-self-check-secret"
    script = (
        'read -r -p "Check name: " name; '
        'read -r -s -p "Check token: " token; '
        'printf "checked=%s token-len=%s\\n" "$name" "${#token}"'
    )
    result = run_dialog(
        ["bash", "-c", script],
        [
            Prompt("name", r"Check name:\s*", "harness"),
            Prompt("token", r"Check token:\s*", secret, secret=True),
        ],
    )
    exported = exported_json(result)
    if result.exit_code != 0 or secret in exported or "checked=harness" not in result.transcript:
        raise TerminalDriverError("terminal driver self-check failed")
    return {
        "schema": SCHEMA,
        "self_check": "PASS",
        "steps": [step.name for step in result.steps],
        "secret_redacted": True,
    }


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--self-check",
        action="store_true",
        help="run a real shell dialog through the PTY and print the redacted result",
    )
    arguments = parser.parse_args(argv)
    if not arguments.self_check:
        parser.print_help()
        return 2
    try:
        print(json.dumps(self_check(), ensure_ascii=False, sort_keys=True))
    except TerminalDriverError as error:
        print(f"TERMINAL_DRIVER: FAIL — {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
