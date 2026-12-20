#!/usr/bin/env python3
"""REDWRITE-01/02: the redaction writer never follows a planted link.

The real ``tools/live_vps/redaction.py`` CLI is run as a process over real files
in a private directory. ``REDWRITE-01`` plants a symlink at the predictable
temporary path and checks the target keeps its bytes, the destination is not
published, and the link is left as it was. ``REDWRITE-02`` runs the same CLI
with a registered secret and a stale regular temporary sibling: the destination
must hold the redacted text at mode 0600 and no temporary sibling may remain.
"""
from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Dict

from tools.podman_e2e.runner import require

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CLI = REPO_ROOT / "tools" / "live_vps" / "redaction.py"

PLANTED_LINK_CASE_ID = "REDWRITE-01"
ATOMIC_WRITE_CASE_ID = "REDWRITE-02"

SECRET = "s3cret-redaction-value"


def _write_secret_file(directory: Path) -> Path:
    path = directory / "secrets.txt"
    path.write_text(SECRET + "\n", encoding="utf-8")
    path.chmod(0o600)
    return path


def _run_cli(destination: Path, secret_file: Path, text: str) -> subprocess.CompletedProcess:
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO_ROOT)
    return subprocess.run(
        [sys.executable, "-m", "tools.live_vps.redaction",
         "--write", str(destination), "--secret-file", str(secret_file)],
        input=text, capture_output=True, text=True, timeout=60,
        cwd=str(REPO_ROOT), env=env,
    )


def case_planted_symlink(context: Any) -> Dict[str, Any]:
    """A planted symlink at the temporary path is refused and its target is untouched."""
    with tempfile.TemporaryDirectory(prefix="gowave-redwrite-01-") as raw:
        directory = Path(raw)
        directory.chmod(0o700)
        destination = directory / "run.log"
        temporary = directory / ".run.log.tmp"
        target = directory / "elsewhere.txt"
        target.write_text("untouched", encoding="utf-8")
        temporary.symlink_to(target)
        secret_file = _write_secret_file(directory)

        result = _run_cli(destination, secret_file, f"token {SECRET}\n")

        require(PLANTED_LINK_CASE_ID, result.returncode != 0,
                f"the writer accepted a symlink at {temporary} and exited {result.returncode}")
        require(PLANTED_LINK_CASE_ID, "symlink" in (result.stderr or ""),
                f"the refusal does not name the symlink: {result.stderr[-400:]!r}")
        require(PLANTED_LINK_CASE_ID, target.read_text(encoding="utf-8") == "untouched",
                "the writer wrote through the planted link")
        require(PLANTED_LINK_CASE_ID, not destination.exists(),
                "the destination was published after a refused write")
        require(PLANTED_LINK_CASE_ID, temporary.is_symlink(),
                "the planted link was replaced instead of refused")
        return {
            "refusal_exit": result.returncode,
            "refusal_names_symlink": "symlink" in (result.stderr or ""),
            "link_target_untouched": True,
            "destination_absent": True,
            "link_left_alone": True,
        }


def case_atomic_redacted_write(context: Any) -> Dict[str, Any]:
    """The redacted destination is private, complete, and leaves no temporary sibling."""
    with tempfile.TemporaryDirectory(prefix="gowave-redwrite-02-") as raw:
        directory = Path(raw)
        directory.chmod(0o700)
        destination = directory / "run.log"
        temporary = directory / ".run.log.tmp"
        temporary.write_text("stale", encoding="utf-8")
        secret_file = _write_secret_file(directory)

        result = _run_cli(destination, secret_file, f"token {SECRET}\n")

        require(ATOMIC_WRITE_CASE_ID, result.returncode == 0,
                f"the writer exited {result.returncode}: {result.stderr[-400:]!r}")
        text = destination.read_text(encoding="utf-8")
        mode = oct(destination.stat().st_mode & 0o777)
        require(ATOMIC_WRITE_CASE_ID, SECRET not in text,
                "the destination still carries the registered secret")
        require(ATOMIC_WRITE_CASE_ID, "[REDACTED]" in text,
                f"the destination does not carry the redaction marker: {text!r}")
        require(ATOMIC_WRITE_CASE_ID, mode == "0o600",
                f"the destination mode is {mode}, not 0o600")
        require(ATOMIC_WRITE_CASE_ID, not temporary.exists() and not temporary.is_symlink(),
                "a temporary sibling survived the atomic write")
        return {
            "redacted_text_written": SECRET not in text and "[REDACTED]" in text,
            "destination_mode": mode,
            "temporary_absent": True,
        }
