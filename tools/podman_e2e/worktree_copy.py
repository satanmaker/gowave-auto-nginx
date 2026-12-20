#!/usr/bin/env python3
"""Deliver the current worktree to a disposable host for a case driver.

Several protective cases run shipped shell/Python modules on a disposable host
built from the run's pinned image. That image mounts the verified runtime
archive at ``/repo`` (or nothing at all in a source-tree run), so the case copies
the files under test explicitly instead of assuming they match the worktree.
"""
from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path
from typing import Any, Sequence

from tools.podman_e2e.runner import require

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

_EXCLUDES = (
    ".git",
    ".venv",
    "artifacts",
    ".qwen",
    ".idea",
    "__pycache__",
    ".pytest_cache",
    ".mypy_cache",
)


def copy_worktree(
    gate: Any,
    case_id: str,
    remote_root: str = "/tmp/gowave-product",
    *,
    timeout: int = 180,
) -> None:
    """Copy this checkout to ``remote_root`` and make it world-readable."""
    with tempfile.TemporaryDirectory(prefix="gowave-worktree-") as directory:
        archive = Path(directory) / "worktree.tar.gz"
        command = ["tar", "-C", str(REPO_ROOT), "-czf", str(archive)]
        for name in _EXCLUDES:
            command.append(f"--exclude={name}")
        command.append(".")
        subprocess.run(command, check=True, timeout=timeout)
        remote_archive = f"{remote_root}.tar.gz"
        copied = gate.ssh.copy_to_remote(archive, remote_archive, timeout=timeout)
        require(case_id, copied.returncode == 0,
                f"the worktree could not be copied to {remote_archive}: "
                f"{(copied.stderr or copied.stdout or '')[-400:]}")
    prepared = gate.ssh.run(
        "set -Eeuo pipefail; "
        f"rm -rf {remote_root}; mkdir -p {remote_root}; "
        f"tar -C {remote_root} -xzf {remote_archive}; "
        f"rm -f {remote_archive}; chmod -R a+rX {remote_root}",
        timeout=timeout,
    )
    require(case_id, prepared.returncode == 0,
            f"the worktree could not be unpacked at {remote_root}: "
            f"{(prepared.stderr or prepared.stdout or '')[-400:]}")


def install_packages(
    gate: Any,
    case_id: str,
    packages: Sequence[str] = (),
    *,
    timeout: int = 600,
) -> None:
    """Install target-side tools the shipped code under test needs."""
    packages_text = " ".join(str(package) for package in packages)
    prepared = gate.ssh.run(
        "export DEBIAN_FRONTEND=noninteractive; "
        "apt-get update -qq && "
        f"apt-get install -y -qq --no-install-recommends {packages_text}",
        timeout=timeout,
    )
    require(case_id, prepared.returncode == 0,
            f"the disposable host could not install {packages_text}: "
            f"{(prepared.stderr or prepared.stdout or '')[-400:]}")
