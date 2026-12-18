#!/usr/bin/env python3
"""The pre-push acceptance gate: both full suites, and the hook that runs them.

The pull request is not the first place a regression may be caught. This
entrypoint runs the same two suites the acceptance jobs run — the pinned target
images and client artifacts of ``tests/cases/images.lock.yaml`` and
``tests/cases/matrix.yaml``, with no live host, no live credential and no public
DNS name — and ``--install-hook`` writes the ``pre-push`` hook that runs it
before ``git push`` sends anything.

    sudo python3 -m tools.pre_push_e2e
    python3 -m tools.pre_push_e2e --install-hook

Which topologies the gate runs is read from the manifest's own ``gate:`` list, so
a topology the matrix puts behind ``pre-push`` is run without this file being
edited, and a topology it does not gate is never silently skipped into a
shorter green. A failing topology stops the gate and the rest are printed as
not run: a later green suite would not change the verdict, and claiming it was
checked when it was not is the one thing a gate must not do.
"""
from __future__ import annotations

import argparse
import datetime
import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import yaml

from tools.podman_e2e import matrix as matrix_data

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

MATRIX_PATH = REPO_ROOT / "tests" / "cases" / "matrix.yaml"
SUITE_MODULE = "tools.run_podman_e2e"
GATE_MODULE = "tools.pre_push_e2e"
HOOK_MARKER = "# gowave pre-push acceptance gate"
#: Where the gate records the commit, the tree and any override it was run with.
#: Git-ignored: a record must never be what makes the next tree dirty.
ARTIFACT_ROOT = REPO_ROOT / "artifacts" / "pre-push"
# The gate label in the manifest's ``gate:`` lists, and the key its tier budget
# is declared under (``runtime_budget.pre_push_total_seconds``).
GATE = "pre-push"
TIER = "pre_push"

HOOK_BODY = f"""#!/usr/bin/env bash
{HOOK_MARKER} — installed by `python3 -m {GATE_MODULE} --install-hook`.
# Both acceptance suites run before the push leaves the machine. The suites
# provision their own containers, so they run as root and sudo may prompt.
# `git push --no-verify` bypasses this hook; the pull request gate then judges
# the change, which is where the required checks live.
set -Eeuo pipefail
exec sudo python3 -m {GATE_MODULE}
"""


def load_matrix(path: Path = MATRIX_PATH) -> Dict[str, Any]:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}


def pre_push_topologies(data: Dict[str, Any]) -> List[str]:
    """The topologies the manifest puts behind ``pre-push``, in its own order."""
    return [
        str(name)
        for name, topology in (data.get("topologies") or {}).items()
        if GATE in ((topology or {}).get("gate") or [])
    ]


def suite_command(
    topology: str,
    *,
    runtime_archive: Optional[Path] = None,
    artifact_root: Optional[Path] = None,
) -> List[str]:
    """The full-suite invocation; the acceptance jobs run the same module.

    The suite pins its own fixtures from the matrix — image digests, client
    release checksums, the resolver and ACME directory — so nothing here passes
    a version, a host or a credential that could make the gate prove a different
    combination than CI does.
    """
    command = [sys.executable, "-m", SUITE_MODULE, "--topology", topology]
    if runtime_archive is not None:
        command += ["--runtime-archive", str(runtime_archive)]
    if artifact_root is not None:
        command += ["--artifact-root", str(artifact_root)]
    return command


def build_runtime_archive(commit: str) -> Path:
    """Build the same runtime candidate the acceptance workflow installs."""
    from tools.prepare_release import prepare_runtime_release

    output = ARTIFACT_ROOT / f"runtime-{commit[:12]}"
    release_id = f"installer-dev-{commit}"
    prepare_runtime_release(release_id, commit, output)
    return output / f"gowave-auto-nginx-runtime-{release_id}-{commit[:12]}.tar.gz"


def validate_topology_result(
    topology: str,
    artifact_root: Path,
    runtime_archive: Path,
    commit: str,
) -> List[str]:
    """Validate the finished v2 result against its independently published plan."""
    from tools.podman_e2e import result_v2
    from tools.verify_distribution import archive_identity

    results = sorted(Path(artifact_root).glob("*/result.json"))
    if len(results) != 1:
        return [
            f"{topology}: expected one finished result under {artifact_root}, found {len(results)}"
        ]
    run = results[0].parent
    try:
        result = json.loads((run / "result.json").read_text(encoding="utf-8"))
        expected = json.loads(
            (run / result_v2.EXPECTED_FILE_NAME).read_text(encoding="utf-8")
        )
        identity = archive_identity(runtime_archive)
    except (OSError, json.JSONDecodeError, ValueError) as error:
        return [f"{topology}: cannot read the finished evidence: {error}"]
    problems = [
        f"{topology}: {problem}"
        for problem in result_v2.validate_result_v2(result, expected)
    ]
    problems.extend(
        f"{topology}: {problem}"
        for problem in result_v2.context_problems(
            expected,
            runtime_identity=identity,
            repository_commit=commit,
        )
    )
    return problems


def _git(*arguments: str) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(REPO_ROOT), *arguments],
        capture_output=True, text=True, check=False,
    )


def repository_state() -> Tuple[str, List[str]]:
    """The commit, and the uncommitted paths the suites would otherwise ride on.

    A gate that does not say which commit it judged leaves the evidence
    unattributable, and a dirty tree is how a suite can pass on code nobody is
    pushing: the paths are returned so the gate can name them and refuse.
    """
    commit = _git("rev-parse", "HEAD").stdout.strip() or "unknown"
    return commit, dirty_paths()


def dirty_paths() -> List[str]:
    """Every path ``git status`` reports, in the shape the refusal prints.

    The raw porcelain output is read rather than a stripped copy: the first
    line's leading status column is part of the three-character prefix, and
    stripping it would cut a character off the first path.
    """
    listed = _git("status", "--porcelain").stdout
    return [line[3:].strip() for line in listed.splitlines() if len(line) > 3]


def write_run_record(
    *, commit: str, dirty: Sequence[str], topologies: Sequence[str],
    override: Optional[str], verdict: str,
) -> Path:
    """Record what the gate judged, with which override, and how it ended."""
    started = datetime.datetime.now(datetime.timezone.utc)
    ARTIFACT_ROOT.mkdir(parents=True, exist_ok=True)
    record = ARTIFACT_ROOT / (
        f"pre-push-{commit[:12]}-{started.strftime('%Y%m%dT%H%M%S')}-{os.getpid()}.json"
    )
    record.write_text(
        json.dumps({
            "commit": commit,
            "tree": "dirty" if dirty else "clean",
            "dirty_paths": list(dirty),
            "override": override,
            "topologies": list(topologies),
            "verdict": verdict,
            "started_at": started.isoformat(),
        }, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    record.chmod(0o600)
    return record


def hooks_directory() -> Path:
    """This checkout's hooks directory, including from a linked worktree."""
    result = _git("rev-parse", "--git-path", "hooks")
    location = result.stdout.strip()
    if result.returncode != 0 or not location:
        raise RuntimeError("not inside a git working tree, so there is no hook to install")
    path = Path(location)
    return path if path.is_absolute() else REPO_ROOT / path


def install_hook(directory: Optional[Path] = None) -> Path:
    """Write the pre-push hook, refusing to replace one this gate did not write.

    A hook is the contributor's own file: overwriting one that already exists
    would hide whatever it did, so the installer owns only the file carrying its
    marker and stops on anything else.
    """
    hooks = Path(directory) if directory is not None else hooks_directory()
    target = hooks / "pre-push"
    if target.exists():
        existing = target.read_text(encoding="utf-8", errors="replace")
        if HOOK_MARKER not in existing:
            raise FileExistsError(
                f"{target} already exists and was not written by this gate; "
                "move it aside before installing the hook"
            )
    hooks.mkdir(parents=True, exist_ok=True)
    temporary = target.with_name(target.name + ".tmp")
    temporary.write_text(HOOK_BODY, encoding="utf-8")
    temporary.chmod(0o755)
    os.replace(temporary, target)
    return target


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.RawDescriptionHelpFormatter,
    )
    parser.add_argument(
        "--install-hook", action="store_true",
        help="write the pre-push hook for this checkout and exit",
    )
    parser.add_argument(
        "--list", action="store_true",
        help="print the suite commands this gate would run and exit",
    )
    parser.add_argument(
        "--allow-dirty", action="store_true",
        help="run the suites on an uncommitted tree for a local experiment; "
             "the run record names the override and the dirty paths",
    )
    args = parser.parse_args(argv)

    data = load_matrix()
    topologies = pre_push_topologies(data)
    if not topologies:
        print(
            "pre-push: the manifest puts no topology behind pre-push",
            file=sys.stderr,
        )
        return 2
    if args.list:
        for topology in topologies:
            print(" ".join(suite_command(topology)))
        return 0
    if args.install_hook:
        try:
            target = install_hook()
        except (RuntimeError, FileExistsError) as error:
            print(f"pre-push: {error}", file=sys.stderr)
            return 2
        print(f"pre-push: installed {target}")
        print(
            "pre-push: `git push` now runs both suites; "
            "`git push --no-verify` bypasses the gate."
        )
        return 0

    if os.geteuid() != 0:
        print(
            "pre-push: the suites provision privileged systemd containers, so the gate "
            "runs as root:",
            file=sys.stderr,
        )
        print("pre-push:   sudo python3 -m tools.pre_push_e2e", file=sys.stderr)
        return 2

    commit, dirty = repository_state()
    tree = "dirty" if dirty else "clean"
    override = "--allow-dirty" if (dirty and args.allow_dirty) else None
    print(f"pre-push: judging {commit} (tree: {tree}) with {', '.join(topologies)}")

    def finish(verdict: str, status: int) -> int:
        """Record the verdict and return the exit status that belongs with it."""
        record = write_run_record(
            commit=commit, dirty=dirty, topologies=topologies,
            override=override, verdict=verdict,
        )
        print(f"pre-push: run record: {record}")
        return status

    if dirty and not args.allow_dirty:
        print(
            "pre-push: the working tree has uncommitted changes, so the suites would "
            "judge code nobody is pushing:",
            file=sys.stderr,
        )
        for path in dirty:
            print(f"pre-push:   {path}", file=sys.stderr)
        print(
            "pre-push: commit or discard them, or pass --allow-dirty for a local "
            "experiment; the push is blocked",
            file=sys.stderr,
        )
        return finish("blocked-dirty", 1)
    if override:
        print(
            f"pre-push: {override}: judging {len(dirty)} uncommitted path(s) for a local "
            "experiment; the run record names them",
            file=sys.stderr,
        )

    total_budget = matrix_data.tier_budget_seconds(data, TIER)
    started = time.monotonic()
    runtime_archive: Optional[Path] = None
    if not dirty:
        try:
            runtime_archive = build_runtime_archive(commit)
        except Exception as error:
            print(
                f"pre-push: cannot build the runtime candidate for {commit}: {error}",
                file=sys.stderr,
            )
            return finish("blocked-runtime-build", 1)
    for index, topology in enumerate(topologies):
        artifact_root = ARTIFACT_ROOT / f"suites-{commit[:12]}-{os.getpid()}" / topology
        command = suite_command(
            topology, runtime_archive=runtime_archive, artifact_root=artifact_root
        )
        print(f"pre-push: {topology}: {' '.join(command)}", flush=True)
        status = subprocess.run(command, cwd=str(REPO_ROOT), check=False).returncode
        if status != 0:
            print(
                f"pre-push: {topology} FAILED (exit {status}); the push is blocked",
                file=sys.stderr,
            )
            remaining = topologies[index + 1:]
            if remaining:
                print("pre-push: not run: " + ", ".join(remaining), file=sys.stderr)
            return finish("blocked-failing-suite", 1)
        if runtime_archive is not None:
            problems = validate_topology_result(
                topology, artifact_root, runtime_archive, commit
            )
            if problems:
                print(
                    f"pre-push: {topology} result failed result/v2 validation; the push is blocked",
                    file=sys.stderr,
                )
                for problem in problems:
                    print(f"pre-push:   {problem}", file=sys.stderr)
                remaining = topologies[index + 1:]
                if remaining:
                    print("pre-push: not run: " + ", ".join(remaining), file=sys.stderr)
                return finish("blocked-unproven-result", 1)
        print(f"pre-push: {topology} passed")
    elapsed = time.monotonic() - started
    # The tier has a wall-clock budget of its own, declared beside the
    # per-topology ones. Each suite stops inside its own deadline, so this can
    # only be exceeded by the pair together or by a suite that overran — either
    # way the push has spent more than the manifest promised for it.
    print(
        f"pre-push: both suites took {elapsed:.1f}s of the {total_budget}s "
        f"tests/cases/matrix.yaml declares for the pre-push tier"
    )
    if elapsed > total_budget:
        print(
            f"pre-push: the gate spent {elapsed:.1f}s, past the {total_budget}s the matrix "
            "declares; the push is blocked",
            file=sys.stderr,
        )
        return finish("blocked-over-budget", 1)
    print("pre-push: every gated suite passed; the push may continue")
    return finish("passed", 0)


if __name__ == "__main__":
    sys.exit(main())
