#!/usr/bin/env python3
"""Real-file, real-process checks for the acceptance harness itself.

The old unittest regimes covered result/v2 blocked descendants, ``summary.json``,
the read-only live status command, ``--only``/``--reuse`` refusals, explicit
heavy-step budgets, cached digest inspection, and the pre-push dirty-tree
refusal.  Those classes are removed; this command keeps the same obligations
with real files, real child processes, the real result/v2 runner and the real
CLI entrypoints (no mocked modules and no fake Podman).
"""
from __future__ import annotations

import argparse
import ast
import json
import os
import shutil
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from tools.podman_e2e import image_cache, matrix, result_v2  # noqa: E402
from tools.podman_e2e.runner import (  # noqa: E402
    BLOCKED,
    FAIL,
    PASS,
    SUMMARY_MESSAGE_LIMIT,
    Case,
    CaseBlocked,
    RunContext,
    Runner,
)

STEP_NAMES = (
    "node add",
    "node reapply",
    "gowave-auto.sh install",
    "install_prerequisites",
    "node_add_script",
    "node_reapply_script",
    "install_script",
)


def _fail(problems: List[str]) -> int:
    for problem in problems:
        print(f"HARNESS-AUDIT: FAIL: {problem}", file=sys.stderr)
    return 1


def check_result_v2_blocked_and_summary() -> List[str]:
    problems: List[str] = []
    with tempfile.TemporaryDirectory(prefix="gowave-harness-result-") as raw:
        root = Path(raw)
        context = RunContext("aio", root, budget_seconds=30, run_id="podman-aio-audit-abcdef12")
        candidate = result_v2.candidate_identity({"commit": "a" * 40}, {})
        context.expected_execution = result_v2.build_expected_execution(
            topology="aio", distribution="debian-13",
            options={"vision": False, "node_vision": False},
            campaign_id="audit", cell_id="audit-cell",
            candidate=candidate, tools=result_v2.build_tools_identity("a" * 40),
            budget_seconds=30,
            journeys=[{
                "id": "J",
                "steps": [
                    {"id": "first", "depends_on": [], "tuples": []},
                    {"id": "second", "depends_on": ["first"], "tuples": []},
                ],
            }],
        )

        def fails(_ctx):
            raise AssertionError("J: first step failed")

        runner = Runner(context)
        runner.add(Case("J", "aio", fails))
        if runner.execute() != 1:
            problems.append("a failing journey did not return failure")
        result = json.loads((context.artifact_dir / "result.json").read_text(encoding="utf-8"))
        steps = result["journeys"][0]["steps"]
        if [step["status"] for step in steps] != [FAIL, BLOCKED]:
            problems.append(f"blocked descendant statuses are {[step['status'] for step in steps]}")
        if steps[1].get("executed") is not False or steps[1].get("started_at") is not None:
            problems.append("the blocked descendant was reported as executed")

    with tempfile.TemporaryDirectory(prefix="gowave-harness-summary-") as raw:
        root = Path(raw)
        context = RunContext("aio", root, budget_seconds=60,
                             run_id="podman-aio-audit-summary123", distribution="debian-13")

        def blocked(_ctx):
            raise CaseBlocked("AIO-BLOCKED: no certificate was issued")

        def long_fail(_ctx):
            raise AssertionError("AIO-FAIL: " + "x" * (SUMMARY_MESSAGE_LIMIT * 2))

        runner = Runner(context)
        runner.add(Case("AIO-PASS", "aio", lambda ctx: {"ok": True}))
        runner.add(Case("AIO-FAIL", "aio", long_fail))
        runner.add(Case("AIO-BLOCKED", "aio", blocked))
        if runner.execute() != 1:
            problems.append("the summary run did not fail")
        summary_path = context.artifact_dir / "summary.json"
        if not summary_path.is_file():
            problems.append("summary.json was not written beside result.json")
        else:
            if summary_path.stat().st_mode & 0o777 != 0o644:
                problems.append(f"summary mode is {oct(summary_path.stat().st_mode & 0o777)}")
            summary = json.loads(summary_path.read_text(encoding="utf-8"))
            if summary.get("overall") != FAIL:
                problems.append(f"summary overall is {summary.get('overall')!r}")
            if summary.get("counts") != {PASS: 1, FAIL: 1, BLOCKED: 1}:
                problems.append(f"summary counts are {summary.get('counts')!r}")
            entries = summary.get("cases") or []
            if [entry.get("id") for entry in entries] != ["AIO-FAIL", "AIO-BLOCKED"]:
                problems.append(f"summary non-pass entries are {[entry.get('id') for entry in entries]}")
            if entries and len(str(entries[0].get("message") or "")) != SUMMARY_MESSAGE_LIMIT:
                problems.append("summary message was not bounded")
    return problems


def check_live_status() -> List[str]:
    problems: List[str] = []
    with tempfile.TemporaryDirectory(prefix="gowave-harness-status-") as raw:
        artifact_root = Path(raw)
        child = subprocess.Popen([
            sys.executable, "-c", "import time; time.sleep(30)",
            "run_podman_e2e", "--topology", "aio", "--distribution", "debian-13",
            "--artifact-root", str(artifact_root), "--run-id", "podman-aio-audit-status",
        ])
        try:
            time.sleep(0.4)
            finished = subprocess.run(
                [sys.executable, "-m", "tools.podman_e2e.live_status",
                 "--artifact-root", str(artifact_root), "--json"],
                cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=30,
            )
            if finished.returncode != 0:
                problems.append(
                    f"status CLI exited {finished.returncode}: {finished.stderr[-300:]}"
                )
            else:
                entries = json.loads(finished.stdout)
                if not any(
                    entry.get("topology") == "aio"
                    and entry.get("distribution") == "debian-13"
                    and "up" in entry and "diag" in entry and "verdict" in entry
                    for entry in entries
                ):
                    problems.append(f"status CLI did not report the live cell: {entries}")
        finally:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
    empty = subprocess.run(
        [sys.executable, "-m", "tools.podman_e2e.live_status",
         "--artifact-root", str(Path(tempfile.gettempdir()) / "gowave-empty-status-audit"), "--json"],
        cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=30,
    )
    try:
        empty_entries = json.loads(empty.stdout or "[]")
    except json.JSONDecodeError:
        empty_entries = None
    expected_code = 0 if empty_entries else 3
    if empty_entries is None or empty.returncode != expected_code:
        problems.append(
            f"status CLI empty-root contract: exit={empty.returncode}, entries={empty_entries!r}"
        )
    return problems


def check_only_and_reuse() -> List[str]:
    problems: List[str] = []
    unknown = subprocess.run(
        [sys.executable, "-m", "tools.run_podman_e2e", "--topology", "aio", "--only", "NO-SUCH-CASE"],
        cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60,
    )
    if unknown.returncode != 2 or "NO-SUCH-CASE" not in unknown.stderr or "does not declare" not in unknown.stderr:
        problems.append(f"--only unknown id: exit={unknown.returncode} stderr={unknown.stderr[-300:]!r}")
    with tempfile.TemporaryDirectory(prefix="gowave-reuse-") as raw:
        reused = subprocess.run(
            [sys.executable, "-m", "tools.run_podman_e2e", "--topology", "aio",
             "--artifact-root", raw, "--reuse", "no-such-run"],
            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60,
        )
        if reused.returncode != 2 or "no run directory" not in reused.stderr:
            problems.append(f"--reuse missing run: exit={reused.returncode} stderr={reused.stderr[-300:]!r}")
    return problems


def check_heavy_timeouts() -> List[str]:
    problems: List[str] = []
    budgets = matrix.load()
    for topology in ("aio", "multi-node", "panel-only"):
        if matrix.runtime_budget_seconds(budgets, topology) <= 0:
            problems.append(f"{topology} declares no positive runtime budget")
    for path in sorted((REPO_ROOT / "tools" / "podman_e2e").glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        constants: Dict[str, float] = {}
        for node in tree.body:
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                try:
                    value = ast.literal_eval(node.value)
                except Exception:
                    continue
                if isinstance(value, (int, float)):
                    constants[node.targets[0].id] = float(value)
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)
                    and node.func.attr == "exec_bash"):
                continue
            text = ast.unparse(node)
            if not any(name in text for name in STEP_NAMES):
                continue
            keywords = {keyword.arg: keyword.value for keyword in node.keywords}
            if "timeout" not in keywords:
                problems.append(f"{path.name}:{node.lineno}: heavy step omits timeout=")
                continue
            value = keywords["timeout"]
            if isinstance(value, ast.Constant) and isinstance(value.value, (int, float)):
                seconds = float(value.value)
            elif isinstance(value, ast.Name) and value.id in constants:
                seconds = constants[value.id]
            else:
                seconds = None
            if seconds is None or seconds <= 0:
                problems.append(f"{path.name}:{node.lineno}: heavy step budget is not readable")
            elif ("node reapply" in text or "node reapply" in text.replace("_", " ")
                  or "gowave-auto.sh install" in text or "install_script" in text):
                if seconds < 600:
                    problems.append(f"{path.name}:{node.lineno}: heavy step budget {seconds}s below 600s")
    return problems


def check_image_cache() -> List[str]:
    problems: List[str] = []
    lock = __import__("yaml").safe_load(
        (REPO_ROOT / "tests" / "cases" / "images.lock.yaml").read_text(encoding="utf-8")
    )
    references = image_cache.pinned_references(lock)
    locks = {entry["digest"] for entry in (lock.get("images") or {}).values()}
    if not references or not all("@" in ref for ref in references):
        problems.append("the image lock yields an unpinned reference")
    if not all(digest.startswith("sha256:") and len(digest) == 71 for digest in locks):
        problems.append("an image lock digest is not sha256")
    podman_source = (REPO_ROOT / "tools" / "podman_e2e" / "podman.py").read_text(encoding="utf-8")
    ensure = podman_source[podman_source.index("def ensure_image"):]
    ensure = ensure[:ensure.index("\n    def ", 1)]
    inspect_at = ensure.find('["image", "inspect"')
    pull_at = ensure.find('["pull", pinned]')
    if not (0 <= inspect_at < pull_at):
        problems.append("ensure_image checks local digest inspection only after or without pull")
    if "images_resolved" not in ensure:
        problems.append("ensure_image does not record the resolved digest")
    return problems



def check_result_v2_refusals() -> List[str]:
    """A v2 PASS cannot survive a missing/blocked/selected/incomplete cell."""
    problems: List[str] = []
    with tempfile.TemporaryDirectory(prefix="gowave-harness-refusal-") as raw:
        root = Path(raw)
        context = RunContext("aio", root, budget_seconds=60,
                             run_id="podman-aio-audit-refusal", distribution="debian-13")
        runner = Runner(context)
        runner.add(Case("AIO-INSTALL", "aio", lambda ctx: {}))
        if runner.execute() != 0:
            return ["the reference v2 run did not pass"]
        result_path = context.artifact_dir / "result.json"
        expected_path = context.artifact_dir / result_v2.EXPECTED_FILE_NAME
        if not expected_path.is_file():
            return ["the reference v2 run wrote no expected-execution.json"]
        result = json.loads(result_path.read_text(encoding="utf-8"))
        expected = json.loads(expected_path.read_text(encoding="utf-8"))
        if result.get("overall") != PASS:
            return [f"reference overall is {result.get('overall')!r}"]

        def mutate(name: str, changes) -> None:
            mutated_result = json.loads(json.dumps(result))
            mutated_expected = json.loads(json.dumps(expected))
            changes(mutated_result, mutated_expected)
            result_file = root / f"{name}-result.json"
            expected_file = root / f"{name}-expected.json"
            result_file.write_text(json.dumps(mutated_result), encoding="utf-8")
            expected_file.write_text(json.dumps(mutated_expected), encoding="utf-8")
            finished = subprocess.run(
                [sys.executable, "-m", "tools.podman_e2e.result_v2", "validate",
                 "--result", str(result_file), "--expected", str(expected_file)],
                cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60,
            )
            if finished.returncode == 0:
                problems.append(f"result_v2 accepted a PASS with {name}")

        def missing_journey(res, _exp):
            res["journeys"] = []

        def blocked_step(res, _exp):
            step = res["journeys"][0]["steps"][0]
            step["status"] = BLOCKED
            step["executed"] = False

        def selected_mode(res, exp):
            res["plan"]["selection_mode"] = "selected"
            exp["plan"]["selection_mode"] = "selected"

        def incomplete(res, _exp):
            res["execution"]["completed"] = False

        def best_effort_journey(res, _exp):
            res["journeys"][0]["status"] = BLOCKED

        mutate("missing", missing_journey)
        mutate("blocked", blocked_step)
        mutate("selected", selected_mode)
        mutate("incomplete", incomplete)
        mutate("blocked_journey", best_effort_journey)
    return problems


def check_pre_push_cli() -> List[str]:
    problems: List[str] = []
    with tempfile.TemporaryDirectory(prefix="gowave-prepush-cli-") as raw:
        repo = Path(raw) / "repo"
        (repo / "tools" / "podman_e2e").mkdir(parents=True)
        (repo / "tests" / "cases").mkdir(parents=True)
        shutil.copy2(REPO_ROOT / "tools" / "pre_push_e2e.py", repo / "tools" / "pre_push_e2e.py")
        shutil.copy2(REPO_ROOT / "tools" / "podman_e2e" / "matrix.py",
                     repo / "tools" / "podman_e2e" / "matrix.py")
        shutil.copy2(REPO_ROOT / "tests" / "cases" / "matrix.yaml",
                     repo / "tests" / "cases" / "matrix.yaml")
        (repo / "README.md").write_text("# fixture\n", encoding="utf-8")
        (repo / ".gitignore").write_text("__pycache__/\n*.pyc\nartifacts/\n", encoding="utf-8")
        env = dict(os.environ)
        env.update({
            "GIT_AUTHOR_NAME": "fixture", "GIT_AUTHOR_EMAIL": "fixture@example.invalid",
            "GIT_COMMITTER_NAME": "fixture", "GIT_COMMITTER_EMAIL": "fixture@example.invalid",
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
            "PYTHONPATH": str(repo),
            "PYTHONDONTWRITEBYTECODE": "1",
        })
        for command in (["init", "-q", "-b", "main"], ["add", "."], ["commit", "-qm", "fixture"]):
            subprocess.run(["git", *command], cwd=repo, check=True, capture_output=True, env=env)
        (repo / "README.md").write_text("# fixture\ndirty\n", encoding="utf-8")
        dirty = subprocess.run(
            ["unshare", "-r", sys.executable, "-m", "tools.pre_push_e2e"],
            cwd=repo, capture_output=True, text=True, env=env, timeout=60,
        )
        if dirty.returncode != 1 or "README.md" not in dirty.stderr:
            problems.append(f"dirty tree CLI: exit={dirty.returncode} stderr={dirty.stderr[-400:]!r}")
        records = sorted((repo / "artifacts" / "pre-push").glob("pre-push-*.json"))
        if not records:
            problems.append("the dirty-tree refusal wrote no run record")
        else:
            record = json.loads(records[-1].read_text(encoding="utf-8"))
            if record.get("verdict") != "blocked-dirty" or record.get("dirty_paths") != ["README.md"]:
                problems.append(f"dirty-tree record is {record}")
        override = subprocess.run(
            ["unshare", "-r", sys.executable, "-m", "tools.pre_push_e2e", "--allow-dirty"],
            cwd=repo, capture_output=True, text=True, env=env, timeout=60,
        )
        records = sorted((repo / "artifacts" / "pre-push").glob("pre-push-*.json"))
        override_records = [
            json.loads(path.read_text(encoding="utf-8")) for path in records
        ]
        if not any(
            record.get("override") == "--allow-dirty"
            and record.get("dirty_paths") == ["README.md"]
            and record.get("tree") == "dirty"
            for record in override_records
        ):
            problems.append(
                f"override CLI (exit {override.returncode}) wrote no override record: {override_records}"
            )
    return problems


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-check", action="store_true")
    parser.parse_args(argv)
    problems: List[str] = []
    problems.extend(check_result_v2_blocked_and_summary())
    problems.extend(check_result_v2_refusals())
    problems.extend(check_live_status())
    problems.extend(check_only_and_reuse())
    problems.extend(check_heavy_timeouts())
    problems.extend(check_image_cache())
    problems.extend(check_pre_push_cli())
    if problems:
        return _fail(problems)
    print("HARNESS-AUDIT: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
