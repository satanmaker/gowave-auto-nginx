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
import importlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import time
from datetime import datetime, timedelta, timezone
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

STEP_FRAGMENTS = (
    "node add",
    "node reapply",
    "gowave-auto.sh install",
    "install_prerequisites",
)
STEP_HELPER = re.compile(
    r"\b(?:node_add_script|node_reapply_script|install_script|install_prerequisites)\b"
)
FLOOR_SECONDS = 600
PROCESS_MATCH = re.compile(
    r"\b(?:pkill|pgrep)\b[^\n;|&]*?\s-f\s+(?P<quote>['\"])(?P<pattern>.*?)(?P=quote)"
)
# Exec_bash wrappers whose command arrives as a parameter: no command text in
# the file can prove which step runs, so the wrapper is listed with its call
# count and must pass its own budget. Keys are (file name, enclosing function).
OPAQUE_COMMAND_HELPERS: Dict[Tuple[str, str], Tuple[int, str]] = {
    ("aio.py", "host_script"): (1, "the script is passed to the helper that captures a contract output"),
    ("firewall_runtime.py", "_reload"): (1, "the script is the caller's firewall reload command"),
    ("multi_node.py", "case_vision_route.<lambda>"): (
        2,
        "the command is the script aio.vision_route_contract asks for, and the lambda itself "
        "passes aio.VISION_CONTOUR_TIMEOUT_SECONDS * 2 for the read it makes",
    ),
    ("negative_journal.py", "_panel_script"): (1, "the script is the panel command supplied by the caller"),
    ("preflight_cases.py", "case_aaaa_cannot_bypass.run"): (
        1, "the script is the probe command passed by the case",
    ),
    ("server_routing.py", "case_mn_server_routing.<lambda>"): (
        5, "the script is the routing command passed into the case lambda",
    ),
    ("server_routing.py", "case_mn_server_routing_neg.<lambda>"): (
        5, "the script is the negative routing command passed into the case lambda",
    ),
}


def _text(node: ast.AST) -> str:
    return ast.unparse(node)


def _without_process_match_patterns(text: str) -> str:
    return PROCESS_MATCH.sub(
        lambda match: match.group(0).replace(match.group("pattern"), ""), text
    )


def _is_exec_bash(node: ast.AST) -> bool:
    if isinstance(node, ast.Attribute):
        return node.attr == "exec_bash"
    return isinstance(node, ast.Name) and node.id == "exec_bash"


def _keyword(call: ast.Call, name: str):
    for keyword in call.keywords:
        if keyword.arg == name:
            return keyword.value
    return None


def _command_expression(call: ast.Call):
    if len(call.args) >= 2:
        return call.args[1]
    return _keyword(call, "script")


def _container_expression(call: ast.Call):
    if call.args:
        return call.args[0]
    return _keyword(call, "name")


def _timeout_expression(call: ast.Call):
    keyword = _keyword(call, "timeout")
    if keyword is not None:
        return keyword
    return call.args[4] if len(call.args) >= 5 else None


def _module_symbols(tree: ast.Module):
    functions: Dict[str, ast.FunctionDef] = {}
    constants: Dict[str, ast.AST] = {}
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            functions[node.name] = node
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    functions.setdefault(item.name, item)
        elif isinstance(node, ast.Assign):
            for target in node.targets:
                if isinstance(target, ast.Name):
                    constants.setdefault(target.id, node.value)
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value:
            constants.setdefault(node.target.id, node.value)
    return functions, constants


def _bound_names(node: ast.AST) -> Dict[str, List[ast.AST]]:
    bound: Dict[str, List[ast.AST]] = {}
    for child in ast.walk(node):
        if isinstance(child, ast.Assign) and len(child.targets) == 1 \
                and isinstance(child.targets[0], ast.Name):
            bound.setdefault(child.targets[0].id, []).append(child.value)
        elif isinstance(child, ast.AnnAssign) and isinstance(child.target, ast.Name) \
                and child.value:
            bound.setdefault(child.target.id, []).append(child.value)
    return bound


def _lookup(name: str, scopes: List[Dict[str, Any]]):
    for scope in reversed(scopes):
        if name in scope:
            values = scope[name]
            return values if isinstance(values, list) else [values]
    return None


def _helper_body_text(function: ast.AST) -> str:
    body = list(function.body)
    if body and isinstance(body[0], ast.Expr) and isinstance(body[0].value, ast.Constant) \
            and isinstance(body[0].value.value, str):
        body = body[1:]
    return "\n".join(ast.unparse(statement) for statement in body)


def _command_text(expression, scopes, functions, depth=0) -> str:
    parts = [_text(expression)]
    if depth >= 4:
        return "\n".join(parts)
    for node in ast.walk(expression):
        if isinstance(node, ast.Name):
            for bound in _lookup(node.id, scopes) or []:
                parts.append(_command_text(bound, scopes, functions, depth + 1))
        elif isinstance(node, ast.Call):
            name = node.func.id if isinstance(node.func, ast.Name) else (
                node.func.attr if isinstance(node.func, ast.Attribute) else ""
            )
            helper = functions.get(name) if name else None
            if helper is not None:
                parts.append(_helper_body_text(helper))
    return "\n".join(parts)


class _CallSite:
    def __init__(self, line, function, command, text, fragments, helper, timeout, opaque):
        self.line = line
        self.function = function
        self.command = command
        self.text = text
        self.fragments = fragments
        self.helper = helper
        self.timeout = timeout
        self.opaque = opaque

    @property
    def heavy(self):
        return bool(self.fragments or self.helper)

    def due(self):
        return self.fragments[0] if self.fragments else self.helper


class _HarnessTimeoutLint:
    """Resolve exec_bash commands through variables, closures and helper bodies."""

    def __init__(self, source: str, filename: str, label: str, namespace=None):
        self.filename = filename
        self.label = label
        self.tree = ast.parse(source, filename=filename)
        self.functions, self.constants = _module_symbols(self.tree)
        self.namespace = namespace if namespace is not None else {}
        self.sites: List[_CallSite] = []
        self._walk(self.tree, [self.constants], [])

    def _walk(self, node, scopes, stack):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, ast.Lambda):
                inner = [*scopes, _bound_names(child)]
                self._walk(child, inner, [*stack, "<lambda>"])
            elif isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                inner = [*scopes, _bound_names(child)]
                self._walk(child, inner, [*stack, child.name])
            else:
                if isinstance(child, ast.Call):
                    self._record(child, scopes, stack)
                self._walk(child, scopes, stack)

    def _record(self, call, scopes, stack):
        if not _is_exec_bash(call.func):
            return
        container = _container_expression(call)
        command = _command_expression(call)
        if container is None or command is None:
            return
        if isinstance(container, (ast.List, ast.Tuple, ast.Set, ast.Dict)):
            return
        text = _command_text(command, scopes, self.functions)
        fragment_text = _without_process_match_patterns(text)
        fragments = tuple(step for step in STEP_FRAGMENTS if step in fragment_text)
        helper = STEP_HELPER.search(fragment_text)
        opaque = isinstance(command, ast.Name) and _lookup(command.id, scopes) is None
        self.sites.append(_CallSite(
            line=call.lineno,
            function=".".join(stack) or "<module>",
            command=_text(command),
            text=fragment_text,
            fragments=fragments,
            helper=helper.group(0) if helper else "",
            timeout=_timeout_expression(call),
            opaque=opaque,
        ))

    def observed_fragments(self):
        return {step for site in self.sites for step in site.fragments}

    def opaque_sites(self):
        return [site for site in self.sites if site.opaque]

    def _where(self, site, due, complaint):
        return f"{self.label}:{site.line}: in {site.function!r}, `exec_bash` runs {due!r} {complaint}"

    def missing_timeout(self):
        problems = []
        for site in self.sites:
            absent = site.timeout is None or (
                isinstance(site.timeout, ast.Constant) and site.timeout.value is None
            )
            if site.heavy and absent:
                problems.append(self._where(
                    site, site.due(),
                    f"without a `timeout=` (command {site.command!r})",
                ))
        return problems

    def seconds(self, expression):
        allowed = (
            ast.Expression, ast.Constant, ast.Name, ast.Attribute, ast.BinOp, ast.UnaryOp,
            ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.USub, ast.Load,
        )
        wrapped = ast.Expression(body=expression)
        for node in ast.walk(wrapped):
            if not isinstance(node, allowed):
                return None
        try:
            value = eval(  # noqa: S307 - numeric constants from this source only
                compile(wrapped, "<timeout>", "eval"),
                {"__builtins__": {}},
                self.namespace,
            )
        except Exception:
            return None
        if isinstance(value, bool) or not isinstance(value, int):
            return None
        return value

    def below_floor(self):
        problems = []
        for site in self.sites:
            if not site.heavy or site.timeout is None:
                continue
            seconds = self.seconds(site.timeout)
            if seconds is None:
                problems.append(self._where(
                    site, site.due(),
                    f"with unreadable `timeout={_text(site.timeout)}`",
                ))
            elif seconds < FLOOR_SECONDS:
                problems.append(self._where(
                    site, site.due(),
                    f"with `timeout={_text(site.timeout)}` ({seconds} s), below "
                    f"the {FLOOR_SECONDS} s floor",
                ))
        return problems

    def unlisted_opaque_helpers(self):
        problems = []
        for site in self.opaque_sites():
            key = (self.filename, site.function)
            if key not in OPAQUE_COMMAND_HELPERS:
                problems.append(
                    f"{self.label}:{site.line}: exec_bash takes its command from "
                    f"{site.command!r}, a parameter of {site.function!r}; list it in "
                    "OPAQUE_COMMAND_HELPERS with its call count"
                )
        return problems


def _heavy_timeout_synthetic_controls() -> List[str]:
    source = """
NODE_MIGRATION_TIMEOUT_ONE_RUN_SECONDS = 1200

def node_reapply_script(name):
    '''docstring mentioning node add without running it'''
    return f"bash /repo/gowave-auto.sh node reapply {name}"

class Podman:
    def exec_bash(self, name, script, check=True, timeout=300):
        pass

def run(podman):
    script = node_reapply_script("w1")
    podman.exec_bash("panel", script, check=False)
"""
    problems = []
    lint = _HarnessTimeoutLint(
        source, "synthetic.py", "synthetic.py",
        namespace={"NODE_MIGRATION_TIMEOUT_ONE_RUN_SECONDS": 1200},
    )
    if len(lint.missing_timeout()) != 1:
        problems.append("heavy-timeout lint did not report a closure-held step without timeout")
    budgeted = source.replace(
        'podman.exec_bash("panel", script, check=False)',
        'podman.exec_bash("panel", script, check=False, timeout=NODE_MIGRATION_TIMEOUT_ONE_RUN_SECONDS)',
    )
    if _HarnessTimeoutLint(budgeted, "synthetic.py", "synthetic.py",
                           namespace={"NODE_MIGRATION_TIMEOUT_ONE_RUN_SECONDS": 1200}
                           ).missing_timeout():
        problems.append("heavy-timeout lint reported a step that names its budget")
    short = source.replace(
        'podman.exec_bash("panel", script, check=False)',
        'podman.exec_bash("panel", script, check=False, timeout=300)',
    )
    if not _HarnessTimeoutLint(short, "synthetic.py", "synthetic.py").below_floor():
        problems.append("heavy-timeout lint missed a timeout below the floor")
    method_source = """
class Topology:
    def node_add_script(self, name):
        return f"bash /repo/gowave-auto.sh node add {name}"

    def add_node(self, podman):
        script = self.node_add_script("w1")
        podman.exec_bash("panel", script, check=False, timeout=1200)
"""
    method_lint = _HarnessTimeoutLint(method_source, "synthetic_method.py", "synthetic_method.py")
    if [site.helper for site in method_lint.sites] != ["node_add_script"]:
        problems.append("heavy-timeout lint did not resolve a helper called through an attribute")
    if method_lint.missing_timeout():
        problems.append("heavy-timeout lint rejected a budgeted method-helper call")
    return problems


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
        tmp_dir = artifact_root / "tmp"
        tmp_dir.mkdir()
        archive_fifo = artifact_root / "blocked-runtime.tar.gz"
        os.mkfifo(archive_fifo)
        env = dict(os.environ)
        env["TMPDIR"] = str(tmp_dir)
        child = subprocess.Popen(
            [
                sys.executable, "-m", "tools.run_podman_e2e",
                "--topology", "aio", "--distribution", "debian-13",
                "--artifact-root", str(artifact_root),
                "--runtime-archive", str(archive_fifo),
            ],
            cwd=str(REPO_ROOT), env=env,
        )
        writer_fd = None
        try:
            deadline = time.monotonic() + 15
            while (time.monotonic() < deadline
                   and not any(artifact_root.glob("podman-aio-*"))
                   and child.poll() is None):
                time.sleep(0.05)
            while time.monotonic() < deadline and writer_fd is None and child.poll() is None:
                try:
                    writer_fd = os.open(archive_fifo, os.O_WRONLY | os.O_NONBLOCK)
                except OSError:
                    time.sleep(0.05)
            if not any(artifact_root.glob("podman-aio-*")):
                problems.append("real run_podman_e2e CLI created no run directory for live status")
            if child.poll() is not None:
                problems.append(
                    f"real run_podman_e2e CLI exited {child.returncode} before live status: "
                    f"{child.stderr.read()[-300:] if child.stderr else ''}"
                )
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
            if writer_fd is not None:
                os.close(writer_fd)
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait(timeout=5)
    with tempfile.TemporaryDirectory(prefix="gowave-empty-status-audit-") as raw_empty:
        empty = subprocess.run(
            [sys.executable, "-m", "tools.podman_e2e.live_status",
             "--artifact-root", raw_empty, "--json"],
            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=30,
        )
    try:
        empty_entries = json.loads(empty.stdout or "null")
    except json.JSONDecodeError:
        empty_entries = None
    concurrent_live = (
        empty.returncode == 0
        and isinstance(empty_entries, list)
        and bool(empty_entries)
        and all(isinstance(entry, dict) and entry.get("up") is not None for entry in empty_entries)
    )
    if not concurrent_live and (empty.returncode != 3 or empty_entries != []):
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
    problems.extend(_heavy_timeout_synthetic_controls())
    total_sites = 0
    helper_sites = 0
    fragments_seen = set()
    helper_observations = set()
    opaque_counts: Dict[Tuple[str, str], int] = {}
    for path in sorted((REPO_ROOT / "tools" / "podman_e2e").glob("*.py")):
        if path.name == "__init__.py":
            continue
        source = path.read_text(encoding="utf-8")
        module = importlib.import_module(f"tools.podman_e2e.{path.stem}")
        lint = _HarnessTimeoutLint(source, path.name, f"tools/podman_e2e/{path.name}", vars(module))
        total_sites += len(lint.sites)
        helper_sites += sum(1 for site in lint.sites if site.helper)
        helper_observations.update(
            (path.name, site.function, site.helper) for site in lint.sites if site.helper
        )
        fragments_seen |= lint.observed_fragments()
        problems.extend(lint.missing_timeout())
        problems.extend(lint.below_floor())
        problems.extend(lint.unlisted_opaque_helpers())
        for site in lint.opaque_sites():
            key = (path.name, site.function)
            opaque_counts[key] = opaque_counts.get(key, 0) + 1
    for key, (expected, _reason) in OPAQUE_COMMAND_HELPERS.items():
        actual = opaque_counts.get(key, 0)
        if actual != expected:
            problems.append(
                f"{key[0]}: {key[1]!r} is listed in OPAQUE_COMMAND_HELPERS for {expected} "
                f"opaque exec_bash call(s), but the harness has {actual}"
            )
    if not {"node add", "node reapply"} <= fragments_seen:
        problems.append(
            "the heavy-timeout lint no longer reaches Node steps: "
            f"saw {sorted(fragments_seen)}"
        )
    expected_helpers = {
        ("topology.py", "_install", "install_script"),
        ("topology.py", "node_add", "node_add_script"),
        ("multi_node.py", "node_core_control", "node_add_script"),
    }
    missing_helpers = sorted(expected_helpers - helper_observations)
    if missing_helpers:
        problems.append(
            "the heavy-timeout lint no longer resolves method-helper exec_bash sites: "
            f"{missing_helpers}"
        )
    if total_sites < 100 or helper_sites == 0:
        problems.append(
            f"the heavy-timeout lint inspected only {total_sites} exec_bash call(s) "
            f"with {helper_sites} helper site(s)"
        )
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
        context.environment = {
            "product": {
                "product_source_kind": "runtime",
                "product_commit": "a" * 40,
                "runtime_archive_sha256": "b" * 64,
                "runtime_manifest_sha256": "c" * 64,
            },
        }
        runner = Runner(context)
        runner.add(Case("AIO-INSTALL", "aio", lambda ctx: {}))
        runner.add(Case("AIO-DP-REALITY-xray", "aio", lambda ctx: {}))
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

        reference = subprocess.run(
            [sys.executable, "-m", "tools.podman_e2e.result_v2", "validate",
             "--result", str(result_path), "--expected", str(expected_path)],
            cwd=str(REPO_ROOT), capture_output=True, text=True, timeout=60,
        )
        if reference.returncode != 0:
            return [
                "result_v2 rejected the untouched reference PASS: "
                f"{reference.stderr[-400:] or reference.stdout[-400:]}"
            ]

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

        def filters(res, _exp):
            res["plan"]["filters"] = ["ONLY-ONE"]

        def reused(res, _exp):
            res["plan"]["reused"] = True
            res["reused"] = True

        def wrong_candidate(res, _exp):
            res["candidate"]["product_commit"] = "b" * 40

        def duplicate_journey(res, _exp):
            res["journeys"].append(json.loads(json.dumps(res["journeys"][0])))

        def missing_field(res, _exp):
            res["plan"].pop("topology", None)

        def skipped_step(res, _exp):
            step = res["journeys"][0]["steps"][0]
            step["status"] = "SKIP"
            step["executed"] = False

        def not_applicable_step(res, _exp):
            step = res["journeys"][0]["steps"][0]
            step["status"] = "NOT_APPLICABLE"
            step["executed"] = False

        def missing_step(res, _exp):
            res["journeys"][0]["steps"] = []

        def duplicate_step(res, _exp):
            steps = res["journeys"][0]["steps"]
            steps.append(json.loads(json.dumps(steps[0])))

        def _tuple_step(res):
            for journey in res.get("journeys") or []:
                for step in journey.get("steps") or []:
                    if step.get("tuples"):
                        return step
            raise AssertionError("the reference result has no recorded tuple")

        def missing_tuple(res, _exp):
            _tuple_step(res)["tuples"] = []

        def duplicate_tuple(res, _exp):
            step = _tuple_step(res)
            step["tuples"].append(json.loads(json.dumps(step["tuples"][0])))

        def wrong_cell(res, _exp):
            res["execution"]["cell_id"] = "foreign-cell"

        def old_run_attempt(res, exp):
            res["execution"]["ci_run_attempt"] = "1"
            exp["execution"]["ci_run_attempt"] = "2"

        def reused_from(res, _exp):
            res["plan"]["reused_from"] = "podman-aio-previous"
            res["reused_from"] = "podman-aio-previous"

        def wrong_catalog(res, _exp):
            res["plan"]["catalog_sha256"] = "0" * 64

        def wrong_options(res, _exp):
            res["plan"]["options"] = {"unexpected": True}

        def wrong_digest(res, _exp):
            res["candidate"]["runtime_archive_sha256"] = "d" * 64

        def wrong_distribution(res, _exp):
            res["plan"]["distribution"] = "ubuntu-24.04"

        mutate("missing", missing_journey)
        mutate("blocked", blocked_step)
        mutate("selected", selected_mode)
        mutate("incomplete", incomplete)
        mutate("blocked_journey", best_effort_journey)
        mutate("filters", filters)
        mutate("reused", reused)
        mutate("wrong_candidate", wrong_candidate)
        mutate("duplicate_journey", duplicate_journey)
        mutate("missing_field", missing_field)
        mutate("skipped_step", skipped_step)
        mutate("not_applicable_step", not_applicable_step)
        mutate("missing_step", missing_step)
        mutate("duplicate_step", duplicate_step)
        mutate("missing_tuple", missing_tuple)
        mutate("duplicate_tuple", duplicate_tuple)
        mutate("wrong_cell", wrong_cell)
        mutate("old_run_attempt", old_run_attempt)
        mutate("reused_from", reused_from)
        mutate("wrong_catalog", wrong_catalog)
        mutate("wrong_options", wrong_options)
        mutate("wrong_digest", wrong_digest)
        mutate("wrong_distribution", wrong_distribution)
    return problems


#: Environment carried across `sudo` into the pre-push CLI fixture: Python import
#: root and bytecode suppression, plus git config env values (including
#: `safe.directory=*`, because the root probe reads a runner-owned fixture).
PRE_PUSH_ROOT_ENV = (
    "PYTHONPATH",
    "PYTHONDONTWRITEBYTECODE",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_CONFIG_GLOBAL",
    "GIT_CONFIG_COUNT",
    "GIT_CONFIG_KEY_0",
    "GIT_CONFIG_VALUE_0",
)


def _pre_push_root_prefix(env: Dict[str, str]) -> Tuple[Optional[List[str]], Optional[List[str]]]:
    """Commands that run a fixture CLI as root without leaking env into argv.

    Ubuntu 24.04 restricts unprivileged user namespaces, so `unshare -r` is only
    used when its real probe succeeds; otherwise the runner's passwordless sudo
    is used, with explicit `env` assignments (never secrets) and a cleanup
    command for fixture artifacts created as root.
    """
    if os.geteuid() == 0:
        return [], None
    unshare = ["unshare", "-r"]
    try:
        probe = subprocess.run([*unshare, "true"], capture_output=True, timeout=30)
        if probe.returncode == 0:
            return unshare, None
    except (OSError, subprocess.TimeoutExpired):
        pass
    sudo = ["sudo", "-n"]
    try:
        probe = subprocess.run([*sudo, "true"], capture_output=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None, None
    if probe.returncode != 0:
        return None, None
    assignments = [f"{key}={env[key]}" for key in PRE_PUSH_ROOT_ENV if key in env]
    return [*sudo, "env", *assignments], [*sudo, "rm", "-rf"]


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
            "GIT_CONFIG_COUNT": "1", "GIT_CONFIG_KEY_0": "safe.directory",
            "GIT_CONFIG_VALUE_0": "*",
            "PYTHONPATH": str(repo),
            "PYTHONDONTWRITEBYTECODE": "1",
        })
        for command in (["init", "-q", "-b", "main"], ["add", "."], ["commit", "-qm", "fixture"]):
            subprocess.run(["git", *command], cwd=repo, check=True, capture_output=True, env=env)
        (repo / "README.md").write_text("# fixture\ndirty\n", encoding="utf-8")
        prefix, cleanup = _pre_push_root_prefix(env)
        if prefix is None:
            problems.append(
                "the pre-push CLI check needs root, working user namespaces or passwordless sudo"
            )
            return problems
        try:
            try:
                dirty = subprocess.run(
                    [*prefix, sys.executable, "-B", "-m", "tools.pre_push_e2e"],
                    cwd=repo, capture_output=True, text=True, env=env, timeout=60,
                )
            except OSError as error:
                problems.append(
                    "the pre-push CLI check needs root, working user namespaces or passwordless "
                    f"sudo; the privileged launcher failed: {error}"
                )
                return problems
            if dirty.returncode != 1 or "README.md" not in dirty.stderr:
                problems.append(f"dirty tree CLI: exit={dirty.returncode} stderr={dirty.stderr[-400:]!r}")
            records = sorted((repo / "artifacts" / "pre-push").glob("pre-push-*.json"))
            if not records:
                problems.append("the dirty-tree refusal wrote no run record")
            else:
                record = json.loads(records[-1].read_text(encoding="utf-8"))
                if record.get("verdict") != "blocked-dirty" or record.get("dirty_paths") != ["README.md"]:
                    problems.append(f"dirty-tree record is {record}")
            try:
                override = subprocess.run(
                    [*prefix, sys.executable, "-B", "-m", "tools.pre_push_e2e", "--allow-dirty"],
                    cwd=repo, capture_output=True, text=True, env=env, timeout=60,
                )
            except OSError as error:
                problems.append(
                    "the pre-push override CLI check needs root, working user namespaces or "
                    f"passwordless sudo; the privileged launcher failed: {error}"
                )
                return problems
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
        finally:
            if cleanup is not None:
                subprocess.run(
                    [*cleanup, str(repo / "artifacts")],
                    capture_output=True, timeout=60,
                )
    return problems


def check_bootstrap_result_marker() -> List[str]:
    """The real progress filter must pass GOWAVE_NODE_RESULT through tee intact."""
    from modules.egress import parse_node_result

    problems: List[str] = []
    with tempfile.TemporaryDirectory(prefix="gowave-bootstrap-marker-") as raw:
        root = Path(raw)
        captured = root / "node-result.log"
        script = r'''
set -Eeuo pipefail
source "$1/modules/ssh_bootstrap.sh"
printf '%s\n' \
  'ordinary line' \
  'GOWAVE_NODE_RESULT {"egressIp":"203.0.113.10","exitCode":0}' \
  'GOWAVE_NODE_RESULT not-json' \
  | ssh_bootstrap_node_progress node.example.invalid 5 \
  | tee "$2" >/dev/null
'''
        finished = subprocess.run(
            ["bash", "-c", script, "bash", str(REPO_ROOT), str(captured)],
            capture_output=True, text=True, timeout=30,
        )
        if finished.returncode != 0:
            problems.append(
                f"bootstrap progress pipeline exited {finished.returncode}: "
                f"{finished.stderr[-400:]}"
            )
        elif not captured.is_file():
            problems.append("bootstrap progress pipeline wrote no teed output")
        else:
            text = captured.read_text(encoding="utf-8")
            if "ordinary line" not in text:
                problems.append("bootstrap progress filter dropped an ordinary line")
            if parse_node_result(text) != "203.0.113.10":
                problems.append(
                    "GOWAVE_NODE_RESULT did not survive the progress filter and tee: "
                    f"{text!r}"
                )
    return problems


def _security_audit_report(role: str, host_id: str, observed: datetime) -> dict:
    verified = {
        "policy": "required", "status": "verified", "reason_code": "VERIFIED",
        "recovery": "not-needed", "evidence_codes": ["AUDIT"],
    }
    return {
        "schema_version": 1,
        "host_id": host_id,
        "role": role,
        "installer_revision": "audit",
        "observed_at": observed.isoformat().replace("+00:00", "Z"),
        "controls": {
            "firewall": dict(verified),
            "ssh_protection": dict(verified),
            "security_updates": dict(verified),
            "dot": {
                "policy": "off", "status": "skipped", "reason_code": "DISABLED",
                "recovery": "not-needed", "evidence_codes": [],
            },
        },
    }


def check_security_report_aggregation() -> List[str]:
    """The real aggregate CLI refuses stale Node reports and records fetch_failed."""
    problems: List[str] = []
    with tempfile.TemporaryDirectory(prefix="gowave-security-audit-") as raw:
        root = Path(raw)
        node_dir = root / "nodes"
        node_dir.mkdir(mode=0o700)
        now = datetime.now(timezone.utc)

        def write_report(path: Path, document: dict) -> None:
            path.write_text(json.dumps(document), encoding="utf-8")
            path.chmod(0o600)

        panel = root / "panel.json"
        write_report(panel, _security_audit_report("panel-only", "panel-1", now))
        write_report(node_dir / "0.json", _security_audit_report("node", "node-1", now))
        write_report(
            node_dir / "2.json",
            _security_audit_report("node", "node-2", now - timedelta(seconds=600)),
        )

        def aggregate(aggregate_path: Path, nodes: list) -> subprocess.CompletedProcess:
            env = dict(os.environ)
            env["PYTHONPATH"] = str(REPO_ROOT)
            env["PYTHONDONTWRITEBYTECODE"] = "1"
            return subprocess.run(
                [
                    sys.executable, "-m", "modules.security_report", "--aggregate",
                    "--panel", str(panel), "--nodes", str(node_dir),
                    "--path", str(aggregate_path), "--owner-uid", str(os.getuid()),
                ],
                cwd=str(REPO_ROOT), env=env, input=json.dumps({"nodes": nodes}),
                capture_output=True, text=True, timeout=30,
            )

        fresh_path = root / "aggregate-fresh.json"
        fresh = aggregate(fresh_path, [{"name": "node-1", "file": "0.json"}])
        if fresh.returncode != 0 or not fresh_path.is_file():
            problems.append(f"fresh security aggregate failed: {fresh.stdout!r} {fresh.stderr!r}")
        else:
            document = json.loads(fresh_path.read_text(encoding="utf-8"))
            if document.get("readiness") != "ready":
                problems.append(f"fresh security aggregate readiness is {document.get('readiness')!r}")

        missing_path = root / "aggregate-missing.json"
        missing = aggregate(missing_path, [{"name": "node-missing", "file": "1.json"}])
        if missing.returncode == 0 or not missing_path.is_file():
            problems.append(
                "aggregate with an unavailable Node report did not fail closed: "
                f"exit={missing.returncode} {missing.stdout!r} {missing.stderr!r}"
            )
        else:
            document = json.loads(missing_path.read_text(encoding="utf-8"))
            entry = (document.get("nodes") or {}).get("node-missing") or {}
            if entry.get("status") != "fetch_failed" or entry.get("reason_code") != "NODE_READBACK_FAILED":
                problems.append(f"unavailable Node report is recorded as {entry!r}")

        stale_path = root / "aggregate-stale.json"
        stale = aggregate(stale_path, [{"name": "node-2", "file": "2.json"}])
        payload = {}
        try:
            payload = json.loads((stale.stdout or "{}").strip().splitlines()[-1])
        except (ValueError, IndexError):
            pass
        if (
            stale.returncode == 0
            or payload.get("status") != "refused"
            or "stale" not in stale.stderr
            or stale_path.exists()
        ):
            problems.append(
                "stale Node security report was not refused: "
                f"exit={stale.returncode} stdout={stale.stdout!r} stderr={stale.stderr!r}"
            )
    return problems


def check_traffic_capture_parser() -> List[str]:
    """tcpdump's singular one-packet summary must parse as a real capture."""
    from tools.live_vps import traffic

    problems: List[str] = []
    for summary, expected in (
        ("SUMMARY 1 packet captured\nSOURCE 192.0.2.1 1\n", 1),
        ("SUMMARY 2 packets captured\nSOURCE 192.0.2.1 2\n", 2),
    ):
        parsed = traffic.parse_ingress_evidence(summary)
        if not parsed or parsed.get("captured") != expected:
            problems.append(
                f"traffic parser rejected {summary.splitlines()[0]!r}: {parsed!r}"
            )
    absent = traffic.parse_ingress_evidence("SUMMARY absent\n")
    if absent is not None:
        problems.append(f"traffic parser accepted an absent tcpdump summary: {absent!r}")
    return problems


def main(argv: List[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--self-check", action="store_true")
    parser.parse_args(argv)
    problems: List[str] = []
    problems.extend(check_result_v2_blocked_and_summary())
    problems.extend(check_result_v2_refusals())
    problems.extend(check_traffic_capture_parser())
    problems.extend(check_security_report_aggregation())
    problems.extend(check_bootstrap_result_marker())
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
