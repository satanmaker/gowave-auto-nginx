"""Shared result model and runner for the full product Podman E2E.

Result states are distinct and never collapsed: PASS, FAIL, BLOCKED, SKIP,
NOT_APPLICABLE, INCOMPLETE. An unexpected SKIP/BLOCKED or budget exhaustion is
a suite failure, never a green result.
"""
from __future__ import annotations

import ctypes
import json
import os
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
import traceback
import uuid
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Callable, Dict, Iterable, List, Optional

from tools.live_vps.redaction import redact, register_secret
from tools.podman_e2e import catalog as catalog_data
from tools.podman_e2e import groups
from tools.podman_e2e import result_v2

PASS = "PASS"
FAIL = "FAIL"
BLOCKED = "BLOCKED"
SKIP = "SKIP"
NOT_APPLICABLE = "NOT_APPLICABLE"
INCOMPLETE = "INCOMPLETE"

FAILING_STATES = {FAIL, BLOCKED, INCOMPLETE}

#: How much of a case message the compact summary keeps. ``result.json`` carries
#: the whole thing; the summary is what a person and an agent read first, and an
#: unbounded message would make it as large as the file it summarizes.
SUMMARY_MESSAGE_LIMIT = 400


def repository_state(checkout: Optional[Path] = None) -> Dict[str, str]:
    """The commit and tree state the run is measuring, recorded with its result.

    A run is only evidence for the code it started on, and a run started before a
    fix cannot contain it. Recording the revision makes that comparison a fact in
    the artifact instead of a timestamp argument — the checkout is declared safe
    because ``sudo`` runs the suite as root inside an operator-owned tree, and a
    missing git is reported as an unknown revision rather than failing the run.
    """
    root = checkout or Path(__file__).resolve().parent.parent.parent

    def git(*args: str) -> str:
        try:
            completed = subprocess.run(
                ["git", "-c", f"safe.directory={root}", "-C", str(root), *args],
                capture_output=True, text=True, check=False, timeout=60,
            )
        except (OSError, subprocess.SubprocessError):
            return ""
        return completed.stdout.strip() if completed.returncode == 0 else ""

    commit = git("rev-parse", "HEAD")
    if not commit:
        return {"commit": "unknown", "tree": "unknown"}
    dirty = bool(git("status", "--porcelain", "--untracked-files=no"))
    return {"commit": commit, "tree": "dirty" if dirty else "clean"}


def operator_identity(artifact_root: Path) -> Optional[tuple[int, int]]:
    """The uid and gid the run's artifacts belong to.

    ``SUDO_UID``/``SUDO_GID`` are absent when the suite is started from a root
    login shell instead of ``sudo <command>``, which is how the second
    Multi-Node run came out root-owned. The owner of the artifact root is the
    same operator in that case, and when that owner is root itself the run
    leaves ownership alone.

    ``sudo`` invoked from a root shell reports ``SUDO_UID=0``: there the
    credentials name root, handing the tree back to root would change nothing,
    so they are ignored exactly like absent ones.
    """
    uid = os.environ.get("SUDO_UID")
    gid = os.environ.get("SUDO_GID")
    if uid and gid and int(uid) != 0:
        return int(uid), int(gid)
    try:
        owned = artifact_root.stat()
    except OSError:
        return None
    if owned.st_uid == 0:
        return None
    return owned.st_uid, owned.st_gid


def hand_back_artifacts(path: Path, operator: Optional[tuple[int, int]]) -> None:
    """Give the operator who invoked the suite the artifacts a root run produced.

    Root is needed for Podman, but the run's output is a developer artifact: a
    0700 tree owned by root would leave the person who asked for the evidence
    unable to read it, which is exactly what happened to the first Multi-Node
    run. Outside ``sudo`` the function is a no-op and ownership never changes.
    """
    if os.geteuid() != 0 or operator is None:
        return
    uid, gid = operator
    targets = [path, *path.rglob("*")] if path.is_dir() else [path]
    for target in targets:
        try:
            os.chown(target, uid, gid)
        except OSError:
            continue


@dataclass
class CaseResult:
    id: str
    topology: str
    status: str
    duration: float = 0.0
    message: str = ""
    evidence: Dict[str, Any] = field(default_factory=dict)
    evidence_files: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "id": self.id,
            "topology": self.topology,
            "status": self.status,
            "duration": round(self.duration, 3),
            "message": redact(self.message),
            "evidence": {key: redact(str(value)) for key, value in self.evidence.items()},
            "evidence_files": list(self.evidence_files),
        }


@dataclass
class Case:
    id: str
    topology: str
    run: Callable[["RunContext"], Optional[Dict[str, Any]]]
    timeout_seconds: int = 300
    incomplete_on_timeout: bool = False
    depends_on: List[str] = field(default_factory=list)
    prepare: Optional[Callable[[], Any]] = None


def _enable_subreaper() -> None:
    """Let orphaned descendants reparent to us so a timeout can reap them."""
    if not sys.platform.startswith("linux"):
        return
    try:
        library = ctypes.CDLL(None)
        library.prctl(36, 1, 0, 0, 0)  # PR_SET_CHILD_SUBREAPER
    except (OSError, AttributeError):
        pass


def _reap_conmon() -> None:
    # The subreaper adopts Podman's detached monitors. Never consume a Popen child's status.
    for children in Path('/proc/self/task').glob('*/children'):
        try:
            pids = children.read_text().split()
        except OSError:
            continue
        for pid in pids:
            try:
                fields = Path(f'/proc/{pid}/stat').read_text().split()
                if fields[1:4] == ['(conmon)', 'Z', str(os.getpid())]:
                    os.waitpid(int(pid), os.WNOHANG)
            except OSError:
                continue


def _descendant_pids(root_pid: Optional[int] = None) -> List[int]:
    root = os.getpid() if root_pid is None else root_pid
    parents: Dict[int, List[int]] = {}
    try:
        entries = os.listdir("/proc")
    except OSError:
        return []
    for entry in entries:
        if not entry.isdigit():
            continue
        try:
            text = Path(f"/proc/{entry}/stat").read_text(encoding="utf-8")
        except OSError:
            continue
        closing = text.rfind(")")
        if closing < 0:
            continue
        fields = text[closing + 2:].split()
        if len(fields) < 2:
            continue
        try:
            parent = int(fields[1])
            child = int(entry)
        except ValueError:
            continue
        parents.setdefault(parent, []).append(child)
    found: List[int] = []
    stack = [root]
    while stack:
        current = stack.pop()
        for child in parents.get(current, []):
            found.append(child)
            stack.append(child)
    return found


def wait_for_descendants_to_exit(grace_seconds: float) -> List[int]:
    deadline = time.monotonic() + grace_seconds
    while time.monotonic() < deadline:
        if not _descendant_pids():
            return []
        time.sleep(min(0.02, max(0.0, deadline - time.monotonic())))
    return _descendant_pids()


def _terminate_descendants(grace_seconds: float = 0.5) -> List[int]:
    """Terminate every process left behind by a timed-out case."""
    pids = _descendant_pids()
    if not pids:
        return []
    for pid in pids:
        try:
            os.kill(pid, signal.SIGTERM)
        except (ProcessLookupError, PermissionError):
            pass
    remaining = wait_for_descendants_to_exit(grace_seconds)
    for pid in remaining:
        try:
            os.kill(pid, signal.SIGKILL)
        except (ProcessLookupError, PermissionError):
            pass
    for pid in sorted(set(pids) | set(remaining)):
        try:
            os.waitpid(pid, os.WNOHANG)
        except (ChildProcessError, OSError):
            pass
    return sorted(set(pids) | set(remaining))


class BudgetExhausted(Exception):
    pass


class HarnessLimit(Exception):
    """A container command outlasted the ceiling the harness gave it.

    Reported as INCOMPLETE rather than FAIL: the command was not allowed to
    finish, so what the case saw cannot decide anything about the product. The
    message names the command and the ceiling, because the limit is a fact about
    the harness and the operator has to be able to see which one fired.
    """

    def __init__(self, command: str, ceiling: float) -> None:
        super().__init__(f"{command} did not finish within {ceiling:.0f}s")
        self.command = command
        self.ceiling = ceiling


class CaseBlocked(Exception):
    """The case could not observe the product because its prerequisite failed.

    Reported as BLOCKED rather than FAIL: collapsing the two would turn one real
    defect (say, a failed install) into six invented ones.
    """


class CaseIncomplete(Exception):
    """The case observed something that cannot decide the question either way.

    Reported as INCOMPLETE rather than FAIL: a refusal with no working control
    beside it is not evidence that a policy denied anything, and calling it a
    product failure would invent a defect the evidence does not name.
    """


class CaseTimeout(Exception):
    pass


class CaseNotApplicable(Exception):
    """The environment does not contain the subject the case would judge.

    Distinct from INCOMPLETE (the subject was observed, but what was seen cannot
    decide the question) and from SKIP (a declared case that was not executed):
    here there is nothing to observe, and saying so is not a failure of the
    product. A run made only of these proves nothing and is not green either.
    """


class RunAborted(Exception):
    def __init__(self, signum: int) -> None:
        super().__init__(f"run aborted by {signal.Signals(signum).name}")
        self.signum = signum


def _raise_case_timeout(signum: int, frame: Any) -> None:
    raise CaseTimeout("case exceeded its declared timeout")


def _raise_run_aborted(signum: int, frame: Any) -> None:
    raise RunAborted(signum)


class RunContext:
    """Run-scoped identity, artifact directory, and evidence helpers."""

    def __init__(
        self,
        topology: str,
        artifact_root: Path,
        budget_seconds: int,
        run_id: Optional[str] = None,
        labels: Optional[Dict[str, str]] = None,
        distribution: Optional[str] = None,
        reused_from: Optional[str] = None,
        keep: bool = False,
        secret_dir: Optional[Path] = None,
        campaign_id: Optional[str] = None,
        cell_id: Optional[str] = None,
        options: Optional[Dict[str, Any]] = None,
        selection_mode: str = "full",
        filters: Optional[List[str]] = None,
    ) -> None:
        self.topology = topology
        # The distribution is a fact about the hosts, not about the suite: a run
        # that installed nothing (a unit test, a report probe) has none, and the
        # summary then says nothing instead of naming a default it never used.
        self.distribution = distribution
        # The id of the earlier kept run whose hosts this run executes against.
        # A run with one is never a full suite, so the artifact says so; it is
        # ``None`` for every ordinary run, which installs its own hosts.
        self.reused_from = reused_from
        self.run_id = run_id or f"podman-{topology}-{time.strftime('%Y%m%dT%H%M%S')}-{uuid.uuid4().hex[:8]}"
        self.artifact_dir = artifact_root / self.run_id
        self.artifact_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.operator = operator_identity(artifact_root)
        self.campaign_id = (
            campaign_id or os.environ.get("GOWAVE_E2E_CAMPAIGN_ID") or uuid.uuid4().hex
        )
        self.ci_run_id = os.environ.get("GITHUB_RUN_ID") or None
        self.ci_run_attempt = os.environ.get("GITHUB_RUN_ATTEMPT") or None
        self.cell_id = cell_id or f"{self.run_id}-{uuid.uuid4().hex[:8]}"
        self.options: Dict[str, Any] = dict(options or {})
        self.selection_mode = selection_mode
        self.filters: List[str] = list(filters or [])
        self.expected_execution: Optional[Dict[str, Any]] = None
        self.expected_from_catalog = False
        self.client_build_context: Optional[Path] = None
        self.prepared_tools: Optional[Dict[str, Any]] = None
        self.prepared_clients: List[Dict[str, Any]] = []
        self.client_cache_dir: Optional[Path] = None
        # The tree is readable as it is produced, not only when the run ends:
        # an operator watching a long run needs the evidence before the verdict.
        hand_back_artifacts(self.artifact_dir, self.operator)
        self.budget_seconds = budget_seconds
        self.started = time.monotonic()
        self.labels = {"gowave.e2e.run": self.run_id, "gowave.e2e.topology": topology}
        self.labels.update(labels or {})
        self.cleanup_actions: List[Callable[[], None]] = []
        self.environment: Dict[str, Any] = {}
        # Runtime mode supplies the product as verified archive bytes, so the
        # container's /repo is not this checkout and the test-only probes move
        # to their own mount. Both stay ``None`` for a source-tree run.
        self.product_root: Optional[Path] = None
        self.harness_root: Optional[Path] = None
        # Every evidence file is listed here as it is written, so a case result can
        # name the files it produced instead of only inlining their content.
        self.evidence_files: List[str] = []
        # ``keep`` is the switch behind ``--keep`` and behind an adopted run: the
        # resources this context touches still belong to a cell someone needs, so
        # the exit-time cleanup is not registered for them.
        self.keep_resources = bool(keep)
        # Secrets never live under artifact_dir: artifacts are retained and shared.
        # An adopting run is handed the kept run's directory because the running
        # containers mount it — the payloads they read and the CA they trust are
        # files inside it — and it never removes a directory it did not create.
        if secret_dir is not None:
            self.secret_dir = Path(secret_dir)
            self.owns_secret_dir = False
        else:
            self.secret_dir = Path(tempfile.mkdtemp(prefix=f"gowave-e2e-{self.run_id}-"))
            self.owns_secret_dir = not self.keep_resources
        self.secret_dir.chmod(0o700)
        if self.owns_secret_dir:
            self.add_cleanup(lambda: shutil.rmtree(self.secret_dir, ignore_errors=True))
        self._previous_signal_handlers: Dict[int, Any] = {}
        self._case_deadline: Optional[float] = None

    def install_signal_handlers(self) -> None:
        """Turn interruption and terminal loss into an abort with cleanup and reporting."""
        if not self._main_thread():
            return
        for signum in (signal.SIGINT, signal.SIGTERM, signal.SIGHUP):
            if signum in self._previous_signal_handlers:
                continue
            self._previous_signal_handlers[signum] = signal.getsignal(signum)
            signal.signal(signum, _raise_run_aborted)

    def restore_signal_handlers(self) -> None:
        for signum, handler in self._previous_signal_handlers.items():
            signal.signal(signum, handler)
        self._previous_signal_handlers.clear()

    @staticmethod
    def _main_thread() -> bool:
        return threading.current_thread() is threading.main_thread()

    def elapsed(self) -> float:
        return time.monotonic() - self.started

    def remaining(self) -> float:
        return self.budget_seconds - self.elapsed()

    def set_case_deadline(self, deadline: Optional[float]) -> None:
        """Record the active case's monotonic deadline while the runner executes it."""
        self._case_deadline = deadline

    def case_remaining(self) -> Optional[float]:
        """Seconds left in the active case's declared timeout, or None outside a case."""
        if self._case_deadline is None:
            return None
        return self._case_deadline - time.monotonic()

    def add_cleanup(self, action: Callable[[], None]) -> None:
        self.cleanup_actions.append(action)

    def resource_name(self, prefix: str) -> str:
        """Run-scoped resource name so parallel runs and stale runs never collide."""
        return f"{prefix}-{self.run_id.rsplit('-', 1)[-1]}"

    def write_secret(self, name: str, value: str) -> Path:
        """Materialize a secret as a 0600 file owned by the run and registered for redaction."""
        if "/" in name or name.startswith("."):
            raise ValueError(f"secret name must be a plain file name: {name!r}")
        path = self.secret_dir / name
        tmp = path.with_name(f".{name}.tmp")
        tmp.write_text(value, encoding="utf-8")
        tmp.chmod(0o600)
        os.replace(tmp, path)
        register_secret(value)
        return path

    def evidence_text(self, name: str, text: str) -> Path:
        path = self.artifact_dir / "evidence" / name
        path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        path.write_text(redact(text), encoding="utf-8")
        path.chmod(0o600)
        hand_back_artifacts(path, self.operator)
        relative = str(path.relative_to(self.artifact_dir))
        if relative not in self.evidence_files:
            self.evidence_files.append(relative)
        return path

    def run_cleanup(self) -> List[str]:
        failures = []
        for action in reversed(self.cleanup_actions):
            try:
                action()
            except Exception as exc:  # cleanup failure must be visible
                failures.append(f"{type(exc).__name__}: {exc}")
        return failures


class Runner:
    def __init__(self, context: RunContext) -> None:
        self.context = context
        self.cases: List[Case] = []
        self.results: List[CaseResult] = []
        # Every case whose body was started, in the order it started. A declared
        # case that the budget or an abort left unrun is reported INCOMPLETE, so
        # the results alone cannot tell "ran and did not decide" from "never ran";
        # the compact summary needs that difference.
        self.executed: List[str] = []
        # Failure collectors are registered by the entrypoint instead of the
        # runner: collection needs Podman, while the runner stays a result
        # machine a unit test can drive without one.
        self.failure_hooks: List[Callable[[CaseResult], None]] = []
        self.required_groups: List[str] = []
        self._groups_applied = False
        self._diagnosed = False
        self._pending_abort = ""
        self.windows: Dict[str, Dict[str, Any]] = {}
        self._utc_anchor = 0.0
        self.started_at = ""
        self.finished_at = ""
        self.completed = True
        self._repository: Optional[Dict[str, str]] = None
        self._candidate: Optional[Dict[str, Any]] = None
        self._tools: Optional[Dict[str, Any]] = None

    def add(self, case: Case) -> None:
        self.cases.append(case)

    def _prepare_expected(self) -> Dict[str, Any]:
        _enable_subreaper()
        prepared_at = result_v2.utc_now()
        self._repository = repository_state()
        self._candidate = result_v2.candidate_identity(
            self._repository, self.context.environment
        )
        self._tools = result_v2.build_tools_identity(
            str(self._candidate.get("harness_commit") or "unknown"),
            self.context.harness_root,
        )
        prepared_tools = getattr(self.context, "prepared_tools", None)
        if prepared_tools is not None and prepared_tools != self._tools:
            raise RuntimeError(
                "prepared tools identity no longer matches the current pins or receiver files"
            )
        if self.context.expected_execution is None:
            options = dict(getattr(self.context, "options", {}) or {})
            if getattr(self.context, "expected_from_catalog", False):
                journeys = result_v2.catalog_journeys(
                    self.context.topology, options, selection_mode=self.context.selection_mode,
                )
            else:
                journeys = result_v2.catalog_journeys(
                    self.context.topology,
                    options,
                    journey_ids=[case.id for case in self.cases],
                )
            self.context.expected_execution = result_v2.build_expected_execution(
                topology=self.context.topology,
                distribution=self.context.distribution,
                options=options,
                campaign_id=self.context.campaign_id,
                cell_id=self.context.cell_id,
                candidate=self._candidate,
                tools=self._tools,
                ci_run_id=self.context.ci_run_id,
                ci_run_attempt=self.context.ci_run_attempt,
                budget_seconds=self.context.budget_seconds,
                selection_mode=self.context.selection_mode,
                filters=self.context.filters,
                reused=bool(self.context.reused_from),
                reused_from=self.context.reused_from,
                journeys=journeys,
                window_not_before=prepared_at,
            )
        path = result_v2.write_expected_execution(
            self.context.artifact_dir, self.context.expected_execution
        )
        hand_back_artifacts(path, self.context.operator)
        return self.context.expected_execution

    def require_group(self, group: str) -> None:
        """Declare a set of case ids this run must contain and pass.

        A case can be dropped from a suite by an ordinary edit and the remaining
        run still reports PASS; naming the group makes that loss a red verdict
        and records the audit in ``result.json``. The declaration is validated
        here rather than at report time so a typo fails before the install.
        """
        groups.required_ids(group, self.context.topology)
        self.required_groups.append(group)

    def on_failure(self, hook: Callable[[CaseResult], None]) -> None:
        """Register a collector that runs for every non-green case, before cleanup."""
        self.failure_hooks.append(hook)

    def _utc_at(self, instant: float) -> str:
        # Wall clock corrections must not invert an observation window during a run.
        stamp = self._utc_anchor + (instant - self.context.started)
        return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(stamp))

    def execute(self) -> int:
        self.context.install_signal_handlers()
        self._prepare_expected()
        self._utc_anchor = time.time()
        self.context.started = time.monotonic()
        self.started_at = self._utc_at(self.context.started)
        unexecuted: List[Case] = []
        abort_message = ""
        try:
            for index, case in enumerate(self.cases):
                if self.context.remaining() <= 0:
                    unexecuted = list(self.cases[index:])
                    break
                blocked_by = [
                    dependency
                    for dependency in (case.depends_on or [])
                    if self._status_by_id().get(dependency) != PASS
                ]
                if blocked_by:
                    started = time.monotonic()
                    evidence_before = len(self.context.evidence_files)
                    result = CaseResult(
                        case.id,
                        case.topology,
                        BLOCKED,
                        message=(
                            f"{case.id}: blocked by prerequisite not PASS: "
                            + ", ".join(blocked_by)
                        ),
                    )
                    self.results.append(self._finish_result(result, started, evidence_before))
                    continue
                self.executed.append(case.id)
                started = time.monotonic()
                evidence_before = len(self.context.evidence_files)
                try:
                    # Stand preparation spends the cell budget, not the probe's
                    # own timeout, and creates no separate case or verdict.
                    if case.prepare is not None:
                        timeout, capped_by_budget = self.context.remaining(), True
                        if timeout <= 0:
                            raise BudgetExhausted("runtime budget exhausted before preparation")
                        self._arm_timeout(timeout)
                        try:
                            case.prepare()
                        finally:
                            self._disarm_timeout()
                    timeout, capped_by_budget = self._case_timeout(case)
                    if timeout <= 0:
                        raise BudgetExhausted("runtime budget exhausted before case execution")
                    case_deadline = time.monotonic() + case.timeout_seconds if case.timeout_seconds > 0 else None
                    self.context.set_case_deadline(case_deadline)
                    self._arm_timeout(timeout)
                    try:
                        evidence = case.run(self.context) or {}
                    finally:
                        self._disarm_timeout()
                        self.context.set_case_deadline(None)
                    result = CaseResult(case.id, case.topology, PASS, evidence=evidence)
                except RunAborted as exc:
                    abort_message = str(exc)
                    unexecuted = list(self.cases[index + 1:])
                    result = CaseResult(case.id, case.topology, INCOMPLETE, message=abort_message)
                    # No diagnostics here: the operator asked the run to stop, so
                    # probe time is the one thing this path must not spend. The
                    # containers are removed immediately afterwards anyway.
                    self.results.append(self._finish(result, started, evidence_before))
                    break
                except CaseTimeout:
                    _terminate_descendants()
                    status = INCOMPLETE if capped_by_budget or case.incomplete_on_timeout else FAIL
                    reason = "runtime budget exhausted" if capped_by_budget else "case timed out"
                    result = CaseResult(case.id, case.topology, status, message=f"{reason} after {timeout:.0f}s")
                except AssertionError as exc:
                    result = CaseResult(case.id, case.topology, FAIL, message=str(exc))
                except CaseBlocked as exc:
                    result = CaseResult(case.id, case.topology, BLOCKED, message=str(exc))
                except CaseNotApplicable as exc:
                    result = CaseResult(case.id, case.topology, NOT_APPLICABLE, message=str(exc))
                except CaseIncomplete as exc:
                    result = CaseResult(case.id, case.topology, INCOMPLETE, message=str(exc))
                except BudgetExhausted as exc:
                    result = CaseResult(case.id, case.topology, INCOMPLETE, message=str(exc))
                except HarnessLimit as exc:
                    _terminate_descendants()
                    result = CaseResult(case.id, case.topology, INCOMPLETE, message=str(exc))
                except Exception as exc:  # unexpected harness error is never PASS
                    result = CaseResult(
                        case.id,
                        case.topology,
                        FAIL,
                        message=f"{type(exc).__name__}: {exc}\n{traceback.format_exc()}",
                    )
                self.results.append(self._finish_result(result, started, evidence_before))
                if self._pending_abort:
                    abort_message = self._pending_abort
                    unexecuted = list(self.cases[index + 1:])
                    break
        finally:
            # Cleanup must survive every exit path, so signal handlers are restored
            # before running it; a second SIGINT then behaves like an operator abort.
            self.context.restore_signal_handlers()

        for case in unexecuted:
            message = abort_message or "Runtime budget exhausted before the case ran"
            self.results.append(CaseResult(case.id, case.topology, INCOMPLETE, message=message))
        cleanup_failures = self.context.run_cleanup()

        if cleanup_failures:
            self.results.append(
                CaseResult("CLEANUP", self.context.topology, FAIL, message="; ".join(cleanup_failures))
            )
        self.completed = (
            not unexecuted
            and not abort_message
            and not cleanup_failures
            and not any(result.status == INCOMPLETE for result in self.results)
        )
        return self.report()

    def _status_by_id(self) -> Dict[str, str]:
        return {result.id: result.status for result in self.results}

    def _case_timeout(self, case: Case) -> tuple[float, bool]:
        remaining = max(self.context.remaining(), 0.0)
        declared = case.timeout_seconds if case.timeout_seconds > 0 else remaining
        if declared > remaining:
            return remaining, True
        return declared, False

    def _finish_result(self, result: CaseResult, started: float, evidence_before: int) -> CaseResult:
        """Stamp the case, collecting the failure bundle while its hosts still exist."""
        if result.status == FAIL and not any(item.status == FAIL for item in self.results):
            from tools.acceptance.preparation import write_record
            samples = []
            for relative in self.context.evidence_files[evidence_before:]:
                try:
                    payload = (self.context.artifact_dir / relative).read_bytes()
                    samples.append({'bytes': len(payload), 'lines': len(payload.splitlines())})
                except OSError:
                    samples.append({'unavailable': True})
            try:
                write_record(self.context.artifact_dir / 'first-failure.json', {
                    'samples': samples, 'scope': 'redacted-files-before-diagnostics',
                    'run_id': self.context.run_id, 'case_id': result.id, 'status': FAIL,
                    'started_at': self._utc_at(started), 'observed_at': self._utc_at(time.monotonic()),
                    'executed': list(self.executed), 'planned': [case.id for case in self.cases],
                    'evidence_count': len(self.context.evidence_files) - evidence_before,
                })
            except OSError:
                result.message += '\n[first failure: cannot persist checkpoint]'
        if self._should_diagnose(result.status):
            self._diagnosed = True
            self._collect_failure_diagnostics(result)
        _reap_conmon()
        return self._finish(result, started, evidence_before)

    def _should_diagnose(self, status: str) -> bool:
        """Which non-green outcomes owe a bundle.

        A blocked case is a consequence, not the failure: the case that blocked it
        already collected the state, and probing again for each of the fifty cases
        behind one failed install would spend minutes re-recording the same
        machine. A red run in which no case actually failed still gets one
        bundle, because then the blocked case is the only account of the run.
        """
        return status in (FAIL, INCOMPLETE) or (status == BLOCKED and not self._diagnosed)

    def _collect_failure_diagnostics(self, result: CaseResult) -> None:
        """Run the registered collectors for a non-green case.

        A collector that breaks must not change the verdict: the case already has
        one, and losing the bundle is a smaller loss than reporting a different
        outcome. The breakage is appended to the message so the gap is visible in
        result.json rather than silently absent.
        """
        for hook in self.failure_hooks:
            try:
                hook(result)
            except RunAborted as exc:
                # The operator interrupted while the bundle was being read. The
                # case keeps the verdict it earned; the run stops after it rather
                # than spending the rest of the budget on the next cases.
                self._pending_abort = str(exc)
                return
            except Exception:
                result.message = f"{result.message}\n[failure diagnostics: collector failed]"

    def _finish(self, result: CaseResult, started: float, evidence_before: int) -> CaseResult:
        """Stamp the duration and the evidence files this case produced."""
        finished = time.monotonic()
        result.duration = finished - started
        result.evidence_files = self.context.evidence_files[evidence_before:]
        self.windows[result.id] = {
            "started_at": self._utc_at(started),
            "finished_at": self._utc_at(finished),
        }
        return result

    def _arm_timeout(self, seconds: float) -> None:
        self._armed = False
        if seconds <= 0 or not hasattr(signal, "SIGALRM") or not self._main_thread():
            return
        self._previous_handler = signal.signal(signal.SIGALRM, _raise_case_timeout)
        signal.setitimer(signal.ITIMER_REAL, seconds)
        self._armed = True

    def _disarm_timeout(self) -> None:
        if not getattr(self, "_armed", False):
            return
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, self._previous_handler)
        self._previous_handler = None
        self._armed = False

    @staticmethod
    def _main_thread() -> bool:
        return threading.current_thread() is threading.main_thread()

    def report(self) -> int:
        self._apply_required_groups()
        self.finished_at = self._utc_at(time.monotonic())
        if self._repository is None:
            self._repository = repository_state()
        if self._candidate is None:
            self._candidate = result_v2.candidate_identity(
                self._repository, self.context.environment
            )
        if self._tools is None:
            self._tools = result_v2.build_tools_identity(
                str(self._candidate.get("harness_commit") or "unknown"),
                self.context.harness_root,
            )
        # The id says which case ran; the digest says which sentence it asserted.
        # Recording it here is what lets the divergence guard compare this run
        # with the live suite's, and refuse a case that recorded neither.
        digests = catalog_data.assertion_digests()

        def case_record(result: "CaseResult") -> Dict[str, Any]:
            record = result.to_dict()
            if result.id in digests:
                record["assertion_sha256"] = digests[result.id]
            return record

        def payload() -> Dict[str, Any]:
            expected = self.context.expected_execution or {}
            journeys, complete_expected = result_v2.build_result_journeys(
                expected, self.results, self.executed, self.windows
            )
            completed_flag = bool(self.completed and complete_expected)
            overall = overall_status(self.results)
            if not completed_flag and overall == PASS:
                overall = INCOMPLETE
            record: Dict[str, Any] = {
                "schema": result_v2.RESULT_SCHEMA,
                "version": result_v2.RESULT_VERSION,
                "execution": {
                    "campaign_id": self.context.campaign_id,
                    "ci_run_id": self.context.ci_run_id,
                    "ci_run_attempt": self.context.ci_run_attempt,
                    "cell_id": self.context.cell_id,
                    "started_at": self.started_at,
                    "finished_at": self.finished_at,
                    "completed": completed_flag,
                },
                "candidate": self._candidate,
                "plan": result_v2.plan_payload(self.context, expected),
                "tools": self._tools,
                "journeys": journeys,
                # The v1-shaped projection below stays readable by diagnostics
                # while the remaining consumers move to the expected execution.
                "run_id": self.context.run_id,
                "topology": self.context.topology,
                "started": self.started_at,
                "duration": round(self.context.elapsed(), 3),
                "budget_seconds": self.context.budget_seconds,
                "environment": {**self.context.environment, "repository": self._repository},
                # Which cases actually ran, and which earlier run supplied the
                # hosts. A case list cannot tell "ran and did not decide" from
                # "never ran", and nothing else in the artifact says a run was
                # only partly its own; ``summary.json`` reports both.
                "executed": list(self.executed),
                "reused": bool(self.context.reused_from),
                "reused_from": self.context.reused_from,
                "cases": [case_record(result) for result in self.results],
                "overall": overall,
            }
            if self.context.distribution:
                record["distribution"] = self.context.distribution
            return record

        data = payload()
        write_result(self.context.artifact_dir, data)

        audit = redaction_audit(self.context.artifact_dir)
        self.context.environment["redaction_audit"] = audit
        if audit["offences"]:
            # A file that changes when redacted is holding something the policy
            # forbids in a retained artifact. Scrub it, then fail the run rather
            # than ship a credential behind a green verdict.
            scrubbed: List[str] = []
            unscrubbable: List[str] = []
            for name in audit["offences"]:
                done, error = scrub_artifact(self.context.artifact_dir, name)
                (scrubbed if done else unscrubbable).append(done or error)
            message = "retained artifacts held secrets and were scrubbed: " + ", ".join(scrubbed)
            if unscrubbable:
                message += "; could not scrub: " + "; ".join(unscrubbable)
            self.results.append(
                CaseResult("REDACTION", self.context.topology, FAIL, message=message)
            )

        # The second write is what puts the audit itself into the artifact: a green
        # run then carries the file count it read, so "no offences" can be told
        # apart from "nothing was audited".
        data = payload()
        write_result(self.context.artifact_dir, data)

        hand_back_artifacts(self.context.artifact_dir, self.context.operator)
        return 0 if data["overall"] == PASS else 1

    def _apply_required_groups(self) -> None:
        """Read the declared groups back and fail the run when one is unmet.

        The audit travels in ``environment.required_groups`` so a green artifact
        says which case ids the run promised, not only that nothing failed. The
        failing verdict is a case result like any other, which keeps it visible
        in JUnit and in the aggregate status instead of only in a log line.
        """
        if not self.required_groups or self._groups_applied:
            return
        self._groups_applied = True
        audit: Dict[str, Any] = {}
        problems: List[str] = []
        for group in self.required_groups:
            required = groups.required_ids(group, self.context.topology)
            unmet = groups.unmet(required, self.results, passing=PASS)
            audit[group] = {
                "topology": self.context.topology,
                "required": list(required),
                "unmet": unmet,
            }
            problems.extend(f"{group}: {problem}" for problem in unmet)
        self.context.environment["required_groups"] = audit
        if problems:
            self.results.append(CaseResult(
                "REQUIRED-GROUP",
                self.context.topology,
                FAIL,
                message="required cases missing or not passing: " + "; ".join(problems),
            ))


def redaction_audit(artifact_dir: Path) -> Dict[str, Any]:
    """Read the artifact tree back and find files that are not a fixed point of ``redact``.

    Every writer in the suite passes its text through ``redact()`` before it
    reaches a retained artifact, and this is what makes that promise checkable
    instead of assumed: a writer that forgets the filter, or a secret registered
    after a file was already written, shows up as content that changes when it is
    redacted. Files that are not UTF-8 text cannot be audited this way and are
    named rather than silently passed.
    """
    offences: List[str] = []
    skipped: List[str] = []
    files = 0
    for path in sorted(artifact_dir.rglob("*")):
        if not path.is_file():
            continue
        files += 1
        relative = str(path.relative_to(artifact_dir))
        try:
            text = path.read_text(encoding="utf-8")
        except (UnicodeDecodeError, OSError):
            skipped.append(relative)
            continue
        if redact(text) != text:
            offences.append(relative)
    return {"files": files, "offences": offences, "skipped_non_utf8": skipped}


def scrub_artifact(artifact_dir: Path, relative: str) -> tuple[str, str]:
    """Redact one offending artifact in place, keeping its mode."""
    path = artifact_dir / relative
    try:
        text = path.read_text(encoding="utf-8")
        path.write_text(redact(text), encoding="utf-8")
    except (UnicodeDecodeError, OSError) as exc:
        return "", f"{relative}: {type(exc).__name__}: {exc}"
    return relative, ""


def overall_status(results: Iterable[CaseResult]) -> str:
    statuses = [result.status for result in results]
    if not statuses:
        return INCOMPLETE
    if any(status in FAILING_STATES for status in statuses):
        if any(status == FAIL for status in statuses):
            return FAIL
        if any(status == INCOMPLETE for status in statuses):
            return INCOMPLETE
        return BLOCKED
    # A declared case that did not run is not a green result.
    if any(status == SKIP for status in statuses):
        return FAIL
    # Reaching here means only PASS and NOT_APPLICABLE remain. A run in which
    # nothing was applicable demonstrated nothing, and calling that green would
    # reward an empty suite.
    if not any(status == PASS for status in statuses):
        return INCOMPLETE
    return PASS


def write_result(artifact_dir: Path, data: Dict[str, Any]) -> Path:
    artifact_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = artifact_dir / "result.json"
    tmp = artifact_dir / ".result.json.tmp"
    tmp.write_text(redact(json.dumps(data, indent=2)), encoding="utf-8")
    tmp.chmod(0o600)
    os.replace(tmp, path)
    write_junit(artifact_dir, data)
    write_summary(artifact_dir, data)
    return path


def summary_payload(data: Dict[str, Any]) -> Dict[str, Any]:
    """The compact account of a run, derived from the same payload as ``result.json``.

    ``result.json`` is the full record and runs to megabytes; a person or an
    agent deciding what to do next reads counts, the non-PASS ids and the first
    line of each message. Everything here is a projection of the result — the
    summary can never disagree with the verdict it sits beside.
    """
    cases = data.get("cases", [])
    counts: Dict[str, int] = {}
    for case in cases:
        status = str(case.get("status", ""))
        counts[status] = counts.get(status, 0) + 1
    summary: Dict[str, Any] = {
        "schema": "gowave-podman-e2e-summary/v1",
        "run_id": data.get("run_id", ""),
        "topology": data.get("topology", ""),
        "overall": data.get("overall", ""),
        "counts": {status: counts[status] for status in sorted(counts)},
        "executed": list(data.get("executed") or []),
        "reused": bool(data.get("reused_from")),
        "cases": [
            {
                "id": case.get("id", ""),
                "status": case.get("status", ""),
                "message": str(case.get("message", ""))[:SUMMARY_MESSAGE_LIMIT],
            }
            for case in cases
            if case.get("status") != PASS
        ],
    }
    distribution = data.get("distribution")
    if distribution:
        summary["distribution"] = str(distribution)
    if data.get("reused_from"):
        # A reused run is never a full suite, so the artifact names the run it
        # borrowed its hosts from instead of leaving that to the operator.
        summary["reused_from"] = str(data["reused_from"])
    return summary


def write_summary(artifact_dir: Path, data: Dict[str, Any]) -> Path:
    """Write ``summary.json`` beside ``result.json``, atomically and world-readable.

    Mode 0644 rather than the result's 0600: the summary is what someone reads
    without root and without opening the full record, and it carries no evidence,
    only ids, statuses and an already-redacted bounded message.
    """
    artifact_dir.mkdir(parents=True, exist_ok=True, mode=0o700)
    path = artifact_dir / "summary.json"
    tmp = artifact_dir / ".summary.json.tmp"
    tmp.write_text(redact(json.dumps(summary_payload(data), indent=2)), encoding="utf-8")
    tmp.chmod(0o644)
    os.replace(tmp, path)
    return path


def write_junit(artifact_dir: Path, data: Dict[str, Any]) -> Path:
    cases = data.get("cases", [])
    root = ET.Element("testsuite", attrib={
        "name": f"PodmanE2E.{data.get('topology', 'unknown')}",
        "tests": str(len(cases)),
        "failures": str(sum(1 for c in cases if c.get("status") == FAIL)),
        "errors": str(sum(1 for c in cases if c.get("status") in (BLOCKED, INCOMPLETE))),
        # JUnit has no "not applicable" concept, so both outcomes that did not
        # judge the product are counted here and told apart by their message.
        "skipped": str(sum(1 for c in cases if c.get("status") in (SKIP, NOT_APPLICABLE))),
    })
    for case in cases:
        element = ET.SubElement(root, "testcase", attrib={
            "name": case.get("id", "unknown"),
            "classname": f"podman.{data.get('topology', 'unknown')}",
            "time": str(case.get("duration", 0)),
        })
        status = case.get("status")
        if status == FAIL:
            ET.SubElement(element, "failure", attrib={"message": case.get("message", "failed")})
        elif status in (BLOCKED, INCOMPLETE):
            ET.SubElement(element, "error", attrib={"message": case.get("message", "incomplete")})
        elif status in (SKIP, NOT_APPLICABLE):
            ET.SubElement(element, "skipped", attrib={
                "message": f"{status}: {case.get('message', '')}".rstrip(),
            })
        evidence_files = case.get("evidence_files") or []
        if evidence_files:
            # JUnit has no evidence field, so the references travel in system-out.
            ET.SubElement(element, "system-out").text = "\n".join(evidence_files)
    path = artifact_dir / "junit.xml"
    path.write_text(redact(ET.tostring(root, encoding="unicode")), encoding="utf-8")
    path.chmod(0o600)
    return path


def require(case_id: str, condition: bool, message: str) -> None:
    if not condition:
        raise AssertionError(f"{case_id}: {message}")
