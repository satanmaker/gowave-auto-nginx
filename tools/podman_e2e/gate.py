"""Hold the merge gate's three copies of a status-check name equal.

`tests/cases/gates.yaml` is the contract: which checks the repository ruleset
requires, which topology and case group each one proves, and which paths make
the lifecycle gate mandatory. `.github/workflows/podman-acceptance.yml` is the
only workflow that publishes those names, and the ruleset on github.com is the
copy GitHub evaluates when it decides whether a change may merge.

A name that drifts in one of the three leaves the other two green and the gate
open: a job deleted from the workflow still reads as an expected check in a
review, and a required check nothing publishes blocks everybody but the bypass
actor. `--check` judges the checked-in half offline, `--live` reads the ruleset
back and refuses a difference, `--artifacts` judges an aggregate of topologies
at one commit, and `--verify-group` verifies a required case group across all
distributions of one single-wave topology matrix.

AIO lifecycle and Multi-Node run once per distribution with `--require-group
recovery`. AIO access runs in parallel, with a separate report. The recovery
checks audit eight AIO reports and four Multi-Node reports. Both
inline workflow steps and local composite actions under `.github/actions/` are
expanded and audited identically so factoring shared runner setup cannot weaken
any contract check.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
import re
import subprocess
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Mapping, Optional, Sequence, Set, Tuple

import yaml

from tools.podman_e2e import groups, matrix, result_v2, target_image, trace

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CONTRACT_PATH = REPO_ROOT / "tests" / "cases" / "gates.yaml"
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
SCHEMA = "gowave-podman-gates/v1"
RESULT_SCHEMA = result_v2.RESULT_SCHEMA

TOPOLOGIES = ("aio", "multi-node")
EVENTS = ("push", "pull_request", "workflow_dispatch")
BYPASS_MODES = ("always", "pull_request")
CHECK_MODES = ("matrix", "recovery-audit")
SUITE_MODULE = "tools.run_podman_e2e"
GATE_MODULE = "tools.podman_e2e.gate"

# What a job needs past the suite's own deadline: checkout, the package install,
# the container images, cleanup, the count read-back and the artifact upload. A
# job killed at its timeout reports nothing at all — not even INCOMPLETE — so the
# ceiling has to outlive the budget it is supposed to honour.
GATE_HEADROOM_SECONDS = 900

_INPUT_EXPR_RE = re.compile(r"\$\{\{\s*inputs\.([A-Za-z0-9_-]+)\s*\}\}")
_OUTER_EXPR_RE = re.compile(r"^\s*\$\{\{(.*)\}\}\s*$")
_INPUT_EQ_EMPTY_RE = re.compile(r"^\s*inputs\.([A-Za-z0-9_-]+)\s*(==|!=)\s*(?:''|\"\")\s*$")


def load_contract(path: Path = CONTRACT_PATH) -> Dict[str, Any]:
    """The gate contract as written, without a second copy in Python."""
    return yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}


def required_topologies(contract: Optional[Dict[str, Any]] = None) -> Tuple[str, ...]:
    """Every topology a required check proves, in the contract's order."""
    contract = load_contract() if contract is None else contract
    ordered: List[str] = []
    for check in contract.get("checks") or []:
        topology = str((check or {}).get("topology") or "")
        if topology and topology not in ordered:
            ordered.append(topology)
    return tuple(ordered)


# The widths the aggregate judges: aio, multi-node and panel-only as the
# contract stands, and whatever a later check adds.
TOPOLOGIES = required_topologies()


def load_workflow(
    contract: Dict[str, Any], directory: Path = WORKFLOWS,
) -> Dict[str, Any]:
    """The workflow document the contract points at."""
    return yaml.safe_load(
        (Path(directory) / contract["workflow"]).read_text(encoding="utf-8")
    ) or {}


def triggers(document: Dict[str, Any]) -> Dict[str, Any]:
    """The workflow's `on:` block, normalized."""
    block = document.get("on")
    if block is None:
        block = document.get(True)
    if isinstance(block, str):
        return {block: {}}
    if isinstance(block, list):
        return {str(event): {} for event in block}
    return dict(block or {})


def _substitute_inputs(value: Any, inputs: Dict[str, str], pattern=_INPUT_EXPR_RE) -> Any:
    if isinstance(value, str):
        return pattern.sub(lambda m: inputs.get(m.group(1), ""), value)
    if isinstance(value, dict):
        return {k: _substitute_inputs(v, inputs, pattern) for k, v in value.items()}
    if isinstance(value, list):
        return [_substitute_inputs(item, inputs, pattern) for item in value]
    return value


def _normalize_if_expr(condition: Any) -> Optional[str]:
    if condition is None or condition is True:
        return ""
    if condition is False:
        return "false"
    if not isinstance(condition, str):
        return str(condition).strip()
    expr = condition.strip()
    wrapped = _OUTER_EXPR_RE.match(expr)
    if wrapped is not None:
        expr = wrapped.group(1).strip()
    return expr


def _is_unconditional_step_if(condition: Any, allow_always: bool = False) -> bool:
    expr = (_normalize_if_expr(condition) or "").lower()
    allowed = {"", "true", "success()"}
    if allow_always:
        allowed.add("always()")
    return expr in allowed


def _step_condition_active(condition: Any, inputs: Dict[str, str]) -> bool:
    if isinstance(condition, bool):
        return condition
    expr = _normalize_if_expr(condition) or ""
    if not expr:
        return True
    if expr.lower() in ("false", "failure()", "cancelled()"):
        return False
    match = _INPUT_EQ_EMPTY_RE.match(expr)
    if match is None:
        return True
    name, operator = match.group(1), match.group(2)
    value = inputs.get(name, "")
    return (value == "") if operator == "==" else (value != "")


def _load_local_action(uses: str, root: Path) -> Optional[Dict[str, Any]]:
    rel = uses[2:] if uses.startswith("./") else uses
    action_dir = (Path(root) / rel).resolve()
    try:
        action_dir.relative_to(Path(root).resolve())
    except ValueError:
        return None
    for filename in ("action.yml", "action.yaml"):
        candidate = action_dir / filename
        if candidate.is_file():
            return yaml.safe_load(candidate.read_text(encoding="utf-8")) or {}
    return None


def resolved_steps(job: Dict[str, Any], root: Path = REPO_ROOT) -> List[Dict[str, Any]]:
    """Expand any local composite action (`uses: ./.github/actions/...`) into concrete steps."""
    expanded: List[Dict[str, Any]] = []
    for raw_step in job.get("steps") or []:
        step = raw_step or {}
        if not _step_condition_active(step.get("if"), {}):
            continue
        uses = str(step.get("uses") or "")
        if uses.startswith("./.github/actions/"):
            action = _load_local_action(uses, root)
            if action is None:
                expanded.append(dict(step))
                continue
            inputs: Dict[str, str] = {}
            for key, meta in (action.get("inputs") or {}).items():
                default = (meta or {}).get("default")
                inputs[str(key)] = "" if default is None else str(default)
            for key, val in (step.get("with") or {}).items():
                inputs[str(key)] = "" if val is None else str(val)
            parent_continue = bool(step.get("continue-on-error"))
            parent_if = step.get("if")
            parent_conditional = not _is_unconditional_step_if(parent_if)
            for inner in ((action.get("runs") or {}).get("steps") or []):
                inner = inner or {}
                if not _step_condition_active(inner.get("if"), inputs):
                    continue
                resolved_inner = _substitute_inputs(dict(inner), inputs)
                inner_expr = _normalize_if_expr(inner.get("if")) or ""
                if inner_expr and _INPUT_EQ_EMPTY_RE.match(inner_expr) is not None:
                    resolved_inner.pop("if", None)
                if parent_conditional:
                    resolved_inner["if"] = parent_if
                if parent_continue:
                    resolved_inner["continue-on-error"] = True
                expanded.append(resolved_inner)
        else:
            expanded.append(dict(step))
    return expanded


def _expand_env_in_run(step: Dict[str, Any]) -> str:
    text = str(step.get("run") or "")
    env = step.get("env") or {}
    if not text or not isinstance(env, dict):
        return text
    for key, val in env.items():
        sval = "" if val is None else str(val)
        # Only the single optional, quoted argument form used by the cell.
        optional = re.compile(r'\$\{' + re.escape(str(key)) + r':\+(--[a-z-]+ "\$' + re.escape(str(key)) + r'")\}')
        text = optional.sub(r'\1' if sval else '', text)
        quoted = f"'{sval}'"
        text = text.replace(f'"${key}"', quoted)
        text = text.replace(f'"${{{key}}}"', quoted)
        text = text.replace(f"${{{key}}}", sval)
        text = re.sub(rf"\${re.escape(str(key))}\b", lambda _m, _v=sval: _v, text)
    return text


def run_text(job: Dict[str, Any], root: Path = REPO_ROOT) -> str:
    """Everything a job's shell would execute (including resolved local actions), joined."""
    return "\n".join(
        _expand_env_in_run(step) for step in resolved_steps(job, root=root)
    )


def upload_step(job: Dict[str, Any], root: Path = REPO_ROOT) -> Optional[Dict[str, Any]]:
    """The actions/upload-artifact step of a job, when present."""
    for step in resolved_steps(job, root=root):
        if str(step.get("uses") or "").startswith("actions/upload-artifact"):
            return step
    return None


def upload_name(job: Dict[str, Any], root: Path = REPO_ROOT) -> str:
    """The name the job uploads its artifacts under, when it uploads any."""
    step = upload_step(job, root=root)
    when = (step or {}).get("with") or {}
    return str(when.get("name") or "")


def download_step(job: Dict[str, Any], root: Path = REPO_ROOT) -> Optional[Dict[str, Any]]:
    """The actions/download-artifact step of a job, when present."""
    for step in resolved_steps(job, root=root):
        if str(step.get("uses") or "").startswith("actions/download-artifact"):
            return step
    return None


def job_events(job: Dict[str, Any]) -> Set[str]:
    """The trigger events a job's `if:` allows, read coarsely."""
    condition = str(job.get("if") or "")
    if not condition:
        return set(EVENTS)
    named = {event for event in EVENTS if event in condition}
    return named or set(EVENTS)


def suite_jobs(document: Dict[str, Any], root: Path = REPO_ROOT) -> Dict[str, Dict[str, Any]]:
    """Every job of the workflow whose shell runs the acceptance entrypoint."""
    found: Dict[str, Dict[str, Any]] = {}
    for key, job in (document.get("jobs") or {}).items():
        job = job or {}
        if SUITE_MODULE in run_text(job, root=root):
            found[str(job.get("name") or key)] = job
    return found


def _flag_values(text: str, flag: str) -> Set[str]:
    """Values passed to ``flag`` on a command line, in ``--flag val`` or ``--flag=val`` form."""
    values: Set[str] = set()
    words = text.split()
    for position, word in enumerate(words):
        if word == flag and position + 1 < len(words):
            values.add(words[position + 1].strip("\"'"))
        elif word.startswith(f"{flag}="):
            values.add(word.split("=", 1)[1].strip("\"'"))
    return values


def _topologies_of(text: str) -> Set[str]:
    return _flag_values(text, "--topology")


def _check_mode(check: Dict[str, Any]) -> str:
    return str(check.get("mode") or "matrix")


def _aio_axis(part: str) -> Dict[str, str]:
    return {"name": part, "group": groups.RECOVERY if part == "lifecycle" else ""}


def contract_problems(
    contract: Dict[str, Any], document: Dict[str, Any], root: Path = REPO_ROOT,
) -> List[str]:
    """Every way the contract and the workflow can disagree."""
    problems: List[str] = []
    if contract.get("schema") != SCHEMA:
        problems.append(f"the contract declares schema {contract.get('schema')!r}, not {SCHEMA!r}")
    checks = contract.get("checks") or []
    ruleset = contract.get("ruleset") or {}
    names = [str(check.get("name") or "") for check in checks]
    required = [str(name) for name in ruleset.get("required_status_checks") or []]

    for name in sorted({name for name in names if names.count(name) > 1}):
        problems.append(f"the contract requires {name!r} more than once")
    missing = set(names) ^ set(required)
    for name in sorted(missing):
        if name in set(names):
            problems.append(
                f"the contract lists {name!r} as a check but not as a required "
                "status check"
            )
        else:
            problems.append(f"the contract requires {name!r} but lists no check for it")

    for check in checks:
        mode = _check_mode(check)
        if mode not in CHECK_MODES:
            problems.append(f"{check.get('name')!r} declares unknown mode {mode!r}")

    matrix_checks = [check for check in checks if _check_mode(check) == "matrix"]
    audit_checks = [check for check in checks if _check_mode(check) == "recovery-audit"]
    matrix_checks_by_name = {str(check.get("name") or ""): check for check in matrix_checks}
    audited_groups_by_source: Dict[str, Set[str]] = {}
    for check in audit_checks:
        source_name = str(check.get("source_check") or "")
        group = str(check.get("group") or "")
        if source_name and group:
            audited_groups_by_source.setdefault(source_name, set()).add(group)

    jobs = document.get("jobs") or {}
    available = suite_jobs(document, root=root)
    claimed: Set[str] = set()
    matrix_job_ids: Dict[str, str] = {}

    for check in matrix_checks:
        name = str(check.get("name") or "")
        aggregates = [job for job in jobs.values() if (job or {}).get("name") == name]
        if len(aggregates) != 1:
            continue
        aggregate = aggregates[0]
        dependency = aggregate.get("needs")
        cell = jobs.get(dependency) if isinstance(dependency, str) else None
        if not cell or SUITE_MODULE not in run_text(cell, root=root):
            continue
        cell_name = cell.get("name") or dependency
        if cell_name in claimed:
            problems.append(f"{name!r} shares a distribution matrix with another required check")
        claimed.add(cell_name)
        matrix_job_ids[name] = dependency
        available.pop(cell_name, None)
        available[name] = cell

        expected_step = {
            "env": {"MATRIX_RESULT": "${{ needs." + dependency + ".result }}"},
            "run": 'test "$MATRIX_RESULT" = success',
        }
        if (aggregate.get("steps") != [expected_step] or aggregate.get("continue-on-error")
                or aggregate.get("strategy")):
            problems.append(f"{name!r} must require success from its complete matrix")
        expected_condition = "always()"
        if cell.get("if"):
            expected_condition += f" && ({cell['if']})"
        if aggregate.get("if") != expected_condition:
            problems.append(f"{name!r} must check failed or skipped matrices on the same events")
        strategy = cell.get("strategy") or {}
        distribution = "${{ matrix.distribution }}"
        axes = strategy.get("matrix") or {}
        expected_axes = {"distribution"}
        if check.get("topology") == "aio":
            expected_axes.add("part")
            if (check.get("parts") != list(result_v2.AIO_PARTS)
                    or axes.get("part") != [_aio_axis(part) for part in result_v2.AIO_PARTS]):
                problems.append(f"{name!r} must run access and lifecycle once each, recovery on lifecycle only")
            if cell.get("needs") != "base-images" or cell.get("concurrency"):
                problems.append(f"{name!r} must run parallel cells after the shared installer build")
        if (set(axes) != expected_axes
                or sorted(axes.get("distribution") or []) != sorted(target_image.DISTRIBUTIONS)
                or strategy.get("fail-fast") is not False or strategy.get("max-parallel") is not None
                or cell.get("continue-on-error")):
            problems.append(f"{name!r} must run all four distributions without masking failures")
        cell_text = run_text(cell, root=root)
        upload = upload_step(cell, root=root)
        upload_with = (upload or {}).get("with") or {}
        uploaded = str(upload_with.get("name") or "")
        dist_selected = (
            f"--distribution '{distribution}'" in cell_text
            or f'--distribution "{distribution}"' in cell_text
            or f"--distribution {distribution}" in cell_text
        )
        if (not dist_selected
                or distribution not in uploaded
                or "${{ github.run_id }}" not in uploaded
                or "${{ github.run_attempt }}" in uploaded):
            problems.append(
                f"{name!r} must select and identify each distribution in rerun-stable artifacts"
            )
        if (upload_with.get('path') != 'artifacts/podman-e2e/'
                or upload_with.get('if-no-files-found') != 'error'):
            problems.append(f"{name!r} must upload the verified reports and fail if absent")
        if upload_with.get("overwrite") is not True:
            problems.append(
                f"{name!r} must overwrite its artifact so a rerun replaces the same run artifact"
            )

    matrix_names = [str(check.get("name") or "") for check in matrix_checks]
    for name in sorted(set(available) - set(matrix_names)):
        problems.append(f"{document.get('name')}: the job {name!r} runs the acceptance suite "
                        "but the ruleset does not require it")
    for name in sorted(set(matrix_names) - set(available)):
        problems.append(f"{document.get('name')}: no job named {name!r} runs the acceptance suite")
    for name in sorted(set(available).intersection(matrix_names) - {
        (job or {}).get("name") for job in jobs.values() if (job or {}).get("needs")
    }):
        problems.append(f"{name!r} does not aggregate a distribution matrix")

    full = {check.get("topology") for check in checks if not check.get("group")}
    recovery = {check.get("topology") for check in checks if check.get("group")}
    for topology in TOPOLOGIES:
        if topology not in full:
            problems.append(f"no required check runs the full {topology} suite")
    for topology in groups.GROUP_CASES[groups.RECOVERY]:
        if topology not in recovery:
            problems.append(f"no required check runs the {topology} recovery cases")
    for check in checks:
        group = check.get("group")
        if not group:
            continue
        if group not in groups.GROUPS:
            problems.append(f"{check.get('name')!r} requires the unknown case group {group!r}")
            continue
        try:
            groups.required_ids(str(group), str(check.get("topology")))
        except ValueError as exc:
            problems.append(
                f"{check.get('name')!r} requires the {group} cases, and {exc}"
            )

    for check in matrix_checks:
        name = str(check.get("name") or "")
        job = available.get(name)
        if job is None:
            continue
        implied_groups = audited_groups_by_source.get(name, set())
        if check.get("topology") == "aio":
            for part in result_v2.AIO_PARTS:
                cell = _substitute_inputs(job, _aio_axis(part), re.compile(r"\$\{\{\s*matrix\.part\.(name|group)\s*\}\}"))
                problems.extend(_matrix_check_problems(
                    check, cell, document, implied_groups if part == "lifecycle" else set(),
                    root=root, part=part,
                ))
        else:
            problems.extend(_matrix_check_problems(check, job, document, implied_groups, root=root))

    for check in audit_checks:
        problems.extend(
            _recovery_audit_check_problems(
                check, document, jobs, matrix_checks_by_name, matrix_job_ids, root=root
            )
        )

    problems.extend(_budget_problems(contract))
    problems.extend(_trigger_problems(contract, document))
    problems.extend(_lifecycle_problems(contract, root))
    return problems


def _budget_problems(contract: Dict[str, Any]) -> List[str]:
    """The required checks have to outlive the budgets the matrix declares."""
    problems: List[str] = []
    manifest = matrix.load()
    checks = contract.get("checks") or []
    names: List[str] = list(TOPOLOGIES)
    for candidate in [str(check.get("topology")) for check in checks] + list(
        (manifest.get("topologies") or {}).keys()
    ):
        if candidate not in names:
            names.append(candidate)
    budgets: Dict[str, int] = {}
    for topology in names:
        try:
            budgets[topology] = matrix.runtime_budget_seconds(manifest, topology)
        except KeyError as exc:
            problems.append(str(exc))
    for check in checks:
        name = check.get("name")
        mode = _check_mode(check)
        timeout = check.get("timeout_minutes")
        if mode == "recovery-audit":
            if not isinstance(timeout, int) or timeout <= 0:
                problems.append(f"{name!r} declares no bounded positive timeout_minutes")
            continue
        budget = budgets.get(str(check.get("topology")))
        if budget is None or not isinstance(timeout, int):
            continue
        allowed = timeout * 60
        if allowed < budget + GATE_HEADROOM_SECONDS:
            problems.append(
                f"{name!r} allows {timeout} minutes for a suite whose declared budget is "
                f"{budget}s; it needs at least {(budget + GATE_HEADROOM_SECONDS) // 60} minutes, "
                f"because a job killed at its timeout reports no INCOMPLETE at all"
            )

    gated = [
        str(name)
        for name, topology in (manifest.get("topologies") or {}).items()
        if "pre-push" in ((topology or {}).get("gate") or [])
    ]
    problems.extend(
        _tier_problem(manifest, "pre_push", sum(budgets.get(name, 0) for name in gated),
                      f"the topologies behind pre-push ({', '.join(gated) or 'none'})")
    )
    full = {str(check.get("topology")) for check in checks if not check.get("group")}
    recovery_checks = [check for check in checks if check.get("group")]
    # The matrix audit forbids throttling or serialising AIO parts. Each gets
    # the full cell budget; wall time is the maximum, not their sum.
    full_wave = max((budgets.get(topology, 0) for topology in full), default=0)
    recovery_costs = [
        budgets.get(str(check.get("topology")), 0)
        if _check_mode(check) == "matrix"
        else (int(check.get("timeout_minutes") or 0) * 60)
        for check in recovery_checks
    ]
    recovery_wave = max(recovery_costs, default=0)
    all_audit = bool(recovery_checks) and all(
        _check_mode(check) == "recovery-audit" for check in recovery_checks
    )
    wave_label = (
        "one full wave plus recovery audit headroom"
        if all_audit
        else "one full wave plus one recovery wave"
    )
    problems.extend(
        _tier_problem(manifest, "pr", full_wave + recovery_wave, wave_label)
    )
    problems.extend(
        _tier_problem(manifest, "nightly", sum(budgets.values()),
                      "every topology at its own budget")
    )
    return problems


def _tier_problem(manifest: Dict[str, Any], tier: str, spent: int, what: str) -> List[str]:
    """One tier total against the budgets that have to fit inside it."""
    try:
        declared = matrix.tier_budget_seconds(manifest, tier)
    except KeyError as exc:
        return [str(exc)]
    if spent > declared:
        return [
            f"{what} declares {spent}s of budget, past runtime_budget."
            f"{tier}_total_seconds = {declared}s"
        ]
    return []


def _candidate_problems(name: str, steps: List[Dict[str, Any]], document: Dict[str, Any]) -> List[str]:
    """The checkout, campaign and runtime must identify the same revision in cells and audits."""
    problems = []
    if (document.get('env') or {}).get('GOWAVE_E2E_CAMPAIGN_ID') != '${{ github.run_id }}-${{ github.run_attempt }}':
        problems.append(f"{name!r} must use a campaign bound to the workflow run and attempt")
    required = {
        'actions/checkout': {},
        'actions/download-artifact': {
            'name': 'installer-runtime-${{ github.run_id }}',
            'path': '${{ runner.temp }}/installer-runtime',
        },
    }
    for action, inputs in required.items():
        if not any(str(step.get('uses', '')).startswith(action + '@') and (step.get('with') or {}) == inputs
                   and not step.get('continue-on-error') and _is_unconditional_step_if(step.get('if'))
                   for step in steps):
            problems.append(f"{name!r} must use {action} for the current workflow revision and installer")
    return problems


def _matrix_check_problems(
    check: Dict[str, Any],
    job: Dict[str, Any],
    document: Dict[str, Any],
    implied_groups: Set[str],
    root: Path = REPO_ROOT,
    part: str = "",
) -> List[str]:
    """One required matrix check against the job that publishes it."""
    problems: List[str] = []
    name = check["name"] + (f" ({part})" if part else "")
    text = run_text(job, root=root)
    named = _topologies_of(text)
    topology = check.get("topology")
    if not named:
        problems.append(f"{name!r} runs the suite without naming a --topology")
    elif named != {topology}:
        problems.append(f"{name!r} is required for {topology} but the job runs {sorted(named)}")

    expected_groups = set(implied_groups)
    if check.get("group"):
        expected_groups.add(str(check["group"]))
    observed_groups = _flag_values(text, "--require-group")
    for group in sorted(expected_groups - observed_groups):
        problems.append(
            f"{name!r} is required to prove the {group} cases but does not run --require-group {group}"
        )
    if not expected_groups and observed_groups:
        problems.append(f"{name!r} requires a case group, so its verdict is not the full suite")
    steps = resolved_steps(job, root=root)
    if text.count(SUITE_MODULE) != 1 or text.count('tools.podman_e2e.trace') != 1:
        problems.append(f"{name!r} must run {SUITE_MODULE} and trace exactly once")
    if part:
        problems.extend(_candidate_problems(name, steps, document))
        expected_name = 'podman-aio-' + part + '-${{ matrix.distribution }}-${{ github.run_id }}'
        if upload_name(job, root=root) != expected_name:
            problems.append(f"{name!r} must upload {expected_name}")
    for step in steps:
        step_run = _expand_env_in_run(step)
        step_uses = str(step.get("uses") or "")
        is_suite = SUITE_MODULE in step_run
        is_trace = "tools.podman_e2e.trace" in step_run
        is_upload = step_uses.startswith("actions/upload-artifact")
        if not (is_suite or is_trace or is_upload):
            continue
        label = step.get("name") or step_uses or "run"
        if is_suite or is_trace:
            if (_flag_values(step_run, '--aio-part') != ({part} if part else set())
                    or step_run.count('--aio-part') != int(bool(part))):
                problems.append(f"{name!r} has incorrect --aio-part on {label!r}")
            if (_flag_values(step_run, '--runtime-archive') != {'$GOWAVE_RUNTIME_ARCHIVE'}
                    or any(f'{var}="${var}"' not in step_run for var in
                           ('GITHUB_RUN_ID', 'GITHUB_RUN_ATTEMPT', 'GOWAVE_E2E_CAMPAIGN_ID'))):
                problems.append(f"{name!r} must pass the runtime archive and campaign identity to {label!r}")
        if is_trace and _flag_values(step_run, '--verify-run') != {'artifacts/podman-e2e'}:
            problems.append(f"{name!r} must read back the cell report with --verify-run")
        if is_suite and (_flag_values(step_run, '--require-group') != expected_groups
                         or step_run.count('--require-group') != len(expected_groups)):
            problems.append(f"{name!r} must run exactly the required groups {sorted(expected_groups)}")
        if step.get("continue-on-error"):
            problems.append(
                f"{name!r} masks failures with continue-on-error on step {label!r}"
            )
        if not _is_unconditional_step_if(step.get("if"), allow_always=is_upload):
            problems.append(
                f"{name!r} gates required step {label!r} behind conditional if: {step.get('if')!r}"
            )

    timeout = job.get("timeout-minutes")
    if not isinstance(timeout, int) or timeout <= 0:
        problems.append(f"{name!r} declares no bounded timeout-minutes")
    elif timeout != check.get("timeout_minutes"):
        problems.append(f"{name!r} declares {check.get('timeout_minutes')} minutes, the job "
                        f"allows {timeout}")

    prefix = str(check.get("artifact_prefix") or "")
    uploaded = upload_name(job, root=root)
    if not prefix:
        problems.append(f"{name!r} names no artifact prefix, so its report is unnamed")
    elif not uploaded.startswith(prefix):
        problems.append(f"{name!r} promises report {prefix}* but uploads {uploaded!r}")

    promised = set(check.get("events") or [])
    allowed = job_events(job)
    for event in sorted(promised - allowed):
        problems.append(f"{name!r} promises to run on {event} but its if: excludes it")
    for event in sorted(allowed - promised):
        problems.append(f"{name!r} runs on {event} although the contract does not promise it")

    triggers_ = triggers(document)
    for event in sorted(promised - set(triggers_)):
        problems.append(f"{document.get('workflow')}: {event} is not a trigger, so "
                        f"{name!r} cannot run for it")
    return problems


def _recovery_audit_check_problems(
    check: Dict[str, Any],
    document: Dict[str, Any],
    jobs: Dict[str, Any],
    matrix_checks_by_name: Dict[str, Dict[str, Any]],
    matrix_job_ids: Dict[str, str],
    root: Path = REPO_ROOT,
) -> List[str]:
    """One artifact-backed recovery-audit check against its job and source matrix."""
    problems: List[str] = []
    name = str(check.get("name") or "")
    topology = str(check.get("topology") or "")
    source_topology = str(check.get("source_topology") or "")
    source_check_name = str(check.get("source_check") or "")
    group = str(check.get("group") or "")

    if not group:
        problems.append(f"{name!r} is mode recovery-audit but declares no group")
    if source_topology != topology:
        problems.append(
            f"{name!r} declares source_topology {source_topology!r}, expected {topology!r}"
        )
    source_check = matrix_checks_by_name.get(source_check_name)
    if source_check is None:
        problems.append(
            f"{name!r} names source_check {source_check_name!r}, which is not a matrix check"
        )
    elif str(source_check.get("topology") or "") != topology:
        problems.append(
            f"{name!r} points at source_check {source_check_name!r} of topology "
            f"{source_check.get('topology')!r}, not {topology!r}"
        )

    matches = [job for job in jobs.values() if (job or {}).get("name") == name]
    if len(matches) != 1:
        problems.append(f"{document.get('name')}: no unique job named {name!r} audits {group or 'recovery'}")
        return problems
    job = matches[0]

    if job.get("strategy") or job.get("continue-on-error"):
        problems.append(f"{name!r} must be a single non-masking audit job, not a duplicate matrix")
    text = run_text(job, root=root)
    if SUITE_MODULE in text:
        problems.append(f"{name!r} must audit primary matrix artifacts rather than re-running {SUITE_MODULE}")

    steps = resolved_steps(job, root=root)
    expected_dep = matrix_job_ids.get(source_check_name)
    if expected_dep:
        if job.get("needs") != expected_dep:
            problems.append(
                f"{name!r} must depend on {expected_dep!r} (needs={job.get('needs')!r})"
            )
        expected_matrix_env = "${{ needs." + expected_dep + ".result }}"
        has_result_gate = any(
            (step or {}).get("env") == {"MATRIX_RESULT": expected_matrix_env}
            and str((step or {}).get("run") or "").strip() == 'test "$MATRIX_RESULT" = success'
            and not (step or {}).get("continue-on-error")
            and _is_unconditional_step_if((step or {}).get("if"))
            for step in steps
        )
        if not has_result_gate:
            problems.append(f"{name!r} must require success from its source matrix {expected_dep!r}")

    condition = str(job.get("if") or "")
    promised = set(check.get("events") or [])
    if promised == set(EVENTS):
        if not condition.startswith("always()"):
            problems.append(f"{name!r} must check failed or skipped source matrices (missing always())")
    else:
        if not re.match(r"^\s*always\(\)\s*&&", condition):
            problems.append(
                f"{name!r} must conjoin always() with its event filter (`always() && (...)`), got {condition!r}"
            )
    allowed = job_events(job)
    for event in sorted(promised - allowed):
        problems.append(f"{name!r} promises to run on {event} but its if: excludes it")
    for event in sorted(allowed - promised):
        problems.append(f"{name!r} runs on {event} although the contract does not promise it")

    timeout = job.get("timeout-minutes")
    if not isinstance(timeout, int) or timeout <= 0:
        problems.append(f"{name!r} declares no bounded timeout-minutes")
    elif timeout != check.get("timeout_minutes"):
        problems.append(
            f"{name!r} declares {check.get('timeout_minutes')} minutes, the job allows {timeout}"
        )

    prefix = str(check.get("artifact_prefix") or "")
    if source_check and prefix != str(source_check.get("artifact_prefix") or ""):
        problems.append(
            f"{name!r} artifact_prefix {prefix!r} disagrees with source check "
            f"{source_check.get('artifact_prefix')!r}"
        )
    dl = download_step(job, root=root)
    download_dir = ""
    if dl is None:
        problems.append(f"{name!r} does not download primary matrix artifacts")
    else:
        if dl.get("continue-on-error"):
            problems.append(f"{name!r} must not mask download-artifact failures with continue-on-error")
        if not _is_unconditional_step_if(dl.get("if")):
            problems.append(
                f"{name!r} must not gate download-artifact behind conditional if: {dl.get('if')!r}"
            )
        dl_with = (dl or {}).get("with") or {}
        pattern = str(dl_with.get("pattern") or "")
        download_dir = str(dl_with.get("path") or "")
        if not prefix or not pattern.startswith(prefix):
            problems.append(
                f"{name!r} must download artifacts matching {prefix}*, got {pattern!r}"
            )
        if "${{ github.run_id }}" not in pattern or "${{ github.run_attempt }}" in pattern:
            problems.append(
                f"{name!r} must scope downloaded artifacts to run_id alone so a partial rerun reuses them"
            )
        if prefix and pattern:
            parts = [part + '-' for part in result_v2.AIO_PARTS] if topology == 'aio' else ['']
            unmatched_distros = [
                part + distro
                for part in parts
                for distro in sorted(target_image.DISTRIBUTIONS)
                if not fnmatch.fnmatchcase(
                    f"{prefix}{part}{distro}-${{{{ github.run_id }}}}",
                    pattern,
                )
            ]
            if unmatched_distros:
                problems.append(
                    f"{name!r} download pattern {pattern!r} does not match all distributions "
                    f"(misses {unmatched_distros})"
                )
        if dl_with.get("merge-multiple") is not False:
            problems.append(f"{name!r} must download artifacts with merge-multiple: false")
        if not download_dir:
            problems.append(f"{name!r} must download artifacts into an explicit path")

    if GATE_MODULE not in text:
        problems.append(f"{name!r} does not run {GATE_MODULE} --verify-group")
    else:
        problems.extend(_candidate_problems(name, steps, document))
        if text.count(GATE_MODULE) != 1:
            problems.append(f"{name!r} must verify the matrix exactly once")
        for step in steps:
            command = _expand_env_in_run(step)
            if GATE_MODULE not in command:
                continue
            if command.split().count('--split-aio') != int(topology == 'aio'):
                problems.append(f"{name!r} must use --split-aio for AIO only")
            if _flag_values(command, '--runtime-archive') != {'$runtime_archive'}:
                problems.append(f"{name!r} must verify the exact runtime archive")
            if step.get("continue-on-error"):
                problems.append(
                    f"{name!r} must not mask {GATE_MODULE} failures with continue-on-error"
                )
            if not _is_unconditional_step_if(step.get("if")):
                problems.append(
                    f"{name!r} must not gate {GATE_MODULE} behind conditional if: {step.get('if')!r}"
                )
        verified_groups = _flag_values(text, "--verify-group")
        verified_topos = _flag_values(text, "--topology")
        verified_dirs = _flag_values(text, "--artifacts")
        if group and verified_groups != {group}:
            problems.append(
                f"{name!r} must run --verify-group {group}, got {sorted(verified_groups)}"
            )
        if verified_topos != {topology}:
            problems.append(
                f"{name!r} is required for {topology} but audits {sorted(verified_topos)}"
            )
        if download_dir and verified_dirs != {download_dir}:
            problems.append(
                f"{name!r} must audit --artifacts {download_dir}, got {sorted(verified_dirs)}"
            )

    triggers_ = triggers(document)
    for event in sorted(promised - set(triggers_)):
        problems.append(f"{document.get('workflow')}: {event} is not a trigger, so "
                        f"{name!r} cannot run for it")
    return problems


def _trigger_problems(
    contract: Dict[str, Any], document: Dict[str, Any],
) -> List[str]:
    """A path filter is the only way a required check silently stops running."""
    problems: List[str] = []
    block = triggers(document)
    for event in ("push", "pull_request"):
        if event not in block:
            problems.append(f"{document.get('workflow')}: no {event} trigger, so the "
                            "required checks never run for it")
            continue
        options = block.get(event)
        if options is None:
            continue
        if not isinstance(options, dict):
            continue
        for key in ("paths", "paths-ignore"):
            if key in options:
                problems.append(f"{document.get('workflow')}: the {event} trigger filters "
                                f"{key}, so a required check can silently stop running")
    promised = {event for check in contract.get("checks") or []
                for event in check.get("events") or []}
    for event in sorted(promised - set(block)):
        problems.append(f"{document.get('workflow')}: the contract promises {event} but the "
                        "workflow does not subscribe to it")
    return problems


def _lifecycle_problems(contract: Dict[str, Any], root: Path) -> List[str]:
    """The paths whose change must be judged by the recovery cases."""
    problems: List[str] = []
    paths = contract.get("lifecycle_paths") or []
    if not paths:
        problems.append("the contract names no lifecycle path, so the recovery gate covers nothing")
    for entry in paths:
        path = (Path(root) / str(entry)).resolve()
        try:
            path.relative_to(Path(root).resolve())
        except ValueError:
            problems.append(f"{entry}: escapes the repository")
            continue
        if not path.exists():
            problems.append(f"{entry}: no such path in the tree")
        elif path.is_dir() and not any(path.rglob("*")):
            problems.append(f"{entry}: the directory holds nothing")
    return problems


def live_problems(contract: Dict[str, Any], payload: Dict[str, Any]) -> List[str]:
    """The live ruleset against the contract, field by field."""
    problems: List[str] = []
    ruleset = contract.get("ruleset") or {}
    if payload.get("id") != ruleset.get("id"):
        problems.append(f"the live ruleset is {payload.get('id')!r}, the contract names "
                        f"{ruleset.get('id')!r}")
    for field in ("name", "enforcement"):
        if payload.get(field) != ruleset.get(field):
            problems.append(f"the live ruleset has {field} {payload.get(field)!r}, the contract "
                            f"records {ruleset.get(field)!r}")
    include = ((payload.get("conditions") or {}).get("ref_name") or {}).get("include") or []
    if set(include) != set(ruleset.get("include") or []):
        problems.append(f"the live ruleset applies to {sorted(include)}, the contract records "
                        f"{sorted(ruleset.get('include') or [])}")
    bypass = sorted(
        (int(actor.get("actor_id") or 0), str(actor.get("actor_type") or ""),
         str(actor.get("bypass_mode") or ""))
        for actor in payload.get("bypass_actors") or []
    )
    expected = sorted(
        (int(actor.get("actor_id") or 0), str(actor.get("actor_type") or ""),
         str(actor.get("bypass_mode") or ""))
        for actor in ruleset.get("bypass_actors") or []
    )
    if bypass != expected:
        problems.append(f"the live ruleset bypasses {bypass}, the contract records {expected}")
    for actor in payload.get("bypass_actors") or []:
        if str(actor.get("bypass_mode") or "") not in BYPASS_MODES:
            problems.append(f"the live ruleset bypasses with mode {actor.get('bypass_mode')!r}")
    parameters: Dict[str, Any] = {}
    for rule in payload.get("rules") or []:
        if rule.get("type") == "required_status_checks":
            parameters = rule.get("parameters") or {}
    if not parameters:
        problems.append("the live ruleset carries no required_status_checks rule")
    else:
        contexts = [
            str(entry.get("context") or "")
            for entry in parameters.get("required_status_checks") or []
        ]
        if set(contexts) != set(ruleset.get("required_status_checks") or []):
            problems.append(f"the live ruleset requires {sorted(contexts)}, the contract records "
                            f"{sorted(ruleset.get('required_status_checks') or [])}")
        if len(contexts) != len(set(contexts)):
            problems.append("the live ruleset requires the same check more than once")
        for field in ("do_not_enforce_on_create", "strict_required_status_checks_policy"):
            if parameters.get(field) != ruleset.get(field):
                problems.append(f"the live ruleset has {field} {parameters.get(field)!r}, the "
                                f"contract records {ruleset.get(field)!r}")
    return problems


def fetch_ruleset(contract: Dict[str, Any]) -> Tuple[Optional[Dict[str, Any]], str]:
    """The live ruleset, or the reason it could not be read."""
    repository = contract.get("repository")
    ruleset_id = (contract.get("ruleset") or {}).get("id")
    command = ["gh", "api", f"/repos/{repository}/rulesets/{ruleset_id}"]
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=60, check=False,
        )
    except (OSError, subprocess.SubprocessError) as error:
        return None, f"{' '.join(command)} could not run: {error}"
    if completed.returncode != 0:
        tail = (completed.stderr or completed.stdout or "").strip().splitlines()
        last = tail[-1] if tail else ""
        return None, f"{' '.join(command)} exited {completed.returncode}: {last}"
    try:
        return json.loads(completed.stdout), ""
    except json.JSONDecodeError as error:
        return None, f"{' '.join(command)} did not answer JSON: {error}"


def _read_result(run: Path) -> Tuple[Optional[Dict[str, Any]], str]:
    path = run / "result.json"
    try:
        return json.loads(path.read_text(encoding="utf-8")), ""
    except (OSError, json.JSONDecodeError) as error:
        return None, f"{run}: result.json cannot be read back ({error})"


def _discover_run_dirs(directory: Path) -> List[Path]:
    """Find every top-level run directory under ``directory`` (recursively, skipping evidence/)."""
    root = Path(directory)
    if not root.is_dir():
        return []
    found: List[Path] = []
    for result_file in sorted(root.rglob("result.json")):
        rel = result_file.relative_to(root)
        if "evidence" in rel.parts:
            continue
        found.append(result_file.parent)
    return found


def product_identity_problems(records: Sequence[Dict[str, Any]]) -> List[str]:
    products = [(record.get("environment") or {}).get("product") for record in records]
    if not any(product is not None for product in products):
        return []
    problems: List[str] = []
    identities: Set[Tuple[str, str, str]] = set()
    for product in products:
        if not isinstance(product, dict) or product.get("product_source_kind") != "runtime":
            problems.append("runtime evidence is mixed with source or missing product identity")
            continue
        values = tuple(str(product.get(key) or "") for key in (
            "product_commit", "runtime_archive_sha256", "runtime_manifest_sha256",
        ))
        if not all(re.fullmatch(r"[0-9a-f]{" + str(length) + r"}", value)
                   for value, length in zip(values, (40, 64, 64))):
            problems.append("runtime product identity has missing or malformed commit/digests")
            continue
        identities.add(values)
    if len(identities) > 1:
        problems.append("runtime evidence measured different product commits or digests")
    return problems


def _context_kwargs(runtime_archive: Optional[Path]) -> Dict[str, Any]:
    runtime_identity = None
    if runtime_archive is not None:
        from tools.verify_distribution import archive_identity
        runtime_identity = archive_identity(Path(runtime_archive))
    repository = None
    if runtime_archive is not None or os.environ.get("GITHUB_ACTIONS") == "true":
        repository = result_v2.repository_commit() or None
    return {
        "runtime_identity": runtime_identity,
        "repository_commit": repository,
        "ci_run_id": os.environ.get("GITHUB_RUN_ID") or None,
        "ci_run_attempt": os.environ.get("GITHUB_RUN_ATTEMPT") or None,
        "campaign_id": os.environ.get("GOWAVE_E2E_CAMPAIGN_ID") or None,
    }


def _context_or_problems(
    runtime_archive: Optional[Path],
) -> Tuple[Optional[Dict[str, Any]], List[str]]:
    try:
        return _context_kwargs(runtime_archive), []
    except Exception as error:
        return None, [f"{runtime_archive}: runtime archive refused: {error}"]


def _validate_cell(
    run: Path, *, split_aio: bool = False,
) -> Tuple[Optional[Dict[str, Any]], Optional[Dict[str, Any]], List[str]]:
    data, error = _read_result(run)
    if data is None:
        return None, None, [error]
    expected_path = run / result_v2.EXPECTED_FILE_NAME
    try:
        expected = json.loads(expected_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return data, None, [
            f"{run}: expected-execution.json cannot be read back ({error})"
        ]
    mode = 'full'
    if split_aio:
        plan = data.get('plan')
        if not isinstance(plan, Mapping) or plan.get('selection_mode') not in result_v2.AIO_PARTS:
            return data, None, [f'{run}: expected an access or lifecycle AIO report']
        mode = plan['selection_mode']
    problems = [
        f"{run}: {problem}"
        for problem in result_v2.validate_result_v2(data, expected, selection_mode=mode)
    ]
    return data, expected, problems


def _cell_identity(data: Dict[str, Any]) -> Tuple[str, str, str, Tuple[str, str]]:
    execution = data.get("execution") if isinstance(data.get("execution"), Mapping) else {}
    plan = data.get("plan") if isinstance(data.get("plan"), Mapping) else {}
    candidate = data.get("candidate") if isinstance(data.get("candidate"), Mapping) else {}
    return (
        str(execution.get("campaign_id") or ""),
        str(execution.get("cell_id") or ""),
        str(execution.get("ci_run_attempt") or ""),
        (
            str(candidate.get("product_commit") or ""),
            str(candidate.get("harness_commit") or ""),
        ),
    )


def aggregate_problems(
    directory: Path,
    *,
    runtime_archive: Optional[Path] = None,
) -> List[str]:
    """Judge every topology a required check proves, not one run of one."""
    problems: List[str] = []
    runs = trace.run_directories(Path(directory))
    if not runs:
        return [
            f"{directory}: holds no finished run (no result.json), so the aggregate is unproven"
        ]
    latest: Dict[str, Tuple[Path, Dict[str, Any]]] = {}
    for run in runs:
        data, error = _read_result(run)
        if data is None:
            problems.append(error)
            continue
        plan = data.get("plan") if isinstance(data.get("plan"), Mapping) else {}
        topology = str(plan.get("topology") or data.get("topology") or "")
        latest[topology] = (run, data)
    context, context_problems = _context_or_problems(runtime_archive)
    if context_problems:
        return context_problems
    cell_ids: List[str] = []
    campaigns: Set[str] = set()
    candidates: Set[Tuple[str, str]] = set()
    for topology in TOPOLOGIES:
        if topology not in latest:
            problems.append(
                f"{directory}: no {topology} run finished, so the aggregate is unproven"
            )
    for topology in sorted(latest):
        run, data = latest[topology]
        if topology not in TOPOLOGIES:
            problems.append(f"{run}: records topology {topology!r}, which no gate requires")
        expected_path = run / result_v2.EXPECTED_FILE_NAME
        try:
            expected = json.loads(expected_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            problems.append(
                f"{run}: expected-execution.json cannot be read back ({error})"
            )
            continue
        problems.extend(
            f"{run}: {problem}"
            for problem in result_v2.validate_result_v2(data, expected)
        )
        problems.extend(
            f"{run}: {problem}"
            for problem in result_v2.context_problems(expected, **context)
        )
        campaign, cell_id, _attempt, candidate = _cell_identity(data)
        if campaign:
            campaigns.add(campaign)
        if cell_id:
            if cell_id in cell_ids:
                problems.append(f"{run}: duplicate cell_id {cell_id!r}")
            cell_ids.append(cell_id)
        if any(candidate):
            candidates.add(candidate)
    if len(campaigns) > 1:
        problems.append(f"the runs belong to different campaigns: {sorted(campaigns)}")
    if len(candidates) > 1:
        problems.append("the runs measured different product or harness commits")
    return problems


def verify_group_problems(
    directory: Path,
    group: str,
    topology: str,
    *,
    runtime_archive: Optional[Path] = None,
    split_aio: bool = False,
) -> List[str]:
    """Verify every required distribution passed ``group`` for ``topology`` at one commit."""
    if split_aio and (topology != 'aio' or group != 'recovery' or not runtime_archive):
        return ['--split-aio requires the AIO recovery group and its runtime archive']
    try:
        required = groups.required_ids(group, topology)
    except ValueError as error:
        return [str(error)]

    root = Path(directory)
    runs = _discover_run_dirs(root)
    if not runs:
        return [
            f"{root}: holds no finished run (no result.json), so {group}/{topology} is unproven"
        ]

    problems: List[str] = []
    context, context_problems = _context_or_problems(runtime_archive)
    if context_problems:
        return context_problems
    expected_distributions = sorted(target_image.DISTRIBUTIONS)
    by_distribution: Dict[str, List[Tuple[Path, Dict[str, Any], Dict[str, Any]]]] = {}

    for run in runs:
        data, expected, cell_problems = _validate_cell(run, split_aio=split_aio)
        if cell_problems:
            problems.extend(cell_problems)
        if expected is not None:
            problems.extend(
                f"{run}: {problem}"
                for problem in result_v2.context_problems(expected, **context)
            )
        if data is None or expected is None or cell_problems:
            continue
        plan = data.get("plan") if isinstance(data.get("plan"), Mapping) else {}
        run_topology = str(plan.get("topology") or "")
        if run_topology != topology:
            problems.append(f"{run}: records topology {run_topology!r}, expected {topology!r}")
            continue
        distribution = str(plan.get("distribution") or "")
        if distribution not in target_image.DISTRIBUTIONS:
            problems.append(
                f"{run}: records unknown or missing distribution {distribution!r}"
            )
            continue
        by_distribution.setdefault(distribution, []).append((run, data, expected))

    for distribution in expected_distributions:
        entries = by_distribution.get(distribution) or []
        if not entries:
            problems.append(
                f"{root}: missing distribution {distribution!r} for {topology} {group} audit"
            )
        elif split_aio:
            parts = sorted(data['plan']['selection_mode'] for _, data, _ in entries)
            if parts != sorted(result_v2.AIO_PARTS):
                problems.append(f'{distribution}: need exactly one access and one lifecycle report, got {parts}')
            options = entries[0][1]['plan']['options']
            if any(data['plan']['options'] != options for _, data, _ in entries):
                problems.append(f'{distribution}: AIO parts used different options')
        elif len(entries) > 1:
            names = [entry[0].name for entry in entries]
            problems.append(
                f"{distribution}: multiple runs found ({names}); expected exactly one per distribution"
            )

    cell_ids: List[str] = []
    campaigns: Set[str] = set()
    candidates: Set[Tuple[str, str]] = set()
    attempts: Set[Tuple[str, str]] = set()
    for distribution in sorted(by_distribution):
        for run, data, expected in by_distribution[distribution]:
            campaign, cell_id, attempt, candidate = _cell_identity(data)
            if split_aio:
                attempts.add((str(data['execution'].get('ci_run_id') or ''), attempt))
            if campaign:
                campaigns.add(campaign)
            if cell_id:
                if cell_id in cell_ids:
                    problems.append(f"duplicate cell_id {cell_id!r}")
                cell_ids.append(cell_id)
            if any(candidate):
                candidates.add(candidate)
            if split_aio and data['plan']['selection_mode'] == 'access':
                continue
            expected_journeys = {
                str(entry.get("id"))
                for entry in expected.get("journeys") or []
                if isinstance(entry, Mapping)
            }
            for required_id in required:
                if required_id not in expected_journeys:
                    problems.append(
                        f"{distribution} ({run.name}): required {group} journey {required_id!r} "
                        "is not in the expected plan"
                    )
            journeys = data.get("journeys") if isinstance(data.get("journeys"), list) else []
            for item in groups.unmet(
                required,
                [SimpleNamespace(id=entry.get("id"), status=entry.get("status"))
                 for entry in journeys if isinstance(entry, Mapping)],
                passing="PASS",
            ):
                problems.append(f"{distribution} ({run.name}): {group} case {item}")
    if len(attempts) > 1:
        problems.append('AIO parts belong to different CI runs or attempts')
    if len(campaigns) > 1:
        problems.append(f"the distribution runs belong to different campaigns: {sorted(campaigns)}")
    if len(candidates) > 1:
        problems.append("the distribution runs measured different product or harness commits")
    return problems


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python3 -m tools.podman_e2e.gate",
        description="Hold the required status checks, the workflow and the ruleset equal.",
    )
    parser.add_argument("--check", action="store_true",
                        help="judge the contract against the workflow (offline)")
    parser.add_argument("--live", action="store_true",
                        help="also read the ruleset back through the GitHub API")
    parser.add_argument("--artifacts", metavar="DIRECTORY",
                        help="judge a root of finished runs as one aggregate or with --verify-group")
    parser.add_argument('--split-aio', action='store_true',
                        help='require both AIO parts per distribution in the recovery audit')
    parser.add_argument("--verify-group", metavar="GROUP",
                        help="verify a required case group across all four distribution artifacts")
    parser.add_argument("--topology", metavar="TOPOLOGY",
                        help="target topology for --verify-group (e.g. aio or multi-node)")
    parser.add_argument("--runtime-archive", metavar="PATH",
                        help="verified runtime archive for the expected candidate identity")
    arguments = parser.parse_args(list(sys.argv[1:] if argv is None else argv))

    if arguments.split_aio and not arguments.verify_group:
        parser.error('--split-aio requires --verify-group recovery')
    if arguments.verify_group:
        if not arguments.topology or not arguments.artifacts:
            parser.error("--verify-group requires both --topology and --artifacts")
        problems = verify_group_problems(
            Path(arguments.artifacts), arguments.verify_group, arguments.topology,
            runtime_archive=arguments.runtime_archive, split_aio=arguments.split_aio,
        )
        if problems:
            print(
                f"gate: {arguments.verify_group}/{arguments.topology} audit failed under "
                f"{arguments.artifacts}"
            )
            for problem in problems:
                print(f"  - {problem}")
            return 1
        print(
            f"gate: {arguments.verify_group}/{arguments.topology} passed across all "
            f"{len(target_image.DISTRIBUTIONS)} distributions at one commit under {arguments.artifacts}"
        )
        return 0

    if arguments.artifacts:
        problems = aggregate_problems(
            Path(arguments.artifacts), runtime_archive=arguments.runtime_archive
        )
        if problems:
            print("gate: the aggregate is unproven or red")
            for problem in problems:
                print(f"  - {problem}")
            return 1
        print(f"gate: every required topology passed at one commit under {arguments.artifacts}")
        return 0
    if not arguments.check and not arguments.live:
        parser.error("nothing to do: pass --check, --live, --artifacts or --verify-group")

    contract = load_contract()
    document = load_workflow(contract)
    problems = contract_problems(contract, document)
    if arguments.live:
        payload, error = fetch_ruleset(contract)
        if payload is None:
            print(f"gate: the ruleset could not be read back ({error})")
            return 2
        problems.extend(live_problems(contract, payload))
    checks = contract.get("checks") or []
    if problems:
        print("gate: the required checks disagree with what publishes them")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    names = ", ".join(str(check.get("name")) for check in checks)
    source = "the workflow and the live ruleset" if arguments.live else "the workflow"
    print(f"gate: {len(checks)} required checks agree with {source}: {names}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
