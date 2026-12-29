"""Requirement -> scenario -> case/test -> CI job traceability for this change.

The delta spec states 45 scenarios; the suites declare 43 All-in-One and 57
Multi-Node cases; five workflows declare the jobs that run them. Nothing ties
those three inventories together, so a scenario can lose its case, a case can
lose its scenario, and a row can cite a test or a job that does not exist —
all while every suite stays green. This module is that tie, and it is checked
rather than described:

``tests/cases/traceability.yaml`` holds one row per spec scenario. A row names
the case ids the suites declare, the ``unittest`` ids that pin the same
behaviour, and the CI jobs that run them. ``validate`` refuses a row that the
spec does not have, a spec scenario without a row, an id no suite declares, a
test that is not there, a job no workflow declares, a duplicate scenario, and a
declared Podman case that neither a row nor a ``cases_by_requirement`` entry
accounts for.

A row may instead carry ``gap``: the task id that owns the missing work. That
is not a way to pass — ``--strict`` reports every gap as a failure, and the
ledger keeps the audit open until the gap list is empty. ``--check`` stays
usable while the gaps exist so the mapping can be reviewed as it is filled in.

``behaviours`` is the second view: one entry per promise too narrow to be a
scenario — a missing User-Agent header, one Vision combination, one kind of DNS
answer. Each quotes the ``matrix.yaml`` declaration it rests on, so the report
cannot describe a policy the manifest has dropped, and ``behaviour_obligations``
names what the view has to cover, including every value of a list such as the
four Vision combinations.

``docs/PODMAN_E2E_TRACEABILITY.md`` is the same table for a reader who will not
open the YAML. It is generated (``--markdown``) and it is a fixed point: the
audit re-renders the table and refuses a report that is not that text, so the
published page cannot describe a mapping the table no longer holds.

``shared_contracts`` maps this capability to the other one:
`openspec/specs/live-vps-e2e/spec.md` states the contracts both suites assert —
subscription policy, case counts, Vision independence, firewall evidence,
redaction, result semantics — and each entry quotes the sentences it rests on,
names the catalog cases that hold it here, and resolves every count against the
manifest. ``validate_contracts`` refuses a requirement the live spec does not
state, a quote it has dropped or reworded, a case that is not ``live-parity`` in
a container, and a count whose numbers disagree, so a divergence is reported
against this capability rather than accepted as a container-only variant.

``--verify-run`` reads a finished run back the other way: ``overall: PASS`` is
an aggregate, so the command counts the data-plane cases that run wrote and
refuses one that executed fewer than the manifest owes, or one whose positive
case did not pass.
"""
from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import yaml

from tools.podman_e2e import catalog as catalog_module
from tools.podman_e2e import matrix as matrix_module

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
CHANGE_NAME = "podman-full-e2e"
LEDGER_CHANGE = "replace-mocked-tests-with-user-journeys"


def change_root(repo_root: Path = REPO_ROOT, name: str = CHANGE_NAME) -> Path:
    """The change's own directory, live or archived.

    Archiving moves `openspec/changes/<name>` under `archive/<date>-<name>`, and
    the ledger this module reads moves with it, so the directory is resolved
    rather than pinned to the pre-archive location.
    """
    live = repo_root / "openspec" / "changes" / name
    if live.is_dir():
        return live
    archived = sorted(
        (repo_root / "openspec" / "changes" / "archive").glob(f"*-{name}")
    )
    if len(archived) != 1:
        raise FileNotFoundError(
            f"expected one archived {name} change, found {len(archived)}"
        )
    return archived[0]


# The capability's spec is the permanent home of the requirements once the
# change is archived; the delta is a copy of the same text while it is live.
SPEC_PATH = REPO_ROOT / "openspec" / "specs" / "podman-e2e" / "spec.md"
TABLE_PATH = REPO_ROOT / "tests" / "cases" / "traceability.yaml"
TASKS_PATH = change_root(name=LEDGER_CHANGE) / "tasks.md"
WORKFLOWS = REPO_ROOT / ".github" / "workflows"
REPORT_PATH = REPO_ROOT / "docs" / "PODMAN_E2E_TRACEABILITY.md"
MATRIX_PATH = REPO_ROOT / "tests" / "cases" / "matrix.yaml"
LIVE_SPEC_PATH = REPO_ROOT / "openspec" / "specs" / "live-vps-e2e" / "spec.md"
LIFECYCLE_SPEC_PATH = REPO_ROOT / "openspec" / "specs" / "lifecycle-management" / "spec.md"

# The contracts this capability shares with the live acceptance capability, in
# the ledger's own order. The table has to record every one of them and nothing
# else: a contract nobody mapped is the divergence the audit exists to find,
# and one invented here would be a claim the live spec never makes.
SHARED_CONTRACTS: Tuple[str, ...] = (
    "subscription-policy",
    "case-counts",
    "vision-independence",
    "firewall-evidence",
    "redaction",
    "result-semantics",
)

# The numbers the live spec states as words ("sixteen, eighteen, or twenty"),
# so a count can be compared with the manifest's digits rather than with a
# second paraphrase of the same claim.
NUMBER_WORDS: Dict[str, int] = {
    word: value
    for value, word in enumerate(
        (
            "zero", "one", "two", "three", "four", "five", "six", "seven",
            "eight", "nine", "ten", "eleven", "twelve", "thirteen", "fourteen",
            "fifteen", "sixteen", "seventeen", "eighteen", "nineteen", "twenty",
            "twenty-one", "twenty-two", "twenty-three", "twenty-four",
        )
    )
}
NUMBER_RE = re.compile(
    r"\b(\d+|" + "|".join(sorted(NUMBER_WORDS, key=len, reverse=True)) + r")\b"
)

TOPOLOGIES: Tuple[str, ...] = ("aio", "multi-node", "panel-only")

# The traceability format. The v2 rows name catalog journeys and their steps
# plus the standalone static audits; the old unittest class ids and the raw
# catalog `cases` field are refused after the migration instead of ignored.
TRACE_SCHEMA = "gowave-podman-traceability/v2"
TRACE_VERSION = 2
ROW_FIELDS: Sequence[str] = ("scenario", "journeys", "audits", "jobs", "gap")
JOURNEY_REF_FIELDS: Sequence[str] = ("id", "steps", "topologies")
LEGACY_ROW_FIELDS: Sequence[str] = ("tests", "cases", "topologies")

# Standalone static audits replace the old unittest classes that pinned static
# contracts without touching a product surface. Every id maps to an executable
# command from the fast CI contract; a python target must exist in the tree.
AUDITS: Dict[str, Dict[str, str]] = {
    "source-syntax": {
        "command": "python3 -m tools.source_syntax",
        "target": "tools/source_syntax.py",
    },
    "shellcheck": {
        "command": "shellcheck --severity=error gowave-auto.sh gowave-node-auto.sh "
                   "gowave-cleanup.sh install.sh assets/backup/gowave-backup.sh "
                   "modules/*.sh tests/systemd/*.sh tests/systemd/guest/*.sh",
    },
    "openspec-validate": {
        "command": "openspec validate --all --strict",
    },
    "terminology-guard": {
        "command": "python3 -m tools.terminology_guard --self-check",
        "target": "tools/terminology_guard.py",
    },
    "readme-audit": {
        "command": "python3 -m tools.readme_audit --self-check",
        "target": "tools/readme_audit.py",
    },
    "ci-audit": {
        "command": "python3 -m tools.ci_audit --self-check",
        "target": "tools/ci_audit.py",
    },
    "runtime-inventory": {
        "command": "python3 -m tools.runtime_inventory --self-check",
        "target": "tools/runtime_inventory.py",
    },
    "verification-migration": {
        "command": "python3 -m tools.verification_migration check",
        "target": "tools/verification_migration.py",
    },
    "catalog-check": {
        "command": "python3 -m tools.podman_e2e.catalog check",
        "target": "tools/podman_e2e/catalog.py",
    },
    "trace-check": {
        "command": "python3 -m tools.podman_e2e.trace --check",
        "target": "tools/podman_e2e/trace.py",
    },
    "gate-check": {
        "command": "python3 -m tools.podman_e2e.gate --check",
        "target": "tools/podman_e2e/gate.py",
    },
    "harness-audit": {
        "command": "python3 -m tools.podman_e2e.harness_audit --self-check",
        "target": "tools/podman_e2e/harness_audit.py",
    },
    "mock-audit": {
        "command": "python3 -m tools.mock_audit --self-check",
        "target": "tools/mock_audit.py",
    },
    "test-map": {
        "command": "python3 -m tools.test_map check",
        "target": "tools/test_map.py",
    },
}

REQUIREMENT_RE = re.compile(r"^### Requirement:\s*(.+?)\s*$")
SCENARIO_RE = re.compile(r"^#### Scenario:\s*(.+?)\s*$")
TASK_RE = re.compile(r"^- \[(?P<box>[ xX])\] (?P<id>\d+(?:\.\d+)?) ")


def parse_spec(path: Path = SPEC_PATH) -> List[Tuple[str, str]]:
    """Every (requirement, scenario) pair the delta spec states, in order.

    The table is keyed by these two strings, so a scenario renamed in the spec
    turns its row into an unknown one and the audit says so instead of quietly
    keeping the old name.
    """
    pairs: List[Tuple[str, str]] = []
    requirement: Optional[str] = None
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        match = REQUIREMENT_RE.match(line)
        if match:
            requirement = match.group(1)
            continue
        match = SCENARIO_RE.match(line)
        if match:
            if requirement is None:
                raise ValueError(f"scenario before any requirement: {match.group(1)!r}")
            pairs.append((requirement, match.group(1)))
    return pairs


def parse_lifecycle_spec(path: Path = LIFECYCLE_SPEC_PATH) -> Set[str]:
    """All requirement names the lifecycle-management spec states.

    The traceability table maps cases to requirements from both the podman-e2e
    delta spec and the archived lifecycle-management spec. This function
    extracts the requirement names so the audit accepts cases mapped to
    lifecycle requirements.
    """
    requirements: Set[str] = set()
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        match = REQUIREMENT_RE.match(line)
        if match:
            requirements.add(match.group(1))
    return requirements


def load_table(path: Path = TABLE_PATH) -> Dict[str, Any]:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def rows(table: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Flatten the requirement groups into rows that keep their requirement."""
    flat: List[Dict[str, Any]] = []
    for group in table.get("requirements") or []:
        requirement = group.get("requirement")
        for row in group.get("scenarios") or []:
            flat.append({**row, "requirement": requirement})
    return flat


def unstated(table: Dict[str, Any]) -> List[Dict[str, Any]]:
    """Journeys that serve a requirement the delta spec states without a scenario.

    A requirement can be broader than the scenarios that illustrate it — the
    failure-injection requirement names dependency, network, service,
    filesystem and process faults while the spec states two scenarios. These
    entries keep such a journey in the audit instead of leaving it an orphan,
    and each has to name the requirement it serves and why no scenario fits.
    """
    return list(table.get("journeys_by_requirement") or [])


def _matrix_inbound_packs() -> Dict[str, Tuple[int, ...]]:
    data = load_matrix()
    return {
        str(entry.get("id")): matrix_module.inbound_packs(str(entry.get("id")), data)
        for entry in data.get("inbounds") or []
    }


def _combination_packs(
    topology: str, combination: str,
) -> Tuple[Optional[int], Optional[int]]:
    """The Panel and Node protocol pack numbers one matrix combination names."""
    if topology == "aio":
        try:
            return int(combination), None
        except ValueError:
            return None, None
    if topology == "multi-node":
        panel, _, node = str(combination).partition("-")
        try:
            return int(panel), int(node)
        except ValueError:
            return None, None
    return None, None


# Old run directories record the pre-pack Vision combination. Reading them maps
# that combination to the packs it selected (compatibility base or extended).
LEGACY_COMBINATIONS = {
    "disabled": "3",
    "enabled": "4",
    "neither": "3-3",
    "panel-only": "4-3",
    "node-only": "3-4",
    "both": "4-4",
}


def _tuple_applies(
    tuple_entry: Dict[str, Any],
    topology: str,
    inbound_packs: Dict[str, Tuple[int, ...]],
    pack: int,
    node_pack: Optional[int],
) -> bool:
    packs = inbound_packs.get(str(tuple_entry.get("inbound")), ())
    if topology == "aio":
        return pack in packs
    if topology == "multi-node":
        node = str(tuple_entry.get("node") or "")
        return (pack if node == "panel" else node_pack) in packs
    return False


def _journey_applies(
    case: Dict[str, Any],
    topology: str,
    inbound_packs: Dict[str, Tuple[int, ...]],
    pack: Optional[int],
    node_pack: Optional[int],
) -> bool:
    tuples = [
        tuple_entry
        for step in case.get("steps") or []
        if isinstance(step, dict)
        for tuple_entry in step.get("matrix_tuples") or []
        if isinstance(tuple_entry, dict)
    ]
    if not tuples:
        return True
    if pack is None:
        # No pack combination chosen: the universe of declared journeys.
        return True
    return all(
        _tuple_applies(
            tuple_entry, topology, inbound_packs, pack,
            pack if node_pack is None else node_pack,
        )
        for tuple_entry in tuples
    )


def _direct_driver(case: Dict[str, Any], topology: str) -> bool:
    """Whether the catalog entry is the executable declaration itself, not an alias."""
    facts = (case.get("drivers") or {}).get(topology)
    if not facts:
        return False
    executable_id = facts.get("case") or case.get("id")
    return executable_id == case.get("id")


def declared_cases(
    pack: Optional[int] = None,
    node_pack: Optional[int] = None,
    catalogue: Optional[Dict[str, Any]] = None,
) -> Dict[str, List[str]]:
    """The executable journeys each topology declares, from the catalog and matrix.

    No suite module is imported: the catalog records the executable
    declarations, and a step's matrix tuples decide applicability by the
    protocol pack of the node that runs them. With no pack given the universe
    of declared journeys is returned, every inbound belonging to some pack.
    """
    catalogue = catalogue if catalogue is not None else catalog_module.load_catalog()
    inbound_packs = _matrix_inbound_packs()
    declared: Dict[str, List[str]] = {topology: [] for topology in TOPOLOGIES}
    for case in catalogue.get("cases") or []:
        if not isinstance(case, dict) or not case.get("id"):
            continue
        for topology in TOPOLOGIES:
            if not _direct_driver(case, topology):
                continue
            if not _journey_applies(case, topology, inbound_packs, pack, node_pack):
                continue
            declared[topology].append(str(case["id"]))
    return declared


def declared_jobs(directory: Path = WORKFLOWS) -> Dict[str, str]:
    """Every job name the workflows declare, mapped to its workflow file."""
    names: Dict[str, str] = {}
    for path in sorted(Path(directory).glob("*.yml")):
        document = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        for key, job in (document.get("jobs") or {}).items():
            name = (job or {}).get("name") or key
            names[name] = path.name
    return names


def task_boxes(path: Path = TASKS_PATH) -> Dict[str, bool]:
    """Task id -> whether its box is still open."""
    boxes: Dict[str, bool] = {}
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        match = TASK_RE.match(line)
        if match:
            boxes[match.group("id")] = match.group("box") == " "
    return boxes


def audit_registry_problems() -> List[str]:
    """Every audit ID is backed by an executable command from the static CI contract."""
    problems: List[str] = []
    for audit_id, entry in sorted(AUDITS.items()):
        if not re.fullmatch(r"[a-z0-9][a-z0-9-]*", audit_id):
            problems.append(f"audit {audit_id!r} is not a stable kebab-case id")
        command = entry.get("command")
        if not isinstance(command, str) or not command.strip():
            problems.append(f"audit {audit_id!r} declares no executable command")
        target = entry.get("target")
        if target is not None and not (REPO_ROOT / str(target)).is_file():
            problems.append(f"audit {audit_id!r} command target {target!r} does not exist")
    return problems


def _audit_problems(label: str, values: Any) -> List[str]:
    if values is None:
        return []
    if not isinstance(values, list):
        return [f"{label}: audits must be a list of audit ids"]
    problems: List[str] = []
    seen: Set[str] = set()
    for value in values:
        if not isinstance(value, str) or value not in AUDITS:
            problems.append(f"{label}: unknown audit {value!r}")
            continue
        if value in seen:
            problems.append(f"{label}: audit {value!r} is listed twice")
        seen.add(value)
    return problems


def _journey_refs_problems(
    label: str,
    refs: Any,
    catalogue: Dict[str, Any],
) -> List[str]:
    """Validate explicit journey references, their ordered steps and topologies."""
    if refs is None:
        return []
    if not isinstance(refs, list):
        return [f"{label}: journeys must be a list"]
    by_id = {
        str(case.get("id")): case
        for case in catalogue.get("cases") or []
        if isinstance(case, dict) and case.get("id")
    }
    problems: List[str] = []
    for index, ref in enumerate(refs):
        ref_label = f"{label} journey {index}"
        if not isinstance(ref, dict):
            problems.append(f"{ref_label} is not a mapping")
            continue
        unknown = sorted(set(ref) - set(JOURNEY_REF_FIELDS))
        missing = [field for field in JOURNEY_REF_FIELDS if field not in ref]
        if unknown:
            problems.append(f"{ref_label} declares unknown fields {unknown}")
        if missing:
            problems.append(f"{ref_label} is missing fields {missing}")
        journey_id = ref.get("id")
        if not isinstance(journey_id, str) or not journey_id:
            problems.append(f"{ref_label}: id must be a non-empty string")
            continue
        entry = by_id.get(journey_id)
        if entry is None:
            problems.append(f"{ref_label}: unknown journey id {journey_id!r}")
            continue
        catalog_steps = [
            str(step.get("id"))
            for step in entry.get("steps") or []
            if isinstance(step, dict)
        ]
        steps = ref.get("steps")
        if not isinstance(steps, list) or not steps:
            problems.append(f"{label} {journey_id}: names no step of the journey")
        elif any(not isinstance(step, str) for step in steps):
            problems.append(f"{label} {journey_id}: steps must be strings")
        else:
            if len(set(steps)) != len(steps):
                problems.append(f"{label} {journey_id}: a step is listed twice")
            known_steps = []
            for step in steps:
                if step not in catalog_steps:
                    problems.append(
                        f"{label} {journey_id}: unknown step {step!r} for this journey "
                        f"(catalog steps: {catalog_steps})"
                    )
                else:
                    known_steps.append(step)
            indices = [catalog_steps.index(step) for step in known_steps]
            if indices != sorted(indices):
                problems.append(
                    f"{label} {journey_id}: steps are not in catalog order"
                )
        topologies = ref.get("topologies")
        if not isinstance(topologies, list) or not topologies:
            problems.append(f"{label} {journey_id}: names no topology")
        else:
            if len(set(topologies)) != len(topologies):
                problems.append(f"{label} {journey_id}: a topology is listed twice")
            drivers = entry.get("drivers") or {}
            for topology in topologies:
                if topology not in TOPOLOGIES:
                    problems.append(f"{label} {journey_id}: unknown topology {topology!r}")
                elif topology not in drivers:
                    problems.append(
                        f"{label} {journey_id}: missing executable driver for topology {topology!r}"
                    )
    return problems


def _legacy_field_problems(label: str, entry: Dict[str, Any], allowed: Sequence[str]) -> List[str]:
    problems: List[str] = []
    for field in ("tests", "cases", "topologies"):
        if field in entry:
            problems.append(
                f"{label}: legacy field {field!r} is not accepted; use journeys/steps or audits"
            )
    for field in sorted(set(entry) - set(allowed) - {"tests", "cases", "topologies", "requirement"}):
        problems.append(f"{label}: unknown field {field!r}")
    return problems


def _job_problems(label: str, values: Any, jobs: Dict[str, str]) -> List[str]:
    if values is None:
        return []
    if not isinstance(values, list) or any(not isinstance(job, str) for job in values):
        return [f"{label}: jobs must be a list of job names"]
    return [
        f"{label}: no workflow declares the job {job!r}"
        for job in values
        if job not in jobs
    ]


def validate(
    table: Dict[str, Any],
    spec: Sequence[Tuple[str, str]],
    declared: Dict[str, List[str]],
    jobs: Dict[str, str],
    tasks: Dict[str, bool],
    catalogue: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """Every way the table can disagree with the spec, the catalog and CI."""
    catalogue = catalogue if catalogue is not None else catalog_module.load_catalog()
    problems: List[str] = []
    if table.get("schema") != TRACE_SCHEMA:
        problems.append(
            f"traceability schema is {table.get('schema')!r}, expected {TRACE_SCHEMA!r}"
        )
    if table.get("version") != TRACE_VERSION:
        problems.append(
            f"traceability version is {table.get('version')!r}, expected {TRACE_VERSION}"
        )
    if "cases_by_requirement" in table:
        problems.append(
            "traceability legacy field 'cases_by_requirement' is not accepted; "
            "use journeys_by_requirement"
        )
    problems.extend(audit_registry_problems())
    stated = list(spec)
    known = set(stated)

    seen: Dict[Tuple[str, str], int] = {}
    named: Set[Tuple[str, str]] = set()
    mapped: Set[Tuple[str, str]] = set()
    for row in rows(table):
        requirement = row.get("requirement")
        scenario = row.get("scenario")
        key = (requirement, scenario)
        if key not in known:
            problems.append(f"not a scenario of the delta spec: {requirement} / {scenario}")
        seen[key] = seen.get(key, 0) + 1
        named.add(key)
        label = f"{requirement} / {scenario}"

        problems.extend(_legacy_field_problems(label, row, ROW_FIELDS))
        journeys = row.get("journeys") or []
        problems.extend(_journey_refs_problems(label, journeys, catalogue))
        audits = row.get("audits") or []
        problems.extend(_audit_problems(label, row.get("audits")))
        if isinstance(journeys, list):
            for ref in journeys:
                if not isinstance(ref, dict):
                    continue
                journey_id = ref.get("id")
                topologies = ref.get("topologies")
                if isinstance(journey_id, str) and isinstance(topologies, list):
                    for topology in topologies:
                        mapped.add((str(topology), journey_id))

        job_ids = row.get("jobs") or []
        problems.extend(_job_problems(label, row.get("jobs"), jobs))
        if (journeys or audits) and not job_ids:
            problems.append(f"{label}: names no CI job, so nothing runs what it claims")

        gap = row.get("gap")
        if gap is not None:
            task_id = str(gap).split()[0] if str(gap).strip() else ""
            if task_id not in tasks:
                problems.append(f"{label}: the gap names no task of the ledger: {gap!r}")
            elif not tasks[task_id]:
                problems.append(f"{label}: the gap is owned by {task_id}, whose box is already closed")
        elif not journeys and not audits:
            problems.append(
                f"{label}: has no journey, no audit, and no gap — it proves nothing"
            )

    for key, count in seen.items():
        if count > 1:
            problems.append(f"scenario listed {count} times: {key[0]} / {key[1]}")
    for key in stated:
        if key not in named:
            problems.append(f"no row for the scenario: {key[0]} / {key[1]}")

    requirements = {requirement for requirement, _scenario in stated}
    requirements.update(parse_lifecycle_spec())
    entry_rows = table.get("journeys_by_requirement")
    if entry_rows is None:
        entry_rows = []
    if not isinstance(entry_rows, list):
        problems.append("journeys_by_requirement must be a list")
        entry_rows = []
    for entry in entry_rows:
        if not isinstance(entry, dict):
            problems.append("journeys_by_requirement entry is not a mapping")
            continue
        requirement = entry.get("requirement")
        if requirement not in requirements:
            problems.append(f"a requirement no spec sentence states: {requirement!r}")
        if not str(entry.get("reason") or "").strip():
            problems.append(f"{requirement}: a journey serving the requirement names no reason")
        allowed = ("requirement", "reason", "journeys")
        for field in sorted(set(entry) - set(allowed) - {"cases"}):
            problems.append(f"{requirement}: unknown component field {field!r}")
        if "cases" in entry:
            problems.append(
                f"{requirement}: legacy field 'cases' is not accepted; use journeys"
            )
        journeys = entry.get("journeys") or []
        problems.extend(_journey_refs_problems(str(requirement), journeys, catalogue))
        if not isinstance(journeys, list) or not journeys:
            problems.append(f"{requirement}: names no journey")
            continue
        for ref in journeys:
            if not isinstance(ref, dict):
                continue
            journey_id = ref.get("id")
            topologies = ref.get("topologies")
            if not isinstance(journey_id, str) or not isinstance(topologies, list):
                continue
            for topology in topologies:
                pair = (str(topology), journey_id)
                if pair in mapped:
                    problems.append(
                        f"{requirement}: the journey {journey_id} ({topology}) is already mapped to a scenario"
                    )
                mapped.add(pair)
    for topology in TOPOLOGIES:
        for case_id in declared.get(topology, []):
            if (topology, case_id) not in mapped:
                problems.append(
                    f"orphan case: {case_id} ({topology}) is mapped to no scenario and no requirement"
                )
    return problems


def behaviours(table: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The single promises the report publishes beside the scenario rows.

    A scenario row answers "which case proves this sentence of the spec"; a
    behaviour answers "what does this one promise rest on" — a missing
    User-Agent, one Vision combination, one kind of DNS answer. Several
    behaviours share a row and a case, which is why they are a second view and
    not a second mapping: they add no coverage the row-level audit would
    otherwise miss, and each one quotes a declaration the manifest states so
    the report cannot claim a policy the matrix has moved away from.
    """
    return list(table.get("behaviours") or [])


def resolve_declaration(path: str, matrix: Dict[str, Any]) -> Tuple[Any, bool]:
    """The manifest value a dotted path names, and whether it is there."""
    node: Any = matrix
    for key in str(path).split("."):
        if not isinstance(node, dict) or key not in node:
            return None, False
        node = node[key]
    return node, True


def declaration_text(entry: Dict[str, Any], matrix: Dict[str, Any]) -> str:
    """How the report quotes a behaviour's declaration.

    A scalar declaration is an equality and a list declaration is one element
    of it, which is the difference the reader needs to see: the Vision
    combinations live in one list, and a row that names ``both`` has not
    restated the other three.
    """
    declares = entry.get("declares") or {}
    path = str(declares.get("path") or "")
    if not path:
        return "—"
    if "value" not in declares:
        return f"`{path}`"
    value, found = resolve_declaration(path, matrix)
    if found and isinstance(value, list):
        return f"`{path}` holds `{declares['value']}`"
    return f"`{path}` = `{declares['value']}`"


def _claim_key(value: Any) -> str:
    """A value's identity as a claim: ``both`` and ``403`` never collide."""
    return json.dumps(value, sort_keys=True)


def _declaration_problems(
    label: str,
    declares: Dict[str, Any],
    matrix: Dict[str, Any],
    claims: Dict[Tuple[str, str], str],
) -> List[str]:
    """Why a behaviour does not quote the manifest exactly as it stands.

    A declaration is either a scalar the behaviour repeats or a list it names
    one element of, so a Vision combination can be quoted without restating the
    whole list. Both forms are read from the manifest rather than trusted.
    """
    path = str(declares.get("path") or "")
    if not path:
        return [f"{label}: declares no manifest path"]
    value, found = resolve_declaration(path, matrix)
    if not found:
        return [f"{label}: declares {path!r}, which the manifest does not hold"]
    if "value" not in declares:
        return [f"{label}: {path} has to be quoted with the value the manifest states"]
    claimed = declares["value"]
    if isinstance(value, list):
        if claimed not in value:
            return [f"{label}: {path} does not hold {claimed!r}"]
    elif claimed != value:
        return [
            f"{label}: {path} is {value!r} in the manifest, the behaviour claims {claimed!r}"
        ]
    key = (path, _claim_key(claimed))
    if key in claims:
        return [f"{label}: {claims[key]} already claims {path} = {claimed!r}"]
    claims[key] = label
    return []


BEHAVIOUR_FIELDS: Sequence[str] = (
    "behaviour", "requirement", "journeys", "audits", "jobs", "declares",
)


def validate_behaviours(
    table: Dict[str, Any],
    spec: Sequence[Tuple[str, str]],
    jobs: Dict[str, str],
    matrix: Dict[str, Any],
    catalogue: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """Every way the named behaviours can disagree with what they quote.

    The obligations are what keep the block from shrinking: a declaration the
    table says the report covers has to be claimed by a behaviour, and an
    ``every_value`` obligation makes each element of the manifest's list one
    obligation of its own, so a new Vision combination is red until a behaviour
    names it.
    """
    catalogue = catalogue if catalogue is not None else catalog_module.load_catalog()
    problems: List[str] = []
    requirements = {requirement for requirement, _scenario in spec}
    entries = behaviours(table)
    seen: Set[str] = set()
    claims: Dict[Tuple[str, str], str] = {}
    for entry in entries:
        name = str(entry.get("behaviour") or "").strip()
        label = f"behaviour {name!r}" if name else "behaviour with no name"
        if not name:
            problems.append(f"{label}: has no text")
        if name in seen:
            problems.append(f"behaviour listed more than once: {name!r}")
        seen.add(name)
        requirement = entry.get("requirement")
        if requirement not in requirements:
            problems.append(f"{label}: no spec requirement {requirement!r}")
        problems.extend(_legacy_field_problems(label, entry, BEHAVIOUR_FIELDS))
        journeys = entry.get("journeys") or []
        problems.extend(_journey_refs_problems(label, journeys, catalogue))
        problems.extend(_audit_problems(label, entry.get("audits")))
        if not journeys and not entry.get("audits"):
            problems.append(f"{label}: names no journey or audit, so nothing proves it")
        job_ids = entry.get("jobs") or []
        if not job_ids:
            problems.append(f"{label}: names no CI job, so nothing runs what it claims")
        problems.extend(_job_problems(label, entry.get("jobs"), jobs))
        declares = entry.get("declares")
        if declares is not None:
            problems.extend(
                _declaration_problems(label, declares if isinstance(declares, dict) else {},
                                      matrix, claims)
            )

    obligations = list(table.get("behaviour_obligations") or [])
    if not obligations:
        problems.append(
            "no behaviour obligation: the table names nothing the behaviours have to cover"
        )
    claimed_paths = {path for path, _key in claims}
    for obligation in obligations:
        if not isinstance(obligation, dict):
            problems.append(f"behaviour obligation is not a mapping: {obligation!r}")
            continue
        path = str(obligation.get("path") or "")
        value, found = resolve_declaration(path, matrix)
        if not found:
            problems.append(
                f"behaviour obligation {path!r} names a declaration the manifest does not hold"
            )
            continue
        if obligation.get("every_value"):
            if not isinstance(value, list):
                problems.append(
                    f"behaviour obligation {path} asks for every value, but the manifest "
                    "states a single one"
                )
                continue
            for element in value:
                if (path, _claim_key(element)) not in claims:
                    problems.append(f"no behaviour names {path} = {element!r}")
        elif path not in claimed_paths:
            problems.append(f"no behaviour names {path}")
    return problems


def parse_live_spec(path: Path = LIVE_SPEC_PATH) -> Dict[str, str]:
    """The live capability's requirements by title, whitespace-normalised.

    The live spec is the other acceptance capability's own statement of the
    contracts this one shares with it. Comparing against the shipped file
    rather than a copy is the point: a sentence the live spec drops or rewords
    is a divergence the audit has to report, not a stale quote to excuse.
    """
    text = Path(path).read_text(encoding="utf-8")
    parts = re.split(r"^### Requirement:\s*(.+?)\s*$", text, flags=re.M)
    return {
        name: _squash(body) for name, body in zip(parts[1::2], parts[2::2])
    }


def _squash(text: str) -> str:
    return re.sub(r"\s+", " ", str(text or "")).strip()


def numbers_in(text: str) -> List[int]:
    """The numbers a sentence states, in the order it states them."""
    found: List[int] = []
    for match in NUMBER_RE.finditer(_squash(text)):
        token = match.group(1)
        value = int(token) if token.isdigit() else NUMBER_WORDS[token]
        if value not in found:
            found.append(value)
    return found


def numbers_text(values: Iterable[int]) -> str:
    ordered = list(values)
    return "/".join(str(value) for value in ordered) if ordered else "—"


def resolve_count(
    token: str, catalogue: Dict[str, Any], matrix: Dict[str, Any]
) -> List[int]:
    """The numbers a count source resolves to.

    A free-text "and the same here" would be a claim nothing reads back, so the
    podman side of a count is a token naming where the number lives: the
    manifest's own positive-case counts, or the assertion a catalog case
    carries.
    """
    kind, _, rest = token.partition(":")
    if kind == "matrix":
        section, _, field = rest.partition(":")
        if section == "product":
            value = (matrix.get("product") or {}).get(field)
            if not isinstance(value, int):
                raise ValueError(f"unknown count source {token!r}")
            return [value]
        entry = (matrix.get("topologies") or {}).get(section)
        counts = (entry or {}).get("positive_case_counts")
        if not isinstance(counts, dict) or not counts:
            raise ValueError(f"unknown count source {token!r}")
        if field == "positive-cases":
            return sorted({int(value) for value in counts.values()})
        if field == "positive-cases-compat":
            # The compatibility packs (3 and 4) are the extended matrix; the
            # basic packs (1 and 2) carry three inbounds and add no WebSocket
            # or Trojan gRPC case.
            compat = {str(pack) for pack in matrix_module.COMPAT_PACKS}
            selected = [
                int(value)
                for key, value in counts.items()
                if all(part in compat for part in str(key).split("-"))
            ]
            if not selected:
                raise ValueError(f"unknown count source {token!r}")
            return sorted(set(selected))
        raise ValueError(f"unknown count source {token!r}")
    if kind == "case":
        case_id, _, field = rest.partition(":")
        case = next(
            (entry for entry in catalogue.get("cases", []) if entry.get("id") == case_id),
            None,
        )
        if field != "assertion" or case is None:
            raise ValueError(f"unknown count source {token!r}")
        return numbers_in(str(case.get("assertion") or ""))
    raise ValueError(f"unknown count source {token!r}")


def contracts(table: Dict[str, Any]) -> List[Dict[str, Any]]:
    """The shared contracts with the live acceptance capability."""
    return [
        entry for entry in table.get("shared_contracts") or [] if isinstance(entry, dict)
    ]


def validate_contracts(
    table: Dict[str, Any],
    live_spec: Optional[Dict[str, str]] = None,
    catalogue: Optional[Dict[str, Any]] = None,
    matrix: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """Every shared contract is mapped to the sentence the live suite asserts.

    A contract is shared when both capabilities observe the same thing, so the
    mapping only earns its place if it is read back: the requirement has to
    exist in the live spec, the quoted sentences have to still be in it, the
    cases have to be catalog cases the live suite also runs in a container, and
    a count has to resolve to the numbers the live sentence states. A sentence
    the live spec reworded is a divergence to fix here, not a container-only
    variant to accept.
    """
    if live_spec is None:
        live_spec = parse_live_spec()
    if catalogue is None:
        from tools.podman_e2e.catalog import load_catalog

        catalogue = load_catalog()
    if matrix is None:
        matrix = load_matrix()
    by_id = {str(case.get("id")): case for case in catalogue.get("cases", [])}
    entries = contracts(table)
    if not entries:
        return ["the table records no shared contract with the live capability"]

    problems: List[str] = []
    seen: Set[str] = set()
    for index, entry in enumerate(entries):
        contract_id = entry.get("id")
        label = str(contract_id or f"<unnamed #{index + 1}>")
        if contract_id not in SHARED_CONTRACTS:
            problems.append(f"shared contract {label}: not one of the contracts the ledger names")
        elif contract_id in seen:
            problems.append(f"shared contract {label}: recorded more than once")
        seen.add(contract_id)

        requirement = entry.get("live_requirement")
        body = live_spec.get(requirement)
        if body is None:
            problems.append(f"shared contract {label}: no live requirement {requirement!r}")
            body = ""
        for quote in entry.get("live_asserts") or []:
            if _squash(quote) not in body:
                problems.append(
                    f"shared contract {label}: the live requirement no longer states {quote!r}"
                )
        if not str(entry.get("agreement") or "").strip():
            problems.append(f"shared contract {label}: states no shared observable")

        cases = entry.get("cases") or []
        if not cases:
            problems.append(f"shared contract {label}: names no case")
        for case_id in cases:
            case = by_id.get(str(case_id))
            if case is None:
                problems.append(f"shared contract {label}: references unknown case {case_id}")
                continue
            if case.get("state") != "live-parity":
                problems.append(
                    f"shared contract {label}: case {case_id} is {case.get('state')}, "
                    "not live-parity"
                )
            if case.get("environment") != "container":
                problems.append(
                    f"shared contract {label}: case {case_id} runs in "
                    f"{case.get('environment')}, so the container half does not assert it"
                )
            if requirement and case.get("requirement") != requirement:
                problems.append(
                    f"shared contract {label}: case {case_id} serves "
                    f"{case.get('requirement')!r}, not the mapped requirement"
                )

        for count in entry.get("counts") or []:
            observable = count.get("observable") or "<unnamed observable>"
            live_quote = str(count.get("live") or "")
            if _squash(live_quote) not in body:
                problems.append(
                    f"shared contract {label}: the live requirement no longer states "
                    f"the count {live_quote!r}"
                )
            try:
                podman = resolve_count(str(count.get("podman") or ""), catalogue, matrix)
            except ValueError as error:
                problems.append(f"shared contract {label}: {error}")
                continue
            live_numbers = numbers_in(live_quote)
            if sorted(set(live_numbers)) != sorted(set(podman)):
                problems.append(
                    f"shared contract {label}: {observable} is "
                    f"{numbers_text(live_numbers)} on the live capability and "
                    f"{numbers_text(podman)} here"
                )

    for contract_id in SHARED_CONTRACTS:
        if contract_id not in seen:
            problems.append(f"shared contract {contract_id}: not recorded")
    return problems


def gaps(table: Dict[str, Any]) -> List[Tuple[str, str, str]]:
    """The (requirement, scenario, gap) rows whose work is still open."""
    return [
        (row["requirement"], row["scenario"], str(row["gap"]))
        for row in rows(table)
        if row.get("gap")
    ]


def render(table: Dict[str, Any]) -> str:
    """The published report, generated from the table and nothing else.

    A hand-written report drifts from the audit that judges it, so the report
    is a function of the table and ``--check`` compares the two. The row order
    is the spec's order, which is why it can be read beside the spec.
    """
    lines = [
        "# Podman E2E traceability",
        "",
        "<!-- Generated by `python3 -m tools.podman_e2e.trace --markdown`. -->",
        "<!-- Edited by hand, it drifts: the audit refuses a report that is not this text. -->",
        "",
        "One row per scenario of",
        "`openspec/specs/podman-e2e/spec.md`.",
        "`matrix` is the explicit matrix tuple from `tests/cases/matrix.yaml` a",
        "journey step carries — `inbound/client`, or `node/inbound/client` on",
        "Multi-Node — so the protocol and the client a scenario covers is readable",
        "without opening the journeys. `journeys` names `id[step]` pairs of the",
        "catalog, `audits` names the standalone static audits from the fast CI",
        "contract, and `job` is what runs them on CI. A `gap` row names the ledger",
        "task that still owns the work.",
        "",
        "| Requirement | Scenario | Matrix rows | Journeys (steps) | Audits | Job | Gap |",
        "| --- | --- | --- | --- | --- | --- | --- |",
    ]
    catalogue = catalog_module.load_catalog()
    for row in rows(table):
        matrix = ", ".join(f"`{entry}`" for entry in matrix_rows_of(row, catalogue)) or "—"
        journeys = ", ".join(
            f"`{ref['id']}[{','.join(ref.get('steps') or [])}]`"
            for ref in row.get("journeys") or []
        ) or "—"
        audits = ", ".join(f"`{audit}`" for audit in row.get("audits") or []) or "—"
        jobs = ", ".join(row.get("jobs") or []) or "—"
        gap = str(row.get("gap") or "—")
        lines.append(
            f"| {row['requirement']} | {row['scenario']} | {matrix} | {journeys} "
            f"| {audits} | {jobs} | {gap} |"
        )
    entries = unstated_cases(table)
    if entries:
        lines += [
            "",
            "## Journeys serving a requirement that states no scenario",
            "",
            "| Requirement | Journeys (steps) | Reason |",
            "| --- | --- | --- |",
        ]
        for entry in entries:
            journeys = ", ".join(
                f"`{ref['id']}[{','.join(ref.get('steps') or [])}]`"
                for ref in entry.get("journeys") or []
            ) or "—"
            reason = " ".join(str(entry.get("reason") or "").split())
            lines.append(f"| {entry['requirement']} | {journeys} | {reason} |")
    named_behaviours = behaviours(table)
    if named_behaviours:
        lines += [
            "",
            "## Named behaviours",
            "",
            "The promises this change names one by one, with the `tests/cases/matrix.yaml`",
            "declaration each one quotes, the journeys and steps that run it, the static",
            "audits that support it and the job that runs them. Several behaviours share",
            "a scenario: this view answers what one promise rests on, not which scenario",
            "owns it.",
            "",
            "| Behaviour | Requirement | Manifest | Journeys (steps) | Audits | Job |",
            "| --- | --- | --- | --- | --- | --- |",
        ]
        matrix = load_matrix()
        for entry in named_behaviours:
            journeys = ", ".join(
                f"`{ref['id']}[{','.join(ref.get('steps') or [])}]`"
                for ref in entry.get("journeys") or []
            ) or "—"
            audits = ", ".join(f"`{audit}`" for audit in entry.get("audits") or []) or "—"
            jobs = ", ".join(entry.get("jobs") or []) or "—"
            lines.append(
                f"| {entry['behaviour']} | {entry['requirement']} "
                f"| {declaration_text(entry, matrix)} | {journeys} | {audits} | {jobs} |"
            )
    lines += ["", f"Open gaps: {len(gaps(table))}.", ""]
    shared_contracts = contracts(table)
    if shared_contracts:
        lines += [
            "## Shared contracts with the live capability",
            "",
            "The contracts both acceptance suites assert, with the requirement of",
            "`openspec/specs/live-vps-e2e/spec.md` each one maps to, the observable",
            "they agree on and the catalog cases that hold it here. The audit refuses",
            "a requirement the live spec no longer states, a quoted sentence that has",
            "drifted, a case that is not `live-parity` in a container, and a count",
            "whose numbers disagree with `tests/cases/matrix.yaml`.",
            "",
            "| Contract | Live requirement | Shared observable | Cases | Counts |",
            "| --- | --- | --- | --- | --- |",
        ]
        for entry in shared_contracts:
            cases = ", ".join(f"`{case}`" for case in entry.get("cases") or []) or "—"
            counts = "; ".join(
                f"{count.get('observable')} "
                f"{numbers_text(numbers_in(str(count.get('live') or '')))}"
                for count in entry.get("counts") or []
            ) or "—"
            lines.append(
                f"| {entry.get('id')} | {entry.get('live_requirement')} "
                f"| {_squash(entry.get('agreement'))} | {cases} | {counts} |"
            )
        lines.append("")
    named = named_matrix_rows(table, catalogue)
    required = required_matrix_rows()
    lines.append(
        "Matrix rows named: "
        + ", ".join(
            f"{sum(1 for row in named if row[0] == topology)} of "
            f"{sum(1 for row in required if row[0] == topology)} {topology} rows"
            for topology in TOPOLOGIES
        )
        + "."
    )
    lines.append("")
    return "\n".join(lines)


def unstated_cases(table: Dict[str, Any]) -> List[Dict[str, Any]]:
    return list(table.get("journeys_by_requirement") or [])


def _catalog_positive_variants(catalogue: Dict[str, Any]) -> Dict[str, Dict[str, int]]:
    inbound_packs = _matrix_inbound_packs()
    data = load_matrix()
    counts: Dict[str, Dict[str, int]] = {"aio": {}, "multi-node": {}}
    tuples = [
        tuple_entry
        for case in catalogue.get("cases") or []
        if isinstance(case, dict)
        for step in case.get("steps") or []
        if isinstance(step, dict)
        for tuple_entry in step.get("matrix_tuples") or []
        if isinstance(tuple_entry, dict)
    ]

    def members(tuple_entry: Dict[str, Any]) -> Tuple[int, ...]:
        return inbound_packs.get(str(tuple_entry.get("inbound")), ())

    for pack in matrix_module.PROTOCOL_PACKS:
        counts["aio"][f"pack_{pack}"] = sum(
            1 for entry in tuples
            if entry.get("node") in (None, "") and pack in members(entry)
        )
    for pair in matrix_module.pack_pairs(data):
        panel_pack, _, node_pack = pair.partition("-")
        panel = int(panel_pack)
        node = int(node_pack)
        counts["multi-node"][f"pack_{pair.replace('-', '_')}"] = sum(
            1 for entry in tuples
            if (
                entry.get("node") == "panel" and panel in members(entry)
            ) or (
                entry.get("node") == "node" and node in members(entry)
            )
        )
    return counts


def _matrix_positive_variants(matrix: Dict[str, Any]) -> Dict[str, Dict[str, int]]:
    clients = len(matrix_module.clients(matrix, data_plane_only=True))
    counts: Dict[str, Dict[str, int]] = {"aio": {}, "multi-node": {}}
    for pack in matrix_module.PROTOCOL_PACKS:
        counts["aio"][str(pack)] = len(matrix_module.inbounds(matrix, pack)) * clients
    for pair in matrix_module.pack_pairs(matrix):
        panel_pack, _, node_pack = pair.partition("-")
        counts["multi-node"][pair] = (
            len(matrix_module.inbounds(matrix, int(panel_pack)))
            + len(matrix_module.inbounds(matrix, int(node_pack)))
        ) * clients
    return counts


def positive_counts(catalogue: Optional[Dict[str, Any]] = None) -> List[str]:
    """Expected positive cases derive from the catalog tuples and matrix applicability.

    The catalog's explicit matrix tuples count each protocol-pack combination; the
    manifest declares both the same variant counts and the inbounds of each
    pack. Disagreement between catalog tuples, catalog expected counts and the
    manifest is reported without importing a suite module.
    """
    catalogue = catalogue if catalogue is not None else catalog_module.load_catalog()
    derived = _catalog_positive_variants(catalogue)
    manifest = _matrix_positive_variants(load_matrix())
    expected = catalogue.get("expected_positive_case_counts") or {}
    problems: List[str] = []
    for topology, variants in derived.items():
        declared_expected = expected.get(topology) or {}
        for variant, catalog_count in variants.items():
            expected_count = declared_expected.get(variant)
            if expected_count != catalog_count:
                problems.append(
                    f"{topology}/{variant}: the manifest declares {expected_count} positive cases, "
                    f"the catalog tuples declare {catalog_count}"
                )
            if topology == "aio":
                key = variant.removeprefix("pack_")
            else:
                key = variant.removeprefix("pack_").replace("_", "-")
            manifest_count = manifest.get(topology, {}).get(key)
            if manifest_count != catalog_count:
                problems.append(
                    f"{topology}/{key}: the matrix declares {manifest_count} positive cases, "
                    f"the catalog tuples declare {catalog_count}"
                )
        extra = sorted(set(declared_expected) - set(variants))
        if extra:
            problems.append(
                f"{topology}: the catalog names configurations no matrix pack declares: {extra}"
            )
    return problems


def load_matrix(path: Path = MATRIX_PATH) -> Dict[str, Any]:
    return yaml.safe_load(Path(path).read_text(encoding="utf-8"))


def _tuple_row(tuple_entry: Dict[str, Any]) -> Tuple[str, str, str, str]:
    node = str(tuple_entry.get("node") or "")
    topology = "multi-node" if node else "aio"
    return (
        topology,
        node,
        str(tuple_entry.get("inbound") or ""),
        str(tuple_entry.get("client") or ""),
    )


def _source_tuples_for_refs(
    refs: Any,
    catalogue: Dict[str, Any],
) -> List[Dict[str, Any]]:
    by_id = {
        str(case.get("id")): case
        for case in catalogue.get("cases") or []
        if isinstance(case, dict) and case.get("id")
    }
    tuples: List[Dict[str, Any]] = []
    if not isinstance(refs, list):
        return tuples
    for ref in refs:
        if not isinstance(ref, dict):
            continue
        entry = by_id.get(str(ref.get("id")))
        if entry is None:
            continue
        selected = set(str(step) for step in ref.get("steps") or [])
        for step in entry.get("steps") or []:
            if not isinstance(step, dict) or str(step.get("id")) not in selected:
                continue
            tuples.extend(
                tuple_entry
                for tuple_entry in step.get("matrix_tuples") or []
                if isinstance(tuple_entry, dict)
            )
    return tuples


def matrix_rows_of(row: Dict[str, Any], catalogue: Optional[Dict[str, Any]] = None) -> List[str]:
    """The matrix rows a scenario row names, as ``inbound/client`` or ``node/inbound/client``."""
    catalogue = catalogue if catalogue is not None else catalog_module.load_catalog()
    named: List[str] = []
    for tuple_entry in _source_tuples_for_refs(row.get("journeys") or [], catalogue):
        topology, node, inbound, client = _tuple_row(tuple_entry)
        if not client:
            continue
        label = f"{node}/{inbound}/{client}" if node else f"{inbound}/{client}"
        if label not in named:
            named.append(label)
    return named


def required_matrix_rows() -> List[Tuple[str, str, str, str]]:
    """Every (topology, node, inbound, client) row the manifest declares.

    Every inbound belongs to at least one protocol pack, so every row is owed
    by some suite configuration. A Multi-Node row is counted once per node:
    ``panel/REALITY/xray`` and ``node/REALITY/xray`` are two cases, and a
    scenario that names only one of them has not claimed the other. All-in-One
    rows carry an empty node.
    """
    matrix = load_matrix()
    # Only the clients that carry proxy traffic have a per-inbound case: the
    # `/singbox` body is one configuration for every profile and is checked by
    # `sing-box check`, not launched against an inbound.
    clients = matrix_module.clients(matrix, data_plane_only=True)
    nodes = [
        str(node)
        for node in (matrix.get("topologies") or {}).get("multi-node", {}).get("nodes") or []
    ]
    rows_: List[Tuple[str, str, str, str]] = []
    for inbound in matrix.get("inbounds") or []:
        for client in clients:
            rows_.append(("aio", "", str(inbound["id"]), client))
            for node in nodes:
                rows_.append(("multi-node", node, str(inbound["id"]), client))
    return rows_


def named_matrix_rows(
    table: Dict[str, Any], catalogue: Optional[Dict[str, Any]] = None
) -> Set[Tuple[str, str, str, str]]:
    """The (topology, node, inbound, client) rows the catalog tuples of the table name."""
    catalogue = catalogue if catalogue is not None else catalog_module.load_catalog()
    pairs: Set[Tuple[str, str, str, str]] = set()
    for row in rows(table):
        for tuple_entry in _source_tuples_for_refs(row.get("journeys") or [], catalogue):
            if str(tuple_entry.get("client") or ""):
                pairs.add(_tuple_row(tuple_entry))
    return pairs


def matrix_problems(
    table: Dict[str, Any], catalogue: Optional[Dict[str, Any]] = None
) -> List[str]:
    """Every required matrix tuple the catalog declares has to be named by a scenario.

    The catalog's explicit step tuples are the only source of matrix identity;
    the matrix manifest decides which (topology, node, inbound, client) rows are
    required. Optional inbounds — Vision's 8443 listener — are exempt because
    they run only when that combination is switched on.
    """
    catalogue = catalogue if catalogue is not None else catalog_module.load_catalog()
    problems: List[str] = []
    for row in rows(table):
        label = f"{row['requirement']} / {row['scenario']}"
        for tuple_entry in _source_tuples_for_refs(row.get("journeys") or [], catalogue):
            if not str(tuple_entry.get("client") or ""):
                problems.append(f"{label}: a matrix tuple names no client")
    covered = named_matrix_rows(table, catalogue)
    for topology, node, inbound, client in required_matrix_rows():
        if (topology, node, inbound, client) not in covered:
            where = f"{node}/{inbound}/{client}" if node else f"{inbound}/{client}"
            problems.append(f"{topology}: no scenario names the matrix row {where}")
    return problems


def run_directories(path: Path) -> List[Path]:
    """The finished runs at ``path``: the directory itself, or every child with one."""
    path = Path(path)
    if (path / "result.json").exists():
        return [path]
    if path.is_dir():
        return sorted(child for child in path.iterdir() if (child / "result.json").exists())
    return []


def run_count_problems(path: Path) -> List[str]:
    """Read finished runs back: did the positive cases the manifest owes run?

    ``overall: PASS`` is an aggregate; it does not say how many data-plane cases
    contributed. This reads ``result.json`` on the side the claim is about — the
    case list a run wrote — and compares it with the count the manifest states
    for that run's Vision combination. A case that did not pass is a problem even
    if the count is right, because a positive case that skipped is not a positive
    case that ran. Pointed at the artifact root, it judges every run in it.
    """
    runs = run_directories(path)
    if not runs:
        return [f"{Path(path)}: holds no finished run (no result.json)"]
    problems: List[str] = []
    for run in runs:
        problems.extend(_run_count_problems(run))
    return problems


def _run_count_problems(directory: Path) -> List[str]:
    catalogue = catalog_module.load_catalog()
    result = Path(directory) / "result.json"
    try:
        data = json.loads(result.read_text(encoding="utf-8"))
    except OSError as error:
        return [f"{result}: cannot be read back ({error.strerror or error})"]
    except json.JSONDecodeError as error:
        return [f"{result}: is not JSON ({error})"]
    topology = str(data.get("topology") or "")
    # ``environment.protocol_pack`` is the matrix's own pack combination key
    # (``1``, ``1-2``, …), so the manifest is read with it directly rather than
    # through a second translation table that could fall behind. Older run
    # directories name the pre-pack Vision combination, which is mapped to the
    # packs it selected.
    environment = data.get("environment") or {}
    raw = str(environment.get("protocol_pack") or "")
    combination = LEGACY_COMBINATIONS.get(
        str(environment.get("vision") or ""), raw,
    ) if not raw else raw
    counts = (
        (load_matrix().get("topologies") or {}).get(topology, {}).get("positive_case_counts")
        or {}
    )
    if not counts:
        return _run_case_list_problems(result, data, topology, catalogue)
    expected = counts.get(combination)
    if expected is None:
        return [
            f"{result}: records the topology {topology!r} and the protocol pack "
            f"combination {combination!r}, which the manifest declares no count for"
        ]
    known_ids = _implemented_ids(topology, catalogue)
    failures: List[str] = []
    executed_cases = [case for case in data.get("cases") or [] if isinstance(case, dict)]
    for case in executed_cases:
        case_id = str(case.get("id"))
        if case_id not in known_ids:
            failures.append(
                f"{result}: unknown journey id {case_id!r} for topology {topology!r}"
            )
    all_positive = _matrix_journey_ids(topology, catalogue)
    executed = [case for case in executed_cases if str(case.get("id")) in all_positive]
    expected_ids = _expected_positive_ids(topology, combination, catalogue)
    observed_ids = {str(case.get("id")) for case in executed}
    failures.extend(
        f"{result}: {case.get('id')} is {case.get('status')}, so it is not a positive case"
        for case in executed
        if case.get("status") != "PASS"
    )
    unexpected = sorted(observed_ids - expected_ids)
    missing = sorted(expected_ids - observed_ids)
    if len(executed) != expected or missing or unexpected:
        message = (
            f"{result}: the manifest owes {expected} positive cases for "
            f"{topology}/{combination}, the run executed {len(executed)}"
        )
        if missing:
            message += f"; missing {', '.join(missing)}"
        if unexpected:
            message += f"; not applicable {', '.join(unexpected)}"
        failures.insert(0, message)
    return failures


def _implemented_ids(topology: str, catalogue: Dict[str, Any]) -> Set[str]:
    result: Set[str] = set()
    for case in catalogue.get("cases") or []:
        if not isinstance(case, dict):
            continue
        facts = (case.get("drivers") or {}).get(topology)
        if not facts:
            continue
        result.add(str(facts.get("case") or case.get("id")))
    return result


def _matrix_journey_ids(topology: str, catalogue: Dict[str, Any]) -> Set[str]:
    result: Set[str] = set()
    for case in catalogue.get("cases") or []:
        if not isinstance(case, dict):
            continue
        facts = (case.get("drivers") or {}).get(topology)
        if not facts:
            continue
        for step in case.get("steps") or []:
            if not isinstance(step, dict):
                continue
            if step.get("matrix_tuples"):
                result.add(str(facts.get("case") or case.get("id")))
                break
    return result


def _expected_positive_ids(
    topology: str, combination: str, catalogue: Dict[str, Any]
) -> Set[str]:
    inbound_packs = _matrix_inbound_packs()
    pack, node_pack = _combination_packs(topology, combination)
    if pack is None:
        return set()

    def applies(tuple_entry: Dict[str, Any]) -> bool:
        return _tuple_applies(tuple_entry, topology, inbound_packs, pack, node_pack)

    result: Set[str] = set()
    for case in catalogue.get("cases") or []:
        if not isinstance(case, dict):
            continue
        facts = (case.get("drivers") or {}).get(topology)
        if not facts:
            continue
        tuples = [
            tuple_entry
            for step in case.get("steps") or []
            if isinstance(step, dict)
            for tuple_entry in step.get("matrix_tuples") or []
            if isinstance(tuple_entry, dict)
        ]
        if not tuples:
            continue
        if all(applies(tuple_entry) for tuple_entry in tuples):
            result.add(str(facts.get("case") or case.get("id")))
    return result


def _run_case_list_problems(
    result: Path,
    data: Dict[str, Any],
    topology: str,
    catalogue: Optional[Dict[str, Any]] = None,
) -> List[str]:
    """A topology with no traffic plane owes its declared journey list, not a count.

    ``panel-only`` provisions no data plane, so the manifest states no Vision
    combination and no positive count for it, and a count-based reading would
    refuse every run of it — including the one its own CI job publishes. What it
    owes is the set of executable journey ids the catalog declares, so the audit
    and the run are judged by one declaration.
    """
    catalogue = catalogue if catalogue is not None else catalog_module.load_catalog()
    declared = declared_cases(catalogue=catalogue).get(topology) or []
    if not declared:
        return [
            f"{result}: records the topology {topology!r}, which no suite in this tree declares"
        ]
    executed = {
        str(case.get("id")): case.get("status")
        for case in data.get("cases") or []
        if isinstance(case, dict)
    }
    known = _implemented_ids(topology, catalogue)
    failures = [
        f"{result}: unknown journey id {case_id!r} for topology {topology!r}"
        for case_id in sorted(set(executed) - known)
    ]
    failures.extend(
        f"{result}: {case_id} is {executed[case_id]}, so it is not a case that ran"
        for case_id in declared
        if case_id in executed and executed[case_id] != "PASS"
    )
    missing = [case_id for case_id in declared if case_id not in executed]
    if missing:
        failures.insert(
            0,
            f"{result}: the {topology} suite declares {len(declared)} cases, the run "
            f"executed {len(declared) - len(missing)}: {', '.join(missing)} did not run",
        )
    unexpected = sorted(set(executed) & (known - set(declared)))
    if unexpected:
        failures.append(
            f"{result}: executed journeys the {topology} suite does not declare: "
            f"{', '.join(unexpected)}"
        )
    return failures


def verify_run_problems(
    target: Path,
    *,
    selection_mode: str = "full",
    runtime_archive: Optional[Path] = None,
    repository_commit: Optional[str] = None,
    ci_run_id: Optional[str] = None,
    ci_run_attempt: Optional[str] = None,
    campaign_id: Optional[str] = None,
) -> List[str]:
    """Validate finished run directories against their published expected plan."""
    from tools.podman_e2e import result_v2

    runs = run_directories(Path(target))
    if not runs:
        return [f"{target}: holds no finished run (no result.json)"]
    runtime_identity: Optional[Dict[str, Any]] = None
    if runtime_archive is not None:
        from tools.verify_distribution import archive_identity
        try:
            runtime_identity = archive_identity(Path(runtime_archive))
        except Exception as error:
            return [f"{runtime_archive}: runtime archive refused: {error}"]
    problems: List[str] = []
    for run in runs:
        result_path = run / "result.json"
        try:
            result = json.loads(result_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as error:
            problems.append(f"{run}: result.json cannot be read back ({error})")
            continue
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
            for problem in result_v2.validate_result_v2(result, expected, selection_mode=selection_mode)
        )
        problems.extend(
            f"{run}: {problem}"
            for problem in result_v2.context_problems(
                expected,
                runtime_identity=runtime_identity,
                repository_commit=repository_commit,
                ci_run_id=ci_run_id,
                ci_run_attempt=ci_run_attempt,
                campaign_id=campaign_id,
            )
        )
    return problems


def report_problems(table: Dict[str, Any], path: Optional[Path] = None) -> List[str]:
    """Why the published report is not the text the table renders to.

    The path is resolved here rather than bound as a default, so a caller that
    points the published report somewhere else — a test, a dry run — is judged
    on the file it named.
    """
    path = Path(REPORT_PATH if path is None else path)
    try:
        label = str(path.relative_to(REPO_ROOT))
    except ValueError:
        label = str(path)
    if not path.exists():
        return [f"{label} is missing: run `--markdown` to write it"]
    if path.read_text(encoding="utf-8") != render(table):
        return [
            f"{label} is not what the table renders to: run `--markdown` and commit the result"
        ]
    return []


def audited(
    include_report: bool = True,
    table_path: Optional[Path] = None,
    catalog_path: Optional[Path] = None,
) -> Tuple[Dict[str, Any], List[str]]:
    """Load the checked-in table and every input it is judged against."""
    table = load_table(TABLE_PATH if table_path is None else table_path)
    catalogue = catalog_module.load_catalog(
        catalog_module.CATALOG_PATH if catalog_path is None else catalog_path
    )
    declared = declared_cases(catalogue=catalogue)
    spec = parse_spec()
    jobs = declared_jobs()
    problems = validate(table, spec, declared, jobs, task_boxes(), catalogue=catalogue)
    problems.extend(
        validate_behaviours(table, spec, jobs, load_matrix(), catalogue=catalogue)
    )
    problems.extend(validate_contracts(table, catalogue=catalogue))
    problems.extend(positive_counts(catalogue=catalogue))
    problems.extend(matrix_problems(table, catalogue=catalogue))
    if include_report and table_path is None:
        problems.extend(report_problems(table))
    elif include_report:
        try:
            expected = render(table)
        except Exception as error:  # malformed table already reported by validate
            expected = None
            del error
        if expected is not None and REPORT_PATH.read_text(encoding="utf-8") != expected:
            problems.extend(report_problems(table))
    return table, problems


def main(argv: Optional[Sequence[str]] = None) -> int:
    import sys

    arguments = list(sys.argv[1:] if argv is None else argv)
    strict = "--strict" in arguments
    markdown = "--markdown" in arguments
    table_path: Optional[Path] = None
    catalog_path: Optional[Path] = None
    if "--table" in arguments:
        position = arguments.index("--table")
        if position + 1 >= len(arguments):
            print("traceability: --table needs a table path", file=sys.stderr)
            return 2
        table_path = Path(arguments[position + 1])
    if "--catalog" in arguments:
        position = arguments.index("--catalog")
        if position + 1 >= len(arguments):
            print("traceability: --catalog needs a catalog path", file=sys.stderr)
            return 2
        catalog_path = Path(arguments[position + 1])
    runtime_archive: Optional[Path] = None
    if "--runtime-archive" in arguments:
        position = arguments.index("--runtime-archive")
        if position + 1 >= len(arguments):
            print("traceability: --runtime-archive needs an archive path", file=sys.stderr)
            return 2
        runtime_archive = Path(arguments[position + 1])
    if "--verify-run" in arguments:
        position = arguments.index("--verify-run")
        if position + 1 >= len(arguments):
            print("traceability: --verify-run needs a run directory", file=sys.stderr)
            return 2
        target = Path(arguments[position + 1])
        from tools.podman_e2e import result_v2

        repository = None
        if runtime_archive is not None or os.environ.get("GITHUB_ACTIONS") == "true":
            repository = result_v2.repository_commit() or None
        mode = 'full'
        if '--aio-part' in arguments:
            position = arguments.index('--aio-part') + 1
            if position >= len(arguments) or arguments[position] not in result_v2.AIO_PARTS:
                print('traceability: --aio-part needs access or lifecycle', file=sys.stderr)
                return 2
            mode = arguments[position]
        problems = verify_run_problems(
            target,
            selection_mode=mode,
            runtime_archive=runtime_archive,
            repository_commit=repository,
            ci_run_id=os.environ.get("GITHUB_RUN_ID") or None,
            ci_run_attempt=os.environ.get("GITHUB_RUN_ATTEMPT") or None,
            campaign_id=os.environ.get("GOWAVE_E2E_CAMPAIGN_ID") or None,
        )
        if problems:
            print("traceability: the run contradicts its expected execution plan")
            for problem in problems:
                print(f"  - {problem}")
            return 1
        for run in run_directories(target):
            print(f"traceability: {run} passed result/v2 validation against its expected plan")
        return 0
    # ``--markdown`` regenerates the report it is about to judge, so the report
    # check runs after the write and not before it; every other mode judges the
    # published page as it stands, because a report nobody re-renders is a page
    # that has already drifted.
    table, problems = audited(
        include_report=not markdown,
        table_path=table_path,
        catalog_path=catalog_path,
    )
    if markdown and problems:
        print("traceability: refusing to publish a report over a table that disagrees")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    if markdown:
        REPORT_PATH.write_text(render(table), encoding="utf-8")
        print(f"traceability: wrote {REPORT_PATH.relative_to(REPO_ROOT)}")
        problems = report_problems(table)
    open_gaps = gaps(table)
    if problems:
        print("traceability: the mapping disagrees with what it cites")
        for problem in problems:
            print(f"  - {problem}")
    print(
        f"traceability: {len(parse_spec())} scenarios, {len(rows(table))} rows, "
        f"{len(open_gaps)} gaps"
    )
    for requirement, scenario, gap in open_gaps:
        print(f"  gap: {requirement} / {scenario} -> {gap}")
    if problems:
        return 1
    if strict and open_gaps:
        print("traceability: --strict refuses a mapping that still has gaps")
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
