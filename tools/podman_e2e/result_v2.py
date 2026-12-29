"""Result v2 and the independently expected execution it is judged against.

The acceptance runner writes one ``result.json`` per cell. Since the audit must
not reconstruct what it expects from the artifact it is judging, a separate
``expected-execution.json`` is formed before the first case runs from the
current catalog, matrix, options, campaign context and product identity. The
result then carries the same candidate, plan, tool identities and the complete
journey/step/tuple model, including steps that never executed.

The old v1 payload remains beside these blocks as a diagnostic projection while
the remaining consumers migrate; it is not the schema this module speaks.
"""
from __future__ import annotations

import argparse
import datetime
import hashlib
import json
import os
import re
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence, Tuple

import yaml

from tools.live_vps.redaction import redact
from tools.podman_e2e import catalog as catalog_module
from tools.podman_e2e import matrix as matrix_module

REPO_ROOT = Path(__file__).resolve().parents[2]
RESULT_SCHEMA = "gowave-podman-e2e-result/v2"
EXPECTED_SCHEMA = "gowave-podman-e2e-expected/v2"
RESULT_VERSION = 2
EXPECTED_VERSION = 2
EXPECTED_FILE_NAME = "expected-execution.json"

TUPLE_FIELDS: Sequence[str] = (
    "inbound", "node", "client", "transport", "path", "security", "control",
)

#: The receiver files whose executed bytes identify the fixture that answers
#: traffic. A source run records their hashes next to the harness commit; an
#: image/archive run records the immutable image digest instead.
RECEIVER_FILES: Sequence[str] = (
    "tests/fixtures/echo_server.py",
)


def utc_now() -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with Path(path).open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def catalog_sha256(path: Path = catalog_module.CATALOG_PATH) -> str:
    return sha256_file(Path(path))


_CATALOG_CACHE: Dict[tuple, Dict[str, Any]] = {}


def _load_catalog(path: Path) -> Dict[str, Any]:
    resolved = Path(path)
    try:
        status = resolved.stat()
        key = (str(resolved.resolve()), status.st_mtime_ns, status.st_size)
    except OSError:
        return catalog_module.load_catalog(resolved)
    cached = _CATALOG_CACHE.get(key)
    if cached is None:
        cached = catalog_module.load_catalog(resolved)
        _CATALOG_CACHE[key] = cached
    return cached


def _inbound_packs(matrix_data: Mapping[str, Any]) -> Dict[str, Tuple[int, ...]]:
    return {
        str(entry.get("id")): tuple(int(value) for value in entry.get("packs") or ())
        for entry in matrix_data.get("inbounds") or []
        if isinstance(entry, dict)
    }


def _tuple_applies(
    tuple_entry: Mapping[str, Any],
    topology: str,
    options: Mapping[str, Any],
    inbound_packs: Mapping[str, Tuple[int, ...]],
) -> bool:
    packs = inbound_packs.get(str(tuple_entry.get("inbound")), ())
    if topology == matrix_module.AIO:
        return options.get("protocol_pack") in packs
    if topology == matrix_module.MULTI_NODE:
        node = str(tuple_entry.get("node") or "")
        key = "protocol_pack" if node == "panel" else "node_protocol_pack"
        return options.get(key) in packs
    return False


def _journey_applies(
    entry: Mapping[str, Any],
    topology: str,
    options: Mapping[str, Any],
    inbound_packs: Mapping[str, Tuple[int, ...]],
) -> bool:
    tuples = [
        tuple_entry
        for step in entry.get("steps") or []
        if isinstance(step, dict)
        for tuple_entry in step.get("matrix_tuples") or []
        if isinstance(tuple_entry, dict)
    ]
    if not tuples:
        return True
    return all(_tuple_applies(tuple_entry, topology, options, inbound_packs) for tuple_entry in tuples)


def _direct_driver(entry: Mapping[str, Any], topology: str) -> bool:
    facts = (entry.get("drivers") or {}).get(topology)
    if not isinstance(facts, dict):
        return False
    if entry.get("driver_status") != "implemented":
        return False
    executable = facts.get("case") or entry.get("id")
    return executable == entry.get("id")


AIO_PARTS = ('access', 'lifecycle')
AIO_ACCESS_IDS = frozenset({
    'PANEL-ACCESS-LIFECYCLE', 'AIO-INSTALL-WIZARD', 'AIO-AUTH', 'AIO-AUTH-NEG',
    'AIO-SERVICE-ACCESS', 'PANEL-LOGIN-GUIDE', 'PANEL-LOGIN-GUIDE-NEG',
})


def catalog_journeys(
    topology: str,
    options: Mapping[str, Any],
    catalog_data: Optional[Mapping[str, Any]] = None,
    matrix_data: Optional[Mapping[str, Any]] = None,
    journey_ids: Optional[Sequence[str]] = None,
    *, selection_mode: str = 'full',
) -> List[Dict[str, Any]]:
    """The journeys, steps and tuples the selected topology/options owe.

    With ``journey_ids`` omitted the full executable catalog for the topology
    and selected protocol packs is derived independently of the suite; passing
    explicit ids describes a selected diagnostic run without inventing entries
    the catalog does not know.
    """
    catalogue = catalog_data if catalog_data is not None else _load_catalog(catalog_module.CATALOG_PATH)
    matrix = matrix_data if matrix_data is not None else matrix_module.load()
    inbound_packs = _inbound_packs(matrix)
    by_id = {
        str(entry.get("id")): entry
        for entry in catalogue.get("cases") or []
        if isinstance(entry, dict) and entry.get("id")
    }
    selected: List[str]
    if journey_ids is None:
        selected = [
            str(entry.get("id"))
            for entry in catalogue.get("cases") or []
            if isinstance(entry, dict)
            and entry.get("id")
            and _direct_driver(entry, topology)
            and _journey_applies(entry, topology, options, inbound_packs)
        ]
    else:
        selected = [str(item) for item in journey_ids]

    if selection_mode != 'full':
        if topology != 'aio' or selection_mode not in AIO_PARTS or journey_ids is not None:
            raise ValueError('AIO parts require an unfiltered AIO catalog')
        missing = AIO_ACCESS_IDS.difference(selected)
        if missing:
            raise ValueError(f'AIO access cases absent from catalog: {sorted(missing)}')
        selected = [item for item in selected
                    if (item in AIO_ACCESS_IDS) == (selection_mode == 'access')]

    journeys: List[Dict[str, Any]] = []
    seen: set[str] = set()
    for journey_id in selected:
        if journey_id in seen:
            raise ValueError(f"duplicate journey id in the expected plan: {journey_id!r}")
        seen.add(journey_id)
        entry = by_id.get(journey_id)
        if entry is None:
            steps = [{
                "id": _synthetic_step_id(journey_id),
                "depends_on": [],
                "tuples": [],
            }]
        else:
            steps = []
            for raw in entry.get("steps") or []:
                if not isinstance(raw, dict):
                    continue
                step_id = str(raw.get("id") or "")
                if not step_id:
                    continue
                tuples = []
                for raw_tuple in raw.get("matrix_tuples") or []:
                    if not isinstance(raw_tuple, dict):
                        continue
                    if journey_ids is None and not _tuple_applies(
                        raw_tuple, topology, options, inbound_packs
                    ):
                        continue
                    tuples.append({field: raw_tuple.get(field) for field in TUPLE_FIELDS})
                steps.append({
                    "id": step_id,
                    "depends_on": [str(item) for item in raw.get("depends_on") or []],
                    "tuples": tuples,
                })
        if not steps:
            steps = [{"id": _synthetic_step_id(journey_id), "depends_on": [], "tuples": []}]
        journeys.append({"id": journey_id, "steps": steps})
    return journeys


def _synthetic_step_id(journey_id: str) -> str:
    return "".join(
        character if character.isalnum() else "-"
        for character in str(journey_id).lower()
    ).strip("-") or "step"


def client_pins(matrix_data: Optional[Mapping[str, Any]] = None) -> List[Dict[str, str]]:
    matrix = matrix_data if matrix_data is not None else matrix_module.load()
    product = matrix.get("product") or {}
    clients: List[Dict[str, str]] = []
    for client in matrix.get("clients") or []:
        if not isinstance(client, dict) or not client.get("id"):
            continue
        version_key = str(client.get("version_key") or "")
        artifact = client.get("artifact") or {}
        clients.append({
            "id": str(client.get("id")),
            "version": str(product.get(version_key) or ""),
            "sha256": str(artifact.get("sha256") or ""),
        })
    clients.sort(key=lambda entry: entry["id"])
    return clients


def receiver_identity(
    harness_commit: str,
    harness_root: Optional[Path] = None,
    files: Sequence[str] = RECEIVER_FILES,
    *,
    kind: str = "harness",
    digest: Optional[str] = None,
) -> Dict[str, Any]:
    """How the answering recipient can be told apart from another build."""
    if kind in ("image", "archive"):
        if not digest:
            raise ValueError(f"receiver {kind} identity requires an immutable digest")
        return {"kind": kind, "digest": str(digest)}
    root = Path(harness_root) if harness_root is not None else REPO_ROOT
    hashes: Dict[str, str] = {}
    for relative in files:
        path = root / relative
        if not path.is_file():
            raise FileNotFoundError(f"receiver file is missing: {path}")
        hashes[relative] = sha256_file(path)
    return {
        "kind": "harness",
        "harness_commit": str(harness_commit or ""),
        "files_sha256": hashes,
    }


def build_tools_identity(
    harness_commit: str,
    harness_root: Optional[Path] = None,
    matrix_data: Optional[Mapping[str, Any]] = None,
    *,
    receiver_kind: str = "harness",
    receiver_digest: Optional[str] = None,
) -> Dict[str, Any]:
    return {
        "clients": client_pins(matrix_data),
        "receiver": receiver_identity(
            harness_commit,
            harness_root,
            kind=receiver_kind,
            digest=receiver_digest,
        ),
    }


def candidate_identity(
    repository: Mapping[str, Any],
    environment: Mapping[str, Any],
) -> Dict[str, Any]:
    commit = str(repository.get("commit") or "unknown")
    product = environment.get("product")
    if isinstance(product, Mapping) and product.get("product_source_kind") == "runtime":
        return {
            "product_commit": str(product.get("product_commit") or commit),
            "harness_commit": commit,
            "runtime_archive_sha256": str(product.get("runtime_archive_sha256") or ""),
            "runtime_manifest_sha256": str(product.get("runtime_manifest_sha256") or ""),
        }
    # A source-tree diagnostic run has no runtime archive; the fields stay
    # present with null so the absence is explicit rather than a missing key.
    return {
        "product_commit": commit,
        "harness_commit": commit,
        "runtime_archive_sha256": None,
        "runtime_manifest_sha256": None,
    }


def build_expected_execution(
    *,
    topology: str,
    distribution: Optional[str],
    options: Mapping[str, Any],
    campaign_id: str,
    cell_id: str,
    candidate: Mapping[str, Any],
    tools: Mapping[str, Any],
    ci_run_id: Optional[str] = None,
    ci_run_attempt: Optional[str] = None,
    budget_seconds: int = 0,
    window_seconds: Optional[int] = None,
    selection_mode: str = "full",
    filters: Sequence[str] = (),
    reused: bool = False,
    reused_from: Optional[str] = None,
    catalog_path: Path = catalog_module.CATALOG_PATH,
    journeys: Optional[Sequence[Mapping[str, Any]]] = None,
    window_not_before: Optional[str] = None,
) -> Dict[str, Any]:
    """Build the expected-execution document before any case has run."""
    if journeys is None:
        journey_rows = catalog_journeys(
            topology, options, _load_catalog(Path(catalog_path))
        )
    else:
        journey_rows = [
            {
                "id": str(journey["id"]),
                "steps": [
                    {
                        "id": str(step["id"]),
                        "depends_on": [str(item) for item in step.get("depends_on") or []],
                        "tuples": [
                            {field: entry.get(field) for field in TUPLE_FIELDS}
                            for entry in step.get("tuples") or []
                        ],
                    }
                    for step in journey.get("steps") or []
                ],
            }
            for journey in journeys
        ]
    started = time.time()
    allowed = int(window_seconds if window_seconds is not None else budget_seconds + 1800)
    return {
        "schema": EXPECTED_SCHEMA,
        "version": EXPECTED_VERSION,
        "execution": {
            "campaign_id": str(campaign_id),
            "ci_run_id": None if ci_run_id is None else str(ci_run_id),
            "ci_run_attempt": None if ci_run_attempt is None else str(ci_run_attempt),
            "cell_id": str(cell_id),
            "window": {
                "not_before": (
                    str(window_not_before)
                    if window_not_before is not None
                    else time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started))
                ),
                "not_after": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(started + allowed)),
            },
        },
        "candidate": {
            "product_commit": candidate.get("product_commit"),
            "harness_commit": candidate.get("harness_commit"),
            "runtime_archive_sha256": candidate.get("runtime_archive_sha256"),
            "runtime_manifest_sha256": candidate.get("runtime_manifest_sha256"),
        },
        "plan": {
            "catalog_sha256": catalog_sha256(Path(catalog_path)),
            "topology": str(topology),
            "distribution": None if distribution is None else str(distribution),
            "options": dict(options),
            "selection_mode": str(selection_mode),
            "filters": [str(item) for item in filters],
            "reused": bool(reused),
            "reused_from": None if reused_from is None else str(reused_from),
        },
        "tools": {
            "clients": list(tools.get("clients") or []),
            "receiver": dict(tools.get("receiver") or {}),
        },
        "journeys": journey_rows,
    }


def _atomic_text(path: Path, text: str, mode: int = 0o600) -> None:
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    temporary = path.with_name(f".{path.name}.tmp-{os.getpid()}")
    temporary.write_text(redact(text), encoding="utf-8")
    temporary.chmod(mode)
    with temporary.open("rb") as stream:
        os.fsync(stream.fileno())
    os.replace(temporary, path)


def write_expected_execution(directory: Path, expected: Mapping[str, Any]) -> Path:
    path = Path(directory) / EXPECTED_FILE_NAME
    _atomic_text(path, json.dumps(expected, ensure_ascii=False, indent=2), mode=0o600)
    return path


def read_expected_execution(directory: Path) -> Dict[str, Any]:
    path = Path(directory) / EXPECTED_FILE_NAME
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError(f"{path}: expected-execution must be a JSON object")
    return value


def _window(value: Optional[Mapping[str, Any]]) -> Dict[str, Optional[str]]:
    if not isinstance(value, Mapping):
        return {"started_at": None, "finished_at": None}
    started = value.get("started_at")
    finished = value.get("finished_at")
    return {
        "started_at": None if started is None else str(started),
        "finished_at": None if finished is None else str(finished),
    }


def _blocked_step(step: Mapping[str, Any], status: str, executed: bool, window: Mapping[str, Any]) -> Dict[str, Any]:
    tuples = []
    for raw in step.get("tuples") or []:
        if not isinstance(raw, Mapping):
            continue
        entry = {field: raw.get(field) for field in TUPLE_FIELDS}
        entry.update({"status": status, "executed": executed})
        tuples.append(entry)
    return {
        "id": str(step.get("id")),
        "status": status,
        "executed": executed,
        "depends_on": [str(item) for item in step.get("depends_on") or []],
        "started_at": window.get("started_at") if executed else None,
        "finished_at": window.get("finished_at") if executed else None,
        "tuples": tuples,
    }


def build_result_journeys(
    expected: Mapping[str, Any],
    results: Sequence[Any],
    executed: Sequence[str],
    windows: Mapping[str, Mapping[str, Any]],
) -> tuple[List[Dict[str, Any]], bool]:
    """Project runner results onto every expected journey, step and tuple.

    Returns the journeys and whether every expected journey has a result. A
    missing expected journey stays visible as an INCOMPLETE unexecuted entry so
    no overall PASS can be produced from an incomplete run.
    """
    by_id: Dict[str, Any] = {}
    for result in results:
        by_id.setdefault(str(result.id), result)
    executed_ids = {str(item) for item in executed}
    complete = True
    journeys: List[Dict[str, Any]] = []
    for expected_journey in expected.get("journeys") or []:
        if not isinstance(expected_journey, Mapping):
            continue
        journey_id = str(expected_journey.get("id"))
        result = by_id.get(journey_id)
        window = _window(windows.get(journey_id))
        if result is None:
            complete = False
            status = "INCOMPLETE"
            executed_flag = False
        else:
            status = str(result.status)
            executed_flag = journey_id in executed_ids
        steps: List[Dict[str, Any]] = []
        previous: Dict[str, str] = {}
        for raw_step in expected_journey.get("steps") or []:
            if not isinstance(raw_step, Mapping):
                continue
            step_id = str(raw_step.get("id"))
            deps = [str(item) for item in raw_step.get("depends_on") or []]
            blocked = any(previous.get(dep) != "PASS" for dep in deps)
            if blocked:
                step = _blocked_step(raw_step, "BLOCKED", False, {})
            else:
                step = _blocked_step(raw_step, status, executed_flag, window)
            previous[step_id] = step["status"]
            steps.append(step)
        journeys.append({
            "id": journey_id,
            "status": status,
            "executed": executed_flag,
            "steps": steps,
        })
    return journeys, complete


def plan_payload(context: Any, expected: Optional[Mapping[str, Any]] = None) -> Dict[str, Any]:
    del expected
    return {
        "catalog_sha256": catalog_sha256(),
        "topology": str(context.topology),
        "distribution": None if context.distribution is None else str(context.distribution),
        "options": dict(getattr(context, "options", {}) or {}),
        "selection_mode": str(getattr(context, "selection_mode", "full")),
        "filters": [str(item) for item in getattr(context, "filters", []) or []],
        "reused": bool(getattr(context, "reused_from", None)),
        "reused_from": (
            None if getattr(context, "reused_from", None) is None
            else str(context.reused_from)
        ),
    }


def _is_hash(value: Any, length: int) -> bool:
    return isinstance(value, str) and re.fullmatch(rf"[0-9a-f]{{{length}}}", value) is not None


def _is_timestamp(value: Any) -> Optional[datetime.datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed


def _require_keys(
    problems: List[str],
    label: str,
    value: Any,
    keys: Sequence[str],
) -> Optional[Mapping[str, Any]]:
    if not isinstance(value, Mapping):
        problems.append(f"{label} is missing or is not an object")
        return None
    for key in keys:
        if key not in value:
            problems.append(f"{label} is missing field {key!r}")
    return value


def _required_tuple(problems: List[str], label: str, entry: Any) -> Optional[Dict[str, Any]]:
    if not isinstance(entry, Mapping):
        problems.append(f"{label} is missing or not a JSON object")
        return None
    parsed: Dict[str, Any] = {}
    for field in TUPLE_FIELDS:
        if field not in entry:
            problems.append(f"{label} is missing field {field!r}")
            continue
        value = entry[field]
        if field == "node":
            if value is not None and (not isinstance(value, str) or not value):
                problems.append(f"{label}.node must be a non-empty string or null")
            parsed[field] = value
            continue
        if not isinstance(value, str) or not value:
            problems.append(f"{label}.{field} must be a non-empty string")
            continue
        parsed[field] = value
    if len(parsed) != len(TUPLE_FIELDS):
        return None
    return parsed


def _tuple_key(entry: Mapping[str, Any]) -> Tuple[Any, ...]:
    return tuple(entry.get(field) for field in TUPLE_FIELDS)


def _validate_tools(problems: List[str], label: str, tools: Any) -> None:
    if not isinstance(tools, Mapping):
        problems.append(f"{label} is missing or is not an object")
        return
    clients = tools.get("clients")
    if not isinstance(clients, list) or not clients:
        problems.append(f"{label}.clients must be a non-empty list")
    else:
        for index, client in enumerate(clients):
            item_label = f"{label}.clients[{index}]"
            if not isinstance(client, Mapping):
                problems.append(f"{item_label} is not an object")
                continue
            for key in ("id", "version", "sha256"):
                value = client.get(key)
                if not isinstance(value, str) or not value:
                    problems.append(f"{item_label}.{key} must be a non-empty string")
            if isinstance(client.get("sha256"), str) and not _is_hash(client["sha256"], 64):
                problems.append(f"{item_label}.sha256 must be 64 hex characters")
    receiver = tools.get("receiver")
    if not isinstance(receiver, Mapping):
        problems.append(f"{label}.receiver is missing or is not an object")
        return
    kind = receiver.get("kind")
    if kind not in ("harness", "image", "archive"):
        problems.append(f"{label}.receiver.kind must be harness, image or archive")
        return
    if kind == "harness":
        if not isinstance(receiver.get("harness_commit"), str) or not receiver["harness_commit"]:
            problems.append(f"{label}.receiver.harness_commit must be a non-empty string")
        files = receiver.get("files_sha256")
        if not isinstance(files, Mapping) or not files:
            problems.append(f"{label}.receiver.files_sha256 must be a non-empty object")
        else:
            for name, digest in files.items():
                if not isinstance(name, str) or not name:
                    problems.append(f"{label}.receiver.files_sha256 has an invalid path")
                if not _is_hash(digest, 64):
                    problems.append(
                        f"{label}.receiver.files_sha256[{name!r}] must be 64 hex characters"
                    )
    else:
        if not isinstance(receiver.get("digest"), str) or not receiver["digest"]:
            problems.append(f"{label}.receiver.digest must be a non-empty string")


def _validate_expected(problems: List[str], expected: Mapping[str, Any], selection_mode: str) -> None:
    if expected.get("schema") != EXPECTED_SCHEMA:
        problems.append(
            f"expected schema is {expected.get('schema')!r}, required {EXPECTED_SCHEMA!r}"
        )
    execution = _require_keys(
        problems, "expected.execution", expected.get("execution"),
        ("campaign_id", "ci_run_id", "ci_run_attempt", "cell_id", "window"),
    )
    if execution is not None:
        if not isinstance(execution.get("campaign_id"), str) or not execution["campaign_id"]:
            problems.append("expected.execution.campaign_id must be a non-empty string")
        window = execution.get("window")
        if not isinstance(window, Mapping):
            problems.append("expected.execution.window must be an object")
        else:
            start = _is_timestamp(window.get("not_before"))
            end = _is_timestamp(window.get("not_after"))
            if start is None:
                problems.append("expected.execution.window.not_before must be an ISO timestamp")
            if end is None:
                problems.append("expected.execution.window.not_after must be an ISO timestamp")
            if start is not None and end is not None and start > end:
                problems.append("expected.execution.window starts after it ends")
    candidate = _require_keys(
        problems, "expected.candidate", expected.get("candidate"),
        ("product_commit", "harness_commit", "runtime_archive_sha256", "runtime_manifest_sha256"),
    )
    if candidate is not None:
        for key, length in (
            ("product_commit", 40), ("harness_commit", 40),
            ("runtime_archive_sha256", 64), ("runtime_manifest_sha256", 64),
        ):
            if not _is_hash(candidate.get(key), length):
                problems.append(
                    f"expected.candidate.{key} must be {length} hex characters"
                )
    plan = _require_keys(
        problems, "expected.plan", expected.get("plan"),
        ("catalog_sha256", "topology", "distribution", "options",
         "selection_mode", "filters", "reused", "reused_from"),
    )
    if plan is not None:
        if not _is_hash(plan.get("catalog_sha256"), 64):
            problems.append("expected.plan.catalog_sha256 must be 64 hex characters")
        if not isinstance(plan.get("topology"), str) or not plan["topology"]:
            problems.append("expected.plan.topology must be a non-empty string")
        if not isinstance(plan.get("distribution"), str) or not plan["distribution"]:
            problems.append("expected.plan.distribution must be a non-empty string")
        if not isinstance(plan.get("options"), Mapping):
            problems.append("expected.plan.options must be an object")
        if plan.get("selection_mode") != selection_mode:
            problems.append(f"expected.plan.selection_mode must be {selection_mode!r}")
        if plan.get("filters") != []:
            problems.append("expected.plan.filters must be an empty list")
        if plan.get("reused") is not False:
            problems.append("expected.plan.reused must be false")
        if plan.get("reused_from") is not None:
            problems.append("expected.plan.reused_from must be null")
    _validate_tools(problems, "expected.tools", expected.get("tools"))
    journeys = expected.get("journeys")
    if not isinstance(journeys, list) or not journeys:
        problems.append("expected.journeys must be a non-empty list")
        return
    seen_journeys: set[str] = set()
    for index, journey in enumerate(journeys):
        label = f"expected.journeys[{index}]"
        if not isinstance(journey, Mapping):
            problems.append(f"{label} is not an object")
            continue
        journey_id = journey.get("id")
        if not isinstance(journey_id, str) or not journey_id:
            problems.append(f"{label}.id must be a non-empty string")
            continue
        if journey_id in seen_journeys:
            problems.append(f"expected journey {journey_id!r} is listed twice")
        seen_journeys.add(journey_id)
        steps = journey.get("steps")
        if not isinstance(steps, list) or not steps:
            problems.append(f"expected journey {journey_id!r} has no steps")
            continue
        seen_steps: set[str] = set()
        for step_index, step in enumerate(steps):
            step_label = f"expected journey {journey_id!r} step {step_index}"
            if not isinstance(step, Mapping):
                problems.append(f"{step_label} is not an object")
                continue
            step_id = step.get("id")
            if not isinstance(step_id, str) or not step_id:
                problems.append(f"{step_label}.id must be a non-empty string")
                continue
            if step_id in seen_steps:
                problems.append(f"expected step {journey_id}/{step_id} is listed twice")
            depends = step.get("depends_on")
            if not isinstance(depends, list) or any(not isinstance(item, str) for item in depends):
                problems.append(f"{step_label}.depends_on must be a list of step ids")
            elif any(item not in seen_steps for item in depends):
                problems.append(
                    f"{step_label}.depends_on names a step that is not earlier in the journey"
                )
            seen_steps.add(step_id)
            tuples = step.get("tuples")
            if not isinstance(tuples, list):
                problems.append(f"{step_label}.tuples must be a list")
                continue
            seen_tuples: set[Tuple[Any, ...]] = set()
            for tuple_index, entry in enumerate(tuples):
                tuple_label = f"{step_label} tuple {tuple_index}"
                parsed = _required_tuple(problems, tuple_label, entry)
                if parsed is None:
                    continue
                key = _tuple_key(parsed)
                if key in seen_tuples:
                    problems.append(
                        f"{tuple_label} duplicates tuple {'.'.join(str(item) for item in key)}"
                    )
                seen_tuples.add(key)


def validate_result_v2(
    result: Mapping[str, Any],
    expected: Mapping[str, Any],
    *, selection_mode: str = 'full',
) -> List[str]:
    """Validate one v2 cell document against its independently expected plan."""
    problems: List[str] = []
    if not isinstance(result, Mapping):
        return ["result is not a JSON object"]
    if not isinstance(expected, Mapping):
        return ["expected-execution is not a JSON object"]
    if selection_mode != 'full' and selection_mode not in AIO_PARTS:
        return [f'unsupported acceptance mode {selection_mode!r}']
    _validate_expected(problems, expected, selection_mode)
    if result.get("schema") != RESULT_SCHEMA:
        problems.append(
            f"result schema is {result.get('schema')!r}, required {RESULT_SCHEMA!r}"
        )
    for field in ("execution", "candidate", "plan", "tools", "journeys", "overall"):
        if field not in result:
            problems.append(f"result is missing field {field!r}")
        elif result[field] is None:
            problems.append(f"result.{field} is null")

    expected_execution = expected.get("execution")
    expected_execution = expected_execution if isinstance(expected_execution, Mapping) else {}
    execution = result.get("execution")
    if not isinstance(execution, Mapping):
        problems.append("result.execution must be an object")
    else:
        for key in ("campaign_id", "ci_run_id", "ci_run_attempt", "cell_id",
                    "started_at", "finished_at", "completed"):
            if key not in execution:
                problems.append(f"result.execution is missing field {key!r}")
        campaign = execution.get("campaign_id")
        if not isinstance(campaign, str) or not campaign:
            problems.append("result.execution.campaign_id must be a non-empty string")
        elif campaign != expected_execution.get("campaign_id"):
            problems.append(
                f"result.execution.campaign_id {campaign!r} does not match expected "
                f"{expected_execution.get('campaign_id')!r}"
            )
        for key in ("ci_run_id", "ci_run_attempt"):
            actual = execution.get(key)
            wanted = expected_execution.get(key)
            if actual != wanted:
                problems.append(
                    f"result.execution.{key} {actual!r} does not match expected {wanted!r}"
                )
        cell_id = execution.get("cell_id")
        if not isinstance(cell_id, str) or not cell_id:
            problems.append("result.execution.cell_id must be a non-empty string")
        elif expected_execution.get("cell_id") is not None and cell_id != expected_execution.get("cell_id"):
            problems.append(
                f"result.execution.cell_id {cell_id!r} does not match expected "
                f"{expected_execution.get('cell_id')!r}"
            )
        completed = execution.get("completed")
        if completed is not True:
            problems.append("result.execution.completed must be true")
        started = _is_timestamp(execution.get("started_at"))
        finished = _is_timestamp(execution.get("finished_at"))
        if started is None:
            problems.append("result.execution.started_at must be an ISO timestamp")
        if finished is None:
            problems.append("result.execution.finished_at must be an ISO timestamp")
        if started is not None and finished is not None and started > finished:
            problems.append("result.execution starts after it finishes")
        window = expected_execution.get("window") if isinstance(expected_execution, Mapping) else None
        if isinstance(window, Mapping):
            not_before = _is_timestamp(window.get("not_before"))
            not_after = _is_timestamp(window.get("not_after"))
            if (
                not_before is not None and started is not None and started < not_before
            ):
                problems.append("result.execution.started_at is before the campaign window")
            if (
                not_after is not None and finished is not None and finished > not_after
            ):
                problems.append("result.execution.finished_at is after the campaign window")

    candidate = result.get("candidate")
    expected_candidate = expected.get("candidate") if isinstance(expected.get("candidate"), Mapping) else {}
    if not isinstance(candidate, Mapping):
        problems.append("result.candidate must be an object")
    else:
        for key, length in (
            ("product_commit", 40), ("harness_commit", 40),
            ("runtime_archive_sha256", 64), ("runtime_manifest_sha256", 64),
        ):
            value = candidate.get(key)
            if not _is_hash(value, length):
                problems.append(f"result.candidate.{key} must be {length} hex characters")
            elif value != expected_candidate.get(key):
                problems.append(
                    f"result.candidate.{key} {value!r} does not match expected "
                    f"{expected_candidate.get(key)!r}"
                )

    plan = result.get("plan")
    expected_plan = expected.get("plan") if isinstance(expected.get("plan"), Mapping) else {}
    if not isinstance(plan, Mapping):
        problems.append("result.plan must be an object")
    else:
        for key in ("catalog_sha256", "topology", "distribution", "options",
                    "selection_mode", "filters", "reused", "reused_from"):
            if key not in plan:
                problems.append(f"result.plan is missing field {key!r}")
        if not _is_hash(plan.get("catalog_sha256"), 64):
            problems.append("result.plan.catalog_sha256 must be 64 hex characters")
        elif plan.get("catalog_sha256") != expected_plan.get("catalog_sha256"):
            problems.append("result.plan.catalog_sha256 does not match expected")
        if not isinstance(plan.get("topology"), str) or not plan["topology"]:
            problems.append("result.plan.topology must be a non-empty string")
        elif plan.get("topology") != expected_plan.get("topology"):
            problems.append("result.plan.topology does not match expected")
        if not isinstance(plan.get("distribution"), str) or not plan["distribution"]:
            problems.append("result.plan.distribution must be a non-empty string")
        elif plan.get("distribution") != expected_plan.get("distribution"):
            problems.append("result.plan.distribution does not match expected")
        if not isinstance(plan.get("options"), Mapping):
            problems.append("result.plan.options must be an object")
        elif dict(plan["options"]) != dict(expected_plan.get("options") or {}):
            problems.append("result.plan.options do not match expected")
        if plan.get("selection_mode") != selection_mode:
            problems.append(f"result.plan.selection_mode is {plan.get('selection_mode')!r}, required {selection_mode!r}")
        if plan.get("filters") != []:
            problems.append("result.plan.filters must be an empty list")
        if plan.get("reused") is not False:
            problems.append("result.plan.reused must be false")
        if plan.get("reused_from") is not None:
            problems.append("result.plan.reused_from must be null")
        if "reused" in result and result.get("reused") is not False:
            problems.append("result.reused diagnostic field is not false")
        if "reused_from" in result and result.get("reused_from") is not None:
            problems.append("result.reused_from diagnostic field is not null")

    tools = result.get("tools")
    _validate_tools(problems, "result.tools", tools)
    expected_tools = expected.get("tools")
    if isinstance(tools, Mapping) and isinstance(expected_tools, Mapping) and tools != expected_tools:
        problems.append("result.tools do not match expected tools identity")

    expected_journeys = expected.get("journeys")
    expected_by_id: Dict[str, Mapping[str, Any]] = {}
    if isinstance(expected_journeys, list):
        for journey in expected_journeys:
            if isinstance(journey, Mapping) and isinstance(journey.get("id"), str):
                expected_by_id[journey["id"]] = journey
    result_journeys = result.get("journeys")
    if not isinstance(result_journeys, list):
        problems.append("result.journeys must be a list")
    else:
        seen: Dict[str, Mapping[str, Any]] = {}
        for index, journey in enumerate(result_journeys):
            label = f"result.journeys[{index}]"
            if not isinstance(journey, Mapping):
                problems.append(f"{label} is not an object")
                continue
            journey_id = journey.get("id")
            if not isinstance(journey_id, str) or not journey_id:
                problems.append(f"{label}.id must be a non-empty string")
                continue
            if journey_id in seen:
                problems.append(f"result journey {journey_id!r} is duplicated")
                continue
            seen[journey_id] = journey
        unknown = sorted(set(seen) - set(expected_by_id))
        for journey_id in unknown:
            problems.append(f"result journey {journey_id!r} is not in the expected plan")
        missing = sorted(set(expected_by_id) - set(seen))
        for journey_id in missing:
            problems.append(f"expected journey {journey_id!r} is missing from the result")

        for journey_id, expected_journey in expected_by_id.items():
            journey = seen.get(journey_id)
            if journey is None:
                continue
            status = journey.get("status")
            if status != "PASS":
                problems.append(
                    f"required journey {journey_id!r} has status {status!r}, required 'PASS'"
                )
            if journey.get("executed") is not True:
                problems.append(
                    f"required journey {journey_id!r} executed is {journey.get('executed')!r}, required true"
                )
            result_steps = journey.get("steps")
            if not isinstance(result_steps, list):
                problems.append(f"journey {journey_id!r}.steps must be a list")
                continue
            expected_steps = {
                str(step.get("id")): step
                for step in expected_journey.get("steps") or []
                if isinstance(step, Mapping)
            }
            result_by_step: Dict[str, Mapping[str, Any]] = {}
            for step_index, step in enumerate(result_steps):
                step_label = f"journey {journey_id!r} step {step_index}"
                if not isinstance(step, Mapping):
                    problems.append(f"{step_label} is not an object")
                    continue
                step_id = step.get("id")
                if not isinstance(step_id, str) or not step_id:
                    problems.append(f"{step_label}.id must be a non-empty string")
                    continue
                if step_id in result_by_step:
                    problems.append(f"journey {journey_id!r} step {step_id!r} is duplicated")
                    continue
                result_by_step[step_id] = step
            for step_id in sorted(set(result_by_step) - set(expected_steps)):
                problems.append(
                    f"journey {journey_id!r} has unexpected step {step_id!r}"
                )
            for step_id in sorted(set(expected_steps) - set(result_by_step)):
                problems.append(
                    f"journey {journey_id!r} is missing expected step {step_id!r}"
                )
            for step_id, expected_step in expected_steps.items():
                step = result_by_step.get(step_id)
                if step is None:
                    continue
                step_label = f"journey {journey_id!r} step {step_id!r}"
                if step.get("status") != "PASS":
                    problems.append(
                        f"{step_label} has status {step.get('status')!r}, required 'PASS'"
                    )
                if step.get("executed") is not True:
                    problems.append(
                        f"{step_label} executed is {step.get('executed')!r}, required true"
                    )
                if step.get("depends_on") != list(expected_step.get("depends_on") or []):
                    problems.append(f"{step_label} depends_on does not match expected")
                started = _is_timestamp(step.get("started_at"))
                finished = _is_timestamp(step.get("finished_at"))
                if started is None or finished is None:
                    problems.append(f"{step_label} has no valid observation window")
                elif started > finished:
                    problems.append(f"{step_label} observation window starts after it ends")
                else:
                    if isinstance(execution, Mapping):
                        execution_start = _is_timestamp(execution.get("started_at"))
                        execution_end = _is_timestamp(execution.get("finished_at"))
                        if execution_start is not None and started < execution_start:
                            problems.append(f"{step_label} started before its journey result")
                        if execution_end is not None and finished > execution_end:
                            problems.append(f"{step_label} finished after its journey result")
                expected_tuples = {
                    _tuple_key(parsed): parsed
                    for raw in expected_step.get("tuples") or []
                    if (parsed := _required_tuple(
                        problems, f"expected {journey_id}/{step_id} tuple", raw
                    )) is not None
                }
                tuples = step.get("tuples")
                if not isinstance(tuples, list):
                    problems.append(f"{step_label}.tuples must be a list")
                    continue
                seen_tuples: set[Tuple[Any, ...]] = set()
                for tuple_index, raw in enumerate(tuples):
                    tuple_label = f"{step_label} tuple {tuple_index}"
                    parsed = _required_tuple(problems, tuple_label, raw)
                    if parsed is None:
                        continue
                    key = _tuple_key(parsed)
                    if key in seen_tuples:
                        problems.append(f"{tuple_label} is duplicated")
                        continue
                    seen_tuples.add(key)
                    if key not in expected_tuples:
                        problems.append(
                            f"{tuple_label} {'.'.join(str(item) for item in key)} is not expected"
                        )
                        continue
                    for field in TUPLE_FIELDS:
                        if parsed.get(field) != expected_tuples[key].get(field):
                            problems.append(f"{tuple_label}.{field} does not match expected")
                    if raw.get("status") != "PASS":
                        problems.append(
                            f"{tuple_label} has status {raw.get('status')!r}, required 'PASS'"
                        )
                    if raw.get("executed") is not True:
                        problems.append(
                            f"{tuple_label} executed is {raw.get('executed')!r}, required true"
                        )
                for key in sorted(set(expected_tuples) - seen_tuples):
                    problems.append(
                        f"{step_label} is missing required tuple "
                        f"{'.'.join(str(item) for item in key)}"
                    )

    overall = result.get("overall")
    if overall != "PASS":
        problems.append(f"result.overall is {overall!r}, required 'PASS'")
    return problems


def context_problems(
    expected: Mapping[str, Any],
    *,
    runtime_identity: Optional[Mapping[str, Any]] = None,
    repository_commit: Optional[str] = None,
    ci_run_id: Optional[str] = None,
    ci_run_attempt: Optional[str] = None,
    campaign_id: Optional[str] = None,
    catalog_path: Path = catalog_module.CATALOG_PATH,
) -> List[str]:
    """Check that a published expected document belongs to this context.

    The result document is never consulted here: the plan, catalog hash,
    client pins, receiver files, candidate identity and CI run/attempt are
    compared with the current checkout, manifest and matrix.
    """
    problems: List[str] = []
    if not isinstance(expected, Mapping):
        return ["expected-execution is not a JSON object"]
    plan = expected.get("plan") if isinstance(expected.get("plan"), Mapping) else {}
    if plan.get("catalog_sha256") != catalog_sha256(Path(catalog_path)):
        problems.append("expected catalog_sha256 does not match the current catalog")
    topology = plan.get("topology")
    options = plan.get("options") if isinstance(plan.get("options"), Mapping) else {}
    if isinstance(topology, str) and topology:
        try:
            built_journeys = catalog_journeys(
                topology, options, _load_catalog(Path(catalog_path)),
                matrix_module.load(),
                selection_mode=plan.get('selection_mode', 'full'),
            )
        except (ValueError, KeyError) as error:
            problems.append(f"expected plan cannot be rebuilt from the catalog: {error}")
        else:
            if expected.get("journeys") != built_journeys:
                problems.append("expected journeys do not match the current catalog and matrix")
    candidate = expected.get("candidate") if isinstance(expected.get("candidate"), Mapping) else {}
    commit = repository_commit
    if commit is not None:
        if candidate.get("harness_commit") != commit:
            problems.append("expected harness_commit does not match the current checkout")
    if runtime_identity is not None:
        for key in ("product_commit", "runtime_archive_sha256", "runtime_manifest_sha256"):
            if candidate.get(key) != runtime_identity.get(key):
                problems.append(f"expected candidate.{key} does not match the runtime archive")
    harness_commit = str(candidate.get("harness_commit") or "")
    built_tools = build_tools_identity(harness_commit)
    tools = expected.get("tools") if isinstance(expected.get("tools"), Mapping) else {}
    if tools.get("clients") != built_tools["clients"]:
        problems.append("expected client pins do not match the current matrix")
    if tools.get("receiver") != built_tools["receiver"]:
        problems.append("expected receiver identity does not match the current harness files")
    execution = expected.get("execution") if isinstance(expected.get("execution"), Mapping) else {}
    if ci_run_id is not None and execution.get("ci_run_id") != ci_run_id:
        problems.append("expected ci_run_id does not match the current CI run")
    if ci_run_attempt is not None and execution.get("ci_run_attempt") != ci_run_attempt:
        problems.append("expected ci_run_attempt does not match the current CI attempt")
    if campaign_id is not None and execution.get("campaign_id") != campaign_id:
        problems.append("expected campaign_id does not match the current campaign")
    return problems


def repository_commit() -> str:
    try:
        completed = __import__("subprocess").run(
            ["git", "-C", str(REPO_ROOT), "rev-parse", "HEAD"],
            capture_output=True, text=True, check=False, timeout=60,
        )
    except Exception:
        return ""
    return completed.stdout.strip() if completed.returncode == 0 else ""


def _read_json_object(path: Path) -> Tuple[Optional[Dict[str, Any]], str]:
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as error:
        return None, f"{path}: cannot be read as JSON ({error})"
    if not isinstance(data, dict):
        return None, f"{path}: must be a JSON object"
    return data, ""


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="command", required=True)
    validate = subparsers.add_parser("validate", help="validate a result/v2 against expected-execution")
    validate.add_argument("--result", required=True, type=Path)
    validate.add_argument("--expected", required=True, type=Path)
    validate.add_argument("--runtime-archive", type=Path)
    validate.add_argument("--repository-commit")
    validate.add_argument("--ci-run-id")
    validate.add_argument("--ci-run-attempt")
    validate.add_argument("--campaign-id")
    validate.add_argument("--catalog", type=Path, default=catalog_module.CATALOG_PATH)
    arguments = parser.parse_args(list(sys.argv[1:] if argv is None else argv))
    if arguments.command != "validate":
        return 2
    result, result_error = _read_json_object(arguments.result)
    expected, expected_error = _read_json_object(arguments.expected)
    if result_error or expected_error:
        for error in (result_error, expected_error):
            if error:
                print(f"RESULT V2: FAIL — {error}", file=sys.stderr)
        return 1
    problems = validate_result_v2(result, expected)
    runtime_identity = None
    if arguments.runtime_archive is not None:
        from tools.verify_distribution import archive_identity
        try:
            runtime_identity = archive_identity(arguments.runtime_archive)
        except (ValueError, OSError, Exception) as error:
            problems.append(f"runtime archive refused: {error}")
    repository = arguments.repository_commit
    if repository is None and arguments.runtime_archive is not None:
        repository = repository_commit() or None
    ci_run_id = arguments.ci_run_id
    if ci_run_id is None:
        ci_run_id = os.environ.get("GITHUB_RUN_ID")
    ci_run_attempt = arguments.ci_run_attempt
    if ci_run_attempt is None:
        ci_run_attempt = os.environ.get("GITHUB_RUN_ATTEMPT")
    campaign = arguments.campaign_id or os.environ.get("GOWAVE_E2E_CAMPAIGN_ID")
    if runtime_identity is not None or repository is not None or arguments.catalog != catalog_module.CATALOG_PATH:
        problems.extend(context_problems(
            expected,
            runtime_identity=runtime_identity,
            repository_commit=repository,
            ci_run_id=ci_run_id,
            ci_run_attempt=ci_run_attempt,
            campaign_id=campaign,
            catalog_path=arguments.catalog,
        ))
    if problems:
        print(f"RESULT V2: FAIL ({len(problems)} problem(s))")
        for problem in problems:
            print(f"  - {problem}")
        return 1
    print("RESULT V2: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
