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

import hashlib
import json
import os
import time
from pathlib import Path
from typing import Any, Dict, List, Mapping, Optional, Sequence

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


def _optional_inbounds(matrix_data: Mapping[str, Any]) -> Dict[str, bool]:
    return {
        str(entry.get("id")): bool(entry.get("optional"))
        for entry in matrix_data.get("inbounds") or []
        if isinstance(entry, dict)
    }


def _tuple_applies(
    tuple_entry: Mapping[str, Any],
    topology: str,
    options: Mapping[str, Any],
    optional: Mapping[str, bool],
) -> bool:
    if not optional.get(str(tuple_entry.get("inbound"))):
        return True
    if topology == matrix_module.AIO:
        return bool(options.get("vision"))
    if topology == matrix_module.MULTI_NODE:
        node = str(tuple_entry.get("node") or "")
        if node == "panel":
            return bool(options.get("vision"))
        return bool(options.get("node_vision"))
    return False


def _journey_applies(
    entry: Mapping[str, Any],
    topology: str,
    options: Mapping[str, Any],
    optional: Mapping[str, bool],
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
    return all(_tuple_applies(tuple_entry, topology, options, optional) for tuple_entry in tuples)


def _direct_driver(entry: Mapping[str, Any], topology: str) -> bool:
    facts = (entry.get("drivers") or {}).get(topology)
    if not isinstance(facts, dict):
        return False
    if entry.get("driver_status") != "implemented":
        return False
    executable = facts.get("case") or entry.get("id")
    return executable == entry.get("id")


def catalog_journeys(
    topology: str,
    options: Mapping[str, Any],
    catalog_data: Optional[Mapping[str, Any]] = None,
    matrix_data: Optional[Mapping[str, Any]] = None,
    journey_ids: Optional[Sequence[str]] = None,
) -> List[Dict[str, Any]]:
    """The journeys, steps and tuples the selected topology/options owe.

    With ``journey_ids`` omitted the full executable catalog for the topology
    and selected Vision options is derived independently of the suite; passing
    explicit ids describes a selected diagnostic run without inventing entries
    the catalog does not know.
    """
    catalogue = catalog_data if catalog_data is not None else _load_catalog(catalog_module.CATALOG_PATH)
    matrix = matrix_data if matrix_data is not None else matrix_module.load()
    optional = _optional_inbounds(matrix)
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
            and _journey_applies(entry, topology, options, optional)
        ]
    else:
        selected = [str(item) for item in journey_ids]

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
                        raw_tuple, topology, options, optional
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
        return {"kind": kind, "digest": str(digest or "")}
    root = Path(harness_root) if harness_root is not None else REPO_ROOT
    hashes: Dict[str, str] = {}
    for relative in files:
        path = root / relative
        if not path.is_file():
            path = REPO_ROOT / relative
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
) -> Dict[str, Any]:
    return {
        "clients": client_pins(matrix_data),
        "receiver": receiver_identity(harness_commit, harness_root=harness_root),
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
