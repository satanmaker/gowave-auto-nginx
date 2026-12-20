"""``GATE-PREPUSH``, ``GATE-COVERAGE`` and ``GATE-DIVERGENCE``: each gate reads the tree it guards.

Three programs decide whether a change may land, and each of them reads the
checked-in manifests rather than a copy:

* ``tools/pre_push_e2e.py`` runs every topology ``tests/cases/matrix.yaml`` puts
  behind ``pre-push``, in the manifest's own order, with the full-suite module
  the acceptance jobs invoke;
* ``catalog.coverage_audit`` judges ``tests/cases/behaviors.yaml`` as a
  partition: a behaviour that names no case promises nothing, a behaviour with
  only its happy path has no measured failure behaviour, and a catalog case no
  behaviour names is a guarantee nobody wrote down;
* ``catalog.divergence_guard`` judges the catalog against the live spec, the
  matrix's positive-case counts, and the result files of both suites.

Each case drives its program twice: once over the tree as it ships, which must
be accepted, and once over a copy damaged in exactly the way the entry names,
which must be refused with the sentence that names the item. The two halves are
what separate a guard from a banner — a guard that is red on its own tree says
nothing about a change, and one that stays green on a damaged copy says nothing
either.

What is real: the entrypoints, the manifests, the sentences, the exit status
``main`` returns, the ``--list`` command of the pre-push gate and the hook file
installed in a temporary directory. The damaged manifests live in temporary
copies, so a run never edits the checked-in catalog or inventory.
"""
from __future__ import annotations

import copy
import json
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

import yaml

from tools import pre_push_e2e as pre_push
from tools.podman_e2e import catalog as catalog_data
from tools.podman_e2e import matrix as matrix_data
from tools.podman_e2e.runner import require

PREPUSH_CASE_ID = "GATE-PREPUSH"
COVERAGE_CASE_ID = "GATE-COVERAGE"
DIVERGENCE_CASE_ID = "GATE-DIVERGENCE"

# The child stands in for a suite and says which case failed, so the gate's own
# refusal can be read next to the failure it is refusing.
PROBE_CASE_ID = "GATE-PREPUSH-PROBE"
PROBE_COMMIT = "0" * 40

# What must not appear in a suite invocation: a credential would make the gate
# prove a different combination than CI does, and a host would make it depend on
# a machine nobody provisioned for it.
CREDENTIAL_TOKENS = ("secret", "token", "password", "passwd", "credential", "ssh", "--host")
HOST_TOKENS = ("live", "vps", "https://", "http://")


# --- GATE-PREPUSH ------------------------------------------------------------


def case_pre_push_gate(product: Any, context: Any) -> Dict[str, Any]:
    """``GATE-PREPUSH``: the real gate lists its commands, hook and manifest damages."""
    data = pre_push.load_matrix()
    topologies = pre_push.pre_push_topologies(data)
    require(
        PREPUSH_CASE_ID,
        topologies == ["aio", "multi-node"],
        f"the pre-push gate runs {topologies}, not both topologies in the manifest's order",
    )
    commands = {topology: pre_push.suite_command(topology) for topology in topologies}
    for topology, command in commands.items():
        require(
            PREPUSH_CASE_ID,
            command == [sys.executable, "-m", pre_push.SUITE_MODULE, "--topology", topology],
            f"{topology} runs {command}, not the full-suite module with its topology alone",
        )
        arguments = " ".join(command[1:]).lower()
        for token in CREDENTIAL_TOKENS:
            require(PREPUSH_CASE_ID, token not in arguments,
                    f"{topology}'s invocation carries {token!r} ({command})")
        for token in HOST_TOKENS:
            require(PREPUSH_CASE_ID, token not in arguments,
                    f"{topology}'s invocation carries {token!r} ({command})")

    tier_budget = matrix_data.tier_budget_seconds(data, pre_push.TIER)
    topology_budgets = {
        topology: matrix_data.runtime_budget_seconds(data, topology) for topology in topologies
    }
    require(PREPUSH_CASE_ID, 0 < tier_budget,
            f"the matrix declares no {pre_push.TIER} tier budget")

    damaged = copy.deepcopy(data)
    damaged["topologies"]["multi-node"]["gate"] = [
        gate for gate in damaged["topologies"]["multi-node"]["gate"] if gate != pre_push.GATE
    ]
    require(
        PREPUSH_CASE_ID,
        pre_push.pre_push_topologies(damaged) == ["aio"],
        f"a manifest that no longer gates multi-node still yields {pre_push.pre_push_topologies(damaged)}",
    )

    listed = subprocess.run(
        [sys.executable, "-m", pre_push.GATE_MODULE, "--list"],
        cwd=str(pre_push.REPO_ROOT), capture_output=True, text=True, timeout=60,
    )
    listed_lines = [line.strip() for line in listed.stdout.splitlines() if line.strip()]
    expected_lines = [" ".join(commands[topology]) for topology in topologies]
    require(
        PREPUSH_CASE_ID,
        listed.returncode == 0 and listed_lines == expected_lines,
        f"real `pre_push_e2e --list` exited {listed.returncode}: {listed.stdout!r} {listed.stderr!r}; "
        f"expected {expected_lines!r}",
    )

    with tempfile.TemporaryDirectory(prefix="gowave-prepush-") as directory:
        root = Path(directory)
        hooks = root / "hooks"
        hooks.mkdir()
        installed = pre_push.install_hook(hooks)
        hook_body = installed.read_text(encoding="utf-8")
        hook_mode = installed.stat().st_mode & 0o777
        require(PREPUSH_CASE_ID, installed.name == "pre-push" and pre_push.HOOK_MARKER in hook_body,
                f"the installer wrote {installed.name!r} without its own marker")
        require(PREPUSH_CASE_ID, hook_mode == 0o755,
                f"the hook is mode {oct(hook_mode)}, so git would refuse to run it")
        require(PREPUSH_CASE_ID, f"exec sudo python3 -m {pre_push.GATE_MODULE}" in hook_body,
                "the hook does not run the gate")
        foreign_hooks = root / "foreign-hooks"
        foreign_hooks.mkdir()
        foreign = foreign_hooks / "pre-push"
        foreign_body = "#!/bin/sh\necho somebody else's hook\n"
        foreign.write_text(foreign_body, encoding="utf-8")
        try:
            pre_push.install_hook(foreign_hooks)
        except FileExistsError as error:
            foreign_refusal = str(error)
        else:
            raise AssertionError(
                f"{PREPUSH_CASE_ID}: a hook this gate did not write was replaced")
        require(PREPUSH_CASE_ID, foreign.read_text(encoding="utf-8") == foreign_body,
                "the refused install changed the foreign hook it refused to replace")

    return {
        "credential_tokens": "0",
        "foreign_hook_refusal": foreign_refusal,
        "foreign_hook_refused": "True",
        "gated_topologies": ",".join(topologies),
        "hook_marker_present": str(pre_push.HOOK_MARKER in hook_body),
        "hook_mode": oct(hook_mode),
        "host_tokens": "0",
        "manifest_damage_topologies": ",".join(pre_push.pre_push_topologies(damaged)),
        "pre_push_list_exit": listed.returncode,
        "suite_arguments": ";".join(" ".join(command[1:]) for command in commands.values()),
        "tier_budget_seconds": str(tier_budget),
        "topology_budgets": ",".join(
            f"{topology}={budget}" for topology, budget in sorted(topology_budgets.items())
        ),
    }


# --- GATE-COVERAGE -----------------------------------------------------------


def _behavior(inventory: Dict[str, Any], name: str) -> Dict[str, Any]:
    for entry in inventory.get("behaviors") or []:
        if isinstance(entry, dict) and entry.get("name") == name:
            return entry
    raise AssertionError(f"the inventory no longer holds the behaviour {name!r}")


def case_coverage_audit(product: Any, context: Any) -> Dict[str, Any]:
    """``GATE-COVERAGE``: the inventory is a partition, and each way it can fail is named."""
    document = catalog_data.load_catalog()
    inventory = catalog_data.load_behaviors()
    behaviors = [entry for entry in inventory.get("behaviors") or [] if isinstance(entry, dict)]
    cases = document.get("cases") or []

    baseline = catalog_data.coverage_audit(document)
    require(
        COVERAGE_CASE_ID,
        baseline == [],
        f"the checked-in inventory fails its own audit ({baseline[:3]}), so every refusal below "
        "would be indistinguishable from the tree's own state",
    )
    require(
        COVERAGE_CASE_ID,
        len(behaviors) >= 2 and len(cases) >= len(behaviors),
        f"the inventory names {len(behaviors)} behaviour(s) over {len(cases)} case(s), so it is not "
        "the partition the audit exists to check",
    )

    no_case_target = next((entry for entry in behaviors if len(entry.get("cases") or []) > 1), None)
    happy_target = next(
        (
            entry
            for entry in behaviors
            if entry.get("error_paths") and entry is not no_case_target
        ),
        None,
    )
    require(
        COVERAGE_CASE_ID,
        no_case_target is not None and happy_target is not None,
        "the inventory holds no behaviour with more than one case or with an error path, so the "
        "damages below would have nothing to damage",
    )

    def audit(mutate: Callable[[Dict[str, Any]], None], path: Path) -> List[str]:
        damaged = copy.deepcopy(inventory)
        mutate(damaged)
        path.write_text(yaml.safe_dump(damaged, sort_keys=False), encoding="utf-8")
        return catalog_data.coverage_audit(document, behaviors_path=path)

    with tempfile.TemporaryDirectory(prefix="gowave-coverage-") as directory:
        root = Path(directory)

        no_case_name = str(no_case_target["name"])
        no_case = audit(
            lambda damaged: _behavior(damaged, no_case_name).__setitem__("cases", []),
            root / "no-case.yaml",
        )
        no_case_message = f"Behavior has no case: {no_case_name}"
        require(
            COVERAGE_CASE_ID,
            no_case_message in no_case,
            f"a behaviour that names no case was judged as {no_case[:3]}, which does not name it: "
            "an empty promise would pass the audit",
        )

        happy_name = str(happy_target["name"])
        happy_only = audit(
            lambda damaged: _behavior(damaged, happy_name).__setitem__("error_paths", []),
            root / "happy-only.yaml",
        )
        happy_message = f"Behavior has no error-path case: {happy_name}"
        require(
            COVERAGE_CASE_ID,
            happy_message in happy_only,
            f"a behaviour left with only its happy path was judged as {happy_only[:3]}, which does "
            "not name it: an unmeasured failure behaviour would pass the audit",
        )

        orphan = str(no_case_target["cases"][0])
        orphan_audit = audit(
            lambda damaged: _behavior(damaged, no_case_name)["cases"].remove(orphan),
            root / "orphan.yaml",
        )
        orphan_message = f"Case is mapped to no behavior: {orphan}"
        require(
            COVERAGE_CASE_ID,
            orphan_message in orphan_audit,
            f"a case no behaviour names was judged as {orphan_audit[:3]}, which does not name it: a "
            "guarantee nobody wrote down would pass the audit",
        )

    return {
        "baseline_errors": str(len(baseline)),
        "behaviors": str(len(behaviors)),
        "catalog_cases": str(len(cases)),
        "damaged_inventories": "happy_path_only,no_case,orphan",
        "happy_path_only_message": happy_message,
        "no_case_message": no_case_message,
        "orphan_message": orphan_message,
    }


# --- GATE-DIVERGENCE ---------------------------------------------------------


def _results(path: Path, case_id: str, assertion_sha256: Optional[str]) -> Path:
    """A result file naming one executed case, in the shape the runner writes."""
    case: Dict[str, Any] = {"id": case_id, "status": "PASS"}
    if assertion_sha256 is not None:
        case["assertion_sha256"] = assertion_sha256
    path.write_text(
        json.dumps(
            {
                "schema": "gowave-podman-e2e-result/v1",
                "cases": [case],
            }
        ),
        encoding="utf-8",
    )
    return path


def case_divergence_guard(product: Any, context: Any) -> Dict[str, Any]:
    """``GATE-DIVERGENCE``: a spec entry, a one-suite case and a shifted count are each named."""
    document = catalog_data.load_catalog()
    live_parity = next(
        (
            case
            for case in document.get("cases") or []
            if case.get("state") == "live-parity" and "podman" in (case.get("runs_in") or [])
        ),
        None,
    )
    require(
        DIVERGENCE_CASE_ID,
        live_parity is not None,
        "the catalog holds no live-parity case the Podman suite runs, so the one-suite damage below "
        "would have nothing to damage",
    )
    case_id = str(live_parity["id"])
    assertion_sha256 = str(live_parity.get("assertion_sha256") or "")
    require(
        DIVERGENCE_CASE_ID,
        bool(assertion_sha256),
        f"the live-parity case {case_id} records no assertion digest, so the text damage below "
        "would have nothing to compare",
    )
    neighbour = next(
        (
            case
            for case in document.get("cases") or []
            if case.get("id") != case_id and case.get("assertion_sha256")
        ),
        None,
    )
    require(
        DIVERGENCE_CASE_ID,
        neighbour is not None,
        f"the catalog holds no other case with an assertion digest, so the same-id damage below "
        f"could not assert a sentence that {case_id} does not carry",
    )

    baseline = catalog_data.divergence_guard()
    require(
        DIVERGENCE_CASE_ID,
        baseline == [],
        f"the checked-in catalog diverges from the spec and the matrix ({baseline[:3]}), so every "
        "refusal below would be indistinguishable from the tree's own state",
    )

    with tempfile.TemporaryDirectory(prefix="gowave-divergence-") as directory:
        root = Path(directory)

        # A scenario the spec states and the catalog does not define.
        spec = root / "spec.md"
        spec.write_text(
            catalog_data.LIVE_SPEC.read_text(encoding="utf-8")
            + "\n### Requirement: Probe requirement\n\n"
            + "#### Scenario: A scenario the catalog does not hold\n\n"
            + "- **WHEN** the guard reads the spec\n"
            + "- **THEN** it names this scenario as one no catalog entry covers\n",
            encoding="utf-8",
        )
        unlisted = catalog_data.divergence_guard(spec_path=spec)
        unlisted_message = (
            "Live scenario has no catalog entry: Probe requirement / "
            "A scenario the catalog does not hold"
        )
        require(
            DIVERGENCE_CASE_ID,
            unlisted_message in unlisted,
            f"a live scenario with no catalog entry was judged as {unlisted[:3]}, which does not name "
            "it: a spec sentence nobody mapped would pass the guard",
        )

        # The same live-parity case executed by the live suite alone.
        live_only = _results(root / "live-only.json", case_id, assertion_sha256)
        both = _results(root / "both.json", case_id, assertion_sha256)
        one_suite = catalog_data.divergence_guard(live_results=[live_only])
        one_suite_message = f"live-parity case was not executed by the Podman suite: {case_id}"
        require(
            DIVERGENCE_CASE_ID,
            one_suite_message in one_suite,
            f"a live-parity case the Podman suite never ran was judged as {one_suite[:3]}, which does "
            "not name it: the container half could be deleted with the live half still green",
        )
        control = catalog_data.divergence_guard(
            podman_results=[both], live_results=[live_only]
        )
        require(
            DIVERGENCE_CASE_ID,
            control == [],
            f"the same case executed by both suites was still refused ({control[:3]}), so the "
            "one-suite refusal above does not depend on which suites ran",
        )

        # The same id executed by both suites, asserting two different catalog
        # sentences: the id proves a case ran, not what it ran.
        other_text = _results(
            root / "live-text.json", case_id, str(neighbour["assertion_sha256"])
        )
        same_id = _results(root / "podman-text.json", case_id, assertion_sha256)
        different = catalog_data.divergence_guard(
            podman_results=[same_id], live_results=[other_text]
        )
        different_message = (
            f"{case_id}: the live result and the Podman result assert different text"
        )
        require(
            DIVERGENCE_CASE_ID,
            different_message in different,
            f"the same id asserting two different sentences was judged as {different[:3]}, which "
            "does not name it: a reworded live clause would ride on the Podman pass",
        )

        # A result that records the id and not the sentence it asserted.
        silent = _results(root / "silent.json", case_id, None)
        undeclared = catalog_data.divergence_guard(podman_results=[silent])
        undeclared_message = (
            f"{case_id}: the Podman result records no assertion text, so the case cannot be "
            "compared with the other suite"
        )
        require(
            DIVERGENCE_CASE_ID,
            undeclared_message in undeclared,
            f"a result with no assertion digest was judged as {undeclared[:3]}, which does not name "
            "it: an artifact could carry the id and prove nothing about the sentence",
        )

        # A topology whose positive-case count left the matrix.
        shifted = copy.deepcopy(document)
        counts = shifted["expected_positive_case_counts"]["aio"]
        field = sorted(counts)[0]
        counts[field] = counts[field] + 1
        shifted_path = root / "catalog.yaml"
        catalog_data.write_catalog(shifted, shifted_path)
        drift = catalog_data.divergence_guard(catalog_path=shifted_path)
        # The guard names the configuration it read, not only the topology: the
        # sentence is per-count so a swap between two configurations is reported.
        drift_message = "Positive case count for aio/"
        require(
            DIVERGENCE_CASE_ID,
            any(error.startswith(drift_message) for error in drift),
            f"a topology count that left the matrix was judged as {drift[:3]}, which does not name "
            "the topology: a case dropped from the suite would leave the counts to disagree silently",
        )
        drift_sentence = next(error for error in drift if error.startswith(drift_message))

    return {
        "baseline_errors": str(len(baseline)),
        "control_errors": str(len(control)),
        "count_divergence": drift_sentence,
        "damaged_inputs": "assertion_silent,assertion_text,counts,one_suite,spec",
        "different_text_message": different_message,
        "live_parity_case": case_id,
        "one_suite_message": one_suite_message,
        "undeclared_text_message": undeclared_message,
        "unlisted_scenario": unlisted_message,
    }
