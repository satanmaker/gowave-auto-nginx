#!/usr/bin/env python3
"""Inventory migration sources without importing or executing test code."""
from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import json
import re
from pathlib import Path
import sys
import subprocess
import tempfile

import yaml

ROOT = Path(__file__).resolve().parents[1]
ACTIVE_INVENTORY = Path("tests/cases/verification-migration.yaml")
SOURCE_ROOTS = ("tests", "tools/tests", "tools/podman_e2e", "tools/live_vps")
DECISIONS = {"journey", "audit", "remove-internal"}


def resolve_inventory(root: Path) -> Path:
    """Pick one migration cross-check file for the current tree layout.

    A separate active file wins once it exists, so an archived change record is
    never edited. Before that, exactly one active change record or exactly one
    archived change record is accepted; two candidates are ambiguous.
    """
    active = root / ACTIVE_INVENTORY
    if active.is_file():
        return active
    active_changes = sorted((root / "openspec" / "changes").glob("*/migration.yaml"))
    archived_changes = sorted((root / "openspec" / "changes" / "archive").glob("*/migration.yaml"))
    candidates = active_changes + archived_changes
    if not candidates:
        raise FileNotFoundError(
            f"no migration inventory: neither {ACTIVE_INVENTORY} nor "
            "openspec/changes/*/migration.yaml or openspec/changes/archive/*/migration.yaml exists"
        )
    if len(candidates) > 1:
        listed = ", ".join(path.relative_to(root).as_posix() for path in candidates)
        raise ValueError(f"ambiguous migration inventory; choose one with --inventory: {listed}")
    return candidates[0]


def discover(root: Path) -> dict:
    sources = {}
    for directory in SOURCE_ROOTS:
        for path in sorted((root / directory).rglob("*")):
            if not path.is_file() or path.suffix not in {".py", ".sh"}:
                continue
            if "__pycache__" in path.parts:
                continue
            relative = path.relative_to(root).as_posix()
            raw = path.read_bytes()
            checks = []
            if path.suffix == ".py":
                tree = ast.parse(raw, filename=relative)

                def visit(node: ast.AST, prefix: str = "") -> None:
                    for child in ast.iter_child_nodes(node):
                        if isinstance(child, (ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef)):
                            name = prefix + child.name
                            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)) and child.name.startswith("test_"):
                                checks.append(name)
                            visit(child, name + ".")
                        else:
                            visit(child, prefix)

                visit(tree)
            sources[relative] = {
                "sha256": hashlib.sha256(raw).hexdigest(),
                "checks": sorted(checks),
            }
    return sources


def row_errors(row: dict, path: str) -> list[str]:
    errors = []
    for field in ("promise", "substitution", "successor", "evidence"):
        if not isinstance(row.get(field), str) or not row[field].strip():
            errors.append(f"{path}: missing {field}")
    if not isinstance(row.get("decision"), str) or row["decision"] not in DECISIONS:
        errors.append(f"{path}: decision must be journey, audit or remove-internal")
    if not isinstance(row.get("replacement"), str) or row["replacement"] not in {"pending", "proven"}:
        errors.append(f"{path}: replacement must be pending or proven")
    baseline = row.get("baseline")
    if not isinstance(baseline, dict):
        errors.append(f"{path}: missing baseline")
    else:
        digest = baseline.get("sha256")
        checks = baseline.get("checks")
        if not isinstance(digest, str) or not re.fullmatch(r"[0-9a-f]{64}", digest):
            errors.append(f"{path}: invalid baseline sha256")
        if not isinstance(checks, list) or any(not isinstance(item, str) for item in checks):
            errors.append(f"{path}: invalid baseline checks")
        elif checks != sorted(set(checks)):
            errors.append(f"{path}: baseline checks must be sorted and unique")
    return errors


def check(root: Path, document: dict) -> list[str]:
    errors = []
    if not isinstance(document, dict) or document.get("schema") != "gowave-verification-migration/v1":
        return ["invalid migration schema"]
    sources = discover(root)
    if not sources:
        errors.append("source tree is empty")
    rows = document.get("sources")
    if not isinstance(rows, list):
        return ["sources must be a list"]
    seen = set()
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get("path"), str):
            errors.append("source must have a path")
            continue
        path = row["path"]
        if path in seen:
            errors.append(f"{path}: duplicate source")
        seen.add(path)
        current = sources.get(path)
        if current is None:
            errors.append(f"{path}: source no longer exists; retain its baseline in closed_sources")
        elif row.get("baseline") != current:
            errors.append(f"{path}: source/check inventory changed; review migration mapping")
        errors.extend(row_errors(row, path))
    for path in sorted(set(sources) - seen):
        errors.append(f"{path}: missing migration source")
    closed = document.get("closed_sources", [])
    if not isinstance(closed, list):
        errors.append("closed_sources must be a list")
    else:
        for row in closed:
            if not isinstance(row, dict):
                errors.append("invalid closed source")
                continue
            path = row.get("path")
            if not isinstance(path, str):
                errors.append("closed source must have a path")
                continue
            if path in seen or path in sources:
                errors.append(f"{path}: closed source is duplicate or still present")
            seen.add(path)
            errors.extend(row_errors(row, path))
    return errors


def self_check() -> int:
    with tempfile.TemporaryDirectory(prefix="gowave-migration-check-") as directory:
        root = Path(directory)
        (root / "tests").mkdir()
        (root / "tests/sample.py").write_text(
            "class Checks:\n    def test_real(self):\n        pass\n", encoding="utf-8")
        row = dict(path="tests/sample.py", baseline=discover(root)["tests/sample.py"],
                   promise="Source coverage", substitution="None", decision="audit",
                   successor="syntax", evidence="CLI negative inputs", replacement="pending")
        good = dict(schema="gowave-verification-migration/v1", sources=[row], closed_sources=[])
        variants = [("valid", good, 0)]
        mutations = {
            "missing source": lambda d: d.update(sources=[]),
            "duplicate source": lambda d: d["sources"].append(copy.deepcopy(row)),
            "stale digest": lambda d: d["sources"][0]["baseline"].update(sha256="0" * 64),
            "missing check": lambda d: d["sources"][0]["baseline"].update(checks=[]),
            "retain mock": lambda d: d["sources"][0].update(decision="keep-mock"),
            "missing successor": lambda d: d["sources"][0].update(successor=""),
            "missing evidence": lambda d: d["sources"][0].update(evidence=""),
            "malformed row": lambda d: d.update(sources=[None]),
            "unknown schema": lambda d: d.update(schema="unknown"),
            "malformed closed path": lambda d: d.update(closed_sources=[dict(path=[])]),
            "invalid closed replacement": lambda d: d.update(
                closed_sources=[dict(row, path="tests/deleted.py", replacement="maybe")]),
        }
        pending_deletion = dict(
            good, closed_sources=[dict(row, path="tests/deleted.py", replacement="pending")],
        )
        variants.append(("pending deletion", pending_deletion, 0))
        for name, mutate in mutations.items():
            document = copy.deepcopy(good)
            mutate(document)
            variants.append((name, document, 1))
        for name, document, expected in variants:
            inventory = root / "inventory.json"
            inventory.write_text(json.dumps(document), encoding="utf-8")
            result = subprocess.run(
                [sys.executable, str(Path(__file__).resolve()), "check", "--root", str(root),
                 "--inventory", str(inventory)], capture_output=True, text=True, timeout=30)
            if result.returncode != expected or "Traceback" in result.stderr:
                print(f"MIGRATION SELF-CHECK: FAIL: {name}", file=sys.stderr)
                return 1
            print(f"{name}: expected={expected}, observed={result.returncode}")

        layout = Path(directory) / "layout"
        (layout / "tests").mkdir(parents=True)
        (layout / "tests/sample.py").write_text(
            "class Checks:\n    def test_real(self):\n        pass\n", encoding="utf-8")
        layout_row = copy.deepcopy(row)
        layout_row["baseline"] = discover(layout)["tests/sample.py"]
        layout_document = dict(schema="gowave-verification-migration/v1",
                               sources=[layout_row], closed_sources=[])

        def run_layout(name: str, expected: int, needle: str = "") -> bool:
            result = subprocess.run(
                [sys.executable, str(Path(__file__).resolve()), "check",
                 "--root", str(layout)], capture_output=True, text=True, timeout=30)
            output = result.stdout + result.stderr
            if result.returncode != expected or (needle and needle not in output):
                print(
                    f"MIGRATION SELF-CHECK: FAIL: {name}: exit={result.returncode} output={output}",
                    file=sys.stderr,
                )
                return False
            print(f"{name}: expected={expected}, observed={result.returncode}")
            return True

        active_change = layout / "openspec/changes/sample-change/migration.yaml"
        active_change.parent.mkdir(parents=True)
        active_change.write_text(json.dumps(layout_document), encoding="utf-8")
        if not run_layout("active change selection", 0):
            return 1
        archived = layout / "openspec/changes/archive/2025-01-01-sample-change/migration.yaml"
        archived.parent.mkdir(parents=True)
        archived.write_text(json.dumps(layout_document), encoding="utf-8")
        active_change.unlink()
        original_archived = archived.read_bytes()
        if not run_layout("archived selection", 0):
            return 1
        successor = layout / ACTIVE_INVENTORY
        successor.parent.mkdir(parents=True)
        successor.write_text(json.dumps(layout_document), encoding="utf-8")
        archived.write_text("not: [valid", encoding="utf-8")
        if not run_layout("active successor wins over archive", 0):
            return 1
        if archived.read_bytes() == original_archived:
            print("MIGRATION SELF-CHECK: FAIL: archived record changed", file=sys.stderr)
            return 1
        archived.write_bytes(original_archived)
        successor.unlink()
        sibling = layout / "openspec/changes/another-change/migration.yaml"
        sibling.parent.mkdir(parents=True)
        sibling.write_text(json.dumps(layout_document), encoding="utf-8")
        if not run_layout("ambiguous records", 1, "ambiguous migration inventory"):
            return 1
        if archived.read_bytes() != original_archived:
            print("MIGRATION SELF-CHECK: FAIL: archived record was rewritten", file=sys.stderr)
            return 1
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("discover", "check", "self-check"))
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--inventory", type=Path, default=None)
    args = parser.parse_args(argv)
    if args.command == "self-check":
        return self_check()
    root = args.root.resolve()
    try:
        if args.command == "discover":
            print(json.dumps(discover(root), ensure_ascii=False, indent=2))
            return 0
        path = args.inventory if args.inventory is not None else resolve_inventory(root)
        if not path.is_absolute():
            path = root / path
        errors = check(root, yaml.safe_load(path.read_text(encoding="utf-8")))
    except (OSError, ValueError, SyntaxError, yaml.YAMLError) as exc:
        print(f"MIGRATION: FAIL: {exc}", file=sys.stderr)
        return 1
    if errors:
        for error in errors:
            print(f"MIGRATION: FAIL: {error}", file=sys.stderr)
        return 1
    print("MIGRATION: PASS (source coverage only; pending replacements are not acceptance evidence)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
