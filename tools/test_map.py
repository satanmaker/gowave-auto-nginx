#!/usr/bin/env python3
"""A generated map of every unit-test module and class in `tests/`.

An agent asked to change behaviour spends its first minutes grepping `tests/`
for the class that pins the sentence it is about, and reading docstrings one
file at a time. This page answers that question once: module, class, the line it
starts at, how many test methods it defines, and the first line of its docstring
— which is the sentence the class was written to prove.

The registry is the authority, not this file. `tests/run_ci.py` assigns every
`unittest` class to exactly one suite and refuses an unassigned or stale entry,
so the map is rendered from that declaration rather than from a second list that
could name a class the runner does not execute. `tests/test_test_map.py`
compares the page byte for byte with the render, so a new class reddens the
suite until the page is regenerated.
"""
from __future__ import annotations

import argparse
import ast
import re
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
TESTS_DIR = REPO_ROOT / "tests"
RUNNER = TESTS_DIR / "run_ci.py"
PAGE = REPO_ROOT / "docs" / "TEST_MAP.md"

NO_MODULE_DOC = "— (no module docstring)"
NO_CLASS_DOC = "— (no docstring)"
DOC_WIDTH = 160
CLASS_ID = re.compile(r"^(?P<module>[A-Za-z_][A-Za-z0-9_]*)\.(?P<name>[A-Za-z_][A-Za-z0-9_]*)$")


class MapError(Exception):
    """The registry or the tree cannot be rendered, and the message says which."""


def registry(path: Path = RUNNER) -> Dict[str, List[str]]:
    """Suite -> class ids, in the order `tests/run_ci.py` declares them.

    The file is parsed rather than imported: importing the runner would execute
    nothing but would still couple the map to the runner's module-level state,
    while the literal is what the runner itself acts on.
    """
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    suites: Optional[ast.Dict] = None
    for node in tree.body:
        if isinstance(node, ast.Assign) and len(node.targets) == 1 \
                and isinstance(node.targets[0], ast.Name) and node.targets[0].id == "SUITES":
            suites = node.value if isinstance(node.value, ast.Dict) else None
    if suites is None:
        raise MapError(f"{path.name}: no SUITES dict literal to read")
    table: Dict[str, List[str]] = {}
    for key, value in zip(suites.keys, suites.values):
        if not (isinstance(key, ast.Constant) and isinstance(key.value, str)):
            raise MapError(f"{path.name}: a suite name is not a literal string")
        if not isinstance(value, ast.Tuple):
            raise MapError(f"{path.name}: suite {key.value!r} is not a tuple of class ids")
        ids: List[str] = []
        for element in value.elts:
            if not (isinstance(element, ast.Constant) and isinstance(element.value, str)):
                raise MapError(f"{path.name}: suite {key.value!r} holds a non-literal entry")
            ids.append(element.value)
        table[key.value] = ids
    if not table:
        raise MapError(f"{path.name}: SUITES is empty, so this page would prove nothing")
    seen: Dict[str, str] = {}
    for suite, ids in table.items():
        for case_id in ids:
            if case_id in seen:
                raise MapError(f"{path.name}: {case_id} is assigned to {seen[case_id]} and {suite}")
            seen[case_id] = suite
    return table


def first_line(text: Optional[str]) -> Optional[str]:
    """The first non-empty line of a docstring, flattened to one markdown cell."""
    if not text:
        return None
    for line in text.splitlines():
        line = " ".join(line.split())
        if line:
            return line
    return None


def cell(text: str) -> str:
    """A value that cannot break the table it sits in, cut at a word boundary."""
    text = text.replace("|", "\\|").replace("\n", " ")
    if len(text) <= DOC_WIDTH:
        return text
    cut = text[:DOC_WIDTH - 1]
    if " " in cut:
        cut = cut.rsplit(" ", 1)[0]
    return cut.rstrip() + "…"


def describe_module(path: Path) -> Tuple[Optional[str], List[Dict[str, Any]]]:
    """One module's docstring and the classes it defines, in source order.

    A class that carries no docstring borrows the first documented test method's
    sentence and is marked with an arrow, because a row saying only "no
    docstring" sends the reader back to the file this page exists to save them
    from. The arrow is the difference between the class's own claim and its first
    method's.
    """
    tree = ast.parse(Path(path).read_text(encoding="utf-8"))
    classes: List[Dict[str, Any]] = []
    for node in tree.body:
        if not isinstance(node, ast.ClassDef):
            continue
        methods = [
            child for child in node.body
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef))
            and child.name.startswith("test_")
        ]
        doc = first_line(ast.get_docstring(node))
        hint = None
        if doc is None:
            for child in methods:
                sentence = first_line(ast.get_docstring(child))
                if sentence:
                    hint = f"→ `{child.name}`: {sentence}"
                    break
        classes.append({
            "name": node.name,
            "line": node.lineno,
            "methods": len(methods),
            "names": [child.name for child in methods],
            "doc": doc,
            "hint": hint,
        })
    return first_line(ast.get_docstring(tree)), classes


def inventory(table: Optional[Dict[str, List[str]]] = None) -> List[Dict[str, Any]]:
    """Suite -> module -> the registered classes, each with what the map states."""
    table = table if table is not None else registry()
    suites: List[Dict[str, Any]] = []
    for suite, ids in table.items():
        modules: Dict[str, List[str]] = {}
        for case_id in ids:
            match = CLASS_ID.match(case_id)
            if match is None:
                raise MapError(f"{suite}: {case_id!r} is not `module.Class`")
            modules.setdefault(match.group("module"), []).append(match.group("name"))
        described: List[Dict[str, Any]] = []
        for module in sorted(modules):
            path = TESTS_DIR / f"{module}.py"
            if not path.is_file():
                raise MapError(f"{suite}: {module} has no file under tests/")
            doc, classes = describe_module(path)
            by_name = {entry["name"]: entry for entry in classes}
            rows = []
            for name in modules[module]:
                entry = by_name.get(name)
                if entry is None:
                    raise MapError(f"{suite}: {module}.{name} is registered but the file does not define it")
                rows.append({"name": name, "line": entry["line"],
                             "methods": entry["methods"], "doc": entry["doc"],
                             "hint": entry.get("hint"), "names": entry.get("names") or []})
            described.append({
                "module": module,
                "file": f"tests/{module}.py",
                "doc": doc,
                "classes": rows,
            })
        suites.append({"suite": suite, "modules": described})
    return suites


def render(suites: Optional[Iterable[Dict[str, Any]]] = None) -> str:
    """The page, byte for byte."""
    suites = list(suites if suites is not None else inventory())
    module_total = sum(len(suite["modules"]) for suite in suites)
    class_total = sum(len(module["classes"]) for suite in suites for module in suite["modules"])
    method_total = sum(
        cls["methods"] for suite in suites for module in suite["modules"] for cls in module["classes"]
    )
    lines: List[str] = [
        "# Test map",
        "",
        "<!-- Generated by `python3 -m tools.test_map generate`. Do not edit this file. -->",
        "",
        "Every `unittest` class under `tests/` belongs to exactly one suite of",
        "`tests/run_ci.py`. Find the behaviour or the error path you are changing in",
        "the \"What it proves\" column, then open the file and line the row names;",
        "there is no need to grep `tests/` to learn what a class covers.",
        "",
        "- The registry, not this page, decides which classes exist: an unassigned or",
        "  stale entry fails `python3 tests/run_ci.py --check-completeness`, and a page",
        "  that drifts from the render fails `python3 -m tools.test_map check`.",
        "- \"Test methods\" counts direct `test_*` definitions. A subclass that inherits",
        "  them does not repeat them, so the column is not the suite's test count.",
        "- \"What it proves\" is the first line of the class docstring, never a summary",
        "  written here. A class with no docstring borrows its first documented test",
        "  method and is marked with `→`; one with neither lists its method names,",
        "  which is a measurement rather than a description.",
        "",
        "| Suite | Modules | Classes | Test methods |",
        "| --- | ---: | ---: | ---: |",
    ]
    for suite in suites:
        modules = len(suite["modules"])
        classes = sum(len(module["classes"]) for module in suite["modules"])
        methods = sum(cls["methods"] for module in suite["modules"] for cls in module["classes"])
        lines.append(f"| `{suite['suite']}` | {modules} | {classes} | {methods} |")
    lines.append(f"| **total** | **{module_total}** | **{class_total}** | **{method_total}** |")
    for suite in suites:
        lines.extend(["", f"## {suite['suite']}", ""])
        for module in suite["modules"]:
            doc = cell(module["doc"]) if module["doc"] else NO_MODULE_DOC
            lines.append(f"### `{module['file']}` — {doc}")
            lines.extend([
                "",
                "| Class | Test methods | Line | What it proves |",
                "| --- | ---: | ---: | --- |",
            ])
            for cls in module["classes"]:
                if cls["doc"]:
                    doc = cell(cls["doc"])
                elif cls.get("hint"):
                    doc = cell(cls["hint"])
                elif cls.get("names"):
                    shown = ", ".join(f"`{name}`" for name in cls["names"][:3])
                    more = ", …" if len(cls["names"]) > 3 else ""
                    doc = cell(f"{NO_CLASS_DOC[:-1]}; methods: {shown}{more})")
                else:
                    doc = NO_CLASS_DOC
                lines.append(f"| `{cls['name']}` | {cls['methods']} | {cls['line']} | {doc} |")
            lines.append("")
    return "\n".join(lines).rstrip("\n") + "\n"


def check(path: Path = PAGE) -> List[str]:
    """Every way the page and the registry disagree, as messages."""
    if not Path(path).is_file():
        return [f"{path}: the page is missing; run `python3 -m tools.test_map generate`"]
    rendered = render()
    current = Path(path).read_text(encoding="utf-8")
    if rendered == current:
        return []
    stale = [line.split("|")[1].strip() for line in current.splitlines()
             if line.startswith("| `Test") and line not in rendered]
    fresh = [line.split("|")[1].strip() for line in rendered.splitlines()
             if line.startswith("| `Test") and line not in current]
    detail = []
    if fresh:
        detail.append(f"not on the page: {', '.join(sorted(set(fresh))[:6])}")
    if stale:
        detail.append(f"on the page and not in the registry: {', '.join(sorted(set(stale))[:6])}")
    return [f"{path}: the page is not what the registry renders"
            + (f" ({'; '.join(detail)})" if detail else " (counts or prose differ)")]


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("command", choices=("generate", "check"))
    args = parser.parse_args(argv)
    try:
        if args.command == "generate":
            PAGE.parent.mkdir(parents=True, exist_ok=True)
            PAGE.write_text(render(), encoding="utf-8")
            print(f"Wrote {PAGE.relative_to(REPO_ROOT)}")
            return 0
        problems = check()
    except MapError as error:
        print(f"TEST_MAP: FAIL — {error}", file=sys.stderr)
        return 1
    if problems:
        for problem in problems:
            print(f"ERROR: {problem}", file=sys.stderr)
        return 1
    print("TEST_MAP: PASS")
    return 0


if __name__ == "__main__":
    sys.exit(main())
