#!/usr/bin/env python3
"""Standalone audit for semantic substitutes left in active code.

The migration replaces modelled system commands with real processes.  A grep
for the word "mock" is not enough: the audit looks at Python imports and call
sites (``unittest.mock``, ``MagicMock``, ``monkeypatch``), at shell functions
or files that shadow the system binaries the product drives, and at shell
scripts embedded in Python string literals.  The frozen ``openspec/changes``
history and generated artifacts are excluded.
"""
from __future__ import annotations

import argparse
import ast
import tempfile
from pathlib import Path
from typing import List, Tuple

ROOT = Path(__file__).resolve().parents[1]
EXCLUDED_PARTS = {
    ".git", ".venv", "artifacts", "__pycache__", "openspec", ".qwen", ".idea",
}
PYTHON_ROOTS = ("tools", "modules", "assets", "tests", ".github")
SHELL_ROOTS = ("modules", "assets", "tests/systemd", "tests/fixtures")
PYTHON_MARKERS = (
    "unittest.mock",
    "MagicMock",
    "mock.patch",
    "monkeypatch",
    "FakePodman",
)
SHELL_SHADOW_FUNCTIONS = (
    "systemctl()",
    "iptables()",
    "ip6tables()",
    "curl()",
    "ssh()",
    "tcpdump()",
    "systemd-run()",
)


def _relative(path: Path, root: Path) -> str:
    return path.relative_to(root).as_posix()


def _iter_files(root: Path, suffixes: Tuple[str, ...]) -> List[Path]:
    files: List[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or path.suffix not in suffixes:
            continue
        if path.resolve() == (ROOT / "tools" / "mock_audit.py").resolve():
            continue
        if any(part in EXCLUDED_PARTS for part in path.relative_to(root).parts):
            continue
        files.append(path)
    return files


def _python_findings(path: Path) -> List[Tuple[int, str]]:
    text = path.read_text(encoding="utf-8")
    findings: List[Tuple[int, str]] = []
    try:
        tree = ast.parse(text)
    except SyntaxError:
        tree = None
    if tree is not None:
        mock_modules = {"mock"}
        patch_names = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name == "unittest.mock":
                        mock_modules.add(alias.asname or "unittest")
                    elif alias.name == "mock":
                        mock_modules.add(alias.asname or "mock")
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if module.startswith("unittest.mock"):
                    for alias in node.names:
                        if alias.name in {"patch", "patch_object", "monkeypatch"}:
                            patch_names.add(alias.asname or alias.name)
                elif module == "unittest":
                    for alias in node.names:
                        if alias.name == "mock":
                            mock_modules.add(alias.asname or "mock")
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    if alias.name.startswith("unittest.mock"):
                        findings.append((node.lineno, f"import {alias.name}"))
            elif isinstance(node, ast.ImportFrom):
                module = node.module or ""
                if module.startswith("unittest.mock"):
                    findings.append((node.lineno, f"from {module} import ..."))
                elif module == "unittest" and any(alias.name == "mock" for alias in node.names):
                    findings.append((node.lineno, "from unittest import mock"))
            elif isinstance(node, ast.Call):
                if isinstance(node.func, ast.Name):
                    if node.func.id in patch_names:
                        findings.append((node.lineno, f"call {node.func.id}(...)"))
                elif isinstance(node.func, ast.Attribute):
                    attr = node.func.attr
                    root = node.func.value
                    while isinstance(root, ast.Attribute):
                        root = root.value
                    if attr in {"patch", "patch_object", "monkeypatch"} \
                            and isinstance(root, ast.Name) and root.id in mock_modules:
                        findings.append((node.lineno, f"call {attr}(...)"))
            elif isinstance(node, ast.ClassDef):
                if node.name.startswith(("Fake", "_Fake")) or node.name.endswith("Mock"):
                    findings.append((node.lineno, f"class {node.name}"))
            elif isinstance(node, ast.Constant) and isinstance(node.value, str):
                for line in node.value.splitlines():
                    stripped = line.strip()
                    for marker in SHELL_SHADOW_FUNCTIONS:
                        if stripped.startswith(marker) or f" {marker}" in stripped:
                            findings.append((node.lineno, f"embedded shell shadows {marker}"))
                            break
    for number, line in enumerate(text.splitlines(), 1):
        for marker in PYTHON_MARKERS:
            if marker in line:
                findings.append((number, f"marker {marker}"))
    return findings


def _shell_findings(path: Path) -> List[Tuple[int, str]]:
    findings: List[Tuple[int, str]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        stripped = line.strip()
        for marker in SHELL_SHADOW_FUNCTIONS:
            if stripped.startswith(marker) or f" {marker}" in stripped:
                findings.append((number, f"shadows {marker}"))
    return findings


def audit(root: Path) -> List[str]:
    problems: List[str] = []
    for directory in PYTHON_ROOTS:
        base = root / directory
        if not base.exists():
            continue
        for path in _iter_files(base, (".py",)):
            for line, detail in _python_findings(path):
                problems.append(f"{_relative(path, root)}:{line}: {detail}")
    for directory in SHELL_ROOTS:
        base = root / directory
        if not base.exists():
            continue
        for path in _iter_files(base, (".sh",)):
            for line, detail in _shell_findings(path):
                problems.append(f"{_relative(path, root)}:{line}: {detail}")
    return sorted(set(problems))


def self_check() -> int:
    with tempfile.TemporaryDirectory(prefix="gowave-mock-audit-") as directory:
        root = Path(directory)
        clean = root / "tools"
        clean.mkdir()
        (clean / "clean.py").write_text(
            "import subprocess\nsubprocess.run(['true'], check=True)\n", encoding="utf-8")
        (clean / "patchy.py").write_text(
            "class Widget:\n    def patch(self):\n        return 1\nWidget().patch()\n",
            encoding="utf-8")
        if audit(root):
            print("MOCK-AUDIT SELF-CHECK: FAIL: clean file reported", flush=True)
            return 1
        (clean / "patchy.py").unlink()
        (clean / "dirty.py").write_text(
            "from unittest import mock\nwith mock.patch('os.geteuid'):\n    pass\n", encoding="utf-8")
        dirty = audit(root)
        if not any("dirty.py" in item and "unittest import mock" in item for item in dirty):
            print(f"MOCK-AUDIT SELF-CHECK: FAIL: dirty file not reported: {dirty}", flush=True)
            return 1
        (clean / "embedded.py").write_text(
            'SCRIPT = "#!/bin/sh\\nsystemctl() { :; }\\n"\n', encoding="utf-8")
        embedded = audit(root)
        if not any("embedded.py" in item and "embedded shell shadows systemctl()" in item
                   for item in embedded):
            print(f"MOCK-AUDIT SELF-CHECK: FAIL: embedded shell shadow not reported: {embedded}", flush=True)
            return 1
        (clean / "embedded.py").unlink()
        shell = root / "modules"
        shell.mkdir()
        (shell / "shadow.sh").write_text("systemctl() { :; }\n", encoding="utf-8")
        if not any("shadow.sh" in item for item in audit(root)):
            print("MOCK-AUDIT SELF-CHECK: FAIL: shell shadow not reported", flush=True)
            return 1
        print("MOCK-AUDIT SELF-CHECK: PASS", flush=True)
        return 0


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--self-check", action="store_true")
    args = parser.parse_args()
    if args.self_check:
        return self_check()
    problems = audit(args.root)
    if problems:
        for problem in problems:
            print(problem, file=__import__("sys").stderr)
        print(f"MOCK-AUDIT: FAIL ({len(problems)} findings)", file=__import__("sys").stderr)
        return 1
    print("MOCK-AUDIT: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
