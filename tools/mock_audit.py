#!/usr/bin/env python3
"""Full-tree audit for verification substitutes and unaccounted checks.

The audit parses executable code instead of searching lines for words:
Python modules and embedded Python scripts are parsed into their AST, shell
scripts and workflow ``run:`` steps are read as shell, heredoc programs are
parsed as their language, and every discovered check is matched against
``tests/cases/check-inventory.yaml``.  An executable format the audit does not
parse must carry a reviewed inventory row; an isolated check without a matched
inventory row is reported with its location and reason.
"""
from __future__ import annotations

import argparse
import ast
import copy
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Set, Tuple

import yaml

ROOT = Path(__file__).resolve().parents[1]
INVENTORY_RELATIVE = Path("tests/cases/check-inventory.yaml")
INVENTORY_SCHEMA = "gowave-check-inventory/v1"
EXCLUDED_PARTS = {
    ".git", ".venv", "artifacts", "__pycache__", "openspec", ".qwen", ".idea",
}
SHADOW_BINARIES = (
    "systemctl", "systemd-run", "iptables", "ip6tables", "ip", "curl", "ssh",
    "scp", "tcpdump", "podman", "ufw", "nginx", "certbot", "dig", "python3",
    "bash", "sh", "timeout", "setpriv", "ss", "ping",
)
EXECUTABLE_REVIEW_SUFFIXES = (".js", ".mjs", ".cjs", ".ts", ".rb", ".pl", ".php", ".lua", ".go", ".rs", ".html", ".htm")
CHECK_FUNCTION_PATTERN = re.compile(r"^(self_check|audit|check|check_.+|test_.+|case_.+)$")
CHECK_TOKEN_PATTERN = re.compile(
    r"\b(?:assert|require|raise|exit\s+[1-9]|grep\s+-q|test\s+[-!\"$]|problems\.append|facts\[|sys\.exit|report\s|verdict|PROBE_[A-Z_]+)\b|\[\["
)
VIOLATION_CATEGORIES = {"unit", "substitution"}
ALLOWED_CATEGORIES = {
    "journey", "static-audit", "self-check", "embedded-check", "ci-step",
    "implementation", "reviewed-unparsed", "unit", "substitution",
}
ALLOWED_DECISIONS = {"keep", "replace", "remove-duplicate", "remove-internal"}
ALLOWED_KINDS = {"function", "embedded", "ci-step", "file", "review"}
SAFE_CALLS = {
    "require", "print", "len", "str", "int", "bool", "list", "dict", "set",
    "tuple", "sorted", "any", "all", "isinstance", "getattr", "setattr",
    "hasattr", "range", "enumerate", "zip", "min", "max", "sum", "open",
    "Path", "json", "loads", "dumps", "append", "extend", "update", "get",
    "load", "read_text", "write_text", "exists", "is_file", "is_dir", "startswith",
    "endswith", "split", "join", "strip", "replace", "format", "copy",
}


@dataclass(frozen=True)
class Unit:
    id: str
    kind: str
    path: str
    location: str
    fingerprint: str
    line: int


@dataclass(frozen=True)
class Finding:
    path: str
    line: int
    reason: str
    location: Optional[str] = None


@dataclass
class ScanResult:
    units: List[Unit]
    findings: List[Finding]
    files_scanned: int


def _sha(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def _unit_id(kind: str, path: str, location: str) -> str:
    digest = hashlib.sha256(f"{kind}\0{path}\0{location}".encode("utf-8")).hexdigest()
    return "CHK-" + digest[:12]


def _unit(kind: str, path: str, location: str, fingerprint: str, line: int) -> Unit:
    return Unit(_unit_id(kind, path, location), kind, path, location, fingerprint, line)


def _function_fingerprint(node: ast.AST, qualified: str, source: str) -> str:
    segment = ast.get_source_segment(source, node) or ""
    material = qualified + "\n" + segment.replace("\r\n", "\n")
    return _sha(material)


def _skip_path(path: Path, root: Path) -> bool:
    try:
        relative = path.relative_to(root)
    except ValueError:
        return True
    return any(part in EXCLUDED_PARTS for part in relative.parts)


def _iter_files(root: Path) -> List[Path]:
    files: List[Path] = []
    for path in sorted(root.rglob("*")):
        if not path.is_file() or _skip_path(path, root):
            continue
        files.append(path)
    return files


def _parents(tree: ast.AST) -> Dict[ast.AST, ast.AST]:
    mapping: Dict[ast.AST, ast.AST] = {}
    for node in ast.walk(tree):
        for child in ast.iter_child_nodes(node):
            mapping[child] = node
    return mapping


def _qualname(node: ast.AST, parents: Dict[ast.AST, ast.AST]) -> str:
    parts: List[str] = []
    current = node
    while current is not None:
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            parts.append(current.name)
        current = parents.get(current)
    return ".".join(reversed(parts))


def _scope(node: ast.AST, parents: Dict[ast.AST, ast.AST]) -> str:
    current = parents.get(node)
    while current is not None:
        if isinstance(current, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return _qualname(current, parents)
        current = parents.get(current)
    return "module"


def _is_docstring(node: ast.Constant, parents: Dict[ast.AST, ast.AST]) -> bool:
    parent = parents.get(node)
    if not isinstance(parent, ast.Expr):
        return False
    container = parents.get(parent)
    return (
        isinstance(container, (ast.Module, ast.ClassDef, ast.FunctionDef, ast.AsyncFunctionDef))
        and bool(container.body)
        and container.body[0] is parent
    )


def _module_bindings(tree: ast.AST, path: str) -> Tuple[Set[str], Set[str], Set[str], Set[str]]:
    """Return project module aliases, project symbol names, local defs and same-module names."""
    project_modules: Set[str] = set()
    project_symbols: Set[str] = set()
    local_defs: Set[str] = set()
    imported_names: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if getattr(node, "parent", None) is None and node in getattr(tree, "body", []):
                local_defs.add(node.name)
        elif isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name.startswith(("tools.", "modules.", "tests.", "assets.")):
                    project_modules.add(alias.asname or alias.name.split(".")[0])
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            for alias in node.names:
                bound = alias.asname or alias.name
                imported_names.add(bound)
                if alias.name == "*":
                    continue
                if module.startswith(("tools.", "modules.", "tests.", "assets.")) or module.split(".")[0] in {
                    "tools", "modules", "tests", "assets",
                }:
                    project_modules.add(bound)
                    project_symbols.add(bound)
    return project_modules, project_symbols, local_defs, imported_names


def _literalish(node: ast.AST, env: Dict[str, bool]) -> bool:
    if isinstance(node, ast.Constant):
        return True
    if isinstance(node, (ast.List, ast.Tuple, ast.Set)):
        return all(_literalish(item, env) for item in node.elts)
    if isinstance(node, ast.Dict):
        return all(
            (key is None or _literalish(key, env)) and _literalish(value, env)
            for key, value in zip(node.keys, node.values)
        )
    if isinstance(node, ast.JoinedStr):
        return True
    if isinstance(node, ast.Name):
        return env.get(node.id, False)
    if isinstance(node, ast.UnaryOp):
        return _literalish(node.operand, env)
    if isinstance(node, ast.BinOp):
        return _literalish(node.left, env) and _literalish(node.right, env)
    if isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute):
        if node.func.attr in {"replace", "format", "strip", "rstrip", "lstrip", "lower", "upper", "encode"}:
            return _literalish(node.func.value, env)
    return False


def _literal_env(function: ast.AST, parents: Dict[ast.AST, ast.AST]) -> Dict[str, bool]:
    env: Dict[str, bool] = {}
    for node in ast.walk(function):
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if node.value is not None and _literalish(node.value, env):
                env[node.targets[0].id] = True
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name) and node.value is not None:
            if _literalish(node.value, env):
                env[node.target.id] = True
        elif isinstance(node, (ast.For, ast.AsyncFor)) and isinstance(node.target, ast.Name):
            if _literalish(node.iter, env):
                env[node.target.id] = True
    return env


def _structured_env(function: ast.AST, parents: Dict[ast.AST, ast.AST]) -> Dict[str, bool]:
    env: Dict[str, bool] = {}
    for node in ast.walk(function):
        value = None
        target = None
        if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            value, target = node.value, node.targets[0].id
        elif isinstance(node, ast.AnnAssign) and isinstance(node.target, ast.Name):
            value, target = node.value, node.target.id
        if value is not None and _is_structured(value, env):
            env[target] = True
    return env


def _is_structured(node: ast.AST, env: Dict[str, bool]) -> bool:
    if isinstance(node, (ast.Dict, ast.List, ast.Tuple, ast.Set)):
        return not any(isinstance(child, ast.Call) for child in ast.walk(node))
    if isinstance(node, ast.Name):
        return env.get(node.id, False)
    return False


def _simple_argument(node: ast.AST, env: Dict[str, bool]) -> bool:
    if isinstance(node, ast.Name) or _literalish(node, env):
        return True
    if isinstance(node, (ast.Dict, ast.List, ast.Tuple, ast.Set)):
        return not any(isinstance(child, ast.Call) for child in ast.walk(node))
    return False


def _callee_name(node: ast.Call, project_modules: Set[str]) -> Tuple[Optional[str], bool]:
    func = node.func
    if isinstance(func, ast.Name):
        return func.id, True
    if isinstance(func, ast.Attribute):
        root: ast.AST = func.value
        while isinstance(root, ast.Attribute):
            root = root.value
        is_project = isinstance(root, ast.Name) and root.id in project_modules
        return func.attr, is_project
    return None, False


def _python_tree_findings(
    tree: ast.AST, path: str, base_line: int, *,
    verification_file: bool, embedded: bool, source: str = "",
) -> Tuple[List[Finding], List[Unit], List[str]]:
    findings: List[Finding] = []
    units: List[Unit] = []
    parents = _parents(tree)
    project_modules, project_symbols, local_defs, imported_names = _module_bindings(tree, path)
    project_callables = project_symbols | local_defs

    def add_finding(node: ast.AST, reason: str, location: Optional[str] = None) -> None:
        line = getattr(node, "lineno", 1) + base_line - 1
        findings.append(Finding(path, line, reason, location))

    mock_modules = set(project_modules)
    patch_names: Set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                if alias.name == "unittest" or alias.name.startswith("unittest."):
                    add_finding(node, f"unit-test framework import {alias.name}")
                elif alias.name == "pytest" or alias.name.startswith("pytest."):
                    add_finding(node, f"unit-test framework import {alias.name}")
                elif alias.name == "mock" or alias.name.startswith("mock."):
                    add_finding(node, f"mock library import {alias.name}")
                elif alias.name == "unittest.mock":
                    mock_modules.add(alias.asname or "unittest")
        elif isinstance(node, ast.ImportFrom):
            module = node.module or ""
            if module == "unittest" or module.startswith("unittest."):
                if any(alias.name == "mock" for alias in node.names) or module.startswith("unittest.mock"):
                    add_finding(node, f"mock import from {module}")
                else:
                    add_finding(node, f"unit-test framework import from {module}")
            elif module == "pytest" or module.startswith("pytest."):
                add_finding(node, f"unit-test framework import from {module}")
            elif module == "mock" or module.startswith("mock."):
                add_finding(node, f"mock library import from {module}")
            if module.startswith("unittest.mock"):
                for alias in node.names:
                    if alias.name in {"patch", "patch.object", "monkeypatch"}:
                        patch_names.add(alias.asname or alias.name)
            if module in {"tools", "modules"} and any(alias.name == "mock" for alias in node.names):
                mock_modules.add("mock")
        elif isinstance(node, ast.Call):
            if isinstance(node.func, ast.Name) and node.func.id in patch_names:
                add_finding(node, f"mock patch call {node.func.id}()")
            elif isinstance(node.func, ast.Attribute) and node.func.attr in {"patch", "patch_object", "monkeypatch"}:
                root: ast.AST = node.func.value
                while isinstance(root, ast.Attribute):
                    root = root.value
                if isinstance(root, ast.Name) and root.id in mock_modules:
                    add_finding(node, f"mock patch call {node.func.attr}()")
        elif isinstance(node, ast.ClassDef):
            if node.name.startswith(("Fake", "_Fake")) or node.name.endswith("Mock"):
                add_finding(node, f"substitute class {node.name}")

    # Functions that construct a verdict/result without performing any measurement.
    measurement_keys = {"resolvedAddress", "statusCode", "rawOutput", "stats"}
    measurement_apis = {
        "socket", "ssl", "urllib", "http", "client", "subprocess", "connect",
        "urlopen", "sendto", "recvfrom", "ping", "getaddrinfo", "gethostbyname",
        "create_connection", "Popen", "run",
    }

    def has_verification_primitive(function: ast.AST) -> bool:
        for inner in ast.walk(function):
            if isinstance(inner, ast.Assert):
                return True
            if isinstance(inner, ast.Call):
                callee, _ = _callee_name(inner, project_modules)
                if callee == "require":
                    return True
                if isinstance(inner.func, ast.Attribute) and inner.func.attr in {"append", "extend"}:
                    if isinstance(inner.func.value, ast.Name) and any(
                        token in inner.func.value.id.lower() for token in ("problem", "error", "finding")
                    ):
                        return True
        return False

    def measurement_keys_written(function: ast.AST) -> Set[str]:
        written: Set[str] = set()
        for inner in ast.walk(function):
            if isinstance(inner, ast.Subscript) and isinstance(inner.ctx, ast.Store):
                if isinstance(inner.slice, ast.Constant) and inner.slice.value in measurement_keys:
                    written.add(str(inner.slice.value))
            elif isinstance(inner, ast.Dict):
                for key in inner.keys:
                    if isinstance(key, ast.Constant) and key.value in measurement_keys:
                        written.add(str(key.value))
            elif isinstance(inner, ast.Call):
                for keyword in inner.keywords:
                    if keyword.arg in measurement_keys:
                        written.add(str(keyword.arg))
        return written

    in_tools_tests = path.startswith(("tests/", "tools/"))
    pure_evaluators = re.compile(r"^(?:evaluate_|parse_|finished_|classify_|window_verdict$|_verdict$)")

    for node in ast.walk(tree):
        if not isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            continue
        qualified = _qualname(node, parents)
        is_test_function = (
            in_tools_tests
            and (CHECK_FUNCTION_PATTERN.match(node.name)
                 or ("synthetic" in node.name.lower() and has_verification_primitive(node)))
        )
        if not embedded and is_test_function:
            fingerprint = _function_fingerprint(node, qualified, source)
            units.append(_unit("function", path, qualified, fingerprint, node.lineno + base_line - 1))
        if not in_tools_tests:
            continue

        if "synthetic" in node.name.lower() and has_verification_primitive(node):
            add_finding(
                node,
                f"isolated synthetic check helper {qualified}(): uses prepared data for a direct internal call",
                qualified,
            )

        env = _literal_env(node, parents)
        measurement_people = False
        keys_seen: Set[str] = set()
        for inner in ast.walk(node):
            if isinstance(inner, ast.Call):
                callee, _ = _callee_name(inner, project_modules)
                if callee in measurement_apis:
                    measurement_people = True
        keys_seen = measurement_keys_written(node)
        if len(keys_seen) >= 2 and not measurement_people:
            add_finding(
                node,
                f"fabricated measurement result: {qualified}() sets {sorted(keys_seen)} "
                "without performing a real measurement",
                qualified,
            )

        is_verification_function = (
            embedded or CHECK_FUNCTION_PATTERN.match(node.name) or node.name.startswith("case_")
        )
        if not is_verification_function:
            continue
        for inner in ast.walk(node):
            if not isinstance(inner, ast.Call):
                continue
            callee, project_callee = _callee_name(inner, project_modules)
            if callee is None or callee in SAFE_CALLS:
                continue
            if node.name == "self_check" and callee in {"audit", "check"} and callee in local_defs:
                add_finding(
                    inner,
                    f"isolated in-process call: self_check() calls {callee}() directly; "
                    "run the CLI as a separate process with --root on real files",
                    qualified,
                )
                continue
            if not pure_evaluators.match(callee):
                continue
            if not (project_callee or callee in project_callables):
                continue
            positional = list(inner.args)
            keywords = [keyword.value for keyword in inner.keywords]
            if not positional and not keywords:
                continue
            arguments = positional + keywords
            literal_args = all(_literalish(arg, env) for arg in arguments)
            structured_env = _structured_env(node, parents)
            prepared_structure = any(_is_structured(arg, structured_env) for arg in arguments)
            simple_arguments = all(_simple_argument(arg, env) for arg in arguments)
            if not (literal_args or (prepared_structure and simple_arguments)):
                continue
            add_finding(
                inner,
                f"isolated call with prepared values: {callee}() receives only literal "
                "or locally constructed data inside a verification function",
                qualified,
            )

    if units:
        for index, finding in enumerate(findings):
            if finding.location is not None:
                continue
            nearest = min(units, key=lambda unit: abs(unit.line - finding.line))
            findings[index] = Finding(finding.path, finding.line, finding.reason, nearest.location)

    return findings, units, []


def _embedded_language(text: str) -> Optional[str]:
    stripped = text.lstrip()
    first = stripped.splitlines()[0] if stripped.splitlines() else ""
    if first.startswith("#!"):
        return "python" if "python" in first else "shell"
    if re.search(r"<<-?\s*['\"]?(?:PY|PYTHON)\b", text):
        return "shell"
    if first.startswith(("python3 ", "python ")):
        return "shell"
    if first.startswith(("bash ", "sh ", "set -", "export ", "source ", "cd ")):
        return "shell"
    if first.startswith(("import ", "from ")) and (
        "\ndef " in text or "\nclass " in text or "\nassert " in text
        or "\nsys.exit" in text or "\nreturn " in text
    ):
        return "python"
    return None


def _heredoc_blocks(text: str) -> List[Tuple[str, str, int, str]]:
    blocks: List[Tuple[str, str, int, str]] = []
    pattern = re.compile(r"<<-?\s*['\"]?([A-Za-z_][A-Za-z0-9_]*)['\"]?")
    lines = text.splitlines()
    index = 0
    while index < len(lines):
        match = pattern.search(lines[index])
        if not match:
            index += 1
            continue
        delimiter = match.group(1)
        start = index + 1
        body: List[str] = []
        cursor = start
        while cursor < len(lines) and lines[cursor].strip() != delimiter:
            body.append(lines[cursor])
            cursor += 1
        if cursor < len(lines):
            blocks.append((delimiter, "\n".join(body), start, lines[index]))
            index = cursor + 1
        else:
            index += 1
    return blocks


def _parse_embedded_python(text: str) -> Tuple[Optional[ast.AST], Optional[str]]:
    try:
        return ast.parse(text), None
    except SyntaxError as original:
        prepared = re.sub(r"%[rsd]", lambda match: {"%r": "'X'", "%s": "X", "%d": "0"}[match.group(0)], text)
        prepared = re.sub(r"\{[A-Za-z_][A-Za-z0-9_.]*(?:![rsa])?\}", "'X'", prepared)
        if "{{" in prepared:
            prepared = prepared.replace("{{", "{").replace("}}", "}")
        try:
            return ast.parse(prepared), None
        except SyntaxError:
            if "{" in text or "%" in text:
                return None, None
            return None, original.msg


def _shell_findings(
    text: str, path: str, base_line: int, location: Optional[str] = None, _depth: int = 0,
) -> Tuple[List[Finding], List[str]]:
    findings: List[Finding] = []
    unparsed: List[str] = []
    lines = text.splitlines()
    for number, line in enumerate(lines, 1):
        if line.lstrip().startswith("#"):
            continue
        match = re.match(r"^\s*(?:function\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*\(\s*\)\s*\{?", line)
        if match and match.group(1) in SHADOW_BINARIES:
            findings.append(Finding(
                path, number + base_line - 1,
                f"shell function shadows system command {match.group(1)}()",
                location,
            ))
        alias = re.match(r"^\s*alias\s+([A-Za-z0-9_-]+)=", line)
        if alias and alias.group(1) in SHADOW_BINARIES:
            findings.append(Finding(
                path, number + base_line - 1,
                f"shell alias shadows system command {alias.group(1)}",
                location,
            ))
        inline = re.search(r"\bpython3?\s+-c\s+(?:\"((?:[^\"\\]|\\.)*)\"|'((?:[^'\\]|\\.)*)')", line)
        if inline and _depth < 5:
            literal = inline.group(1) if inline.group(1) is not None else inline.group(2)
            try:
                code = ast.literal_eval('"' + literal.replace('"', '\\"') + '"') if inline.group(1) is not None else ast.literal_eval("'" + literal.replace("'", "\\'") + "'")
            except (SyntaxError, ValueError):
                code = literal
            tree, error = _parse_embedded_python(code)
            if tree is None:
                if error:
                    unparsed.append(f"{path}:{number + base_line - 1}: inline python3 -c does not parse: {error}")
            else:
                nested_findings, _, _ = _python_tree_findings(
                    tree, path, base_line, verification_file=True, embedded=True,
                )
                for finding in nested_findings:
                    findings.append(Finding(finding.path, number + base_line - 1, finding.reason, location))
    if _depth >= 5:
        return findings, unparsed
    for delimiter, block, offset, command_line in _heredoc_blocks(text):
        pythonish = bool(re.search(r"\bpython3?\b", command_line)) or bool(
            re.fullmatch(r"(?:.*_)?PY(?:THON)?", delimiter)
        )
        if pythonish:
            tree, error = _parse_embedded_python(block)
            if tree is None:
                if error:
                    unparsed.append(
                        f"{path}:{offset + base_line - 1}: embedded Python heredoc {delimiter} does not parse: {error}"
                    )
                continue
            nested_findings, _, _ = _python_tree_findings(
                tree, path, offset + base_line, verification_file=True, embedded=True,
            )
            for finding in nested_findings:
                findings.append(Finding(finding.path, finding.line, finding.reason, location))
        else:
            nested_findings, nested_unparsed = _shell_findings(
                block, path, base_line + offset, location, _depth + 1,
            )
            findings.extend(nested_findings)
            unparsed.extend(nested_unparsed)
    return findings, unparsed


def _string_assignment(node: ast.Constant, parents: Dict[ast.AST, ast.AST]) -> str:
    parent = parents.get(node)
    if isinstance(parent, (ast.Assign, ast.AnnAssign)):
        target = parent.targets[0] if isinstance(parent, ast.Assign) else parent.target
        if isinstance(target, ast.Name):
            return target.id
    return f"inline@{node.lineno}"


def _is_written_data(node: ast.Constant, parents: Dict[ast.AST, ast.AST]) -> bool:
    parent = parents.get(node)
    if not isinstance(parent, ast.Call):
        return False
    func = parent.func
    return isinstance(func, ast.Attribute) and func.attr in {
        "write_text", "write_bytes", "write", "writelines", "dump",
    }


def _embedded_units_and_findings(
    node: ast.Constant, path: str, parents: Dict[ast.AST, ast.AST],
) -> Tuple[List[Unit], List[Finding], List[str]]:
    text = node.value
    if not isinstance(text, str) or "\n" not in text or _is_docstring(node, parents) or _is_written_data(node, parents):
        return [], [], []
    language = _embedded_language(text)
    if language is None:
        return [], [], []
    scope = _scope(node, parents)
    label = _string_assignment(node, parents)
    location = f"{scope}:{label}"
    findings: List[Finding] = []
    unparsed: List[str] = []
    units: List[Unit] = []
    if CHECK_TOKEN_PATTERN.search(text) or text.lstrip().startswith("#!"):
        units.append(_unit("embedded", path, location, _sha(text.replace("\r\n", "\n")), node.lineno))
    if language == "python":
        prepared = text
        try:
            tree = ast.parse(prepared)
        except SyntaxError:
            prepared = re.sub(r"%[rsd]", lambda match: {"%r": "'X'", "%s": "X", "%d": "0"}[match.group(0)], text)
            prepared = re.sub(r"\{[A-Za-z_][A-Za-z0-9_.]*(?:![rsa])?\}", "'X'", prepared)
            if "{{" in prepared:
                prepared = prepared.replace("{{", "{").replace("}}", "}")
            try:
                tree = ast.parse(prepared)
            except SyntaxError as error:
                if "{" not in text and "%" not in text:
                    unparsed.append(f"{path}:{node.lineno}: embedded Python script does not parse: {error.msg}")
                return units, findings, unparsed
        nested_findings, _, _ = _python_tree_findings(
            tree, path, node.lineno, verification_file=True, embedded=True,
        )
        findings.extend(
            Finding(finding.path, finding.line, finding.reason, location)
            for finding in nested_findings
        )
    else:
        shell_findings, shell_unparsed = _shell_findings(text, path, node.lineno, location)
        findings.extend(shell_findings)
        unparsed.extend(shell_unparsed)
    return units, findings, unparsed


def _scan_python(path: Path, rel: str, text: str) -> Tuple[List[Unit], List[Finding], List[str]]:
    try:
        tree = ast.parse(text)
    except SyntaxError as error:
        return [], [], [f"{rel}:{error.lineno}: Python source does not parse: {error.msg}"]
    verification_file = rel.startswith(("tests/", "tools/"))
    findings, units, _ = _python_tree_findings(
        tree, rel, 1, verification_file=verification_file, embedded=False, source=text,
    )
    unparsed: List[str] = []
    parents = _parents(tree)
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            embedded_units, embedded_findings, embedded_unparsed = _embedded_units_and_findings(node, rel, parents)
            units.extend(embedded_units)
            findings.extend(embedded_findings)
            unparsed.extend(embedded_unparsed)
    return units, findings, unparsed


def _workflow_step_units(root: Path, path: Path, rel: str) -> Tuple[List[Unit], List[Finding], List[str]]:
    text = path.read_text(encoding="utf-8")
    try:
        document = yaml.safe_load(text)
    except yaml.YAMLError as error:
        return [], [], [f"{rel}: workflow YAML does not parse: {error}"]
    if not isinstance(document, dict):
        return [], [], [f"{rel}: workflow document is not a mapping"]
    units: List[Unit] = []
    findings: List[Finding] = []
    unparsed: List[str] = []

    def scan_steps(prefix: str, steps: Any) -> None:
        if not isinstance(steps, list):
            return
        for index, step in enumerate(steps):
            if not isinstance(step, dict):
                continue
            name = str(step.get("name") or step.get("id") or f"step-{index + 1}")
            location = f"{prefix}:{name}"
            script = step.get("run")
            if isinstance(script, str):
                fingerprint = _sha(str(step.get("name") or "") + "\n" + script.replace("\r\n", "\n"))
                units.append(_unit("ci-step", rel, location, fingerprint, 0))
                shell_findings, shell_unparsed = _shell_findings(script, rel, 0, location)
                findings.extend(shell_findings)
                unparsed.extend(shell_unparsed)
                for number, line in enumerate(script.splitlines(), 1):
                    stripped = line.strip()
                    if stripped.startswith("#"):
                        continue
                    if re.search(r"\b(?:pytest|unittest)\b", stripped):
                        findings.append(Finding(
                            rel, 0,
                            f"CI step {location!r} invokes a unit-test framework: {stripped[:100]}",
                            location,
                        ))
            elif isinstance(step.get("uses"), str) and "github-script" in step["uses"]:
                unparsed.append(f"{rel}: step {location!r} runs inline JavaScript through github-script")

    if "jobs" in document and isinstance(document["jobs"], dict):
        for job_name, job in document["jobs"].items():
            if isinstance(job, dict):
                scan_steps(f"jobs.{job_name}", job.get("steps"))
    runs = document.get("runs")
    if isinstance(runs, dict):
        scan_steps("runs", runs.get("steps"))
    return units, findings, unparsed


def _shell_file_findings(rel: str, text: str) -> Tuple[List[Finding], List[str]]:
    return _shell_findings(text, rel, 1)


def _review_required(root: Path) -> List[Path]:
    files: List[Path] = []
    for path in _iter_files(root):
        relative = path.relative_to(root).as_posix()
        if path.name.startswith(("Containerfile", "Dockerfile")):
            files.append(path)
            continue
        if path.suffix.lower() in EXECUTABLE_REVIEW_SUFFIXES:
            files.append(path)
            continue
        if path.suffix == "" and relative not in {".gitignore", ".qwenignore", ".shellcheckrc"}:
            try:
                first = path.read_bytes().splitlines()[0]
            except (OSError, IndexError):
                continue
            if first.startswith(b"#!"):
                files.append(path)
    return files


def scan(root: Path) -> ScanResult:
    root = root.resolve()
    units: List[Unit] = []
    findings: List[Finding] = []
    unparsed: List[str] = []
    files = _iter_files(root)
    for path in files:
        rel = path.relative_to(root).as_posix()
        suffix = path.suffix.lower()
        if suffix == ".py":
            text = path.read_text(encoding="utf-8")
            found_units, found_findings, found_unparsed = _scan_python(path, rel, text)
            units.extend(found_units)
            findings.extend(found_findings)
            unparsed.extend(found_unparsed)
        elif suffix == ".sh":
            text = path.read_text(encoding="utf-8")
            found_findings, found_unparsed = _shell_file_findings(rel, text)
            location = "file" if rel.startswith("tests/") else None
            findings.extend(
                Finding(finding.path, finding.line, finding.reason, location)
                for finding in found_findings
            )
            unparsed.extend(found_unparsed)
        elif (rel.startswith(".github/workflows/") or rel.startswith(".github/actions/")) and suffix in {".yml", ".yaml"}:
            found_units, found_findings, found_unparsed = _workflow_step_units(root, path, rel)
            units.extend(found_units)
            findings.extend(found_findings)
            unparsed.extend(found_unparsed)
    for path in _review_required(root):
        rel = path.relative_to(root).as_posix()
        units.append(_unit("review", rel, "file", _sha(path.read_bytes().hex()), 0))
    for path in files:
        rel = path.relative_to(root).as_posix()
        if rel.startswith("tests/") and path.suffix in {".py", ".sh"} and not rel.startswith("tests/cases/"):
            has_unit = any(unit.path == rel for unit in units if unit.kind != "review")
            if not has_unit:
                units.append(_unit("file", rel, "file", _sha(path.read_bytes().hex()), 0))
    for message in unparsed:
        findings.append(Finding(message.split(":", 1)[0], 0, message))
    findings.sort(key=lambda item: (item.path, item.line, item.reason))
    units.sort(key=lambda item: (item.path, item.location))
    return ScanResult(units=units, findings=findings, files_scanned=len(files))


def _inventory_path(root: Path) -> Path:
    return root.resolve() / INVENTORY_RELATIVE


def _validate_entry(entry: Any) -> List[str]:
    errors: List[str] = []
    if not isinstance(entry, dict):
        return ["inventory entry is not a mapping"]
    for field in ("id", "path", "location", "kind", "fingerprint", "category", "behavior", "decision", "rationale"):
        if not isinstance(entry.get(field), str) or not entry[field].strip():
            errors.append(f"inventory entry {entry.get('id')!r}: missing {field}")
    if isinstance(entry.get("fingerprint"), str) and not re.fullmatch(r"[0-9a-f]{64}", entry["fingerprint"]):
        errors.append(f"inventory entry {entry.get('id')!r}: invalid fingerprint")
    if entry.get("kind") not in ALLOWED_KINDS:
        errors.append(f"inventory entry {entry.get('id')!r}: unknown kind {entry.get('kind')!r}")
    if entry.get("category") not in ALLOWED_CATEGORIES:
        errors.append(f"inventory entry {entry.get('id')!r}: unknown category {entry.get('category')!r}")
    if entry.get("decision") not in ALLOWED_DECISIONS:
        errors.append(f"inventory entry {entry.get('id')!r}: unknown decision {entry.get('decision')!r}")
    if "results" in entry and (
        not isinstance(entry["results"], list)
        or any(not isinstance(item, str) for item in entry["results"])
    ):
        errors.append(f"inventory entry {entry.get('id')!r}: results must be a list of strings")
    for field in ("requirement", "scenario"):
        if field in entry and not isinstance(entry[field], str):
            errors.append(f"inventory entry {entry.get('id')!r}: {field} must be a string")
    return errors


def audit_report(root: Path) -> Tuple[List[str], int, int]:
    root = root.resolve()
    result = scan(root)
    problems: List[str] = []
    inventory_file = _inventory_path(root)
    if not inventory_file.is_file():
        problems.append(f"{INVENTORY_RELATIVE}: inventory file is missing")
        for finding in result.findings:
            problems.append(f"{finding.path}:{finding.line}: {finding.reason}")
        for unit in result.units:
            problems.append(f"{unit.path}: {unit.location}: check is not accounted in {INVENTORY_RELATIVE}")
        return problems, len(result.units), 0
    try:
        document = yaml.safe_load(inventory_file.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as error:
        return [f"{INVENTORY_RELATIVE}: cannot parse inventory: {error}"], len(result.units), 0
    if not isinstance(document, dict) or document.get("schema") != INVENTORY_SCHEMA:
        return [f"{INVENTORY_RELATIVE}: schema must be {INVENTORY_SCHEMA!r}"], len(result.units), 0
    entries = document.get("entries")
    if not isinstance(entries, list):
        return [f"{INVENTORY_RELATIVE}: entries must be a list"], len(result.units), 0
    by_key: Dict[Tuple[str, str], List[dict]] = {}
    ids: Dict[str, dict] = {}
    for entry in entries:
        problems.extend(f"{INVENTORY_RELATIVE}: {message}" for message in _validate_entry(entry))
        if not isinstance(entry, dict):
            continue
        entry_id = entry.get("id")
        if isinstance(entry_id, str):
            if entry_id in ids:
                problems.append(f"{INVENTORY_RELATIVE}: duplicate inventory id {entry_id}")
            ids[entry_id] = entry
        key = (str(entry.get("path")), str(entry.get("location")))
        by_key.setdefault(key, []).append(entry)

    units_by_key = {(unit.path, unit.location): unit for unit in result.units}
    for unit in result.units:
        rows = by_key.get((unit.path, unit.location), [])
        if not rows:
            problems.append(
                f"{unit.path}:{unit.line}: check {unit.location!r} ({unit.kind}) is missing from {INVENTORY_RELATIVE}"
            )
            continue
        if len(rows) > 1:
            problems.append(
                f"{unit.path}:{unit.location}:{unit.line}: duplicate inventory entries for one check "
                f"({', '.join(str(row.get('id')) for row in rows)})"
            )
            continue
        row = rows[0]
        if row.get("fingerprint") != unit.fingerprint:
            problems.append(
                f"{unit.path}:{unit.location}:{unit.line}: stale inventory fingerprint "
                f"for {row.get('id')!r}; review the check and update the entry"
            )
        if row.get("kind") != unit.kind:
            problems.append(
                f"{unit.path}:{unit.location}:{unit.line}: inventory kind {row.get('kind')!r} "
                f"does not match discovered {unit.kind!r}"
            )
    for key, rows in by_key.items():
        if key not in units_by_key:
            for row in rows:
                problems.append(
                    f"{INVENTORY_RELATIVE}: stale entry {row.get('id')!r} for {key[0]}:{key[1]} "
                    "(check no longer exists)"
                )

    baseline_rows = document.get("baseline_violations") or []
    if not isinstance(baseline_rows, list):
        problems.append(f"{INVENTORY_RELATIVE}: baseline_violations must be a list")
        baseline_rows = []
    baseline: Dict[Tuple[str, str], dict] = {}
    for row in baseline_rows:
        if not isinstance(row, dict) or not isinstance(row.get("id"), str) or not isinstance(row.get("fingerprint"), str):
            problems.append(f"{INVENTORY_RELATIVE}: malformed baseline violation row")
            continue
        if row.get("id") not in ids:
            problems.append(f"{INVENTORY_RELATIVE}: baseline violation references unknown id {row.get('id')!r}")
            continue
        entry = ids[row["id"]]
        if entry.get("fingerprint") != row["fingerprint"]:
            problems.append(f"{INVENTORY_RELATIVE}: baseline violation {row['id']!r} changed fingerprint")
        if entry.get("category") not in VIOLATION_CATEGORIES:
            problems.append(
                f"{INVENTORY_RELATIVE}: baseline violation {row['id']!r} must have category unit or substitution"
            )
        if not isinstance(row.get("reason"), str) or not row["reason"].strip():
            problems.append(f"{INVENTORY_RELATIVE}: baseline violation {row['id']!r} has no reason")
        baseline[(row["id"], row["fingerprint"])] = row

    violation_entries = [
        row for row in entries
        if isinstance(row, dict) and row.get("category") in VIOLATION_CATEGORIES
    ]
    for row in violation_entries:
        if (row.get("id"), row.get("fingerprint")) not in baseline:
            problems.append(
                f"{INVENTORY_RELATIVE}: entry {row.get('id')!r} is a violation but is not in the "
                "unchanged baseline_violations list; new unit checks and substitutes are prohibited"
            )

    # Map findings back to discovered units so baseline rows can cover only a real finding.
    findings_by_location: Dict[Tuple[str, str], List[Finding]] = {}
    for finding in result.findings:
        matched: Optional[Unit] = None
        if finding.location is not None:
            candidates = [
                unit for unit in result.units
                if unit.path == finding.path and unit.location == finding.location
            ]
            matched = candidates[0] if len(candidates) == 1 else None
        else:
            candidates = [
                unit for unit in result.units
                if unit.path == finding.path and unit.kind == "file"
            ]
            matched = candidates[0] if len(candidates) == 1 else None
        if matched is None:
            problems.append(f"{finding.path}:{finding.line}: {finding.reason}")
            continue
        key = (matched.path, matched.location)
        findings_by_location.setdefault(key, []).append(finding)
        rows = by_key.get(key, [])
        if len(rows) == 1:
            entry = rows[0]
            if entry.get("category") in VIOLATION_CATEGORIES:
                if (entry.get("id"), entry.get("fingerprint")) not in baseline:
                    problems.append(
                        f"{finding.path}:{finding.line}: {finding.reason} "
                        f"(check {entry.get('id')!r} has no unchanged baseline record)"
                    )
            else:
                problems.append(
                    f"{finding.path}:{finding.line}: {finding.reason} "
                    f"(check {entry.get('id')!r} is classed {entry.get('category')!r})"
                )

    for row in violation_entries:
        key = (row.get("path"), row.get("location"))
        if key not in findings_by_location:
            problems.append(
                f"{INVENTORY_RELATIVE}: violation entry {row.get('id')!r} no longer has a detected "
                "violation; replace it or remove the baseline record"
            )
    return sorted(set(problems)), len(result.units), len(baseline)


def audit(root: Path) -> List[str]:
    problems, _, _ = audit_report(root)
    return problems


def _write_sample_inventory(root: Path, entries: Optional[List[dict]] = None,
                            baseline: Optional[List[dict]] = None) -> None:
    path = _inventory_path(root)
    path.parent.mkdir(parents=True, exist_ok=True)
    document: Dict[str, Any] = {
        "schema": INVENTORY_SCHEMA,
        "base": "self-check",
        "entries": entries or [],
        "baseline_violations": baseline or [],
    }
    path.write_text(yaml.safe_dump(document, sort_keys=False, allow_unicode=True), encoding="utf-8")


def _sample_entries_for(root: Path, path: str) -> List[dict]:
    result = scan(root)
    entries: List[dict] = []
    for unit in result.units:
        if unit.path == path:
            entries.append({
                "id": unit.id, "path": unit.path, "location": unit.location, "kind": unit.kind,
                "fingerprint": unit.fingerprint, "category": "journey",
                "behavior": "self-check sample", "decision": "keep", "rationale": "self-check sample",
            })
    if not entries:
        raise RuntimeError(f"self-check sample unit {path} was not discovered")
    return entries


def _run_cli(root: Path) -> subprocess.CompletedProcess:
    env = dict(**__import__("os").environ)
    env["PYTHONDONTWRITEBYTECODE"] = "1"
    return subprocess.run(
        [sys.executable, "-B", str(Path(__file__).resolve()), "--root", str(root)],
        capture_output=True, text=True, env=env, timeout=120,
    )


def self_check() -> int:
    """Run the auditor as a separate process against temporary real trees."""
    scenarios: List[tuple[str, Path, int, str]] = []
    with tempfile.TemporaryDirectory(prefix="gowave-mock-audit-") as directory:
        base = Path(directory)

        def fresh(name: str) -> Path:
            root = base / name
            root.mkdir()
            (root / "tools").mkdir()
            return root

        clean = fresh("clean")
        (clean / "tools" / "clean.py").write_text(
            "import subprocess\n"
            "def case_clean():\n"
            "    return subprocess.run(['true'], check=True).returncode\n",
            encoding="utf-8",
        )
        _write_sample_inventory(clean, _sample_entries_for(clean, "tools/clean.py"))
        scenarios.append(("clean", clean, 0, ""))

        comments = fresh("comments")
        (comments / "tools" / "documented.py").write_text(
            '"""Documentation mentions unittest.mock and Fake classes without using them."""\n'
            "# mock.patch in a comment is documentation, not executable code\n"
            "from pathlib import Path\n"
            "VALUE = 'unittest.mock is forbidden in executable code'\n"
            "def case_documented():\n"
            "    assert VALUE\n"
            "def audit(root):\n"
            "    return Path(root, 'VALUE.txt').read_text() if Path(root, 'VALUE.txt').exists() else None\n",
            encoding="utf-8",
        )
        _write_sample_inventory(comments, _sample_entries_for(comments, "tools/documented.py"))
        scenarios.append(("comments and documentation", comments, 0, ""))

        historical = fresh("historical")
        (historical / "tools" / "old_check.py").write_text(
            "from unittest import mock\n"
            "def check_old():\n"
            "    with mock.patch('os.geteuid'):\n"
            "        return True\n",
            encoding="utf-8",
        )
        old_entries = _sample_entries_for(historical, "tools/old_check.py")
        old_entry = old_entries[0]
        old_entry.update({
            "category": "unit", "decision": "replace",
            "behavior": "historical isolated check", "rationale": "recorded baseline violation",
        })
        _write_sample_inventory(
            historical, old_entries,
            [{"id": old_entry["id"], "fingerprint": old_entry["fingerprint"],
              "reason": "historical unit check awaiting replacement"}],
        )
        scenarios.append(("unchanged historical baseline", historical, 0, ""))

        isolated = fresh("isolated")
        (isolated / "tools" / "isolated.py").write_text(
            "def parse_value(value):\n"
            "    return value.get('status') == 'finished'\n"
            "def check_isolated():\n"
            "    prepared = {'status': 'finished'}\n"
            "    assert parse_value(prepared)\n",
            encoding="utf-8",
        )
        _write_sample_inventory(isolated, _sample_entries_for(isolated, "tools/isolated.py"))
        scenarios.append(("isolated call without substitutes", isolated, 1,
                          "isolated call with prepared values"))

        hidden = fresh("hidden")
        (hidden / "tools" / "hidden.py").write_text(
            'DRIVER = r\'\'\'#!/usr/bin/env python3\n'
            "from unittest import mock\n"
            "def check_hidden():\n"
            "    with mock.patch('os.geteuid'):\n"
            "        pass\n"
            "\'\'\'\n"
            "def case_hidden():\n"
            "    return DRIVER\n",
            encoding="utf-8",
        )
        _write_sample_inventory(hidden, _sample_entries_for(hidden, "tools/hidden.py"))
        scenarios.append(("hidden embedded code", hidden, 1, "mock"))

        workflow = fresh("workflow")
        workflows = workflow / ".github" / "workflows"
        workflows.mkdir(parents=True)
        (workflows / "lint.yml").write_text(
            "jobs:\n"
            "  lint:\n"
            "    steps:\n"
            "      - name: hidden shell\n"
            "        run: |\n"
            "          systemctl() { :; }\n"
            "          python3 - <<'PY'\n"
            "          import unittest.mock\n"
            "          PY\n",
            encoding="utf-8",
        )
        _write_sample_inventory(workflow, _sample_entries_for(workflow, ".github/workflows/lint.yml"))
        scenarios.append(("hidden workflow code", workflow, 1, "shadows system command"))

        unknown = fresh("unknown")
        (unknown / "tools" / "browser.mjs").write_text("import {spawn} from 'node:child_process';\n",
                                                      encoding="utf-8")
        _write_sample_inventory(unknown, [])
        scenarios.append(("unknown format requires review", unknown, 1, "missing from"))

        incomplete = fresh("incomplete")
        (incomplete / "tools" / "forgotten.py").write_text(
            "def case_forgotten():\n    return True\n", encoding="utf-8")
        _write_sample_inventory(incomplete, [])
        scenarios.append(("incomplete inventory", incomplete, 1, "missing from"))

        for name, root, expected, needle in scenarios:
            result = _run_cli(root)
            output = result.stdout + result.stderr
            if result.returncode != expected or (needle and needle not in output):
                print(
                    f"MOCK-AUDIT SELF-CHECK: FAIL: {name}: exit={result.returncode} "
                    f"(expected {expected}); output={output[-1200:]!r}",
                    file=sys.stderr,
                )
                return 1
            print(f"{name}: expected={expected}, observed={result.returncode}")
    print("MOCK-AUDIT SELF-CHECK: PASS", flush=True)
    return 0


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--self-check", action="store_true")
    args = parser.parse_args(argv)
    if args.self_check:
        return self_check()
    problems, units, baseline = audit_report(args.root)
    if problems:
        for problem in problems:
            print(problem, file=sys.stderr)
        print(f"MOCK-AUDIT: FAIL ({len(problems)} findings)", file=sys.stderr)
        return 1
    print(f"MOCK-AUDIT: PASS ({units} checks, {baseline} baseline)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
