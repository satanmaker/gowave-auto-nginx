#!/usr/bin/env python3
"""Audit the runtime allow-list against real Git entries and checkout files."""
from __future__ import annotations

import argparse
from pathlib import Path
import subprocess
import sys
import tempfile

from tools.prepare_release import ReleaseRefused, RUNTIME_ROOT_FILES, runtime_path

ROOT = Path(__file__).resolve().parents[1]


def audit(root: Path) -> int:
    selection = root / "packaging/runtime-files.txt"
    raw = selection.read_bytes()
    if b"\r" in raw:
        raise ValueError("runtime selection must use LF line endings")
    paths = [line for line in raw.decode("utf-8").splitlines()
             if line and not line.startswith("#")]
    if len(paths) != len(set(paths)):
        raise ValueError("duplicate runtime path")
    for path in paths:
        runtime_path(path)
        target = root / path
        if not target.is_file() or any(parent.is_symlink() for parent in (target, *target.parents)):
            raise ValueError(f"runtime file is missing or not regular: {path}")
    result = subprocess.run(
        ["git", "-C", str(root), "ls-files", "--stage", "-z", "--", "modules", "assets"],
        capture_output=True, check=True, timeout=30)
    expected = set(RUNTIME_ROOT_FILES)
    for entry in result.stdout.split(b"\0"):
        if not entry:
            continue
        metadata, raw_path = entry.split(b"\t", 1)
        mode, _object, stage = metadata.decode().split()
        path = raw_path.decode("utf-8")
        if mode not in {"100644", "100755"} or stage != "0":
            raise ValueError(f"runtime entry is not a regular resolved Git blob: {path}")
        expected.add(path)
    missing, extra = expected - set(paths), set(paths) - expected
    if missing or extra:
        raise ValueError(f"runtime selection differs: missing={sorted(missing)}, extra={sorted(extra)}")
    return len(paths)


def self_check() -> int:
    with tempfile.TemporaryDirectory(prefix="gowave-runtime-inventory-") as directory:
        root = Path(directory)
        (root / "packaging").mkdir()
        (root / "modules").mkdir()
        for path in RUNTIME_ROOT_FILES:
            (root / path).write_text("runtime\n", encoding="utf-8")
        module = root / "modules/new.py"
        module.write_text("print('runtime')\n", encoding="utf-8")
        selection = root / "packaging/runtime-files.txt"
        selection.write_text("\n".join(sorted(RUNTIME_ROOT_FILES)) + "\n", encoding="utf-8")
        for command in (["git", "init", "-q", str(root)],
                        ["git", "-C", str(root), "add", "."]):
            subprocess.run(command, check=True, capture_output=True, timeout=30)
        complete = "\n".join(sorted(RUNTIME_ROOT_FILES | {"modules/new.py"})) + "\n"
        for name, expected in (("missing module", 1), ("complete selection", 0),
                               ("duplicate path", 1), ("forbidden path", 1),
                               ("symlink payload", 1), ("missing payload", 1)):
            if name == "complete selection":
                selection.write_text(selection.read_text() + "modules/new.py\n")
            elif name == "duplicate path":
                selection.write_text(selection.read_text() + "modules/new.py\n")
            elif name == "forbidden path":
                selection.write_text("../LICENSE\n")
            elif name == "symlink payload":
                selection.write_text(complete)
                module.unlink()
                module.symlink_to("../LICENSE")
            elif name == "missing payload":
                module.unlink()
            result = subprocess.run(
                [sys.executable, "-m", "tools.runtime_inventory", "--root", str(root)],
                cwd=ROOT, capture_output=True, text=True, timeout=30)
            if result.returncode != expected or "Traceback" in result.stderr:
                print(f"RUNTIME SELF-CHECK: FAIL: {name}", file=sys.stderr)
                return 1
            print(f"{name}: expected={expected}, observed={result.returncode}")
    return 0


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=ROOT)
    parser.add_argument("--self-check", action="store_true")
    args = parser.parse_args(argv)
    if args.self_check:
        return self_check()
    try:
        count = audit(args.root.resolve())
    except (OSError, ValueError, ReleaseRefused, subprocess.SubprocessError) as exc:
        print(f"RUNTIME: FAIL: {exc}", file=sys.stderr)
        return 1
    print(f"RUNTIME: PASS ({count} allow-listed files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
