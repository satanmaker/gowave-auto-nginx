#!/usr/bin/env python3
"""Check tracked Bash/Python syntax without importing application modules."""
from __future__ import annotations

import argparse
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]


def self_check() -> int:
    with tempfile.TemporaryDirectory(prefix="gowave-source-syntax-") as directory:
        root = Path(directory)
        subprocess.run(["git", "init", "-q", str(root)],
                       check=True, capture_output=True, timeout=30)
        script = root / "install.sh"
        python = root / "check.py"
        script.write_text("#!/usr/bin/env bash\nset -Eeuo pipefail\ntrue\n")
        python.write_text("value = 1\n")
        subprocess.run(["git", "-C", str(root), "add", "."],
                       check=True, capture_output=True, timeout=30)
        for name, shell, py, expected in (
                ("valid", "set -Eeuo pipefail\ntrue\n", "value = 1\n", 0),
                ("missing errtrace", "set -euo pipefail\ntrue\n", "value = 1\n", 1),
                ("commented strict mode", "# set -Eeuo pipefail\ntrue\n", "value = 1\n", 1),
                ("invalid bash", "set -Eeuo pipefail\nif\n", "value = 1\n", 1),
                ("invalid python", "set -Eeuo pipefail\ntrue\n", "value =\n", 1),
                ("RETURN cleanup", "set -Eeuo pipefail\ntrap 'true' RETURN\n", "value = 1\n", 1)):
            script.write_text("#!/usr/bin/env bash\n" + shell)
            python.write_text(py)
            result = subprocess.run(
                [sys.executable, "-m", "tools.source_syntax", "--root", str(root)],
                cwd=ROOT, capture_output=True, text=True, timeout=30)
            if result.returncode != expected or "Traceback" in result.stderr:
                print(f"SYNTAX SELF-CHECK: FAIL: {name}", file=sys.stderr)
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
    root = args.root.resolve()
    try:
        result = subprocess.run(["git", "-C", str(root), "ls-files", "-z"],
                                capture_output=True, check=True, timeout=30)
        paths = [root / name.decode("utf-8") for name in result.stdout.split(b"\0") if name]
        count = 0
        for path in paths:
            if path.suffix == ".py":
                compile(path.read_bytes(), str(path), "exec")
                count += 1
            elif path.suffix == ".sh":
                relative = path.relative_to(root)
                if len(relative.parts) == 1 or relative.parts[0] in {"modules", "assets"}:
                    text = path.read_text(encoding="utf-8")
                    statements = [line.strip() for line in text.splitlines()
                                  if line.strip() and not line.lstrip().startswith("#")]
                    if not statements or statements[0] != "set -Eeuo pipefail":
                        raise ValueError(f"{relative}: must open with set -Eeuo pipefail")
                    if "set -euo pipefail" in text:
                        raise ValueError(f"{relative}: strict mode lacks errtrace")
                    if re.search(r"trap\s+'[^']*'\s+RETURN", text):
                        raise ValueError(f"{relative}: RETURN trap cannot protect failure cleanup")
                checked = subprocess.run(["bash", "-n", str(path)],
                                         capture_output=True, text=True, timeout=30)
                if checked.returncode:
                    raise ValueError(f"{path.relative_to(root)}: {checked.stderr.strip()}")
                count += 1
    except (OSError, ValueError, SyntaxError, subprocess.SubprocessError) as exc:
        print(f"SYNTAX: FAIL: {exc}", file=sys.stderr)
        return 1
    print(f"SYNTAX: PASS ({count} tracked Bash/Python files)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
