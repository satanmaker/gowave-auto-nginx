#!/usr/bin/env python3
"""Сводка прогона или дерева матриц. Код выхода отражает чтение, не допуск."""

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import sys


PODMAN = {"gowave-podman-e2e-result/v1", "gowave-podman-e2e-result/v2"}
SUMMARY = "gowave-podman-e2e-summary/v1"
ACCEPTANCE = "acceptance-result/v1"


def read_run(directory):
    try:
        text = (directory / "result.json").read_text(encoding="utf-8")
        schemas = PODMAN | {ACCEPTANCE}
    except (FileNotFoundError, PermissionError):
        text = (directory / "summary.json").read_text(encoding="utf-8")
        schemas = {SUMMARY}
    report = json.loads(text)
    if not isinstance(report, dict) or report.get("schema") not in schemas:
        raise ValueError("неизвестная схема отчёта")
    return report


def describe(report):
    schema = report["schema"]
    fields = [f"run_id={report['run_id']}", f"schema={schema}"]
    if schema == ACCEPTANCE:
        rows, key = report["steps"], "step_id"
        # В единой приёмке *_tree — идентификаторы деревьев Git, не clean/dirty.
        for name in ("profile", "environment", "distribution", "status", "source_commit",
                     "source_tree", "harness_commit", "harness_tree"):
            fields.append(f"{name}={report[name]}")
    else:
        rows, key = report["cases"], "id"
        fields.extend((f"topology={report['topology']}", f"overall={report['overall']}"))
        if report.get("distribution"):
            fields.append(f"distribution={report['distribution']}")
        if schema == SUMMARY:
            fields.append("commit=unavailable (summary-only) tree=unavailable")
        else:
            repo = report["environment"]["repository"]
            fields.append(f"commit={repo['commit']} tree={repo['tree']}")
    if not isinstance(rows, list):
        raise ValueError("ожидался список результатов")
    # summary.json содержит только строки не-PASS, но счётчики всего прогона.
    counts = report["counts"] if schema == SUMMARY else Counter(row["status"] for row in rows)
    failures = sorted({row[key] for row in rows if row["status"] != "PASS"})
    fields.append("counts=" + ",".join(f"{s}:{n}" for s, n in sorted(counts.items())))
    fields.append("non-PASS=" + (",".join(failures) or "-"))
    return " ".join(fields)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("directory", metavar="DIR", type=Path)
    root = parser.parse_args().directory
    found = failed = False

    def error(exc):
        nonlocal failed
        failed = True
        print(exc, file=sys.stderr)

    for path, children, files in os.walk(root, onerror=error):
        if not {"result.json", "summary.json"}.intersection(files):
            children.sort()
            continue
        children.clear()  # Внутри прогона есть и другие result.json, например evidence/RED-03.
        found = True
        try:
            print(f"{path}: {describe(read_run(Path(path)))}")
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            error(f"{path}: {exc}")
    if not found:
        error(f"{root}: не найдены result.json или summary.json")
    return int(failed)


if __name__ == "__main__":
    sys.exit(main())
