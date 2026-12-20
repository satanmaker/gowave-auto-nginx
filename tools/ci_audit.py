#!/usr/bin/env python3
"""Audit CI source contracts without importing tests or executing CI commands.

This is a deliberately conservative source audit, not a shell interpreter or a
proof of runtime network containment. Direct remote tools/live-controller calls
in workflow/composite steps are forbidden. The acceptance harness may implement
SSH within its disposable topology; this command neither runs nor certifies it.
Third-party actions and programs called by steps are not transitively inspected.
"""
from __future__ import annotations

import argparse
import re
import subprocess
import sys
import tempfile
from pathlib import Path
from typing import Any

import yaml


REMOTE = re.compile(r"(?<![\w-])(?:ssh|scp|sftp|rsync|ansible(?:-playbook)?|paramiko|sshpass)(?![\w-])", re.I)
CONTEXT = re.compile(r"\b(?:secrets|vars)\s*(?:\.|\[)", re.I)
LIVE = re.compile(r"run_live_vps|live_vps_config\.env")
OPENSPEC = re.compile(r"@fission-ai/openspec(?:@[^\s'\";|&]+)?")
PIN = re.compile(r"@fission-ai/openspec@\d+\.\d+\.\d+\Z")
APT_YAML = re.compile(r"\bapt-get\s+install\b[^\n;&|]*\bpython3-yaml\b")
SUDO_PYTHON = re.compile(r"\bsudo\s+(?:/usr/bin/)?python3\b")
DISTRIBUTIONS = {"debian-12", "debian-13", "ubuntu-24.04", "ubuntu-26.04"}


def yaml_paths(directory: Path, recursive: bool = False) -> list[Path]:
    glob = directory.rglob if recursive else directory.glob
    return sorted(set(glob("*.yml")) | set(glob("*.yaml")))


def triggers(document: dict) -> dict:
    # PyYAML's YAML 1.1 resolver reads the GitHub key `on` as True.
    value = document.get("on", document.get(True))
    if isinstance(value, str):
        return {value: None}
    if isinstance(value, list) and all(isinstance(item, str) for item in value):
        return dict.fromkeys(value)
    return value if isinstance(value, dict) else {}


def script(step: dict) -> str:
    """Join shell continuations, retaining order for dependency checks."""
    return re.sub(r"\\\r?\n", " ", str(step.get("run", "")))


class Audit:
    def __init__(self, root: Path):
        self.root = root.resolve()
        self.errors: list[str] = []
        self.documents: dict[Path, dict] = {}
        self.inspected: set[Path] = set()
        self.workflow_count = 0

    def label(self, path: Path) -> str:
        return str(path.relative_to(self.root)) if path.is_relative_to(self.root) else str(path)

    def fail(self, path: Path, message: str) -> None:
        self.errors.append(f"{self.label(path)}: {message}")

    def load(self, path: Path) -> dict:
        path = path.resolve()
        if path in self.documents:
            return self.documents[path]
        if not path.is_relative_to(self.root):
            self.fail(path, "local CI source escapes --root")
            return {}
        try:
            text = path.read_text(encoding="utf-8")
            document = yaml.safe_load(text)
        except (OSError, UnicodeError, yaml.YAMLError) as exc:
            self.fail(path, f"cannot read YAML: {exc}")
            return {}
        if not isinstance(document, dict):
            self.fail(path, "YAML document must be a mapping")
            return {}
        self.documents[path] = document
        if CONTEXT.search(text):
            self.fail(path, "forbidden secrets/vars context (including bracket access)")
        self.inspect_metadata(path, document)
        return document

    def inspect_metadata(self, path: Path, value: Any) -> None:
        if isinstance(value, dict):
            for key, child in value.items():
                if key == "environment":
                    self.fail(path, "GitHub Environment is forbidden in ordinary CI")
                if key == "secrets":
                    self.fail(path, "secret forwarding/inheritance is forbidden")
                if key == "permissions":
                    safe = child in ({}, "read-all") or (
                        isinstance(child, dict)
                        and all(level in ("read", "none") for level in child.values())
                    )
                    if not safe:
                        self.fail(path, "permissions must be read-only (no write grants)")
                self.inspect_metadata(path, child)
        elif isinstance(value, list):
            for child in value:
                self.inspect_metadata(path, child)

    def steps(self, path: Path, values: Any, stack: tuple[Path, ...] = ()) -> list[dict]:
        """Resolve local composite steps in execution order; refuse missing/cyclic sources."""
        if not isinstance(values, list):
            self.fail(path, "steps must be a list")
            return []
        resolved = []
        for step in values:
            if not isinstance(step, dict):
                self.fail(path, "step must be a mapping")
                continue
            if "environment" in step:
                self.fail(path, "GitHub Environment is forbidden for credential-free CI")
            if path not in self.inspected:
                command = script(step)
                active = "\n".join(line for line in command.splitlines() if not line.lstrip().startswith("#"))
                remote = REMOTE.search(active)
                if remote:
                    self.fail(path, f"direct remote command forbidden outside isolated harness: {remote[0]}")
                if LIVE.search(active):
                    self.fail(path, "direct live VPS controller/config access forbidden outside isolated harness")
                for package in OPENSPEC.findall(active):
                    if not PIN.fullmatch(package):
                        self.fail(path, f"OpenSpec must use an exact version: {package}")
                uses = str(step.get("uses", ""))
                if re.search(r"(?:ssh|scp|sftp|rsync|ansible)[-_]?action", uses, re.I):
                    self.fail(path, f"remote command action forbidden: {uses}")
            uses = str(step.get("uses", ""))
            if uses.startswith("./"):
                directory = (self.root / uses).resolve()
                candidates = [directory / "action.yml", directory / "action.yaml"]
                existing = [candidate for candidate in candidates if candidate.is_file()]
                if len(existing) != 1:
                    self.fail(path, f"local action must have exactly one action.yml/action.yaml: {uses}")
                    continue
                action_path = existing[0].resolve()
                if action_path in stack:
                    self.fail(path, f"cyclic local action: {uses}")
                    continue
                action = self.load(action_path)
                runs = action.get("runs", {})
                if not isinstance(runs, dict) or runs.get("using") != "composite":
                    self.fail(action_path, "local CI action must be an auditable composite")
                    continue
                children = self.steps(action_path, runs.get("steps"), (*stack, action_path))
                # A composite invocation may itself be conditional or allowed to
                # fail; its dependency installation then cannot establish a
                # mandatory prerequisite for later caller steps.
                for child in children:
                    child = dict(child)
                    if step.get("if"):
                        child["if"] = step["if"]
                    if step.get("continue-on-error"):
                        child["continue-on-error"] = True
                    resolved.append(child)
            else:
                resolved.append(step)
        # Do not mark workflows here: each job still needs its own command audit.
        if path.name in ("action.yml", "action.yaml"):
            self.inspected.add(path)
        return resolved

    def workflow(self, path: Path) -> None:
        document = self.load(path)
        events = triggers(document)
        if not events or set(events) - {"push", "pull_request", "workflow_dispatch"}:
            self.fail(path, "only push, pull_request and workflow_dispatch triggers are allowed")
        if "push" in events:
            push = events["push"]
            if path.stem != "podman-acceptance" or not isinstance(push, dict) or push.get("branches") != ["develop"]:
                self.fail(path, "only podman-acceptance may trigger on push, restricted to develop")
        if "pull_request" in events:
            pull = events["pull_request"]
            branches = ["main"] if path.stem == "main-release-guard" else ["develop"]
            if not isinstance(pull, dict) or pull.get("branches") != branches:
                self.fail(path, f"pull_request must target {branches}")
            if isinstance(pull, dict) and any(key in pull for key in ("paths", "paths-ignore", "branches-ignore")):
                self.fail(path, "PR path/branch exclusions can suppress required checks")
            concurrency = document.get("concurrency", {})
            if not isinstance(concurrency, dict):
                concurrency = {}
            group = str(concurrency.get("group", ""))
            if "github.workflow" not in group or not any(token in group for token in ("github.event.pull_request.number", "github.ref")):
                self.fail(path, "PR concurrency group must identify workflow and PR/ref, not the commit/run alone")
            cancel = concurrency.get("cancel-in-progress")
            if cancel is not True and str(cancel).strip() != "${{ github.event_name == 'pull_request' }}":
                self.fail(path, "PR concurrency must cancel stale runs")
        if document.get("permissions") != {"contents": "read"}:
            self.fail(path, "workflow must declare permissions: {contents: read}")
        jobs = document.get("jobs")
        if not isinstance(jobs, dict) or not jobs:
            self.fail(path, "workflow must declare nonempty jobs")
            return
        for job_id, job in jobs.items():
            if not isinstance(job, dict):
                self.fail(path, f"job {job_id}: must be a mapping")
                continue
            if "environment" in job:
                self.fail(path, f"job {job_id}: GitHub Environment is forbidden for credential-free CI")
            timeout = job.get("timeout-minutes")
            if type(timeout) is not int or not 0 < timeout <= 360:
                self.fail(path, f"job {job_id}: timeout-minutes must be an integer in 1..360")
            if "uses" in job:
                # Reusable workflows need their own runner bounds and dependency
                # analysis; silently accepting them would skip these contracts.
                self.fail(path, f"job {job_id}: reusable workflow jobs are not supported by this audit")
                continue
            steps = self.steps(path, job.get("steps"))
            apt_ready = False
            for step in steps:
                command = script(step)
                active = "\n".join(line for line in command.splitlines() if not line.lstrip().startswith("#"))
                apt = APT_YAML.search(active)
                sudo = SUDO_PYTHON.search(active)
                if sudo and not apt_ready and not (apt and apt.start() < sudo.start()):
                    self.fail(path, f"job {job_id}: install python3-yaml with apt-get before sudo python3")
                # A conditional / allowed-to-fail installation is no prerequisite.
                if apt and not step.get("if") and not step.get("continue-on-error"):
                    apt_ready = True
        self.topology(path, jobs)

    def topology(self, path: Path, jobs: dict) -> None:
        """Keep independent real testbeds/matrices, not the retiring unit suites."""
        if path.stem == "systemd-acceptance":
            for job_id, command in (("multi-node-podman", "tests/podman_testbed.sh multi-node"), ("qemu-cold-boot", "tests/systemd/boot.sh")):
                job = jobs.get(job_id, {})
                text = "\n".join(script(step) for step in job.get("steps", []) if isinstance(step, dict))
                if command not in text:
                    self.fail(path, f"job {job_id}: must retain independent testbed command {command}")
            qemu = jobs.get("qemu-cold-boot", {})
            entries = qemu.get("strategy", {}).get("matrix", {}).get("include", [])
            expected = {"docker.io/library/ubuntu:24.04", "docker.io/library/ubuntu:26.04", "docker.io/library/debian:12", "docker.io/library/debian:13"}
            if {entry.get("distro") for entry in entries if isinstance(entry, dict)} != expected or len(entries) != 4:
                self.fail(path, "QEMU matrix must retain all four supported distributions")
        if path.stem == "podman-acceptance":
            matrices = [job for job in jobs.values() if isinstance(job, dict) and "strategy" in job]
            if len(matrices) != 3:
                self.fail(path, "Podman acceptance must retain three single-wave topology matrices")
            topologies = set()
            for job in matrices:
                values = job.get("strategy", {}).get("matrix", {}).get("distribution", [])
                if not isinstance(values, list) or len(values) != 4 or set(values) != DISTRIBUTIONS:
                    self.fail(path, "Podman topology matrix must cover each of the four distributions exactly once")
                for step in job.get("steps", []):
                    if isinstance(step, dict):
                        topology = step.get("with", {}).get("topology")
                        if topology:
                            topologies.add(topology)
            if topologies != {"aio", "multi-node", "panel-only"}:
                self.fail(path, "Podman matrices must retain aio, multi-node and panel-only topologies")

    def run(self) -> list[str]:
        workflows = yaml_paths(self.root / ".github/workflows")
        self.workflow_count = len(workflows)
        if not workflows:
            self.fail(self.root / ".github/workflows", "no workflows found")
        for path in workflows:
            self.workflow(path)
        # Audit even unused composites, recursively, so dormant unsafe steps
        # cannot become active merely by adding one uses: reference later.
        for path in yaml_paths(self.root / ".github/actions", recursive=True):
            document = self.load(path)
            runs = document.get("runs", {})
            if isinstance(runs, dict) and runs.get("using") == "composite":
                self.steps(path.resolve(), runs.get("steps"), (path.resolve(),))
        return self.errors


def self_check() -> None:
    """Exercise the actual CLI on real unsafe files, never run their commands."""
    workflow = {
        "on": {"pull_request": {"branches": ["develop"]}},
        "permissions": {"contents": "read"},
        "concurrency": {"group": "${{ github.workflow }}-${{ github.ref }}", "cancel-in-progress": True},
        "jobs": {"probe": {"runs-on": "ubuntu-24.04", "timeout-minutes": 5, "steps": [{"run": "true"}]}},
    }
    with tempfile.TemporaryDirectory(prefix="gowave-ci-audit-") as temporary:
        root = Path(temporary)
        directory = root / ".github/workflows"
        directory.mkdir(parents=True)
        probe = directory / "probe.yaml"

        def invoke(expected: tuple[str, ...], success: bool = False) -> None:
            result = subprocess.run([sys.executable, str(Path(__file__).resolve()), "--root", str(root)], capture_output=True, text=True, timeout=30, check=False)
            if (result.returncode == 0) != success or any(text not in result.stdout + result.stderr for text in expected):
                raise RuntimeError(f"self-check failed: expected {expected}, exit={result.returncode}\n{result.stdout}{result.stderr}")

        probe.write_text(yaml.safe_dump(workflow), encoding="utf-8")
        invoke(("PASS",), success=True)
        print("SELF-CHECK: safe .yaml baseline PASS")
        workflow["jobs"]["probe"]["environment"] = "production"
        probe.write_text(yaml.safe_dump(workflow), encoding="utf-8")
        invoke(("job probe: GitHub Environment",))
        print("SELF-CHECK: workflow job with GitHub Environment rejected")
        del workflow["jobs"]["probe"]["environment"]
        workflow["jobs"]["probe"]["steps"] = [{"run": "echo ${{ secrets.TARGET }}\nssh root@192.0.2.1 true"}]
        del workflow["jobs"]["probe"]["timeout-minutes"]
        probe.write_text(yaml.safe_dump(workflow), encoding="utf-8")
        invoke(("probe.yaml", "secrets/vars", "direct remote command", "job probe: timeout-minutes"))
        print("SELF-CHECK: unsafe .yaml workflow (secret, remote command, missing job timeout) rejected")
        workflow["jobs"]["probe"]["timeout-minutes"] = 5
        workflow["jobs"]["probe"]["steps"] = [{"uses": "./.github/actions/nested/outer"}]
        probe.write_text(yaml.safe_dump(workflow), encoding="utf-8")
        for name, steps in (
            ("outer", [{"uses": "./.github/actions/nested/inner"}]),
            ("inner", [{"shell": "bash", "run": "echo ${{ secrets.TARGET }}\nssh root@192.0.2.1 true"}]),
        ):
            action = root / ".github/actions/nested" / name / "action.yaml"
            action.parent.mkdir(parents=True)
            action.write_text(yaml.safe_dump({"name": name, "runs": {"using": "composite", "steps": steps}}), encoding="utf-8")
        invoke(("nested/inner/action.yaml", "secrets/vars", "direct remote command"))
        print("SELF-CHECK: unsafe recursively referenced composite (secret and remote command) rejected")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).resolve().parent.parent, help="repository source root (default: script's repository)")
    parser.add_argument("--self-check", action="store_true", help="also run bounded child CLI probes against temporary YAML files")
    args = parser.parse_args()
    audit = Audit(args.root)
    errors = audit.run()
    for error in errors:
        print(f"CI AUDIT: FAIL: {error}", file=sys.stderr)
    if errors:
        return 1
    print(f"CI AUDIT: PASS ({audit.workflow_count} workflows, {len(audit.documents) - audit.workflow_count} local YAML sources); source contracts only, not runtime network containment")
    if args.self_check:
        try:
            self_check()
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            print(f"CI AUDIT SELF-CHECK: FAIL: {exc}", file=sys.stderr)
            return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
