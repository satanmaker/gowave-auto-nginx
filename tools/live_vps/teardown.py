"""Teardown policy execution and provider snapshot restoration.
Supports PRESERVE (retain VPS for triage) and RESTORE_SNAPSHOT (pin-verified hook).
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .config import LiveVPSConfig
from .ssh import SSHClient
from .preflight import collect_remote_baseline, check_disposable_gate


def validate_restore_hook(hook_path_str: str, expected_sha256: str) -> Tuple[bool, Optional[str]]:
    """Validate snapshot restore hook properties: absolute, non-symlink, executable,
    not group/world writable, and matching expected SHA-256.
    """
    if not hook_path_str:
        return False, "Restore hook path is empty"

    p = Path(hook_path_str)
    if not p.is_absolute():
        return False, f"Restore hook path must be absolute: {hook_path_str}"
    if p.is_symlink():
        return False, f"Restore hook must not be a symlink: {hook_path_str}"
    if not p.is_file():
        return False, f"Restore hook file does not exist: {hook_path_str}"

    st = p.stat()
    # Check executable by owner
    if not (st.st_mode & 0o100):
        return False, f"Restore hook is not executable by owner: {hook_path_str}"
    # Check non-group/world-writable
    if st.st_mode & 0o022:
        return False, f"Restore hook must not be group- or world-writable (mode {oct(st.st_mode)}): {hook_path_str}"

    # Verify SHA-256
    file_bytes = p.read_bytes()
    actual_sha = hashlib.sha256(file_bytes).hexdigest().lower()
    if actual_sha != expected_sha256.lower():
        return False, f"Restore hook SHA-256 mismatch: expected {expected_sha256}, got {actual_sha}"

    return True, None


BASELINE_COMPARISON_KEYS = (
    "os_kernel",
    "running_services",
    "tcp_listeners_raw",
    "listening_ports",
    "existing_gowave_dirs",
    "firewall_status",
    "swap_info",
    "key_packages",
)

#: What ``record_node_package_changes`` writes in the transaction's own
#: recovery directory. The header is the version of that shape; a record that
#: does not carry it is refused rather than guessed at.
PACKAGE_CHANGES_HEADER = "#gowave-package-changes/v1"
PACKAGE_CHANGES_UNAVAILABLE = "#unavailable"
_PACKAGE_FIELD = re.compile(r"^[A-Za-z0-9][A-Za-z0-9+.:~_(),-]*$")


def read_package_changes(path: str) -> Dict[str, Any]:
    """The package change a Node transaction recorded, as the installer writes it.

    ``installed`` and ``removed`` rows carry a name and one version, an
    ``upgraded`` row the name and both versions. ``inventory`` says whether the
    host's package manager answered: ``recorded``, or ``unavailable`` when it
    did not — which is a fact about the record and not a claim that nothing
    changed.
    """
    lines = Path(path).read_text(encoding="utf-8").splitlines()
    if not lines or lines[0] != PACKAGE_CHANGES_HEADER:
        raise ValueError(f"{path}: the record does not start with {PACKAGE_CHANGES_HEADER}")
    body = lines[1:]
    if body == [PACKAGE_CHANGES_UNAVAILABLE]:
        return {"inventory": "unavailable", "installed": [], "upgraded": [], "removed": []}
    if PACKAGE_CHANGES_UNAVAILABLE in body:
        raise ValueError(f"{path}: the record is unavailable and also lists changes")
    changes: Dict[str, Any] = {"inventory": "recorded", "installed": [], "upgraded": [], "removed": []}
    for number, line in enumerate(body, start=2):
        fields = line.split("\t")
        kind = fields[0]
        if kind not in ("installed", "upgraded", "removed"):
            raise ValueError(f"{path}:{number}: {kind!r} is not a package change")
        expected = 4 if kind == "upgraded" else 3
        if len(fields) != expected:
            raise ValueError(
                f"{path}:{number}: a {kind} row carries {len(fields)} fields, not {expected}")
        for field in fields[1:]:
            if not _PACKAGE_FIELD.match(field):
                raise ValueError(f"{path}:{number}: {field!r} is not a package name or version")
        if kind == "upgraded":
            changes["upgraded"].append({"name": fields[1], "from": fields[2], "to": fields[3]})
        else:
            changes[kind].append({"name": fields[1], "version": fields[2]})
    return changes


def compare_captured_baseline(
    before: Dict[str, Any], after: Dict[str, Any]
) -> Tuple[bool, List[str], List[str]]:
    """Compare the stable fields currently captured by preflight."""
    missing = [key for key in BASELINE_COMPARISON_KEYS if key not in before or key not in after]
    changed = [
        key for key in BASELINE_COMPARISON_KEYS
        if key in before and key in after and before[key] != after[key]
    ]
    return not missing and not changed, missing, changed


def execute_teardown(
    config: LiveVPSConfig,
    run_id: str,
    panel_ssh: Optional[SSHClient] = None,
    node_ssh: Optional[SSHClient] = None,
    pre_baseline_panel: Optional[Dict[str, Any]] = None,
    pre_baseline_node: Optional[Dict[str, Any]] = None,
    package_changes: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Execute configured teardown policy (PRESERVE or RESTORE_SNAPSHOT)."""
    policy = config.test_teardown_policy.upper()

    if policy == "PRESERVE":
        # PRESERVE keeps the host, so what the transaction installed stays
        # installed: a rollback restores the paths it wrote and never the
        # packages it pulled in. The record says so instead of letting a
        # preserved host be read as a clean baseline, and a host whose package
        # change was never recorded says that too rather than "no changes".
        packages = (
            dict(package_changes) if isinstance(package_changes, dict)
            else {"inventory": "unrecorded", "installed": [], "upgraded": [], "removed": []}
        )
        packages.setdefault("inventory", "recorded")
        return {
            "status": "PASS",
            "policy": "PRESERVE",
            "message": (
                "Both VPS and state preserved per PRESERVE policy. The package changes this run "
                "caused are retained as residual state and are not undone: compensation removes "
                "only what the transaction itself wrote, which is not a restoration of the "
                "original OS baseline. The host is not eligible for another clean-baseline run "
                "until it is re-imaged or restored through the verified snapshot procedure."
            ),
            "residual_state": {"packages": packages, "retained": True},
            "restored_baseline": False,
            "clean_baseline_eligible": False,
        }

    if policy != "RESTORE_SNAPSHOT":
        return {
            "status": "FAIL",
            "policy": policy,
            "error": f"Unsupported teardown policy: {policy}",
        }

    # RESTORE_SNAPSHOT validation
    if not config.panel_snapshot_id or not config.node_snapshot_id:
        return {
            "status": "TEARDOWN_FAILED",
            "policy": "RESTORE_SNAPSHOT",
            "error": "Missing panel_snapshot_id or node_snapshot_id for RESTORE_SNAPSHOT",
        }

    if (
        panel_ssh is None or node_ssh is None
        or not isinstance(pre_baseline_panel, dict)
        or not isinstance(pre_baseline_node, dict)
    ):
        return {
            "status": "TEARDOWN_FAILED",
            "policy": "RESTORE_SNAPSHOT",
            "error": "RESTORE_SNAPSHOT requires both SSH clients and both saved preflight baselines; refusing unverifiable restore",
        }

    hook_ok, hook_err = validate_restore_hook(config.restore_hook_path or "", config.restore_hook_sha256 or "")
    if not hook_ok:
        return {
            "status": "TEARDOWN_FAILED",
            "policy": "RESTORE_SNAPSHOT",
            "error": f"Invalid restore hook: {hook_err}",
        }

    # The request is the documented protocol, not an internal convenience:
    # `schema_version`, `action` and one object per restored host are what a
    # provider-side hook is written against, and a field renamed here is a hook
    # that silently restores nothing.
    payload = {
        "schema_version": 1,
        "action": "restore",
        "test_run_id": run_id,
        "panel": {
            "address": config.panel_ip,
            "snapshot_id": config.panel_snapshot_id,
        },
        "node": {
            "address": config.node_ip,
            "snapshot_id": config.node_snapshot_id,
        },
    }

    try:
        proc = subprocess.run(
            [config.restore_hook_path],
            input=json.dumps(payload),
            capture_output=True,
            text=True,
            timeout=config.restore_timeout,
            shell=False,
        )
    except subprocess.TimeoutExpired:
        return {
            "status": "TEARDOWN_FAILED",
            "policy": "RESTORE_SNAPSHOT",
            "error": f"Restore hook timed out after {config.restore_timeout}s",
        }
    except Exception as e:
        return {
            "status": "TEARDOWN_FAILED",
            "policy": "RESTORE_SNAPSHOT",
            "error": f"Failed invoking restore hook: {e}",
        }

    if proc.returncode != 0:
        return {
            "status": "TEARDOWN_FAILED",
            "policy": "RESTORE_SNAPSHOT",
            "error": f"Restore hook exited with code {proc.returncode}: {proc.stderr}",
        }

    # Parse JSON output from hook
    try:
        hook_out = json.loads(proc.stdout)
    except Exception as e:
        return {
            "status": "TEARDOWN_FAILED",
            "policy": "RESTORE_SNAPSHOT",
            "error": f"Restore hook emitted non-JSON output: {proc.stdout[:200]}",
        }

    if not isinstance(hook_out, dict):
        return {
            "status": "TEARDOWN_FAILED",
            "policy": "RESTORE_SNAPSHOT",
            "error": "Restore hook JSON output must be an object",
        }

    if hook_out.get("schema_version") != 1:
        return {
            "status": "TEARDOWN_FAILED",
            "policy": "RESTORE_SNAPSHOT",
            "error": (
                "Restore hook answered schema_version "
                f"{hook_out.get('schema_version')!r}, not 1"
            ),
        }

    if hook_out.get("status") != "RESTORED":
        return {
            "status": "TEARDOWN_FAILED",
            "policy": "RESTORE_SNAPSHOT",
            "error": f"Hook reported status: {hook_out.get('status')}",
        }

    # Both hosts, each with the id it was asked for and its own confirmation: a
    # hook that echoes one host and drops the other has restored half a cluster,
    # and a top-level id cannot say which host it belongs to.
    for host, configured in (
        ("panel", config.panel_snapshot_id),
        ("node", config.node_snapshot_id),
    ):
        answered = hook_out.get(host)
        if not isinstance(answered, dict):
            return {
                "status": "TEARDOWN_FAILED",
                "policy": "RESTORE_SNAPSHOT",
                "error": f"Restore hook answered no {host} object",
            }
        if answered.get("snapshot_id") != configured:
            return {
                "status": "TEARDOWN_FAILED",
                "policy": "RESTORE_SNAPSHOT",
                "error": (
                    f"Restore hook snapshot IDs mismatch response: {host} answered "
                    f"{answered.get('snapshot_id')!r}, expected {configured!r}"
                ),
            }
        if answered.get("restored") is not True:
            return {
                "status": "TEARDOWN_FAILED",
                "policy": "RESTORE_SNAPSHOT",
                "error": (
                    f"Restore hook did not report the {host} as restored: "
                    f"restored={answered.get('restored')!r}"
                ),
            }

    # Reconnect and compare the captured pre/post state on both hosts. This is
    # deliberately not reported as PASS: D8 pair-lock reacquisition and the
    # complete D19 mutation-target inventory/ownership comparison are not yet
    # implemented, so the current partial manifest cannot prove full restoration.
    try:
        time.sleep(5)  # allow both snapshot instances to boot
        post_m = collect_remote_baseline(panel_ssh)
        post_w = collect_remote_baseline(node_ssh)
    except Exception as exc:
        return {
            "status": "TEARDOWN_FAILED",
            "policy": "RESTORE_SNAPSHOT",
            "error": f"Failed collecting both post-restore baselines: {type(exc).__name__}: {exc}",
        }

    for host_name, post in (("Panel", post_m), ("Node", post_w)):
        clean, disqualifications = check_disposable_gate(post)
        if not clean:
            return {
                "status": "TEARDOWN_FAILED",
                "policy": "RESTORE_SNAPSHOT",
                "error": f"{host_name} post-restore disposable gate failed: {disqualifications}",
            }

    matches_m, missing_m, changed_m = compare_captured_baseline(pre_baseline_panel, post_m)
    matches_w, missing_w, changed_w = compare_captured_baseline(pre_baseline_node, post_w)
    if not matches_m or not matches_w:
        details = []
        for name, missing, changed in (
            ("panel", missing_m, changed_m), ("node", missing_w, changed_w),
        ):
            if missing:
                details.append(f"{name} missing={','.join(missing)}")
            if changed:
                details.append(f"{name} changed={','.join(changed)}")
        return {
            "status": "TEARDOWN_FAILED",
            "policy": "RESTORE_SNAPSHOT",
            "error": "Captured pre/post snapshot baseline differs: " + "; ".join(details),
            "panel": {"missing_fields": missing_m, "changed_fields": changed_m},
            "node": {"missing_fields": missing_w, "changed_fields": changed_w},
        }

    return {
        "status": "INCOMPLETE",
        "policy": "RESTORE_SNAPSHOT",
        "hook_status": "RESTORED",
        "captured_baseline_comparison": "MATCHED",
        "pair_lock_reacquisition": "NOT_IMPLEMENTED",
        "complete_resource_ownership_comparison": "NOT_IMPLEMENTED",
        "message": (
            "The snapshot hook restored both snapshots and the currently captured baseline fields match. "
            "RESTORE_SNAPSHOT cannot be marked PASS until D8 pair-lock reacquisition and the complete D19 "
            "mutation-target/ownership baseline are implemented and verified."
        ),
    }
