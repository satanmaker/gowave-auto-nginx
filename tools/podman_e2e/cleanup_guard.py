#!/usr/bin/env python3
"""CLEANUP-GUARD: the cleanup CLI refuses foreign trees and respects ownership.

The real ``gowave-cleanup.sh`` runs on a disposable host. A foreign directory
outside the owned roots is refused before any prompt or deletion; a traversal
spelling is resolved and refused; a confirmation that is not ``YES`` aborts and
leaves the owned tree intact; a ``YES`` for an override strictly below ``/opt``
removes only that tree while foreign sentinels and a credentials symlink target
survive.
"""
from __future__ import annotations

from typing import Any, Dict

from tools.podman_e2e.runner import require

CASE_ID = "CLEANUP-GUARD"


def _facts(result: Any) -> Dict[str, str]:
    require(CASE_ID, result.returncode == 0,
            f"the cleanup-guard probe exited {result.returncode}: "
            f"{(result.stderr or '').strip()[-500:]}")
    values: Dict[str, str] = {}
    for line in (result.stdout or "").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            values[key.strip()] = value.strip()
    return values


def case_cleanup_guard(product: Any, context: Any = None) -> Dict[str, Any]:
    from tools.podman_e2e import environment_gate

    driver = r"""set -Eeuo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
report() { printf '%s=%s\n' "$1" "$2"; }
script=/repo/gowave-cleanup.sh

# Foreign tree outside every owned root, and an owned tree below /opt.
mkdir -p /tmp/gowave-cleanup-foreign /opt/gowave-cleanup-owned
printf 'foreign-sentinel\n' > /tmp/gowave-cleanup-foreign/keep.txt
printf 'owned-payload\n' > /opt/gowave-cleanup-owned/payload.txt
mkdir -p /opt/gowave-cleanup-foreign-sibling
printf 'sibling-sentinel\n' > /opt/gowave-cleanup-foreign-sibling/keep.txt

# 1. A target outside its owned root is refused before the prompt or any delete.
set +e
GOWAVE_DIR=/tmp/gowave-cleanup-foreign bash "$script" <<< 'YES' >"$work/foreign.out" 2>&1
foreign_rc=$?
set -e
report foreign_refused "$([[ "$foreign_rc" -ne 0 ]] && grep -q 'Refusing to clean GOWAVE_DIR=/tmp/gowave-cleanup-foreign' "$work/foreign.out" && ! grep -q 'Type YES' "$work/foreign.out" && echo 1 || echo 0)"
report foreign_tree_intact "$([[ -f /tmp/gowave-cleanup-foreign/keep.txt ]] && echo 1 || echo 0)"

# 2. A traversal spelling resolves to a foreign directory and is refused too.
set +e
GOWAVE_DIR=/opt/gowave-cleanup-owned/../../tmp/gowave-cleanup-foreign bash "$script" <<< 'YES' >"$work/traversal.out" 2>&1
traversal_rc=$?
set -e
report traversal_refused "$([[ "$traversal_rc" -ne 0 ]] && grep -q 'Refusing to clean GOWAVE_DIR=' "$work/traversal.out" && echo 1 || echo 0)"
report traversal_tree_intact "$([[ -f /tmp/gowave-cleanup-foreign/keep.txt ]] && echo 1 || echo 0)"

# 2b. A credentials path that resolves to another user's file is refused too.
ln -s /tmp/gowave-cleanup-foreign/keep.txt /root/gowave-credentials.txt
set +e
GOWAVE_DIR=/opt/gowave-cleanup-owned bash "$script" <<< 'YES' >"$work/credlink.out" 2>&1
credlink_rc=$?
set -e
report credential_foreign_link_refused "$([[ "$credlink_rc" -ne 0 ]] && grep -q 'Refusing to clean CREDENTIALS_FILE=/root/gowave-credentials.txt' "$work/credlink.out" && echo 1 || echo 0)"
report credential_link_target_intact "$([[ -f /tmp/gowave-cleanup-foreign/keep.txt ]] && echo 1 || echo 0)"
rm -f /root/gowave-credentials.txt

# 3. A confirmation other than YES aborts without deleting the owned tree.
set +e
GOWAVE_DIR=/opt/gowave-cleanup-owned bash "$script" <<< 'no' >"$work/abort.out" 2>&1
abort_rc=$?
set -e
report abort_without_yes "$([[ "$abort_rc" -eq 0 ]] && grep -q 'Aborted.' "$work/abort.out" && [[ -f /opt/gowave-cleanup-owned/payload.txt ]] && echo 1 || echo 0)"

# 4. YES on an owned override removes that tree only; foreign sentinels survive.
set +e
GOWAVE_DIR=/opt/gowave-cleanup-owned bash "$script" <<< 'YES' >"$work/owned.out" 2>&1
owned_rc=$?
set -e
report owned_override_removed "$([[ "$owned_rc" -eq 0 ]] && grep -q 'GOWAVE_DIR=/opt/gowave-cleanup-owned' "$work/owned.out" && [[ ! -e /opt/gowave-cleanup-owned ]] && echo 1 || echo 0)"
report foreign_sibling_preserved "$([[ -f /opt/gowave-cleanup-foreign-sibling/keep.txt ]] && echo 1 || echo 0)"
rm -rf /tmp/gowave-cleanup-foreign /opt/gowave-cleanup-foreign-sibling
exit 0
"""
    with environment_gate._gate_host(product, CASE_ID, "cleanup-guard") as gate:
        result = gate.ssh.run("bash -s", input_data=driver, timeout=300)
    values = _facts(result)
    evidence = {
        "foreign_refused": values.get("foreign_refused") == "1",
        "foreign_tree_intact": values.get("foreign_tree_intact") == "1",
        "traversal_refused": values.get("traversal_refused") == "1",
        "traversal_tree_intact": values.get("traversal_tree_intact") == "1",
        "abort_without_yes": values.get("abort_without_yes") == "1",
        "owned_override_removed": values.get("owned_override_removed") == "1",
        "foreign_sibling_preserved": values.get("foreign_sibling_preserved") == "1",
        "credential_foreign_link_refused": values.get("credential_foreign_link_refused") == "1",
        "credential_link_target_intact": values.get("credential_link_target_intact") == "1",
    }
    refused = [key for key, ok in evidence.items() if not ok]
    if refused:
        raise AssertionError(f"{CASE_ID}: cleanup guard failed: {', '.join(refused)}")
    return evidence
