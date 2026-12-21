#!/usr/bin/env python3
"""NONROOT-REFUSAL: the product gate refuses an unprivileged invocation.

The documented pre-push entrypoint runs the privileged systemd containers, so
an ordinary user must be refused with the command that would run it, before any
suite is started or a run record is written. The same non-root process can still
run the static self-checks (``--list`` and the catalog audit), which proves the
refusal is the euid gate and not an unreadable checkout or a broken import.
"""
from __future__ import annotations

from typing import Any, Dict

from tools.podman_e2e.runner import require
from tools.podman_e2e.worktree_copy import copy_worktree, install_packages

CASE_ID = "NONROOT-REFUSAL"
NOBODY_UID = 65534


def _facts(result: Any) -> Dict[str, str]:
    require(CASE_ID, result.returncode == 0,
            f"the non-root probe exited {result.returncode}: "
            f"{(result.stderr or '').strip()[-500:]}")
    values: Dict[str, str] = {}
    for line in (result.stdout or "").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            values[key.strip()] = value.strip()
    return values


def case_nonroot_refusal(product: Any, context: Any = None) -> Dict[str, Any]:
    from tools.podman_e2e import environment_gate

    driver = f"""set -Eeuo pipefail
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
report() {{ printf '%s=%s\\n' "$1" "$2"; }}
product=/tmp/gowave-product
chmod 0711 "$work"
home="$work/nonroot"
mkdir -p "$home"
chown {NOBODY_UID}:{NOBODY_UID} "$home"
chmod 0700 "$home"

run_as_nobody() {{
    setpriv --reuid={NOBODY_UID} --regid={NOBODY_UID} --clear-groups -- \\
        env -i PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin \\
            HOME="$home" TMPDIR="$home" LANG=C.UTF-8 PYTHONDONTWRITEBYTECODE=1 \\
            bash -c "$1"
}}

set +e
run_as_nobody "test -r $product/gowave-auto.sh && test -r $product/tests/cases/matrix.yaml" \\
    >"$work/read.out" 2>"$work/read.err"
read_rc=$?
set -e
report product_readable_by_nonroot "$([[ "$read_rc" -eq 0 ]] && echo 1 || echo 0)"

set +e
run_as_nobody "cd $product && python3 -m tools.pre_push_e2e" \\
    >"$work/prepush.out" 2>"$work/prepush.err"
prepush_rc=$?
set -e
report nonroot_pre_push_refused "$([[ "$prepush_rc" -eq 2 ]] && echo 1 || echo 0)"
report refusal_exit_status "$prepush_rc"
report refusal_names_root_command "$(grep -qF 'sudo python3 -m tools.pre_push_e2e' "$work/prepush.err" && echo 1 || echo 0)"
report refusal_explains_root "$(grep -qF 'the gate runs as root' "$work/prepush.err" && echo 1 || echo 0)"
report no_acceptance_claim "$(grep -qE 'passed|run record:|FAILED' "$work/prepush.out" "$work/prepush.err" && echo 0 || echo 1)"

set +e
run_as_nobody "cd $product && python3 -m tools.pre_push_e2e --list" \\
    >"$work/list.out" 2>"$work/list.err"
list_rc=$?
set -e
report nonroot_static_list_ok "$([[ "$list_rc" -eq 0 ]] && grep -qF 'tools.run_podman_e2e --topology aio' "$work/list.out" && grep -qF 'tools.run_podman_e2e --topology multi-node' "$work/list.out" && echo 1 || echo 0)"

set +e
run_as_nobody "cd $product && python3 -m tools.podman_e2e.catalog check" \\
    >"$work/catalog.out" 2>"$work/catalog.err"
catalog_rc=$?
set -e
report nonroot_catalog_check_ok "$([[ "$catalog_rc" -eq 0 ]] && ! grep -qE 'FAIL|refused' "$work/catalog.out" "$work/catalog.err" && echo 1 || echo 0)"

exit 0
"""
    with environment_gate._gate_host(product, CASE_ID, "nonroot") as gate:
        install_packages(gate, CASE_ID, ("python3", "python3-yaml"))
        copy_worktree(gate, CASE_ID)
        result = gate.ssh.run("bash -s", input_data=driver, timeout=300)
    values = _facts(result)
    exit_status = values.get("refusal_exit_status", "")
    evidence = {
        "product_readable_by_nonroot": values.get("product_readable_by_nonroot") == "1",
        "nonroot_pre_push_refused": values.get("nonroot_pre_push_refused") == "1",
        "refusal_names_root_command": values.get("refusal_names_root_command") == "1",
        "refusal_explains_root": values.get("refusal_explains_root") == "1",
        "no_acceptance_claim": values.get("no_acceptance_claim") == "1",
        "nonroot_static_list_ok": values.get("nonroot_static_list_ok") == "1",
        "nonroot_catalog_check_ok": values.get("nonroot_catalog_check_ok") == "1",
    }
    failed = [key for key, ok in evidence.items() if not ok]
    if exit_status != "2":
        failed.append("refusal_exit_status")
    require(CASE_ID, not failed,
            f"the non-root gate contract failed: {', '.join(failed)}")
    return {**evidence, "refusal_exit_status": int(exit_status)}
