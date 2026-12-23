#!/usr/bin/env python3
"""An interrupted mutation leaves a validated journal and is recovered first.

``openspec/specs/podman-e2e/spec.md`` §Transactional
Updates says an operator killed mid-switch leaves a validated journal naming the
snapshot it took, that the boot-time recovery runs before the next mutation, and
that a recovery which cannot roll back refuses instead of reporting success.

The case runs the shipped journal writer, validator, ``recover_boot_files`` and
``execute_file_rollback`` on a disposable host built from the run's own image.
The boot recovery takes the product's real ``flock`` mutation lock, validates the
journal, and restores a real snapshot over mutated files while a real systemd
unit named ``gowave.service`` is stopped and restarted. The refusal arms use the
same real lock and filesystem, and the lock-contention arm holds the lock from a
separate process to prove the recovery refuses before it reads the journal.
"""
from __future__ import annotations

import subprocess
import tempfile
from pathlib import Path
from typing import Any, Dict

from tools.podman_e2e.runner import require

CASE_ID = "TXN-02"

REPO_ROOT = Path(__file__).resolve().parent.parent.parent


def _remote_driver() -> str:
    return r"""set -Eeuo pipefail
work=/tmp/gowave-txn02
rm -rf "$work"
mkdir -p "$work"
chmod 0700 "$work"
export SCRIPT_DIR=/repo
export PYTHONPATH=/repo
export RECOVERY_DIR="$work/recovery"
export JOURNAL_FILE="$RECOVERY_DIR/journal.json"
export STATE_FILE="$work/opt/gowave/state.json"
export CREDENTIALS_FILE="$work/credentials.txt"
export GOWAVE_DIR="$work/opt/gowave"
export MUTATION_LOCK_FILE="$work/lock/mutation.lock"
export MUTATION_LEASE_FILE="$work/lock/lease.json"

report() { printf '%s=%s\n' "$1" "$2"; }
journal_state() { python3 -c 'import sys; from modules.recovery import load_journal_file; print(load_journal_file(sys.argv[1]).get("state",""))' "$1"; }

cat > /etc/systemd/system/gowave.service <<'UNIT'
[Unit]
Description=GoWave TXN-02 disposable service
[Service]
ExecStart=/usr/bin/sleep infinity
Restart=no
[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now gowave.service

mkdir -p "$GOWAVE_DIR/frontend" "$RECOVERY_DIR/snap-tx-1/frontend" "$work/lock" "$work/elsewhere"
snap="$RECOVERY_DIR/snap-tx-1"
printf 'snapshot-db\n' > "$snap/gowave.db"; chmod 0640 "$snap/gowave.db"
printf 'snapshot-env\n' > "$snap/.env"; chmod 0640 "$snap/.env"
printf 'snapshot-creds\n' > "$snap/credentials.txt"; chmod 0600 "$snap/credentials.txt"
printf 'snapshot-server\n' > "$snap/gowave-server"; chmod 0755 "$snap/gowave-server"
printf 'snapshot-frontend\n' > "$snap/frontend/index.html"
printf '{"snapshot":true}\n' > "$snap/state.json"; chmod 0600 "$snap/state.json"

printf 'mutated-db\n' > "$GOWAVE_DIR/gowave.db"; chmod 0600 "$GOWAVE_DIR/gowave.db"
printf 'mutated-env\n' > "$GOWAVE_DIR/.env"
printf 'mutated-creds\n' > "$CREDENTIALS_FILE"; chmod 0600 "$CREDENTIALS_FILE"
cp -p "$CREDENTIALS_FILE" "$work/current-note"
printf 'mutated-server\n' > "$GOWAVE_DIR/gowave-server"
printf 'mutated-frontend\n' > "$GOWAVE_DIR/frontend/index.html"
printf 'created\n' > "$GOWAVE_DIR/frontend/created.txt"
printf '{"mutated":true}\n' > "$STATE_FILE"

write_journal() {
    python3 - "$1" "$2" "$3" <<'JOURNAL_PY'
import sys, time
from modules.recovery import write_journal_atomically
write_journal_atomically(sys.argv[1], {
    "op": "channel_switch",
    "state": sys.argv[3],
    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "snapshot_dir": sys.argv[2],
})
JOURNAL_PY
}

write_journal "$JOURNAL_FILE" "$snap" APPLYING
report journal_mode "$(stat -c '%a' "$JOURNAL_FILE")"
report journal_names_the_snapshot "$(python3 -c 'import sys; from modules.recovery import load_journal_file; print(1 if load_journal_file(sys.argv[1]).get("snapshot_dir")==sys.argv[2] else 0)' "$JOURNAL_FILE" "$snap")"
report journal_write_leaves_no_temp "$([[ -z "$(find "$RECOVERY_DIR" -maxdepth 1 -name 'journal.json.*' -print -quit)" ]] && echo 1 || echo 0)"
set +e
python3 /repo/modules/recovery.py --validate-journal "$JOURNAL_FILE" >/dev/null 2>"$work/validate.err"
validate_rc=$?
set -e
report mid_switch_journal_validated "$([[ "$validate_rc" -eq 0 ]] && echo 1 || echo 0)"
report validation_refusal "$(cat "$work/validate.err")"

# Hold the real flock mutation lock from another process: the recovery must
# refuse before it reads or rewrites the journal.
(
    exec 9>"$MUTATION_LOCK_FILE"
    flock -x 9
    touch "$work/lock/held"
    sleep 3
) &
holder=$!
for i in $(seq 1 50); do [[ -e "$work/lock/held" ]] && break; sleep 0.1; done
set +e
bash -c 'source /repo/modules/recovery.sh; recover_boot_files' </dev/null >"$work/lock.out" 2>"$work/lock.err"
lock_rc=$?
set -e
wait "$holder" 2>/dev/null || true
cat "$work/lock.out" "$work/lock.err" > "$work/lock.combined"
report lock_contention_refused "$([[ "$lock_rc" -ne 0 ]] && echo 1 || echo 0)"
report lock_contention_named "$(grep -q 'Another process currently holds the mutation lock' "$work/lock.combined" && echo 1 || echo 0)"
report journal_unchanged_while_locked "$([[ "$(journal_state "$JOURNAL_FILE")" == "APPLYING" ]] && echo 1 || echo 0)"

# The real recovery: real flock, real validation, real systemd service and real
# file rollback from the transaction's snapshot.
set +e
bash -c 'source /repo/modules/recovery.sh; recover_boot_files' </dev/null >"$work/recover.out" 2>"$work/recover.err"
rec_rc=$?
set -e
cat "$work/recover.out" "$work/recover.err" > "$work/recover.combined"
report recovery_exit "$rec_rc"
report recovered_state "$(journal_state "$JOURNAL_FILE")"
report recovery_names_the_state_it_found "$(grep -q 'Detected interrupted update/restore in state APPLYING' "$work/recover.combined" && echo 1 || echo 0)"
report rollback_delegate_called "$(grep -q 'Rolling back GoWave files from snapshot' "$work/recover.combined" && echo 1 || echo 0)"
report restored_db "$(cmp -s "$snap/gowave.db" "$GOWAVE_DIR/gowave.db" && echo 1 || echo 0)"
report restored_env "$(cmp -s "$snap/.env" "$GOWAVE_DIR/.env" && echo 1 || echo 0)"
report preserved_current_note "$(cmp -s "$work/current-note" "$CREDENTIALS_FILE" && echo 1 || echo 0)"
report restored_server "$(cmp -s "$snap/gowave-server" "$GOWAVE_DIR/gowave-server" && echo 1 || echo 0)"
report restored_frontend "$(cmp -s "$snap/frontend/index.html" "$GOWAVE_DIR/frontend/index.html" && echo 1 || echo 0)"
report removed_created_frontend "$([[ ! -e "$GOWAVE_DIR/frontend/created.txt" ]] && echo 1 || echo 0)"
report restored_state "$(cmp -s "$snap/state.json" "$STATE_FILE" && echo 1 || echo 0)"
report restored_modes "$([[ "$(stat -c '%a' "$GOWAVE_DIR/gowave.db")" == 640 && "$(stat -c '%a' "$CREDENTIALS_FILE")" == 600 && "$(stat -c '%a' "$GOWAVE_DIR/gowave-server")" == 755 && "$(stat -c '%a' "$STATE_FILE")" == 600 ]] && echo 1 || echo 0)"
report service_active "$(systemctl is-active --quiet gowave.service && echo 1 || echo 0)"
report journal_mode_after "$(stat -c '%a' "$JOURNAL_FILE")"

# Refusals, each on the same real host and lock.
missing_j="$work/journal-missing.json"; write_journal "$missing_j" "$RECOVERY_DIR/missing" APPLYING
set +e; env JOURNAL_FILE="$missing_j" bash -c 'source /repo/modules/recovery.sh; recover_boot_files' </dev/null >"$work/missing.out" 2>"$work/missing.err"; miss_rc=$?; set -e
cat "$work/missing.out" "$work/missing.err" > "$work/missing.combined"
report missing_snapshot_refused "$([[ "$miss_rc" -ne 0 ]] && echo 1 || echo 0)"
report missing_snapshot_names_the_risk "$(grep -q 'refusing to report successful recovery' "$work/missing.combined" && echo 1 || echo 0)"
report missing_snapshot_left_state "$(journal_state "$missing_j")"

outside_j="$work/journal-outside.json"; write_journal "$outside_j" "$work/elsewhere" APPLYING
set +e; env JOURNAL_FILE="$outside_j" bash -c 'source /repo/modules/recovery.sh; recover_boot_files' </dev/null >"$work/outside.out" 2>"$work/outside.err"; out_rc=$?; set -e
cat "$work/outside.out" "$work/outside.err" > "$work/outside.combined"
report outside_root_refused "$([[ "$out_rc" -ne 0 ]] && echo 1 || echo 0)"
report outside_root_names_the_root "$(grep -q 'snapshot path is outside RECOVERY_DIR' "$work/outside.combined" && echo 1 || echo 0)"
report outside_root_left_state "$(journal_state "$outside_j")"

invalid_j="$work/journal-invalid.json"
python3 - "$invalid_j" "$snap" <<'INVALID_PY'
import json, sys, time
with open(sys.argv[1], "w", encoding="utf-8") as stream:
    json.dump({
        "op": "channel_switch",
        "state": "PROVISION_APPLYING",
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "snapshot_dir": sys.argv[2],
    }, stream)
INVALID_PY
chmod 0600 "$invalid_j"
set +e; env JOURNAL_FILE="$invalid_j" bash -c 'source /repo/modules/recovery.sh; recover_boot_files' </dev/null >"$work/invalid.out" 2>"$work/invalid.err"; inv_rc=$?; set -e
cat "$work/invalid.out" "$work/invalid.err" > "$work/invalid.combined"
report invalid_journal_refused "$([[ "$inv_rc" -ne 0 ]] && echo 1 || echo 0)"
report invalid_journal_names_validation "$(grep -q 'journal.json validation failed' "$work/invalid.combined" && echo 1 || echo 0)"
report invalid_journal_left_state "$(journal_state "$invalid_j")"

absent_j="$work/journal-absent.json"
set +e; env JOURNAL_FILE="$absent_j" bash -c 'source /repo/modules/recovery.sh; recover_boot_files' </dev/null >"$work/absent.out" 2>"$work/absent.err"; abs_rc=$?; set -e
report absent_journal_exit "$abs_rc"
exit 0
"""


def _values(result: Any) -> Dict[str, str]:
    require(CASE_ID, result.returncode == 0,
            f"the transaction-recovery probe exited {result.returncode}: "
            f"{(result.stderr or '').strip()[-500:]}")
    values: Dict[str, str] = {}
    for line in (result.stdout or "").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            values[key.strip()] = value.strip()
    return values


def _static_order() -> Dict[str, bool]:
    body = (REPO_ROOT / "modules" / "recovery.sh").read_text(encoding="utf-8")
    start = body.index("recover_boot_files() {")
    function_body = body[start:body.index("\nrecover_boot_provision() {", start)]
    lock_at = function_body.find("acquire_mutation_lock")
    validation_at = function_body.find("--validate-journal")
    journal_read_at = function_body.find("snapshot_dir")
    return {
        "recovery_takes_the_mutation_lock": -1 < lock_at < journal_read_at,
        "lock_precedes_validation": -1 < lock_at < validation_at,
    }


def case_interrupted_mutation_leaves_a_validated_journal(
    product: Any, run: Any
) -> Dict[str, Any]:
    """The journal, the real boot recovery and its refusals on a disposable host."""
    from tools.podman_e2e import environment_gate

    with environment_gate._gate_host(product, CASE_ID, "txn02") as gate:
        prepared = gate.ssh.run(
            "DEBIAN_FRONTEND=noninteractive apt-get update -qq && "
            "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3",
            timeout=600,
        )
        require(CASE_ID, prepared.returncode == 0,
                f"the disposable host could not install python3: "
                f"{(prepared.stderr or prepared.stdout or '')[-400:]}")
        result = gate.ssh.run("bash -s", input_data=_remote_driver(), timeout=300)
    values = _values(result)
    static = _static_order()
    evidence = {
        "mid_switch_journal_validated": values.get("mid_switch_journal_validated") == "1",
        "validation_refusal": values.get("validation_refusal", ""),
        "journal_names_the_snapshot": values.get("journal_names_the_snapshot") == "1",
        "journal_mode": f"0o{values.get('journal_mode', '')}",
        "journal_write_leaves_no_temp": values.get("journal_write_leaves_no_temp") == "1",
        "recovery_exit": int(values.get("recovery_exit") or 1),
        "recovered_state": values.get("recovered_state", ""),
        "recovery_names_the_state_it_found": values.get("recovery_names_the_state_it_found") == "1",
        "rollback_delegate_called": values.get("rollback_delegate_called") == "1",
        "missing_snapshot_refused": values.get("missing_snapshot_refused") == "1",
        "missing_snapshot_names_the_risk": values.get("missing_snapshot_names_the_risk") == "1",
        "missing_snapshot_left_state": values.get("missing_snapshot_left_state", ""),
        "outside_root_refused": values.get("outside_root_refused") == "1",
        "outside_root_names_the_root": values.get("outside_root_names_the_root") == "1",
        "outside_root_left_state": values.get("outside_root_left_state", ""),
        "invalid_journal_refused": values.get("invalid_journal_refused") == "1",
        "invalid_journal_names_validation": values.get("invalid_journal_names_validation") == "1",
        "invalid_journal_left_state": values.get("invalid_journal_left_state", ""),
        "absent_journal_exit": int(values.get("absent_journal_exit") or 1),
        "recovery_takes_the_mutation_lock": static["recovery_takes_the_mutation_lock"],
        "lock_precedes_validation": static["lock_precedes_validation"],
        "lock_contention_refused": values.get("lock_contention_refused") == "1",
        "lock_contention_named": values.get("lock_contention_named") == "1",
        "journal_unchanged_while_locked": values.get("journal_unchanged_while_locked") == "1",
        "restored_db": values.get("restored_db") == "1",
        "restored_env": values.get("restored_env") == "1",
        "preserved_current_note": values.get("preserved_current_note") == "1",
        "restored_server": values.get("restored_server") == "1",
        "restored_frontend": values.get("restored_frontend") == "1",
        "removed_created_frontend": values.get("removed_created_frontend") == "1",
        "restored_state": values.get("restored_state") == "1",
        "restored_modes": values.get("restored_modes") == "1",
        "service_active": values.get("service_active") == "1",
        "journal_mode_after": f"0o{values.get('journal_mode_after', '')}",
    }
    refused = []
    if not evidence["mid_switch_journal_validated"]:
        refused.append(f"a mid-switch journal was rejected: {evidence['validation_refusal']}")
    if not evidence["journal_names_the_snapshot"]:
        refused.append("the journal does not name the snapshot it took")
    if evidence["journal_mode"] != "0o600":
        refused.append(f"the journal is mode {evidence['journal_mode']}")
    if not evidence["journal_write_leaves_no_temp"]:
        refused.append("the atomic write left a temporary file behind")
    if evidence["recovery_exit"] != 0:
        refused.append(
            f"the boot recovery exited {evidence['recovery_exit']} on a recoverable journal")
    if evidence["recovered_state"] != "ROLLED_BACK":
        refused.append(f"the recovered journal is left in {evidence['recovered_state']!r}")
    if not evidence["recovery_names_the_state_it_found"]:
        refused.append("the recovery did not say which state it found")
    if not evidence["rollback_delegate_called"]:
        refused.append("the recovery did not reach the file rollback for the named snapshot")
    if not evidence["lock_contention_refused"] or not evidence["lock_contention_named"]:
        refused.append("the recovery did not refuse while another process held the mutation lock")
    if not evidence["journal_unchanged_while_locked"]:
        refused.append("the refused recovery rewrote the journal")
    for key, message in (
        ("restored_db", "the database was not restored"),
        ("restored_env", "the environment file was not restored"),
        ("preserved_current_note", "rollback replaced the current note with legacy credentials"),
        ("restored_server", "the Panel binary was not restored"),
        ("restored_frontend", "the frontend tree was not restored"),
        ("removed_created_frontend", "a file created after the snapshot survived the rollback"),
        ("restored_state", "state.json was not restored"),
        ("restored_modes", "a restored file lost the mode the snapshot recorded"),
        ("service_active", "gowave.service was not active after the rollback"),
    ):
        if not evidence[key]:
            refused.append(message)
    if not evidence["missing_snapshot_refused"]:
        refused.append("a journal naming an absent snapshot was reported as recovered")
    if not evidence["missing_snapshot_names_the_risk"]:
        refused.append("the missing-snapshot refusal does not name what it refuses to claim")
    if evidence["missing_snapshot_left_state"] != "APPLYING":
        refused.append("the refused recovery rewrote the journal")
    if not evidence["outside_root_refused"]:
        refused.append("a snapshot outside the recovery root was rolled back")
    if not evidence["outside_root_names_the_root"]:
        refused.append("the outside-root refusal does not name the root")
    if evidence["outside_root_left_state"] != "APPLYING":
        refused.append("the outside-root refusal rewrote the journal")
    if not evidence["invalid_journal_refused"]:
        refused.append("an invalid journal was accepted for automated rollback")
    if not evidence["invalid_journal_names_validation"]:
        refused.append("the invalid-journal refusal does not name validation")
    if evidence["invalid_journal_left_state"] != "PROVISION_APPLYING":
        refused.append("the invalid-journal refusal rewrote the journal")
    if evidence["absent_journal_exit"] != 0:
        refused.append("a host with no journal did not report nothing to recover")
    if not evidence["recovery_takes_the_mutation_lock"]:
        refused.append("the recovery reads the journal before it takes the mutation lock")
    if not evidence["lock_precedes_validation"]:
        refused.append("the recovery validates without holding the mutation lock")
    if refused:
        raise AssertionError("TXN-02: " + "; ".join(refused))
    return evidence
