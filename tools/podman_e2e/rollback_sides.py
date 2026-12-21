"""A failed node add is INCOMPLETE until both its sides are verified.

``openspec/specs/podman-e2e/spec.md`` §Signal-Safe and
Verifiable Transaction Compensation: when the Node compensation succeeds and
the Panel API rollback fails, or the other way round, Panel retains both
recovery records, reports the overall operation as INCOMPLETE, and does not mark
the transaction rolled back or committed until both sides are verified.

The Panel answers that with ``finalize_failed_node_add``: it asks the Node
host to compensate, asks ``modules.api_client.rollback_provisioning`` to undo the
Panel entities, and then hands both verdicts to
``modules.recovery.record_rollback_sides``, which is the only writer allowed to
finalize the journal. The order matters, because the API rollback is itself a
writer: it finalizes a clean rollback as ``NODE_ADD_ROLLED_BACK``, so a Node
failure discovered afterwards would otherwise leave the transaction recorded as
rolled back over a host that was never put back.

The case drives that function as the shipped bytes. The Node side is a stub
script at ``$SCRIPT_DIR/gowave-node-auto.sh`` that records the transaction it was
given and exits with the scenario's status — the seam the product already has,
since the Node rollback is a separate process on another host. The API side is
the product's own ``rollback_provisioning`` reading a journal this case wrote with
the product's own atomic writer: a ``NODE_ADD_PREPARED`` journal with no entities
is a verified API side without a network call, and a ``NODE_ADD_APPLYING`` journal
without a durable action ledger is a refusal the same function prints and records.
Three runs decide the sentence: each side failing while the other succeeds, and
both verified. The Node's own record retention is the remote compensator's
(TXN-01); this case decides what the Panel records and reports.
"""
from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import tempfile
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, Tuple

from modules import recovery
from tools.podman_e2e.mutation_baseline import _function_body
from tools.podman_e2e.runner import require

CASE_ID = "TXN-03"

REPO_ROOT = Path(__file__).resolve().parent.parent.parent

#: The tree whose ``gowave-auto.sh`` and ``modules/`` are driven.
SCRIPT_ROOT = REPO_ROOT
AUTO_SCRIPT = SCRIPT_ROOT / "gowave-auto.sh"

_FUNCTION_SIGNATURE = "finalize_failed_node_add() {"

#: The refusal ``rollback_provisioning`` records when a transaction entered
#: APPLYING without a durable action ledger.
LEDGER_REFUSAL = "without a durable action ledger"

#: scenario, the journal state this case writes, and the Node stub's exit code.
SCENARIOS: Tuple[Tuple[str, str, int], ...] = (
    ("api-verified", "NODE_ADD_PREPARED", 1),
    ("node-verified", "NODE_ADD_APPLYING", 0),
    ("both-verified", "NODE_ADD_PREPARED", 0),
)

#: What each run must record: the Node verdict, then the Panel API verdict.
EXPECTED_SIDES = {
    "api-verified": {"node": "INCOMPLETE", "api": "ROLLED_BACK"},
    "node-verified": {"node": "ROLLED_BACK", "api": "INCOMPLETE"},
    "both-verified": {"node": "ROLLED_BACK", "api": "ROLLED_BACK"},
}

_SENTENCES = {
    "node_side_attempted":
        "the Node host was not asked to compensate, so one side of the transaction was "
        "never attempted",
    "node_attempted_with_the_transaction":
        "the Node rollback was asked to compensate a different transaction than the one "
        "the journal records",
    "both_sides_are_recorded":
        "the journal does not record both compensation sides",
    "api_verified_node_incomplete_is_incomplete":
        "a verified Panel API rollback over a failed Node restore was not left INCOMPLETE",
    "node_verified_api_incomplete_is_incomplete":
        "a verified Node restore over a failed Panel API rollback was not left INCOMPLETE",
    "both_verified_is_rolled_back":
        "two verified sides did not finalize the transaction as rolled back",
    "incomplete_is_reported":
        "the operation was not reported INCOMPLETE naming both sides",
    "complete_is_reported":
        "a transaction whose two sides verified was not reported as rolled back",
    "records_retained_on_incomplete":
        "the recovery record of the incomplete transaction was not retained",
    "api_refusal_survives_the_record":
        "the Panel API's own refusal was dropped when the outcome was recorded",
    "rollback_refusal_retained":
        "the aggregate refusal an operator reads was not reported, or was reported over a "
        "transaction that completed",
}

EVIDENCE = tuple(sorted(_SENTENCES))

_DRIVER = r"""set -Eeuo pipefail
work="$1"
source "$work/lib.sh"

name="$GOWAVE_CASE_SCENARIO"
dir="$work/$name"
export SCRIPT_DIR="$GOWAVE_CASE_REPO"
export JOURNAL_FILE="$dir/journal.json"
export STATE_FILE="$dir/state.json"
export CREDENTIALS_FILE="$dir/credentials.txt"
known_hosts="$GOWAVE_CASE_KNOWN_HOSTS"
node_port="3002"
vision_domain=""
panel_ip=""
panel_ipv6=""
export GOWAVE_NODE_LEASE_TOKEN=""
rc=0
finalize_failed_node_add "node-$name" "$GOWAVE_CASE_HOST" "22" \
    "node.testbed.internal" "node-reality.testbed.internal" "root" \
    "node_install_$name" \
    >"$dir/stdout" 2>"$dir/stderr" || rc=$?
printf '%s\n' "$rc" >"$dir/exit"
exit 0
"""

def _timestamp() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def function_body(path: Path = None) -> str:
    """The shipped finalizer, sliced out of the script that calls it."""
    return _function_body(path or AUTO_SCRIPT, _FUNCTION_SIGNATURE)


def _write_scenario(workdir: Path, name: str, state: str, node_exit: int) -> None:
    directory = workdir / name
    directory.mkdir(parents=True)
    recovery.write_journal_atomically(directory / "journal.json", {
        "transaction_id": f"node_add_node-{name}",
        "op": "node_add",
        "state": state,
        "node_name": f"node-{name}",
        "timestamp": _timestamp(),
        "entities": [],
    })
    (directory / "state.json").write_text(
        json.dumps({"schemaVersion": 2, "nodes": []}), encoding="utf-8")
    (directory / "credentials.txt").write_text(
        "ADMIN_PASSWORD=not-used-in-this-case\n", encoding="utf-8")
    (directory / "node.log").write_text("", encoding="utf-8")


def _journal(directory: Path) -> Dict[str, Any]:
    try:
        return json.loads((directory / "journal.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _read(directory: Path, name: str) -> str:
    try:
        return (directory / name).read_text(encoding="utf-8")
    except OSError:
        return ""


def _facts(workdir: Path) -> Dict[str, Dict[str, Any]]:
    facts: Dict[str, Dict[str, Any]] = {}
    for name, _state, _node_exit in SCENARIOS:
        directory = workdir / name
        journal = _journal(directory)
        try:
            mode = oct(stat.S_IMODE((directory / "journal.json").stat().st_mode))
        except OSError:
            mode = "missing"
        facts[name] = {
            "exit": _read(directory, "exit").strip(),
            "stderr": _read(directory, "stderr"),
            "node_attempted": any(
                token in (_read(directory, "stdout") + _read(directory, "stderr"))
                for token in (
                    "Initiating compensating remote rollback",
                    "Refusing remote rollback without the mutation lock",
                    "Remote node compensation teardown finished",
                )
            ),
            "state": journal.get("state", ""),
            "sides": journal.get("rollback_sides") or {},
            "transaction_id": journal.get("transaction_id", ""),
            "rollback_error": journal.get("rollback_error", ""),
            "mode": mode,
        }
    return facts


def _incomplete_sentence(name: str, node: str, api: str) -> str:
    return (f"CRITICAL: Node add 'node-{name}' is INCOMPLETE: Node {node}, "
            f"Panel API {api};")


def _aggregate_sentence(name: str) -> str:
    return f"CRITICAL: Rollback failed for Node 'node-{name}'; recovery journal retained."


def _evidence(facts: Dict[str, Dict[str, Any]]) -> Dict[str, bool]:
    api_verified = facts["api-verified"]
    node_verified = facts["node-verified"]
    both = facts["both-verified"]

    evidence = {
        # Neither side is skipped when the other fails: the real remote
        # rollback is attempted once per run, and on the successful runs its
        # transaction-named recovery directory is removed.
        "node_side_attempted": all(
            item["node_attempted"] for item in facts.values()),
        "node_attempted_with_the_transaction": all(
            item["node_attempted"] for item in facts.values())
            and facts["node-verified"].get("tx_dir_removed") is True
            and facts["both-verified"].get("tx_dir_removed") is True,
        "both_sides_are_recorded": all(
            item["sides"] == EXPECTED_SIDES[name] for name, item in facts.items()),
        # The API rollback finalizes a clean rollback as NODE_ADD_ROLLED_BACK
        # before the Node verdict exists; the later record must undo that.
        "api_verified_node_incomplete_is_incomplete":
            api_verified["exit"] == "1"
            and api_verified["state"] == "NODE_ADD_ROLLBACK_REQUIRED",
        "node_verified_api_incomplete_is_incomplete":
            node_verified["exit"] == "1"
            and node_verified["state"] == "NODE_ADD_ROLLBACK_REQUIRED",
        "both_verified_is_rolled_back":
            both["exit"] == "0" and both["state"] == "NODE_ADD_ROLLED_BACK",
        "incomplete_is_reported":
            _incomplete_sentence("api-verified", "INCOMPLETE", "ROLLED_BACK")
            in api_verified["stderr"]
            and _incomplete_sentence("node-verified", "ROLLED_BACK", "INCOMPLETE")
            in node_verified["stderr"]
            and "is INCOMPLETE:" not in both["stderr"],
        "complete_is_reported":
            "Node add 'node-both-verified' rolled back: Node and Panel API both verified."
            in both["stderr"]
            and "rolled back:" not in api_verified["stderr"]
            and "rolled back:" not in node_verified["stderr"],
        "records_retained_on_incomplete": all(
            item["mode"] == "0o600"
            and item["transaction_id"] == f"node_add_node-{name}"
            for name, item in (("api-verified", api_verified),
                               ("node-verified", node_verified))),
        "api_refusal_survives_the_record":
            LEDGER_REFUSAL in node_verified["rollback_error"],
        "rollback_refusal_retained":
            _aggregate_sentence("api-verified") in api_verified["stderr"]
            and _aggregate_sentence("node-verified") in node_verified["stderr"]
            and _aggregate_sentence("both-verified") not in both["stderr"],
    }
    refused = [_SENTENCES[key] for key in EVIDENCE if not evidence.get(key)]
    if refused:
        raise AssertionError(f"{CASE_ID}: " + "; ".join(refused))
    return evidence


def _run(
    workdir: Path, scenario: str, host: str, known_hosts: str,
    extra_env: Dict[str, str], path: Path = None,
) -> subprocess.CompletedProcess:
    (workdir / "lib.sh").write_text(function_body(path), encoding="utf-8")
    env = {
        **os.environ,
        **extra_env,
        "PYTHONPATH": str(SCRIPT_ROOT),
        "GOWAVE_CASE_SCENARIO": scenario,
        "GOWAVE_CASE_HOST": host,
        "GOWAVE_CASE_KNOWN_HOSTS": known_hosts,
        "GOWAVE_CASE_REPO": str(SCRIPT_ROOT),
    }
    return subprocess.run(
        ["bash", "-s", str(workdir)],
        input=_DRIVER, capture_output=True, text=True, timeout=300,
        cwd=str(workdir), env=env,
    )


def case_node_and_api_rollback_are_both_required(
    product: Any, run: Any
) -> Dict[str, Any]:
    """Both compensation sides are recorded, and only both verified is a rollback."""
    import tempfile
    from tools.podman_e2e import environment_gate

    workdir = Path(tempfile.mkdtemp(prefix="gowave-txn-03-"))
    try:
        for name, state, node_exit in SCENARIOS:
            _write_scenario(workdir, name, state, node_exit)
        with environment_gate._gate_host(product, CASE_ID, "txn03") as gate:
            prepared = gate.ssh.run(
                "DEBIAN_FRONTEND=noninteractive apt-get update -qq && "
                "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3",
                timeout=600,
            )
            require(CASE_ID, prepared.returncode == 0,
                    f"the Node host could not install python3: "
                    f"{(prepared.stderr or prepared.stdout or '')[-400:]}")
            agent = subprocess.run(["ssh-agent", "-s"], capture_output=True, text=True, timeout=30)
            require(CASE_ID, agent.returncode == 0,
                    f"ssh-agent could not start: {(agent.stderr or agent.stdout or '')[-300:]}")
            agent_sock = ""
            for token in (agent.stdout or "").split(";"):
                if token.strip().startswith("SSH_AUTH_SOCK="):
                    agent_sock = token.strip().split("=", 1)[1]
            require(CASE_ID, bool(agent_sock), "ssh-agent printed no socket path")
            added = subprocess.run(
                ["ssh-add", gate.ssh.key_path], capture_output=True, text=True, timeout=30,
                env={**os.environ, "SSH_AUTH_SOCK": agent_sock},
            )
            require(CASE_ID, added.returncode == 0,
                    f"the Node key could not be added to ssh-agent: "
                    f"{(added.stderr or added.stdout or '')[-300:]}")
            extra_env = {"SSH_AUTH_SOCK": agent_sock}
            try:
                for name, _state, _node_exit in SCENARIOS:
                    tx_dir = f"/var/lib/gowave-auto-nginx/recovery/node_install_{name}"
                    prepare = (
                        "set -Eeuo pipefail; "
                        "umask 077; mkdir -p /var/lib/gowave-auto-nginx/recovery "
                        f"{tx_dir}/node-targets-before-image "
                        f"{tx_dir}/acme/node.testbed.internal {tx_dir}/acme/node-reality.testbed.internal; "
                        "printf '{\"created_by_tx\": true, \"targets\": {}}\\n' "
                        "> /var/lib/gowave-auto-nginx/node-install-ownership.json; "
                        "printf '{\"created_by_tx\": true, \"targets\": {}}\\n' "
                        f"> {tx_dir}/node-targets-before-image/manifest.json; "
                        "for d in node.testbed.internal node-reality.testbed.internal; do "
                        f"printf '{{\"domain\": \"%s\", \"existed_before\": false, \"serial\": \"\", \"fingerprint\": \"\"}}\\n' \"$d\" "
                        f"> {tx_dir}/acme/\"$d\"/lineage-manifest.json; done; "
                        "chmod 0600 /var/lib/gowave-auto-nginx/node-install-ownership.json "
                        f"{tx_dir}/node-targets-before-image/manifest.json {tx_dir}/acme/*/lineage-manifest.json"
                    )
                    prepared = gate.ssh.run(prepare, timeout=60)
                    require(CASE_ID, prepared.returncode == 0,
                            f"the Node transaction {name} could not be prepared: "
                            f"{(prepared.stderr or prepared.stdout or '')[-400:]}")
                    if name == "api-verified":
                        gate.ssh.run(
                            "rm -f /tmp/gowave-txn03-held /tmp/gowave-txn03-pid; "
                            "setsid sh -c 'exec 9>/run/lock/gowave-managed-mutation.lock; "
                            "flock -x 9; touch /tmp/gowave-txn03-held; sleep 120' "
                            "</dev/null >/dev/null 2>&1 & echo $! > /tmp/gowave-txn03-pid",
                            timeout=60,
                        )
                        for _ in range(50):
                            held = gate.ssh.run("test -e /tmp/gowave-txn03-held && echo yes || echo no")
                            if (held.stdout or "").strip() == "yes":
                                break
                            time.sleep(0.1)
                    result = _run(workdir, name, gate.address, gate.ssh.known_hosts, extra_env)
                    require(CASE_ID, result.returncode == 0,
                            f"the rollback-sides probe for {name} exited {result.returncode}: "
                            f"{(result.stderr or '').strip()[-400:]}")
                    if name == "api-verified":
                        gate.ssh.run(
                            "pid=$(cat /tmp/gowave-txn03-pid 2>/dev/null || true); "
                            "if [ -n \"$pid\" ]; then kill -TERM -- -\"$pid\" 2>/dev/null || kill -TERM \"$pid\" 2>/dev/null || true; fi; "
                            "for i in $(seq 1 50); do "
                            "flock -n /run/lock/gowave-managed-mutation.lock -c true && break; sleep 0.1; done; "
                            "rm -f /tmp/gowave-txn03-held /tmp/gowave-txn03-pid",
                            timeout=60,
                        )
                        time.sleep(0.2)
                    state = gate.ssh.run(f"test -e {tx_dir} && echo present || echo removed")
                    facts = _facts(workdir)
                    facts[name]["tx_dir_removed"] = (state.stdout or "").strip() == "removed"
                # Re-read all facts after all scenarios ran.
                facts = _facts(workdir)
                # _facts rebuilds from disk; attach the tx observation per scenario.
                tx_removed = {}
                for name, _state, _node_exit in SCENARIOS:
                    tx_dir = f"/var/lib/gowave-auto-nginx/recovery/node_install_{name}"
                    check = gate.ssh.run(f"test -e {tx_dir} && echo present || echo removed")
                    tx_removed[name] = (check.stdout or "").strip() == "removed"
                for name in facts:
                    facts[name]["tx_dir_removed"] = tx_removed[name]
                evidence = _evidence(facts)
            finally:
                subprocess.run(
                    ["ssh-agent", "-k"], capture_output=True, text=True, timeout=30,
                    env={**os.environ, "SSH_AUTH_SOCK": agent_sock},
                )
        for name, item in facts.items():
            require(CASE_ID, item["exit"] in ("0", "1"),
                    f"the {name} run did not report an exit status")
        return evidence
    finally:
        shutil.rmtree(workdir, ignore_errors=True)
