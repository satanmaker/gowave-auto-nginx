"""The unreachable-address decision, proven on the Panel hosts that offer the menu.

``PO-UNREACHABLE`` and ``AIO-UNREACHABLE`` drive the shipped add-node flow on a
real terminal with the probe's own verdict replaced: the measurement never leaves
the container, and what the case asserts is the product's decision. Answering the
three-way question with *skip* has to leave the Panel inventory, the Worker and
the temporary key exactly as they were, because the node was never contacted.

The terminal is a pty. The product asks this question only where an operator is
present — ``[[ -t 0 ]]`` is the gate — so a piped run would refuse by construction
and prove nothing about the menu.
"""
from __future__ import annotations

from typing import Any, Dict

from tools.podman_e2e import aio, topology
from tools.podman_e2e.runner import require

CASE_ID = "PO-UNREACHABLE"
AIO_CASE_ID = "AIO-UNREACHABLE"
NODE_ADDRESS = "198.51.100.250"
NODE_DOMAIN = "unreachable.invalid"
NODE_CAMOUFLAGE = "unreachable-cdn.invalid"
TIMEOUT_SECONDS = 420

#: The shipped flow, with the measurement's verdict and the Panel's API check
#: replaced. Everything between the address questions and the registration is the
#: product's own: the decision menu, the skip result and the bookkeeping.
SCRIPT = r"""set -Eeuo pipefail
source REPO_PLACEHOLDER/gowave-auto.sh
trap - ERR
work=$(mktemp -d)
export GOWAVE_STATE_DIR="$work/state"
mkdir -p "$GOWAVE_STATE_DIR"
# Nothing this run does may be found later: the journal this host would have
# written is pointed at an absent file, and the temporary-access root is its own.
export GOWAVE_JOURNAL_FILE="$work/journal-absent.json"
export GOWAVE_SSH_TEMP_ROOT="$work/ssh"
mkdir -p "$GOWAVE_SSH_TEMP_ROOT"
export GOWAVE_SSH_STAGE_TIME_FILE="$work/stage-time"
# The measurement is the one boundary replaced: an address nothing answers on
# reaches the product as its own verdict, so the case proves the decision rather
# than the third party's latency.
reachability_probe() { printf 'PROBE-UNREACHABLE\n' >&2; return 4; }
# A contact with the node would land here. The decision has to stop before it.
ssh_bootstrap_scan() { printf 'SCANNED' >> "$work/scan"; return 1; }
ssh_bootstrap_confirm_fingerprint() { printf 'CONFIRMED' >> "$work/fingerprint"; return 0; }
# The Panel is this host's own and is proven by the API case; this case is about
# the address decision, not about its login.
wizard_verify_panel_api() { return 0; }
set +e
wizard_add_node_to_panel
rc=$?
set -e
printf '\nRC=%d\n' "$rc"
printf 'SCAN=%s\n' "$(cat "$work/scan" 2>/dev/null || echo NEVER)"
printf 'FINGERPRINT=%s\n' "$(cat "$work/fingerprint" 2>/dev/null || echo NEVER)"
rm -rf -- "$work"
"""

#: Runs the saved harness on a pty and feeds one answer per prompt. The last
#: answer is the decision: ``2) skip this node``.
PTY_RUNNER = r"""python3 - <<'PY'
import os
import pty
import subprocess
import sys
import time

path = "/tmp/gowave-unreachable.sh"
answers = [
    "NODE_DOMAIN_PLACEHOLDER\n",
    "NODE_CAMOUFLAGE_PLACEHOLDER\n",
    "n\n",
    "NODE_ADDRESS_PLACEHOLDER\n",
    "2\n",
]
master, slave = pty.openpty()
process = subprocess.Popen(
    ["bash", path], stdin=slave, stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT, text=True,
)
os.close(slave)
try:
    time.sleep(0.8)
    for answer in answers:
        os.write(master, answer.encode())
        time.sleep(0.8)
    output, _ = process.communicate(timeout=180)
finally:
    os.close(master)
sys.stdout.write(output or "")
PY
"""


def inventory_command() -> str:
    """The Panel's node names, read by the Panel's own API with its own token."""
    return r"""python3 - <<'PY'
import json
import urllib.request

CREDENTIALS = "/root/gowave-credentials.txt"


def credentials():
    values = {}
    try:
        with open(CREDENTIALS, encoding="utf-8") as handle:
            for line in handle:
                key, separator, value = line.partition("=")
                if separator and not key.lstrip().startswith("#"):
                    values[key.strip()] = value.strip()
    except OSError:
        pass
    return values.get("ADMIN_USERNAME", ""), values.get("ADMIN_PASSWORD", "")


def call(method, path, token="", payload=None):
    data = json.dumps(payload).encode() if payload is not None else None
    request = urllib.request.Request("http://127.0.0.1:3000" + path, data=data, method=method)
    request.add_header("Content-Type", "application/json")
    if token:
        request.add_header("Authorization", "Bearer " + token)
    with urllib.request.urlopen(request, timeout=15) as response:
        return json.loads(response.read().decode() or "{}")


try:
    user, password = credentials()
    body = call("POST", "/api/auth/login", payload={"username": user, "password": password})
    token = ((body.get("response") or body) or {}).get("accessToken") or ""
    body = call("GET", "/api/nodes", token=token)
    data = body.get("response", body)
    nodes = data.get("nodes") if isinstance(data, dict) else data
    print(json.dumps(sorted(str(node.get("name", "")) for node in nodes or [])))
except Exception as error:  # noqa: BLE001 - the case reads the error as a mismatch
    print(json.dumps({"error": type(error).__name__}))
PY
"""


def runner_command() -> str:
    """Write the harness on the host and run it on a pty."""
    script = SCRIPT.replace("REPO_PLACEHOLDER", topology.REPO_IN_CONTAINER)
    answers = (
        PTY_RUNNER
        .replace("NODE_ADDRESS_PLACEHOLDER", NODE_ADDRESS)
        .replace("NODE_DOMAIN_PLACEHOLDER", NODE_DOMAIN)
        .replace("NODE_CAMOUFLAGE_PLACEHOLDER", NODE_CAMOUFLAGE)
    )
    return (
        "cat > /tmp/gowave-unreachable.sh <<'HARNESS'\n"
        + script
        + "HARNESS\n"
        + answers
    )


def case_unreachable_decision(product: Any, case_id: str = CASE_ID) -> Dict[str, Any]:
    """``PO-UNREACHABLE`` / ``AIO-UNREACHABLE``: skip registers nothing.

    The flow is the operator's own: the three address answers, the Panel's API
    check, the probe verdict and the three-way question. Answering *skip* has to
    leave the node untouched — the scan and the fingerprint confirmation never
    run — and the Panel's inventory has to be what it was before the flow.
    """
    host = product.require_installed()
    master = host.target_name
    before = aio.probe_json(
        case_id, "the Panel inventory before the flow",
        product.podman.exec_bash(master, inventory_command(), check=False, timeout=120),
    )
    started = product.podman.exec_bash(
        master, runner_command(), check=False, timeout=TIMEOUT_SECONDS,
    )
    output = (started.stdout or "") + (started.stderr or "")
    require(
        case_id,
        "PROBE-UNREACHABLE" in output,
        f"the flow never reached the probe verdict, so the decision was not exercised:"
        f"\n{output[-4000:]}",
    )
    require(
        case_id,
        "1) onboard this node anyway" in output and "2) skip this node" in output
        and "3) stop the installation" in output,
        f"the unreachable address did not offer the three answers:\n{output[-4000:]}",
    )
    require(
        case_id,
        "was skipped" in output,
        f"answering skip did not report a skipped node:\n{output[-4000:]}",
    )
    require(
        case_id,
        "SCAN=NEVER" in output,
        f"the decision reached the node: the scan ran after an unreachable address:"
        f"\n{output[-4000:]}",
    )
    require(
        case_id,
        "FINGERPRINT=NEVER" in output,
        f"the decision asked for a host key after an unreachable address:\n{output[-4000:]}",
    )
    require(
        case_id,
        "RC=0" in output,
        f"skipping the node made the menu fail instead of continuing:\n{output[-4000:]}",
    )
    after = aio.probe_json(
        case_id, "the Panel inventory after the flow",
        product.podman.exec_bash(master, inventory_command(), check=False, timeout=120),
    )
    require(
        case_id,
        after == before,
        f"skipping an unreachable node changed the Panel inventory: it was {before!r} and is "
        f"now {after!r}",
    )
    return {
        "menu_answers": ["1", "2", "3"],
        "probe": "unreachable",
        "answer": "skip",
        "scan": "never",
        "fingerprint": "never",
        "returncode": 0,
        "inventory_unchanged": after == before,
    }
