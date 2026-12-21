#!/usr/bin/env python3
"""Existing firewall policy is preserved, not partially deleted.

``openspec/specs/podman-e2e/spec.md`` §Complete
Mutation-Target Baseline and Resource Ownership: when UFW is active, or holds
rules the install did not write, a before-image captures every rule, the enabled
state, the default policies and the UFW configuration, and a failed install
restores exactly that state instead of leaving a partial policy behind.

The case runs the shipped ``firewall_image`` functions on a disposable host built
from the run's own image, with the real ``ufw``, ``iptables`` and ``ip6tables``
packages installed there. The host starts with an active policy and an operator
rule on port 8080; the case captures, mutates the real firewall, restores, and
reads the live kernel tables back. The inactive baseline and the unrestorable
baseline arms use the same real host and real commands; the latter drops the
capability the kernel requires instead of substituting a failing binary.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from tools.podman_e2e.runner import CaseBlocked, require

CASE_ID = "OWN-03"

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
NODE_INSTALLER = REPO_ROOT / "gowave-node-auto.sh"

_FUNCTION_SIGNATURES = (
    "firewall_before_image() {",
    "firewall_image() {",
    "record_firewall_before_image() {",
    "restore_firewall_before_image() {",
)

_SENTENCES = {
    "image_is_per_transaction":
        "the before-image is not filed under the transaction that owns it",
    "capture_mutates_nothing": "taking the before-image changed the firewall it read",
    "image_names_enabled_state": "the before-image does not record whether UFW was active",
    "image_names_default_policies": "the before-image does not record the default policies",
    "image_keeps_rule_text": "the before-image lost the operator rule it read",
    "image_keeps_ipv4_dump": "the before-image does not hold the IPv4 ruleset",
    "image_keeps_ipv6_dump": "the before-image does not hold the IPv6 ruleset",
    "image_keeps_ufw_config": "the before-image does not hold the UFW configuration file",
    "image_mode_is_private": "the firewall before-image is readable by every user",
    "existing_image_refused":
        "a second capture overwrote the state the first one holds",
    "restore_returns_active_state":
        "the restore did not return the active firewall the host started with",
    "restore_returns_foreign_rule":
        "the restore lost a rule this install never wrote",
    "restore_returns_default_policies":
        "the restore did not return the default policies the host started with",
    "inactive_baseline_captured":
        "a firewall that was off was refused instead of captured",
    "restore_returns_inactive_state":
        "the restore left UFW active on a host where it was inactive",
    "restore_returns_ufw_config":
        "the restore did not return the UFW configuration file",
    "read_back_compares_the_rules":
        "the read-back compared the counters and the timestamp, not the rules",
    "restore_is_idempotent": "restoring the same image twice changed the firewall",
    "missing_image_refused":
        "a rollback with no before-image guessed which rules this install added",
    "unrestorable_baseline_refused":
        "an install began on a firewall it could not write a restorable image of",
}

_REAL_SCENARIOS = r"""
report() { printf '%s=%s\n' "$1" "$2"; }
digest() { sha256sum "$1" | cut -d' ' -f1; }

# 1. An active operator policy with a rule on 8080, and a per-transaction image.
ufw --force reset >/dev/null 2>&1 || true
ufw default allow incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow 22/tcp >/dev/null
ufw allow 8080/tcp >/dev/null
ufw --force enable >/dev/null
status_before=$(ufw status verbose)
iptables-save > "$work/iptables.before"
if ip6tables-save > "$work/ip6tables.before" 2>/dev/null; then :; else : > "$work/ip6tables.before"; fi
config_before=$(digest /etc/default/ufw)

ACME_TX_ID="node_install_casetx"
image=$(firewall_before_image "$work/state")
report image_is_per_transaction "$(case "$image" in "$work/state/recovery/node_install_casetx/firewall-before-image") echo 1;; *) echo 0;; esac)"
record_firewall_before_image "/" "$image" >/dev/null 2>"$work/capture.err"
capture_rc=$?
status_after_capture=$(ufw status verbose)
iptables-save > "$work/iptables.after-capture"
ip6tables-save > "$work/ip6tables.after-capture" 2>/dev/null || : > "$work/ip6tables.after-capture"
python3 - "$work/iptables.before" "$work/iptables.after-capture" "$work/ip6tables.before" "$work/ip6tables.after-capture" <<'SAME'
import sys

def normalized(path):
    lines = []
    for line in open(path, encoding="utf-8"):
        line = line.rstrip("\n")
        if line.startswith("#"):
            continue
        if line.startswith(":") and line.endswith("]"):
            line = line[: line.rindex("[")] + "[0:0]"
        lines.append(line)
    return "\n".join(lines)

sys.exit(0 if all(normalized(a) == normalized(b) for a, b in ((sys.argv[1], sys.argv[2]), (sys.argv[3], sys.argv[4]))) else 1)
SAME
dumps_same=$?
report capture_mutates_nothing "$([[ "$capture_rc" -eq 0 && "$dumps_same" -eq 0 && "$status_after_capture" == "$status_before" ]] && echo 1 || echo 0)"

# 2. What the image holds, read from the image itself.
manifest="$image/manifest.json"
while IFS='=' read -r key value; do report "$key" "$value"; done < <(python3 - "$manifest" "$work/iptables.before" "$work/ip6tables.before" <<'MANIFEST_FACTS'
import hashlib
import json
import os
import sys

manifest, ipv4, ipv6 = sys.argv[1:4]


def digest(path):
    return hashlib.sha256(open(path, "rb").read()).hexdigest()


def normalized(text):
    lines = []
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        if line.startswith(":") and line.endswith("]"):
            line = line[: line.rindex("[")] + "[0:0]"
        lines.append(line)
    return "\n".join(lines)


def dump_text(entry):
    path = os.path.join(os.path.dirname(manifest), str((entry or {}).get("copy") or ""))
    return open(path, encoding="utf-8").read() if os.path.isfile(path) else ""


try:
    data = json.load(open(manifest, encoding="utf-8"))
except Exception:
    data = {}
entry = (data.get("files") or {}).get("/etc/default/ufw") or {}
print("image_names_enabled_state=%d" % (1 if data.get("enabled") is True else 0))
print("image_names_default_policies=%d" % (1 if data.get("defaults") == {"incoming": "allow", "outgoing": "allow", "routed": "deny"} else 0))
print("image_keeps_rule_text=%d" % (1 if "8080/tcp" in (data.get("status_verbose") or "") else 0))
print("image_keeps_ipv4_dump=%d" % (1 if normalized(dump_text(data.get("iptables"))) == normalized(open(ipv4, encoding="utf-8").read()) else 0))
print("image_keeps_ipv6_dump=%d" % (1 if normalized(dump_text(data.get("ip6tables"))) == normalized(open(ipv6, encoding="utf-8").read()) else 0))
print("image_keeps_ufw_config=%d" % (1 if entry.get("sha256") == digest("/etc/default/ufw") else 0))
MANIFEST_FACTS
)
report image_mode_is_private "$([[ "$(stat -c '%a' "$manifest" 2>/dev/null)" == "600" ]] && echo 1 || echo 0)"

# 3. A second capture must not overwrite a restorable image.
repeat_rc=0
record_firewall_before_image "/" "$image" >/dev/null 2>"$work/repeat.err" || repeat_rc=$?
report existing_image_refused "$([[ "$repeat_rc" -ne 0 ]] && grep -q 'already exists' "$work/repeat.err" && echo 1 || echo 0)"

# 4. The failure this compensates: the install ran its own sequence over the
# operator's host — user.rules rewritten with its two rules, the permissive
# incoming policy set to deny, UFW enabled — and then aborted. Every original
# rule, the operator's policy and the original file go with it.
ufw --force reset >/dev/null
ufw default deny incoming >/dev/null
ufw default allow outgoing >/dev/null
ufw allow 22/tcp >/dev/null
ufw allow 80/tcp >/dev/null
ufw --force enable >/dev/null
restore_firewall_before_image "/" "$image" >/dev/null 2>"$work/restore.err"
restore_rc=$?
status_after=$(ufw status verbose)
ufw status verbose > "$work/status.first"
report restore_returns_active_state "$([[ "$restore_rc" -eq 0 && "$(printf '%s\n' "$status_after" | head -1)" == "Status: active" ]] && echo 1 || echo 0)"
report restore_returns_foreign_rule "$(printf '%s\n' "$status_after" | grep -q '8080/tcp' && echo 1 || echo 0)"
report restore_returns_default_policies "$([[ "$(printf '%s\n' "$status_after" | grep '^Default:')" == "$(printf '%s\n' "$status_before" | grep '^Default:')" ]] && echo 1 || echo 0)"
report restore_returns_ufw_config "$([[ "$(digest /etc/default/ufw)" == "$config_before" ]] && echo 1 || echo 0)"

iptables-save > "$work/save.after-restore"
readback=$(python3 - "$image/iptables-save.txt" "$work/save.after-restore" <<'READBACK_FACTS'
import sys

image_text, saved_text = (open(path, encoding="utf-8").read() for path in sys.argv[1:3])


def normalized(text):
    lines = []
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        if line.startswith(":") and line.endswith("]"):
            line = line[: line.rindex("[")] + "[0:0]"
        lines.append(line)
    return "\n".join(lines)


same_rules = normalized(image_text) == normalized(saved_text)
bookkeeping_moved = image_text != saved_text
print(1 if same_rules and bookkeeping_moved else 0)
READBACK_FACTS
)
report read_back_compares_the_rules "$([[ "$restore_rc" -eq 0 && "$readback" == "1" ]] && echo 1 || echo 0)"

# 5. Restoring the same image twice is the same firewall.
restore_firewall_before_image "/" "$image" >/dev/null 2>"$work/restore-again.err"
again_rc=$?
ufw status verbose > "$work/status.second"
report restore_is_idempotent "$([[ "$again_rc" -eq 0 ]] && cmp -s "$work/status.first" "$work/status.second" && echo 1 || echo 0)"

# 6. The other direction: UFW was inactive while the kernel still held the
# operator's rule, and the install switched it on over its own policy.
ufw --force disable >/dev/null
iptables -A INPUT -p tcp --dport 8080 -j ACCEPT
ip6tables -A INPUT -p tcp --dport 8080 -j ACCEPT 2>/dev/null || true
image_inactive="$work/image-inactive"
record_firewall_before_image "/" "$image_inactive" >/dev/null 2>"$work/capture-inactive.err"
inactive_capture_rc=$?
inactive_capture_facts=$(python3 - "$image_inactive/manifest.json" <<'INACTIVE_FACTS'
import json
import sys

try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    data = {}
print(1 if data.get("enabled") is False and data.get("defaults") == {} else 0)
INACTIVE_FACTS
)
report inactive_baseline_captured "$([[ "$inactive_capture_rc" -eq 0 && "$inactive_capture_facts" == "1" ]] && echo 1 || echo 0)"
ufw default deny incoming >/dev/null
ufw --force enable >/dev/null
restore_firewall_before_image "/" "$image_inactive" >/dev/null 2>"$work/restore-inactive.err"
inactive_rc=$?
status_inactive=$(ufw status verbose)
iptables-save > "$work/iptables.inactive"
report restore_returns_inactive_state "$([[ "$inactive_rc" -eq 0 && "$(printf '%s\n' "$status_inactive" | head -1)" == "Status: inactive" && "$(grep -c 'dport 8080' "$work/iptables.inactive")" -eq 1 ]] && echo 1 || echo 0)"

# 7. No image is a refusal, not an empty rule list to work from.
missing_rc=0
restore_firewall_before_image "/" "$work/no-such-image" >/dev/null 2>"$work/missing.err" || missing_rc=$?
report missing_image_refused "$([[ "$missing_rc" -ne 0 ]] && grep -q 'No firewall before-image' "$work/missing.err" && echo 1 || echo 0)"

# 8. A baseline the install cannot read back and restore is refused before the
# first mutation, and leaves no half image behind. The kernel refuses the
# unprivileged reader; no binary is substituted.
cat > "$work/lib.sh" <<'GOWAVE_FW_LIB'
__FUNCTIONS__
GOWAVE_FW_LIB
mkdir -p "$work/unprivileged"
chmod 0777 "$work/unprivileged"
set +e
setpriv --reuid=65534 --regid=65534 --clear-groups -- \
    bash -c 'source "$1/lib.sh"; record_firewall_before_image / "$2"' _ "$work" "$work/image-broken" \
    >/dev/null 2>"$work/broken.err"
broken_rc=$?
set -e
report unrestorable_baseline_refused "$([[ "$broken_rc" -ne 0 && ! -e "$work/image-broken" ]] && echo 1 || echo 0)"

exit 0
"""


def _function_body(path: Path, signature: str) -> str:
    """The function as the product ships it, sliced out of its own file."""
    text = path.read_text(encoding="utf-8")
    start = text.index(signature)
    end = text.index("\n}\n", start) + len("\n}\n")
    return text[start:end]


def guard_functions(path: Path = None) -> str:
    """The four shipped functions the case drives, in the order they appear."""
    source = path or NODE_INSTALLER
    return "".join(_function_body(source, signature) for signature in _FUNCTION_SIGNATURES)


def image_body(path: Path = None) -> str:
    """The one heredoc the payload and the rollback script must agree on."""
    source = (path or NODE_INSTALLER).read_text(encoding="utf-8")
    start = source.index("<<'FIREWALL_IMAGE_PY'\n") + len("<<'FIREWALL_IMAGE_PY'\n")
    end = source.index("\nFIREWALL_IMAGE_PY\n", start)
    return source[start:end]


def driver_script(path: Path = None) -> str:
    """A disposable host, the shipped image functions, and the states they decide."""
    functions = guard_functions(path)
    scenarios = _REAL_SCENARIOS.replace("__FUNCTIONS__", functions)
    return (
        "set -Eeuo pipefail\n"
        "work=$(mktemp -d)\n"
        'trap \'rm -rf "$work"\' EXIT\n\n'
        + functions
        + "\n"
        + scenarios
    )


def _facts(result: Any, keys: List[str]) -> Dict[str, bool]:
    """The probe's ``key=1`` lines, read back as the facts the case asserts."""
    require(CASE_ID, result.returncode == 0,
            f"the firewall probe exited {result.returncode}: "
            f"{(result.stderr or '').strip()[-500:]}")
    values: Dict[str, str] = {}
    for line in (result.stdout or "").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            values[key.strip()] = value.strip()
    missing = [key for key in keys if key not in values]
    require(CASE_ID, not missing,
            f"the firewall probe reported nothing for {', '.join(missing)}")
    return {key: values[key] == "1" for key in keys}


def _refuse(evidence: Dict[str, bool]) -> None:
    refused = [_SENTENCES[key] for key, fact in evidence.items() if not fact]
    if refused:
        raise AssertionError(f"{CASE_ID}: " + "; ".join(refused))


EVIDENCE = tuple(_SENTENCES)


def _run_on_disposable(product: Any, case_id: str, label: str) -> Dict[str, Any]:
    from tools.podman_e2e import environment_gate

    with environment_gate._gate_host(product, case_id, label) as gate:
        prepared = gate.ssh.run(
            "DEBIAN_FRONTEND=noninteractive apt-get update -qq && "
            "DEBIAN_FRONTEND=noninteractive apt-get install -y -qq python3 ufw iptables",
            timeout=600,
        )
        require(case_id, prepared.returncode == 0,
                f"the disposable host could not install the firewall tools: "
                f"{(prepared.stderr or prepared.stdout or '')[-400:]}")
        result = gate.ssh.run("bash -s", input_data=driver_script(), timeout=600)
    facts = _facts(result, list(EVIDENCE))
    _refuse(facts)
    return facts


def case_panel_firewall_policy_is_preserved(product: Any, run: Any) -> Dict[str, Any]:
    """OWN-03 on the AIO contour: the before-image on a disposable host with real UFW."""
    return _run_on_disposable(product, CASE_ID, "own03")


def case_node_firewall_policy_is_preserved(product: Any, run: Any) -> Dict[str, Any]:
    """OWN-03 on the multi-node contour: the same real firewall on a disposable host."""
    return _run_on_disposable(product, CASE_ID, "own03-node")
