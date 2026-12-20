#!/usr/bin/env python3
"""Compensation restores every transaction-owned resource, not a blanket subset.

``openspec/specs/podman-e2e/spec.md`` §Complete
Mutation-Target Baseline and Resource Ownership: after a later deployment step
fails, every path the transaction created is removed only while it is still what
the install wrote, every path that was here before is put back with its recorded
content and metadata, and anything changed afterwards — or that no record can
prove — is preserved with the cleanup reported as incomplete.

The Node payload answers that with a before-image taken before the first
mutation: ``node_targets_image capture`` records, for each inventoried path,
whether it was absent, a file (with its bytes copied into the image, its mode,
owner and digest), a symlink (with its target) or a directory. ``record`` writes
the ownership record of what the transaction has written so far, once after the
local steps and once after the upstream installer; ``restore`` walks the same
list, removes a created path only while it still matches that record, puts a
pre-existing path back from the image, and keeps anything it cannot prove — then
reports the cleanup incomplete and exits non-zero, so a rollback never claims a
success it did not earn.

The case drives the shipped functions over a scratch root: the same bash, the
same functions, and a real directory tree — so it decides the functions' verdict
and the bytes they leave behind, on whichever host each contour installs.
"""
from __future__ import annotations

from pathlib import Path
from typing import Any, Dict, List

from tools.podman_e2e.runner import CaseBlocked, require

CASE_ID = "OWN-04"

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
NODE_INSTALLER = REPO_ROOT / "gowave-node-auto.sh"

_SENTENCES = {
    "image_is_per_transaction":
        "the before-image was not written in the transaction's own recovery directory",
    "capture_mutates_nothing": "taking the before-image changed the paths it records",
    "image_names_every_target": "the before-image does not name every inventoried path",
    "image_calls_no_present_path_absent": "a path that was here is recorded as absent",
    "image_keeps_pre_existing_bytes": "the before-image does not hold the bytes it restores",
    "image_keeps_pre_existing_metadata":
        "the before-image does not record the mode and owner it restores",
    "image_keeps_pre_existing_link":
        "the before-image does not record where the link it restores pointed",
    "image_keeps_pre_existing_directory":
        "the before-image does not record a directory it restores",
    "image_mode_is_private": "the Node targets before-image is readable by every user",
    "existing_image_refused": "a second capture overwrote the state the first one holds",
    "created_paths_removed": "the restore left a path this install created",
    "changed_created_path_preserved":
        "the restore removed a path that changed after this install wrote it",
    "unrecorded_paths_preserved":
        "the restore removed a path no record proves this install wrote",
    "pre_existing_file_restored": "the restore did not put back the bytes that were here",
    "pre_existing_metadata_restored":
        "the restore did not put back the mode and owner that were here",
    "pre_existing_link_restored": "the restore did not put back the link that was here",
    "missing_image_preserves_everything":
        "a rollback with no before-image removed the paths this install wrote",
    "corrupted_copy_preserved":
        "the restore wrote a before-image copy that changed after it was taken",
    "incomplete_is_reported": "the restore reported success while it preserved a path",
}

_FUNCTION_SIGNATURES = (
    "node_mutation_targets() {",
    "node_ownership_record() {",
    "node_targets_before_image() {",
    "node_targets_image() {",
    "record_node_targets_before_image() {",
    "restore_node_targets_before_image() {",
    "record_node_mutation_targets() {",
)

_SCENARIOS = r"""report() { printf '%s=%s\n' "$1" "$2"; }
digest() { sha256sum "$1" | cut -d' ' -f1; }

export FAKE_ROOT="$work/root"
mkdir -p "$FAKE_ROOT"
# The host this install finds: a Node root, an Xray binary and the symlink the
# payload replaces. Everything else the inventory names is absent.
mkdir -p "$FAKE_ROOT/opt/remnanode" "$FAKE_ROOT/usr/local/bin" "$FAKE_ROOT/etc/systemd/system"
printf '#!/bin/sh\necho old\n' > "$FAKE_ROOT/usr/local/bin/xray"
chmod 0750 "$FAKE_ROOT/usr/local/bin/xray"
ln -s /opt/remnanode/gowave-node "$FAKE_ROOT/usr/local/bin/gowave-node"
xray_before=$(digest "$FAKE_ROOT/usr/local/bin/xray")
xray_mode=$(stat -c '%a' "$FAKE_ROOT/usr/local/bin/xray")
targets=$(node_mutation_targets)
expected=$(printf '%s\n' "$targets" | grep -c .)

# 1. The image belongs to the transaction, and taking it changes nothing.
ACME_TX_ID="node_install_casetx"
image=$(node_targets_before_image "$FAKE_ROOT/var/lib/gowave-auto-nginx")
report image_is_per_transaction "$(case "$image" in */var/lib/gowave-auto-nginx/recovery/node_install_casetx/node-targets-before-image) echo 1;; *) echo 0;; esac)"
record_node_targets_before_image "$FAKE_ROOT" "$image" >/dev/null 2>"$work/capture.err"
capture_rc=$?
report capture_mutates_nothing "$([[ "$capture_rc" -eq 0 && "$(digest "$FAKE_ROOT/usr/local/bin/xray")" == "$xray_before" && "$(stat -c '%a' "$FAKE_ROOT/usr/local/bin/xray")" == "$xray_mode" && ! -e "$FAKE_ROOT/opt/gowave-node" ]] && echo 1 || echo 0)"

# 2. What the image holds, read from the image itself.
manifest="$image/manifest.json"
while IFS='=' read -r key value; do report "$key" "$value"; done < <(
    python3 - "$manifest" "$image" "$FAKE_ROOT" "$expected" <<'MANIFEST_FACTS'
import hashlib
import json
import os
import sys

manifest, image, root, expected = sys.argv[1], sys.argv[2], sys.argv[3], int(sys.argv[4])


def under(path):
    return path if root == "/" else os.path.join(root, path.lstrip("/"))


def digest(path):
    with open(path, "rb") as stream:
        return hashlib.sha256(stream.read()).hexdigest()


try:
    with open(manifest, "r", encoding="utf-8") as stream:
        data = json.load(stream)
except Exception:
    data = {}
targets = data.get("targets") if isinstance(data.get("targets"), dict) else {}
xray = targets.get("/usr/local/bin/xray") or {}
link = targets.get("/usr/local/bin/gowave-node") or {}
remnanode = targets.get("/opt/remnanode") or {}

print("image_names_every_target=%d" % (1 if len(targets) == expected else 0))
wrong = [name for name, entry in targets.items()
         if isinstance(entry, dict) and entry.get("state") == "absent"
         and os.path.lexists(under(name))]
print("image_calls_no_present_path_absent=%d" % (1 if not wrong else 0))

copy = os.path.join(image, str(xray.get("copy") or ""))
kept = (xray.get("state") == "file" and os.path.isfile(copy) and not os.path.islink(copy)
        and digest(copy) == xray.get("sha256"))
print("image_keeps_pre_existing_bytes=%d" % (1 if kept else 0))

state = os.stat(under("/usr/local/bin/xray"))
recorded = (xray.get("mode") == (state.st_mode & 0o7777)
            and xray.get("owner") == [state.st_uid, state.st_gid])
print("image_keeps_pre_existing_metadata=%d" % (1 if recorded else 0))

print("image_keeps_pre_existing_link=%d" % (
    1 if link.get("state") == "symlink" and link.get("target") == "/opt/remnanode/gowave-node" else 0))
print("image_keeps_pre_existing_directory=%d" % (
    1 if remnanode.get("state") == "directory" else 0))
MANIFEST_FACTS
)
report image_mode_is_private "$([[ "$(stat -c '%a' "$manifest" 2>/dev/null)" == "600" ]] && echo 1 || echo 0)"

# 3. A second capture must not overwrite a restorable image.
record_node_targets_before_image "$FAKE_ROOT" "$image" >/dev/null 2>"$work/repeat.err"
report existing_image_refused "$([[ "$?" -ne 0 ]] && grep -q 'already exists' "$work/repeat.err" && echo 1 || echo 0)"

# 4. The install writes what it owns, replaces the Xray binary and the symlink,
# records the result, and then a later step fails. One of the paths it wrote is
# touched afterwards — by an operator or another process — and must survive.
mkdir -p "$FAKE_ROOT/etc/systemd/system/gowave-node.service.d" \
         "$FAKE_ROOT/opt/gowave-node" "$FAKE_ROOT/run/gowave-node" \
         "$FAKE_ROOT/etc/nginx/conf.d" "$FAKE_ROOT/var/www/gowave-acme"
printf 'unit\n' > "$FAKE_ROOT/etc/systemd/system/gowave-node.service"
printf '#!/bin/sh\necho new\n' > "$FAKE_ROOT/usr/local/bin/xray"
chmod 0755 "$FAKE_ROOT/usr/local/bin/xray"
ln -sfn /opt/gowave-node/gowave-node "$FAKE_ROOT/usr/local/bin/gowave-node"
printf 'server { listen 443; }\n' > "$FAKE_ROOT/etc/nginx/conf.d/gowave-node-https.conf"
record_node_mutation_targets "$FAKE_ROOT" >/dev/null 2>"$work/record.err"
printf 'server { listen 443; server_name later; }\n' > "$FAKE_ROOT/etc/nginx/conf.d/gowave-node-https.conf"
touched=$(digest "$FAKE_ROOT/etc/nginx/conf.d/gowave-node-https.conf")

restore_node_targets_before_image "$FAKE_ROOT" "$image" >/dev/null 2>"$work/restore.err"
restore_rc=$?
report created_paths_removed "$([[ ! -e "$FAKE_ROOT/etc/systemd/system/gowave-node.service" && ! -e "$FAKE_ROOT/etc/systemd/system/gowave-node.service.d" && ! -e "$FAKE_ROOT/opt/gowave-node" && ! -e "$FAKE_ROOT/run/gowave-node" && ! -e "$FAKE_ROOT/var/www/gowave-acme" ]] && echo 1 || echo 0)"
report changed_created_path_preserved "$([[ -f "$FAKE_ROOT/etc/nginx/conf.d/gowave-node-https.conf" && "$(digest "$FAKE_ROOT/etc/nginx/conf.d/gowave-node-https.conf")" == "$touched" ]] && echo 1 || echo 0)"
report pre_existing_file_restored "$([[ "$(digest "$FAKE_ROOT/usr/local/bin/xray")" == "$xray_before" ]] && echo 1 || echo 0)"
report pre_existing_metadata_restored "$([[ "$(stat -c '%a' "$FAKE_ROOT/usr/local/bin/xray")" == "$xray_mode" ]] && echo 1 || echo 0)"
report pre_existing_link_restored "$([[ -L "$FAKE_ROOT/usr/local/bin/gowave-node" && "$(readlink "$FAKE_ROOT/usr/local/bin/gowave-node")" == /opt/remnanode/gowave-node ]] && echo 1 || echo 0)"
report incomplete_is_reported "$([[ "$restore_rc" -ne 0 ]] && grep -q 'path(s) preserved, so the cleanup is incomplete' "$work/restore.err" && echo 1 || echo 0)"

# 5. Without the ownership record the restore cannot prove it wrote anything,
# so every created path stays where it is and the cleanup says so.
record="$(node_ownership_record "$FAKE_ROOT")"
mv "$record" "$work/record.away"
mkdir -p "$FAKE_ROOT/opt/gowave-node"
restore_node_targets_before_image "$FAKE_ROOT" "$image" >/dev/null 2>"$work/unrecorded.err"
unrecorded_rc=$?
report unrecorded_paths_preserved "$([[ -d "$FAKE_ROOT/opt/gowave-node" && "$unrecorded_rc" -ne 0 ]] && grep -q 'no ownership record proves this transaction wrote it' "$work/unrecorded.err" && echo 1 || echo 0)"
mv "$work/record.away" "$record"
rmdir "$FAKE_ROOT/opt/gowave-node"

# 6. No image at all is a refusal, and a refusal removes nothing.
mkdir -p "$FAKE_ROOT/run/gowave-node"
restore_node_targets_before_image "$FAKE_ROOT" "$work/no-such-image" >/dev/null 2>"$work/missing.err"
missing_rc=$?
report missing_image_preserves_everything "$([[ "$missing_rc" -ne 0 && -d "$FAKE_ROOT/run/gowave-node" ]] && grep -q 'No Node targets before-image at' "$work/missing.err" && echo 1 || echo 0)"
rmdir "$FAKE_ROOT/run/gowave-node"

# 7. A before-image copy that changed after it was taken is not written back:
# the path it would restore keeps what is there and the cleanup says so.
image_second="$work/image-second"
record_node_targets_before_image "$FAKE_ROOT" "$image_second" >/dev/null 2>&1
printf '#!/bin/sh\necho replaced\n' > "$FAKE_ROOT/usr/local/bin/xray"
replaced=$(digest "$FAKE_ROOT/usr/local/bin/xray")
copy=$(python3 - "$image_second/manifest.json" <<'COPY_OF'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as stream:
    data = json.load(stream)
print((data.get("targets") or {}).get("/usr/local/bin/xray", {}).get("copy") or "")
COPY_OF
)
printf 'tampered\n' > "$image_second/$copy"
restore_node_targets_before_image "$FAKE_ROOT" "$image_second" >/dev/null 2>"$work/corrupt.err"
corrupt_rc=$?
report corrupted_copy_preserved "$([[ "$corrupt_rc" -ne 0 && "$(digest "$FAKE_ROOT/usr/local/bin/xray")" == "$replaced" ]] && echo 1 || echo 0)"

exit 0
"""


def _function_body(path: Path, signature: str) -> str:
    """The function as the product ships it, sliced out of its own file."""
    text = path.read_text(encoding="utf-8")
    start = text.index(signature)
    end = text.index("\n}\n", start) + len("\n}\n")
    return text[start:end]


def guard_functions(path: Path = None) -> str:
    """The shipped functions the case drives, in the order they appear."""
    source = path or NODE_INSTALLER
    return "".join(_function_body(source, signature) for signature in _FUNCTION_SIGNATURES)


def block_body(path: Path = None) -> str:
    """The one heredoc the payload and the rollback script must agree on."""
    source = (path or NODE_INSTALLER).read_text(encoding="utf-8")
    start = source.index("<<'NODE_TARGETS_PY'\n") + len("<<'NODE_TARGETS_PY'\n")
    end = source.index("\nNODE_TARGETS_PY\n", start)
    return source[start:end]


def driver_script(path: Path = None) -> str:
    """A scratch host, the shipped inventory functions, and the states they decide."""
    return (
        "set -u\n"
        "work=$(mktemp -d)\n"
        "trap 'rm -rf \"$work\"' EXIT\n\n"
        + guard_functions(path)
        + "\n"
        + _SCENARIOS
    )


def _facts(result: Any, keys: List[str]) -> Dict[str, bool]:
    """The probe's ``key=1`` lines, read back as the facts the case asserts."""
    require(CASE_ID, result.returncode == 0,
            f"the mutation-targets probe exited {result.returncode}: "
            f"{(result.stderr or '').strip()[-400:]}")
    values: Dict[str, str] = {}
    for line in (result.stdout or "").splitlines():
        key, separator, value = line.partition("=")
        if separator:
            values[key.strip()] = value.strip()
    missing = [key for key in keys if key not in values]
    require(CASE_ID, not missing,
            f"the mutation-targets probe reported nothing for {', '.join(missing)}")
    return {key: values[key] == "1" for key in keys}


def _refuse(evidence: Dict[str, bool]) -> None:
    refused = [_SENTENCES[key] for key, fact in evidence.items() if not fact]
    if refused:
        raise AssertionError(f"{CASE_ID}: " + "; ".join(refused))


EVIDENCE = (
    "image_is_per_transaction",
    "capture_mutates_nothing",
    "image_names_every_target",
    "image_calls_no_present_path_absent",
    "image_keeps_pre_existing_bytes",
    "image_keeps_pre_existing_metadata",
    "image_keeps_pre_existing_link",
    "image_keeps_pre_existing_directory",
    "image_mode_is_private",
    "existing_image_refused",
    "created_paths_removed",
    "changed_created_path_preserved",
    "unrecorded_paths_preserved",
    "pre_existing_file_restored",
    "pre_existing_metadata_restored",
    "pre_existing_link_restored",
    "missing_image_preserves_everything",
    "corrupted_copy_preserved",
    "incomplete_is_reported",
)


REAL_ACCIDENT_EVIDENCE = (
    "real_installer_failed",
    "real_compensation_completed",
    "real_created_target_removed",
    "real_created_sysctl_removed",
    "real_pre_existing_file_restored",
    "real_pre_existing_file_mode_restored",
    "real_pre_existing_stream_preserved",
    "real_pre_existing_log_preserved",
    "real_pre_existing_directory_preserved",
    "real_foreign_resource_preserved",
    "real_firewall_restored",
    "real_secret_not_in_output",
)

_REAL_ACME_CONF_PATH = "/etc/nginx/conf.d/00-node-acme-challenge.conf"
_REAL_STREAM_PATH = "/etc/nginx/stream-enabled/gowave-node-stream.conf"
_REAL_LOG_PATH = "/etc/nginx/conf.d/00-gowave-node-log-formats.conf"
_REAL_XRAY_PATH = "/usr/local/bin/xray"
_REAL_FOREIGN_PATH = "/etc/nginx/foreign-keep.conf"
_REAL_RECORD_PATH = "/var/lib/gowave-auto-nginx/node-install-ownership.json"
_REAL_ACME_SENTINEL = "# old node acme challenge sentinel\n"
_REAL_STREAM_SENTINEL = "# old node stream sentinel\n"
_REAL_LOG_SENTINEL = "# old node log formats sentinel\n"
_REAL_XRAY_SENTINEL = "#!/bin/sh\necho old-xray-sentinel\n"
_REAL_FOREIGN_SENTINEL = "# foreign keep sentinel\n"


def _plant_real_accident_script() -> str:
    import hashlib
    import json
    import shlex

    def digest(text: str) -> str:
        return hashlib.sha256(text.encode("utf-8")).hexdigest()

    record = {
        "created_by_tx": True,
        "targets": {
            _REAL_ACME_CONF_PATH: {"kind": "file", "sha256": digest(_REAL_ACME_SENTINEL)},
            _REAL_STREAM_PATH: {"kind": "file", "sha256": digest(_REAL_STREAM_SENTINEL)},
            _REAL_LOG_PATH: {"kind": "file", "sha256": digest(_REAL_LOG_SENTINEL)},
            "/opt/remnanode": {"kind": "directory"},
            _REAL_XRAY_PATH: {"kind": "file", "sha256": digest(_REAL_XRAY_SENTINEL)},
        },
    }
    return (
        "set -Eeuo pipefail\n"
        "mkdir -p /etc/nginx/conf.d /etc/nginx/stream-enabled /usr/local/bin "
        "/var/lib/gowave-auto-nginx\n"
        f"printf '%s' {shlex.quote(_REAL_ACME_SENTINEL)} > {_REAL_ACME_CONF_PATH}\n"
        f"chmod 0640 {_REAL_ACME_CONF_PATH}\n"
        f"printf '%s' {shlex.quote(_REAL_STREAM_SENTINEL)} > {_REAL_STREAM_PATH}\n"
        f"chmod 0640 {_REAL_STREAM_PATH}\n"
        f"printf '%s' {shlex.quote(_REAL_LOG_SENTINEL)} > {_REAL_LOG_PATH}\n"
        f"chmod 0640 {_REAL_LOG_PATH}\n"
        "mkdir -p /opt/remnanode\n"
        "printf '127.0.0.2 acme-staging-v02.api.letsencrypt.org\\n' >> /etc/hosts\n"
        f"printf '%s' {shlex.quote(_REAL_XRAY_SENTINEL)} > {_REAL_XRAY_PATH}\n"
        f"chmod 0750 {_REAL_XRAY_PATH}\n"
        f"printf '%s' {shlex.quote(_REAL_FOREIGN_SENTINEL)} > {_REAL_FOREIGN_PATH}\n"
        f"chmod 0644 {_REAL_FOREIGN_PATH}\n"
        f"cat > {_REAL_RECORD_PATH} <<'RECORD'\n"
        f"{json.dumps(record, sort_keys=True)}\n"
        "RECORD\n"
        f"chmod 0600 {_REAL_RECORD_PATH}\n"
    )


def _read_real_accident_script() -> str:
    return (
        "set -u\n"
        "emit() { printf '%s=%s\\n' \"$1\" \"$2\"; }\n"
        "emit pre_existing_file_restored \"$(grep -qxF '# old node acme challenge sentinel' "
        f"{_REAL_ACME_CONF_PATH} && echo 1 || echo 0)\"\n"
        "emit pre_existing_file_mode_restored \"$([[ \"$(stat -c '%a' "
        f"{_REAL_ACME_CONF_PATH} 2>/dev/null)\" == 640 ]] && echo 1 || echo 0)\"\n"
        "emit pre_existing_stream_preserved \"$(grep -qxF '# old node stream sentinel' "
        f"{_REAL_STREAM_PATH} && echo 1 || echo 0)\"\n"
        "emit pre_existing_directory_preserved \"$([[ -d /opt/remnanode ]] && echo 1 || echo 0)\"\n"
        "emit pre_existing_stream_log_preserved \"$(grep -qxF '# old node log formats sentinel' "
        f"{_REAL_LOG_PATH} && echo 1 || echo 0)\"\n"
        "emit foreign_resource_preserved \"$(grep -qxF '# foreign keep sentinel' "
        f"{_REAL_FOREIGN_PATH} && echo 1 || echo 0)\"\n"
        "emit created_target_removed \"$([[ ! -e /var/www/gowave-auto-nginx/cover-reality ]] "
        "&& echo 1 || echo 0)\"\n"
        "emit created_sysctl_removed \"$([[ ! -e /etc/sysctl.d/99-gowave-node.conf ]] "
        "&& echo 1 || echo 0)\"\n"
        "emit firewall_restored \"$(ufw status 2>&1 | grep -qi 'Status: inactive' "
        "&& echo 1 || echo 0)\"\n"
        "exit 0\n"
    )


def _run_real_installer_accident(product: Any, case_id: str) -> Dict[str, Any]:
    import os
    import shutil
    import subprocess
    import tempfile
    from tools.podman_e2e import environment_gate

    topology = environment_gate._host_of(product, case_id)
    panel_ip = topology.podman.address(topology.target_name, topology.network)
    with environment_gate._gate_host(product, case_id, "own04-accident") as gate:
        planted = gate.ssh.run("bash -s", input_data=_plant_real_accident_script(), timeout=120)
        require(
            case_id,
            planted.returncode == 0,
            "the accident host could not be prepared: "
            f"{(planted.stderr or planted.stdout or '').strip()[-500:]}",
        )
        agent = subprocess.run(
            ["ssh-agent", "-s"], capture_output=True, text=True, timeout=30,
        )
        require(case_id, agent.returncode == 0,
                f"ssh-agent could not start: {(agent.stderr or agent.stdout or '')[-300:]}")
        agent_sock = ""
        for token in (agent.stdout or "").split(";"):
            if token.strip().startswith("SSH_AUTH_SOCK="):
                agent_sock = token.strip().split("=", 1)[1]
        require(case_id, bool(agent_sock), "ssh-agent printed no socket path")
        added = subprocess.run(
            ["ssh-add", gate.ssh.key_path], capture_output=True, text=True, timeout=30,
            env={**os.environ, "SSH_AUTH_SOCK": agent_sock},
        )
        require(case_id, added.returncode == 0,
                f"the accident key could not be added to ssh-agent: "
                f"{(added.stderr or added.stdout or '')[-300:]}")
        env = os.environ.copy()
        env.update({
                "SSH_AUTH_SOCK": agent_sock,
                "SSH_KNOWN_HOSTS": gate.ssh.known_hosts,
                "PANEL_IP": panel_ip,
                "PANEL_IPV6": "",
                "NODE_PORT": "3002",
                "SSH_PORT": "22",
                "NODE_DOMAIN": "node-own04.testbed.internal",
                "REALITY_DOMAIN": "reality-own04.testbed.internal",
                "ADMIN_EMAIL": "own04@testbed.internal",
                "SECRET_KEY": "U0VDUkVU",
                "GOWAVE_ACME_SERVER": "https://acme-staging-v02.api.letsencrypt.org/directory",
                "GOWAVE_ACME_TEST_MODE": "0",
                "GOWAVE_NODE_INTERACTIVE_DEPLOYMENT": "0",
                "GOWAVE_PODMAN_TEST_MODE": "0",
            })
        try:
            completed = subprocess.run(
                [
                    "bash", str(REPO_ROOT / "gowave-node-auto.sh"), "remote_payload",
                    gate.address, "22",
                    env["NODE_DOMAIN"], env["REALITY_DOMAIN"], "root",
                ],
                cwd=str(REPO_ROOT), env=env, capture_output=True, text=True, timeout=1800,
            )
        finally:
            subprocess.run(
                ["ssh-agent", "-k"], capture_output=True, text=True, timeout=30,
                env={**os.environ, "SSH_AUTH_SOCK": agent_sock},
            )
        output = (completed.stdout or "") + "\n" + (completed.stderr or "")
        readback = gate.ssh.run("bash -s", input_data=_read_real_accident_script(), timeout=120)
        require(
            case_id,
            readback.returncode == 0,
            f"the accident host could not be read back: {(readback.stderr or '').strip()[-500:]}",
        )
        values: Dict[str, bool] = {}
        for line in (readback.stdout or "").splitlines():
            key, separator, value = line.partition("=")
            if separator:
                values[key.strip()] = value.strip() == "1"
        return {
            "real_installer_failed": completed.returncode != 0,
            "real_compensation_completed": (
                "[ROLLBACK] Compensating rollback actions completed on node host." in output
            ),
            "real_created_target_removed": values.get("created_target_removed", False),
            "real_created_sysctl_removed": values.get("created_sysctl_removed", False),
            "real_pre_existing_file_restored": values.get("pre_existing_file_restored", False),
            "real_pre_existing_file_mode_restored": values.get(
                "pre_existing_file_mode_restored", False),
            "real_pre_existing_stream_preserved": values.get(
                "pre_existing_stream_preserved", False),
            "real_pre_existing_log_preserved": values.get(
                "pre_existing_stream_log_preserved", False),
            "real_pre_existing_directory_preserved": values.get(
                "pre_existing_directory_preserved", False),
            "real_foreign_resource_preserved": values.get("foreign_resource_preserved", False),
            "real_firewall_restored": values.get("firewall_restored", False),
            "real_secret_not_in_output": "U0VDUkVU" not in output,
        }


def case_panel_mutation_targets_are_restored(product: Any, run: Any) -> Dict[str, Any]:
    """OWN-04 on the AIO contour: the inventory functions run on the host they installed."""
    host_script = getattr(product, "host_script", None)
    if host_script is None:
        raise CaseBlocked(
            f"{CASE_ID}: this case needs the container the run installed, and this "
            "product exposes no way to run a script on it"
        )
    result = host_script(driver_script(), timeout=300)
    facts = _facts(result, list(EVIDENCE))
    evidence = {
        "image_is_per_transaction": facts["image_is_per_transaction"],
        "capture_mutates_nothing": facts["capture_mutates_nothing"],
        "image_names_every_target": facts["image_names_every_target"],
        "image_calls_no_present_path_absent": facts["image_calls_no_present_path_absent"],
        "image_keeps_pre_existing_bytes": facts["image_keeps_pre_existing_bytes"],
        "image_keeps_pre_existing_metadata": facts["image_keeps_pre_existing_metadata"],
        "image_keeps_pre_existing_link": facts["image_keeps_pre_existing_link"],
        "image_keeps_pre_existing_directory": facts["image_keeps_pre_existing_directory"],
        "image_mode_is_private": facts["image_mode_is_private"],
        "existing_image_refused": facts["existing_image_refused"],
        "created_paths_removed": facts["created_paths_removed"],
        "changed_created_path_preserved": facts["changed_created_path_preserved"],
        "unrecorded_paths_preserved": facts["unrecorded_paths_preserved"],
        "pre_existing_file_restored": facts["pre_existing_file_restored"],
        "pre_existing_metadata_restored": facts["pre_existing_metadata_restored"],
        "pre_existing_link_restored": facts["pre_existing_link_restored"],
        "missing_image_preserves_everything": facts["missing_image_preserves_everything"],
        "corrupted_copy_preserved": facts["corrupted_copy_preserved"],
        "incomplete_is_reported": facts["incomplete_is_reported"],
    }
    _refuse(evidence)
    accident = _run_real_installer_accident(product, CASE_ID)
    refused_accident = [key for key, fact in accident.items() if not fact]
    if refused_accident:
        raise AssertionError(
            f"{CASE_ID}: real installer accident did not restore the host: "
            + ", ".join(refused_accident)
        )
    evidence.update(accident)
    return evidence


def case_node_mutation_targets_are_restored(product: Any, run: Any) -> Dict[str, Any]:
    """OWN-04 on the multi-node contour: the inventory functions run on the Node."""
    host = getattr(product, "topology", None)
    if host is None or not getattr(host, "node_name", ""):
        raise CaseBlocked(
            f"{CASE_ID}: this case needs the node container the run created, and no "
            "topology with a node exists yet"
        )
    result = product.podman.exec_bash(host.node_name, driver_script(), check=False, timeout=300)
    facts = _facts(result, list(EVIDENCE))
    evidence = {
        "image_is_per_transaction": facts["image_is_per_transaction"],
        "capture_mutates_nothing": facts["capture_mutates_nothing"],
        "image_names_every_target": facts["image_names_every_target"],
        "image_calls_no_present_path_absent": facts["image_calls_no_present_path_absent"],
        "image_keeps_pre_existing_bytes": facts["image_keeps_pre_existing_bytes"],
        "image_keeps_pre_existing_metadata": facts["image_keeps_pre_existing_metadata"],
        "image_keeps_pre_existing_link": facts["image_keeps_pre_existing_link"],
        "image_keeps_pre_existing_directory": facts["image_keeps_pre_existing_directory"],
        "image_mode_is_private": facts["image_mode_is_private"],
        "existing_image_refused": facts["existing_image_refused"],
        "created_paths_removed": facts["created_paths_removed"],
        "changed_created_path_preserved": facts["changed_created_path_preserved"],
        "unrecorded_paths_preserved": facts["unrecorded_paths_preserved"],
        "pre_existing_file_restored": facts["pre_existing_file_restored"],
        "pre_existing_metadata_restored": facts["pre_existing_metadata_restored"],
        "pre_existing_link_restored": facts["pre_existing_link_restored"],
        "missing_image_preserves_everything": facts["missing_image_preserves_everything"],
        "corrupted_copy_preserved": facts["corrupted_copy_preserved"],
        "incomplete_is_reported": facts["incomplete_is_reported"],
    }
    _refuse(evidence)
    accident = _run_real_installer_accident(product, CASE_ID)
    refused_accident = [key for key, fact in accident.items() if not fact]
    if refused_accident:
        raise AssertionError(
            f"{CASE_ID}: real installer accident did not restore the host: "
            + ", ".join(refused_accident)
        )
    evidence.update(accident)
    return evidence
