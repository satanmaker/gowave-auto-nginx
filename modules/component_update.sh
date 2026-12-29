#!/usr/bin/env bash
# modules/component_update.sh - Separate, guarded maintenance updates for NGINX and Xray
set -Eeuo pipefail

_GOWAVE_COMP_UPDATE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
_GOWAVE_COMP_REPO_ROOT="$(cd "$_GOWAVE_COMP_UPDATE_DIR/.." && pwd)"
source "$_GOWAVE_COMP_UPDATE_DIR/os.sh"
source "$_GOWAVE_COMP_UPDATE_DIR/tempdir.sh"
source "$_GOWAVE_COMP_UPDATE_DIR/lock.sh"
source "$_GOWAVE_COMP_UPDATE_DIR/preflight.sh"
source "$_GOWAVE_COMP_UPDATE_DIR/i18n.sh"
source "$_GOWAVE_COMP_UPDATE_DIR/nginx_package.sh"
source "$_GOWAVE_COMP_UPDATE_DIR/xray_core.sh"

_COMPONENT_JOURNAL_FILE="${COMPONENT_JOURNAL_FILE:-${JOURNAL_FILE:-/var/lib/gowave-auto-nginx/recovery/journal.json}}"
_COMPONENT_STATE_FILE="${COMPONENT_STATE_FILE:-${STATE_FILE:-/var/lib/gowave-auto-nginx/state.json}}"
_COMPONENT_NODE_DIR="${COMPONENT_NODE_DIR:-/opt/gowave-node}"
_COMPONENT_NGINX_VERSION="${GOWAVE_PINNED_NGINX_VERSION:-1.30.9}"
_UUID_RE='^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$'

_component_is_uuid() {
    local val="${1:-}"
    [[ "$val" =~ $_UUID_RE ]]
}

_component_safe_ssh_token() {
    local val="${1:-}"
    [[ -n "$val" && "$val" != -* && "$val" != *$'\n'* && "$val" != *$'\r'* && "$val" != *[[:space:]]* ]]
}

_component_write_journal() {
    local component="$1"
    local target="$2"
    local state="$3"
    local from_version="$4"
    local to_version="$5"
    local snapshot_dir="${6:-}"
    local err_msg="${7:-}"
    local jfile="$_COMPONENT_JOURNAL_FILE"
    local jdir
    jdir="$(dirname "$jfile")"
    mkdir -p -- "$jdir"
    chmod 0700 -- "$jdir" 2>/dev/null || true

    PYTHONPATH="$_GOWAVE_COMP_REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}" python3 - \
        "$jfile" "$component" "$target" "$state" "$from_version" "$to_version" "$snapshot_dir" "$err_msg" <<'PY'
import sys
import time

from modules.recovery import write_journal_atomically

path, component, target, state, from_ver, to_ver, snapshot_dir, err_msg = sys.argv[1:9]
doc = {
    "op": "component_update",
    "state": state,
    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "component": component,
    "target": target,
    "from_version": from_ver or "unknown",
    "to_version": to_ver or "unknown",
}
if snapshot_dir:
    doc["snapshot_dir"] = snapshot_dir
if err_msg:
    doc["error"] = err_msg
write_journal_atomically(path, doc)
PY
}

_component_clear_journal() {
    local jfile="$_COMPONENT_JOURNAL_FILE"
    [[ -e "$jfile" ]] || return 0
    rm -f -- "$jfile"
    local parent
    parent="$(dirname "$jfile")"
    if [[ -d "$parent" ]]; then
        sync "$parent" 2>/dev/null || true
    fi
}

_component_check_journal_clear() {
    local jfile="$_COMPONENT_JOURNAL_FILE"
    [[ -e "$jfile" || -L "$jfile" ]] || return 0
    local reason=""
    if reason=$(PYTHONPATH="$_GOWAVE_COMP_REPO_ROOT${PYTHONPATH:+:$PYTHONPATH}" python3 - "$jfile" <<'PY'
import sys
from modules.recovery import is_journal_incomplete

incomplete, _data, reason = is_journal_incomplete(sys.argv[1])
if incomplete:
    print(reason or "incomplete transaction")
    sys.exit(1)
sys.exit(0)
PY
    ); then
        return 0
    fi
    tf component_update.journal_blocked "$jfile" >&2
    if [[ -n "$reason" ]]; then
        printf ' (%s)' "$reason" >&2
    fi
    printf '\n' >&2
    return 1
}

_component_create_snapshot_dir() {
    local component="$1"
    local recovery_dir
    recovery_dir="$(dirname "$_COMPONENT_JOURNAL_FILE")"
    mkdir -p -- "$recovery_dir"
    chmod 0700 -- "$recovery_dir" 2>/dev/null || true
    local snap_dir="${recovery_dir}/component-update-${component}-$(date +%s)-$$"
    mkdir -m 0700 -- "$snap_dir"
    printf '%s\n' "$snap_dir"
}

_component_remove_snapshot_dir() {
    local snap_dir="${1:-}"
    [[ -n "$snap_dir" && -d "$snap_dir" ]] || return 0
    local recovery_dir resolved_root resolved_snap
    recovery_dir="$(dirname "$_COMPONENT_JOURNAL_FILE")"
    resolved_root="$(realpath -m "$recovery_dir")"
    resolved_snap="$(realpath -m "$snap_dir")"
    if [[ "$resolved_snap" == "$resolved_root/"* && "$resolved_snap" != "$resolved_root" ]]; then
        rm -rf -- "$resolved_snap"
    fi
}

_component_lookup_node() {
    local node_uuid="$1"
    python3 - "$_COMPONENT_STATE_FILE" "$node_uuid" <<'PY'
import json
import sys

state_path, target_uuid = sys.argv[1:3]
try:
    with open(state_path, "r", encoding="utf-8") as handle:
        state = json.load(handle)
except OSError:
    sys.exit(2)
except ValueError:
    sys.exit(3)

nodes = state.get("nodes") or []
matches = []
if isinstance(nodes, list):
    for item in nodes:
        if isinstance(item, dict) and str(item.get("uuid") or "").lower() == target_uuid.lower():
            matches.append(item)
elif isinstance(nodes, dict):
    for key, item in nodes.items():
        if str(key).lower() == target_uuid.lower() and isinstance(item, dict):
            matches.append(item)
        elif isinstance(item, dict) and str(item.get("uuid") or "").lower() == target_uuid.lower():
            matches.append(item)

if len(matches) != 1:
    sys.exit(1)

node = matches[0]
local_uuid = str(state.get("localNodeUuid") or "").strip().lower()
host = str(node.get("address") or node.get("host") or node.get("ip") or "").strip()
is_local = (
    host == "127.0.0.1"
    or (bool(local_uuid) and str(node.get("uuid") or "").strip().lower() == local_uuid)
)
ssh_port = str(node.get("sshPort") or node.get("ssh_port") or "").strip()
ssh_user = str(node.get("sshUser") or node.get("ssh_user") or "").strip()
binding_raw = node.get("machineBinding") if node.get("machineBinding") is not None else node.get("machine_binding")
binding_digest = ""
if isinstance(binding_raw, dict):
    binding_digest = str(binding_raw.get("digest") or "").strip().lower()
elif isinstance(binding_raw, str):
    binding_digest = binding_raw.strip().lower()
known_hosts = str(node.get("knownHosts") or node.get("knownHostsPath") or node.get("known_hosts_path") or "").strip()
print("\x1f".join([
    "1" if is_local else "0",
    host,
    ssh_port,
    ssh_user,
    binding_digest,
    known_hosts,
]))
PY
}

_component_usage() {
    local expected_cmd="$1"
    if [[ "$expected_cmd" == "nginx" ]]; then
        printf '%s\n' "$(t component_update.usage_nginx)" >&2
    else
        printf '%s\n' "$(t component_update.usage_xray)" >&2
    fi
}

_component_confirm() {
    local component="$1"
    local target="$2"
    local current_ver="$3"
    local target_ver="$4"
    local auto_yes="$5"

    tf component_update.summary "$component" "$target" "$current_ver" "$target_ver"
    printf '\n'
    if (( auto_yes == 1 )); then
        return 0
    fi
    if [[ ! -t 0 ]]; then
        printf '%s\n' "$(t component_update.no_tty)" >&2
        return 2
    fi
    local answer=""
    read -r -p "$(t component_update.confirm)" answer || return 1
    case "${answer,,}" in
        y|yes|д|да) return 0 ;;
        *)
            printf '%s\n' "$(t component_update.cancelled)" >&2
            return 1
            ;;
    esac
}

_component_require_tty_or_yes() {
    local auto_yes="$1"
    if (( auto_yes == 0 )) && [[ ! -t 0 ]]; then
        printf '%s\n' "$(t component_update.no_tty)" >&2
        return 2
    fi
    return 0
}

_component_parse_update_args() {
    local expected_cmd="$1"
    shift || true
    local subcmd="${1:-}"
    if [[ "$subcmd" != "update" ]]; then
        _component_usage "$expected_cmd"
        return 2
    fi
    shift || true
    local target="" auto_yes=0 ssh_user="" ssh_port="" ssh_key=""
    while [[ $# -gt 0 ]]; do
        local arg="$1"
        case "$arg" in
            --yes|-y)
                auto_yes=1
                shift
                ;;
            --ssh-user)
                if [[ $# -lt 2 ]]; then
                    tf component_update.missing_option_value "--ssh-user" >&2
                    printf '\n' >&2
                    return 2
                fi
                ssh_user="$2"
                shift 2
                ;;
            --ssh-port)
                if [[ $# -lt 2 ]]; then
                    tf component_update.missing_option_value "--ssh-port" >&2
                    printf '\n' >&2
                    return 2
                fi
                ssh_port="$2"
                shift 2
                ;;
            --ssh-key)
                if [[ $# -lt 2 ]]; then
                    tf component_update.missing_option_value "--ssh-key" >&2
                    printf '\n' >&2
                    return 2
                fi
                ssh_key="$2"
                shift 2
                ;;
            --*)
                tf component_update.unknown_option "$arg" >&2
                printf '\n' >&2
                return 2
                ;;
            *)
                if [[ -n "$target" ]]; then
                    tf component_update.extra_arg "$arg" >&2
                    printf '\n' >&2
                    return 2
                fi
                target="$arg"
                shift
                ;;
        esac
    done
    if [[ -z "$target" ]]; then
        _component_usage "$expected_cmd"
        return 2
    fi
    if [[ "$expected_cmd" == "nginx" ]]; then
        if [[ "$target" != "panel" ]] && ! _component_is_uuid "$target"; then
            tf component_update.invalid_target_nginx "$target" >&2
            printf '\n' >&2
            return 2
        fi
    else
        if ! _component_is_uuid "$target"; then
            tf component_update.invalid_target_xray "$target" >&2
            printf '\n' >&2
            return 2
        fi
    fi
    if [[ -n "$ssh_user" ]] && ! _component_safe_ssh_token "$ssh_user"; then
        tf component_update.invalid_ssh_arg "--ssh-user" >&2
        printf '\n' >&2
        return 2
    fi
    if [[ -n "$ssh_port" ]] && { [[ ! "$ssh_port" =~ ^[0-9]+$ ]] || (( ssh_port < 1 || ssh_port > 65535 )); }; then
        tf component_update.invalid_ssh_arg "--ssh-port" >&2
        printf '\n' >&2
        return 2
    fi
    if [[ -n "$ssh_key" && ( "$ssh_key" == -* || ! -r "$ssh_key" ) ]]; then
        tf component_update.invalid_ssh_arg "--ssh-key" >&2
        printf '\n' >&2
        return 2
    fi
    _COMP_PARSED_TARGET="$target"
    _COMP_PARSED_YES="$auto_yes"
    _COMP_PARSED_SSH_USER="$ssh_user"
    _COMP_PARSED_SSH_PORT="$ssh_port"
    _COMP_PARSED_SSH_KEY="$ssh_key"
    return 0
}

_component_build_ssh_opts() {
    local host="$1"
    local port="$2"
    local user="$3"
    local known_hosts="$4"
    local ssh_key="${5:-}"
    _COMP_SSH_OPTS=()

    if ! _component_safe_ssh_token "$host"; then
        tf component_update.invalid_ssh_arg "host" >&2
        printf '\n' >&2
        return 1
    fi
    if ! _component_safe_ssh_token "$user"; then
        tf component_update.invalid_ssh_arg "--ssh-user" >&2
        printf '\n' >&2
        return 1
    fi
    if [[ ! "$port" =~ ^[0-9]+$ ]] || (( port < 1 || port > 65535 )); then
        tf component_update.invalid_ssh_arg "--ssh-port" >&2
        printf '\n' >&2
        return 1
    fi
    if [[ -n "$ssh_key" && ( "$ssh_key" == -* || ! -r "$ssh_key" ) ]]; then
        tf component_update.invalid_ssh_arg "--ssh-key" >&2
        printf '\n' >&2
        return 1
    fi

    local host_key="$host"
    if [[ "$port" != "22" ]]; then
        host_key="[$host]:$port"
    fi
    if [[ -z "$known_hosts" || ! -s "$known_hosts" ]] || ! ssh-keygen -F "$host_key" -f "$known_hosts" >/dev/null 2>&1; then
        tf component_update.known_hosts_missing "$host_key" "${known_hosts:-<unset>}" >&2
        printf '\n' >&2
        return 1
    fi

    _COMP_SSH_OPTS=(
        -T
        -o BatchMode=yes
        -o StrictHostKeyChecking=yes
        -o "UserKnownHostsFile=$known_hosts"
        -o ConnectTimeout=15
        -p "$port"
    )
    if [[ -n "$ssh_key" ]]; then
        _COMP_SSH_OPTS+=(-i "$ssh_key")
    fi
    return 0
}

_component_verify_remote_identity() {
    local host="$1"
    local user="$2"
    local expected_binding="$3"

    if [[ -z "$expected_binding" || ! "$expected_binding" =~ ^[0-9a-f]{64}$ ]]; then
        printf '%s\n' "$(t component_update.identity_missing)" >&2
        return 1
    fi

    local remote_mid=""
    remote_mid=$(ssh "${_COMP_SSH_OPTS[@]}" -- "${user}@${host}" \
        'cat /etc/machine-id 2>/dev/null || cat /var/lib/dbus/machine-id 2>/dev/null || true' \
        </dev/null 2>/dev/null) || {
        tf component_update.identity_failed "$host" >&2
        printf '\n' >&2
        return 1
    }
    remote_mid="${remote_mid//[[:space:]]/}"
    if [[ ! "$remote_mid" =~ ^[0-9a-f]{32}$ ]]; then
        tf component_update.identity_failed "$host" >&2
        printf '\n' >&2
        return 1
    fi
    local digest=""
    digest=$(printf 'gowave-node-binding-v1\n%s' "$remote_mid" | sha256sum | awk '{print $1}')
    if [[ "$digest" != "$expected_binding" ]]; then
        tf component_update.identity_mismatch "$host" >&2
        printf '\n' >&2
        return 1
    fi
    return 0
}

_component_restore_etc_nginx() {
    local backup_dir="$1"
    [[ -d "$backup_dir" ]] || return 1
    python3 - "$backup_dir" /etc/nginx <<'PY' || return 1
import os
import shutil
import stat
import sys

src, dst = sys.argv[1:3]
src_real = os.path.realpath(src)
dst_real = os.path.realpath(dst)
if src_real == dst_real or not os.path.isdir(src_real):
    raise SystemExit("invalid nginx backup directory")
os.makedirs(dst_real, exist_ok=True)


def remove_entry(path):
    st = os.lstat(path)
    if stat.S_ISDIR(st.st_mode) and not stat.S_ISLNK(st.st_mode):
        shutil.rmtree(path)
    else:
        os.unlink(path)


# Remove entries missing from snapshot or whose file type differs (file/symlink/dir).
for root, dirs, files in os.walk(dst_real, topdown=False):
    rel = os.path.relpath(root, dst_real)
    src_root = src_real if rel == "." else os.path.join(src_real, rel)
    for name in files + dirs:
        target = os.path.join(root, name)
        src_item = os.path.join(src_root, name)
        if (os.path.islink(target) or not os.path.lexists(src_item)
                or stat.S_IFMT(os.lstat(target).st_mode) != stat.S_IFMT(os.lstat(src_item).st_mode)):
            remove_entry(target)

shutil.copytree(src_real, dst_real, symlinks=True, dirs_exist_ok=True)
PY
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet nginx 2>/dev/null; then
        if nginx -t </dev/null >/dev/null 2>&1; then
            systemctl reload nginx </dev/null || true
        fi
    fi
}

_component_nginx_diag() {
    local nginx_bin="${1:-${NGINX_BINARY:-/usr/sbin/nginx}}"
    local pkg_ver="" proc_ver="none" tls_status="skipped"
    pkg_ver=$(dpkg-query -W -f='${Version}' nginx 2>/dev/null || echo "unknown")
    local exes=""
    exes=$(python3 - <<'PY'
import os
found = []
for name in os.listdir("/proc"):
    if not name.isdigit():
        continue
    try:
        with open(f"/proc/{name}/comm", "r", encoding="utf-8", errors="ignore") as h:
            if h.read().strip() != "nginx":
                continue
        found.append(os.readlink(f"/proc/{name}/exe"))
    except OSError:
        continue
print(" ".join(sorted(set(found))))
PY
    )
    if [[ -n "$exes" ]]; then
        local first_exe="${exes%% *}"
        proc_ver=$("$first_exe" -v 2>&1 | tr '\n' ' ' | sed 's/[[:space:]]*$//' || echo "unknown")
    fi
    tls_status=$(python3 - <<'PY'
import socket
import ssl
try:
    with socket.create_connection(("127.0.0.1", 443), timeout=3) as raw:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(raw, server_hostname="localhost"):
            print("ok")
except OSError as exc:
    print(f"error:{type(exc).__name__}")
PY
    )
    printf 'package=%s running=%s tls443=%s\n' "$pkg_ver" "$proc_ver" "$tls_status"
}

_component_validate_core_candidate() {
    local candidate="$1" node_dir="$2" helpers="$3"
    PYTHONPATH="$helpers" XRAY_LOCATION_ASSET="$node_dir" python3 - "$candidate" "$node_dir" <<'PY'
import json
from pathlib import Path
import subprocess
import sys
from geodata_refresh import read_node_internal_config

candidate, node_dir = sys.argv[1:]
config = Path(node_dir) / 'xray.json'
profiles = [json.dumps(read_node_internal_config()).encode()]
if config.is_file():
    profiles.append(config.read_bytes())
for profile in profiles:
    result = subprocess.run([candidate, 'run', '-test', '-format', 'json', '-config', 'stdin:'],
                            input=profile, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
    if result.returncode:
        sys.exit(1)
PY
}

_component_verify_live_core() {
    local core_bin="$1"
    local expected_ver="$2"
    if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files gowave-node.service >/dev/null 2>&1; then
        systemctl is-active --quiet gowave-node 2>/dev/null || return 1
    fi
    local reported=""
    reported=$("$core_bin" version </dev/null 2>/dev/null || true)
    core_version_matches "$reported" "$expected_ver" || return 1
    # Panel may ask the restarted Node for a core restart only on its next
    # connection poll; 15s rolled back a healthy switch on a live VPS.
    python3 - "$core_bin" "${3:-60}" <<'PY'
import os
import sys
import time

deadline = time.monotonic() + float(sys.argv[2])
while True:
    for name in os.listdir('/proc'):
        if not name.isdigit():
            continue
        try:
            if os.path.samefile(f'/proc/{name}/exe', sys.argv[1]):
                sys.exit(0)
        except OSError:
            continue
    if time.monotonic() >= deadline:
        sys.exit(1)
    time.sleep(0.25)
PY
}

_component_read_core_version() {
    local core_bin="$1"
    local raw="" ver=""
    if [[ ! -x "$core_bin" ]]; then
        printf 'not-installed\n'
        return 0
    fi
    raw=$("$core_bin" version </dev/null 2>/dev/null || true)
    ver=$(printf '%s\n' "$raw" | head -n 1 | awk '{print $2}')
    if [[ -z "$ver" ]]; then
        ver="unknown"
    fi
    printf '%s\n' "$ver"
}

_component_nginx_update_local() {
    local target="$1"
    local auto_yes="$2"

    detect_os || return 1
    local target_ver="${_COMPONENT_NGINX_VERSION}-1~${OS_CODENAME}"
    local current_ver=""
    current_ver=$(dpkg-query -W -f='${Version}' nginx 2>/dev/null || echo "not-installed")

    local confirm_rc=0
    _component_confirm "nginx" "$target" "$current_ver" "$target_ver" "$auto_yes" || confirm_rc=$?
    (( confirm_rc == 0 )) || return "$confirm_rc"

    if [[ "$current_ver" == "$target_ver" ]]; then
        if verify_nginx_running_binary "${NGINX_BINARY:-/usr/sbin/nginx}" 10 >/dev/null 2>&1; then
            tf component_update.already_current "nginx" "$target" "$target_ver"
            printf '\n'
            return 0
        fi
    fi

    local snap_dir=""
    snap_dir=$(_component_create_snapshot_dir "nginx") || return 1
    if [[ -d /etc/nginx ]]; then
        cp -a /etc/nginx "$snap_dir/nginx" || {
            _component_remove_snapshot_dir "$snap_dir"
            return 1
        }
    fi

    _component_write_journal "nginx" "$target" "COMPONENT_UPDATE_PREPARED" "$current_ver" "$target_ver" "$snap_dir" || {
        _component_remove_snapshot_dir "$snap_dir"
        return 1
    }
    _component_write_journal "nginx" "$target" "COMPONENT_UPDATE_APPLYING" "$current_ver" "$target_ver" "$snap_dir" || {
        _component_remove_snapshot_dir "$snap_dir"
        return 1
    }

    if ! install_pinned_nginx "$OS_ID" "$OS_CODENAME"; then
        local post_pkg=""
        post_pkg=$(dpkg-query -W -f='${Version}' nginx 2>/dev/null || echo "unknown")
        tf component_update.nginx_failed "$target" "$current_ver" "$target_ver" >&2
        printf '\n' >&2
        if [[ "$post_pkg" == "$current_ver" ]]; then
            _component_write_journal "nginx" "$target" "COMPONENT_UPDATE_ROLLED_BACK" "$current_ver" "$target_ver" "$snap_dir" "install_pinned_nginx failed before package change" || true
        else
            _component_write_journal "nginx" "$target" "COMPONENT_UPDATE_ROLLBACK_REQUIRED" "$current_ver" "$target_ver" "$snap_dir" "install_pinned_nginx failed after package version changed to $post_pkg" || true
        fi
        return 1
    fi

    local nginx_bin="${NGINX_BINARY:-/usr/sbin/nginx}"
    local switch_ok=1
    if systemctl is-active --quiet nginx 2>/dev/null; then
        if ! graceful_upgrade_nginx_process "$nginx_bin" 15; then
            switch_ok=0
        fi
    fi

    if (( switch_ok == 0 )) || ! verify_nginx_running_binary "$nginx_bin" 30; then
        if [[ -d "$snap_dir/nginx" ]]; then
            _component_restore_etc_nginx "$snap_dir/nginx" || true
        fi
        local diag_line=""
        diag_line=$(_component_nginx_diag "$nginx_bin" || echo "package=unknown running=unknown tls443=unknown")
        _component_write_journal "nginx" "$target" "COMPONENT_UPDATE_ROLLBACK_REQUIRED" "$current_ver" "$target_ver" "$snap_dir" "NGINX binary switch incomplete ($diag_line)" || true
        tf component_update.nginx_incomplete "$diag_line" "$_COMPONENT_JOURNAL_FILE" >&2
        printf '\n' >&2
        return 1
    fi

    _component_clear_journal
    _component_remove_snapshot_dir "$snap_dir"
    tf component_update.success "nginx" "$target" "$target_ver"
    printf '\n'
    return 0
}

cmd_nginx_update() {
    _component_parse_update_args "nginx" "$@" || return $?
    local target="$_COMP_PARSED_TARGET"
    local auto_yes="$_COMP_PARSED_YES"
    local cli_ssh_user="$_COMP_PARSED_SSH_USER"
    local cli_ssh_port="$_COMP_PARSED_SSH_PORT"
    local cli_ssh_key="$_COMP_PARSED_SSH_KEY"

    require_root "gowave-auto.sh nginx update" || return 1
    acquire_mutation_lock || return 1
    _component_check_journal_clear || return 1

    if [[ "$target" == "panel" ]]; then
        _component_nginx_update_local "panel" "$auto_yes"
        return $?
    fi

    local node_row=""
    node_row=$(_component_lookup_node "$target") || {
        tf component_update.node_missing "$target" >&2
        printf '\n' >&2
        return 1
    }
    local is_local="" host="" state_port="" state_user="" binding_digest="" state_known_hosts=""
    IFS=$'\x1f' read -r is_local host state_port state_user binding_digest state_known_hosts <<< "$node_row"
    if [[ "$is_local" == "1" ]]; then
        _component_nginx_update_local "$target" "$auto_yes"
        return $?
    fi

    _component_require_tty_or_yes "$auto_yes" || return $?

    local ssh_user="${cli_ssh_user:-${state_user:-root}}"
    local ssh_port="${cli_ssh_port:-${state_port:-22}}"
    local ssh_key="${cli_ssh_key:-${GOWAVE_SSH_KEY:-}}"
    local known_hosts="${state_known_hosts:-${SSH_KNOWN_HOSTS:-/root/.ssh/known_hosts}}"

    _component_build_ssh_opts "$host" "$ssh_port" "$ssh_user" "$known_hosts" "$ssh_key" || return 1
    _component_verify_remote_identity "$host" "$ssh_user" "$binding_digest" || return 1

    local current_ver="" remote_codename=""
    current_ver=$(ssh "${_COMP_SSH_OPTS[@]}" -- "${ssh_user}@${host}" \
        "dpkg-query -W -f='\${Version}' nginx 2>/dev/null || echo not-installed" </dev/null 2>/dev/null || true)
    [[ -n "$current_ver" ]] || current_ver="unknown"

    if ! remote_codename=$(ssh "${_COMP_SSH_OPTS[@]}" -- "${ssh_user}@${host}" \
        '. /etc/os-release && printf "%s" "${VERSION_CODENAME:-}"' </dev/null 2>/dev/null) || [[ -z "$remote_codename" ]]; then
        tf component_update.remote_codename_failed "$host" >&2
        printf '\n' >&2
        return 1
    fi
    local target_ver="${_COMPONENT_NGINX_VERSION}-1~${remote_codename}"

    local confirm_rc=0
    _component_confirm "nginx" "$target" "$current_ver" "$target_ver" "$auto_yes" || confirm_rc=$?
    (( confirm_rc == 0 )) || return "$confirm_rc"

    if [[ "$current_ver" == "$target_ver" ]]; then
        if {
            printf '#!/usr/bin/env bash\nset -Eeuo pipefail\n'
            cat "$_GOWAVE_COMP_UPDATE_DIR/nginx_package.sh"
            printf '\nverify_nginx_running_binary /usr/sbin/nginx 5 >/dev/null 2>&1\n'
        } | ssh "${_COMP_SSH_OPTS[@]}" -- "${ssh_user}@${host}" 'bash -s' >/dev/null 2>&1; then
            tf component_update.already_current "nginx" "$target" "$target_ver"
            printf '\n'
            return 0
        fi
    fi

    _component_write_journal "nginx" "$target" "COMPONENT_UPDATE_PREPARED" "$current_ver" "$target_ver" "" || return 1
    _component_write_journal "nginx" "$target" "COMPONENT_UPDATE_APPLYING" "$current_ver" "$target_ver" "" || return 1

    local remote_log_dir="" remote_log=""
    remote_log_dir=$(mktemp -d "${TMPDIR:-/tmp}/gowave-nginx-remote-XXXXXX")
    track_temp_dir "$remote_log_dir"
    remote_log="$remote_log_dir/stderr.log"
    local remote_rc=0
    {
        printf '#!/usr/bin/env bash\nset -Eeuo pipefail\n'
        cat "$_GOWAVE_COMP_UPDATE_DIR/nginx_package.sh"
        declare -f _component_restore_etc_nginx
        cat <<'REMOTE_SH'
emit_remote_diag() {
    local pkg_ver="" proc_ver="none" tls_status="skipped"
    pkg_ver=$(dpkg-query -W -f='${Version}' nginx 2>/dev/null || echo "unknown")
    local first_exe=""
    first_exe=$(python3 - <<'PY'
import os
found = []
for name in os.listdir("/proc"):
    if not name.isdigit():
        continue
    try:
        with open(f"/proc/{name}/comm", "r", encoding="utf-8", errors="ignore") as h:
            if h.read().strip() != "nginx":
                continue
        found.append(os.readlink(f"/proc/{name}/exe"))
    except OSError:
        continue
print(sorted(set(found))[0] if found else "")
PY
    )
    [[ -n "$first_exe" ]] && proc_ver=$("$first_exe" -v 2>&1 | tr '\n' ' ' | sed 's/[[:space:]]*$//' || echo "unknown")
    tls_status=$(python3 - <<'PY'
import socket, ssl
try:
    with socket.create_connection(("127.0.0.1", 443), timeout=3) as raw:
        ctx = ssl.create_default_context()
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        with ctx.wrap_socket(raw, server_hostname="localhost"):
            print("ok")
except OSError as exc:
    print(f"error:{type(exc).__name__}")
PY
    )
    printf 'REMOTE_DIAG:package=%s running=%s tls443=%s\n' "$pkg_ver" "$proc_ver" "$tls_status" >&2
}
. /etc/os-release
[[ -n "${VERSION_CODENAME:-}" ]] || { echo "Error: VERSION_CODENAME missing in /etc/os-release" >&2; exit 10; }
before_pkg=$(dpkg-query -W -f='${Version}' nginx 2>/dev/null || echo "not-installed")
snap_dir="/var/lib/gowave-auto-nginx/recovery/component-update-nginx-$(date +%s)-$$"
mkdir -p -m 0700 -- "$snap_dir"
if [[ -d /etc/nginx ]]; then
    cp -a /etc/nginx "$snap_dir/nginx"
fi
echo "REMOTE_SNAP:$snap_dir" >&2
if ! install_pinned_nginx "$ID" "$VERSION_CODENAME"; then
    after_pkg=$(dpkg-query -W -f='${Version}' nginx 2>/dev/null || echo "unknown")
    _component_restore_etc_nginx "$snap_dir/nginx" || exit 13
    emit_remote_diag
    if [[ "$after_pkg" == "$before_pkg" ]]; then
        exit 11
    fi
    exit 13
fi
if systemctl is-active --quiet nginx 2>/dev/null; then
    if ! graceful_upgrade_nginx_process /usr/sbin/nginx 15; then
        _component_restore_etc_nginx "$snap_dir/nginx" || exit 13
        emit_remote_diag
        exit 12
    fi
fi
if ! verify_nginx_running_binary /usr/sbin/nginx 30; then
    _component_restore_etc_nginx "$snap_dir/nginx" || exit 13
    emit_remote_diag
    exit 13
fi
rm -rf -- "$snap_dir"
REMOTE_SH
    } | ssh "${_COMP_SSH_OPTS[@]}" -- "${ssh_user}@${host}" 'bash -s' 2>"$remote_log" || remote_rc=$?
    cat "$remote_log" >&2 || true

    if (( remote_rc != 0 )); then
        local remote_snap="" remote_diag=""
        remote_snap=$(sed -n 's/^REMOTE_SNAP://p' "$remote_log" | tail -n 1 || true)
        remote_diag=$(sed -n 's/^REMOTE_DIAG://p' "$remote_log" | tail -n 1 || true)
        release_temp_dir "$remote_log_dir"
        if (( remote_rc == 10 || remote_rc == 11 )); then
            _component_write_journal "nginx" "$target" "COMPONENT_UPDATE_ROLLED_BACK" "$current_ver" "$target_ver" "$remote_snap" "Remote NGINX failed before switch (rc=$remote_rc${remote_diag:+; $remote_diag})" || true
        else
            # rc=12/13, SSH rc=255 (connection lost mid-mutation), or any unexpected rc requires reconciliation.
            _component_write_journal "nginx" "$target" "COMPONENT_UPDATE_ROLLBACK_REQUIRED" "$current_ver" "$target_ver" "$remote_snap" "Remote NGINX update incomplete on $host (rc=$remote_rc${remote_diag:+; $remote_diag})" || true
        fi
        tf component_update.nginx_incomplete "${remote_diag:-ssh-rc=$remote_rc}" "$_COMPONENT_JOURNAL_FILE" >&2
        printf '\n' >&2
        return 1
    fi
    release_temp_dir "$remote_log_dir"

    _component_clear_journal
    tf component_update.success "nginx" "$target" "$target_ver"
    printf '\n'
    return 0
}

_component_restore_core_binary() {
    local backup_bin="$1"
    local core_bin="$2"
    local node_dir
    node_dir="$(dirname "$core_bin")"
    [[ -x "$backup_bin" ]] || return 1
    local staged="$node_dir/.rw-core.rollback.$$"
    install -m 0755 -- "$backup_bin" "$staged" || return 1
    sync "$staged" 2>/dev/null || true
    mv -f -- "$staged" "$core_bin" || { rm -f -- "$staged" || true; return 1; }
    sync "$node_dir" 2>/dev/null || true
    if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files gowave-node.service >/dev/null 2>&1; then
        systemctl restart gowave-node </dev/null || return 1
    fi
    return 0
}

_component_xray_update_local() {
    local target="$1"
    local auto_yes="$2"
    local node_dir="$_COMPONENT_NODE_DIR"
    local core_bin="$node_dir/rw-core"
    local target_ver="$GOWAVE_PINNED_XRAY_VERSION"

    local current_ver=""
    current_ver=$(_component_read_core_version "$core_bin")

    local confirm_rc=0
    _component_confirm "xray" "$target" "$current_ver" "$target_ver" "$auto_yes" || confirm_rc=$?
    (( confirm_rc == 0 )) || return "$confirm_rc"

    if [[ -x "$core_bin" ]] && _component_verify_live_core "$core_bin" "$target_ver" 0; then
        tf component_update.already_current "xray" "$target" "$target_ver"
        printf '\n'
        return 0
    fi

    local arch="" artifact=""
    arch=$(pinned_xray_arch) || return 1
    artifact=$(pinned_xray_artifact "$target_ver" "$arch") || return 1
    local url="${artifact% *}"
    local digest="${artifact##* }"

    local scratch=""
    scratch=$(mktemp -d "${TMPDIR:-/tmp}/gowave-xray-update-XXXXXX")
    track_temp_dir "$scratch"

    # Stage candidate binary and verify profile compatibility before replacing live core.
    local stage_dir="$scratch/stage"
    mkdir -p "$stage_dir"
    if ! pinned_xray_deliver "$scratch" "$stage_dir" "$url" "$digest"; then
        release_temp_dir "$scratch"
        return 1
    fi
    local candidate_bin="$stage_dir/rw-core"
    if ! _component_validate_core_candidate "$candidate_bin" "$node_dir" "$_GOWAVE_COMP_UPDATE_DIR"; then
        tf component_update.xray_profile_rejected "$target" "$target_ver" >&2
        printf '\n' >&2
        release_temp_dir "$scratch"
        return 1
    fi

    local snap_dir=""
    snap_dir=$(_component_create_snapshot_dir "xray") || {
        release_temp_dir "$scratch"
        return 1
    }
    local backup_bin="$snap_dir/rw-core.prev"
    if [[ -x "$core_bin" ]]; then
        cp -a "$core_bin" "$backup_bin" || {
            _component_remove_snapshot_dir "$snap_dir"
            release_temp_dir "$scratch"
            return 1
        }
    fi

    _component_write_journal "xray" "$target" "COMPONENT_UPDATE_PREPARED" "$current_ver" "$target_ver" "$snap_dir" || {
        _component_remove_snapshot_dir "$snap_dir"
        release_temp_dir "$scratch"
        return 1
    }
    _component_write_journal "xray" "$target" "COMPONENT_UPDATE_APPLYING" "$current_ver" "$target_ver" "$snap_dir" || {
        _component_remove_snapshot_dir "$snap_dir"
        release_temp_dir "$scratch"
        return 1
    }

    local staged="$node_dir/.rw-core.update.$$"
    if ! install -m 0755 -- "$candidate_bin" "$staged"; then
        _component_write_journal "xray" "$target" "COMPONENT_UPDATE_ROLLED_BACK" "$current_ver" "$target_ver" "$snap_dir" "failed to stage candidate rw-core" || true
        release_temp_dir "$scratch"
        return 1
    fi
    sync "$staged" 2>/dev/null || true
    if ! mv -f -- "$staged" "$core_bin"; then
        rm -f -- "$staged" || true
        _component_write_journal "xray" "$target" "COMPONENT_UPDATE_ROLLED_BACK" "$current_ver" "$target_ver" "$snap_dir" "failed to replace rw-core" || true
        release_temp_dir "$scratch"
        return 1
    fi
    sync "$node_dir" 2>/dev/null || true
    release_temp_dir "$scratch"

    local switch_err=""
    if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files gowave-node.service >/dev/null 2>&1; then
        if ! systemctl restart gowave-node </dev/null; then
            switch_err="systemctl restart gowave-node failed"
        fi
    fi

    if [[ -z "$switch_err" ]]; then
        if ! _component_verify_live_core "$core_bin" "$target_ver"; then
            switch_err="post-switch live rw-core verification failed"
        fi
    fi

    if [[ -n "$switch_err" ]]; then
        if [[ -x "$backup_bin" ]] && _component_restore_core_binary "$backup_bin" "$core_bin" &&
            _component_verify_live_core "$core_bin" "$current_ver"; then
            _component_write_journal "xray" "$target" "COMPONENT_UPDATE_ROLLED_BACK" "$current_ver" "$target_ver" "$snap_dir" "$switch_err; previous rw-core restored" || true
        else
            _component_write_journal "xray" "$target" "COMPONENT_UPDATE_ROLLBACK_REQUIRED" "$current_ver" "$target_ver" "$snap_dir" "$switch_err; automatic rollback failed" || true
        fi
        tf component_update.xray_failed "$target" "$_COMPONENT_JOURNAL_FILE" >&2
        printf '\n' >&2
        return 1
    fi

    _component_clear_journal
    _component_remove_snapshot_dir "$snap_dir"
    tf component_update.success "xray" "$target" "$target_ver"
    printf '\n'
    return 0
}

cmd_xray_update() {
    _component_parse_update_args "xray" "$@" || return $?
    local target="$_COMP_PARSED_TARGET"
    local auto_yes="$_COMP_PARSED_YES"
    local cli_ssh_user="$_COMP_PARSED_SSH_USER"
    local cli_ssh_port="$_COMP_PARSED_SSH_PORT"
    local cli_ssh_key="$_COMP_PARSED_SSH_KEY"

    require_root "gowave-auto.sh xray update" || return 1
    acquire_mutation_lock || return 1
    _component_check_journal_clear || return 1

    local node_row=""
    node_row=$(_component_lookup_node "$target") || {
        tf component_update.node_missing "$target" >&2
        printf '\n' >&2
        return 1
    }
    local is_local="" host="" state_port="" state_user="" binding_digest="" state_known_hosts=""
    IFS=$'\x1f' read -r is_local host state_port state_user binding_digest state_known_hosts <<< "$node_row"
    if [[ "$is_local" == "1" ]]; then
        _component_xray_update_local "$target" "$auto_yes"
        return $?
    fi

    _component_require_tty_or_yes "$auto_yes" || return $?

    local ssh_user="${cli_ssh_user:-${state_user:-root}}"
    local ssh_port="${cli_ssh_port:-${state_port:-22}}"
    local ssh_key="${cli_ssh_key:-${GOWAVE_SSH_KEY:-}}"
    local known_hosts="${state_known_hosts:-${SSH_KNOWN_HOSTS:-/root/.ssh/known_hosts}}"

    _component_build_ssh_opts "$host" "$ssh_port" "$ssh_user" "$known_hosts" "$ssh_key" || return 1
    _component_verify_remote_identity "$host" "$ssh_user" "$binding_digest" || return 1

    local current_ver=""
    current_ver=$(ssh "${_COMP_SSH_OPTS[@]}" -- "${ssh_user}@${host}" \
        "if [[ -x /opt/gowave-node/rw-core ]]; then raw=\$(/opt/gowave-node/rw-core version </dev/null 2>/dev/null || true); ver=\$(printf '%s\n' \"\$raw\" | head -n 1 | awk '{print \$2}'); printf '%s\n' \"\${ver:-unknown}\"; else echo not-installed; fi" \
        </dev/null 2>/dev/null || true)
    [[ -n "$current_ver" ]] || current_ver="unknown"
    local target_ver="$GOWAVE_PINNED_XRAY_VERSION"

    local confirm_rc=0
    _component_confirm "xray" "$target" "$current_ver" "$target_ver" "$auto_yes" || confirm_rc=$?
    (( confirm_rc == 0 )) || return "$confirm_rc"

    if ssh "${_COMP_SSH_OPTS[@]}" -- "${ssh_user}@${host}" \
        "TARGET_VER=$(printf '%q' "$target_ver") bash -s" </dev/null >/dev/null 2>&1 <<'CHECK_SH'
set -Eeuo pipefail
core_bin="/opt/gowave-node/rw-core"
[[ -x "$core_bin" ]] || exit 1
reported=$("$core_bin" version </dev/null 2>/dev/null || true)
found=0
for tok in $reported; do
    [[ "$tok" == "$TARGET_VER" ]] && found=1
done
(( found == 1 )) || exit 1
if command -v systemctl >/dev/null 2>&1 && systemctl list-unit-files gowave-node.service >/dev/null 2>&1; then
    systemctl is-active --quiet gowave-node 2>/dev/null || exit 1
fi
python3 - "$core_bin" <<'PY'
import os, sys
expected = os.path.realpath(sys.argv[1])
for name in os.listdir("/proc"):
    if not name.isdigit():
        continue
    try:
        if os.readlink(f"/proc/{name}/exe") == expected:
            sys.exit(0)
    except OSError:
        continue
sys.exit(1)
PY
CHECK_SH
    then
        tf component_update.already_current "xray" "$target" "$target_ver"
        printf '\n'
        return 0
    fi

    _component_write_journal "xray" "$target" "COMPONENT_UPDATE_PREPARED" "$current_ver" "$target_ver" "" || return 1
    _component_write_journal "xray" "$target" "COMPONENT_UPDATE_APPLYING" "$current_ver" "$target_ver" "" || return 1

    local remote_log_dir="" remote_log=""
    remote_log_dir=$(mktemp -d "${TMPDIR:-/tmp}/gowave-xray-remote-XXXXXX")
    track_temp_dir "$remote_log_dir"
    remote_log="$remote_log_dir/stderr.log"
    local remote_rc=0
    {
        printf '#!/usr/bin/env bash\nset -Eeuo pipefail\n'
        printf 'TARGET_VER=%q\n' "$target_ver"
        cat "$_GOWAVE_COMP_UPDATE_DIR/tempdir.sh"
        cat "$_GOWAVE_COMP_UPDATE_DIR/artifact.sh"
        cat "$_GOWAVE_COMP_UPDATE_DIR/os.sh"
        cat "$_GOWAVE_COMP_UPDATE_DIR/xray_core.sh"
        declare -f _component_validate_core_candidate _component_verify_live_core _component_read_core_version _component_restore_core_binary
        printf "write_geodata_reader() { cat <<'GEODATA_READER'\n"
        cat "$_GOWAVE_COMP_UPDATE_DIR/geodata_refresh.py"
        printf '\nGEODATA_READER\n}\n'
        cat <<'REMOTE_SH'
node_dir="/opt/gowave-node"
core_bin="$node_dir/rw-core"
arch=$(pinned_xray_arch) || exit 10
artifact=$(pinned_xray_artifact "$TARGET_VER" "$arch") || exit 10
url="${artifact% *}"
digest="${artifact##* }"

scratch=$(mktemp -d "${TMPDIR:-/tmp}/gowave-xray-update-XXXXXX")
track_temp_dir "$scratch"
stage_dir="$scratch/stage"
mkdir -p "$stage_dir"
pinned_xray_deliver "$scratch" "$stage_dir" "$url" "$digest" || exit 10
candidate_bin="$stage_dir/rw-core"
write_geodata_reader >"$scratch/geodata_refresh.py"
if ! _component_validate_core_candidate "$candidate_bin" "$node_dir" "$scratch"; then
    echo "Error: candidate Xray $TARGET_VER could not validate the node configuration" >&2
    exit 10
fi

snap_dir="/var/lib/gowave-auto-nginx/recovery/component-update-xray-$(date +%s)-$$"
mkdir -p -m 0700 -- "$snap_dir"
backup_bin="$snap_dir/rw-core.prev"
if [[ -x "$core_bin" ]]; then
    cp -a "$core_bin" "$backup_bin" || exit 10
fi
echo "REMOTE_SNAP:$snap_dir" >&2

staged="$node_dir/.rw-core.update.$$"
install -m 0755 -- "$candidate_bin" "$staged" || exit 10
sync "$staged" 2>/dev/null || true
mv -f -- "$staged" "$core_bin" || { rm -f -- "$staged" || true; exit 10; }
sync "$node_dir" 2>/dev/null || true

if ! systemctl restart gowave-node </dev/null || ! _component_verify_live_core "$core_bin" "$TARGET_VER"; then
    _component_restore_core_binary "$backup_bin" "$core_bin" || exit 13
    previous_ver=$(_component_read_core_version "$backup_bin") || exit 13
    _component_verify_live_core "$core_bin" "$previous_ver" || exit 13
    exit 12
fi
reported=$("$core_bin" version </dev/null 2>/dev/null || true)
rm -rf -- "$snap_dir"
printf '%s\n' "$reported"
REMOTE_SH
    } | ssh "${_COMP_SSH_OPTS[@]}" -- "${ssh_user}@${host}" 'bash -s' 2>"$remote_log" || remote_rc=$?
    cat "$remote_log" >&2 || true

    if (( remote_rc != 0 )); then
        local remote_snap=""
        remote_snap=$(sed -n 's/^REMOTE_SNAP://p' "$remote_log" | tail -n 1 || true)
        release_temp_dir "$remote_log_dir"
        if (( remote_rc == 10 || remote_rc == 12 )); then
            _component_write_journal "xray" "$target" "COMPONENT_UPDATE_ROLLED_BACK" "$current_ver" "$target_ver" "$remote_snap" "Remote Xray update did not switch (rc=$remote_rc)" || true
        else
            # SSH rc=255 or rc=13 or unexpected rc requires operator reconciliation.
            _component_write_journal "xray" "$target" "COMPONENT_UPDATE_ROLLBACK_REQUIRED" "$current_ver" "$target_ver" "$remote_snap" "Remote Xray update failed without confirmed rollback (rc=$remote_rc)" || true
        fi
        tf component_update.xray_failed "$target" "$_COMPONENT_JOURNAL_FILE" >&2
        printf '\n' >&2
        return 1
    fi
    release_temp_dir "$remote_log_dir"

    _component_clear_journal
    tf component_update.success "xray" "$target" "$target_ver"
    printf '\n'
    return 0
}

menu_nginx_update_action() {
    local target=""
    read -r -p "$(t menu.prompt.nginx_target)" target || return 1
    target="${target:-panel}"
    cmd_nginx_update update "$target"
}

menu_xray_update_action() {
    local target=""
    read -r -p "$(t menu.prompt.xray_target)" target || return 1
    cmd_xray_update update "$target"
}
