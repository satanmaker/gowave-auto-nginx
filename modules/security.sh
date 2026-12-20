#!/usr/bin/env bash
# modules/security.sh - Host security, firewall, swap, BBR, and log rotation
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
MANAGED_SECURITY_PY="${SCRIPT_DIR}/assets/security/managed.py"
source "${SCRIPT_DIR}/modules/firewall.sh"
source "${SCRIPT_DIR}/modules/tempdir.sh"

configure_ssh_and_fail2ban() {
    echo "Configuring non-destructive SSH inspection and Fail2ban..."
    python3 "$MANAGED_SECURITY_PY" --configure-fail2ban
}

configure_dot() {
    local policy="${GOWAVE_DOT_POLICY:-best-effort}"
    local output status
    _DOT_RECOVERY=unknown
    case "$policy" in
        off|best-effort|required) ;;
        *)
            echo "Error: unsupported DNS-over-TLS policy '$policy'; expected off, best-effort or required." >&2
            return 1
            ;;
    esac
    echo "Configuring DNS-over-TLS policy: $policy..."
    if output=$(GOWAVE_DOT_POLICY="$policy" python3 "$MANAGED_SECURITY_PY" --prepare-dns); then
        printf '%s\n' "$output"
        _DOT_RECOVERY=not-needed
        return 0
    fi
    printf '%s\n' "$output"
    status=$(printf '%s' "$output" | python3 -c 'import json,sys
try:
    print(json.load(sys.stdin).get("status", ""))
except Exception:
    print("")' 2>/dev/null || true)
    # Only a verified rollback may be tolerated, and only when the operator did
    # not ask for DoT as a hard requirement: the host then keeps working
    # resolution without it, and the run reports the control as failed.
    if [[ "$policy" != "required" && "$status" == "failed_rolled_back" ]]; then
        _DOT_RECOVERY=verified
        echo "Warning: DNS-over-TLS was not applied; the original resolver state was restored and verified, so the deployment continues without it." >&2
        return 0
    fi
    echo "Fatal: DNS-over-TLS policy '$policy' was not applied and the resolver rollback was not verified." >&2
    return 1
}

write_security_report() {
    # One report per host, produced from effective state rather than from the
    # steps that configured it: the helper reads the firewall, the jail, the
    # update schedule and the resolver back before it writes anything, so a
    # control that drifted since it was configured is reported failed.
    local role="${1:-}"
    local node_port="${2-}"
    local panel_sources="${3:-}"
    local ipv6="${4:-false}"
    local dot_recovery="${5:-unknown}"
    local request output rc=0
    if [[ -z "$role" ]]; then
        echo "Error: a security report needs the host role." >&2
        return 1
    fi
    request=$(python3 -c 'import json,sys
role, port, sources, ipv6, recovery = sys.argv[1:6]
json.dump({"role": role,
           "node_port": int(port) if port else None,
           "panel_sources": [item for item in sources.split(",") if item],
           "ipv6": ipv6 == "true",
           "dot_recovery": recovery}, sys.stdout)' \
        "$role" "$node_port" "$panel_sources" "$ipv6" "$dot_recovery") || return 1
    # The report belongs beside the rest of this install's state: the aggregate
    # reads `${GOWAVE_STATE_DIR}/security-report.json`, so a refresh written to the
    # helper's default would land where the combine never looks.
    local report_path="${GOWAVE_STATE_DIR:-/var/lib/gowave-auto-nginx}/security-report.json"
    # The report names the installer that measured the host, and it is the same
    # identity a saved plan is keyed to: a caller that provides one keeps it,
    # otherwise the digest over this checkout is used.
    local revision="${GOWAVE_INSTALLER_REVISION:-}"
    if [[ -z "$revision" ]] && declare -F draft_installer_revision >/dev/null 2>&1; then
        revision=$(draft_installer_revision)
    fi
    if ! output=$(printf '%s' "$request" \
        | GOWAVE_INSTALLER_REVISION="$revision" \
            python3 "$MANAGED_SECURITY_PY" --security-report --path "$report_path"); then
        rc=1
    fi
    printf '%s\n' "$output"
    if [[ "$rc" -ne 0 ]]; then
        echo "Error: this host is not ready for deployment; the security report names the control that failed." >&2
        return 1
    fi
    return 0
}

verify_node_security_readback() {
    local host="$1" ipv4 ipv6 policy report
    ipv4=$(resolve_panel_ipv4) || return 1
    ipv6=$(resolve_panel_ipv6) || return 1
    policy="${GOWAVE_DOT_POLICY:-best-effort}"
    local remote_command
    remote_command=$(python3 -c 'import ipaddress, shlex, sys
port, v4, v6, policy = sys.argv[1:]
if (not v4 or ipaddress.ip_address(v4).version != 4
        or (v6 and ipaddress.ip_address(v6).version != 6)
        or policy not in {"off", "best-effort", "required"}):
    sys.exit(1)
print(shlex.join(["python3", "-", "--node-security-readback", port, v4, v6, policy]))' \
        "$GOWAVE_SSH_NODE_PORT" "$ipv4" "$ipv6" "$policy" 2>/dev/null) || return 1
    report=$(timeout 45 ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes \
        -o ConnectTimeout=5 -o ClearAllForwardings=yes -o ForwardAgent=no -o UpdateHostKeys=no \
        -p "${GOWAVE_SSH_PORT:-22}" -- "root@$host" "$remote_command" \
        < "$MANAGED_SECURITY_PY" 2>/dev/null) || return 1
    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -c '
import json
import sys
from modules.security_report import StateError, readiness

try:
    report = json.load(sys.stdin)
    status = readiness(report)
    if report["role"] != "node" or report["controls"]["dot"]["policy"] != sys.argv[1]:
        sys.exit(1)
except (StateError, ValueError, TypeError):
    sys.exit(1)
sys.exit(status != "ready")
' "$policy" <<< "$report"
}

configure_unattended_upgrades() {
    echo "Configuring unattended-upgrades with automatic reboot disabled..."
    python3 "$MANAGED_SECURITY_PY" --configure-apt
}

configure_ufw() {
    local is_node="${1:-false}"
    local panel_ip="${2:-}"
    # `-` not `:-`: an absent port means the caller has no Node listener to
    # isolate, while an explicit 3002 names the one this host does have.
    local node_port="${3-3002}"
    local if_inet6="${4:-/proc/net/if_inet6}"
    local ufw_default="${5:-/etc/default/ufw}"
    local root="${6:-/}"

    echo "Configuring UFW firewall rules..."

    # A Panel-only host has no Node listener, so its policy carries no Node
    # exception; the role decides which ports are internal, not the caller.
    local role=aio
    local policy_port="${node_port:-3002}"
    if [[ "$is_node" == "true" ]]; then
        role=node
    elif [[ -z "$node_port" ]]; then
        role=panel-only
    fi
    if [[ "$role" == "node" && -z "$panel_ip" ]]; then
        echo "Warning: Panel IP not provided for node UFW configuration." >&2
    fi

    # One policy document serves the run: the rules the preflight approved are
    # the rules applied below. A different role or port rebuilds and rechecks it
    # rather than applying a verdict about a policy this step no longer uses.
    if [[ -z "${_FIREWALL_POLICY_JSON:-}" ||
          "${_FIREWALL_POLICY_ROLE:-}" != "$role" ||
          "${_FIREWALL_POLICY_PORT:-}" != "$policy_port" ]]; then
        firewall_prepare "$role" "$policy_port" "$panel_ip" "${PANEL_IPV6:-}" "$if_inet6" "$root" || return 1
    fi
    firewall_begin_transaction "$root" || return 1

    # The family declaration comes first: `ufw allow` only maintains
    # user6.rules while the declaration says yes, so a host told yes after its
    # rules were written keeps the package's v6 table instead of this policy's.
    if [[ -f "$ufw_default" ]]; then
        if [[ "${_FIREWALL_POLICY_IPV6:-false}" == "true" ]]; then
            echo "UFW: IPv6 active in kernel; setting IPV6=yes in $ufw_default..."
            sed -i 's/^IPV6=.*/IPV6=yes/' "$ufw_default" || {
                firewall_failed "writing IPV6=yes to $ufw_default failed"
                return 1
            }
        else
            echo "UFW: IPv6 disabled in kernel; setting IPV6=no in $ufw_default..."
            sed -i 's/^IPV6=.*/IPV6=no/' "$ufw_default" || {
                firewall_failed "writing IPV6=no to $ufw_default failed"
                return 1
            }
        fi
    fi

    firewall_apply_policy || return 1

    # One enable per run: the policy is applied once before the certificate step
    # and read back at the end, and a second `--force enable` would be a second
    # change to a firewall this run already owns.
    if [[ "${_FIREWALL_POLICY_ENABLED:-0}" -ne 1 ]]; then
        ufw --force enable </dev/null || {
            firewall_failed "ufw --force enable failed"
            return 1
        }
        _FIREWALL_POLICY_ENABLED=1
    fi
    firewall_verify "$root" || {
        firewall_failed "the applied firewall policy does not read back from the running ruleset"
        return 1
    }
    echo "UFW configuration complete."
}

configure_swap() {
    local meminfo="${1:-/proc/meminfo}"
    local swapfile="${2:-/swapfile}"
    local fstab="${3:-/etc/fstab}"

    # Skip in containerized environments.
    if command -v systemd-detect-virt >/dev/null 2>&1 && systemd-detect-virt --container >/dev/null 2>&1; then
        echo "Container environment detected; skipping swap allocation."
        return 0
    fi
    if [[ -f /.dockerenv || -f /run/.containerenv ]]; then
        echo "Container environment detected; skipping swap allocation."
        return 0
    fi

    local mem_total_kb=0
    [[ -f "$meminfo" ]] && mem_total_kb=$(awk '/MemTotal/ {print $2}' "$meminfo")
    [[ "$mem_total_kb" =~ ^[0-9]+$ ]] || mem_total_kb=0

    if [[ "$mem_total_kb" -le 1048576 && "$mem_total_kb" -gt 0 ]]; then
        if swapon --show --noheadings | grep -q .; then
            echo "Swap is already active."
        elif [[ -e "$swapfile" ]]; then
            echo "Warning: $swapfile already exists and is not active; refusing to overwrite an unmanaged file." >&2
        else
            echo "Low memory detected (${mem_total_kb} KiB <= 1GB); creating a 1 GiB swapfile..."
            local fs_type tmp_fstab swap_created=false
            fs_type=$(findmnt -n -o FSTYPE / 2>/dev/null || echo "unknown")
            if [[ "$fs_type" == "btrfs" ]]; then
                if command -v btrfs >/dev/null 2>&1 && btrfs filesystem mkswapfile --size 1G "$swapfile"; then
                    swap_created=true
                else
                    echo "Warning: failed to create a Btrfs-compatible swapfile; continuing without additional swap." >&2
                    rm -f "$swapfile"
                fi
            else
                # XFS refuses a swapfile made with fallocate: the unwritten
                # extents hold no blocks until written and swapon rejects the
                # file. The zeros come from dd there; every other filesystem
                # keeps the fast path and falls back to dd when it fails.
                local swap_allocated=false
                if [[ "$fs_type" == "xfs" ]]; then
                    rm -f "$swapfile"
                    dd if=/dev/zero of="$swapfile" bs=1M count=1024 status=none && swap_allocated=true
                elif fallocate -l 1G "$swapfile" 2>/dev/null; then
                    swap_allocated=true
                else
                    rm -f "$swapfile"
                    dd if=/dev/zero of="$swapfile" bs=1M count=1024 status=none && swap_allocated=true
                fi
                if [[ "$swap_allocated" == "true" ]]; then
                    chmod 0600 "$swapfile"
                    if mkswap "$swapfile" >/dev/null; then
                        swap_created=true
                    else
                        echo "Warning: mkswap failed; removing the unactivated swapfile." >&2
                        rm -f "$swapfile"
                    fi
                else
                    echo "Warning: could not allocate swapfile; continuing without additional swap." >&2
                    rm -f "$swapfile"
                fi
            fi

            if [[ "$swap_created" == "true" ]]; then
                chmod 0600 "$swapfile"
                if swapon "$swapfile"; then
                    # Persist only an actually active swapfile. Replace fstab atomically.
                    if [[ -f "$fstab" ]] && grep -Fq "$swapfile" "$fstab"; then
                        echo "Swap successfully activated; fstab entry already exists."
                    else
                        tmp_fstab=$(mktemp "$(dirname "$fstab")/.fstab.gowave.XXXXXX")
                        if { [[ ! -f "$fstab" ]] || cat "$fstab" > "$tmp_fstab"; } &&
                           printf '%s none swap sw 0 0\n' "$swapfile" >> "$tmp_fstab" &&
                           { [[ ! -f "$fstab" ]] || { chmod --reference="$fstab" "$tmp_fstab" && chown --reference="$fstab" "$tmp_fstab"; }; } &&
                           mv -f "$tmp_fstab" "$fstab"; then
                            echo "Swap successfully activated and persisted."
                        else
                            rm -f "$tmp_fstab"
                            if swapoff "$swapfile"; then
                                rm -f "$swapfile"
                                echo "Warning: could not persist swap configuration; swapfile was deactivated and removed." >&2
                            else
                                echo "Warning: swap is active but could not be persisted in fstab; preserving the active swapfile." >&2
                            fi
                        fi
                    fi
                else
                    echo "Warning: swapon failed; removing the unactivated swapfile." >&2
                    rm -f "$swapfile"
                fi
            fi
        fi
    fi

    # Configure GOMEMLIMIT=250MiB systemd drop-ins.
    write_gomemlimit_dropins
    if [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload --no-ask-password
    fi
}

configure_bbr_and_mtu() {
    local state_file="${1:-/var/lib/gowave-auto-nginx/state.json}"
    local sysctl_conf="${2:-/etc/sysctl.d/99-gowave.conf}"
    local bbr_unit="${3:-/etc/systemd/system/bbr-load.service}"

    echo "Configuring MTU probing and BBR congestion control..."
    mkdir -p "$(dirname "$sysctl_conf")" "$(dirname "$bbr_unit")"

    # A file this install did not write is not its to truncate. Only a regular
    # file carrying our marker and nothing but our own lines is adopted, so an
    # operator's policy file, an empty file and a symlink are each refused.
    if [[ -e "$sysctl_conf" || -L "$sysctl_conf" ]]; then
        if [[ -L "$sysctl_conf" ]] ||
            ! grep -qxF '# Managed by GoWave Auto NGINX' "$sysctl_conf" ||
            grep -qvxF -e '# Managed by GoWave Auto NGINX' \
                -e 'net.ipv4.tcp_mtu_probing = 1' \
                -e 'net.ipv4.tcp_congestion_control = bbr' "$sysctl_conf"; then
            echo "Error: Pre-existing unmanaged sysctl configuration at $sysctl_conf. Refusing to overwrite unmanaged host resource." >&2
            return 1
        fi
    fi

    # 1. Deploy bbr-load.service
    cat > "$bbr_unit" <<'EOF'
[Unit]
Description=Load tcp_bbr and set congestion control
Before=systemd-sysctl.service
DefaultDependencies=no
ConditionVirtualization=!container

[Service]
Type=oneshot
ExecStart=-/sbin/modprobe tcp_bbr
ExecStart=-/sbin/sysctl -w net.ipv4.tcp_congestion_control=bbr
RemainAfterExit=yes

[Install]
WantedBy=sysinit.target
EOF

    local selected_cc="cubic"
    # Test BBR availability
    if modprobe tcp_bbr 2>/dev/null; then
        local avail
        avail=$(sysctl -n net.ipv4.tcp_available_congestion_control 2>/dev/null || echo "")
        if [[ "$avail" =~ bbr ]]; then
            if sysctl -w net.ipv4.tcp_congestion_control=bbr >/dev/null; then
                selected_cc="bbr"
                echo "BBR congestion control enabled."
            else
                echo "Warning: BBR sysctl activation failed; retaining CUBIC." >&2
            fi
        else
            echo "Warning: BBR unavailable, falling back to CUBIC" >&2
        fi
    else
        echo "Warning: BBR unavailable, falling back to CUBIC" >&2
    fi

    # 2. Write the sysctl drop-in once, from a temporary sibling, so an
    # interrupted run never leaves a half-written policy file behind.
    local sysctl_tmp
    sysctl_tmp=$(mktemp "${sysctl_conf}.gowave.XXXXXX") || return 1
    {
        echo "# Managed by GoWave Auto NGINX"
        echo "net.ipv4.tcp_mtu_probing = 1"
        if [[ "$selected_cc" == "bbr" ]]; then
            echo "net.ipv4.tcp_congestion_control = bbr"
        fi
    } > "$sysctl_tmp" || { rm -f "$sysctl_tmp"; return 1; }
    chmod 0644 "$sysctl_tmp" || { rm -f "$sysctl_tmp"; return 1; }
    sync "$sysctl_tmp" 2>/dev/null || true
    mv -f "$sysctl_tmp" "$sysctl_conf" || { rm -f "$sysctl_tmp"; return 1; }
    sync "$(dirname "$sysctl_conf")" 2>/dev/null || true

    if [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload --no-ask-password
        if [[ "$selected_cc" == "bbr" ]]; then
            systemctl enable --no-ask-password bbr-load.service
        fi
    fi

    # Record congestionControl in state_file if directory exists
    if [[ -d "$(dirname "$state_file")" ]]; then
        local module_root
        module_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd)" || return 1
        python3 - "$state_file" "$selected_cc" "$module_root" <<'PY' || return 1
import json
import os
import sys

path, selected_cc, module_root = sys.argv[1:4]
sys.path.insert(0, module_root)
from modules.api_client import atomic_write_state

if os.path.exists(path):
    with open(path, "r", encoding="utf-8") as stream:
        data = json.load(stream)
    if not isinstance(data, dict):
        raise ValueError("state.json root must be a JSON object")
else:
    data = {}

data["congestionControl"] = selected_cc
atomic_write_state(data, path)
PY
    fi
}

configure_log_rotation() {
    local logrotate_file="${1:-/etc/logrotate.d/gowave-nginx}"
    local journal_conf="${2:-/etc/systemd/journald.conf.d/99-gowave.conf}"

    echo "Configuring log rotation and journal caps..."
    mkdir -p "$(dirname "$logrotate_file")" "$(dirname "$journal_conf")"

    # Daily rotation, 7 days retention, gzip
    cat > "$logrotate_file" <<'EOF'
# Managed by GoWave Auto NGINX
/var/log/nginx/gowave-*.log {
    daily
    missingok
    rotate 7
    compress
    delaycompress
    notifempty
    create 0640 www-data adm
    sharedscripts
    postrotate
        if [ -f /var/run/nginx.pid ]; then
            kill -USR1 $(cat /var/run/nginx.pid)
        fi
    endscript
}
EOF

    # Cap journal to 100M
    cat > "$journal_conf" <<'EOF'
# Managed by GoWave Auto NGINX
[Journal]
SystemMaxUse=100M
EOF

    if [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
        systemctl restart --no-ask-password systemd-journald 2>/dev/null || true
    fi
}

# Aggregate Node security reports onto the Panel.
#
# Store the security report a Node produced while it is still reachable over
# the onboarding session's authorised SSH channel. The copy lives beside the
# Panel's own state, readable only by root, and lets aggregation use a fresh
# Node report after the temporary key has been revoked.
#
# Args: report file, Node domain name (planned host name)
# Returns 0 when the report was schema-valid, redacted and stored atomically.
store_node_security_report() {
    local report_file="$1" node_domain="$2"
    local package_root="${SCRIPT_DIR:-$PWD}"
    PYTHONPATH="$package_root${PYTHONPATH:+:$PYTHONPATH}" \
        python3 - "$package_root" "$report_file" "$node_domain" <<'PY'
import json
import os
import re
import stat
import sys
import tempfile

package_root, report_file, node_domain = sys.argv[1:]
sys.path.insert(0, package_root)
from modules.security_report import require_redacted, schema

if not re.fullmatch(r"[A-Za-z0-9._-]{1,253}", node_domain):
    raise SystemExit(1)
try:
    with open(report_file, encoding="utf-8") as handle:
        report = json.load(handle)
except (OSError, ValueError):
    raise SystemExit(1)
if not isinstance(report, dict) or report.get("role") != "node":
    raise SystemExit(1)
try:
    schema(report)
    require_redacted(report)
except Exception:
    raise SystemExit(1)

state_dir = os.environ.get("GOWAVE_STATE_DIR") or "/var/lib/gowave-auto-nginx"
cache_dir = os.path.join(state_dir, "node-security-reports")
if os.path.islink(state_dir) or os.path.islink(cache_dir):
    raise SystemExit(1)
try:
    os.makedirs(cache_dir, mode=0o700, exist_ok=True)
    info = os.lstat(cache_dir)
except OSError:
    raise SystemExit(1)
if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid()
        or info.st_mode & 0o077):
    raise SystemExit(1)

target = os.path.join(cache_dir, f"{node_domain}.json")
tmp_path = ""
try:
    fd, tmp_path = tempfile.mkstemp(prefix=".node-report-", suffix=".tmp", dir=cache_dir)
    os.fchmod(fd, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(report, stream, ensure_ascii=False, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    os.replace(tmp_path, target)
    tmp_path = ""
    dir_fd = os.open(cache_dir, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
    try:
        os.fsync(dir_fd)
    finally:
        os.close(dir_fd)
except Exception:
    if tmp_path:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
    raise SystemExit(1)
PY
}

# After all Nodes are onboarded and verified, this function reads each
# host's effective-state security report and writes one aggregate document on
# the Panel. The Panel re-reads itself when its stored report is older than
# the freshness window; a Node answers a fresh readback over the existing
# trusted SSH channel, falling back to the report captured during onboarding
# when that channel is unavailable. Every report is checked against its own
# timestamp, and one stale host refuses the whole aggregate instead of letting
# it ride on its siblings' freshness — the refusal names the host and its age.
# A Node that could not be read at all is kept as an explicit `fetch_failed`
# entry so the gap stays visible, and the aggregate verdict is the weakest of
# its hosts.
#
# Reading an existing report never rewrites it. A rerun replaces the aggregate
# atomically (private temp sibling, fsync, rename, directory sync), so a reader
# sees the previous document or the new one, never a patched mixture.
#
# Args: none (reads GOWAVE_PLAN_* arrays, GOWAVE_SSH_* vars, MANAGED_SECURITY_PY,
#       GOWAVE_STATE_DIR for the state directory)
# Returns 0 when every host is ready or ready-with-warnings, 1 otherwise.
aggregate_node_security_reports() {
    local state_dir="${GOWAVE_STATE_DIR:-/var/lib/gowave-auto-nginx}"
    local panel_path="${state_dir}/security-report.json"
    local aggregate_path="${state_dir}/security-report-aggregate.json"
    local owner_uid
    owner_uid=$(id -u) || return 1

    if [[ ! -f "$panel_path" ]]; then
        echo "Error: Panel security report not found at $panel_path" >&2
        return 1
    fi

    # A stored report outside the freshness window is not evidence for this
    # moment. Regenerate it from effective state before combining, rather than
    # presenting an old Panel readback next to fresh Node ones. A report
    # inside the window is used as it is; --check only reads it.
    if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" \
        python3 -m modules.security_report --check --path "$panel_path" --owner-uid "$owner_uid" >/dev/null; then
        local panel_role node_port=""
        panel_role=$(python3 -c 'import json, sys
with open(sys.argv[1], encoding="utf-8") as stream:
    report = json.load(stream)
role = report.get("role")
if role not in {"aio", "panel-only"}:
    sys.exit(1)
print(role)' "$panel_path" 2>/dev/null) || {
            echo "Error: the Panel security report at $panel_path is stale and its role cannot be read for a fresh readback." >&2
            return 1
        }
        if [[ "$panel_role" == "aio" ]]; then
            node_port=3002
        fi
        echo "Refreshing the Panel security report: the recorded one is outside the freshness window."
        write_security_report "$panel_role" "$node_port" "" "${_FIREWALL_POLICY_IPV6:-false}" "${_DOT_RECOVERY:-unknown}" || {
            echo "Error: the Panel security report could not be refreshed; no aggregate was written." >&2
            return 1
        }
    fi

    local workdir
    workdir=$(mktemp -d) || return 1
    track_temp_dir "$workdir"
    local rc=0 index=0 host entries='[]' request='' result
    local cache_dir="${state_dir}/node-security-reports"

    local ipv4 ipv6 policy
    if ! ipv4=$(resolve_panel_ipv4) || ! ipv6=$(resolve_panel_ipv6); then
        release_temp_dir "$workdir"
        return 1
    fi
    policy="${GOWAVE_DOT_POLICY:-best-effort}"

    for host in "${GOWAVE_PLAN_NODE_NAMES[@]}"; do
        [[ -n "$host" ]] || continue
        # The name-to-file mapping is recorded before the fetch: a Node whose
        # readback fails then appears as a present gap, not as a missing row.
        entries=$(python3 -c 'import json, sys
entries = json.load(sys.stdin)
entries.append({"name": sys.argv[1], "file": sys.argv[2]})
print(json.dumps(entries))' "$host" "$index.json" <<< "$entries") || { rc=1; index=$((index + 1)); continue; }

        local remote_command node_report
        remote_command=$(python3 -c 'import ipaddress, shlex, sys
port, v4, v6, policy = sys.argv[1:]
if (not v4 or ipaddress.ip_address(v4).version != 4
        or (v6 and ipaddress.ip_address(v6).version != 6)
        or policy not in {"off", "best-effort", "required"}):
    sys.exit(1)
print(shlex.join(["python3", "-", "--node-security-readback", port, v4, v6, policy]))' \
            "$GOWAVE_SSH_NODE_PORT" "$ipv4" "$ipv6" "$policy" 2>/dev/null) || {
            echo "Warning: cannot build a security readback command for Node $host" >&2
            rc=1
            index=$((index + 1))
            continue
        }

        node_report=""
        if node_report=$(timeout 45 ssh -T -o BatchMode=yes -o StrictHostKeyChecking=yes \
            -o ConnectTimeout=5 -o ClearAllForwardings=yes -o ForwardAgent=no -o UpdateHostKeys=no \
            -p "${GOWAVE_SSH_PORT:-22}" -- "root@$host" "$remote_command" \
            < "$MANAGED_SECURITY_PY" 2>/dev/null) && [[ -n "$node_report" ]]; then
            :
        else
            node_report=""
            if [[ "$host" =~ ^[A-Za-z0-9._-]+$ ]]; then
                local cache_file="${cache_dir}/${host}.json"
                if [[ -f "$cache_file" && ! -L "$cache_file" && -r "$cache_file" ]]; then
                    node_report=$(cat -- "$cache_file" 2>/dev/null) || node_report=""
                fi
            fi
        fi
        if [[ -z "$node_report" ]]; then
            echo "Warning: failed to fetch a security report from Node $host" >&2
            rc=1
            index=$((index + 1))
            continue
        fi
        printf '%s' "$node_report" > "$workdir/$index.json" || rc=1
        index=$((index + 1))
    done

    request=$(printf '{"nodes": %s}' "$entries") || { release_temp_dir "$workdir"; return 1; }
    # Validation, the weakest-host reduction and the atomic replacement all
    # live in one place; this shell only carries the readbacks to it. The
    # request holds paths and host names, never a report body on argv.
    result=$(PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" \
        python3 -m modules.security_report --aggregate --panel "$panel_path" \
        --nodes "$workdir" --path "$aggregate_path" --owner-uid "$owner_uid" \
        <<< "$request") || rc=1
    release_temp_dir "$workdir"
    if [[ -n "$result" ]]; then
        printf '%s\n' "$result"
    fi
    if [[ "$rc" -ne 0 ]]; then
        echo "Error: the security report aggregate was not written or names a host that is not ready." >&2
        return 1
    fi
    echo "Security report aggregate written to $aggregate_path"
    return 0
}

# Write the GOMEMLIMIT drop-ins under a systemd root.
#
# The root is a parameter so a test reads the exact files this host would
# receive without writing to /etc: the previous test wrote its own constant and
# read that back, so the product's drop-in was never observed.
write_gomemlimit_dropins() {
    local root="${1:-/}"
    local unit
    root="${root%/}"
    for unit in gowave.service gowave-node.service; do
        mkdir -p "${root}/etc/systemd/system/${unit}.d"
        cat > "${root}/etc/systemd/system/${unit}.d/20-gomemlimit.conf" <<'EOF'
[Service]
Environment="GOMEMLIMIT=250MiB"
EOF
    done
}
