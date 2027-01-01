#!/usr/bin/env bash
# gowave-auto.sh - Main GoWave Auto NGINX Lifecycle Manager and CLI Entrypoint
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f -- "${BASH_SOURCE[0]}")")" && pwd)"
LOCK_FILE="/run/lock/gowave-auto.lock"
STATE_FILE="${GOWAVE_STATE_FILE:-/var/lib/gowave-auto-nginx/state.json}"
JOURNAL_FILE="/var/lib/gowave-auto-nginx/recovery/journal.json"
CREDENTIALS_FILE="/root/gowave-credentials.txt"

# The failure report names the phase, the command and the status, so a failed
# run says where it stopped instead of exiting on a bare status. The handler
# only reports: every compensation in this tree is explicit and already runs
# inside the failing step, so rolling back here would double-compensate a
# transaction that step had partially removed.
CURRENT_STEP="initialization"
on_error() {
    local code=$?
    trap - ERR
    # `set -E` hands this trap to command substitutions and pipeline elements.
    # They keep the code and stay quiet; the parent knows the phase and speaks
    # once.
    if [[ "${BASHPID:-$$}" != "$$" ]]; then
        exit "$code"
    fi
    printf 'Error: step "%s" failed running "%s" (exit %s).\n' \
        "${CURRENT_STEP:-unassigned}" "$BASH_COMMAND" "$code" >&2
    exit "$code"
}
trap 'on_error' ERR

# Source submodules
source "$SCRIPT_DIR/modules/lock.sh"
source "$SCRIPT_DIR/modules/tempdir.sh"
source "$SCRIPT_DIR/modules/address.sh"
source "$SCRIPT_DIR/modules/os.sh"
source "$SCRIPT_DIR/modules/preflight.sh"
source "$SCRIPT_DIR/modules/acme.sh"
source "$SCRIPT_DIR/modules/install_args.sh"
source "$SCRIPT_DIR/modules/i18n.sh"
source "$SCRIPT_DIR/modules/wizard.sh"
source "$SCRIPT_DIR/modules/ssh_bootstrap.sh"
source "$SCRIPT_DIR/modules/security.sh"
source "$SCRIPT_DIR/modules/firewall.sh"
source "$SCRIPT_DIR/modules/panel.sh"
source "$SCRIPT_DIR/modules/component_update.sh"
source "$SCRIPT_DIR/modules/node.sh"
source "$SCRIPT_DIR/modules/nginx.sh"
source "$SCRIPT_DIR/modules/migration.sh"
source "$SCRIPT_DIR/modules/recovery.sh"

reload_nginx_strict() {
    command -v nginx >/dev/null 2>&1 || { echo "Fatal: NGINX binary is unavailable." >&2; return 1; }
    nginx -t || return 1
    if command -v systemctl >/dev/null 2>&1; then
        systemctl reload nginx || systemctl restart nginx || return 1
        systemctl is-active --quiet nginx
    fi
}

# Snapshot only paths owned or modified by production NGINX generation. The
# caller supplies the root so the transaction can be exercised without /etc.
activate_production_nginx() (
    local root="$1" panel="$2" reality="$3" vision="$4" cover="$5" mode="$6"
    local panel_live="$7" reality_live="$8" compat_enabled="${9:-1}"
    local snapshot path restore_tmp cover_links index=0 failed=0 active=0
    local -a paths=(
        "$root/nginx.conf"
        "$root/stream-enabled/gowave-stream.conf" "$root/conf.d/gowave-http.conf"
        "$root/conf.d/gowave-panel.conf" "$root/conf.d/gowave-cover.conf"
        "$root/conf.d/gowave-vision-fallback.conf"
    )
    if [[ ! -e "$root/modules-enabled/50-mod-stream.conf" && ! -L "$root/modules-enabled/50-mod-stream.conf" ]]; then
        paths+=("$root/modules-enabled/50-mod-stream.conf")
    fi
    snapshot=$(mktemp -d) || return 1
    track_temp_dir "$snapshot"
    for path in "${paths[@]}"; do
        if [[ -e "$path" || -L "$path" ]]; then
            if [[ -L "$path" || ! -f "$path" ]]; then
                echo "Error: refusing to replace non-regular file $path." >&2
                return 1
            fi
            cp -a -- "$path" "$snapshot/$index" || return 1
        fi
        index=$((index + 1))
    done
    if [[ -L "$COVER_REALITY_ROOT" || ( -e "$COVER_REALITY_ROOT" && ! -d "$COVER_REALITY_ROOT" ) ]]; then
        echo "Error: refusing to replace non-directory cover root." >&2
        return 1
    fi
    if [[ -d "$COVER_REALITY_ROOT" ]]; then
        cp -a -- "$COVER_REALITY_ROOT" "$snapshot/cover" || return 1
    fi
    sync -f "$snapshot" || return 1
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet nginx; then active=1; fi
    printf '%s\0' "${paths[@]}" > "$snapshot/paths.nul" || return 1
    printf '%s\n' "$COVER_REALITY_ROOT" > "$snapshot/cover-root" || return 1
    printf '%s\n' "$active" > "$snapshot/nginx-was-active" || return 1
    sync "$snapshot/paths.nul" "$snapshot/cover-root" "$snapshot/nginx-was-active" "$snapshot" || return 1
    trap 'trap - EXIT HUP INT TERM; echo "CRITICAL: NGINX activation interrupted; snapshot retained at $snapshot; manual recovery required." >&2; exit 1' HUP INT TERM
    if ensure_nginx_stream_block "$root/nginx.conf" &&
       generate_stream_config "$panel" "$reality" "$root/stream-enabled/gowave-stream.conf" /proc/net/if_inet6 "$vision" "$cover" "$mode" &&
       generate_production_http_vhost "$panel" "$reality" "$root/conf.d/gowave-http.conf" /proc/net/if_inet6 "$vision" "$cover" &&
       generate_panel_https_vhost "$panel" "$root/conf.d/gowave-panel.conf" nginx "$panel_live" "$compat_enabled" &&
       generate_cover_vhost "$reality" "$root/conf.d/gowave-cover.conf" nginx "$COVER_REALITY_ROOT" "$cover" "$reality_live" &&
       { [[ "$mode" != all-in-one || -z "$vision" ]] || generate_vision_fallback_vhost "$vision" "$root/conf.d/gowave-vision-fallback.conf"; } &&
       reload_nginx_strict; then
        trap - HUP INT TERM
        release_temp_dir "$snapshot"
        return $?
    fi
    echo "Error: production NGINX activation failed; restoring previous configuration." >&2
    index=0
    for path in "${paths[@]}"; do
        if [[ -e "$snapshot/$index" || -L "$snapshot/$index" ]]; then
            restore_tmp=$(mktemp "${path}.restore.XXXXXX") || { failed=1; index=$((index + 1)); continue; }
            if ! cp -p -- "$snapshot/$index" "$restore_tmp" || ! sync "$restore_tmp" || \
               ! mv -f -- "$restore_tmp" "$path" || ! sync "$(dirname "$path")"; then
                rm -f -- "$restore_tmp" || true
                failed=1
            fi
        else
            if [[ -e "$path" || -L "$path" ]]; then
                rm -f -- "$path" && sync "$(dirname "$path")" || failed=1
            fi
        fi
        index=$((index + 1))
    done
    if [[ -d "$snapshot/cover" ]]; then
        if [[ -L "$COVER_REALITY_ROOT" || ( -e "$COVER_REALITY_ROOT" && ! -d "$COVER_REALITY_ROOT" ) ]]; then
            echo "CRITICAL: cover root changed type; refusing to follow it during rollback." >&2
            failed=1
        else
            cover_links=""
            if [[ -d "$COVER_REALITY_ROOT" ]] && ! cover_links=$(find "$COVER_REALITY_ROOT" -mindepth 1 -type l -print -quit); then
                echo "CRITICAL: cover tree could not be inspected; refusing restoration." >&2
                failed=1
            elif [[ -n "$cover_links" ]]; then
                echo "CRITICAL: cover tree contains a symlink; refusing to restore through it." >&2
                failed=1
            else
                mkdir -p "$COVER_REALITY_ROOT" && cp -a -- "$snapshot/cover/." "$COVER_REALITY_ROOT/" || failed=1
            fi
        fi
        if ! diff -qr -- "$snapshot/cover" "$COVER_REALITY_ROOT" >/dev/null 2>&1; then
            echo "CRITICAL: cover contents differ from the snapshot; extra or changed files require operator review." >&2
            failed=1
        fi
    elif [[ -e "$COVER_REALITY_ROOT" || -L "$COVER_REALITY_ROOT" ]]; then
        echo "CRITICAL: cover root was created during the failed activation; operator review is required." >&2
        failed=1
    fi
    if (( active )); then
        reload_nginx_strict || failed=1
    elif command -v systemctl >/dev/null 2>&1; then
        systemctl stop nginx || failed=1
    fi
    if (( failed )); then
        # Move the snapshot out of the tracked scratch path before EXIT cleanup.
        local recovery=/var/lib/gowave-auto-nginx/recovery
        if mkdir -p "$recovery" && mv -- "$snapshot" "$recovery/nginx-rollback-$(basename "$snapshot")"; then
            echo "CRITICAL: NGINX rollback incomplete; snapshot retained in $recovery/nginx-rollback-$(basename "$snapshot")." >&2
        else
            trap - EXIT
            echo "CRITICAL: NGINX rollback incomplete; snapshot retained at $snapshot (could not move it to $recovery)." >&2
        fi
    else
        release_temp_dir "$snapshot" || echo "WARNING: Could not remove NGINX snapshot." >&2
    fi
    return 1
)

verify_public_tls_sni() {
    local domain="$1"
    local connect="${2:-127.0.0.1:443}"
    local attempts="${3:-10}"
    command -v timeout >/dev/null 2>&1 || { echo "Fatal: timeout is required for TLS verification." >&2; return 1; }
    local ca_opts=(-CApath /etc/ssl/certs)
    if [[ -n "${GOWAVE_TLS_CA_FILE:-}" ]]; then
        if [[ ! -f "$GOWAVE_TLS_CA_FILE" || -L "$GOWAVE_TLS_CA_FILE" ]]; then
            echo "Fatal: GOWAVE_TLS_CA_FILE must be a readable regular file, not a symlink." >&2
            return 1
        fi
        ca_opts=(-CAfile "$GOWAVE_TLS_CA_FILE")
    fi
    local workdir
    workdir=$(mktemp -d "${TMPDIR:-/tmp}/gowave-tls-sni.XXXXXX") || {
        echo "Fatal: Could not create a temporary directory for TLS verification." >&2
        return 1
    }
    track_temp_dir "$workdir"
    # `systemctl reload nginx` only hands the new configuration to the master:
    # the previous worker generation keeps its own certificates until it drains,
    # so the first handshake after a reload can still be answered with what the
    # change just replaced. Wait for the listener to settle, but judge every
    # attempt strictly -- a name the served certificate does not cover, or a
    # chain the trust store does not anchor, still fails closed.
    local attempt name_check trust_check served
    for ((attempt = 1; attempt <= attempts; attempt++)); do
        rm -f -- "$workdir/chain.pem" "$workdir/leaf.pem" "$workdir/untrusted.pem"
        timeout 10 openssl s_client -connect "$connect" -servername "$domain" -showcerts \
            "${ca_opts[@]}" </dev/null >"$workdir/chain.pem" 2>"$workdir/handshake.log" || true
        # s_client interleaves its banner with the PEM chain, so split the
        # certificates out instead of trusting the raw stream.
        awk -v leaf="$workdir/leaf.pem" -v rest="$workdir/untrusted.pem" '
            /^-----BEGIN CERTIFICATE-----$/ {
                seen += 1
                inside = 1
                target = (seen == 1) ? leaf : rest
                print > target
                next
            }
            /^-----END CERTIFICATE-----$/ {
                if (inside) {
                    print > target
                    inside = 0
                }
                next
            }
            inside { print > target }
        ' "$workdir/chain.pem" 2>/dev/null || true
        if [[ -s "$workdir/leaf.pem" ]]; then
            name_check=$(openssl x509 -noout -checkhost "$domain" -in "$workdir/leaf.pem" 2>&1 || true)
            if [[ "$name_check" == "Hostname $domain does match certificate" ]]; then
                if [[ -s "$workdir/untrusted.pem" ]]; then
                    trust_check=$(openssl verify "${ca_opts[@]}" -untrusted "$workdir/untrusted.pem" \
                        "$workdir/leaf.pem" 2>&1 || true)
                else
                    trust_check=$(openssl verify "${ca_opts[@]}" "$workdir/leaf.pem" 2>&1 || true)
                fi
                if [[ "$trust_check" == *": OK" ]]; then
                    release_temp_dir "$workdir"
                    return 0
                fi
                served=$(printf '%s' "$trust_check" | tr -s '[:space:]' ' ' | cut -c1-300)
            else
                served=$(openssl x509 -noout -ext subjectAltName -in "$workdir/leaf.pem" 2>/dev/null \
                    | tr -s '[:space:]' ' ' || true)
                served="wrong certificate: ${served:-no subjectAltName}"
            fi
        else
            served="no certificate was served"
        fi
        if ((attempt < attempts)); then
            # Give the previous worker generation time to finish draining.
            sleep 1
        fi
    done
    # The bare error leaves an operator guessing whether the wrong certificate
    # or the wrong SNI route answered, so name everything on failure.
    local routed certificate
    routed=$(grep -F "$domain " /etc/nginx/stream-enabled/gowave-stream.conf 2>/dev/null \
        | head -n 1 || true)
    certificate=$(grep -E '^[[:space:]]*ssl_certificate[[:space:]]' /etc/nginx/conf.d/gowave-panel.conf 2>/dev/null \
        | head -n 1 || true)
    echo "Error: The port 443 listener did not prove TLS for $domain." >&2
    echo "  SNI map entry: ${routed:-none}" >&2
    echo "  Panel listener certificate: ${certificate:-none}" >&2
    echo "  Last attempt answered with: ${served:-unreadable}" >&2
    if [[ -s "$workdir/handshake.log" ]]; then
        echo "  Handshake log:" >&2
        tail -n 5 "$workdir/handshake.log" >&2 || true
    fi
    release_temp_dir "$workdir"
    return 1
}

acquire_lock() {
    acquire_mutation_lock "$@"
}

# The routing a deployment recorded, one line per family it changed.
#
# A deployment that recorded nothing reads `none`: the Panel's own templates are
# what it serves, and saying so is more useful than an empty section.
routing_status_lines() {
    python3 - "$STATE_FILE" <<'PY'
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        state = json.load(handle)
except (OSError, ValueError):
    state = {}
choice = str(state.get("routingPreset") or "none")
print(f"preset: {choice}")
templates = state.get("routingTemplates") or []
if not templates:
    print("templates: unchanged (the Panel's own Default rows)")
for entry in templates:
    if isinstance(entry, dict):
        print(f"  {entry.get('templateType', '?')}: {entry.get('file', '?')} sha256 {str(entry.get('sha256', ''))[:12]}")
PY
}

cmd_status() {
    local install_mode
    install_mode=$(installation_mode_from_state)
    echo "================================================================================"
    echo "                      GoWave Auto NGINX Service Status                          "
    echo "================================================================================"

    echo "--- Systemd Services ---"
    for svc in gowave.service gowave-node.service nginx.service fail2ban.service; do
        if command -v systemctl >/dev/null 2>&1; then
            local state
            state=$(systemctl is-active "$svc" 2>/dev/null | head -n 1 || true)
            [[ -n "$state" ]] || state="not-found"
            if [[ "$svc" == "gowave-node.service" && "$install_mode" == "panel-only" && "$state" != "active" ]]; then
                state="not present (panel-only installation)"
            fi
            printf "%-25s : %s\n" "$svc" "$state"
        fi
    done

    echo ""
    echo "--- Port Listeners ---"
    for port in 80 443 3000 3001 3002 7443 8443 8444 9443; do
        local line
        line=$(ss -Hltnp "sport = :$port" 2>/dev/null || true)
        if [[ -n "$line" ]]; then
            printf "Port %-5s : %s\n" "$port" "LISTEN ($line)"
        else
            printf "Port %-5s : %s\n" "$port" "FREE"
        fi
    done

    echo ""
    echo "--- Client Routing ---"
    printf '%s\n' "$(routing_status_lines)"

    echo ""
    echo "--- Server Routing ---"
    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.server_routing_cli status-summary "$STATE_FILE" "$JOURNAL_FILE" 2>/dev/null || echo "Server Routing      : unavailable"

    echo ""
    echo "--- Cascade Routing ---"
    if [[ -f "$STATE_FILE" ]]; then
        GOWAVE_STATE_FILE="$STATE_FILE" \
        GOWAVE_CREDENTIALS_FILE="$CREDENTIALS_FILE" \
        GOWAVE_RECOVERY_DIR="$RECOVERY_DIR" \
        GOWAVE_JOURNAL_FILE="$JOURNAL_FILE" \
        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.cascade_cli status 2>/dev/null || echo "Cascade Routing     : unavailable"
    else
        echo "Active Cascades: 0"
    fi

    echo ""
    echo "--- Certificate Lineages ---"
    if [[ -d /etc/letsencrypt/live ]]; then
        for cert in /etc/letsencrypt/live/*; do
            if [[ -d "$cert" && -f "$cert/cert.pem" ]]; then
                local domain expiry
                domain=$(basename "$cert")
                expiry=$(openssl x509 -enddate -noout -in "$cert/cert.pem" 2>/dev/null | cut -d= -f2 || echo "unknown")
                printf "%-30s : Expiry %s\n" "$domain" "$expiry"
            fi
        done
    else
        echo "No Let's Encrypt certificates found."
    fi
    echo "================================================================================"
}

check_hysteria2_health() {
    local state_file="${1:-$STATE_FILE}"
    local hy2_meta=""
    if [[ ! -f "$state_file" ]]; then
        return 0
    fi
    hy2_meta=$(python3 - "$state_file" <<'PY' 2>/dev/null || true
import json, sys
try:
    data = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    raise SystemExit(0)
if not isinstance(data, dict):
    raise SystemExit(0)
if data.get("installationMode") == "panel-only":
    raise SystemExit(0)
hy2 = data.get("hysteria2")
if isinstance(hy2, dict) and hy2.get("enabled") is True:
    ipv6 = "1" if hy2.get("ipv6") is True else "0"
    print(f"enabled {ipv6}")
PY
    )
    if [[ -z "$hy2_meta" ]]; then
        return 0
    fi
    local _status require_ipv6
    read -r _status require_ipv6 <<< "$hy2_meta"

    local udp_lines=""
    if command -v ss >/dev/null 2>&1; then
        udp_lines=$(ss -Hlunp "sport = :443" 2>/dev/null || true)
    fi
    if [[ -z "$udp_lines" ]]; then
        echo "[FAIL] Managed Hysteria2 UDP/443 listener is not listening." >&2
        return 1
    fi

    local has_v4=0 has_v6=0 managed_owner=0
    local line pids pid
    while IFS= read -r line; do
        [[ -n "$line" ]] || continue
        local line_managed=0
        pids=$(printf '%s\n' "$line" | grep -o 'pid=[0-9][0-9]*' | cut -d= -f2 | sort -u || true)
        while IFS= read -r pid; do
            [[ -n "$pid" ]] || continue
            if preflight_pid_is_managed "$pid"; then
                line_managed=1
                managed_owner=1
            fi
        done <<< "$pids"
        if (( line_managed == 1 )); then
            # Dual-stack wildcard `[::]:443` or `*:443` serves IPv4 and IPv6 on Linux (IPV6_V6ONLY=0).
            if [[ "$line" == *"[::]:443"* || "$line" == *"*:443"* ]]; then
                has_v4=1
                has_v6=1
            elif [[ "$line" == *"0.0.0.0:443"* || "$line" =~ [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:443 ]]; then
                has_v4=1
            elif [[ "$line" == *"]:443"* ]]; then
                has_v6=1
            fi
        fi
    done <<< "$udp_lines"

    if (( managed_owner == 0 )); then
        echo "[FAIL] Managed Hysteria2 UDP/443 listener is not owned by the managed Node service." >&2
        return 1
    fi
    if (( has_v4 == 0 )); then
        echo "[FAIL] Managed Hysteria2 UDP/443 IPv4 listener is missing." >&2
        return 1
    fi
    if [[ "$require_ipv6" == "1" ]] && (( has_v6 == 0 )); then
        echo "[FAIL] Managed Hysteria2 UDP/443 IPv6 listener is missing." >&2
        return 1
    fi
    echo "[PASS] Managed Hysteria2 UDP/443 listener is active."
    return 0
}

cmd_health() {
    local install_mode
    install_mode=$(installation_mode_from_state)
    echo "Checking GoWave system health..."
    local ok=true

    if ! curl -fsSL -o /dev/null "http://127.0.0.1:3000/api/system/health" 2>/dev/null && \
       ! curl -fsSL -o /dev/null "http://127.0.0.1:3000" 2>/dev/null; then
        echo "[FAIL] GoWave Panel listener (127.0.0.1:3000) is unresponsive." >&2
        ok=false
    else
        echo "[PASS] GoWave Panel listener (127.0.0.1:3000) is healthy."
    fi

    if ! ss -Hltn "sport = :3002" 2>/dev/null | grep -q "3002" && \
       ! (: < /dev/tcp/127.0.0.1/3002) 2>/dev/null; then
        if [[ "$install_mode" == "panel-only" ]]; then
            echo "[WARN] GoWave Node listener (127.0.0.1:3002) is intentionally absent in Panel-only mode." >&2
        else
            # A mode that runs a Node and finds it silent is unhealthy: the
            # summary used to print HEALTHY while this line went to stderr.
            echo "[FAIL] GoWave Node listener (127.0.0.1:3002) is not listening." >&2
            ok=false
        fi
    else
        echo "[PASS] GoWave Node listener (127.0.0.1:3002) is active."
    fi

    if [[ "$install_mode" != "panel-only" ]]; then
        if ! check_hysteria2_health "$STATE_FILE"; then
            ok=false
        fi
    fi

    if [[ "$ok" == "true" ]]; then
        echo "Overall health status: HEALTHY"
        return 0
    else
        echo "Overall health status: UNHEALTHY" >&2
        return 1
    fi
}

cmd_install() {
    local install_mode plan_rc=0 acme_interactive=0 wizard_dialog=0
    if wizard_should_run "$@"; then
        wizard_dialog=1
        # A cancelled plan is not a failure: no server was changed, so the
        # interactive session returns to its menu and a positional caller exits
        # 0. Every other code keeps the failure the step reported.
        wizard_collect_plan || plan_rc=$?
        if (( plan_rc == 3 )); then
            return 0
        elif (( plan_rc != 0 )); then
            return "$plan_rc"
        fi
        wizard_review_plan || plan_rc=$?
        if (( plan_rc == 3 )); then
            return 0
        elif (( plan_rc != 0 )); then
            return "$plan_rc"
        fi
        wizard_check_ssh_reachable || return $?
        wizard_apply_plan || return $?
        install_mode="$GOWAVE_INSTALL_MODE"
        # Only the wizard may replace a rejected ACME contact: a positional
        # run has nobody to confirm the new address and must not prompt.
        acme_interactive=1
        # Only this branch asks a traffic node where it exits. The lookup is a
        # request to a third party that sees the node's address, so a positional
        # install — which has nobody to confirm the answer — makes none.
        GOWAVE_COUNTRY_ASK="yes"
    else
        if [[ $# -eq 0 ]]; then
            wizard_missing_terminal || return $?
        fi
        parse_install_arguments "$@" || return $?
        install_mode="$GOWAVE_INSTALL_MODE"
    fi
    # A partial list is completed by prompting, and a prompt with no terminal is a
    # `read` under `set -e`: it exits 1 with nothing on either stream.
    if [[ ! -t 0 ]]; then
        local missing="" index
        local -a argument_names=("the panel domain" "the REALITY domain" "the acme email")
        for index in 0 1 2; do
            if [[ -z "${GOWAVE_INSTALL_POSITIONAL[$index]:-}" ]]; then
                missing+="${missing:+, }${argument_names[$index]}"
            fi
        done
        if [[ -n "$missing" ]]; then
            printf 'Error: no terminal to prompt on, so install needs %s.\n' "$missing" >&2
            printf '%s\n' "$GOWAVE_INSTALL_USAGE" >&2
            return 2
        fi
    fi
    # The argument and terminal contract above answers first; the privilege
    # refusal then lands before the mutation lock, the package bootstrap and
    # the first managed-path write.
    require_root "gowave-auto.sh install" || return 1
    # The local node keeps the operator's own word for this server on a wizard
    # run; an installation that never collected a plan keeps the historical
    # name so its state, tags and remarks stay what earlier versions produced.
    local local_node_name="${GOWAVE_LOCAL_NODE_NAME:-local-node}"
    acquire_lock
    if (( GOWAVE_DRAFT_RESUMED == 1 )); then
        CURRENT_STEP="resume: transaction recovery"
        wizard_resume_require_recovery || return 1
    else
        require_no_incomplete_journal "$JOURNAL_FILE" || return 1
    fi
    if [[ -e "$STATE_FILE" || -L "$STATE_FILE" ]]; then
        require_panel_access install || return 1
    fi
    local panel_domain="${GOWAVE_INSTALL_POSITIONAL[0]:-}"
    local reality_domain="${GOWAVE_INSTALL_POSITIONAL[1]:-}"
    local admin_email="${GOWAVE_INSTALL_POSITIONAL[2]:-}"
    local vision_domain="${GOWAVE_INSTALL_POSITIONAL[3]:-}"
    if (( ${#GOWAVE_INSTALL_POSITIONAL[@]} < 4 )); then
        vision_domain="${vision_domain:-${VISION_DOMAIN:-}}"
    fi
    if [[ "$install_mode" == "panel-only" ]]; then
        vision_domain=""
    fi

    if [[ -z "$panel_domain" ]]; then
        read -r -p "Enter GoWave Panel domain (e.g. vpn.example.com): " panel_domain
    fi
    if [[ -z "$reality_domain" ]]; then
        read -r -p "Enter REALITY domain (e.g. cdn.example.com): " reality_domain
    fi
    if [[ -z "$admin_email" ]]; then
        read -r -p "Enter Let's Encrypt admin email: " admin_email
    fi
    if [[ -z "$vision_domain" ]] && [[ -t 0 ]] && [[ ${#GOWAVE_INSTALL_POSITIONAL[@]} -eq 0 ]] && [[ "$install_mode" == "all-in-one" ]]; then
        local enable_vision="n"
        read -r -p "Configure optional VLESS TLS Vision? (requires a dedicated 3rd domain/subdomain) [y/N]: " enable_vision
        if [[ "$enable_vision" =~ ^[Yy]$ ]]; then
            read -r -p "Enter Vision domain (e.g. vision.example.com): " vision_domain
        fi
    fi
    local protocol_pack=""
    if [[ "$install_mode" != "panel-only" ]]; then
        protocol_pack="${GOWAVE_INSTALL_PROTOCOL_PACK:-auto}"
        if [[ -z "$protocol_pack" || "$protocol_pack" == "auto" ]]; then
            if [[ -n "$vision_domain" ]]; then protocol_pack=2; else protocol_pack=1; fi
        fi
        case "$protocol_pack" in
            2|4)
                if [[ -z "$vision_domain" ]]; then
                    echo "Error: --protocol-pack $protocol_pack requires a Vision domain." >&2
                    return 2
                fi
                ;;
            1|3)
                if [[ -n "$vision_domain" ]]; then
                    echo "Error: --protocol-pack $protocol_pack excludes the Vision domain." >&2
                    return 2
                fi
                ;;
            *)
                echo "Error: unsupported protocol pack: $protocol_pack" >&2
                return 2
                ;;
        esac
    fi
    # The required-input contract is pure shell, so it runs before any tool is
    # installed, before NGINX is stopped and before any managed path is written.
    # The REALITY domain probe that follows does need a handful of tools that
    # install_prerequisites would install later; get them first so a bare host
    # fails for a product reason rather than a missing interpreter.
    CURRENT_STEP="install: input contract"
    preflight_require_inputs install "$panel_domain" "$reality_domain" "$admin_email" "$vision_domain" || return $?

    # An installed host is migrated, never re-derived. The identity its own
    # managed configuration serves is read back, an ambiguity is named instead
    # of resolved, and nothing is written until the operator confirms it: a host
    # that predates the explicit ownership record keeps serving what it serves.
    CURRENT_STEP="install: existing-state inspection"
    if [[ -f "$STATE_FILE" || -L "$STATE_FILE" ]]; then
        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.cascade_cli guard-repeat \
            --state "$STATE_FILE" --op install || return $?
    fi
    local migration_rc=0
    migration_confirm_existing "$STATE_FILE" || migration_rc=$?
    case "$migration_rc" in
        0) ;;
        3)
            echo "Existing deployment left unchanged."
            return 0
            ;;
        *) return "$migration_rc" ;;
    esac

    # A failed readback cannot authorize rebuilding a previously verified Panel.
    local resume_finish=0
    if resume_recorded_panel resume_finish "$panel_domain" "$install_mode" "$wizard_dialog"; then
        return "$resume_finish"
    fi

    # An existing traffic Node keeps the composition its active Panel profile
    # carries: the requested pack does not silently shrink or extend it, a
    # legacy Node without Hysteria2 does not gain that inbound, and the Vision
    # domain the profile serves stays selected even when the repeat command
    # omitted it. A fresh host plans the requested pack and includes Hysteria2.
    local include_hysteria2=1
    if [[ "$install_mode" != "panel-only" && -f "$STATE_FILE" ]]; then
        local composition_lines existing_pack existing_hysteria existing_vision _key _value
        composition_lines=$(existing_node_composition_lines local "$STATE_FILE") || return 1
        if [[ -n "$composition_lines" ]]; then
            existing_pack="" existing_hysteria="" existing_vision=""
            while IFS=$'\t' read -r _key _value; do
                case "$_key" in
                    pack) existing_pack="$_value" ;;
                    hysteria) existing_hysteria="$_value" ;;
                    vision) existing_vision="$_value" ;;
                esac
            done <<< "$composition_lines"
            if [[ -n "$existing_pack" && "$existing_pack" =~ ^[1-4]$ ]]; then
                if [[ "$protocol_pack" != "$existing_pack" ]]; then
                    echo "Note: keeping existing local node composition (protocol pack $existing_pack)." >&2
                    protocol_pack="$existing_pack"
                fi
            fi
            if [[ -n "$existing_vision" ]]; then
                if [[ "$vision_domain" != "$existing_vision" ]]; then
                    [[ -z "$vision_domain" ]] || echo "Note: keeping existing local node Vision domain $existing_vision." >&2
                    vision_domain="$existing_vision"
                fi
            elif [[ "$protocol_pack" == "2" || "$protocol_pack" == "4" ]]; then
                echo "Error: the existing local node profile uses protocol pack $protocol_pack but carries no Vision domain; refusing to change its composition." >&2
                return 1
            elif [[ -n "$vision_domain" ]]; then
                echo "Note: existing local node has no Vision inbound; keeping its composition." >&2
                vision_domain=""
            fi
            if [[ "$existing_hysteria" == "0" ]]; then
                include_hysteria2=0
            else
                include_hysteria2=1
            fi
        fi
    fi

    draft_checkpoint panel running preflight 1 || true

    preflight_require_direct_dns "$panel_domain" "$reality_domain" "$vision_domain" || return 1
    # Opt-in, before the first mutation: the operator learns whether users in a
    # chosen country can reach the address at all, and nothing is sent unless
    # they consent.
    reachability_offer pre "$panel_domain" "${GOWAVE_PLAN_NODE_NAMES[@]}" || true
    bootstrap_early_tools || return 1

    validate_acme_server "${GOWAVE_ACME_SERVER:-}" || return 1
    local effective_acme_server="${GOWAVE_ACME_SERVER:-https://acme-v02.api.letsencrypt.org/directory}"
    # A lineage that already covers a name is adopted instead of issuing a second
    # one beside it: certbot names a lineage after --cert-name, so a host that
    # already serves `example.com-0001` would otherwise gain `example.com` and the
    # vhost would have to guess which one to point at. Selection only ever returns
    # a directory whose renewal config names this ACME directory, so the staging /
    # production isolation below still applies to the lineage actually picked.
    local panel_live reality_live vision_live="" panel_lineage reality_lineage vision_lineage=""
    panel_live=$(select_acme_lineage "$panel_domain" "$effective_acme_server") || return 1
    reality_live=$(select_acme_lineage "$reality_domain" "$effective_acme_server") || return 1
    if [[ -n "$vision_domain" ]]; then
        vision_live=$(select_acme_lineage "$vision_domain" "$effective_acme_server") || return 1
    fi
    panel_live="${panel_live:-/etc/letsencrypt/live/$panel_domain}"
    reality_live="${reality_live:-/etc/letsencrypt/live/$reality_domain}"
    if [[ -n "$vision_domain" ]]; then
        vision_live="${vision_live:-/etc/letsencrypt/live/$vision_domain}"
    fi
    panel_lineage=$(basename -- "$panel_live")
    reality_lineage=$(basename -- "$reality_live")
    if [[ -n "$vision_domain" ]]; then
        vision_lineage=$(basename -- "$vision_live")
    fi
    check_acme_lineage "$panel_domain" "$effective_acme_server" \
        "/etc/letsencrypt/renewal/$panel_lineage.conf" "$panel_live" || return 1
    check_acme_lineage "$reality_domain" "$effective_acme_server" \
        "/etc/letsencrypt/renewal/$reality_lineage.conf" "$reality_live" || return 1
    if [[ -n "$vision_domain" ]]; then
        check_acme_lineage "$vision_domain" "$effective_acme_server" \
            "/etc/letsencrypt/renewal/$vision_lineage.conf" "$vision_live" || return 1
    fi
    record_certificate_lineages "$STATE_FILE" "$panel_live" "$reality_live" "$vision_live" || return 1

    # The cover domain is an owned name the operator selected through
    # GOWAVE_COVER_DOMAIN -- documented non-interactive input, and what the
    # wizard's reviewed plan sets. It is never derived from the Panel domain's
    # suffix: the old last-two-label guess asked for a certificate for whatever
    # zone the Panel happened to sit in. A deployment that selects no Cover
    # domain serves no cover site, and says so instead of guessing one.
    local cover_domain="" cover_server_ip="" cover_server_ipv6="" cover_names=""
    # A host that predates the explicit record keeps the cover domain its own cover
    # vhost serves: the migration preview named it and the operator confirmed it.
    # Only an unselected input is filled -- a run that chooses a cover, including
    # the reviewed plan that chooses none, is never overridden.
    if [[ -z "${GOWAVE_COVER_DOMAIN+set}" ]]; then
        GOWAVE_COVER_DOMAIN=$(migration_adopted_cover "$STATE_FILE") || return 1
    fi
    if [[ -n "${GOWAVE_COVER_DOMAIN:-}" ]]; then
        cover_server_ip=$(resolve_panel_ipv4) || return 1
        cover_server_ipv6=$(resolve_panel_ipv6) || return 1
    fi
    cover_domain=$(cover_domain_for "$panel_domain" "$cover_server_ip" "$cover_server_ipv6") || return 1
    if [[ -n "$cover_domain" ]]; then
        cover_names=$(cover_site_names "$cover_domain") || return 1
    fi
    record_domain_ownership "$STATE_FILE" panel "$panel_domain" "$reality_domain" \
        "$vision_domain" "$cover_domain" "${GOWAVE_COVER_WWW:-no}" || return 1

    if [[ "$install_mode" == "panel-only" ]]; then
        echo "==> Starting GoWave Auto NGINX Panel-only Deployment..."
        echo "Installation Mode: Panel-only (no traffic plane, no local node)"
    else
        echo "==> Starting GoWave Auto NGINX All-in-One Deployment..."
        echo "Installation Mode: All-in-One"
    fi
    echo "Panel Domain:   $panel_domain"
    echo "Reality Domain: $reality_domain"
    if [[ "$install_mode" == "panel-only" ]]; then
        echo "Traffic Plane:  Disabled (Panel and cover site only)"
    elif [[ -n "$vision_domain" ]]; then
        echo "Vision Domain:  $vision_domain (VLESS TLS Vision enabled, protocol pack $protocol_pack)"
    elif [[ "$include_hysteria2" == "1" ]]; then
        echo "Vision Domain:  Disabled (protocol pack $protocol_pack, including Hysteria2 on UDP/443)"
    else
        echo "Vision Domain:  Disabled (existing protocol pack $protocol_pack without Hysteria2)"
    fi
    if [[ -n "$cover_domain" ]]; then
        echo "Cover Site:     ${cover_names//$'\n'/, } — cover site on the selected cover domain"
    else
        echo "Cover Site:     Disabled (no cover domain selected)"
    fi

    # Step 1: Preflight Environment Inspection
    CURRENT_STEP="install: preflight"
    check_os
    # A repeat install finds NGINX already serving the managed stream config.
    # Taking it down there is downtime for a live target, and the ACME stage
    # relies on that running vhost to answer challenges from the same webroot.
    local managed_nginx_in_place=0
    local nginx_was_active=0 bootstrap_nginx_activated=0 bootstrap_nginx_created=0
    if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet nginx; then
        nginx_was_active=1
    fi
    if [[ -f /etc/nginx/stream-enabled/gowave-stream.conf && -f /etc/nginx/conf.d/gowave-http.conf ]]; then
        managed_nginx_in_place=1
    fi
    run_preflight_panel
    if [[ "$install_mode" == "all-in-one" && "$include_hysteria2" == "1" ]]; then
        check_udp_port_availability 443 || return 1
    fi

    # Step 2: System Prerequisites
    CURRENT_STEP="install: prerequisites"
    install_prerequisites

    # Step 3: Host Security Hardening
    CURRENT_STEP="install: host security"
    configure_ssh_and_fail2ban
    configure_unattended_upgrades
    configure_swap
    configure_bbr_and_mtu "$STATE_FILE"
    configure_log_rotation

    # The baseline and the conflict verdict belong here, before the first step
    # that can change ingress: the local Node denies its API port before the
    # policy is applied, and a baseline taken after that would record this
    # install's own rule as the state to return to.
    CURRENT_STEP="install: firewall baseline"
    firewall_prepare_install "$install_mode" 3002 || return 1
    firewall_begin_transaction || return 1

    # The policy goes live here, before the certificate step: step 7 starts the
    # upstream Node installer, which opens its API port the moment it runs, and
    # a `ufw deny` written while UFW is inactive protects nothing. The later
    # call re-applies and re-verifies the same policy and does not enable twice.
    local policy_node_port=""
    case "$install_mode" in
        all-in-one) policy_node_port=3002 ;;
    esac
    configure_ufw false "" "$policy_node_port" || return 1

    # Step 4: Webroot ACME TLS Acquisition
    CURRENT_STEP="install: certificates"
    local acme_tx_id="install_$(date +%s)"
    verify_deploy_hook_preflight "/etc/letsencrypt/renewal-hooks/deploy/gowave-nginx.sh" "$acme_tx_id" || return 1
    # Snapshot under the lineage name, not the requested one: an adopted lineage
    # is thereby recorded as pre-existing, which is what stops
    # rollback_acme_lineages from deleting a certificate this run did not create.
    snapshot_acme_lineage "$acme_tx_id" "$panel_lineage"
    snapshot_acme_lineage "$acme_tx_id" "$reality_lineage"
    if [[ -n "$vision_domain" ]]; then
        snapshot_acme_lineage "$acme_tx_id" "$vision_lineage"
    fi

    rollback_acme_lineages() {
        local rollback_failed=0
        echo "ACME acquisition or verification failed. Rolling back certificate lineages..." >&2
        rollback_managed_deploy_hook "$acme_tx_id" 2>/dev/null || rollback_failed=1
        restore_acme_lineage "$acme_tx_id" "$panel_lineage" 2>/dev/null || rollback_failed=1
        restore_acme_lineage "$acme_tx_id" "$reality_lineage" 2>/dev/null || rollback_failed=1
        if [[ -n "$vision_domain" ]]; then
            restore_acme_lineage "$acme_tx_id" "$vision_lineage" 2>/dev/null || rollback_failed=1
        fi
        if (( bootstrap_nginx_created == 1 )); then
            rm -f /etc/nginx/conf.d/00-bootstrap-acme.conf || rollback_failed=1
            bootstrap_nginx_created=0
        fi
        if (( managed_nginx_in_place == 0 )); then
            if (( bootstrap_nginx_activated == 1 )); then
                if (( nginx_was_active == 1 )); then
                    reload_nginx_strict || rollback_failed=1
                else
                    systemctl stop nginx || rollback_failed=1
                fi
                bootstrap_nginx_activated=0
            fi
        fi
        if [[ "$rollback_failed" -ne 0 ]]; then
            echo "CRITICAL: ACME rollback incomplete; certificate lineage or deploy-hook restoration failed. Recovery snapshot retained for operator intervention." >&2
        else
            echo "ACME certificate lineage rollback completed successfully." >&2
        fi
        # Preserve the caller's original deployment failure status; the explicit
        # diagnostic above distinguishes a complete rollback from partial recovery.
        return 0
    }

    # Issuance-only extra arguments for `certbot certonly`. Installation-time
    # renewal dry runs select their own staging or validated fixture endpoint
    # separately, so explicit production issuance never redirects dry runs to
    # production.
    local -a certbot_extra_args=()
    if [[ -n "${GOWAVE_ACME_SERVER:-}" ]]; then
        certbot_extra_args+=(--server "$GOWAVE_ACME_SERVER")
    fi

    # Certbot's own output can carry the account contact, so each attempt is
    # classified from a private log and the log is never printed. The retry
    # wrapper runs the caller's safe rollback first and corrects only the email.
    acquire_certificates() {
        ACME_LAST_ERROR=""
        if (( managed_nginx_in_place == 1 )); then
            # The managed :80 vhost already answers ACME challenges for these names
            # from the same webroot, so a bootstrap vhost would only duplicate every
            # server name NGINX is serving.
            true
        else
            if [[ -e /etc/nginx/conf.d/00-bootstrap-acme.conf || -L /etc/nginx/conf.d/00-bootstrap-acme.conf ]]; then
                echo "Error: Existing bootstrap NGINX configuration requires operator review; refusing to overwrite it." >&2
                return 1
            fi
            bootstrap_nginx_created=1
            if ! generate_bootstrap_acme_vhost "$panel_domain" "$reality_domain" "/etc/nginx/conf.d/00-bootstrap-acme.conf" "/proc/net/if_inet6" "$vision_domain" "$cover_domain"; then
                echo "Error: Failed to generate bootstrap ACME NGINX configuration." >&2
                return 1
            fi
            bootstrap_nginx_activated=1
            if ! reload_nginx_strict; then
                echo "Error: Failed to activate bootstrap ACME NGINX configuration." >&2
                return 1
            fi
        fi

        if ! command -v certbot >/dev/null 2>&1; then
            echo "Error: certbot is required for production TLS certificate acquisition but not installed." >&2
            return 1
        fi

        # One attempt, judged from a private log that is removed immediately.
        acquire_one() {
            local log rc=0
            log=$(mktemp "${TMPDIR:-/tmp}/gowave-acme.XXXXXX") || return 1
            chmod 0600 "$log"
            run_certbot "$@" >"$log" 2>&1 || rc=$?
            if (( rc != 0 )); then
                ACME_LAST_ERROR=$(acme_failure_kind "$log")
            fi
            rm -f "$log"
            return "$rc"
        }

        echo "Acquiring Let's Encrypt TLS certificate for Panel ($panel_domain)..."
        acquire_one certonly --webroot -w "$ACME_WEBROOT" \
            -d "$panel_domain" --cert-name "$panel_lineage" \
            --non-interactive --agree-tos -m "$admin_email" --keep-until-expiring \
            "${certbot_extra_args[@]}" \
            || return 1

        echo "Acquiring Let's Encrypt TLS certificate for REALITY cover ($reality_domain)..."
        # The REALITY certificate also covers the cover names the operator
        # selected, so one lineage serves both the probe fallback and the landing
        # page. The alias join is a choice recorded in the plan, not an assumption.
        local reality_cert_args=(-d "$reality_domain")
        local reality_cert_flags=()
        if [[ -n "$cover_domain" ]]; then
            local cover_name
            while IFS= read -r cover_name; do
                [[ -n "$cover_name" ]] || continue
                reality_cert_args+=(-d "$cover_name")
            done <<< "$cover_names"
            reality_cert_flags+=(--expand)
        fi
        acquire_one certonly --webroot -w "$ACME_WEBROOT" \
            "${reality_cert_args[@]}" "${reality_cert_flags[@]}" --cert-name "$reality_lineage" \
            --non-interactive --agree-tos -m "$admin_email" --keep-until-expiring \
            "${certbot_extra_args[@]}" \
            || return 1

        if [[ -n "$vision_domain" ]]; then
            echo "Acquiring Let's Encrypt TLS certificate for VLESS Vision ($vision_domain)..."
            acquire_one certonly --webroot -w "$ACME_WEBROOT" \
                -d "$vision_domain" --cert-name "$vision_lineage" \
                --non-interactive --agree-tos -m "$admin_email" --keep-until-expiring \
                "${certbot_extra_args[@]}" \
                || return 1
        fi

        if (( bootstrap_nginx_created == 1 )); then
            rm -f /etc/nginx/conf.d/00-bootstrap-acme.conf || return 1
            bootstrap_nginx_created=0
        fi
        return 0
    }

    acme_acquire_with_contact_correction acquire_certificates admin_email "$acme_interactive" \
        rollback_acme_lineages wizard_read_email "$(wizard_acme_contact_message)" || return 1

    # Verify certificates cryptographically (refuse to proceed with invalid or missing certificates)
    local cover_verified=1 cover_name
    if [[ -n "$cover_domain" ]]; then
        while IFS= read -r cover_name; do
            [[ -n "$cover_name" ]] || continue
            if ! verify_acme_certificate "$cover_name" "$reality_live"; then
                cover_verified=0
            fi
        done <<< "$cover_names"
    fi
    if ! verify_acme_certificate "$panel_domain" "$panel_live" || \
       ! verify_acme_certificate "$reality_domain" "$reality_live" || \
       (( cover_verified == 0 )) || \
       { [[ -n "$vision_domain" ]] && ! verify_acme_certificate "$vision_domain" "$vision_live"; }; then
        rollback_acme_lineages
        return 1
    fi

    # Step 5: NGINX Configuration
    CURRENT_STEP="install: nginx"
    configure_certbot_deploy_hook "$acme_tx_id" || return 1
    local ngx_compat=0
    case "$protocol_pack" in
        3|4) ngx_compat=1 ;;
    esac
    activate_production_nginx /etc/nginx "$panel_domain" "$reality_domain" "$vision_domain" "$cover_domain" "$install_mode" "$panel_live" "$reality_live" "$ngx_compat" || return 1

    # A renewal path nobody exercised is an assumption: the production vhost is
    # what answers the next HTTP-01 challenge, and the recorded authenticator and
    # the deploy hook only run when a renewal does. The dry run revalidates each
    # lineage this install owns through that path while NGINX serves the
    # production configuration, and it stores no certificate.
    CURRENT_STEP="install: renewal dry run"
    local owned_lineage
    for owned_lineage in "$panel_lineage" "$reality_lineage" ${vision_lineage:+"$vision_lineage"}; do
        if ! verify_renewal_dry_run "$owned_lineage"; then
            echo "Error: the renewal dry run for $owned_lineage failed; a certificate this run installed would not renew." >&2
            return 1
        fi
    done

    # Step 6: GoWave Panel Native Installation
    CURRENT_STEP="install: panel"
    local panel_inputs_before="" panel_inputs_after=""
    if systemctl is-active --quiet gowave.service; then
        panel_inputs_before=$(panel_startup_fingerprint "$GOWAVE_DIR" 2>/dev/null) || panel_inputs_before=""
    fi
    download_panel_release "$GOWAVE_DIR" "${GOWAVE_PANEL_VERSION:-$GOWAVE_DEFAULT_VERSION}"
    generate_panel_env "$GOWAVE_DIR" "$panel_domain" "$panel_domain/api/sub"
    # The dashboard prefix lives in the Panel's own configuration. A release that
    # does not read it would answer at the standard path, so the install stops
    # before starting the service instead of exposing an unprefixed dashboard.
    local panel_base_path panel_login_url
    panel_base_path=$(panel_env_base_path "$GOWAVE_DIR")
    if [[ -n "$panel_base_path" ]] && ! panel_artifact_supports_base_path "$GOWAVE_DIR/gowave-server"; then
        echo "Error: this GoWave release does not read PANEL_BASE_PATH; the dashboard would stay at the standard path. Pin a release that supports the prefix." >&2
        return 1
    fi
    panel_login_url=$(panel_login_url "$panel_domain" "$panel_base_path")
    if [[ -n "${SCRIPT_DIR:-}" && -f "$SCRIPT_DIR/gowave-auto.sh" ]]; then
        install -d -m 0755 /usr/local/sbin
        local launcher_target="$SCRIPT_DIR/gowave-auto.sh"
        if [[ -f /opt/gowave-auto-nginx-dist/current/gowave-auto.sh ]]; then
            launcher_target="/opt/gowave-auto-nginx-dist/current/gowave-auto.sh"
        fi
        ln -sfn "$launcher_target" /usr/local/sbin/gowave-auto.sh
    fi
    configure_panel_systemd "$GOWAVE_DIR"
    panel_inputs_after=$(panel_startup_fingerprint "$GOWAVE_DIR") || return 1
    if ! systemctl is-active --quiet gowave.service; then
        systemctl start --no-ask-password gowave.service || return 1
    elif [[ "$panel_inputs_before" != "$panel_inputs_after" ]] ||
         ! verify_panel_install_policy "$GOWAVE_DIR" 2>/dev/null; then
        systemctl restart --no-ask-password gowave.service || return 1
    fi
    systemctl is-active --quiet gowave.service || return 1
    systemctl start --no-ask-password gowave-update.path || return 1
    # A database the install created before the service ran belongs to root; only
    # the files the service creates itself inherit UMask. Repair what exists, so
    # a fresh install ends owner-only instead of inheriting the mode of whichever
    # step touched the file first.
    secure_panel_database "$GOWAVE_DIR" || return 1
    verify_panel_startup 127.0.0.1 3000 30 || return 1
    verify_panel_install_policy "$GOWAVE_DIR" || return 1
    verify_panel_prefix_mount 3000 "$panel_base_path"
    verify_public_tls_sni "$panel_domain"

    # Step 7: Local Node Installation (the traffic plane is absent in Panel-only)
    CURRENT_STEP="install: local node"
    local local_country="${GOWAVE_LOCAL_COUNTRY:-}"
    if [[ "$install_mode" == "all-in-one" ]]; then
        local secret_key identity
        secret_key=$(extract_secret_key "$GOWAVE_DIR")
        draft_checkpoint local-node running deployment 1 || true
        install_local_node "$secret_key" 3002
        verify_node_mtls_health "$secret_key" 3002
        # The answer is about the route this node's traffic leaves from, and it
        # is asked once the node serves. The name follows it, in the same order a
        # Node takes, and both are read before the registration below.
        # A rerun keeps the name the deployment recorded: a second name would be
        # a second node, and the Panel refuses a second node by the same name.
        local recorded_name=""
        recorded_name=$(python3 - "$STATE_FILE" <<'PY' || true
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        state = json.load(handle)
except (OSError, ValueError):
    raise SystemExit(0)
for node in state.get("nodes") or []:
    if isinstance(node, dict) and node.get("address") == "127.0.0.1" and node.get("name"):
        print(node["name"])
        break
PY
        )
        local identity_country=""
        identity=$(wizard_local_node_identity 127.0.0.1 "$recorded_name") || identity=""
        if [[ "$identity" == *$'\t'* ]]; then
            identity_country="${identity%%$'\t'*}"
            local_node_name="${identity#*$'\t'}"
        fi
        if [[ -n "$identity_country" ]]; then
            local_country="$identity_country"
        fi
        # The handshake that just completed is the local node's evidence: the
        # checkpoint records the verdict and the name it registered, and a
        # resumed run re-runs this same handshake instead of reinstalling.
        draft_checkpoint local-node verified complete 1 "" "$local_node_name" || true
        configure_ufw false "" 3002
    else
        configure_ufw false "" ""
    fi

    # The report is written once every control it covers has been applied and
    # read back. It re-verifies each of them here, so its verdict is about this
    # host now, not about what a step printed earlier.
    CURRENT_STEP="install: security report"
    if [[ "$install_mode" == "all-in-one" ]]; then
        write_security_report aio 3002 "" "${_FIREWALL_POLICY_IPV6:-false}" "${_DOT_RECOVERY:-unknown}" || return 1
    else
        write_security_report panel-only "" "" "${_FIREWALL_POLICY_IPV6:-false}" "${_DOT_RECOVERY:-unknown}" || return 1
    fi

    # Step 9: REST API Provisioning
    CURRENT_STEP="install: provisioning"
    echo "Executing REST API bootstrapping and MVP profile provisioning..."

    local local_ipv6_enabled="0"
    if declare -F check_kernel_ipv6 >/dev/null 2>&1 && check_kernel_ipv6 /proc/net/if_inet6 2>/dev/null; then
        local_ipv6_enabled="1"
    fi
    local local_dns_query_strategy="UseIPv4"
    if [[ "$local_ipv6_enabled" == "1" ]]; then
        local_dns_query_strategy="UseIP"
    fi
    if [[ "$install_mode" == "all-in-one" && "$include_hysteria2" == "1" ]]; then
        if [[ ! -r "$panel_live/fullchain.pem" || ! -r "$panel_live/privkey.pem" ]]; then
            echo "Error: primary certificate files under $panel_live are not readable for Hysteria2." >&2
            rollback_acme_lineages
            return 1
        fi
    fi

    local had_existing_local_node=0
    if [[ -f "$STATE_FILE" ]]; then
        if PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B - "$STATE_FILE" <<'PY'
import json, sys
try:
    st = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    raise SystemExit(1)
raise SystemExit(0 if isinstance(st, dict) and str(st.get("localNodeUuid") or "").strip() else 1)
PY
        then
            had_existing_local_node=1
        fi
    fi

    if ! validate_existing_server_routing_state "$STATE_FILE"; then
        if [[ "$install_mode" == "all-in-one" ]]; then
            rollback_acme_lineages
        fi
        return 1
    fi
    if [[ "$install_mode" == "all-in-one" ]]; then
        if ! verify_local_aio_policy_before_install "$STATE_FILE"; then
            rollback_acme_lineages
            return 1
        fi
    fi

    if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" \
        XRAY_SERVER_VERSION="${XRAY_SERVER_VERSION:-}" \
        GOWAVE_MIHOMO_X25519="${GOWAVE_MIHOMO_X25519:-}" \
        GOWAVE_REALITY_FINGERPRINT="${GOWAVE_REALITY_FINGERPRINT:-}" \
        GOWAVE_PRIMARY_CERT_DIR="${panel_live}" \
        GOWAVE_VISION_CERT_DIR="${vision_live}" \
        GOWAVE_IPV6_ENABLED="$local_ipv6_enabled" \
        GOWAVE_DNS_QUERY_STRATEGY="$local_dns_query_strategy" \
        GOWAVE_LOCAL_NODE_NAME="$local_node_name" \
        GOWAVE_LOCAL_COUNTRY="$local_country" \
        GOWAVE_PANEL_LOGIN_URL="$panel_login_url" \
        GOWAVE_ROUTING_PRESET="${GOWAVE_PLAN_ROUTING_PRESET:-}" \
        GOWAVE_PROTOCOL_PACK="$protocol_pack" \
        GOWAVE_INCLUDE_HYSTERIA2="$include_hysteria2" \
        GOWAVE_CASCADE_PLANNED="$(( ${GOWAVE_PLAN_CASCADE_COUNT:-0} > 0 ? 1 : 0 ))" \
        GOWAVE_CASCADE_PLAN_PARTICIPANT_KEYS="$(_wizard_cascade_participant_keys)" \
        GOWAVE_NODE_PLAN_KEY="local-node" \
        GOWAVE_SERVER_ROUTING_PRESET="${GOWAVE_SERVER_ROUTING_PRESET:-${GOWAVE_PLAN_SERVER_ROUTING_PRESET:-}}" \
        GOWAVE_NODE_CORE_BIN="${GOWAVE_NODE_INSTALL_DIR:-/opt/gowave-node}/rw-core" \
        GOWAVE_NODE_ASSETS_DIR="$(resolve_node_assets_dir "${GOWAVE_NODE_INSTALL_DIR:-/opt/gowave-node}")" \
        python3 - \
        "$SCRIPT_DIR" "$panel_domain" "$reality_domain" "$(wizard_language)" \
        "$JOURNAL_FILE" "$STATE_FILE" "$vision_domain" "$install_mode" <<'PY'
import json
import os
import sys
import time

(script_dir, panel_domain, reality_domain, language,
 journal_path, state_path, *extra) = sys.argv[1:]
vision_domain = extra[0] if extra and extra[0] else None
mode = extra[1] if len(extra) > 1 and extra[1] else "all-in-one"
# The name the operator chose for this server. It reaches profile tags and Host
# remarks, which is why the wizard validates it as an identifier before it gets
# here; an installation without a plan keeps the name earlier versions wrote.
local_node_name = (os.environ.get("GOWAVE_LOCAL_NODE_NAME") or "").strip() or "local-node"
panel_login_url = (os.environ.get("GOWAVE_PANEL_LOGIN_URL") or "").strip() or None
sys.path.insert(0, script_dir)
from modules.api_client import atomic_write_state, confirmed_country, existing_node_composition
from modules.panel_access import AccessStopped, bootstrap
from modules.server_routing_runtime import verify_compiled_profile_with_core
from modules.cascade import (
    direct_node_squad_name,
    grant_squad_to_user,
    plan_node_is_cascade_participant,
)
from modules.egress import measure_egress_ipv4
from modules.recovery import write_journal_atomically

journal = {
    "transaction_id": f"provision_{int(time.time())}",
    "op": "provision",
    "state": "PROVISION_PREPARED",
    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "entities": {},
}
write_journal_atomically(journal_path, journal)

try:
    client = bootstrap(state_path, panel_domain, panel_login_url, language)
except AccessStopped as exc:
    raise SystemExit(str(exc)) from None
except Exception as exc:
    raise SystemExit(f"Cannot establish Panel service access ({type(exc).__name__}).") from None

def persist_transaction_entities(entities):
    journal["state"] = "PROVISION_APPLYING"
    journal["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    journal["entities"] = list(entities)
    write_journal_atomically(journal_path, journal)

client.transaction_callback = persist_transaction_entities

# The client-routing preset the operator chose at review, applied here: the
# Panel answered a login, and nothing has been summarised yet. A preset that
# cannot be fetched or checked raises before its first PATCH, and a PATCH that
# fails restores the rows already written, so a failed apply leaves the Panel's
# templates exactly as it found them.
routing_choice = (os.environ.get("GOWAVE_ROUTING_PRESET") or "").strip() or "none"
routing_records = {"routingPreset": routing_choice, "routingTemplates": []}
if routing_choice != "none":
    from modules import subscription_presets
    applied_routing = subscription_presets.apply_preset(
        client, subscription_presets.prepare(routing_choice))
    routing_records = subscription_presets.state_records(routing_choice, applied_routing)


PROFILE_NAME = f"GoWave Node {local_node_name} Profile"

existing_cc = "bbr"
existing_state = {}
if os.path.exists(state_path):
    try:
        with open(state_path, encoding="utf-8") as state_file:
            existing_state = json.load(state_file)
    except Exception:
        existing_state = {}
if not isinstance(existing_state, dict):
    existing_state = {}
existing_cc = existing_state.get("congestionControl", "bbr")

# The exit country the operator confirmed for this server. A run that asked
# nothing keeps the answer an earlier run stored, so a positional rerun cannot
# erase a label the operator already confirmed.
previous_local_country = ""
previous_local_hosts = []
previous_local_egress = str(existing_state.get("localEgressIp") or "")
for known in existing_state.get("nodes") or []:
    if isinstance(known, dict) and known.get("name") == local_node_name:
        previous_local_country = str(known.get("country") or "")
        if not previous_local_egress:
            previous_local_egress = str(known.get("egressIp") or "")
        recorded_hosts = known.get("hostUuids")
        if isinstance(recorded_hosts, list):
            previous_local_hosts = [str(u) for u in recorded_hosts if u]
local_country = confirmed_country(
    os.environ.get("GOWAVE_LOCAL_COUNTRY"), previous_local_country
)
cascade_planned = os.environ.get("GOWAVE_CASCADE_PLANNED") == "1"
local_plan_key = (os.environ.get("GOWAVE_NODE_PLAN_KEY") or "local-node").strip() or "local-node"
local_is_cascade_participant = plan_node_is_cascade_participant(local_plan_key)

if mode == "panel-only":
    # Nothing exists that an inbound could reference, so the install stops at
    # the credentials the operator needs to reach the Panel. The first node add
    # creates the profile, the inbounds, the squad, and the host records.
    short_uuid = client.provision_user("default-user", None)
    default_user = client.get_user_by_username("default-user") or {}
    journal["entities"] = client.transaction_entities
    write_journal_atomically(journal_path, journal)

    # This write owns the provisioning fields, not the whole document: an earlier
    # step recorded domain ownership (and certificate lineages) here, and a fresh
    # dict dropped them. Without them the next install reads the host as a legacy
    # deployment it must not touch without a terminal, so a rerun of this very
    # version stops at the migration gate.
    state = {}
    if os.path.exists(state_path):
        try:
            with open(state_path, encoding="utf-8") as handle:
                recorded = json.load(handle)
            if isinstance(recorded, dict):
                state = recorded
        except (OSError, ValueError):
            state = {}
    state.update({
        **routing_records,
        "schemaVersion": 2,
        "installationMode": "panel-only",
        "panelDomain": panel_domain,
        "realityDomain": reality_domain,
        "congestionControl": existing_cc,
        "defaultUserShortUuid": short_uuid,
        "defaultUserId": default_user.get("id") if default_user.get("shortUuid") == short_uuid else None,
        "nodes": [],
    })
    atomic_write_state(state, state_path)

    journal["state"] = "PROVISION_COMMITTED"
    journal["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    write_journal_atomically(journal_path, journal)
    sys.exit(0)

# A repeated install reuses the REALITY material and the API token the installed
# Panel already publishes: new keys would invalidate every subscription already
# served, and a new token would leave a duplicate behind.
existing_local_uuid = str(existing_state.get("localNodeUuid") or "")
local_state_entry = next(
    (
        item for item in existing_state.get("nodes") or []
        if isinstance(item, dict) and (
            str(item.get("uuid") or "") == existing_local_uuid
            or str(item.get("address") or "") == "127.0.0.1"
        )
    ),
    None,
)
if not existing_local_uuid and local_state_entry is not None:
    existing_local_uuid = str(local_state_entry.get("uuid") or "")
existing_local_name = str((local_state_entry or {}).get("name") or local_node_name)
existing_sr_map = existing_state.get("serverRouting")
existing_local_policy = (
    existing_sr_map.get(existing_local_uuid)
    if existing_local_uuid and isinstance(existing_sr_map, dict)
    else None
)
existing_composition = None
if existing_state:
    existing_composition = existing_node_composition(
        client, existing_state,
        node_uuid=existing_local_uuid,
        node_name=existing_local_name,
        node_address="127.0.0.1",
    )
requested_pack = str(os.environ.get("GOWAVE_PROTOCOL_PACK") or "").strip()
include_hysteria2 = True
if existing_composition is not None:
    protocol_pack = int(existing_composition["protocolPack"])
    include_hysteria2 = bool(existing_composition["hysteria2"])
    existing_vision_domain = str(existing_composition.get("visionDomain") or "").strip()
    if existing_vision_domain:
        vision_domain = existing_vision_domain
    elif protocol_pack in (2, 4):
        raise SystemExit(
            f"Error: existing local node profile uses protocol pack {protocol_pack} "
            "but carries no Vision domain; refusing to change its composition"
        )
    else:
        vision_domain = None
    if requested_pack in ("1", "2", "3", "4") and int(requested_pack) != protocol_pack:
        print(f"Note: keeping existing node composition (protocol pack {protocol_pack}).", file=sys.stderr)
elif requested_pack in ("1", "2", "3", "4"):
    protocol_pack = int(requested_pack)
    include_hysteria2 = (os.environ.get("GOWAVE_INCLUDE_HYSTERIA2") or "1") != "0"
else:
    raise SystemExit("Error: a protocol pack (1-4) is required for a new local node")
planned_server_preset = (os.environ.get("GOWAVE_SERVER_ROUTING_PRESET") or "").strip()
if existing_local_policy is None and planned_server_preset in ("RU", "CN", "IR"):
    initial_local_policy = {"preset": planned_server_preset}
else:
    initial_local_policy = existing_local_policy
installed_material = client.existing_reality_material(PROFILE_NAME, reality_domain)
if installed_material:
    x25519 = {
        "privateKey": installed_material["privateKey"],
        "publicKey": installed_material["publicKey"],
    }
    short_ids = installed_material["shortIds"]
else:
    x25519 = client.generate_x25519()
    short_ids = None
from modules.server_dns import get_node_server_dns

existing_local_dns = None
if isinstance(existing_state, dict) and existing_state.get("localNodeUuid"):
    existing_local_dns = get_node_server_dns(existing_state, existing_state["localNodeUuid"])

primary_cert_dir = os.environ.get("GOWAVE_PRIMARY_CERT_DIR") or f"/etc/letsencrypt/live/{panel_domain}"
raw_config = client.compile_config_profile(
    local_node_name, reality_domain, x25519["privateKey"], short_ids=short_ids,
    public_key=x25519.get("publicKey"), vision_domain=vision_domain, panel_domain=panel_domain,
    vision_cert_dir=os.environ.get("GOWAVE_VISION_CERT_DIR") or None,
    primary_cert_dir=primary_cert_dir,
    include_hysteria2=include_hysteria2,
    server_routing=initial_local_policy,
    protocol_pack=protocol_pack,
    server_dns=existing_local_dns,
)
verify_compiled_profile_with_core(
    raw_config,
    os.environ.get("GOWAVE_NODE_CORE_BIN") or "/opt/gowave-node/rw-core",
    os.environ.get("GOWAVE_NODE_ASSETS_DIR") or "/opt/gowave-node",
)
profile = client.provision_config_profile(PROFILE_NAME, raw_config)
profile_uuid = profile["profile_uuid"]
inbounds = profile["inbounds"]
inbound_uuids = [item["uuid"] for item in inbounds]
journal["entities"] = client.transaction_entities
write_journal_atomically(journal_path, journal)

node_uuid = client.associate_node(local_node_name, "127.0.0.1", 3002, profile_uuid, inbound_uuids,
                                  country_code=local_country)
journal["entities"] = client.transaction_entities
write_journal_atomically(journal_path, journal)

client.finalize_profile_geodata(
    profile_uuid, node_uuid, policy=initial_local_policy, include_ads_block=True,
    server_dns=existing_local_dns,
)
journal["entities"] = client.transaction_entities
write_journal_atomically(journal_path, journal)

squad_uuid = client.provision_internal_squad("Default MVP Squad", inbound_uuids)
journal["entities"] = client.transaction_entities
write_journal_atomically(journal_path, journal)

# A fresh plan with Cascades gives `default-user` access to every node outside
# every planned Cascade through that node's own `Direct: <node-name>` group,
# without enrolling it in the broad Default MVP Squad.
direct_squad_uuid = None
if cascade_planned and not local_is_cascade_participant:
    direct_squad_uuid = client.provision_internal_squad(direct_node_squad_name(local_node_name), inbound_uuids)
    journal["entities"] = client.transaction_entities
    write_journal_atomically(journal_path, journal)

host_uuids = client.provision_hosts(
    profile_uuid, inbounds, node_uuid, squad_uuid,
    panel_domain, reality_domain, node_name=local_node_name, vision_domain=vision_domain,
    known_host_uuids=previous_local_hosts, country=local_country,
    extra_squad_uuids=[direct_squad_uuid] if direct_squad_uuid else None,
)
if not client.verify_node_associations(node_uuid, profile_uuid, host_uuids):
    raise SystemExit(
        "Error: the Panel did not confirm the local node's active profile, inbounds "
        "and Host associations after provisioning."
    )
journal["entities"] = client.transaction_entities
write_journal_atomically(journal_path, journal)

short_uuid = client.provision_user("default-user", None if cascade_planned else squad_uuid)
default_user = client.get_user_by_username("default-user") or {}
if direct_squad_uuid:
    grant_squad_to_user(client, "default-user", direct_squad_uuid)
journal["entities"] = client.transaction_entities
write_journal_atomically(journal_path, journal)

hysteria2_record = None
if include_hysteria2:
    hysteria2_record = {
        "enabled": True,
        "primaryDomain": panel_domain,
        "primaryCertDir": primary_cert_dir,
        "ipv6": os.environ.get("GOWAVE_IPV6_ENABLED") == "1",
    }
local_node_entry = {
    "name": local_node_name,
    "address": "127.0.0.1",
    "port": 3002,
    "uuid": node_uuid,
    "protocolPack": protocol_pack,
}
if hysteria2_record is not None:
    local_node_entry["hysteria2"] = hysteria2_record
if vision_domain:
    local_node_entry["visionDomain"] = vision_domain
if local_country:
    local_node_entry["country"] = local_country
if host_uuids:
    # The records this run owns. The next run reconciles by these identities
    # first, so a label that moved does not turn into a second set of Hosts.
    local_node_entry["hostUuids"] = list(host_uuids)

# The address this server leaves from, observed once from the node itself. A
# cloud 1:1 NAT or a loopback registration address makes the registered
# address unusable as an expected Cascade egress, so the probe prefers this
# measurement. A failed lookup is a warning: the node is installed anyway and
# the probe resolves the side by another source.
local_egress_ip = measure_egress_ipv4()
if not local_egress_ip:
    local_egress_ip = previous_local_egress
    if not local_egress_ip:
        print(
            "Warning: could not determine the local node egress IPv4 address; "
            "the Cascade probe will resolve it later.",
            file=sys.stderr,
        )
if local_egress_ip:
    local_node_entry["egressIp"] = local_egress_ip

# Keep what an earlier step recorded (domain ownership, certificate lineages):
# this write owns the provisioning fields, not the whole document. A fresh dict
# here dropped `domainOwnership`, and the next install then read the host as a
# legacy deployment it refuses to touch without a terminal.
state = {}
if os.path.exists(state_path):
    try:
        with open(state_path, encoding="utf-8") as handle:
            recorded = json.load(handle)
        if isinstance(recorded, dict):
            state = recorded
    except (OSError, ValueError):
        state = {}
state_update = {
    **routing_records,
    "schemaVersion": 2,
    "installationMode": "all-in-one",
    "panelDomain": panel_domain,
    "realityDomain": reality_domain,
    "congestionControl": existing_cc,
    "nodePort": 3002,
    "localNodeUuid": node_uuid,
    "profileUuid": profile_uuid,
    "squadUuid": squad_uuid,
    "defaultUserShortUuid": short_uuid,
    "defaultUserId": default_user.get("id") if default_user.get("shortUuid") == short_uuid else None,
    "nodes": [local_node_entry],
}
if hysteria2_record is not None:
    state_update["hysteria2"] = hysteria2_record
if local_egress_ip:
    state_update["localEgressIp"] = local_egress_ip
if hysteria2_record is None:
    state.pop("hysteria2", None)
state.update(state_update)
atomic_write_state(state, state_path)

journal["state"] = "PROVISION_COMMITTED"
journal["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
write_journal_atomically(journal_path, journal)
PY
    then
        echo "Initial API provisioning failed; attempting action-aware rollback." >&2
        rollback_acme_lineages
        if [[ -f "$JOURNAL_FILE" ]] && ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -c "
from modules.api_client import rollback_provisioning
import sys
sys.exit(0 if rollback_provisioning('$JOURNAL_FILE', '$STATE_FILE', '$CREDENTIALS_FILE') else 1)
"; then
            echo "CRITICAL: API rollback incomplete; recovery journal requires operator attention." >&2
        fi
        return 1
    fi

    # The deploy-hook ownership manifest stays behind after commit: it is the
    # host-local record that lets a later install recognise the hook it wrote.
    cleanup_acme_snapshot "$acme_tx_id" "$panel_domain"
    cleanup_acme_snapshot "$acme_tx_id" "$reality_domain"
    if [[ -n "$vision_domain" ]]; then
        cleanup_acme_snapshot "$acme_tx_id" "$vision_domain"
    fi
    # A verified install keeps no firewall baseline behind; a failed one keeps
    # the image its compensation restored from.
    firewall_commit_transaction

    if [[ "$install_mode" == "all-in-one" ]]; then
        remove_local_geodata_refresh_timer || true
        record_local_node_server_routing_after_install "$STATE_FILE" || return 1
        local local_dns_uuid=""
        local_dns_uuid=$(PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B - "$STATE_FILE" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as handle:
    st = json.load(handle)
print(str(st.get("localNodeUuid") or ""))
PY
        ) || local_dns_uuid=""
        if [[ -n "$local_dns_uuid" ]] && (( had_existing_local_node == 0 )); then
            apply_initial_node_server_dns "$local_dns_uuid" "$local_country" 1 || true
        fi
    fi

    # The Panel answered its own health check, its public SNI and its API, so
    # this is the moment the draft may call it verified. A checkpoint records a
    # verdict reached here, never a command that merely exited 0.
    draft_checkpoint panel verified complete 1 || true
    install_finish "$panel_domain" "$wizard_dialog"
}

# Single first-login summary shared by both branches of install_finish.
# Never reads or outputs the initial password; positional runs stay pure English
# without consulting the wizard translation catalog.
print_install_login_block() {
    local login_url="$1" wizard_dialog="${2:-0}"
    local note_info="" note_state="unverified" admin_username=""
    note_info=$(PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -P -m modules.panel_credentials \
        inspect-install "$STATE_FILE" "$login_url" 2>/dev/null) || note_info=$'unverified\t'
    IFS=$'\t' read -r note_state admin_username <<< "$note_info"
    note_state="${note_state:-unverified}"
    if (( wizard_dialog == 1 )); then
        wizard_print_first_login_guide "$login_url" "$note_state" "$admin_username"
        return 0
    fi
    printf 'Panel Web UI:        %s\n' "$login_url"
    case "$note_state" in
        verified)
            printf 'Username:            %s\n' "$admin_username"
            printf '%s\n' "Initial password was generated automatically."
            printf '%s\n' "To view it in the interactive menu, select [i] Panel login credentials."
            printf '%s\n' "Already exited the menu? On the Panel server in a private root terminal, run:"
            printf '%s\n' "cat /root/gowave-credentials.txt"
            printf '%s\n' "The command finishes on its own and leaves the text on screen."
            printf '%s\n' "If you change the administrator password, this note is not updated. Use your new password."
            ;;
        absent)
            printf '%s\n' "Initial login note is not present on this server. Use the credentials saved in your password manager (menu item [i] Panel login credentials)."
            ;;
        *)
            printf '%s\n' "Check Panel login status in an interactive root session via menu item [i] Panel login credentials."
            ;;
    esac
}

# Announce the Panel and finish whatever nodes the plan still holds.
#
# 0 when the Panel is serving and every planned node is verified, 2 when the
# Panel is serving and a node failed or could not be confirmed, and a node
# batch's own code otherwise. It never returns 1: that code belongs to a Panel
# that did not deploy, which ends the run before this function is reached.
install_finish() {
    local panel_domain="$1"
    local wizard_dialog="${2:-0}"
    local nodes_planned=0 onboard_rc=0
    # The operator opens what the browser must use; the API keeps the origin.
    local login_url
    login_url=$(panel_login_url "$panel_domain" "$(panel_env_base_path "$GOWAVE_DIR")")
    # Now that 443 serves, the same opt-in check can speak about HTTPS.
    reachability_offer post "$panel_domain" || true
    # A plan that still has nodes to onboard has not finished installing: the
    # Panel reaches a serving state first, and "Installation Complete" over it
    # was the banner an operator read while the run was still waiting on SSH.
    # The Panel therefore gets its own line, and the completion banner below is
    # reached only when nothing remains.
    case "${GOWAVE_PLAN_VARIANT:-}" in
        multi-node | panel-only) nodes_planned=1 ;;
    esac

    # A resumed plan may record a node as done that the Panel no longer holds
    # as recorded. Reconcile every such component before the batch sees the
    # plan: drift is re-applied through its recorded UUID, a missing node is
    # marked pending so the batch re-creates only it, and an incompatible or
    # ambiguous one is recorded as stopped and held out of the batch. A Panel
    # that does not answer writes nothing and leaves the draft resumable.
    local resume_stopped=0 resume_reconcile_rc=0
    if (( nodes_planned == 1 )) && (( ${GOWAVE_DRAFT_RESUMED:-0} == 1 )); then
        recovery_reconcile_resume_nodes || resume_reconcile_rc=$?
        case "$resume_reconcile_rc" in
            0)
                if (( ${#RESUME_STOPPED_NODES[@]} > 0 )); then
                    resume_stopped=1
                    # Read the held rows while the plan still holds every node,
                    # so the summary names the Node it was removed from.
                    GOWAVE_HELD_NODES=()
                    while IFS= read -r held_row; do
                        [[ -n "$held_row" ]] && GOWAVE_HELD_NODES+=("$held_row")
                    done < <(recovery_held_node_rows)
                    recovery_exclude_stopped_nodes
                    printf '\nResume: %d component(s) stopped and held out of this batch; every other component keeps its recorded status.\n' \
                        "${#RESUME_STOPPED_NODES[@]}" >&2
                fi
                ;;
            3)
                # The readback did not answer; the draft was not written.
                return 2
                ;;
            *)
                echo "Warning: the resume reconciliation could not run; the planned nodes were left as recorded." >&2
                ;;
        esac
    fi

    if (( nodes_planned == 1 )); then
        wizard_panel_installed_notice "$login_url"
        echo ""
        echo "Onboarding the planned remote nodes..."
        wizard_onboard_nodes "https://$panel_domain" "127.0.0.1" || onboard_rc=$?
        # A stopped component is not verified readiness even when every other
        # node in the batch was repaired, so the run keeps the partial-success
        # code instead of reporting a clean install over a stopped sibling.
        if (( resume_stopped == 1 )) && (( onboard_rc == 0 )); then
            onboard_rc=2
        fi
        # Return code 2 means a ready Panel with at least one node that did not
        # reach verified registration and cleanup — including when no node
        # registered at all. The Panel deployment and the successful nodes are
        # kept: this is not a rollback. The command exits with that code so an
        # operator, and anything driving the install, can tell it apart from a
        # clean install (0) and from a failed Panel deployment (1). The summary
        # above already names the failed stages and what to do next.
        if (( onboard_rc != 0 )); then
            echo ""
            print_install_login_block "$login_url" "$wizard_dialog"
            wizard_routing_notice
            echo ""
            cmd_user_links default-user
            return "$onboard_rc"
        fi
        echo ""
        # Aggregate Node security reports onto the Panel
        echo "Aggregating security reports from Nodes..."
        aggregate_node_security_reports || echo "Warning: security report aggregation had issues; see above." >&2
        if (( ${GOWAVE_PLAN_CASCADE_COUNT:-0} > 0 )); then
            if ! wizard_apply_cascades; then
                echo ""
                print_install_login_block "$login_url" "$wizard_dialog"
                wizard_routing_notice
                echo ""
                cmd_user_links default-user
                return 2
            fi
        fi
    fi

    # Node onboarding above writes the database through the Panel, after the
    # service check, so the owner-only mode is re-applied once every writer has
    # finished. A restart keeps it: the unit's UMask only governs files the
    # service creates, so a file another step touched has to be repaired here.
    secure_panel_database "$GOWAVE_DIR" || return 1
    verify_panel_install_policy "$GOWAVE_DIR" || return 1
    echo "================================================================================"
    echo "                   GoWave Auto NGINX Installation Complete                      "
    echo "================================================================================"
    print_install_login_block "$login_url" "$wizard_dialog"
    # What the subscriptions now carry, in the wizard's own vocabulary.
    wizard_routing_notice
    print_install_dns_summary "$STATE_FILE"
    echo ""
    cmd_user_links default-user
    if (( ${GOWAVE_PLAN_CASCADE_COUNT:-0} > 0 )); then
        wizard_cascade_summary
    fi
    return 0
}

# Classify the Panel and the local node the draft calls verified.
#
# The checkpoint is a verdict about a moment; this reads the same records again
# before the run trusts it. One classifier decides whether the Panel still
# serves the recorded state, the local node still owns the recorded profile and
# Host records, and the host security report still belongs to this machine. A
# drift is repaired through the recorded UUIDs; a record this installer cannot
# attribute stops the Panel work and leaves the checkpoint exactly as it was,
# so a later run reads the same mismatch instead of a record this one invented.
#
# 0 — the records agree; 1 — a mismatch stopped this component; 3 — the Panel
# did not answer and the draft stays resumable.
resume_reconcile_panel_identity() {
    local install_mode="$1" security_document="${2:-}"
    local -a identities=() expectations=() profiles=()
    local identity expectation live verdict klass action reason detail node_uuid
    local profile attempt revision index
    declare -F draft_load >/dev/null 2>&1 || return 0
    local panel_state local_state
    panel_state=$(draft_checkpoint_field panel state 2>/dev/null || printf 'missing')
    if [[ "$panel_state" == "verified" || "$panel_state" == "indeterminate" ]]; then
        identities+=("panel")
    fi
    if [[ "$install_mode" == "all-in-one" ]]; then
        local_state=$(draft_checkpoint_field local-node state 2>/dev/null || printf 'missing')
        if [[ "$local_state" == "verified" || "$local_state" == "indeterminate" ]]; then
            identities+=("local-node")
        fi
    fi
    (( ${#identities[@]} > 0 )) || return 0
    for identity in "${identities[@]}"; do
        expectation=$(recovery_draft_expectation "$identity") || return 1
        expectation=$(recovery_expectation_with_state "$expectation" "$STATE_FILE") || return 1
        expectations+=("$expectation")
        profile=$(recovery_json_field "$expectation" recorded.profile_uuid)
        if [[ -n "$profile" ]]; then
            profiles+=("$profile")
        fi
    done
    revision=$(draft_installer_revision 2>/dev/null || printf '')
    live=$(recovery_panel_live_state "$CREDENTIALS_FILE" "$STATE_FILE" "$revision" "${profiles[@]}") \
        || live='{"reachable": false, "error": "unreadable"}'
    if [[ "$(recovery_json_field "$live" reachable)" != "true" ]]; then
        printf '%s\n' \
            'Resume: the Panel did not answer the reconciliation readback; the draft is unchanged and this run can be retried.' >&2
        return 3
    fi
    for index in "${!identities[@]}"; do
        identity="${identities[$index]}"
        expectation="${expectations[$index]}"
        attempt=$(recovery_json_field "$expectation" recorded.attempt)
        verdict=$(recovery_classify_component "$expectation" "$live" "$security_document") || return 1
        IFS=$'\t' read -r klass action reason detail node_uuid <<< "$verdict"
        if [[ "$klass" == "drift" ]]; then
            profile=$(recovery_json_field "$expectation" recorded.profile_uuid)
            if recovery_reapply_node "$node_uuid" "$profile"; then
                live=$(recovery_panel_live_state "$CREDENTIALS_FILE" "$STATE_FILE" "$revision" "${profiles[@]}") \
                    || live='{"reachable": false, "error": "unreadable"}'
                if [[ "$(recovery_json_field "$live" reachable)" != "true" ]]; then
                    printf '%s\n' \
                        "Resume: the Panel did not answer after re-applying $identity; the draft is unchanged and this run can be retried." >&2
                    return 3
                fi
                verdict=$(recovery_classify_component "$expectation" "$live" "$security_document") || return 1
                IFS=$'\t' read -r klass action reason detail node_uuid <<< "$verdict"
                if [[ "$klass" == "match" ]]; then
                    recovery_checkpoint_verified "$identity" "$attempt" "$node_uuid" "$profile" || true
                    printf 'Resume: re-applied the recorded Panel association for %s.\n' "$identity" >&2
                    continue
                fi
            fi
        fi
        if [[ "$klass" != "match" ]]; then
            printf 'Resume: %s stopped; %s\n' "$identity" "$detail" >&2
            printf '%s\n' \
                'Resume: the recorded checkpoint is unchanged; repair the Panel or start a new plan, then retry.' >&2
            return 1
        fi
    done
    return 0
}

# Re-establish a Panel that an interrupted run recorded as verified.
#
# A checkpoint is a verdict about a moment. This runs the same readbacks that
# produced it and nothing that changes the host: the service is active, the
# Panel answers its own health check, the public SNI is served, the local node
# completes its mTLS handshake, the stored credentials still read the API, and
# the security report re-verifies every control it covers.
#
# 0 — every readback agrees, so the Panel needs no second install
# 1 — a readback disagrees or cannot run; operator reconciliation is required
#
# Args: panel domain, install mode, local node name
resume_verify_panel() {
    local panel_domain="$1" install_mode="$2"
    local secret_key="" inventory="" name address port uuid _country local_uuid="" recorded_uuid local_count=0
    local expected_name="${GOWAVE_PLAN_LOCAL_LABEL:-local-node}"

    CURRENT_STEP="resume: Panel verification"
    preflight_require_direct_dns "$panel_domain" || return 1
    bootstrap_early_tools || return 1
    if [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
        if ! systemctl is-active --quiet gowave.service; then
            echo "Resume: gowave.service is not active on this host." >&2
            return 1
        fi
    fi
    verify_panel_startup 127.0.0.1 3000 30 || return 1
    if ! verify_panel_install_policy "$GOWAVE_DIR"; then
        echo "Resume: Panel policy not confirmed; the draft is unchanged. Start a new install run and confirm migration to apply the policy." >&2
        return 1
    fi
    verify_public_tls_sni "$panel_domain" || return 1
    if [[ "$install_mode" == "all-in-one" ]]; then
        secret_key=$(extract_secret_key "$GOWAVE_DIR") || return 1
        verify_node_mtls_health "$secret_key" 3002 || return 1
    fi
    # The credentials in this host's file are the ones the Panel accepts; a
    # Panel that refuses them has drifted from what the checkpoint recorded.
    inventory=$(wizard_panel_inventory_names) || return 1
    if [[ "$install_mode" == "all-in-one" && -z "$inventory" ]]; then
        echo "Resume: the Panel answered its node list with no nodes." >&2
        return 1
    fi
    if [[ "$install_mode" == "all-in-one" ]]; then
        while IFS=$'\t' read -r name address port uuid _country; do
            [[ "${name,,}" == "${expected_name,,}" ]] || continue
            if [[ "$address" != "127.0.0.1" || "$port" != "3002" || ! "$uuid" =~ ^[[:xdigit:]]{8}(-[[:xdigit:]]{4}){3}-[[:xdigit:]]{12}$ ]]; then
                echo "Resume: the planned local node has an unexpected address, port or UUID." >&2
                return 1
            fi
            local_uuid="$uuid"
            local_count=$((local_count + 1))
        done <<< "$inventory"
        if (( local_count != 1 )); then
            echo "Resume: the Panel inventory does not identify exactly one planned local node." >&2
            return 1
        fi
        recorded_uuid=$(draft_checkpoint_field local-node node_uuid)
        if [[ "$recorded_uuid" != "missing" && "$recorded_uuid" != "$local_uuid" ]] || \
            ! wizard_panel_inventory_names "$STATE_FILE" "$local_uuid"; then
            echo "Resume: the planned local node's UUID, profile or Host associations could not be confirmed." >&2
            return 1
        fi
    fi
    # The security report is the host's readiness identity. This run's readback
    # replaces the one the previous run recorded, so the recorded copy is read
    # first and put back if the reconciliation stops the component.
    local recorded_security security_output="" security_rc=0 security_document=""
    recorded_security=$(recovery_read_security_report)
    if [[ "$install_mode" == "all-in-one" ]]; then
        security_output=$(write_security_report aio 3002 "" \
            "${_FIREWALL_POLICY_IPV6:-false}" "${_DOT_RECOVERY:-unknown}") || security_rc=$?
    else
        security_output=$(write_security_report panel-only "" "" \
            "${_FIREWALL_POLICY_IPV6:-false}" "${_DOT_RECOVERY:-unknown}") || security_rc=$?
    fi
    (( security_rc == 0 )) || return 1
    security_document=$(recovery_security_document "$recorded_security" "$(recovery_read_security_report)") \
        || security_document=""
    # The checkpoint records a verdict, not the deployment: this reads the same
    # records again. A drift is re-applied through the recorded UUIDs; a record
    # this installer cannot attribute stops the Panel work without touching the
    # draft, and an unread Panel leaves the draft for a later retry.
    local identity_rc=0
    resume_reconcile_panel_identity "$install_mode" "$security_document" || identity_rc=$?
    if (( identity_rc != 0 )); then
        recovery_restore_security_report "$recorded_security"
        return "$identity_rc"
    fi
    if [[ "$install_mode" == "all-in-one" ]]; then
        draft_checkpoint local-node verified complete 1 "$local_uuid" || true
    fi
    echo "Resume: the Panel this host serves is the one the saved plan recorded."
    return 0
}

# Continue a run from a recorded Panel, or say the Panel is pending work.
#
# The decision is one place because the install's first step after the migration
# gate is either "verify and finish" or "install": a resumed run that quietly
# fell through would rebuild a Panel it had just proved was serving, and one that
# returned early on a disagreement would report a Panel nothing was serving.
#
# Args: result variable (the finish code when the run ends here), panel domain,
# install mode
# Returns 0 when resume handled a verified Panel checkpoint, with the exit
# code in the named variable, and 1 when there is no verified checkpoint.
resume_recorded_panel() {
    local -n finish_out="$1"
    local panel_domain="$2" install_mode="$3" wizard_dialog="${4:-0}"

    if (( GOWAVE_DRAFT_RESUMED != 1 )) || [[ "$(draft_checkpoint_state panel)" != "verified" ]]; then
        return 1
    fi
    local verify_rc=0
    resume_verify_panel "$panel_domain" "$install_mode" || verify_rc=$?
    if (( verify_rc != 0 )); then
        # 3 is the unreachable Panel, which the reconciliation already reported
        # once; the draft is untouched and the next run can retry. Any other
        # failure is a readback that disagreed and names what to inspect.
        (( verify_rc == 3 )) || wizard_resume_panel_unverified
        finish_out=1
        return 0
    fi
    draft_checkpoint panel verified complete 1 || true
    # `install_finish` returns 2 when the Panel serves and a node still has
    # work; that is this run's answer, not a reason to install the Panel again.
    finish_out=0
    install_finish "$panel_domain" "$wizard_dialog" || finish_out=$?
    return 0
}

# Compensate a failed `node add` on both sides and record what each one reached.
#
# The Panel API rollback is the writer that finalizes the journal as
# NODE_ADD_ROLLED_BACK, and it runs on the Panel while the Node restore runs
# on another host: a Node failure discovered after the API side succeeded would
# otherwise leave a transaction recorded as rolled back over a host that was
# never put back. Both sides are attempted, both verdicts are written into the
# journal by modules.recovery, and the operation is reported INCOMPLETE unless
# both sides verified. The caller's panel_ip, panel_ipv6, node_port,
# vision_domain and known_hosts are read from the enclosing scope.
validate_existing_server_routing_state() {
    local state_file="${1:-$STATE_FILE}"
    [[ -f "$state_file" ]] || return 0
    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$state_file" <<'PY'
import json
import sys

from modules.api_client import GoWaveAPIError, get_server_routing_map
from modules.server_dns import ServerDnsStateError, get_server_dns_map

try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        data = json.load(handle)
except (OSError, ValueError) as exc:
    raise SystemExit(f"Error: cannot read state file {sys.argv[1]}: {exc}")
if isinstance(data, dict) and "serverRouting" in data:
    try:
        get_server_routing_map(data)
    except GoWaveAPIError as exc:
        raise SystemExit(f"Error: invalid serverRouting state in {sys.argv[1]}: {exc}")
if isinstance(data, dict) and "serverDns" in data:
    try:
        get_server_dns_map(data)
    except ServerDnsStateError as exc:
        raise SystemExit(f"Error: invalid serverDns state in {sys.argv[1]}: {exc}")
PY
}

verify_local_aio_policy_before_install() {
    local state_file="${1:-$STATE_FILE}"
    local node_dir="${2:-${GOWAVE_NODE_INSTALL_DIR:-/opt/gowave-node}}"
    local planned_preset="${GOWAVE_SERVER_ROUTING_PRESET:-${GOWAVE_PLAN_SERVER_ROUTING_PRESET:-off}}"
    local preset="off"
    if [[ -f "$state_file" ]]; then
        preset=$(PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$state_file" "$planned_preset" <<'PY'
import json
import sys
from modules.api_client import get_node_server_routing

planned = sys.argv[2] if sys.argv[2] in ("off", "RU", "CN", "IR") else "off"
with open(sys.argv[1], encoding="utf-8") as handle:
    state = json.load(handle)
if not isinstance(state, dict):
    print(planned)
    raise SystemExit(0)
local_uuid = str(state.get("localNodeUuid") or "")
if not local_uuid:
    for item in state.get("nodes") or []:
        if isinstance(item, dict) and item.get("address") == "127.0.0.1" and item.get("uuid"):
            local_uuid = str(item["uuid"])
            break
sr_map = state.get("serverRouting") if isinstance(state.get("serverRouting"), dict) else {}
if local_uuid and local_uuid in sr_map:
    policy = get_node_server_routing(state, local_uuid)
    print(policy.get("preset") or "off")
else:
    print(planned)
PY
        ) || return 1
    elif [[ "$planned_preset" =~ ^(RU|CN|IR)$ ]]; then
        preset="$planned_preset"
    else
        preset="off"
    fi

    local core_bin="$node_dir/rw-core"
    if [[ ! -x "$core_bin" ]]; then
        echo "Error: local rw-core binary $core_bin is missing before AIO provisioning." >&2
        return 1
    fi
    local core_ver assets_dir
    core_ver=$("$core_bin" version </dev/null 2>/dev/null || true)
    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.server_routing_runtime check-core \
        --preset "$preset" --core-version-output "$core_ver" >/dev/null || return 1
    node_env_has_external_geodata_urls "$node_dir/.env" || return 1
    assets_dir=$(resolve_node_assets_dir "$node_dir") || return 1
    local fname
    for fname in geosite.dat geoip.dat; do
        if [[ -L "$assets_dir/$fname" || ! -f "$assets_dir/$fname" ]]; then
            echo "Error: missing or unsafe geodata asset $assets_dir/$fname; run 'node reapply' first." >&2
            return 1
        fi
    done
    verify_geodata_categories "$core_bin" "$assets_dir" || return 1
}

record_local_node_server_routing_after_install() {
    local state_file="${1:-$STATE_FILE}"
    local node_dir="${2:-${GOWAVE_NODE_INSTALL_DIR:-/opt/gowave-node}}"
    [[ -f "$state_file" ]] || return 0
    local assets_dir=""
    assets_dir=$(resolve_node_assets_dir "$node_dir" 2>/dev/null) || assets_dir="$node_dir"
    local planned_preset="${GOWAVE_SERVER_ROUTING_PRESET:-${GOWAVE_PLAN_SERVER_ROUTING_PRESET:-off}}"
    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - \
        "$state_file" "$assets_dir" "$planned_preset" <<'PY'
import json
from pathlib import Path
import sys
from modules.api_client import (
    atomic_write_state,
    build_server_routing_state_entry,
    get_server_routing_map,
    set_node_server_routing,
)

state_path, assets_dir_s, planned = sys.argv[1:4]
if planned not in ("off", "RU", "CN", "IR"):
    planned = "off"
with open(state_path, encoding="utf-8") as handle:
    state = json.load(handle)
if not isinstance(state, dict):
    raise SystemExit(0)
sr = get_server_routing_map(state)
local_uuid = str(state.get("localNodeUuid") or "")
profile_uuid = str(state.get("profileUuid") or "")
if not local_uuid or not profile_uuid:
    raise SystemExit(0)
if local_uuid in sr:
    raise SystemExit(0)
manifest = {}
manifest_path = Path(assets_dir_s) / "geodata-manifest.json"
if manifest_path.is_file() and not manifest_path.is_symlink():
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        if not isinstance(manifest, dict):
            manifest = {}
    except (OSError, ValueError):
        manifest = {}
if isinstance(manifest.get("geoip"), dict) or isinstance(manifest.get("geosite"), dict):
    geoip = manifest.get("geoip") if isinstance(manifest.get("geoip"), dict) else {}
    geosite = manifest.get("geosite") if isinstance(manifest.get("geosite"), dict) else {}
    sources = [str(x.get("source") or "") for x in (geoip, geosite) if x.get("source")]
    releases = [str(x.get("release") or "unknown") for x in (geoip, geosite)]
    manifest_source = " + ".join(sources)
    manifest_release = "/".join(releases)
    manifest_published = ""
    geosite_sha = str(geosite.get("sha256") or "")
    geoip_sha = str(geoip.get("sha256") or "")
else:
    manifest_source = str(manifest.get("source") or "")
    manifest_release = str(manifest.get("release") or "")
    manifest_published = str(manifest.get("publishedAt") or "")
    geosite_sha = str(manifest.get("geositeSha256") or "")
    geoip_sha = str(manifest.get("geoipSha256") or "")
entry = build_server_routing_state_entry(
    {"preset": planned},
    profile_uuid,
    geodata_source=manifest_source,
    geodata_release=manifest_release,
    geodata_published_at=manifest_published,
    geosite_sha256=geosite_sha,
    geoip_sha256=geoip_sha,
)
set_node_server_routing(state, local_uuid, entry)
atomic_write_state(state, state_path)
PY
}

cleanup_removed_node_server_routing() {
    local state_file="${1:-$STATE_FILE}"
    local target_ip="${2:-}"
    [[ -f "$state_file" && -n "$target_ip" && "$target_ip" != "127.0.0.1" ]] || return 0
    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$state_file" "$target_ip" <<'PY'
import json
import sys
from modules.api_client import atomic_write_state

state_path, target_ip = sys.argv[1:3]
with open(state_path, encoding="utf-8") as handle:
    state = json.load(handle)
if not isinstance(state, dict):
    raise SystemExit(0)
nodes = state.get("nodes") or []
removed_nodes = [
    n for n in nodes
    if isinstance(n, dict) and str(n.get("address") or "") == target_ip
]
removed_uuids = {str(n.get("uuid")) for n in removed_nodes if n.get("uuid")}
removed_names = [
    str(n.get("name") or "").strip()
    for n in removed_nodes
    if str(n.get("name") or "").strip()
]
if not removed_uuids:
    raise SystemExit(0)
remaining = [n for n in nodes if not (isinstance(n, dict) and str(n.get("address") or "") == target_ip)]
changed = remaining != nodes
state["nodes"] = remaining
sr = state.get("serverRouting")
if isinstance(sr, dict):
    for uid in removed_uuids:
        if uid in sr:
            sr.pop(uid, None)
            changed = True
    if not sr:
        state.pop("serverRouting", None)
sdns = state.get("serverDns")
if isinstance(sdns, dict):
    for uid in removed_uuids:
        if uid in sdns:
            sdns.pop(uid, None)
            changed = True
    if not sdns:
        state.pop("serverDns", None)
if changed:
    atomic_write_state(state, state_path)

if removed_names:
    try:
        from modules.api_client import GoWaveClient
        from modules.cascade import (
            direct_node_squad_name,
            find_internal_squad_by_name,
            remove_node_direct_access,
        )
        api = GoWaveClient.management(state_path)
        for node_name in removed_names:
            squad = find_internal_squad_by_name(api, direct_node_squad_name(node_name))
            if squad is None:
                continue
            previous_user = api.get_user_by_username("default-user")
            try:
                remove_node_direct_access(api, node_name)
            except Exception:
                if isinstance(previous_user, dict) and previous_user.get('id') is not None:
                    api.set_user_active_squads(previous_user['id'], previous_user.get('activeInternalSquads') or [])
                raise
    except Exception as exc:
        print(f"Warning: Direct access cleanup skipped: {exc}", file=sys.stderr)
PY
}

converge_node_standard_profile() {
    local mode="$1"
    local name="$2"
    local host_ip="$3"
    local ssh_port="$4"
    local ssh_user="$5"
    local state_file="$6"
    local known_hosts="$7"
    local ssh_key="${8:-}"
    local is_local="${9:-0}"

    local workdir
    workdir=$(mktemp -d "/tmp/gowave-node-converge-XXXXXX") || return 1
    track_temp_dir "$workdir"
    chmod 0700 "$workdir"

    local geodata_optout=0
    if (( is_local == 1 )); then
        if [[ "$(local_geodata_timer_optout_state)" == "optout" ]]; then
            geodata_optout=1
        fi
    else
        local remote_timer_state=""
        remote_timer_state=$(GOWAVE_SSH_KEY="$ssh_key" SSH_KNOWN_HOSTS="$known_hosts" \
            "$SCRIPT_DIR/gowave-node-auto.sh" remote_manage_timer state "$host_ip" "$ssh_port" "$ssh_user" 2>/dev/null || true)
        if [[ "$remote_timer_state" == "optout" ]]; then
            geodata_optout=1
        fi
    fi

    if ! GOWAVE_NODE_SERVER_ROUTING_PRESET="${GOWAVE_NODE_SERVER_ROUTING_PRESET:-}" \
        GOWAVE_CONVERGE_GEODATA_OPTOUT="$geodata_optout" \
        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - \
        "$state_file" "$name" "$mode" \
        "$workdir/before.json" "$workdir/candidate.json" "$workdir/meta.env" \
        <<'PY'
import json
import os
import sys

state_path, node_name, mode, before_out, candidate_out, meta_out = sys.argv[1:7]

from modules.api_client import GoWaveClient, get_node_server_routing, get_server_routing_map, normalize_server_routing_policy
from modules.server_dns import get_node_server_dns
from modules.server_routing_runtime import (
    ServerRoutingRuntimeError,
    check_profile_shared_with_other_nodes,
    migrate_managed_profile_to_standard,
)

with open(state_path, encoding="utf-8") as handle:
    state = json.load(handle)
sr_map = get_server_routing_map(state)

matched = None
for item in state.get("nodes") or []:
    if isinstance(item, dict) and item.get("name") == node_name:
        matched = item
        break
if matched is None:
    raise SystemExit(f"Error: node '{node_name}' was not found in {state_path}")

node_uuid = str(matched.get("uuid") or state.get("localNodeUuid") or "")
profile_uuid = str(matched.get("profileUuid") or state.get("profileUuid") or "")
if not node_uuid or not profile_uuid:
    raise SystemExit(f"Error: node '{node_name}' in {state_path} is missing uuid or profileUuid")

planned_preset = (os.environ.get("GOWAVE_NODE_SERVER_ROUTING_PRESET") or "").strip()
if mode == "add" and node_uuid not in sr_map:
    eff_preset = planned_preset if planned_preset in ("off", "RU", "CN", "IR") else "off"
    policy_entry = normalize_server_routing_policy({"preset": eff_preset})
else:
    policy_entry = get_node_server_routing(state, node_uuid)
if policy_entry is None:
    policy_entry = normalize_server_routing_policy({"preset": "off"})
preset = str(policy_entry.get("preset") or "off")

client = GoWaveClient.management(state_path)

check_profile_shared_with_other_nodes(client, profile_uuid, node_uuid)
profile = client.get_config_profile(profile_uuid)
candidate = migrate_managed_profile_to_standard(
    profile["config"],
    policy_entry=policy_entry,
    node_uuid=node_uuid,
    geodata_cron="" if os.environ.get("GOWAVE_CONVERGE_GEODATA_OPTOUT") == "1" else None,
    dns_entry=get_node_server_dns(state, node_uuid),
)

with open(before_out, "w", encoding="utf-8") as handle:
    json.dump({"name": profile["name"], "config": profile["config"]}, handle)
with open(candidate_out, "w", encoding="utf-8") as handle:
    json.dump(candidate, handle, indent=2)
with open(meta_out, "w", encoding="utf-8") as handle:
    handle.write(f"CONVERGE_NODE_UUID={node_uuid}\n")
    handle.write(f"CONVERGE_PROFILE_UUID={profile_uuid}\n")
    handle.write(f"CONVERGE_PROFILE_NAME={profile['name']}\n")
    handle.write(f"CONVERGE_PRESET={preset}\n")
PY
    then
        release_temp_dir "$workdir"
        return 1
    fi

    local CONVERGE_NODE_UUID="" CONVERGE_PROFILE_UUID="" CONVERGE_PROFILE_NAME="" CONVERGE_PRESET="off"
    while IFS='=' read -r k v; do
        case "$k" in
            CONVERGE_NODE_UUID) CONVERGE_NODE_UUID="$v" ;;
            CONVERGE_PROFILE_UUID) CONVERGE_PROFILE_UUID="$v" ;;
            CONVERGE_PROFILE_NAME) CONVERGE_PROFILE_NAME="$v" ;;
            CONVERGE_PRESET) CONVERGE_PRESET="$v" ;;
        esac
    done < "$workdir/meta.env"

    if (( is_local == 1 )); then
        if ! verify_local_node_candidate_config "$workdir/candidate.json" "$CONVERGE_PRESET" "${GOWAVE_NODE_INSTALL_DIR:-/opt/gowave-node}" 1; then
            echo "Error: local target-node candidate verification failed for '$name'; Panel profile was not modified." >&2
            release_temp_dir "$workdir"
            return 1
        fi
    else
        if ! GOWAVE_SSH_KEY="$ssh_key" SSH_KNOWN_HOSTS="$known_hosts" \
            "$SCRIPT_DIR/gowave-node-auto.sh" remote_verify_candidate "$host_ip" "$ssh_port" "$ssh_user" "$CONVERGE_PRESET" 1 < "$workdir/candidate.json"; then
            echo "Error: remote target-node candidate verification failed for '$name'; Panel profile was not modified." >&2
            release_temp_dir "$workdir"
            return 1
        fi
    fi

    if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - \
        "$state_file" "$CONVERGE_PROFILE_UUID" "$CONVERGE_PROFILE_NAME" "$workdir/candidate.json" \
        <<'PY'
import json
import os
import sys
from modules.api_client import GoWaveClient

state_path, profile_uuid, profile_name, candidate_path = sys.argv[1:5]
with open(candidate_path, encoding="utf-8") as handle:
    candidate = json.load(handle)
client = GoWaveClient.management(state_path)
client.patch_config_profile(profile_uuid, profile_name, candidate)
PY
    then
        echo "Error: Panel profile PATCH failed during $mode convergence for '$name'." >&2
        release_temp_dir "$workdir"
        return 1
    fi

    local readback_ok=1
    if (( is_local == 1 )); then
        if ! verify_local_node_runtime_readback "$workdir/candidate.json" 240 "${GOWAVE_NODE_RUNTIME_DIR:-/run/gowave-node}"; then
            readback_ok=0
        fi
    else
        if ! GOWAVE_SSH_KEY="$ssh_key" SSH_KNOWN_HOSTS="$known_hosts" \
            "$SCRIPT_DIR/gowave-node-auto.sh" remote_readback_config "$host_ip" "$ssh_port" "$ssh_user" 240 < "$workdir/candidate.json"; then
            readback_ok=0
        fi
    fi

    if (( readback_ok == 0 )); then
        echo "Error: runtime readback failed after PATCH for '$name'; restoring pre-PATCH profile snapshot..." >&2
        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - \
            "$state_file" "$CONVERGE_PROFILE_UUID" "$workdir/before.json" \
            <<'PY' || true
import json
import os
import sys
from modules.api_client import GoWaveClient

state_path, profile_uuid, before_path = sys.argv[1:4]
with open(before_path, encoding="utf-8") as handle:
    before = json.load(handle)
client = GoWaveClient.management(state_path)
client.patch_config_profile(profile_uuid, before["name"], before["config"])
PY
        release_temp_dir "$workdir"
        return 1
    fi

    if (( is_local == 1 )); then
        remove_local_geodata_refresh_timer || true
    else
        GOWAVE_SSH_KEY="$ssh_key" SSH_KNOWN_HOSTS="$known_hosts" \
            "$SCRIPT_DIR/gowave-node-auto.sh" remote_manage_timer remove "$host_ip" "$ssh_port" "$ssh_user" || true
    fi

    local local_manifest_dir=""
    if (( is_local == 1 )); then
        local_manifest_dir=$(resolve_node_assets_dir "${GOWAVE_NODE_INSTALL_DIR:-/opt/gowave-node}" 2>/dev/null) || local_manifest_dir="${GOWAVE_NODE_INSTALL_DIR:-/opt/gowave-node}"
    fi
    if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - \
        "$state_file" "$CONVERGE_NODE_UUID" "$CONVERGE_PROFILE_UUID" "$CONVERGE_PRESET" "$local_manifest_dir" <<'PY'
import json
from pathlib import Path
import sys
from modules.api_client import (
    atomic_write_state,
    build_server_routing_state_entry,
    get_server_routing_map,
    normalize_server_routing_policy,
    set_node_server_routing,
)

state_path, node_uuid, profile_uuid, preset, manifest_dir_s = sys.argv[1:6]
with open(state_path, encoding="utf-8") as handle:
    state = json.load(handle)
sr = get_server_routing_map(state)
cur = sr.get(node_uuid)
policy = cur if cur is not None else normalize_server_routing_policy({"preset": preset})
manifest = {}
if manifest_dir_s:
    manifest_path = Path(manifest_dir_s) / "geodata-manifest.json"
    if manifest_path.is_file() and not manifest_path.is_symlink():
        try:
            manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
            if not isinstance(manifest, dict):
                manifest = {}
        except (OSError, ValueError):
            manifest = {}
entry = build_server_routing_state_entry(
    policy,
    profile_uuid,
    geodata_source=str(manifest.get("source") or (cur or {}).get("geodataSource") or ""),
    geodata_release=str(manifest.get("release") or (cur or {}).get("geodataRelease") or ""),
    geodata_published_at=str(manifest.get("publishedAt") or (cur or {}).get("geodataPublishedAt") or ""),
    geosite_sha256=str(manifest.get("geositeSha256") or (cur or {}).get("geositeSha256") or ""),
    geoip_sha256=str(manifest.get("geoipSha256") or (cur or {}).get("geoipSha256") or ""),
)
set_node_server_routing(state, node_uuid, entry)
atomic_write_state(state, state_path)
PY
    then
        release_temp_dir "$workdir"
        return 1
    fi

    release_temp_dir "$workdir"
    return 0
}

finalize_failed_node_add() {
    local name="$1"
    local ip="$2"
    local ssh_port="$3"
    local node_domain="$4"
    local reality_domain="$5"
    local ssh_user="$6"
    local acme_tx_id="$7"
    local node_status="INCOMPLETE"
    local api_status="INCOMPLETE"

    if ACME_TX_ID="$acme_tx_id" PANEL_IP="$panel_ip" PANEL_IPV6="$panel_ipv6" NODE_PORT="$node_port" SSH_KNOWN_HOSTS="$known_hosts" \
        VISION_DOMAIN="$vision_domain" \
        GOWAVE_NODE_LEASE_TOKEN="${GOWAVE_NODE_LEASE_TOKEN:-}" \
        "$SCRIPT_DIR/gowave-node-auto.sh" remote_rollback "$ip" "$ssh_port" "$node_domain" "$reality_domain" "$ssh_user"; then
        node_status="ROLLED_BACK"
    else
        echo "CRITICAL: Remote Node host rollback failed; manual inspection required." >&2
    fi

    if PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -c "
from modules.api_client import rollback_provisioning
import sys
sys.exit(0 if rollback_provisioning('$JOURNAL_FILE', '$STATE_FILE', '$CREDENTIALS_FILE') else 1)
"; then
        api_status="ROLLED_BACK"
    else
        echo "CRITICAL: API rollback incomplete; recovery journal requires operator attention." >&2
    fi

    if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$JOURNAL_FILE" "$node_status" "$api_status" <<'PY'
from modules.recovery import record_rollback_sides
import sys

journal_path, node_status, api_status = sys.argv[1:]
record_rollback_sides(journal_path, node_status, api_status)
PY
    then
        echo "CRITICAL: the rollback outcome for Node '$name' could not be recorded; the recovery journal was not rewritten." >&2
        return 1
    fi

    if [[ "$node_status" != "ROLLED_BACK" || "$api_status" != "ROLLED_BACK" ]]; then
        echo "CRITICAL: Node add '$name' is INCOMPLETE: Node $node_status, Panel API $api_status; both sides recorded in $JOURNAL_FILE." >&2
        echo "CRITICAL: Rollback failed for Node '$name'; recovery journal retained." >&2
        return 1
    fi
    echo "Node add '$name' rolled back: Node and Panel API both verified." >&2
    return 0
}

# Resolves `node add` inputs: each field starts from its GOWAVE_* variable, a
# non-empty positional overwrites it, and the result is validated by the same
# contract the positional path uses. An empty variable is the same as unset.
# The Node secret is not an input of this command — it is read from the
# Panel's .env and handed to the remote side over stdin — so this contract
# cannot introduce it into argv or the environment.
resolve_node_inputs() {
    NODE_INPUT_NAME="${GOWAVE_NODE_NAME:-}"
    NODE_INPUT_ADDRESS="${GOWAVE_NODE_IP:-}"
    NODE_INPUT_NODE_DOMAIN="${GOWAVE_NODE_DOMAIN:-}"
    NODE_INPUT_REALITY_DOMAIN="${GOWAVE_REALITY_DOMAIN:-}"
    NODE_INPUT_SSH_USER="${GOWAVE_SSH_USER:-root}"
    NODE_INPUT_SSH_PORT="${GOWAVE_SSH_PORT:-22}"
    NODE_INPUT_VISION_DOMAIN="${GOWAVE_VISION_DOMAIN:-${VISION_DOMAIN:-}}"

    if [[ -n "${1:-}" ]]; then NODE_INPUT_NAME="$1"; fi
    if [[ -n "${2:-}" ]]; then NODE_INPUT_ADDRESS="$2"; fi
    if [[ -n "${3:-}" ]]; then NODE_INPUT_NODE_DOMAIN="$3"; fi
    if [[ -n "${4:-}" ]]; then NODE_INPUT_REALITY_DOMAIN="$4"; fi
    if [[ -n "${5:-}" ]]; then NODE_INPUT_SSH_USER="$5"; fi
    if [[ -n "${6:-}" ]]; then NODE_INPUT_SSH_PORT="$6"; fi
    if [[ -n "${7:-}" ]]; then NODE_INPUT_VISION_DOMAIN="$7"; fi

    # The wizard already treats `  NL 2  ` and `NL 2` as one name; the CLI path
    # applies the same normalization so a name that works in the wizard is not
    # refused by its own registration command.
    NODE_INPUT_NAME=$(preflight_normalize_node_name "$NODE_INPUT_NAME")

    preflight_require_inputs node \
        "$NODE_INPUT_NAME" "$NODE_INPUT_ADDRESS" "$NODE_INPUT_NODE_DOMAIN" \
        "$NODE_INPUT_REALITY_DOMAIN" "$NODE_INPUT_SSH_USER" "$NODE_INPUT_SSH_PORT" \
        "$NODE_INPUT_VISION_DOMAIN"
}

# Prints the composition an existing managed Node already carries, as lines:
# `pack<TAB>1..4`, `hysteria<TAB>0|1` and `vision<TAB>domain-or-empty`.
# The Panel's active node association and its profile are the source of truth;
# state.json is read only when the Panel no longer lists the node. A fresh node
# prints nothing. The `local` selector resolves the local Node from state.json.
existing_node_composition_lines() {
    local selector="${1:-local}" state_file="${2:-$STATE_FILE}"
    local node_uuid="${3:-}" node_name="${4:-}" node_address="${5:-}"
    [[ -f "$state_file" ]] || return 0
    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - \
        "$SCRIPT_DIR" "$state_file" "$selector" "$node_uuid" "$node_name" "$node_address" <<'PY'
import json
import sys

script_dir, state_path, selector, node_uuid, node_name, node_address = sys.argv[1:7]
sys.path.insert(0, script_dir)
from modules.api_client import GoWaveClient, existing_node_composition

with open(state_path, encoding="utf-8") as handle:
    state = json.load(handle)
if not isinstance(state, dict):
    raise SystemExit(1)
if selector == "local":
    node_uuid = str(state.get("localNodeUuid") or "")
    entries = [item for item in state.get("nodes") or [] if isinstance(item, dict)]
    entry = None
    if node_uuid:
        entry = next((item for item in entries if str(item.get("uuid") or "") == node_uuid), None)
    if entry is None:
        entry = next((item for item in entries if str(item.get("address") or "") == "127.0.0.1"), None)
    if node_uuid or entry is not None:
        node_uuid = node_uuid or str(entry.get("uuid") or "")
        node_name = str(entry.get("name") or "")
        node_address = "127.0.0.1"
    else:
        node_uuid = node_name = node_address = ""
else:
    node_uuid = node_uuid.strip()
    node_name = node_name.strip()
    node_address = node_address.strip()
    for known in state.get("nodes") or []:
        if isinstance(known, dict) and known.get("name") == node_name and known.get("address") != node_address:
            raise SystemExit(
                f"state.json already registers the name {node_name} for the node at "
                f"{known.get('address')}; choose another name or remove that entry first."
            )
if not any((node_uuid, node_name, node_address)):
    raise SystemExit(0)
try:
    client = GoWaveClient.management(state_path)
except Exception:
    client = None
composition = existing_node_composition(
    client, state, node_uuid=node_uuid, node_name=node_name, node_address=node_address,
)
if composition is None:
    raise SystemExit(0)
print("pack\t%d" % composition["protocolPack"])
print("hysteria\t%d" % (1 if composition["hysteria2"] else 0))
print("vision\t%s" % (composition.get("visionDomain") or ""))
PY
}

cmd_node() {
    local subcmd="${1:-}"
    shift || true

    case "$subcmd" in
        add)
            local vision_domain="${VISION_DOMAIN:-}"
            local protocol_pack="${GOWAVE_NODE_PROTOCOL_PACK:-${GOWAVE_PROTOCOL_PACK:-auto}}"
            local positional_args=()
            while (( $# > 0 )); do
                case "$1" in
                    --protocol-pack)
                        if (( $# < 2 )); then
                            echo "Error: --protocol-pack requires 1, 2, 3 or 4." >&2
                            return 2
                        fi
                        protocol_pack="$2"
                        shift 2
                        ;;
                    --protocol-pack=*)
                        protocol_pack="${1#*=}"
                        shift
                        ;;
                    --vision-domain)
                        if (( $# < 2 )); then
                            echo "Error: --vision-domain requires an argument." >&2
                            return 1
                        fi
                        vision_domain="$2"
                        shift 2
                        ;;
                    --vision-domain=*)
                        vision_domain="${1#*=}"
                        shift
                        ;;
                    *)
                        positional_args+=("$1")
                        shift
                        ;;
                esac
            done

            # The pair-wide lock is the entry contract of a mutating command: it
            # is taken before this branch answers anything, so a call made while
            # another mutation owns the pair is refused by the lock and never
            # reaches the usage hint or a registration. The privilege refusal
            # stays ahead of it: a caller who cannot mutate takes no lock.
            require_root "gowave-auto.sh node add" || return 1
            acquire_lock
            # A zero-argument invocation keeps its usage hint; when inputs were
            # supplied, the contract below is what names a missing field.
            if (( ${#positional_args[@]} == 0 )) && [[ -z "${GOWAVE_NODE_NAME:-}${GOWAVE_NODE_IP:-}${GOWAVE_NODE_DOMAIN:-}${GOWAVE_REALITY_DOMAIN:-}" ]]; then
                echo "Usage: gowave-auto.sh node add [--protocol-pack 1|2|3|4] [--vision-domain <domain>] <node-name> <node-ip> <node-domain> <reality-domain> [ssh-user] [ssh-port]" >&2
                echo "Every input may also come from GOWAVE_NODE_NAME, GOWAVE_NODE_IP, GOWAVE_NODE_DOMAIN, GOWAVE_REALITY_DOMAIN, GOWAVE_SSH_USER, GOWAVE_SSH_PORT and GOWAVE_VISION_DOMAIN." >&2
                return 1
            fi
            require_no_incomplete_journal "$JOURNAL_FILE" || return 1
            resolve_node_inputs \
                "${positional_args[0]:-}" "${positional_args[1]:-}" "${positional_args[2]:-}" \
                "${positional_args[3]:-}" "${positional_args[4]:-}" "${positional_args[5]:-}" \
                "$vision_domain" || return $?
            local name="$NODE_INPUT_NAME"
            local ip="$NODE_INPUT_ADDRESS"
            local node_domain="$NODE_INPUT_NODE_DOMAIN"
            local reality_domain="$NODE_INPUT_REALITY_DOMAIN"
            local ssh_user="$NODE_INPUT_SSH_USER"
            local ssh_port="$NODE_INPUT_SSH_PORT"
            vision_domain="$NODE_INPUT_VISION_DOMAIN"
            if [[ -z "$protocol_pack" || "$protocol_pack" == "auto" ]]; then
                if [[ -n "$vision_domain" ]]; then protocol_pack=2; else protocol_pack=1; fi
            fi
            case "$protocol_pack" in
                2|4)
                    if [[ -z "$vision_domain" ]]; then
                        echo "Error: --protocol-pack $protocol_pack requires a Vision domain." >&2
                        return 2
                    fi
                    ;;
                1|3)
                    if [[ -n "$vision_domain" ]]; then
                        echo "Error: --protocol-pack $protocol_pack excludes the Vision domain." >&2
                        return 2
                    fi
                    ;;
                *)
                    echo "Error: invalid protocol pack: $protocol_pack (expected 1, 2, 3 or 4)." >&2
                    return 2
                    ;;
            esac

            PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.cascade_cli guard-repeat \
                --state "$STATE_FILE" --op node_add \
                --name "$name" --ip "$ip" --domain "$node_domain" --reality-domain "$reality_domain" || return $?

            validate_acme_server "${GOWAVE_ACME_SERVER:-}" || return 1

            local panel_ip panel_ipv6
            panel_ip=$(resolve_panel_ipv4) || return 1
            panel_ipv6=$(resolve_panel_ipv6) || return 1
            if [[ -z "$panel_ip" && -z "$panel_ipv6" ]]; then
                echo "Error: unable to determine a public Panel IP address; refusing an untrusted firewall fallback." >&2
                return 1
            fi
            local node_port=3002
            local acme_tx_id="node_install_$(date +%s)_${BASHPID}"

            if [[ "$ip" == "$panel_ip" || "$ip" == "127.0.0.1" ]]; then
                log_warn "Node IP matches PANEL_IP or 127.0.0.1; enforcing NODE_PORT=3002 to avoid collision with Panel on 3000."
                node_port=3002
            fi

            echo "Provisioning Distributed Node '$name' ($ip)..."

            require_panel_access || return 1
            wizard_verify_panel_api || return 1

            # A Node the Panel already holds keeps the composition its active
            # profile carries. This covers a retry of a failed registration
            # and on-boarding an existing legacy Node: the requested pack does
            # not shrink or extend it and a missing Hysteria2 stays missing.
            local include_hysteria2=1
            if [[ -f "$STATE_FILE" ]]; then
                local composition_lines existing_pack existing_hysteria existing_vision _key _value
                composition_lines=$(existing_node_composition_lines node "$STATE_FILE" "" "$name" "$ip") || return 1
                if [[ -n "$composition_lines" ]]; then
                    existing_pack="" existing_hysteria="" existing_vision=""
                    while IFS=$'\t' read -r _key _value; do
                        case "$_key" in
                            pack) existing_pack="$_value" ;;
                            hysteria) existing_hysteria="$_value" ;;
                            vision) existing_vision="$_value" ;;
                        esac
                    done <<< "$composition_lines"
                    if [[ -n "$existing_pack" && "$existing_pack" =~ ^[1-4]$ ]]; then
                        if [[ "$protocol_pack" != "$existing_pack" ]]; then
                            echo "Note: keeping existing node composition (protocol pack $existing_pack)." >&2
                            protocol_pack="$existing_pack"
                        fi
                    fi
                    if [[ -n "$existing_vision" ]]; then
                        if [[ "$vision_domain" != "$existing_vision" ]]; then
                            [[ -z "$vision_domain" ]] || echo "Note: keeping existing node Vision domain $existing_vision." >&2
                            vision_domain="$existing_vision"
                        fi
                    elif [[ "$protocol_pack" == "2" || "$protocol_pack" == "4" ]]; then
                        echo "Error: the existing node profile uses protocol pack $protocol_pack but carries no Vision domain; refusing to change its composition." >&2
                        return 1
                    elif [[ -n "$vision_domain" ]]; then
                        echo "Note: existing node has no Vision inbound; keeping its composition." >&2
                        vision_domain=""
                    fi
                    if [[ "$existing_hysteria" == "0" ]]; then
                        include_hysteria2=0
                    else
                        include_hysteria2=1
                    fi
                fi
            fi

            # Validate SSH target and pin before mutating the GoWave API.
            if [[ ! "$ssh_port" =~ ^[0-9]+$ ]] || (( ssh_port < 1 || ssh_port > 65535 )); then
                echo "Error: SSH port must be between 1 and 65535." >&2
                return 2
            fi
            if [[ ! "$ssh_user" =~ ^[A-Za-z_][A-Za-z0-9._-]{0,31}$ ]]; then
                echo "Error: invalid SSH username." >&2
                return 2
            fi
            python3 - "$ip" <<'PY'
import ipaddress, sys
try:
    ipaddress.ip_address(sys.argv[1])
except ValueError as exc:
    raise SystemExit(f"Invalid Node IP address: {exc}")
PY
            local known_hosts="${SSH_KNOWN_HOSTS:-/root/.ssh/known_hosts}"
            local host_key="$ip"
            if [[ "$ssh_port" != "22" ]]; then
                host_key="[$ip]:$ssh_port"
            fi
            if [[ ! -s "$known_hosts" ]] || ! ssh-keygen -F "$host_key" -f "$known_hosts" >/dev/null 2>&1; then
                echo "Error: SSH host key for $host_key is not pre-pinned in $known_hosts." >&2
                echo "Verify the fingerprint out of band and add the host key before retrying." >&2
                return 1
            fi

            # Resolve the local Node secret before creating any API-side effects.
            # A local config/read failure must not strand a partially registered node.
            local secret_key
            if ! secret_key=$(extract_secret_key "$GOWAVE_DIR"); then
                echo "Error: unable to extract the Node secret; no API changes were made." >&2
                return 1
            fi

            # Resolve the Node's actual primary certificate lineage before
            # creating the Panel profile so adopted suffixed lineages are
            # referenced directly without any Vision lookup.
            local node_primary_cert_dir="${GOWAVE_NODE_PRIMARY_CERT_DIR:-}"
            if [[ -z "$node_primary_cert_dir" ]]; then
                local probe_out="" probe_rc=0
                probe_out=$(
                    GOWAVE_ACME_SERVER="${GOWAVE_ACME_SERVER:-}" \
                    GOWAVE_ACME_TEST_MODE="${GOWAVE_ACME_TEST_MODE:-0}" \
                    GOWAVE_ACME_TEST_CA_FILE="${GOWAVE_ACME_TEST_CA_FILE:-}" \
                    GOWAVE_ACME_TEST_CA_SHA256="${GOWAVE_ACME_TEST_CA_SHA256:-}" \
                    SSH_KNOWN_HOSTS="$known_hosts" \
                    "$SCRIPT_DIR/gowave-node-auto.sh" probe_primary_lineage "$ip" "$ssh_port" "$node_domain" "$ssh_user" 2>/dev/null
                ) || probe_rc=$?
                if (( probe_rc == 2 )); then
                    echo "Error: Node primary certificate lineage validation failed before Panel association." >&2
                    return 1
                fi
                if (( probe_rc == 0 )) && [[ "$probe_out" == /etc/letsencrypt/live/* ]]; then
                    node_primary_cert_dir="$probe_out"
                else
                    node_primary_cert_dir="/etc/letsencrypt/live/$node_domain"
                fi
            fi

            local had_existing_remote_node=0
            if [[ -f "$STATE_FILE" ]] && PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B - "$STATE_FILE" "$name" "$ip" <<'PY'
import json, sys
try:
    st = json.load(open(sys.argv[1], encoding="utf-8"))
except Exception:
    raise SystemExit(1)
for item in (st.get("nodes") or []) if isinstance(st, dict) else []:
    if isinstance(item, dict) and (item.get("name") == sys.argv[2] or item.get("address") == sys.argv[3]) and item.get("uuid"):
        raise SystemExit(0)
raise SystemExit(1)
PY
            then
                had_existing_remote_node=1
            fi

            local node_ipv6_enabled="0"
            local node_ipv6_probe=""
            node_ipv6_probe=$(SSH_KNOWN_HOSTS="$known_hosts" GOWAVE_SSH_KEY="${GOWAVE_SSH_KEY:-}" \
                "$SCRIPT_DIR/gowave-node-auto.sh" remote_ipv6_enabled "$ip" "$ssh_port" "$ssh_user" 2>/dev/null || true)
            if [[ "$node_ipv6_probe" == "1" ]]; then
                node_ipv6_enabled="1"
            fi
            local node_dns_query_strategy="UseIPv4"
            if [[ "$node_ipv6_enabled" == "1" ]]; then
                node_dns_query_strategy="UseIP"
            fi
            local node_machine_binding=""
            local _mb_ssh_opts=(-T -o BatchMode=yes -o StrictHostKeyChecking=yes -o "UserKnownHostsFile=$known_hosts" -o ConnectTimeout=15 -p "$ssh_port")
            if [[ -n "${GOWAVE_SSH_KEY:-}" && -r "${GOWAVE_SSH_KEY:-}" ]]; then
                _mb_ssh_opts+=(-i "$GOWAVE_SSH_KEY")
            fi
            local _raw_mid=""
            if _raw_mid=$(ssh "${_mb_ssh_opts[@]}" -- "${ssh_user}@${ip}" \
                'cat /etc/machine-id 2>/dev/null || cat /var/lib/dbus/machine-id 2>/dev/null || true' </dev/null 2>/dev/null); then
                _raw_mid="${_raw_mid//[[:space:]]/}"
                if [[ "$_raw_mid" =~ ^[0-9a-f]{32}$ ]]; then
                    local _mb_digest=""
                    _mb_digest=$(printf 'gowave-node-binding-v1\n%s' "$_raw_mid" | sha256sum | awk '{print $1}')
                    if [[ "$_mb_digest" =~ ^[0-9a-f]{64}$ ]]; then
                        node_machine_binding="$_mb_digest"
                    fi
                fi
            fi

            # 2. Register the node using argv for data and FD 3 for the password.
            # User-controlled values are never interpolated into Python source.
            local register_rc=0
            if [[ -n "${node_progress_host:-}" ]]; then
                ssh_bootstrap_phase_notice registration "$node_progress_host"
            fi
            PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" \
                XRAY_SERVER_VERSION="${XRAY_SERVER_VERSION:-}" \
                GOWAVE_MIHOMO_X25519="${GOWAVE_MIHOMO_X25519:-}" \
                GOWAVE_REALITY_FINGERPRINT="${GOWAVE_REALITY_FINGERPRINT:-}" \
                GOWAVE_NODE_PRIMARY_CERT_DIR="$node_primary_cert_dir" \
                GOWAVE_CASCADE_PLANNED="${GOWAVE_CASCADE_PLANNED:-0}" \
                GOWAVE_CASCADE_PLAN_PARTICIPANT_KEYS="${GOWAVE_CASCADE_PLAN_PARTICIPANT_KEYS:-}" \
                GOWAVE_NODE_PLAN_KEY="${GOWAVE_NODE_PLAN_KEY:-}" \
                GOWAVE_NODE_PROTOCOL_PACK="$protocol_pack" \
                GOWAVE_NODE_INCLUDE_HYSTERIA2="$include_hysteria2" \
                GOWAVE_IPV6_ENABLED="$node_ipv6_enabled" \
                GOWAVE_DNS_QUERY_STRATEGY="$node_dns_query_strategy" \
                GOWAVE_NODE_SSH_PORT="$ssh_port" \
                GOWAVE_NODE_SSH_USER="$ssh_user" \
                GOWAVE_NODE_KNOWN_HOSTS="$known_hosts" \
                GOWAVE_NODE_MACHINE_BINDING="$node_machine_binding" \
                python3 - \
                "$SCRIPT_DIR" "$name" "$ip" "$node_domain" "$reality_domain" \
                "$node_port" "$JOURNAL_FILE" "$STATE_FILE" "$vision_domain" <<'PY' || register_rc=$?
import ipaddress
import json
import os
import re
import sys
import time

(script_dir, name, address, node_domain, reality_domain, port,
 journal_path, state_path, vision_domain) = sys.argv[1:]

if not name.strip() or len(name) > 64 or any(not character.isprintable() for character in name):
    raise SystemExit("Invalid node name; use a non-blank name of up to 64 characters without control characters.")
try:
    ipaddress.ip_address(address)
except ValueError as exc:
    raise SystemExit(f"Invalid node IP address: {exc}") from exc

def validate_domain(value):
    if len(value) > 253:
        raise SystemExit(f"Invalid DNS hostname (too long): {value}")
    labels = value.rstrip(".").split(".")
    if len(labels) < 2 or any(
        not label or len(label) > 63 or
        not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
        for label in labels
    ):
        raise SystemExit(f"Invalid DNS hostname: {value}")

validate_domain(node_domain)
validate_domain(reality_domain)
if node_domain.lower().rstrip(".") == reality_domain.lower().rstrip("."):
    raise SystemExit("Node and REALITY domains must be different.")
if vision_domain:
    validate_domain(vision_domain)
    if vision_domain.lower().rstrip(".") in (node_domain.lower().rstrip("."), reality_domain.lower().rstrip(".")):
        raise SystemExit("Vision domain must be distinct from Node and REALITY domains.")
if not port.isdigit() or not 1 <= int(port) <= 65535:
    raise SystemExit("Invalid Node API port.")

sys.path.insert(0, script_dir)
from modules.api_client import (GoWaveClient, GoWaveNodeNameTaken, atomic_write_state,
                                confirmed_country, existing_node_composition,
                                get_node_server_routing, normalize_server_routing_policy,
                                record_node_in_state)
from modules.cascade import (
    default_user_uses_cascade_groups,
    direct_node_squad_name,
    grant_squad_to_user,
    plan_node_is_cascade_participant,
    user_squad_uuids,
)
from modules.recovery import write_journal_atomically

state_data = json.loads(open(state_path, encoding="utf-8").read())
nodes = state_data.get("nodes", [])
if not isinstance(nodes, list):
    raise SystemExit("state.json nodes must be an array.")
# The country this node's entry already holds. A registration that asked nobody
# — a positional `node add`, a retry with no terminal — keeps that answer rather
# than dropping the operator's confirmed label from the managed identity.
previous_country = ""
previous_hosts = []
existing_index = None
for index, known in enumerate(nodes):
    if not isinstance(known, dict) or known.get("name") != name:
        continue
    # The same node answering again: the retry keeps its uuid and its address.
    if str(known.get("address") or "") == address:
        previous_country = str(known.get("country") or "")
        recorded_hosts = known.get("hostUuids")
        if isinstance(recorded_hosts, list):
            previous_hosts = [str(u) for u in recorded_hosts if u]
        existing_index = index
        break
    raise SystemExit(
        f"state.json already registers the name {name} for the node at "
        f"{known.get('address')}; choose another name or remove that entry first."
    )
node_country = confirmed_country(os.environ.get("GOWAVE_NODE_COUNTRY"), previous_country)

client = GoWaveClient.management(state_path)

# The Panel is the authority on names, and a name it already holds belongs to
# that node: adopting it would rewrite another server's address and move its
# traffic endpoint. The refusal is therefore printed here, before the profile,
# the inbounds and the Host records exist, so there is nothing to roll back.
for held in client.list_nodes():
    if not isinstance(held, dict) or str(held.get("name", "")).lower() != name.lower():
        continue
    if str(held.get("address") or "") == address and str(held.get("port")) == port:
        continue  # this node, at this address: the retry of a known identity
    sys.stderr.write(
        f"Error: the Panel already has a node named {held.get('name')} at "
        f"{held.get('address')}:{held.get('port')}; choose another name or delete that node first.\n"
    )
    raise SystemExit(3)

journal = {
    "transaction_id": f"node_add_{name}",
    "op": "node_add",
    "state": "NODE_ADD_PREPARED",
    "node_name": name,
    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "entities": {},
}
write_journal_atomically(journal_path, journal)

def persist_transaction_entities(entities):
    journal["state"] = "NODE_ADD_APPLYING"
    journal["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    journal["entities"] = list(entities)
    write_journal_atomically(journal_path, journal)

client.transaction_callback = persist_transaction_entities
node_primary_cert_dir = os.environ.get("GOWAVE_NODE_PRIMARY_CERT_DIR") or f"/etc/letsencrypt/live/{node_domain}"
profile_name = f"GoWave Node {name} Profile"
protocol_pack_raw = (os.environ.get("GOWAVE_NODE_PROTOCOL_PACK") or "").strip()
if protocol_pack_raw not in ("1", "2", "3", "4"):
    raise SystemExit(f"Error: invalid node protocol pack: {protocol_pack_raw!r}")
protocol_pack = int(protocol_pack_raw)
include_hysteria2 = (os.environ.get("GOWAVE_NODE_INCLUDE_HYSTERIA2") or "1") != "0"
existing_entry_uuid = ""
if existing_index is not None and isinstance(nodes[existing_index], dict):
    existing_entry_uuid = str(nodes[existing_index].get("uuid") or "")
existing_composition = existing_node_composition(
    client, state_data,
    node_uuid=existing_entry_uuid,
    node_name=name,
    node_address=address,
)
if existing_composition is not None:
    protocol_pack = int(existing_composition["protocolPack"])
    include_hysteria2 = bool(existing_composition["hysteria2"])
    existing_vision_domain = str(existing_composition.get("visionDomain") or "").strip()
    if existing_vision_domain:
        vision_domain = existing_vision_domain
        validate_domain(vision_domain)
        if vision_domain.lower().rstrip(".") in (node_domain.lower().rstrip("."), reality_domain.lower().rstrip(".")):
            raise SystemExit("Vision domain must be distinct from Node and REALITY domains.")
    elif protocol_pack in (2, 4):
        raise SystemExit(
            f"Error: existing node profile uses protocol pack {protocol_pack} "
            "but carries no Vision domain; refusing to change its composition"
        )
    else:
        vision_domain = ""
from modules.server_dns import get_node_server_dns

existing_policy = None
existing_node_dns = None
if existing_composition is not None and existing_composition.get("nodeUuid"):
    existing_policy = get_node_server_routing(state_data, existing_composition["nodeUuid"])
    existing_node_dns = get_node_server_dns(state_data, existing_composition["nodeUuid"])
planned_routing_preset = (os.environ.get("GOWAVE_NODE_SERVER_ROUTING_PRESET") or "").strip()
if existing_policy is not None:
    server_routing_policy = existing_policy
elif planned_routing_preset:
    try:
        server_routing_policy = normalize_server_routing_policy({"preset": planned_routing_preset})
    except ValueError as exc:
        raise SystemExit(f"Error: invalid server routing preset: {exc}") from None
else:
    server_routing_policy = None
installed_material = client.existing_reality_material(profile_name, reality_domain)
if installed_material:
    x25519 = {
        "privateKey": installed_material["privateKey"],
        "publicKey": installed_material["publicKey"],
    }
    short_ids = installed_material["shortIds"]
else:
    x25519 = client.generate_x25519()
    short_ids = None
raw_config = client.compile_config_profile(
    profile_name,
    reality_domain,
    x25519["privateKey"],
    short_ids=short_ids,
    public_key=x25519.get("publicKey"),
    vision_domain=vision_domain or None,
    panel_domain=node_domain,
    primary_cert_dir=node_primary_cert_dir,
    include_hysteria2=include_hysteria2,
    include_ads_block=True,
    server_routing=server_routing_policy,
    protocol_pack=protocol_pack,
    server_dns=existing_node_dns,
)
profile = client.provision_config_profile(profile_name, raw_config)
profile_uuid = profile["profile_uuid"]
inbounds = profile["inbounds"]
inbound_uuids = [item["uuid"] for item in inbounds]
journal["state"] = "NODE_ADD_APPLYING"
journal["entities"] = client.transaction_entities
write_journal_atomically(journal_path, journal)

# The pre-check above ran before the profile existed; a collision that appears
# between the two is still the client's refusal, and the nonzero exit is what
# makes the shell roll the profile back instead of leaving it behind.
try:
    node_uuid = client.associate_node(name, address, int(port), profile_uuid, inbound_uuids,
                                      country_code=node_country)
except GoWaveNodeNameTaken as error:
    raise SystemExit(f"Error: {error}. Choose another name or delete that node first.")
journal["entities"] = client.transaction_entities
write_journal_atomically(journal_path, journal)

client.finalize_profile_geodata(
    profile_uuid, node_uuid, policy=server_routing_policy, include_ads_block=True,
    server_dns=existing_node_dns,
)
journal["entities"] = client.transaction_entities
write_journal_atomically(journal_path, journal)

squad_uuid = client.provision_internal_squad("Default MVP Squad", inbound_uuids)
journal["entities"] = client.transaction_entities
write_journal_atomically(journal_path, journal)
if not squad_uuid:
    raise SystemExit(
        "The Panel returned no internal squad identifier; refusing to submit a host record with a null squad."
    )
state_data["squadUuid"] = squad_uuid
# The Panel-only install created default-user before any inbound existed, so that
# user holds no squad and its subscription would answer "No Hosts Available".
# Attaching it here is what makes a Panel-only plan deliver the node's endpoints;
# a user that already holds a squad is left exactly as the operator set it.
# A fresh plan with Cascades owns the default user's membership through the
# selected cascade client groups instead of granting the broad MVP squad.
cascade_planned = os.environ.get("GOWAVE_CASCADE_PLANNED") == "1"
plan_key = (os.environ.get("GOWAVE_NODE_PLAN_KEY") or "").strip()
active_cascades = state_data.get("cascades") if isinstance(state_data.get("cascades"), dict) else {}
default_user = client.get_user_by_username("default-user") or {}
default_groups = set(user_squad_uuids(default_user))
has_cascade_scope = cascade_planned or bool(active_cascades)
use_direct_access = False
if has_cascade_scope and squad_uuid not in default_groups:
    if cascade_planned:
        use_direct_access = not plan_node_is_cascade_participant(plan_key)
    elif default_user_uses_cascade_groups(default_user, active_cascades):
        use_direct_access = True
direct_squad_uuid = None
if use_direct_access:
    direct_squad_uuid = client.provision_internal_squad(direct_node_squad_name(name), inbound_uuids)
    journal["entities"] = client.transaction_entities
    write_journal_atomically(journal_path, journal)
elif not has_cascade_scope:
    client.attach_squad_to_user("default-user", squad_uuid)
    journal["entities"] = client.transaction_entities
    write_journal_atomically(journal_path, journal)
host_uuids = client.provision_hosts(
    profile_uuid, inbounds, node_uuid, squad_uuid,
    node_domain, reality_domain, name,
    vision_domain=vision_domain or None,
    known_host_uuids=previous_hosts,
    country=node_country,
    extra_squad_uuids=[direct_squad_uuid] if direct_squad_uuid else None,
)
if not client.verify_node_associations(node_uuid, profile_uuid, host_uuids):
    raise SystemExit(
        "Error: the Panel did not confirm the node's active profile, inbounds "
        "and Host associations after provisioning."
    )
journal["entities"] = client.transaction_entities
write_journal_atomically(journal_path, journal)
if direct_squad_uuid:
    grant_squad_to_user(client, "default-user", direct_squad_uuid)
    journal["entities"] = client.transaction_entities
    write_journal_atomically(journal_path, journal)

node_entry = {
    "name": name,
    "address": address,
    "port": int(port),
    "nodeDomain": node_domain,
    "realityDomain": reality_domain,
    "uuid": node_uuid,
    "profileUuid": profile_uuid,
    "protocolPack": protocol_pack,
}
if include_hysteria2:
    node_entry["hysteria2"] = {
        "enabled": True,
        "primaryDomain": node_domain,
        "primaryCertDir": node_primary_cert_dir,
        "ipv6": os.environ.get("GOWAVE_IPV6_ENABLED") == "1",
    }
node_entry["ipv6"] = os.environ.get("GOWAVE_IPV6_ENABLED") == "1"
if vision_domain:
    node_entry["visionDomain"] = vision_domain
if node_country:
    node_entry["country"] = node_country
if host_uuids:
    node_entry["hostUuids"] = list(host_uuids)
_ssh_port_env = (os.environ.get("GOWAVE_NODE_SSH_PORT") or "").strip()
if _ssh_port_env.isdigit():
    node_entry["sshPort"] = int(_ssh_port_env)
_ssh_user_env = (os.environ.get("GOWAVE_NODE_SSH_USER") or "").strip()
if _ssh_user_env:
    node_entry["sshUser"] = _ssh_user_env
_known_hosts_env = (os.environ.get("GOWAVE_NODE_KNOWN_HOSTS") or "").strip()
if _known_hosts_env:
    node_entry["knownHosts"] = _known_hosts_env
_binding_env = (os.environ.get("GOWAVE_NODE_MACHINE_BINDING") or "").strip().lower()
if len(_binding_env) == 64 and all(c in "0123456789abcdef" for c in _binding_env):
    node_entry["machineBinding"] = {"version": 1, "digest": _binding_env}
record_node_in_state(state_data, node_entry, existing_index)
atomic_write_state(state_data, state_path)

# Record that the local state and API entities are committed before remote dispatch.
journal["state"] = "NODE_ADD_VERIFYING"
journal["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
write_journal_atomically(journal_path, journal)
PY
            if (( register_rc == 3 )); then
                # Nothing was written, so there is nothing to roll back.
                echo "Node name refused; the Panel and this host were not changed." >&2
                return 1
            fi
            if (( register_rc != 0 )); then
                echo "Node API registration failed; attempting action-aware API rollback." >&2
                if [[ -f "$JOURNAL_FILE" ]] && ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -c "
from modules.api_client import rollback_provisioning
import sys
sys.exit(0 if rollback_provisioning('$JOURNAL_FILE', '$STATE_FILE', '$CREDENTIALS_FILE') else 1)
"; then
                    echo "CRITICAL: API rollback incomplete; recovery journal requires operator attention." >&2
                fi
                return 1
            fi


            # 4. Dispatch remote deployment strictly via SSH stdin
            if [[ -n "${node_progress_host:-}" ]]; then
                ssh_bootstrap_phase_notice deployment "$node_progress_host"
            fi
            local acme_test_ca_b64=""
            if [[ "${GOWAVE_ACME_TEST_MODE:-0}" == "1" && "${GOWAVE_ACME_SERVER:-}" == "$GOWAVE_ACME_TEST_ENDPOINT" ]]; then
                validate_acme_test_ca || return 1
                acme_test_ca_b64=$(base64 -w 0 "$GOWAVE_ACME_TEST_CA_FILE")
            fi
            local remote_rc=0 interactive_deployment=0
            if [[ -n "${node_progress_host:-}" ]]; then
                interactive_deployment=1
            fi

            local node_result_dir node_result_file
            node_result_dir=$(mktemp -d "${TMPDIR:-/tmp}/gowave-node-result.XXXXXX") || return 1
            track_temp_dir "$node_result_dir"
            node_result_file="$node_result_dir/stdout.log"
            GOWAVE_NODE_INTERACTIVE_DEPLOYMENT="$interactive_deployment" \
                ACME_TX_ID="$acme_tx_id" PANEL_IP="$panel_ip" PANEL_IPV6="$panel_ipv6" NODE_PORT="$node_port" SECRET_KEY="$secret_key" GOWAVE_NODE_VERSION="${GOWAVE_NODE_VERSION:-${GOWAVE_NODE_DEFAULT_VERSION:-latest}}" \
                XRAY_SERVER_VERSION="${XRAY_SERVER_VERSION:-}" \
                GOWAVE_ACME_SERVER="${GOWAVE_ACME_SERVER:-}" \
                GOWAVE_ACME_TEST_MODE="${GOWAVE_ACME_TEST_MODE:-0}" \
                GOWAVE_ACME_TEST_CA_FILE="${GOWAVE_ACME_TEST_CA_FILE:-}" \
                GOWAVE_ACME_TEST_CA_SHA256="${GOWAVE_ACME_TEST_CA_SHA256:-}" \
                GOWAVE_ACME_TEST_CA_B64="$acme_test_ca_b64" \
                GOWAVE_PODMAN_TEST_MODE="${GOWAVE_PODMAN_TEST_MODE:-0}" \
                GOWAVE_NODE_INSTALLER_COMMIT="${GOWAVE_NODE_INSTALLER_COMMIT-$GOWAVE_NODE_INSTALLER_PIN_COMMIT}" \
                GOWAVE_NODE_INSTALLER_SHA256="${GOWAVE_NODE_INSTALLER_SHA256-$GOWAVE_NODE_INSTALLER_PIN_SHA256}" \
                VISION_DOMAIN="$vision_domain" \
                GOWAVE_NODE_PROTOCOL_PACK="$protocol_pack" \
                GOWAVE_IP_ECHO_URLS="${GOWAVE_IP_ECHO_URLS:-}" \
                GOWAVE_TLS_CA_FILE="${GOWAVE_TLS_CA_FILE:-}" \
                GOWAVE_PROBE_CA_FILE="${GOWAVE_PROBE_CA_FILE:-}" \
                GOWAVE_NODE_LEASE_TOKEN="${GOWAVE_NODE_LEASE_TOKEN:-}" \
                SSH_KNOWN_HOSTS="$known_hosts" "$SCRIPT_DIR/gowave-node-auto.sh" remote_payload "$ip" "$ssh_port" "$node_domain" "$reality_domain" "$ssh_user" \
                | ssh_bootstrap_node_progress "${node_progress_host:-}" \
                | tee "$node_result_file" || remote_rc=$?
            if (( remote_rc != 0 )); then
                if (( interactive_deployment )) && (( remote_rc == 124 || remote_rc == 137 )); then
                    printf 'Node %s: SSH deployment exceeded the 60-minute budget; remote completion is unconfirmed.\n' "$name" >&2
                fi
                echo "Remote Node deployment failed; rolling back Node host configuration and Panel API entities." >&2
                finalize_failed_node_add "$name" "$ip" "$ssh_port" \
                    "$node_domain" "$reality_domain" "$ssh_user" "$acme_tx_id" || true
                release_temp_dir "$node_result_dir" || true
                return 1
            fi

            if ! converge_node_standard_profile add "$name" "$ip" "$ssh_port" "$ssh_user" "$STATE_FILE" "$known_hosts" "${GOWAVE_SSH_KEY:-}" 0; then
                echo "Remote Node Phase-2 standard profile activation failed; rolling back Node host configuration and Panel API entities." >&2
                finalize_failed_node_add "$name" "$ip" "$ssh_port" \
                    "$node_domain" "$reality_domain" "$ssh_user" "$acme_tx_id" || true
                release_temp_dir "$node_result_dir" || true
                return 1
            fi

            local remote_dns_uuid=""
            remote_dns_uuid=$(PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B - "$STATE_FILE" "$name" <<'PY'
import json, sys
with open(sys.argv[1], encoding="utf-8") as handle:
    st = json.load(handle)
for item in st.get("nodes") or []:
    if isinstance(item, dict) and item.get("name") == sys.argv[2] and item.get("uuid"):
        print(str(item["uuid"]))
        break
PY
            ) || remote_dns_uuid=""
            if [[ -n "$remote_dns_uuid" ]] && (( had_existing_remote_node == 0 )); then
                apply_initial_node_server_dns "$remote_dns_uuid" "${GOWAVE_NODE_COUNTRY:-}" 0 \
                    "$ip" "$ssh_port" "$ssh_user" "$known_hosts" "${GOWAVE_SSH_KEY:-}" || true
            fi

            # Capture the Node's own security report while the onboarding
            # session still has SSH access to it. Onboarding revokes the
            # temporary key before aggregation runs, so without this copy a
            # verified Node would be recorded as an unreadable gap.
            local node_report_capture="$node_result_dir/security-report.json"
            if ! SSH_KNOWN_HOSTS="$known_hosts" GOWAVE_SSH_KEY="${GOWAVE_SSH_KEY:-}" \
                "$SCRIPT_DIR/gowave-node-auto.sh" remote_security_report "$ip" "$ssh_port" "$ssh_user" \
                > "$node_report_capture"; then
                echo "Warning: could not fetch the security report from Node '$name'; aggregation will record the gap." >&2
            elif ! store_node_security_report "$node_report_capture" "$node_domain"; then
                echo "Warning: could not store the security report from Node '$name'; aggregation will record the gap." >&2
            fi

            # The Node reports the IPv4 it leaves from after its deployment is
            # verified. Recording it here, after both remote phases succeeded
            # and before the commit journal, keeps a rolled-back registration
            # from carrying an egress address the failed node never proved.
            if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$SCRIPT_DIR" "$STATE_FILE" "$JOURNAL_FILE" "$node_result_file" "$name" <<'PY'
import json
import sys
import time

script_dir, state_path, journal_path, result_path, name = sys.argv[1:]
sys.path.insert(0, script_dir)
from modules.api_client import atomic_write_state
from modules.egress import parse_node_result
from modules.recovery import write_journal_atomically

try:
    with open(result_path, encoding="utf-8", errors="replace") as handle:
        captured = handle.read()
except OSError:
    captured = ""
egress_ip = parse_node_result(captured)
if not egress_ip:
    print(
        f"Warning: Node {name} did not report a valid egress IPv4 marker; "
        "state.json keeps egressIp unset.",
        file=sys.stderr,
    )
    raise SystemExit(0)
with open(state_path, encoding="utf-8") as handle:
    state = json.load(handle)
nodes = state.get("nodes")
updated = False
if isinstance(nodes, list):
    for node in nodes:
        if isinstance(node, dict) and node.get("name") == name and str(node.get("uuid") or ""):
            node["egressIp"] = egress_ip
            updated = True
if not updated:
    print(
        f"Warning: Node {name} is absent from state.json; egress IPv4 was not recorded.",
        file=sys.stderr,
    )
    raise SystemExit(0)
atomic_write_state(state, state_path)
try:
    with open(journal_path, encoding="utf-8") as handle:
        journal = json.load(handle)
    journal["node_egress_ip"] = egress_ip
    journal["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    write_journal_atomically(journal_path, journal)
except Exception as exc:
    print(f"Warning: could not journal Node {name} egress IPv4 ({type(exc).__name__}).", file=sys.stderr)
PY
            then
                echo "Warning: could not record Node '$name' egress IPv4; continuing without it." >&2
            fi
            release_temp_dir "$node_result_dir" || true

            # 5. Commit transaction. If the durable commit record fails after
            # remote deployment succeeded, compensate both remote and API state.
            if ! python3 -c "
import sys, json, time
for p in ['$SCRIPT_DIR', '/opt/gowave-auto-nginx']:
    if p not in sys.path:
        sys.path.insert(0, p)
from modules.recovery import write_journal_atomically
jdata = json.load(open('$JOURNAL_FILE'))
jdata['state'] = 'NODE_ADD_COMMITTED'
jdata['timestamp'] = time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())
write_journal_atomically('$JOURNAL_FILE', jdata)
"; then
                echo "CRITICAL: Node deployment succeeded but the commit journal could not be persisted; compensating both sides." >&2
                finalize_failed_node_add "$name" "$ip" "$ssh_port" \
                    "$node_domain" "$reality_domain" "$ssh_user" "$acme_tx_id" || true
                return 1
            fi
            if ! ACME_TX_ID="$acme_tx_id" SSH_KNOWN_HOSTS="$known_hosts" \
                GOWAVE_NODE_LEASE_TOKEN="${GOWAVE_NODE_LEASE_TOKEN:-}" \
                "$SCRIPT_DIR/gowave-node-auto.sh" remote_finalize "$ip" "$ssh_port" "$ssh_user"; then
                echo "WARNING: Node '$name' is committed and deployed, but its ACME recovery snapshot could not be finalized; snapshot retained for manual cleanup." >&2
            fi
            echo "Node '$name' successfully added and deployed."
            ;;
        list)
            if [[ -f "$STATE_FILE" ]]; then
                python3 -c "
import json
data = json.load(open('$STATE_FILE'))
nodes = data.get('nodes', [])
if not nodes:
    print('No nodes are registered.')
else:
    print(f'Total configured nodes: {len(nodes)}')
    for n in nodes:
        print(f'  - {n.get(\"name\")}: {n.get(\"address\")}:{n.get(\"port\")} (UUID: {n.get(\"uuid\")})')
"
            else
                echo "No state file found."
            fi
            ;;
        rollback|remove)
            local vision_domain="${VISION_DOMAIN:-}"
            local positional_args=()
            while (( $# > 0 )); do
                case "$1" in
                    --vision-domain)
                        if (( $# < 2 )); then
                            echo "Error: --vision-domain requires an argument." >&2
                            return 1
                        fi
                        vision_domain="$2"
                        shift 2
                        ;;
                    --vision-domain=*)
                        vision_domain="${1#*=}"
                        shift
                        ;;
                    *)
                        positional_args+=("$1")
                        shift
                        ;;
                esac
            done

            local ip="${positional_args[0]:-}"
            local node_domain="${positional_args[1]:-}"
            local reality_domain="${positional_args[2]:-}"
            local ssh_user="${positional_args[3]:-root}"
            local ssh_port="${positional_args[4]:-22}"

            # The lock comes before the zero-argument answer, as it does for
            # `node add`: a command run while another mutation owns the pair is
            # refused by the lock, never by a usage hint. The argument and
            # privilege checks follow, so a non-root caller still learns what is
            # wrong with a value that would otherwise reach `ssh`.
            acquire_lock
            if [[ -z "$ip" || -z "$node_domain" || -z "$reality_domain" ]]; then
                echo "Usage: gowave-auto.sh node rollback [--vision-domain <domain>] <node-ip> <node-domain> <reality-domain> [ssh-user] [ssh-port]" >&2
                return 1
            fi
            # The contract `node add` enforces, for the same reason: a value that
            # starts with a dash is interpolated into `ssh "${ssh_user}@${host}"`,
            # where OpenSSH reads it as an option (`-oProxyCommand=...`) instead
            # of a user name.
            if [[ ! "$ssh_port" =~ ^[0-9]+$ ]] || (( ssh_port < 1 || ssh_port > 65535 )); then
                echo "Error: SSH port must be between 1 and 65535." >&2
                return 2
            fi
            if [[ ! "$ssh_user" =~ ^[A-Za-z_][A-Za-z0-9._-]{0,31}$ ]]; then
                echo "Error: invalid SSH username." >&2
                return 2
            fi
            if ! python3 -c 'import ipaddress,sys
try:
    ipaddress.ip_address(sys.argv[1])
except ValueError:
    sys.exit(1)' "$ip"; then
                echo "Error: invalid node IP address." >&2
                return 2
            fi
            require_root "gowave-auto.sh node $subcmd" || return 1
            require_no_incomplete_journal "$JOURNAL_FILE" || return 1
            require_panel_access || return 1
            PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.cascade_cli guard-node-remove \
                --state "$STATE_FILE" "$ip" "$node_domain" "$reality_domain" || return $?
            local known_hosts="${SSH_KNOWN_HOSTS:-/root/.ssh/known_hosts}"
            local panel_ip panel_ipv6
            panel_ip=$(resolve_panel_ipv4) || return 1
            panel_ipv6=$(resolve_panel_ipv6) || return 1
            local node_port=3002
            PANEL_IP="$panel_ip" PANEL_IPV6="$panel_ipv6" NODE_PORT="$node_port" SSH_KNOWN_HOSTS="$known_hosts" \
                VISION_DOMAIN="$vision_domain" \
                GOWAVE_NODE_LEASE_TOKEN="${GOWAVE_NODE_LEASE_TOKEN:-}" \
                "$SCRIPT_DIR/gowave-node-auto.sh" remote_rollback "$ip" "$ssh_port" "$node_domain" "$reality_domain" "$ssh_user" || return 1
            cleanup_removed_node_server_routing "$STATE_FILE" "$ip"
            ;;
        reapply)
            local name="${1:-}"
            local ssh_user="${2:-root}"
            local ssh_port="${3:-22}"

            require_root "gowave-auto.sh node reapply" || return 1
            acquire_lock
            require_no_incomplete_journal "$JOURNAL_FILE" || return 1
            require_panel_access || return 1
            if [[ -z "$name" ]]; then
                echo "Usage: gowave-auto.sh node reapply <node-name> [ssh-user] [ssh-port]" >&2
                return 1
            fi
            if [[ ! -f "$STATE_FILE" ]]; then
                echo "Error: no state.json found; no Node is registered to re-apply." >&2
                return 1
            fi
            if [[ ! "$ssh_port" =~ ^[0-9]+$ ]] || (( ssh_port < 1 || ssh_port > 65535 )); then
                echo "Error: SSH port must be between 1 and 65535." >&2
                return 2
            fi
            if [[ ! "$ssh_user" =~ ^[A-Za-z_][A-Za-z0-9._-]{0,31}$ ]]; then
                echo "Error: invalid SSH username." >&2
                return 2
            fi
            # The host is already registered with the Panel, so a re-apply
            # converges it with the identity the operator added instead of
            # registering a second node: every argument is read back from
            # state.json and the Panel side is left untouched.
            local identity_text=""
            if ! identity_text=$(PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$STATE_FILE" "$name" <<'PY'
import json
import sys

state_path, name = sys.argv[1:]
state_doc = json.load(open(state_path, encoding="utf-8"))
nodes = state_doc.get("nodes", [])
matches = [item for item in nodes if isinstance(item, dict) and item.get("name") == name]
if not matches:
    raise SystemExit(f"Node name is not registered in state.json: {name}")
node = matches[0]
is_local = (
    str(node.get("address") or "") == "127.0.0.1"
    or (state_doc.get("localNodeUuid") and str(node.get("uuid") or "") == str(state_doc.get("localNodeUuid")))
)
node_domain = node.get("nodeDomain") or (state_doc.get("panelDomain") if is_local else "")
reality_domain = node.get("realityDomain") or (state_doc.get("realityDomain") if is_local else "")
node_payload = dict(node)
if is_local:
    node_payload.setdefault("nodeDomain", node_domain)
    node_payload.setdefault("realityDomain", reality_domain)
for field in ("address", "port", "nodeDomain", "realityDomain"):
    if not node_payload.get(field):
        raise SystemExit(f"state.json node '{name}' is missing {field}.")
print(f"address={node_payload['address']}")
print(f"port={node_payload['port']}")
print(f"node_domain={node_payload['nodeDomain']}")
print(f"reality_domain={node_payload['realityDomain']}")
print(f"vision_domain={node_payload.get('visionDomain') or ''}")
print(f"protocol_pack={node_payload.get('protocolPack') or ''}")
print(f"is_local={'1' if is_local else '0'}")
PY
            ); then
                echo "Error: cannot re-apply Node '$name': $identity_text" >&2
                return 1
            fi
            # Read by label: a name may legitimately be empty (a Node without
            # Vision), and command substitution drops trailing empty lines.
            local ip="" node_port="" node_domain="" reality_domain="" vision_domain="" protocol_pack="" is_local="0"
            while IFS='=' read -r key value; do
                case "$key" in
                    address) ip="$value" ;;
                    port) node_port="$value" ;;
                    node_domain) node_domain="$value" ;;
                    reality_domain) reality_domain="$value" ;;
                    vision_domain) vision_domain="$value" ;;
                    protocol_pack) protocol_pack="$value" ;;
                    is_local) is_local="$value" ;;
                esac
            done <<< "$identity_text"
            if [[ -z "$ip" || -z "$node_port" || -z "$node_domain" || -z "$reality_domain" ]]; then
                echo "Error: state.json node '$name' did not yield its identity." >&2
                return 1
            fi
            if [[ ! "$node_port" =~ ^[0-9]+$ ]] || (( node_port < 1 || node_port > 65535 )); then
                echo "Error: state.json node '$name' carries an invalid port: $node_port" >&2
                return 1
            fi

            if (( is_local == 1 )); then
                local migrate_local_rc=0
                node_confirm_edge_migration "$name" "$node_domain" "$reality_domain" \
                    "$vision_domain" "$node_port" || migrate_local_rc=$?
                if (( migrate_local_rc == 3 )); then
                    return 0
                elif (( migrate_local_rc != 0 )); then
                    return "$migrate_local_rc"
                fi
                echo "Re-applying standard profile and geodata on local Node '$name'..."
                converge_node_standard_profile reapply "$name" "$ip" "$ssh_port" "$ssh_user" \
                    "$STATE_FILE" "${SSH_KNOWN_HOSTS:-/root/.ssh/known_hosts}" \
                    "${GOWAVE_SSH_KEY:-}" 1 || return 1
                echo "Local Node '$name' re-applied."
                return 0
            fi

            local known_hosts="${SSH_KNOWN_HOSTS:-/root/.ssh/known_hosts}"
            local host_key="$ip"
            if [[ "$ssh_port" != "22" ]]; then
                host_key="[$ip]:$ssh_port"
            fi
            if [[ ! -s "$known_hosts" ]] || ! ssh-keygen -F "$host_key" -f "$known_hosts" >/dev/null 2>&1; then
                echo "Error: SSH host key for $host_key is not pre-pinned in $known_hosts." >&2
                echo "Verify the fingerprint out of band before re-applying." >&2
                return 1
            fi

            local secret_key
            if ! secret_key=$(extract_secret_key "$GOWAVE_DIR"); then
                echo "Error: unable to extract the Node secret; the host was not touched." >&2
                return 1
            fi
            validate_acme_server "${GOWAVE_ACME_SERVER:-}" || return 1
            local panel_ip panel_ipv6
            panel_ip=$(resolve_panel_ipv4) || return 1
            panel_ipv6=$(resolve_panel_ipv6) || return 1
            if [[ -z "$panel_ip" && -z "$panel_ipv6" ]]; then
                echo "Error: unable to determine a public Panel IP address; refusing an untrusted firewall fallback." >&2
                return 1
            fi
            local acme_test_ca_b64=""
            if [[ "${GOWAVE_ACME_TEST_MODE:-0}" == "1" && "${GOWAVE_ACME_SERVER:-}" == "$GOWAVE_ACME_TEST_ENDPOINT" ]]; then
                validate_acme_test_ca || return 1
                acme_test_ca_b64=$(base64 -w 0 "$GOWAVE_ACME_TEST_CA_FILE")
            fi

            # A re-apply rewrites this host's edge routes and certificate
            # references. The Panel registration, node UUID, profile and Host
            # records are reused, but the rewrite on the host is the operator's
            # to confirm -- and a declined preview opens no SSH at all.
            local migrate_rc=0
            node_confirm_edge_migration "$name" "$node_domain" "$reality_domain" \
                "$vision_domain" "$node_port" || migrate_rc=$?
            if (( migrate_rc == 3 )); then
                return 0
            elif (( migrate_rc != 0 )); then
                return "$migrate_rc"
            fi

            # The payload is streamed again instead of rebuilt: the Node keeps
            # no copy of it, so this is the only path that reconverges a host
            # that is already installed.
            local acme_tx_id="node_install_reapply_$(date +%s)_${BASHPID}"
            echo "Re-applying the Node payload to '$name' ($ip:$ssh_port)..."
            if ! ACME_TX_ID="$acme_tx_id" PANEL_IP="$panel_ip" PANEL_IPV6="$panel_ipv6" NODE_PORT="$node_port" SECRET_KEY="$secret_key" GOWAVE_NODE_VERSION="${GOWAVE_NODE_VERSION:-${GOWAVE_NODE_DEFAULT_VERSION:-latest}}" \
                XRAY_SERVER_VERSION="${XRAY_SERVER_VERSION:-}" \
                GOWAVE_ACME_SERVER="${GOWAVE_ACME_SERVER:-}" \
                GOWAVE_ACME_TEST_MODE="${GOWAVE_ACME_TEST_MODE:-0}" \
                GOWAVE_ACME_TEST_CA_FILE="${GOWAVE_ACME_TEST_CA_FILE:-}" \
                GOWAVE_ACME_TEST_CA_SHA256="${GOWAVE_ACME_TEST_CA_SHA256:-}" \
                GOWAVE_ACME_TEST_CA_B64="$acme_test_ca_b64" \
                GOWAVE_PODMAN_TEST_MODE="${GOWAVE_PODMAN_TEST_MODE:-0}" \
                GOWAVE_NODE_INSTALLER_COMMIT="${GOWAVE_NODE_INSTALLER_COMMIT-$GOWAVE_NODE_INSTALLER_PIN_COMMIT}" \
                GOWAVE_NODE_INSTALLER_SHA256="${GOWAVE_NODE_INSTALLER_SHA256-$GOWAVE_NODE_INSTALLER_PIN_SHA256}" \
                VISION_DOMAIN="$vision_domain" \
                GOWAVE_NODE_PROTOCOL_PACK="$protocol_pack" \
                GOWAVE_MIGRATE_EXISTING=yes \
                GOWAVE_NODE_LEASE_TOKEN="${GOWAVE_NODE_LEASE_TOKEN:-}" \
                SSH_KNOWN_HOSTS="$known_hosts" "$SCRIPT_DIR/gowave-node-auto.sh" remote_payload "$ip" "$ssh_port" "$node_domain" "$reality_domain" "$ssh_user"; then
                echo "Error: re-applying Node '$name' failed; its Panel registration is unchanged." >&2
                return 1
            fi
            if ! converge_node_standard_profile reapply "$name" "$ip" "$ssh_port" "$ssh_user" \
                "$STATE_FILE" "$known_hosts" "${GOWAVE_SSH_KEY:-}" 0; then
                echo "Error: standard profile convergence failed during re-apply of Node '$name'." >&2
                return 1
            fi
            if ! ACME_TX_ID="$acme_tx_id" SSH_KNOWN_HOSTS="$known_hosts" \
                GOWAVE_NODE_LEASE_TOKEN="${GOWAVE_NODE_LEASE_TOKEN:-}" \
                "$SCRIPT_DIR/gowave-node-auto.sh" remote_finalize "$ip" "$ssh_port" "$ssh_user"; then
                echo "WARNING: Node '$name' was re-applied, but its ACME recovery snapshot could not be finalized." >&2
            fi
            echo "Node '$name' re-applied."
            ;;
        *)
            echo "Usage: gowave-auto.sh node {add|list|reapply|rollback}"
            ;;
    esac
}

cmd_routing() {
    local parsed_json=""
    local parse_rc=0
    parsed_json=$(PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.server_routing_cli parse-args "$@") || parse_rc=$?
    if (( parse_rc != 0 )); then
        return "$parse_rc"
    fi

    local subcmd="" node_sel="" preset="" rules_file="" ssh_user="root" ssh_port="22" ssh_key="" release_tag="" yes_flag="0"
    while IFS=$'\t' read -r key val; do
        case "$key" in
            subcommand) subcmd="$val" ;;
            node) node_sel="$val" ;;
            preset) preset="$val" ;;
            rules_file) rules_file="$val" ;;
            ssh_user) ssh_user="$val" ;;
            ssh_port) ssh_port="$val" ;;
            ssh_key) ssh_key="$val" ;;
            release) release_tag="$val" ;;
            yes) yes_flag="$val" ;;
        esac
    done < <(python3 -c '
import json, sys
d = json.load(sys.stdin)
for k in ("subcommand", "node", "preset", "rules_file", "ssh_user", "ssh_port", "ssh_key", "release"):
    v = d.get(k)
    print(k + "\t" + ("" if v is None else str(v)))
print("yes\t" + ("1" if d.get("yes") else "0"))
' <<< "$parsed_json")

    if [[ "$subcmd" == "status" ]]; then
        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.server_routing_cli status \
            "$STATE_FILE" "$JOURNAL_FILE" \
            "${GOWAVE_NODE_INSTALL_DIR:-/opt/gowave-node}" \
            "${GOWAVE_NODE_RUNTIME_DIR:-/run/gowave-node}" \
            "${GOWAVE_NODE_GEODATA_STATE_DIR:-/var/lib/gowave-node/geodata-refresh}" \
            "${@:2}"
        return $?
    fi

    require_root "gowave-auto.sh routing $subcmd" || return 1
    acquire_lock
    require_no_incomplete_journal "$JOURNAL_FILE" || return 1
    require_panel_access || return 1

    if [[ -n "$ssh_key" && ( -L "$ssh_key" || ! -f "$ssh_key" ) ]]; then
        echo "Error: SSH key path is missing or unsafe: $ssh_key" >&2
        return 1
    fi

    local known_hosts="${SSH_KNOWN_HOSTS:-/root/.ssh/known_hosts}"
    local node_dir="${GOWAVE_NODE_INSTALL_DIR:-/opt/gowave-node}"
    local runtime_dir="${GOWAVE_NODE_RUNTIME_DIR:-/run/gowave-node}"
    local geodata_state_dir="${GOWAVE_NODE_GEODATA_STATE_DIR:-/var/lib/gowave-node/geodata-refresh}"

    if [[ "$subcmd" == "set" && "${preset^^}" != "OFF" ]]; then
        printf '%s\n' "$(t routing.warn.sni_spoof)" >&2
        if [[ -t 0 ]] && (( yes_flag == 0 )); then
            local ans=""
            read -r -p "Apply server routing preset '$preset' to '$node_sel'? [y/N]: " ans
            if [[ "${ans,,}" != "y" && "${ans,,}" != "yes" ]]; then
                echo "Server routing change cancelled."
                return 0
            fi
        fi
    fi

    local workdir
    workdir=$(mktemp -d "/tmp/gowave-routing-op-XXXXXX") || return 1
    track_temp_dir "$workdir"
    chmod 0700 "$workdir"

    if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.server_routing_cli prepare \
        "$subcmd" "$STATE_FILE" "$JOURNAL_FILE" "$CREDENTIALS_FILE" "$RECOVERY_DIR" "$workdir" \
        "$node_sel" "${preset:-off}" "$rules_file"; then
        release_temp_dir "$workdir"
        return 1
    fi

    local meta_is_local="0" meta_addr="" meta_preset="off" meta_name=""
    while IFS=$'\t' read -r key val; do
        case "$key" in
            isLocal) meta_is_local="$val" ;;
            address) meta_addr="$val" ;;
            preset) meta_preset="$val" ;;
            nodeName) meta_name="$val" ;;
        esac
    done < <(python3 - "$workdir/meta.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
print("isLocal\t" + ("1" if m.get("isLocal") else "0"))
print("address\t" + str(m.get("address") or ""))
print("preset\t" + str(m.get("preset") or "off"))
print("nodeName\t" + str(m.get("nodeName") or ""))
PY
    )

    if (( meta_is_local == 1 )); then
        if ! verify_local_node_candidate_config "$workdir/candidate.json" "$meta_preset" "$node_dir" 0; then
            PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.server_routing_cli abort-prepared "$JOURNAL_FILE" || true
            release_temp_dir "$workdir"
            return 1
        fi
    else
        if ! GOWAVE_SSH_KEY="$ssh_key" SSH_KNOWN_HOSTS="$known_hosts" \
            "$SCRIPT_DIR/gowave-node-auto.sh" remote_verify_candidate "$meta_addr" "$ssh_port" "$ssh_user" "$meta_preset" 0 < "$workdir/candidate.json"; then
            PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.server_routing_cli abort-prepared "$JOURNAL_FILE" || true
            release_temp_dir "$workdir"
            return 1
        fi
    fi

    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.server_routing_cli set-journal-state \
        "$JOURNAL_FILE" "SERVER_ROUTING_APPLYING" || { release_temp_dir "$workdir"; return 1; }

    if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.server_routing_cli patch-profile \
        "$workdir/meta.json" "$workdir/candidate.json" "$STATE_FILE"; then
        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.server_routing_cli rollback \
            "$JOURNAL_FILE" "$STATE_FILE" "$CREDENTIALS_FILE" "$SCRIPT_DIR/gowave-node-auto.sh" \
            "$meta_addr" "$ssh_port" "$ssh_user" "$known_hosts" "$ssh_key" "$runtime_dir" "$node_dir" || true
        release_temp_dir "$workdir"
        return 1
    fi

    if [[ "${GOWAVE_SERVER_ROUTING_FAULT_AFTER_PATCH:-0}" == "1" ]]; then
        echo "Simulated fault after PATCH before state commit." >&2
        release_temp_dir "$workdir"
        return 1
    fi

    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.server_routing_cli set-journal-state \
        "$JOURNAL_FILE" "SERVER_ROUTING_VERIFYING" || true

    local readback_ok=1
    if (( meta_is_local == 1 )); then
        if ! verify_local_node_runtime_readback "$workdir/candidate.json" 240 "$runtime_dir"; then
            readback_ok=0
        fi
    else
        if ! GOWAVE_SSH_KEY="$ssh_key" SSH_KNOWN_HOSTS="$known_hosts" \
            "$SCRIPT_DIR/gowave-node-auto.sh" remote_readback_config "$meta_addr" "$ssh_port" "$ssh_user" 240 < "$workdir/candidate.json"; then
            readback_ok=0
        fi
    fi

    if (( readback_ok == 0 )); then
        echo "Error: runtime readback verification failed for '$meta_name'; initiating server routing rollback..." >&2
        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.server_routing_cli rollback \
            "$JOURNAL_FILE" "$STATE_FILE" "$CREDENTIALS_FILE" "$SCRIPT_DIR/gowave-node-auto.sh" \
            "$meta_addr" "$ssh_port" "$ssh_user" "$known_hosts" "$ssh_key" "$runtime_dir" "$node_dir" || true
        release_temp_dir "$workdir"
        return 1
    fi

    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.server_routing_cli commit \
        "$STATE_FILE" "$JOURNAL_FILE" "$workdir/meta.json" "$workdir/next_policy.json" "$node_dir" || {
        release_temp_dir "$workdir"
        return 1
    }
    echo "Server routing ($subcmd) verified and committed for Node '$meta_name' (standard ads block retained; policy ready for Cascade if configured)."
    release_temp_dir "$workdir"
    return 0
}

_menu_routing_run_with_ssh_bootstrap() {
    local host="$1" port="$2"
    shift 2
    local -a routing_args=("$@")
    local scanned="" expected="" password_file="" rc=0
    local cleanup_temp=""

    cleanup_temp() {
        ssh_bootstrap_stop_agent
        if [[ -n "${GOWAVE_SSH_TEMP_ROOT:-}" ]] && declare -F release_temp_dir >/dev/null 2>&1; then
            release_temp_dir "$GOWAVE_SSH_TEMP_ROOT"
            GOWAVE_SSH_TEMP_ROOT=""
            GOWAVE_SSH_KEY=""
            GOWAVE_SSH_KNOWN_HOSTS=""
            GOWAVE_SSH_MARKER=""
            GOWAVE_SSH_TIMER_ID=""
        fi
    }

    ssh_bootstrap_prepare_key || {
        printf '%s\n' "$(tf wizard.ssh.failed "$host")" >&2
        return 1
    }
    if ! scanned=$(ssh_bootstrap_scan "$host" "$port"); then
        printf '%s\n' "$(tf wizard.ssh.scan_failed "$host")" >&2
        cleanup_temp
        return 1
    fi
    expected=$(printf '%s\n' "$scanned" | ssh_bootstrap_fingerprint)
    if [[ -z "$expected" ]]; then
        printf '%s\n' "$(tf wizard.ssh.scan_failed "$host")" >&2
        cleanup_temp
        return 1
    fi
    if ! ssh_bootstrap_confirm_fingerprint "$host" "$expected"; then
        cleanup_temp
        return 1
    fi
    ssh_bootstrap_pin_host_key "$scanned" "$host" "$port"
    if ! password_file=$(ssh_bootstrap_prepare_password "$host"); then
        cleanup_temp
        return 1
    fi
    if ! ssh_bootstrap_authorise "$host" "$port" "$password_file"; then
        cleanup_temp
        return 1
    fi
    if ! ssh_bootstrap_start_agent; then
        ssh_bootstrap_revoke "$host" "$port" "$password_file" || true
        cleanup_temp
        return 1
    fi

    SSH_KNOWN_HOSTS="$GOWAVE_SSH_KNOWN_HOSTS" \
        cmd_routing "${routing_args[@]}" --yes --ssh-user root --ssh-port "$port" --ssh-key "$GOWAVE_SSH_KEY" || rc=$?

    if ! ssh_bootstrap_revoke "$host" "$port" "$password_file"; then
        rc=1
    fi
    cleanup_temp
    return "$rc"
}

cmd_cascade() {
    local parsed_json=""
    local parse_rc=0
    parsed_json=$(PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.cascade_cli parse "$@") || parse_rc=$?
    if (( parse_rc != 0 )); then
        return "$parse_rc"
    fi

    local subcmd=""
    subcmd=$(python3 -c 'import json, sys; print(json.load(sys.stdin).get("subcommand", ""))' <<< "$parsed_json")
    if [[ "$subcmd" == "status" ]]; then
        GOWAVE_STATE_FILE="$STATE_FILE" \
        GOWAVE_CREDENTIALS_FILE="$CREDENTIALS_FILE" \
        GOWAVE_RECOVERY_DIR="$RECOVERY_DIR" \
        GOWAVE_JOURNAL_FILE="$JOURNAL_FILE" \
        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.cascade_cli "$@"
        return $?
    fi

    require_root "gowave-auto.sh cascade $subcmd" || return 1
    acquire_lock
    require_no_incomplete_journal "$JOURNAL_FILE" || return 1
    require_panel_access || return 1
    GOWAVE_STATE_FILE="$STATE_FILE" \
    GOWAVE_CREDENTIALS_FILE="$CREDENTIALS_FILE" \
    GOWAVE_RECOVERY_DIR="$RECOVERY_DIR" \
    GOWAVE_JOURNAL_FILE="$JOURNAL_FILE" \
    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.cascade_cli "$@"
}

cascade_menu_targets_json() {
    GOWAVE_STATE_FILE="$STATE_FILE" \
    GOWAVE_CREDENTIALS_FILE="$CREDENTIALS_FILE" \
    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" \
        python3 -m modules.cascade_cli menu-targets
}

cascade_menu_print_nodes() {
    [[ -r "$STATE_FILE" ]] || return 0
    local rows="" idx=1 name address
    rows=$(python3 - "$STATE_FILE" <<'PY'
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        state = json.load(handle)
except (OSError, ValueError):
    raise SystemExit(0)
for node in state.get("nodes") or []:
    if not isinstance(node, dict):
        continue
    name = str(node.get("name") or node.get("uuid") or "").strip()
    address = str(node.get("address") or node.get("nodeDomain") or "").strip()
    if name:
        print(f"{name}\t{address}")
PY
) || return 0
    [[ -n "$rows" ]] || return 0
    printf '%s\n' "$(t menu.cascade.nodes_header)"
    while IFS=$'\t' read -r name address; do
        [[ -n "$name" ]] || continue
        if [[ -n "$address" ]]; then
            printf '  %d) %s (%s)\n' "$idx" "$name" "$address"
        else
            printf '  %d) %s\n' "$idx" "$name"
        fi
        ((idx++))
    done <<< "$rows"
}

cascade_menu_access() {
    local entry="$1" exit_node="$2" previous
    previous=$(PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$STATE_FILE" "$entry" <<'PY'
import sys
from modules.api_client import get_cascades_map
from modules.cascade_cli import CascadeCliRuntimeError, load_state_strict, resolve_node_in_state

try:
    state = load_state_strict(sys.argv[1])
    entry = resolve_node_in_state(state, sys.argv[2])
except CascadeCliRuntimeError as exc:
    sys.exit(str(exc))
links = [link for link in get_cascades_map(state).values() if link['entry_node']['uuid'] == entry['uuid']]
if links:
    print(links[0].get('access_mode', 'protected'))
    print(', '.join(link['exit_node']['name'] for link in links))
PY
    ) || return 1
    local mode="" destinations="$exit_node"
    if [[ -n "$previous" ]]; then
        mode="${previous%%$'\n'*}"
        destinations="${previous#*$'\n'}, $exit_node"
    fi
    cascade_prompt_access "$entry" "$destinations" "$mode"
}

menu_cascade_action() {
    printf '%s\n' "$(t cascade.reapply_reminder)" "$(t cascade.shared_reminder)"
    local c_action="" c_entry="" c_exit="" c_id="" c_comp=""
    read -r -p "$(t menu.prompt.cascade_action)" c_action
    case "$c_action" in
        status)
            cmd_cascade status
            return $?
            ;;
        add)
            cascade_menu_print_nodes
            read -r -p "$(t menu.prompt.cascade_entry)" c_entry
            read -r -p "$(t menu.prompt.cascade_exit)" c_exit
            read -r -p "$(t menu.prompt.cascade_id)" c_id
            local -a cas_args=(add --entry "$c_entry" --exit "$c_exit")
            if [[ -n "$c_id" ]]; then
                cas_args+=(--id "$c_id")
            fi
            if ! cascade_prompt_connection_set "$c_entry" "$c_exit"; then
                printf '%s\n' "$(t menu.cascade.cancelled)"
                return 1
            fi
            c_comp="$CASCADE_PROMPT_COMPOSITION"
            cas_args+=(--composition "$c_comp")
            if [[ "$c_comp" == "custom" ]]; then
                if [[ "$CASCADE_PROMPT_DIRECT_ENTRY" == "yes" ]]; then
                    cas_args+=(--direct-entry)
                else
                    cas_args+=(--no-direct-entry)
                fi
                if [[ "$CASCADE_PROMPT_DIRECT_EXIT" == "yes" ]]; then
                    cas_args+=(--direct-exit)
                else
                    cas_args+=(--no-direct-exit)
                fi
            fi
            if ! cascade_menu_access "$c_entry" "$c_exit"; then
                printf '%s\n' "$(t menu.cascade.cancelled)"
                return 1
            fi
            if [[ "$CASCADE_PROMPT_ACCESS" == shared ]]; then
                cas_args+=(--shared-access)
            fi
            local targets_json="" default_user_id="" default_user_error=""
            if ! targets_json=$(cascade_menu_targets_json); then
                printf '%s\n' "$(t menu.cascade.targets_unavailable)" >&2
                return 1
            fi
            # Frame identifiers separately from display text; a Panel label is never a selector.
            local -a target_fields=() squad_uuids=() squad_names=()
            mapfile -d '' -t target_fields < <(python3 -c 'import json, sys

def label(text):
    return "".join(ch if ch.isprintable() and ch != "\\" else
                   ch.encode("unicode_escape").decode("ascii") for ch in text)

data = json.load(sys.stdin)
fields = [str(data.get("defaultUserId") or ""), label(data.get("defaultUserError") or "")]
for squad in data["squads"]:
    fields.extend((squad["uuid"], label(squad["name"])))
if any("\0" in field for field in fields):
    sys.exit(1)
sys.stdout.buffer.write(("\0".join(fields) + "\0").encode())' <<< "$targets_json")
            if (( ${#target_fields[@]} < 2 || ${#target_fields[@]} % 2 != 0 )); then
                printf '%s\n' "$(t menu.cascade.targets_unavailable)" >&2
                return 1
            fi
            default_user_id=${target_fields[0]}
            default_user_error=${target_fields[1]}
            local recipient_label=""
            if [[ -z "$default_user_id" ]]; then
                printf '%s\n' "$(tf menu.cascade.recipient_default_unavailable "${default_user_error:-unknown error}")" >&2
                return 1
            fi
            if wizard_read_yes_no "$(t menu.cascade.recipient_default_prompt)" yes; then
                cas_args+=(--default-user-id "$default_user_id")
                recipient_label=$(tf menu.cascade.recipient_default_label "$default_user_id")
            else
                local field
                for ((field=2; field<${#target_fields[@]}; field+=2)); do
                    squad_uuids+=("${target_fields[field]}")
                    squad_names+=("${target_fields[field+1]}")
                done
                if (( ${#squad_uuids[@]} == 0 )); then
                    printf '%s\n' "$(t menu.cascade.recipient_no_squads)"
                    return 0
                fi
                printf '%s\n' "$(t menu.cascade.recipient_squads_header)"
                local idx=1 s_name
                for s_name in "${squad_names[@]}"; do
                    printf '  %d) %s\n' "$idx" "$s_name"
                    ((idx++))
                done
                local sq_choice=""
                while true; do
                    if ! sq_choice=$(_wizard_prompt_read "$(tf menu.cascade.recipient_squad_prompt "${#squad_uuids[@]}")"); then
                        printf '%s\n' "$(t menu.cascade.cancelled)"
                        return 0
                    fi
                    if [[ -z "$sq_choice" || "$sq_choice" == "0" ]]; then
                        printf '%s\n' "$(t menu.cascade.cancelled)"
                        return 0
                    fi
                    for idx in "${!squad_uuids[@]}"; do
                        if [[ "$sq_choice" == "$((idx + 1))" ]]; then
                            cas_args+=(--squad "${squad_uuids[idx]}")
                            recipient_label=$(tf menu.cascade.recipient_squad_label "${squad_names[idx]}")
                            break 2
                        fi
                    done
                    printf '%s\n' "$(t wizard.cascade.invalid_choice)" >&2
                done
            fi
            printf '%s\n' "$(tf menu.cascade.summary_applying "$c_entry" "$c_exit" "$c_comp" "$recipient_label")"
            local add_rc=0
            cmd_cascade "${cas_args[@]}" || add_rc=$?
            if (( add_rc == 0 )); then
                if [[ "$CASCADE_PROMPT_ACCESS" == shared ]]; then
                    printf '%s\n' "$(t cascade.shared_reminder)"
                else
                    printf '%s\n' "$(t cascade.reapply_reminder)"
                fi
            fi
            return "$add_rc"
            ;;
        remove)
            read -r -p "$(t menu.prompt.cascade_id)" c_id
            cmd_cascade remove "$c_id"
            return $?
            ;;
        reapply)
            read -r -p "$(t menu.prompt.cascade_id)" c_id
            if [[ -n "$c_id" ]]; then
                cmd_cascade reapply "$c_id"
            else
                cmd_cascade reapply
            fi
            return $?
            ;;
        *)
            echo "Invalid cascade action: $c_action" >&2
            return 2
            ;;
    esac
}

menu_routing_action() {
    local r_action="" r_node="" r_preset="" r_rules="" r_rel=""
    read -r -p "$(t menu.prompt.routing_action)" r_action
    read -r -p "$(t menu.prompt.routing_node)" r_node
    if [[ -z "$r_node" ]]; then
        echo "Error: node selector is required." >&2
        return 2
    fi

    local resolved_is_local="1" resolved_addr="" current_preset="off"
    if [[ -r "$STATE_FILE" ]]; then
        local resolved_json=""
        if resolved_json=$(PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.server_routing_cli resolve-node "$STATE_FILE" "$r_node" 2>/dev/null); then
            read -r resolved_is_local resolved_addr current_preset < <(
                python3 - "$resolved_json" "$STATE_FILE" <<'PY'
import json
import sys

node = json.loads(sys.argv[1])
is_local = "1" if node.get("isLocal") else "0"
addr = str(node.get("address") or "")
preset = "off"
try:
    st = json.load(open(sys.argv[2], encoding="utf-8"))
    sr = st.get("serverRouting") or {}
    entry = sr.get(node.get("uuid") or "") or {}
    if entry.get("preset") in ("off", "RU", "CN", "IR"):
        preset = entry["preset"]
except (OSError, ValueError):
    pass
print(f"{is_local}\t{addr}\t{preset}")
PY
            ) || true
        fi
    fi

    local -a cmd_args=()
    case "$r_action" in
        status)
            cmd_routing status "$r_node"
            return $?
            ;;
        set)
            cmd_routing status "$r_node" || true
            r_preset=$(wizard_read_server_routing_preset "$r_node" "$current_preset") || return 1
            read -r -p "$(t menu.prompt.routing_rules_file)" r_rules
            wizard_server_routing_summary "$r_preset" "$r_node"
            if ! wizard_read_yes_no "$(t menu.routing.confirm)" no; then
                printf '%s\n' "$(t menu.routing.cancelled)"
                return 0
            fi
            cmd_args=(set "$r_node" --preset "$r_preset")
            if [[ -n "$r_rules" ]]; then
                cmd_args+=(--rules-file "$r_rules")
            fi
            ;;
        disable)
            cmd_routing status "$r_node" || true
            wizard_server_routing_summary "off" "$r_node"
            if ! wizard_read_yes_no "$(t menu.routing.confirm)" no; then
                printf '%s\n' "$(t menu.routing.cancelled)"
                return 0
            fi
            cmd_args=(disable "$r_node")
            ;;
        *)
            echo "Invalid routing action: $r_action" >&2
            return 2
            ;;
    esac

    if [[ "$resolved_is_local" == "0" && -n "$resolved_addr" ]]; then
        if wizard_read_yes_no "$(t menu.routing.ssh_mode_prompt)" yes; then
            local r_port=""
            read -r -p "$(t menu.routing.ssh_port_prompt)" r_port
            r_port="${r_port:-22}"
            _menu_routing_run_with_ssh_bootstrap "$resolved_addr" "$r_port" "${cmd_args[@]}"
            return $?
        fi
        local r_user="" r_port="" r_key=""
        read -r -p "$(t menu.routing.ssh_user_prompt)" r_user
        read -r -p "$(t menu.routing.ssh_port_prompt)" r_port
        read -r -p "$(t menu.routing.ssh_key_prompt)" r_key
        r_user="${r_user:-root}"
        r_port="${r_port:-22}"
        cmd_args+=(--yes --ssh-user "$r_user" --ssh-port "$r_port")
        if [[ -n "$r_key" ]]; then
            cmd_args+=(--ssh-key "$r_key")
        fi
        cmd_routing "${cmd_args[@]}"
        return $?
    fi

    cmd_routing "${cmd_args[@]}" --yes
}

print_install_dns_summary() {
    local state_file="${1:-$STATE_FILE}"
    [[ -f "$state_file" ]] || return 0
    local out=""
    out=$(PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B - "$state_file" <<'PY'
import json, sys
from modules.server_dns_cli import build_dns_status_report, format_dns_status_text
try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        st = json.load(handle)
    report = build_dns_status_report(st)
    if report.get("nodes"):
        print("\nUser-traffic Node DNS summary (independent of OS DoT):")
        print(format_dns_status_text(report))
except Exception:
    pass
PY
    ) || true
    if [[ -n "$out" ]]; then
        printf '%s\n' "$out"
    fi
}

apply_initial_node_server_dns() {
    local node_uuid="${1:-}"
    local explicit_country="${2:-}"
    local is_local="${3:-1}"
    local host_ip="${4:-}"
    local ssh_port="${5:-22}"
    local ssh_user="${6:-root}"
    local known_hosts="${7:-/root/.ssh/known_hosts}"
    local ssh_key="${8:-}"

    [[ -n "$node_uuid" && -f "$STATE_FILE" ]] || return 0
    local workdir
    workdir=$(mktemp -d "/tmp/gowave-init-dns-XXXXXX") || return 0
    track_temp_dir "$workdir"
    chmod 0700 "$workdir"

    if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m modules.server_dns_cli \
        plan-auto-install "$STATE_FILE" "$node_uuid" "$explicit_country" "$workdir"; then
        echo "Warning: automatic node DNS planning failed; keeping system DNS resolution." >&2
        release_temp_dir "$workdir"
        return 0
    fi

    local action="" reason="" mode_desc="" region=""
    IFS=$'\x1f' read -r action reason mode_desc region < <(
        python3 -B - "$workdir/plan.json" <<'PY'
import json, sys
p = json.load(open(sys.argv[1], encoding="utf-8"))
e = p.get("entry") or {}
reason = str(e.get("reason", "")).replace(chr(9), " ").replace(chr(10), " ").replace(chr(31), " ")
print(
    "\x1f".join([
        str(p.get("action", "")),
        reason,
        str(e.get("profileKind", "")),
        str(e.get("region", "")),
    ])
)
PY
    )

    if [[ "$action" == "preserve" || "$action" == "preserve-unmanaged" ]]; then
        release_temp_dir "$workdir"
        return 0
    fi

    if [[ "$action" == "recorded-inactive" ]]; then
        echo "Node DNS ($node_uuid): automatic DoH profile is not active ($reason)."
        echo "  Keeping previous system DNS resolution. You can choose a DNS mode via 'gowave-auto.sh dns set' or menu item [d]."
        release_temp_dir "$workdir"
        return 0
    fi

    if [[ "$action" != "apply" ]]; then
        release_temp_dir "$workdir"
        return 0
    fi

    local check_preset="off"
    if [[ -n "$region" ]]; then
        check_preset="$region"
    fi

    local fail_reason=""
    local patched=0
    local node_dir="${GOWAVE_NODE_INSTALL_DIR:-/opt/gowave-node}"

    # 1. Verify compiled candidate with pinned rw-core run -test on target node
    if (( is_local == 1 )); then
        if ! verify_local_node_candidate_config "$workdir/candidate.json" "$check_preset" "$node_dir" 0; then
            fail_reason="core_test_failed: candidate DNS config failed rw-core run -test on local node"
        fi
    else
        if ! SSH_KNOWN_HOSTS="$known_hosts" GOWAVE_SSH_KEY="$ssh_key" \
            "$SCRIPT_DIR/gowave-node-auto.sh" remote_verify_candidate \
            "$host_ip" "$ssh_port" "$ssh_user" "$check_preset" 0 < "$workdir/candidate.json"; then
            fail_reason="core_test_failed: candidate DNS config failed rw-core run -test on remote node"
        fi
    fi

    # 2. Live DoH group reachability probe from the target node before patching
    if [[ -z "$fail_reason" ]]; then
        local probe_out=""
        if (( is_local == 1 )); then
            probe_out=$(PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m modules.server_routing_runtime \
                probe-doh --timeout 5 < "$workdir/probe_payload.json") || probe_out=""
        else
            probe_out=$(SSH_KNOWN_HOSTS="$known_hosts" GOWAVE_SSH_KEY="$ssh_key" \
                "$SCRIPT_DIR/gowave-node-auto.sh" remote_probe_doh \
                "$host_ip" "$ssh_port" "$ssh_user" 5 < "$workdir/probe_payload.json") || probe_out=""
        fi
        [[ -n "$probe_out" ]] || probe_out='{}'
        if ! python3 -B -c 'import json, sys; d = json.loads(sys.argv[1]); sys.exit(0 if d.get("ok") else 1)' "$probe_out" 2>/dev/null; then
            fail_reason="probe_failed: required DoH group probe failed from target node"
        fi
    fi

    # 3. Patch profile via Panel API and confirm live runtime readback on target node
    local previous_core=""
    if [[ -z "$fail_reason" ]]; then
        if (( is_local == 1 )); then
            previous_core=$(read_local_core_identity) || previous_core=""
        else
            previous_core=$(SSH_KNOWN_HOSTS="$known_hosts" GOWAVE_SSH_KEY="$ssh_key" \
                "$SCRIPT_DIR/gowave-node-auto.sh" remote_core_identity \
                "$host_ip" "$ssh_port" "$ssh_user" 2>/dev/null) || previous_core=""
        fi
        if PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m modules.server_dns_cli \
            patch-profile "$workdir/meta.json" "$workdir/candidate.json" "$STATE_FILE"; then
            patched=1
        else
            fail_reason="panel_patch_failed: Panel API rejected compiled DNS profile"
        fi
    fi

    if [[ -z "$fail_reason" ]]; then
        if (( is_local == 1 )); then
            if ! verify_local_node_runtime_readback "$workdir/candidate.json" 120 "/run/gowave-node" "$previous_core"; then
                fail_reason="readback_failed: local node did not apply compiled DNS profile"
            fi
        else
            if ! GOWAVE_REMOTE_PREVIOUS_CORE="$previous_core" \
                SSH_KNOWN_HOSTS="$known_hosts" GOWAVE_SSH_KEY="$ssh_key" \
                "$SCRIPT_DIR/gowave-node-auto.sh" remote_readback_config \
                "$host_ip" "$ssh_port" "$ssh_user" 120 < "$workdir/candidate.json"; then
                fail_reason="readback_failed: remote node did not apply compiled DNS profile"
            fi
        fi
    fi

    if [[ -z "$fail_reason" ]]; then
        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m modules.server_dns_cli \
            record-install-result "$STATE_FILE" "$node_uuid" "active" "$workdir/next_entry.json" || true
        echo "Node DNS ($node_uuid): activated automatic DoH profile ($mode_desc${region:+, region=$region})."
    else
        local rollback_profile_arg=""
        if (( patched == 1 )); then
            rollback_profile_arg="$workdir/before-profile.json"
        fi
        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m modules.server_dns_cli \
            record-install-result "$STATE_FILE" "$node_uuid" "rejected" "$workdir/next_entry.json" "$fail_reason" "$rollback_profile_arg" || true
        if (( patched == 1 )); then
            python3 -B - "$workdir/before-profile.json" > "$workdir/before-config.json" <<'PY'
import json, sys
d = json.load(open(sys.argv[1], encoding="utf-8"))
cfg = json.loads(d["config"]) if isinstance(d["config"], str) else d["config"]
print(json.dumps(cfg))
PY
            if (( is_local == 1 )); then
                verify_local_node_runtime_readback "$workdir/before-config.json" 60 "/run/gowave-node" || true
            else
                SSH_KNOWN_HOSTS="$known_hosts" GOWAVE_SSH_KEY="$ssh_key" \
                    "$SCRIPT_DIR/gowave-node-auto.sh" remote_readback_config \
                    "$host_ip" "$ssh_port" "$ssh_user" 60 1 < "$workdir/before-config.json" || true
            fi
        fi
        echo "Node DNS ($node_uuid): automatic DoH activation rejected ($fail_reason)."
        echo "  Continuing installation with previous system DNS resolution. You can choose a DNS mode via 'gowave-auto.sh dns set' or menu item [d]."
    fi

    release_temp_dir "$workdir"
    return 0
}

cmd_dns() {
    local parsed_json="" parse_rc=0
    parsed_json=$(PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m modules.server_dns_cli parse-args "$@") || parse_rc=$?
    if (( parse_rc != 0 )); then
        return "$parse_rc"
    fi

    local subcmd="" selector="" as_json="0" dns_mode="" ssh_port="22" ssh_user="root" ssh_key="" known_hosts="/root/.ssh/known_hosts"
    IFS=$'\x1f' read -r subcmd selector as_json dns_mode ssh_port ssh_user ssh_key known_hosts < <(
        python3 -B - "$parsed_json" <<'PY'
import json, sys
d = json.loads(sys.argv[1])
print("\x1f".join([
    str(d.get("subcommand", "")),
    str(d.get("node", "")),
    "1" if d.get("json") else "0",
    str(d.get("mode", "")),
    str(d.get("sshPort", "22")),
    str(d.get("sshUser", "root")),
    str(d.get("sshKey", "")),
    str(d.get("knownHosts", "/root/.ssh/known_hosts")),
]))
PY
    )

    if [[ "$subcmd" == "status" ]]; then
        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m modules.server_dns_cli \
            status "$STATE_FILE" "$selector" "$as_json"
        return $?
    fi

    if [[ "$subcmd" == "check" ]]; then
        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m modules.server_dns_cli \
            check "$STATE_FILE" "$selector" "$as_json" "$SCRIPT_DIR/gowave-node-auto.sh" \
            "$ssh_port" "$ssh_user" "$known_hosts" "${ssh_key:-${GOWAVE_SSH_KEY:-}}"
        return $?
    fi

    # Mutating `dns set` under global lock and recovery journal
    require_root "gowave-auto.sh dns set" || return 1
    acquire_lock
    require_no_incomplete_journal "$JOURNAL_FILE" || return 1
    require_panel_access dns || return 1

    local workdir
    workdir=$(mktemp -d "/tmp/gowave-dns-set-XXXXXX") || return 1
    track_temp_dir "$workdir"
    chmod 0700 "$workdir"

    printf '%s' "$parsed_json" > "$workdir/parsed.json"
    chmod 0600 "$workdir/parsed.json"

    local prep_rc=0
    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m modules.server_dns_cli \
        prepare "$STATE_FILE" "$JOURNAL_FILE" "$(dirname "$JOURNAL_FILE")" "$workdir" "$workdir/parsed.json" || prep_rc=$?
    if (( prep_rc != 0 )); then
        release_temp_dir "$workdir"
        return "$prep_rc"
    fi

    local is_local="1" host_ip="" node_name="" region="" profile_kind=""
    IFS=$'\x1f' read -r is_local host_ip node_name region profile_kind < <(
        python3 -B - "$workdir/meta.json" <<'PY'
import json, sys
m = json.load(open(sys.argv[1], encoding="utf-8"))
print("\x1f".join([
    "1" if m.get("isLocal") else "0",
    str(m.get("address", "")),
    str(m.get("nodeName", "")),
    str(m.get("region", "")),
    str(m.get("profileKind", "")),
]))
PY
    )

    local eff_ssh_key="${ssh_key:-${GOWAVE_SSH_KEY:-}}"
    local eff_known_hosts="${known_hosts:-${SSH_KNOWN_HOSTS:-/root/.ssh/known_hosts}}"
    local node_dir="${GOWAVE_NODE_INSTALL_DIR:-/opt/gowave-node}"
    local check_preset="off"
    if [[ -n "$region" ]]; then
        check_preset="$region"
    fi

    # 1. Verify candidate profile with pinned rw-core run -test on target node before touching Panel
    local verify_ok=1
    if [[ "$is_local" == "1" ]]; then
        if ! verify_local_node_candidate_config "$workdir/candidate.json" "$check_preset" "$node_dir" 0; then
            verify_ok=0
        fi
    else
        if ! SSH_KNOWN_HOSTS="$eff_known_hosts" GOWAVE_SSH_KEY="$eff_ssh_key" \
            "$SCRIPT_DIR/gowave-node-auto.sh" remote_verify_candidate \
            "$host_ip" "$ssh_port" "$ssh_user" "$check_preset" 0 < "$workdir/candidate.json"; then
            verify_ok=0
        fi
    fi

    if (( verify_ok == 0 )); then
        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m modules.server_dns_cli \
            abort-prepared "$JOURNAL_FILE" || true
        release_temp_dir "$workdir"
        echo "Error: candidate DNS profile failed rw-core validation on node '$node_name'; nothing was changed." >&2
        return 1
    fi

    # 2. Apply to Panel API
    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m modules.server_dns_cli \
        set-journal-state "$JOURNAL_FILE" "SERVER_DNS_APPLYING" || true

    local previous_core=""
    if [[ "$is_local" == "1" ]]; then
        previous_core=$(read_local_core_identity) || previous_core=""
    else
        previous_core=$(SSH_KNOWN_HOSTS="$eff_known_hosts" GOWAVE_SSH_KEY="$eff_ssh_key" \
            "$SCRIPT_DIR/gowave-node-auto.sh" remote_core_identity \
            "$host_ip" "$ssh_port" "$ssh_user" 2>/dev/null) || previous_core=""
    fi

    local apply_ok=1
    if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m modules.server_dns_cli \
        patch-profile "$workdir/meta.json" "$workdir/candidate.json" "$STATE_FILE"; then
        apply_ok=0
    fi

    # 3. Verify live node config readback AND live DoH group resolution
    if (( apply_ok == 1 )); then
        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m modules.server_dns_cli \
            set-journal-state "$JOURNAL_FILE" "SERVER_DNS_VERIFYING" || true

        local rb_timeout="${GOWAVE_DNS_READBACK_TIMEOUT:-120}"
        if [[ "$is_local" == "1" ]]; then
            if ! verify_local_node_runtime_readback "$workdir/candidate.json" "$rb_timeout" "/run/gowave-node" "$previous_core"; then
                apply_ok=0
            fi
        else
            if ! GOWAVE_REMOTE_PREVIOUS_CORE="$previous_core" \
                SSH_KNOWN_HOSTS="$eff_known_hosts" GOWAVE_SSH_KEY="$eff_ssh_key" \
                "$SCRIPT_DIR/gowave-node-auto.sh" remote_readback_config \
                "$host_ip" "$ssh_port" "$ssh_user" "$rb_timeout" < "$workdir/candidate.json"; then
                apply_ok=0
            fi
        fi
    fi

    if (( apply_ok == 1 )) && [[ "$profile_kind" != "system" ]]; then
        local probe_out=""
        if [[ "$is_local" == "1" ]]; then
            probe_out=$(PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m modules.server_routing_runtime \
                probe-doh --timeout 5 < "$workdir/probe_payload.json") || probe_out=""
        else
            probe_out=$(SSH_KNOWN_HOSTS="$eff_known_hosts" GOWAVE_SSH_KEY="$eff_ssh_key" \
                "$SCRIPT_DIR/gowave-node-auto.sh" remote_probe_doh \
                "$host_ip" "$ssh_port" "$ssh_user" 5 < "$workdir/probe_payload.json") || probe_out=""
        fi
        [[ -n "$probe_out" ]] || probe_out='{}'
        if ! python3 -B -c 'import json, sys; d = json.loads(sys.argv[1]); sys.exit(0 if d.get("ok") else 1)' "$probe_out" 2>/dev/null; then
            echo "Error: live DoH group probe failed on node '$node_name': ${probe_out:-no output}" >&2
            apply_ok=0
        fi
    fi

    if (( apply_ok == 0 )); then
        echo "Node DNS activation failed on '$node_name'; restoring previous profile and verifying live state..." >&2
        local rb_rc=0
        if [[ "$is_local" == "1" ]]; then
            PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m modules.server_dns_cli \
                rollback "$JOURNAL_FILE" "$STATE_FILE" || rb_rc=$?
        else
            PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m modules.server_dns_cli \
                rollback "$JOURNAL_FILE" "$STATE_FILE" "$SCRIPT_DIR/gowave-node-auto.sh" \
                "$host_ip" "$ssh_port" "$ssh_user" "$eff_known_hosts" "$eff_ssh_key" || rb_rc=$?
        fi
        release_temp_dir "$workdir"
        if (( rb_rc == 0 )); then
            echo "Previous DNS profile and groups were restored and verified live on node '$node_name'." >&2
        else
            echo "CRITICAL: rollback of node DNS on '$node_name' is INCOMPLETE; inspect recovery journal before further changes." >&2
        fi
        return 1
    fi

    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m modules.server_dns_cli \
        commit "$STATE_FILE" "$JOURNAL_FILE" "$workdir/meta.json" "$workdir/next_entry.json"
    local commit_rc=$?
    release_temp_dir "$workdir"
    if (( commit_rc != 0 )); then
        return "$commit_rc"
    fi
    echo "Node DNS updated on '$node_name' (mode=$dns_mode, profile=$profile_kind${region:+, region=$region})."
    if [[ "$dns_mode" == "system" ]]; then
        echo "Warning: system mode uses OS DNS without Xray DoH group separation (OS DoT settings were not changed)."
    fi
    return 0
}

_menu_dns_run_with_ssh_bootstrap() {
    local host="$1" port="$2"
    shift 2
    local -a dns_args=("$@")
    local scanned="" expected="" password_file="" rc=0
    local cleanup_temp=""

    cleanup_temp() {
        ssh_bootstrap_stop_agent
        if [[ -n "${GOWAVE_SSH_TEMP_ROOT:-}" ]] && declare -F release_temp_dir >/dev/null 2>&1; then
            release_temp_dir "$GOWAVE_SSH_TEMP_ROOT"
            GOWAVE_SSH_TEMP_ROOT=""
            GOWAVE_SSH_KEY=""
            GOWAVE_SSH_KNOWN_HOSTS=""
            GOWAVE_SSH_MARKER=""
            GOWAVE_SSH_TIMER_ID=""
        fi
    }

    ssh_bootstrap_prepare_key || {
        printf '%s\n' "$(tf wizard.ssh.failed "$host")" >&2
        return 1
    }
    if ! scanned=$(ssh_bootstrap_scan "$host" "$port"); then
        printf '%s\n' "$(tf wizard.ssh.scan_failed "$host")" >&2
        cleanup_temp
        return 1
    fi
    expected=$(printf '%s\n' "$scanned" | ssh_bootstrap_fingerprint)
    if [[ -z "$expected" ]]; then
        printf '%s\n' "$(tf wizard.ssh.scan_failed "$host")" >&2
        cleanup_temp
        return 1
    fi
    if ! ssh_bootstrap_confirm_fingerprint "$host" "$expected"; then
        cleanup_temp
        return 1
    fi
    ssh_bootstrap_pin_host_key "$scanned" "$host" "$port"
    if ! password_file=$(ssh_bootstrap_prepare_password "$host"); then
        cleanup_temp
        return 1
    fi
    if ! ssh_bootstrap_authorise "$host" "$port" "$password_file"; then
        cleanup_temp
        return 1
    fi
    if ! ssh_bootstrap_start_agent; then
        ssh_bootstrap_revoke "$host" "$port" "$password_file" || true
        cleanup_temp
        return 1
    fi

    SSH_KNOWN_HOSTS="$GOWAVE_SSH_KNOWN_HOSTS" \
        cmd_dns "${dns_args[@]}" --ssh-user root --ssh-port "$port" --ssh-key "$GOWAVE_SSH_KEY" --known-hosts "$GOWAVE_SSH_KNOWN_HOSTS" || rc=$?

    if ! ssh_bootstrap_revoke "$host" "$port" "$password_file"; then
        rc=1
    fi
    cleanup_temp
    return "$rc"
}

menu_dns_action() {
    cmd_dns status || true
    echo ""
    local d_node="" d_action=""
    read -r -p "$(t menu.dns.node_prompt)" d_node
    if [[ -z "$d_node" ]]; then
        echo "Error: node selector is required." >&2
        return 2
    fi

    local resolved_is_local="1" resolved_addr=""
    IFS=$'\t' read -r resolved_is_local resolved_addr < <(
        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B - "$STATE_FILE" "$d_node" <<'PY' || true
import json, sys
from modules.server_routing_cli import resolve_node_in_state
try:
    st = json.load(open(sys.argv[1], encoding="utf-8"))
    n = resolve_node_in_state(st, sys.argv[2])
    print(f"{'1' if n.get('isLocal') else '0'}\t{n.get('address', '')}")
except Exception:
    pass
PY
    )

    read -r -p "$(t menu.dns.action_prompt)" d_action
    local -a cmd_args=()
    case "${d_action,,}" in
        1|check)
            cmd_args=(check "$d_node")
            ;;
        2|auto)
            if ! wizard_read_yes_no "$(t menu.dns.confirm)" no; then
                printf '%s\n' "$(t menu.dns.cancelled)"
                return 0
            fi
            cmd_args=(set "$d_node" auto --yes)
            ;;
        3|regional)
            local d_reg=""
            read -r -p "$(t menu.dns.region_prompt)" d_reg
            if ! wizard_read_yes_no "$(t menu.dns.confirm)" no; then
                printf '%s\n' "$(t menu.dns.cancelled)"
                return 0
            fi
            cmd_args=(set "$d_node" regional "$d_reg" --yes)
            ;;
        4|international)
            if ! wizard_read_yes_no "$(t menu.dns.confirm)" no; then
                printf '%s\n' "$(t menu.dns.cancelled)"
                return 0
            fi
            cmd_args=(set "$d_node" international --yes)
            ;;
        5|custom)
            local d_general="" d_local="" d_reg=""
            read -r -p "$(t menu.dns.custom_general_prompt)" d_general
            if wizard_read_yes_no "$(t menu.dns.custom_split_prompt)" no; then
                read -r -p "$(t menu.dns.region_prompt)" d_reg
                read -r -p "$(t menu.dns.custom_local_prompt)" d_local
            fi
            if ! wizard_read_yes_no "$(t menu.dns.confirm)" no; then
                printf '%s\n' "$(t menu.dns.cancelled)"
                return 0
            fi
            cmd_args=(set "$d_node" custom --servers "$d_general" --yes)
            if [[ -n "$d_reg" ]]; then
                cmd_args+=(--region "$d_reg" --local-servers "$d_local")
            fi
            ;;
        6|system)
            printf '%s\n' "$(t menu.dns.system_warn)"
            if ! wizard_read_yes_no "$(t menu.dns.confirm)" no; then
                printf '%s\n' "$(t menu.dns.cancelled)"
                return 0
            fi
            cmd_args=(set "$d_node" system --yes)
            ;;
        *)
            echo "Invalid DNS action: $d_action" >&2
            return 2
            ;;
    esac

    if [[ "$resolved_is_local" == "0" && -n "$resolved_addr" ]]; then
        if wizard_read_yes_no "$(t menu.routing.ssh_mode_prompt)" yes; then
            local d_port=""
            read -r -p "$(t menu.routing.ssh_port_prompt)" d_port
            d_port="${d_port:-22}"
            _menu_dns_run_with_ssh_bootstrap "$resolved_addr" "$d_port" "${cmd_args[@]}"
            return $?
        fi
        local d_user="" d_port="" d_key=""
        read -r -p "$(t menu.routing.ssh_user_prompt)" d_user
        read -r -p "$(t menu.routing.ssh_port_prompt)" d_port
        read -r -p "$(t menu.routing.ssh_key_prompt)" d_key
        d_user="${d_user:-root}"
        d_port="${d_port:-22}"
        cmd_args+=(--ssh-user "$d_user" --ssh-port "$d_port")
        if [[ -n "$d_key" ]]; then
            cmd_args+=(--ssh-key "$d_key")
        fi
        cmd_dns "${cmd_args[@]}"
        return $?
    fi

    cmd_dns "${cmd_args[@]}"
}

cmd_domain_change() {
    require_root "gowave-auto.sh domain-change" || return 1
    acquire_lock
    require_no_incomplete_journal "$JOURNAL_FILE" || return 1
    if ! require_panel_access; then
        echo "Error: Panel access check failed before the rename; nothing was changed." >&2
        return 1
    fi
    local install_mode
    if ! install_mode=$(installation_mode_from_state); then
        # A state this release cannot read is a refusal, not a default: the mode
        # picks which stream config is written, and a guessed one rewrote the
        # reality fallback at 127.0.0.1:8443 on a host that never ran that way.
        echo "Error: the installation mode cannot be read from ${STATE_FILE:-/var/lib/gowave-auto-nginx/state.json}," >&2
        echo "       so the stream configuration was not touched. Repair or restore state.json first." >&2
        return 1
    fi
    local new_panel_domain="${1:-}"
    local new_reality_domain="${2:-}"
    if [[ -z "$new_panel_domain" || -z "$new_reality_domain" ]]; then
        echo "Usage: gowave-auto.sh domain-change <panel-domain> <reality-domain>" >&2
        return 2
    fi

    # The identity this rename replaces is read from the document every other
    # command reads. Without it there is nothing to rewrite and nothing to
    # restore, so the command refuses instead of issuing certificates for a
    # deployment whose persisted identity it cannot name.
    local previous_panel_domain previous_reality_domain
    read -r previous_panel_domain previous_reality_domain < <(
        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$STATE_FILE" <<'PY'
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        state = json.load(handle)
except (OSError, ValueError):
    raise SystemExit(0)
if isinstance(state, dict):
    print(f"{state.get('panelDomain') or ''}\t{state.get('realityDomain') or ''}")
PY
    )
    if [[ -z "$previous_panel_domain" || -z "$previous_reality_domain" ]]; then
        echo "Error: $STATE_FILE records no panel/REALITY domain; refusing a rename" >&2
        echo "whose previous identity cannot be read or restored." >&2
        return 1
    fi

    if [[ "$new_panel_domain" == "$new_reality_domain" ]]; then
        echo "Error: panel and REALITY domains must be different." >&2
        return 2
    fi
    python3 - "$new_panel_domain" "$new_reality_domain" <<'PY'
import re, sys
for domain in sys.argv[1:]:
    if len(domain) > 253:
        raise SystemExit(f"Invalid domain name (too long): {domain}")
    labels = domain.rstrip(".").split(".")
    if len(labels) < 2 or any(
        not label or len(label) > 63 or
        not re.fullmatch(r"[A-Za-z0-9](?:[A-Za-z0-9-]*[A-Za-z0-9])?", label)
        for label in labels
    ):
        raise SystemExit(f"Invalid DNS hostname: {domain}")
PY

    echo "Changing domains to: $new_panel_domain / $new_reality_domain..."

    local srv_ip
    srv_ip=$(resolve_panel_ipv4) || return 1
    if [[ -z "$srv_ip" ]]; then
        # Both echo services failing used to leave this empty, and the guard below
        # then skipped the comparison: the run continued to ACME without ever
        # checking that the name points here.
        echo "Error: the public IPv4 address of this server could not be determined, so" >&2
        echo "       DNS for $new_panel_domain cannot be checked against it. Nothing was changed." >&2
        return 1
    fi
    if command -v getent >/dev/null 2>&1; then
        local resolved_ip
        resolved_ip=$(getent ahostsv4 "$new_panel_domain" 2>/dev/null | awk 'NR==1 {print $1}' || true)
        if [[ -n "$resolved_ip" && "$resolved_ip" != "$srv_ip" ]]; then
            echo "Error: DNS resolution for $new_panel_domain ($resolved_ip) does not match server IP ($srv_ip)." >&2
            return 1
        fi
    fi

    validate_acme_server "${GOWAVE_ACME_SERVER:-}" || return 1
    local effective_acme_server="${GOWAVE_ACME_SERVER:-https://acme-v02.api.letsencrypt.org/directory}"
    check_acme_lineage "$new_panel_domain" "$effective_acme_server" || return 1
    check_acme_lineage "$new_reality_domain" "$effective_acme_server" || return 1

    # A domain change repoints the Panel and REALITY names. The cover domain is
    # not re-derived: it stays the name recorded at install time (or the one this
    # invocation selects), because it may be the only owned name the deployment
    # has and a rename must not quietly drop the certificate that proves it.
    local cover_domain="" cover_names="" recorded_names="" recorded_cover="" alias_choice="no"
    if [[ -z "${GOWAVE_COVER_DOMAIN:-}" ]]; then
        recorded_names=$(recorded_domain_names "$STATE_FILE")
        if [[ -n "$recorded_names" ]]; then
            IFS=$'\t' read -r _ _ _ recorded_cover alias_choice <<< "$recorded_names"
            if [[ -n "$recorded_cover" ]]; then
                GOWAVE_COVER_DOMAIN="$recorded_cover"
                GOWAVE_COVER_WWW="$alias_choice"
            fi
        fi
    fi
    local srv_ipv6
    srv_ipv6=$(resolve_panel_ipv6) || return 1
    cover_domain=$(cover_domain_for "$new_panel_domain" "$srv_ip" "$srv_ipv6") || return 1
    if [[ -n "$cover_domain" ]]; then
        cover_names=$(cover_site_names "$cover_domain") || return 1
    fi

    local snap_dir
    snap_dir=$(prepare_update_snapshot "domain-change")
    rollback_domain_change() {
        local reason="$1"
        echo "Domain change failed: $reason. Restoring previous files, NGINX and certificates..." >&2
        local restored=0
        if execute_file_rollback "$snap_dir"; then
            restored=1
        else
            echo "CRITICAL: the file rollback did not complete; journal remains recoverable." >&2
        fi
        # state.json and the identity record are files, but the Host records and
        # the compiled profile live in the Panel. The file rollback has already
        # restarted it, so the payloads captured before the first write go back
        # through the API that is serving again — a rename that rewrote them and
        # could not put them back has not rolled back.
        if (( restored == 1 )) && [[ -f "$snap_dir/panel-records.json" ]] \
            && ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - \
                "$snap_dir/panel-records.json" "$STATE_FILE" <<'PY'
import sys

from modules.api_client import restore_domain_change_records

restored = restore_domain_change_records(sys.argv[1], sys.argv[2])
print(f"Restored {restored} Panel record(s) from the pre-change snapshot.")
PY
        then
            echo "CRITICAL: the Panel records this rename rewrote were not restored." >&2
            restored=0
        fi
        if (( restored == 1 )); then
            PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$JOURNAL_FILE" "$reason" <<'PY'
import json, sys, time
from pathlib import Path
p = Path(sys.argv[1])
data = json.loads(p.read_text())
data["state"] = "ROLLED_BACK"
data["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
data["error"] = sys.argv[2]
from modules.recovery import write_journal_atomically
write_journal_atomically(str(p), data)
PY
        fi
        return 1
    }

    # The Host and profile payloads this rename may rewrite are recorded before
    # it writes anything. A Panel that cannot answer here cannot be read back
    # after the rewrite either, so the rename stops before it changes a host.
    if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - \
        "$STATE_FILE" "$CREDENTIALS_FILE" "$snap_dir/panel-records.json" <<'PY'
import json
import sys

from modules.api_client import (
    GoWaveAPIError, GoWaveClient, capture_domain_change_records, domain_change_identity,
)

state_path, credentials_path, snapshot_path = sys.argv[1:4]
with open(state_path, encoding="utf-8") as handle:
    state = json.load(handle)
if not isinstance(state, dict):
    raise SystemExit("state.json is not an object; refusing a rename it cannot record.")
identity = domain_change_identity(state)
try:
    client = GoWaveClient.management(state_path)
    captured = capture_domain_change_records(client, identity, snapshot_path)
except GoWaveAPIError as error:
    raise SystemExit(f"Error: {error}")
print(
    f"Captured {captured['hosts']} Host record(s) and {captured['profiles']} "
    f"compiled profile(s) this rename may rewrite."
)
PY
    then
        if [[ -f "$JOURNAL_FILE" ]]; then
            PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$JOURNAL_FILE" <<'PY' || true
import sys, time
from pathlib import Path
from modules.recovery import load_journal_file, write_journal_atomically
p = Path(sys.argv[1])
data = load_journal_file(str(p))
if isinstance(data, dict) and data.get("state") == "PREPARED":
    data["state"] = "ROLLED_BACK"
    data["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    data["error"] = "Panel records capture failed before mutation; nothing was changed"
    write_journal_atomically(str(p), data)
PY
        fi
        echo "Error: the Panel records this rename must rewrite could not be captured; nothing was changed." >&2
        return 1
    fi

    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - \
        "$JOURNAL_FILE" "$snap_dir" "$previous_panel_domain" "$previous_reality_domain" \
        "$new_panel_domain" "$new_reality_domain" <<'PY'
import json, sys, time
from pathlib import Path
p = Path(sys.argv[1])
data = json.loads(p.read_text())
data["state"] = "APPLYING"
data["snapshot_dir"] = sys.argv[2]
# An interrupted rename is visible to `recover` only if the journal names what
# it was replacing: the state file alone cannot tell an interrupted rename from
# an interrupted update, and the message recovery prints is the difference.
data["domain_change"] = {
    "previous": {"panelDomain": sys.argv[3], "realityDomain": sys.argv[4]},
    "target": {"panelDomain": sys.argv[5], "realityDomain": sys.argv[6]},
}
data["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
from modules.recovery import write_journal_atomically
write_journal_atomically(str(p), data)
PY

    generate_bootstrap_acme_vhost "$new_panel_domain" "$new_reality_domain" "/etc/nginx/conf.d/00-bootstrap-acme.conf" "/proc/net/if_inet6" "" "$cover_domain" no
    reload_nginx_strict || { rollback_domain_change "bootstrap NGINX activation failed"; return 1; }

    local certbot_extra_args=()
    if [[ -n "${GOWAVE_ACME_SERVER:-}" ]]; then
        certbot_extra_args+=(--server "$GOWAVE_ACME_SERVER")
    fi

    if ! run_certbot certonly --webroot -w "$ACME_WEBROOT" -d "$new_panel_domain" --cert-name "$new_panel_domain" --non-interactive --agree-tos --register-unsafely-without-email --keep-until-expiring "${certbot_extra_args[@]}"; then
        rollback_domain_change "ACME issuance failed for panel domain"; return 1
    fi
    local new_reality_cert_args=(-d "$new_reality_domain")
    local new_reality_cert_flags=()
    local cover_name
    if [[ -n "$cover_domain" ]]; then
        while IFS= read -r cover_name; do
            [[ -n "$cover_name" ]] || continue
            new_reality_cert_args+=(-d "$cover_name")
        done <<< "$cover_names"
        new_reality_cert_flags+=(--expand)
    fi
    if ! run_certbot certonly --webroot -w "$ACME_WEBROOT" "${new_reality_cert_args[@]}" "${new_reality_cert_flags[@]}" --cert-name "$new_reality_domain" --non-interactive --agree-tos --register-unsafely-without-email --keep-until-expiring "${certbot_extra_args[@]}"; then
        rollback_domain_change "ACME issuance failed for REALITY domain"; return 1
    fi
    verify_acme_certificate "$new_panel_domain" || { rollback_domain_change "invalid panel certificate"; return 1; }
    verify_acme_certificate "$new_reality_domain" || { rollback_domain_change "invalid REALITY certificate"; return 1; }
    if [[ -n "$cover_domain" ]]; then
        while IFS= read -r cover_name; do
            [[ -n "$cover_name" ]] || continue
            if ! verify_acme_certificate "$cover_name" "/etc/letsencrypt/live/$new_reality_domain"; then
                rollback_domain_change "REALITY certificate does not cover $cover_name"; return 1
            fi
        done <<< "$cover_names"
    fi

    rm -f /etc/nginx/conf.d/00-bootstrap-acme.conf
    local local_pack="" local_vision="" local_compat=0
    read -r local_pack local_vision < <(
        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$STATE_FILE" <<'PYSTATE'
import json
import sys

try:
    with open(sys.argv[1], encoding="utf-8") as handle:
        state = json.load(handle)
except (OSError, ValueError):
    state = {}
node = {}
if isinstance(state, dict):
    nodes = state.get("nodes") or []
    node = next(
        (item for item in nodes if isinstance(item, dict) and str(item.get("address") or "") == "127.0.0.1"),
        next((item for item in nodes if isinstance(item, dict)), {}),
    )
pack = node.get("protocolPack") if isinstance(node, dict) else 1
vision = node.get("visionDomain") if isinstance(node, dict) else ""
print(f"{pack if pack in (1, 2, 3, 4) else 1}\t{vision or ''}")
PYSTATE
    )
    case "${local_pack:-1}" in
        3|4) local_compat=1 ;;
    esac
    generate_stream_config "$new_panel_domain" "$new_reality_domain" "/etc/nginx/stream-enabled/gowave-stream.conf" "/proc/net/if_inet6" "$local_vision" "$cover_domain" "$install_mode"
    generate_production_http_vhost "$new_panel_domain" "$new_reality_domain" "/etc/nginx/conf.d/gowave-http.conf" "/proc/net/if_inet6" "$local_vision" "$cover_domain"
    generate_panel_https_vhost "$new_panel_domain" "/etc/nginx/conf.d/gowave-panel.conf" nginx "/etc/letsencrypt/live/$new_panel_domain" "$local_compat"
    if [[ "$install_mode" == "all-in-one" && -n "$local_vision" ]]; then
        generate_vision_fallback_vhost "$local_vision" "/etc/nginx/conf.d/gowave-vision-fallback.conf" "$COVER_REALITY_ROOT"
    else
        rm -f /etc/nginx/conf.d/gowave-vision-fallback.conf
    fi
    generate_cover_vhost "$new_reality_domain" "/etc/nginx/conf.d/gowave-cover.conf" nginx "$COVER_REALITY_ROOT" "$cover_domain" "/etc/letsencrypt/live/$new_reality_domain"

    # The vhosts serve the new names; the Panel's own records are the other half
    # of the same identity. They are written before state.json so a Panel that
    # refuses the rewrite fails the rename while the old state still describes
    # the host — and they are read back below, so a PATCH the Panel accepted but
    # did not keep fails it too.
    local new_panel_live="/etc/letsencrypt/live/$new_panel_domain"
    if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - \
        "$STATE_FILE" "$CREDENTIALS_FILE" "$snap_dir/identity.json" \
        "$new_panel_domain" "$new_reality_domain" "$new_panel_live" <<'PY'
import json
import sys

from modules.api_client import (
    GoWaveAPIError, GoWaveClient, rename_host_domains,
    rename_profile_domains,
)

state_path, credentials_path, identity_path, new_panel, new_reality, new_panel_live = sys.argv[1:7]
with open(identity_path, encoding="utf-8") as handle:
    identity = json.load(handle)
previous = identity["previous"]
try:
    client = GoWaveClient.management(state_path)
    hosts = rename_host_domains(
        client, identity, previous["panelDomain"], previous["realityDomain"],
        new_panel, new_reality,
    )
    profiles = rename_profile_domains(
        client, identity, previous["realityDomain"], new_reality,
        previous_panel=previous["panelDomain"], new_panel=new_panel,
        new_primary_cert_dir=new_panel_live,
    )
except GoWaveAPIError as error:
    raise SystemExit(f"Error: {error}")
print(
    f"Rewrote {len(hosts)} Host record(s) and {len(profiles)} compiled profile(s) "
    f"for {new_panel} / {new_reality}."
)
PY
    then
        rollback_domain_change "rewriting the Panel Host records and profile failed"; return 1
    fi
    if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - \
        "$STATE_FILE" "$snap_dir/identity.json" "$new_panel_domain" "$new_reality_domain" "$new_panel_live" <<'PY'
import json
import sys

from modules.api_client import atomic_write_state, rewrite_state_identity

state_path, identity_path, new_panel, new_reality, new_panel_live = sys.argv[1:6]
with open(state_path, encoding="utf-8") as handle:
    state = json.load(handle)
with open(identity_path, encoding="utf-8") as handle:
    identity = json.load(handle)
previous = identity["previous"]
report = rewrite_state_identity(
    state, previous["panelDomain"], previous["realityDomain"], new_panel, new_reality,
    new_primary_cert_dir=new_panel_live,
)
atomic_write_state(state, state_path)
print(f"state.json now records {new_panel} / {new_reality}.")
if report["followed"]:
    print("Node entries that followed the rename: " + ", ".join(report["followed"]))
if report["untouched"]:
    print("Node entries left untouched (their own domains): " + ", ".join(report["untouched"]))
PY
    then
        rollback_domain_change "rewriting the state.json identity failed"; return 1
    fi
    # The ownership record follows the rename: the same cover domain, the new
    # Panel and REALITY names. Vision is not part of this path and is not
    # claimed here either.
    record_domain_ownership "$STATE_FILE" panel "$new_panel_domain" "$new_reality_domain" \
        "" "$cover_domain" "${GOWAVE_COVER_WWW:-no}" \
        || { rollback_domain_change "recording domain ownership failed"; return 1; }
    sed -i "s/^PANEL_DOMAIN=.*/PANEL_DOMAIN=$new_panel_domain/" "$GOWAVE_DIR/.env"
    sed -i "s|^SUB_PUBLIC_DOMAIN=.*|SUB_PUBLIC_DOMAIN=$new_panel_domain/api/sub|" "$GOWAVE_DIR/.env"
    if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - \
        "$STATE_FILE" "$previous_panel_domain" "$(panel_env_base_path "$GOWAVE_DIR")" <<'PY'
import sys
from modules.panel_credentials import reconcile_domain
reconcile_domain(*sys.argv[1:])
PY
    then
        rollback_domain_change "updating the Panel access URLs failed"; return 1
    fi

    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$JOURNAL_FILE" <<'PY'
import json, sys, time
from pathlib import Path
p=Path(sys.argv[1]); data=json.loads(p.read_text())
data["state"]="VERIFYING"
data["timestamp"]=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
from modules.recovery import write_journal_atomically
write_journal_atomically(str(p), data)
PY
    reload_nginx_strict || { rollback_domain_change "production NGINX configuration failed"; return 1; }
    if command -v systemctl >/dev/null 2>&1; then
        systemctl restart --no-ask-password gowave.service || { rollback_domain_change "Panel restart failed"; return 1; }
        systemctl is-active --quiet gowave.service || { rollback_domain_change "Panel service is not active"; return 1; }
    fi
    verify_panel_startup 127.0.0.1 3000 30 || { rollback_domain_change "Panel healthcheck failed"; return 1; }
    verify_public_tls_sni "$new_panel_domain" || { rollback_domain_change "Panel TLS/SNI verification failed"; return 1; }

    # Every persisted reference is read back from the side that owns it: the
    # state document, the Panel's Host list and the profile it compiled. The
    # certificate proves the listener serves the new name; it says nothing about
    # the address a subscription hands out or the SNI a REALITY inbound accepts.
    if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - \
        "$STATE_FILE" "$CREDENTIALS_FILE" "$snap_dir/identity.json" \
        "$new_panel_domain" "$new_reality_domain" <<'PY'
import json
import sys

from modules.api_client import (
    GoWaveAPIError, GoWaveClient, verify_domain_change,
)

state_path, credentials_path, identity_path, new_panel, new_reality = sys.argv[1:6]
with open(state_path, encoding="utf-8") as handle:
    state = json.load(handle)
with open(identity_path, encoding="utf-8") as handle:
    identity = json.load(handle)
try:
    client = GoWaveClient.management(state_path)
    report = verify_domain_change(
        client, identity, state, new_panel, new_reality, credentials_path,
    )
except GoWaveAPIError as error:
    raise SystemExit(f"Error: {error}")
print(f"Verified the persisted identity: {new_panel} / {new_reality}.")
if report["nodes"]:
    print("Node entries that agree: " + ", ".join(report["nodes"]))
print(f"Panel records read back: {len(report['hosts'])} Host(s), {len(report['profiles'])} profile(s).")
if report["subscriptionBase"]:
    print(f"Subscription links are now served from {report['subscriptionBase']}.")
else:
    print("This host holds no local subscription user; the Panel records are the endpoint.")
PY
    then
        rollback_domain_change "reading back the persisted identity failed"; return 1
    fi

    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$JOURNAL_FILE" "$RECOVERY_DIR" <<'PY'
import json, sys, time
from pathlib import Path
p=Path(sys.argv[1]); data=json.loads(p.read_text())
data["state"]="COMMITTED"
data["timestamp"]=time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
from modules.recovery import write_journal_atomically, prune_snapshots
write_journal_atomically(str(p), data)
prune_snapshots(sys.argv[2])
PY
    echo "Domain change completed and verified successfully."
}

cmd_uninstall() {
    require_root "gowave-auto.sh uninstall" || return 1
    acquire_lock
    local confirm="${1:-}"

    if [[ "$confirm" != "--yes" && "$confirm" != "-y" ]]; then
        echo "WARNING: This will remove GoWave Auto NGINX managed components." >&2
        read -r -p "Type YES to confirm uninstallation: " reply
        if [[ "$reply" != "YES" ]]; then
            echo "Uninstallation aborted."
            return 0
        fi
    fi

    echo "==> Uninstalling GoWave Auto NGINX managed components..."

    # 1. Stop and disable systemd services
    if [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
        systemctl stop --no-ask-password gowave-update.path gowave-update.service gowave.service gowave-node.service 2>/dev/null || true
        systemctl disable --no-ask-password gowave-update.path gowave-update.service gowave.service gowave-node.service gowave-recover.service gowave-recover-provision.service 2>/dev/null || true
        remove_local_geodata_refresh_timer || true
        if [[ -L /usr/local/sbin/gowave-auto.sh ]]; then
            case "$(readlink /usr/local/sbin/gowave-auto.sh)" in
                */gowave-auto.sh) rm -f /usr/local/sbin/gowave-auto.sh ;;
            esac
        fi
        rm -f /etc/systemd/system/gowave-update.path \
              /etc/systemd/system/gowave-update.service \
              /etc/systemd/system/gowave.service \
              /etc/systemd/system/gowave-node.service \
              /etc/systemd/system/gowave-recover.service \
              /etc/systemd/system/gowave-recover-provision.service \
              /etc/systemd/system/bbr-load.service
        systemctl daemon-reload --no-ask-password 2>/dev/null || true
    fi

    # 2. Remove managed NGINX configurations
    rm -f /etc/nginx/conf.d/gowave-*.conf /etc/nginx/stream-enabled/gowave-*.conf

    # 3. Clean stream block in nginx.conf
    if [[ -f /etc/nginx/nginx.conf ]]; then
        python3 -c "
with open('/etc/nginx/nginx.conf') as f:
    lines = f.readlines()
new_lines = []
skip = False
for line in lines:
    if '# Managed by GoWave Auto NGINX: Stream SNI Multiplexer' in line:
        skip = True
    if not skip:
        new_lines.append(line)
    if skip and '}' in line:
        skip = False
with open('/etc/nginx/nginx.conf', 'w') as f:
    f.writelines(new_lines)
" 2>/dev/null || true
        if [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
            systemctl reload --no-ask-password nginx 2>/dev/null || true
        fi
    fi

    # Preserve application data and recovery state by default. Without a
    # verified installer ownership marker, recursive deletion is unsafe.
    echo "Managed service/config removal completed. Application data, node binaries, backups, and state were preserved:"
    echo "  $GOWAVE_DIR"
    echo "  /opt/gowave-node"
    echo "  /var/lib/gowave-auto-nginx"
    echo "  /var/www/gowave-auto-nginx"
    echo "  /var/www/gowave-acme"
    echo "Review and remove these paths manually only after checking their contents."
}

cmd_user_links() {
    local identifier="${1:-default-user}"
    local short_uuid=""

    if [[ -f "$STATE_FILE" ]]; then
        short_uuid=$(python3 -c "import json; print(json.load(open('$STATE_FILE')).get('defaultUserShortUuid', ''))" 2>/dev/null || true)
        panel_domain=$(python3 -c "import json; print(json.load(open('$STATE_FILE')).get('panelDomain', 'localhost'))" 2>/dev/null || true)
    fi
    if [[ -z "$short_uuid" ]]; then
        short_uuid="$identifier"
    fi
    panel_domain="${panel_domain:-localhost}"

    echo "================================================================================"
    echo "GoWave Subscription Links for user: $identifier"
    echo "================================================================================"
    # v2rayNG and NekoBox parse a subscription body as base64 share links only; the
    # /v2ray-json array of full configs is rejected by their subscription updater.
    echo "v2rayNG / NekoBox / Hiddify / v2rayN 6+ (base64 share links):"
    echo "  https://$panel_domain/api/sub/$short_uuid"
    echo ""
    echo "Xray JSON config array (file or JSON import, not a v2rayNG subscription):"
    echo "  https://$panel_domain/api/sub/$short_uuid/v2ray-json"
    echo ""
    echo "Mihomo / Clash Verge Rev / FlClash (Meta YAML):"
    echo "  https://$panel_domain/api/sub/$short_uuid/mihomo"
    echo ""
    echo "Clash / Clash Meta for Android (compact YAML):"
    echo "  https://$panel_domain/api/sub/$short_uuid/clash"
    echo ""
    echo "NOTE: Upstream GoWave strictly enforces a non-empty User-Agent header!"
    echo "Verification curl examples:"
    echo "  curl -fsSL -H 'User-Agent: v2rayNG/1.8.5' 'https://$panel_domain/api/sub/$short_uuid'"
    echo "  curl -fsSL -H 'User-Agent: ClashMeta/1.19' 'https://$panel_domain/api/sub/$short_uuid/mihomo'"
    echo "================================================================================"
}

# Detect local Panel installation and return its domain if found.
# Returns 0 and prints the Panel domain if exactly one local Panel is found.
# Returns 1 if no local Panel or ambiguous (multiple).
# Returns 2 if Panel service is not active.
detect_local_panel() {
    # An inactive service is a stopped Panel only when an installation is
    # actually present; a clean host has no Panel at all and must not be told
    # its Panel is stopped.
    local installed=0
    if [[ -e /opt/gowave || -e /etc/systemd/system/gowave.service ||
          -e /etc/nginx/conf.d/gowave-panel.conf ]]; then
        installed=1
    fi
    # Check if Panel service is active
    if ! systemctl is-active --quiet gowave.service 2>/dev/null; then
        if [[ "$installed" -eq 1 ]]; then
            return 2
        fi
        return 1
    fi

    # Try to get Panel domain from NGINX config
    local panel_domain=""
    if [[ -f /etc/nginx/conf.d/gowave-panel.conf ]]; then
        panel_domain=$(grep -E '^[[:space:]]*server_name[[:space:]]' /etc/nginx/conf.d/gowave-panel.conf 2>/dev/null | head -1 | awk '{print $2}' | sed 's/;//')
    fi

    # Fallback: try to get from state.json
    if [[ -z "$panel_domain" && -f /opt/gowave/state.json ]]; then
        panel_domain=$(python3 -c "
import json, sys
try:
    data = json.load(open('/opt/gowave/state.json'))
    panel = data.get('panel', {})
    if isinstance(panel, dict):
        print(panel.get('domain', ''))
except Exception:
    pass
" 2>/dev/null)
    fi

    # Fallback: try to get from Panel's .env
    if [[ -z "$panel_domain" && -f /opt/gowave/.env ]]; then
        panel_domain=$(grep '^PANEL_DOMAIN=' /opt/gowave/.env 2>/dev/null | cut -d= -f2-)
    fi

    if [[ -n "$panel_domain" ]]; then
        printf '%s\n' "$panel_domain"
        return 0
    fi

    return 1
}

# Interactive add-node flow: this host's own Panel, detected and verified.
wizard_add_node_to_panel() {
    local panel_domain=""
    local detected_rc=0
    local wname="" wip="" wdom="" rdom=""

    # This flow has an operator in front of it, so the Node is asked where it
    # exits: the request leaves through the Node's own outbound route, which is
    # the route its traffic takes and not the Panel's.
    local GOWAVE_COUNTRY_ASK="yes"

    # Try to detect local Panel. The helper reports "no local Panel" through
    # its status, so a bare assignment would end the menu under errexit.
    detected_rc=0
    panel_domain=$(detect_local_panel) || detected_rc=$?

    case $detected_rc in
        0)
            # Exactly one local Panel found. The detection is a statement, not a
            # question: with one possible Panel a "use it?" prompt has a single
            # answer, and Ctrl+C is what leaves without a change.
            printf '%s\n' "$(tf wizard.add_node.local_detected "$panel_domain")"
            ;;
        2)
            # The Panel is installed here but its service is not running.
            printf '%s\n' "$(t wizard.add_node.panel_stopped)" >&2
            return 1
            ;;
        1|*)
            # No Panel is installed on this host, and none is managed elsewhere.
            printf '%s\n' "$(t wizard.add_node.no_panel_here)" >&2
            return 1
            ;;
    esac

    # Verify the Panel API over the loopback before collecting SSH credentials
    # or mutating the Node.
    (acquire_lock && require_panel_access wizard) || return 1
    if ! wizard_verify_panel_api "$panel_domain"; then
        return 1
    fi

    # The same remote-node card the deployment asks, in the same order: primary
    # domain, REALITY domain, the protocol-pack screen, the conditional Vision
    # domain and the SSH address last. The address is resolved and probed inside
    # onboarding, before any key is authorised.
    read -r -p "$(t menu.prompt.node_domain)" wdom
    read -r -p "$(t menu.prompt.reality_domain)" rdom
    local node_pack=""
    node_pack=$(wizard_read_protocol_pack 1) || return 1
    local node_vision=""
    case "$node_pack" in
        2|4)
            node_vision=$(wizard_read_plan_hostname "$(t wizard.name.vision)" no "$wdom $rdom") || return 1
            ;;
    esac
    read -r -p "$(t menu.prompt.node_ip)" wip
    local node_sr_preset=""
    if [[ -t 0 ]]; then
        node_sr_preset=$(wizard_read_server_routing_preset "$wdom" "off") || return 1
        wizard_server_routing_summary "$node_sr_preset" "$wdom"
    fi

    # The same temporary-access onboarding the install runs: the operator types
    # the Node's host-key fingerprint, the key is authorised with the password
    # and revoked when the registration ends. `node add` on its own cannot do
    # that — it requires the host key already pinned and key-only authentication.
    #
    # The outcome is this node's, not the Panel's: the Panel was installed
    # before this action and its state is untouched here. A registration the
    # Panel will not confirm is reported as what it is, never as a success.
    local record="" state="" first="" second="" add_rc=0 node_name=""
    GOWAVE_NODE_PROTOCOL_PACK="$node_pack" \
    GOWAVE_NODE_SERVER_ROUTING_PRESET="$node_sr_preset" \
        _wizard_onboard_record record "$wdom" "$rdom" "$node_vision" "" "$wip" \
        "$panel_domain" || add_rc=$?
    # The name the onboarding asked for after the country; the domain only stands
    # in when nothing was asked (a skipped node has no name to report).
    node_name="${GOWAVE_ONBOARDED_NODE_NAME:-$wdom}"
    state=""
    IFS=$'\t' read -r _ state first second <<< "$record"
    case "$state" in
        VERIFIED)
            printf '%s\n' "$(tf wizard.add_node.result_verified "$node_name" "$first" "$second")"
            ;;
        UNVERIFIED)
            printf '%s\n' "$(tf wizard.add_node.result_unverified "$node_name")"
            ;;
        SKIPPED)
            printf '%s\n' "$(tf wizard.add_node.result_skipped "$wdom")"
            return 0
            ;;
        STOPPED)
            return 3
            ;;
        *)
            printf '%s\n' "$(tf wizard.add_node.result_failed "$node_name" \
                "${first:-unknown}" "$(_wizard_failure_reason "${first:-unknown}" "$second")")" >&2
            ;;
    esac
    return "$add_rc"
}

# An interactive screen stays on screen until the operator acknowledges it: the
# menu starts with `clear`, so a status or a result that ended the branch was
# erased before anyone could read it. A run with no terminal returns at once —
# a positional `status` from a script or a CI case has nobody to press Enter.
menu_pause() {
    [[ -t 0 ]] || return 0
    printf '%s' "$(t menu.prompt.return)" >&2
    IFS= read -r _ || return 0
    return 0
}

# One menu action. A failure is named and the session continues: dying on a
# cancelled plan or a refused step would take the language choice and every
# answer with it, which is the dead end this menu exists to avoid. The positional
# CLI is untouched and still exits with the step's own code.
#
# The action must keep its own strictness, though. A function called from an
# OR-list inherits errexit switched off, so a mandatory step that failed inside
# it would let the steps behind it run against a half-provisioned host. The
# action therefore runs in a subshell that re-arms `set -Eeuo pipefail` — and the
# parent's own failure trap is laid down for the call and put back afterwards,
# because that trap is what turns a failure into a fatal error for the process,
# and here the failure belongs to the wrapper. The options this function needs in
# order to survive it are its own (`local -`), so the menu's -e is intact again
# the moment the action returns.
menu_panel_login_info() {
    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -P -m modules.panel_credentials \
        menu-view "$STATE_FILE" "$(wizard_language)" "$JOURNAL_FILE"
}

menu_action() {
    local -
    local own_pause=0 code=0 err_trap
    if [[ "${1:-}" == "--no-pause" ]]; then
        own_pause=1
        shift
    fi
    err_trap=$(trap -p ERR)
    trap - ERR
    set +e
    # The action keeps the trap inside its own subshell, where the handler
    # already exits quietly instead of reporting a phase the wrapper owns.
    ( eval "${err_trap:-trap - ERR}"; set -Eeuo pipefail; "$@" )
    code=$?
    eval "${err_trap:-trap - ERR}"
    if (( code != 0 )); then
        printf '%s\n' "$(tf menu.action.failed "$code")" >&2
        menu_pause
    elif (( own_pause == 0 )); then
        menu_pause
    fi
    return 0
}

main_menu() {
    local lang
    lang=$(wizard_language)
    # A terminal without TERM is still a terminal: `clear` failing must not take
    # the menu down with it, and the redraw is what hides the screen just read.
    clear 2>/dev/null || true
    tf menu.title
    echo ""
    printf ' 1) %s\n' "$(t menu.option.status)"
    printf ' 2) %s\n' "$(t menu.option.install)"
    printf ' 3) %s\n' "$(t menu.option.add_node)"
    printf ' 4) %s\n' "$(t menu.option.change_domains)"
    printf ' 5) %s\n' "$(t menu.option.switch_channel)"
    printf ' 6) %s\n' "$(t menu.option.backup)"
    printf ' 7) %s\n' "$(t menu.option.restore)"
    printf ' 8) %s\n' "$(t menu.option.user_links)"
    printf ' 9) %s\n' "$(t menu.option.uninstall)"
    printf ' i) %s\n' "$(t menu.option.login_info)"
    printf '    %s\n' "$(t menu.option.login_info_warn)"
    printf ' r) %s\n' "$(t menu.option.server_routing)"
    printf ' d) %s\n' "$(t menu.option.server_dns)"
    printf ' c) %s\n' "$(t menu.option.cascade)"
    printf ' n) %s\n' "$(t menu.option.nginx_update)"
    printf ' x) %s\n' "$(t menu.option.xray_update)"
    printf ' 0) %s\n' "$(t menu.option.exit)"
    echo ""
    local choice
    if ! read -r -p "$(t menu.prompt)" choice; then
        # End of input leaves the loop the way option 0 does, with a newline of
        # our own so the shell prompt is not glued to the menu text.
        printf '\n'
        exit 0
    fi
    case "$choice" in
        1) menu_action cmd_status ;;
        2) menu_action cmd_install ;;
        3) menu_action wizard_add_node_to_panel ;;
        4)
            read -r -p "$(t menu.prompt.new_panel_domain)" np
            read -r -p "$(t menu.prompt.new_reality_domain)" nr
            menu_action cmd_domain_change "$np" "$nr"
            ;;
        5)
            read -r -p "$(t menu.prompt.target_channel)" tch
            menu_action switch_channel "$tch"
            ;;
        6) menu_action "$SCRIPT_DIR/assets/backup/gowave-backup.sh" backup ;;
        7)
            read -r -p "$(t menu.prompt.archive_path)" arch_path
            menu_action "$SCRIPT_DIR/assets/backup/gowave-backup.sh" restore "$arch_path"
            ;;
        8)
            read -r -p "$(t menu.prompt.username)" uid
            menu_action cmd_user_links "${uid:-default-user}"
            ;;
        9) menu_action cmd_uninstall ;;
        i|I) menu_action --no-pause menu_panel_login_info ;;
        r|R) menu_action menu_routing_action ;;
        d|D) menu_action menu_dns_action ;;
        c|C) menu_action menu_cascade_action ;;
        n|N) menu_action menu_nginx_update_action ;;
        x|X) menu_action menu_xray_update_action ;;
        0) exit 0 ;;
        *) echo "Invalid option." ;;
    esac
}

# Interactive entrypoint: select language first, then show menu
cmd_interactive() {
    # If language is not pre-configured and no terminal, print usage and exit non-zero
    local configured="${GOWAVE_WIZARD_LANG:-}"
    if [[ -z "$configured" || ! $(wizard_language_for "$configured" >/dev/null 2>&1; echo $?) -eq 0 ]]; then
        if [[ ! -t 0 ]]; then
            printf 'Usage: gowave-auto.sh {status|health|install|node|routing|dns|cascade|nginx|xray|channel|domain-change|backup|restore|uninstall|user links <id>|recover}\n' >&2
            return 2
        fi
    fi
    # Select language before any menu
    wizard_select_language || return 1
    # Loop the menu until the operator exits
    while true; do
        main_menu
    done
}

# Sourced by a fixture: the functions above are the subject, and the router below
# belongs to an execution. `return` leaves a sourced file; an executed one never
# reaches this branch, so the CLI is unchanged.
if [[ "${BASH_SOURCE[0]}" != "$0" ]]; then
    return 0
fi

# CLI Entrypoint Router
if [[ $# -eq 0 ]]; then
    CURRENT_STEP="menu"
    cmd_interactive
else
    CURRENT_STEP="${1:-unknown command}"
    case "${1:-}" in
        status) cmd_status ;;
        health) cmd_health ;;
        install) shift; cmd_install "$@" ;;
        node) shift; cmd_node "$@" ;;
        routing)
            shift
            routing_rc=0
            cmd_routing "$@" || routing_rc=$?
            exit "$routing_rc"
            ;;
        dns)
            shift
            dns_rc=0
            cmd_dns "$@" || dns_rc=$?
            exit "$dns_rc"
            ;;
        cascade)
            shift
            cascade_rc=0
            cmd_cascade "$@" || cascade_rc=$?
            exit "$cascade_rc"
            ;;
        nginx)
            shift
            nginx_rc=0
            cmd_nginx_update "$@" || nginx_rc=$?
            exit "$nginx_rc"
            ;;
        xray)
            shift
            xray_rc=0
            cmd_xray_update "$@" || xray_rc=$?
            exit "$xray_rc"
            ;;
        channel) shift; switch_channel "$@" ;;
        domain-change) shift; cmd_domain_change "$@" ;;
        backup) shift; "$SCRIPT_DIR/assets/backup/gowave-backup.sh" backup "$@" ;;
        restore) shift; "$SCRIPT_DIR/assets/backup/gowave-backup.sh" restore "$@" ;;
        uninstall) shift; cmd_uninstall "$@" ;;
        user)
            # An unmatched second word used to fall through to the end of the
            # script, so `user bogus` exited 0 having done nothing at all.
            if [[ "${2:-}" != "links" ]]; then
                echo "Usage: gowave-auto.sh user links <id>" >&2
                exit 1
            fi
            cmd_user_links "${3:-default-user}"
            ;;
        recover)
            case "${2:-}" in
                --panel-access)
                    require_root "gowave-auto.sh recover --panel-access" || exit 1
                    acquire_lock
                    require_panel_access recover || exit 1
                    ;;
                --boot-files)
                    require_root "gowave-auto.sh recover --boot-files" || exit 1
                    recover_boot_files
                    ;;
                --boot-provision)
                    require_root "gowave-auto.sh recover --boot-provision" || exit 1
                    recover_boot_provision
                    ;;
                *)
                    # The same silence: an unknown flag read as a successful run.
                    echo "Usage: gowave-auto.sh recover {--boot-files|--boot-provision|--panel-access}" >&2
                    exit 1
                    ;;
            esac
            ;;
        *)
            echo "Usage: gowave-auto.sh {status|health|install|node|routing|dns|cascade|nginx|xray|channel|domain-change|backup|restore|uninstall|user links <id>|recover}"
            exit 1
            ;;
    esac
fi
