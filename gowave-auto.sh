#!/usr/bin/env bash
# gowave-auto.sh - Main GoWave Auto NGINX Lifecycle Manager and CLI Entrypoint
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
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
    local panel_live="$7" reality_live="$8"
    local snapshot path restore_tmp cover_links index=0 failed=0 active=0
    local -a paths=(
        "$root/nginx.conf"
        "$root/stream-enabled/gowave-stream.conf" "$root/conf.d/gowave-http.conf"
        "$root/conf.d/gowave-panel.conf" "$root/conf.d/gowave-decoy.conf"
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
       generate_panel_https_vhost "$panel" "$root/conf.d/gowave-panel.conf" nginx "$panel_live" &&
       generate_decoy_vhost "$reality" "$root/conf.d/gowave-decoy.conf" nginx "$COVER_REALITY_ROOT" "$cover" "$reality_live" &&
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
    port = hy2.get("port") if isinstance(hy2.get("port"), int) else 8443
    print(f"enabled {ipv6} {port}")
PY
    )
    if [[ -z "$hy2_meta" ]]; then
        return 0
    fi
    local _status require_ipv6 hy2_port
    read -r _status require_ipv6 hy2_port <<< "$hy2_meta"

    local udp_lines=""
    if command -v ss >/dev/null 2>&1; then
        udp_lines=$(ss -Hlunp "sport = :${hy2_port}" 2>/dev/null || true)
    fi
    if [[ -z "$udp_lines" ]]; then
        echo "[FAIL] Managed Hysteria2 UDP/${hy2_port} listener is not listening." >&2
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
            if [[ "$line" == *"[::]:${hy2_port}"* || "$line" == *"*:${hy2_port}"* ]]; then
                has_v4=1
                has_v6=1
            elif [[ "$line" == *"0.0.0.0:${hy2_port}"* || "$line" =~ [0-9]+\.[0-9]+\.[0-9]+\.[0-9]+:${hy2_port} ]]; then
                has_v4=1
            elif [[ "$line" == *"]:${hy2_port}"* ]]; then
                has_v6=1
            fi
        fi
    done <<< "$udp_lines"

    if (( managed_owner == 0 )); then
        echo "[FAIL] Managed Hysteria2 UDP/${hy2_port} listener is not owned by the managed Node service." >&2
        return 1
    fi
    if (( has_v4 == 0 )); then
        echo "[FAIL] Managed Hysteria2 UDP/${hy2_port} IPv4 listener is missing." >&2
        return 1
    fi
    if [[ "$require_ipv6" == "1" ]] && (( has_v6 == 0 )); then
        echo "[FAIL] Managed Hysteria2 UDP/${hy2_port} IPv6 listener is missing." >&2
        return 1
    fi
    echo "[PASS] Managed Hysteria2 UDP/${hy2_port} listener is active."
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
    local install_mode plan_rc=0 acme_interactive=0
    if wizard_should_run "$@"; then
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
        local -a argument_names=("the panel or worker name" "the camouflage name" "the acme email")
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
    local panel_domain="${GOWAVE_INSTALL_POSITIONAL[0]:-}"
    local reality_domain="${GOWAVE_INSTALL_POSITIONAL[1]:-}"
    local admin_email="${GOWAVE_INSTALL_POSITIONAL[2]:-}"
    local vision_domain="${GOWAVE_INSTALL_POSITIONAL[3]:-${VISION_DOMAIN:-}}"
    if [[ "$install_mode" == "panel-only" ]]; then
        vision_domain=""
    fi

    if [[ -z "$panel_domain" ]]; then
        read -r -p "Enter GoWave Panel domain (e.g. vpn.example.com): " panel_domain
    fi
    if [[ -z "$reality_domain" ]]; then
        read -r -p "Enter REALITY camouflage domain (e.g. cdn.example.com): " reality_domain
    fi
    if [[ -z "$admin_email" ]]; then
        read -r -p "Enter Let's Encrypt admin email: " admin_email
    fi
    if [[ -z "$vision_domain" ]] && [[ -t 0 ]] && [[ ${#GOWAVE_INSTALL_POSITIONAL[@]} -eq 0 ]] && [[ "$install_mode" == "all-in-one" ]]; then
        local enable_vision="n"
        read -r -p "Configure optional VLESS + XTLS Vision? (requires a dedicated 3rd domain/subdomain) [y/N]: " enable_vision
        if [[ "$enable_vision" =~ ^[Yy]$ ]]; then
            read -r -p "Enter Vision domain (e.g. vision.example.com): " vision_domain
        fi
    fi
    # The required-input contract is pure shell, so it runs before any tool is
    # installed, before NGINX is stopped and before any managed path is written.
    # The camouflage probe that follows does need a handful of tools that
    # install_prerequisites would install later; get them first so a bare host
    # fails for a product reason rather than a missing interpreter.
    CURRENT_STEP="install: input contract"
    preflight_require_inputs install "$panel_domain" "$reality_domain" "$admin_email" "$vision_domain" || return $?

    if (( GOWAVE_DRAFT_RESUMED == 1 )); then
        CURRENT_STEP="resume: transaction recovery"
        wizard_resume_require_recovery || return 1
    fi

    # An installed host is migrated, never re-derived. The identity its own
    # managed configuration serves is read back, an ambiguity is named instead
    # of resolved, and nothing is written until the operator confirms it: a host
    # that predates the explicit ownership record keeps serving what it serves.
    CURRENT_STEP="install: existing-state inspection"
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
    if resume_recorded_panel resume_finish "$panel_domain" "$install_mode"; then
        return "$resume_finish"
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

    # The camouflage apex is an owned name the operator selected through
    # GOWAVE_COVER_DOMAIN -- documented non-interactive input, and what the
    # wizard's reviewed plan sets. It is never derived from the Panel domain's
    # suffix: the old last-two-label guess asked for a certificate for whatever
    # zone the Panel happened to sit in. A deployment that selects no cover
    # apex serves no cover site, and says so instead of guessing one.
    local cover_domain="" cover_server_ip="" cover_server_ipv6="" cover_names=""
    # A host that predates the explicit record keeps the cover apex its own decoy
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
    record_domain_ownership "$STATE_FILE" master "$panel_domain" "$reality_domain" \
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
        echo "Traffic Plane:  Disabled (Panel and static decoy only)"
    elif [[ -n "$vision_domain" ]]; then
        echo "Vision Domain:  $vision_domain (Optional VLESS + XTLS Vision enabled)"
    else
        echo "XTLS Domain:  Disabled (default 5-inbound configuration, including Hysteria2 on UDP/8443)"
    fi
    if [[ -n "$cover_domain" ]]; then
        echo "Cover Site:     ${cover_names//$'\n'/, } — camouflage website on the selected apex"
    else
        echo "Cover Site:     Disabled (no cover apex selected)"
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
    if [[ "$install_mode" == "all-in-one" ]]; then
        check_udp_port_availability "${GOWAVE_HYSTERIA2_PORT:-8443}" || return 1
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

        echo "Acquiring Let's Encrypt TLS certificate for REALITY decoy ($reality_domain)..."
        # The camouflage certificate also covers the cover names the operator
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
    activate_production_nginx /etc/nginx "$panel_domain" "$reality_domain" "$vision_domain" "$cover_domain" "$install_mode" "$panel_live" "$reality_live" || return 1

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
    local local_country=""
    if [[ "$install_mode" == "all-in-one" ]]; then
        local secret_key identity
        secret_key=$(extract_secret_key "$GOWAVE_DIR")
        draft_checkpoint local-node running deployment 1 || true
        install_local_node "$secret_key" 3002
        verify_node_mtls_health "$secret_key" 3002
        # The answer is about the route this node's traffic leaves from, and it
        # is asked once the node serves. The name follows it, in the same order a
        # Worker takes, and both are read before the registration below.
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
        identity=$(wizard_local_node_identity 127.0.0.1 "$recorded_name") || identity=""
        if [[ -n "$identity" ]]; then
            IFS=$'\t' read -r local_country local_node_name <<< "$identity"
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
    # A repeated install must keep the credentials the running Panel accepts: a
    # freshly generated password would be refused by the existing admin, and the
    # credentials file would no longer hold the password the operator needs.
    local admin_user="admin"
    local admin_pass=""
    if [[ -r "$CREDENTIALS_FILE" ]]; then
        local stored_user
        stored_user=$(grep -s '^ADMIN_USERNAME=' "$CREDENTIALS_FILE" | cut -d= -f2- || true)
        admin_pass=$(grep -s '^ADMIN_PASSWORD=' "$CREDENTIALS_FILE" | cut -d= -f2- || true)
        if [[ -n "$stored_user" ]]; then
            admin_user="$stored_user"
        fi
    fi
    if [[ -z "$admin_pass" ]]; then
        admin_pass=$(openssl rand -hex 16)
        save_credentials "$admin_user" "$admin_pass" "https://$panel_domain" "" "$CREDENTIALS_FILE" "$panel_login_url"
    fi

    local local_ipv6_enabled="0"
    if declare -F check_kernel_ipv6 >/dev/null 2>&1 && check_kernel_ipv6 /proc/net/if_inet6 2>/dev/null; then
        local_ipv6_enabled="1"
    fi
    if [[ "$install_mode" == "all-in-one" ]]; then
        if [[ ! -r "$panel_live/fullchain.pem" || ! -r "$panel_live/privkey.pem" ]]; then
            echo "Error: primary certificate files under $panel_live are not readable for Hysteria2." >&2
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
        GOWAVE_LOCAL_NODE_NAME="$local_node_name" \
        GOWAVE_LOCAL_COUNTRY="$local_country" \
        GOWAVE_PANEL_LOGIN_URL="$panel_login_url" \
        GOWAVE_ROUTING_PRESET="${GOWAVE_PLAN_ROUTING_PRESET:-}" \
        python3 - \
        "$SCRIPT_DIR" "$panel_domain" "$reality_domain" "$admin_user" \
        "$JOURNAL_FILE" "$STATE_FILE" "$CREDENTIALS_FILE" "$vision_domain" "$install_mode" 3<<< "$admin_pass" <<'PY'
import json
import os
import sys
import time

(script_dir, panel_domain, reality_domain, admin_user,
 journal_path, state_path, credentials_path, *extra) = sys.argv[1:]
vision_domain = extra[0] if extra and extra[0] else None
mode = extra[1] if len(extra) > 1 and extra[1] else "all-in-one"
# The name the operator chose for this server. It reaches profile tags and Host
# remarks, which is why the wizard validates it as an identifier before it gets
# here; an installation without a plan keeps the name earlier versions wrote.
local_node_name = (os.environ.get("GOWAVE_LOCAL_NODE_NAME") or "").strip() or "local-node"
panel_login_url = (os.environ.get("GOWAVE_PANEL_LOGIN_URL") or "").strip() or None
admin_password = os.fdopen(3, "r", encoding="utf-8").read().rstrip("\n")

sys.path.insert(0, script_dir)
from modules.api_client import GoWaveClient, atomic_write_state, confirmed_country, save_credentials
from modules.recovery import write_journal_atomically

journal = {
    "transaction_id": f"provision_{int(time.time())}",
    "op": "provision",
    "state": "PROVISION_PREPARED",
    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "entities": {},
}
write_journal_atomically(journal_path, journal)

client = GoWaveClient("http://127.0.0.1:3000")
client.register_initial_admin(admin_user, admin_password)
client.login(admin_user, admin_password)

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


def stored_credentials(path):
    values = {}
    try:
        with open(path, encoding="utf-8") as handle:
            for line in handle:
                key, separator, value = line.partition("=")
                if separator:
                    values[key.strip()] = value.strip()
    except FileNotFoundError:
        pass
    return values


PROFILE_NAME = f"GoWave MVP Unified Profile - {local_node_name}"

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
for known in existing_state.get("nodes") or []:
    if isinstance(known, dict) and known.get("name") == local_node_name:
        previous_local_country = str(known.get("country") or "")
        recorded_hosts = known.get("hostUuids")
        if isinstance(recorded_hosts, list):
            previous_local_hosts = [str(u) for u in recorded_hosts if u]
local_country = confirmed_country(
    os.environ.get("GOWAVE_LOCAL_COUNTRY"), previous_local_country
)

if mode == "panel-only":
    # Nothing exists that an inbound could reference, so the install stops at
    # the credentials the operator needs to reach the Panel. The first node add
    # creates the profile, the inbounds, the squad, and the host records.
    short_uuid = client.provision_user("default-user", None)
    token_info = client.ensure_api_token(
        existing_token=stored_credentials(credentials_path).get("SCOPED_API_TOKEN", "")
    )
    journal["entities"] = client.transaction_entities
    write_journal_atomically(journal_path, journal)

    save_credentials(admin_user, admin_password, f"https://{panel_domain}",
                     token_info["token"], credentials_path, login_url=panel_login_url)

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
primary_cert_dir = os.environ.get("GOWAVE_PRIMARY_CERT_DIR") or f"/etc/letsencrypt/live/{panel_domain}"
raw_config = client.compile_config_profile(
    local_node_name, reality_domain, x25519["privateKey"], short_ids=short_ids,
    public_key=x25519.get("publicKey"), vision_domain=vision_domain, panel_domain=panel_domain,
    vision_cert_dir=os.environ.get("GOWAVE_VISION_CERT_DIR") or None,
    primary_cert_dir=primary_cert_dir,
    include_hysteria2=True,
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

squad_uuid = client.provision_internal_squad("Default MVP Squad", inbound_uuids)
journal["entities"] = client.transaction_entities
write_journal_atomically(journal_path, journal)

host_uuids = client.provision_hosts(
    profile_uuid, inbounds, node_uuid, squad_uuid,
    panel_domain, reality_domain, node_name=local_node_name, vision_domain=vision_domain,
    known_host_uuids=previous_local_hosts, country=local_country,
)
journal["entities"] = client.transaction_entities
write_journal_atomically(journal_path, journal)

short_uuid = client.provision_user("default-user", squad_uuid)
token_info = client.ensure_api_token(
    existing_token=stored_credentials(credentials_path).get("SCOPED_API_TOKEN", "")
)
journal["entities"] = client.transaction_entities
write_journal_atomically(journal_path, journal)

save_credentials(admin_user, admin_password, f"https://{panel_domain}",
                 token_info["token"], credentials_path, login_url=panel_login_url)

hysteria2_record = {
    "enabled": True,
    "primaryDomain": panel_domain,
    "primaryCertDir": primary_cert_dir,
    "ipv6": os.environ.get("GOWAVE_IPV6_ENABLED") == "1",
    "port": int(os.environ.get("GOWAVE_HYSTERIA2_PORT") or 8443),
}
local_node_entry = {
    "name": local_node_name,
    "address": "127.0.0.1",
    "port": 3002,
    "uuid": node_uuid,
    "hysteria2": hysteria2_record,
}
if local_country:
    local_node_entry["country"] = local_country
if host_uuids:
    # The records this run owns. The next run reconciles by these identities
    # first, so a label that moved does not turn into a second set of Hosts.
    local_node_entry["hostUuids"] = list(host_uuids)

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
state.update({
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
    "hysteria2": hysteria2_record,
    "nodes": [local_node_entry],
})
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

    # The Panel answered its own health check, its public SNI and its API, so
    # this is the moment the draft may call it verified. A checkpoint records a
    # verdict reached here, never a command that merely exited 0.
    draft_checkpoint panel verified complete 1 || true
    install_finish "$panel_domain" "$admin_user"
}

# Announce the Panel and finish whatever nodes the plan still holds.
#
# 0 when the Panel is serving and every planned node is verified, 2 when the
# Panel is serving and a node failed or could not be confirmed, and a node
# batch's own code otherwise. It never returns 1: that code belongs to a Panel
# that did not deploy, which ends the run before this function is reached.
install_finish() {
    local panel_domain="$1" admin_user="$2"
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
                    # so the summary names the Worker it was removed from.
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
        echo "Panel Web UI:        $login_url"
        echo "Admin Username:      $admin_user"
        echo "Saved Credentials:   $CREDENTIALS_FILE (mode 0600)"
        # What the subscriptions now carry, in the wizard's own vocabulary.
        wizard_routing_notice
        echo ""
        cmd_user_links default-user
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
            return "$onboard_rc"
        fi
        echo ""
        # Aggregate Worker security reports onto the Master
        echo "Aggregating security reports from Workers..."
        aggregate_worker_security_reports || echo "Warning: security report aggregation had issues; see above." >&2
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
    if (( nodes_planned == 0 )); then
        echo "Panel Web UI:        $login_url"
        echo "Admin Username:      $admin_user"
        echo "Saved Credentials:   $CREDENTIALS_FILE (mode 0600)"
        # What the subscriptions now carry, in the wizard's own vocabulary.
        wizard_routing_notice
        echo ""
        cmd_user_links default-user
    fi
    return 0
}

# The administrative login this host's credentials file records.
panel_admin_user() {
    local user=""
    if [[ -r "$CREDENTIALS_FILE" ]]; then
        user=$(grep -s '^ADMIN_USERNAME=' "$CREDENTIALS_FILE" | cut -d= -f2- || true)
    fi
    printf '%s' "${user:-admin}"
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
    local panel_domain="$2" install_mode="$3"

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
    install_finish "$panel_domain" "$(panel_admin_user)" || finish_out=$?
    return 0
}

# Compensate a failed `node add` on both sides and record what each one reached.
#
# The Panel API rollback is the writer that finalizes the journal as
# NODE_ADD_ROLLED_BACK, and it runs on the Master while the Worker restore runs
# on another host: a Worker failure discovered after the API side succeeded would
# otherwise leave a transaction recorded as rolled back over a host that was
# never put back. Both sides are attempted, both verdicts are written into the
# journal by modules.recovery, and the operation is reported INCOMPLETE unless
# both sides verified. The caller's panel_ip, panel_ipv6, node_port,
# vision_domain and known_hosts are read from the enclosing scope.
finalize_failed_node_add() {
    local name="$1"
    local ip="$2"
    local ssh_port="$3"
    local worker_domain="$4"
    local reality_domain="$5"
    local ssh_user="$6"
    local acme_tx_id="$7"
    local worker_status="INCOMPLETE"
    local api_status="INCOMPLETE"

    if ACME_TX_ID="$acme_tx_id" PANEL_IP="$panel_ip" PANEL_IPV6="$panel_ipv6" NODE_PORT="$node_port" SSH_KNOWN_HOSTS="$known_hosts" \
        VISION_DOMAIN="$vision_domain" \
        GOWAVE_WORKER_LEASE_TOKEN="${GOWAVE_WORKER_LEASE_TOKEN:-}" \
        "$SCRIPT_DIR/gowave-node-auto.sh" remote_rollback "$ip" "$ssh_port" "$worker_domain" "$reality_domain" "$ssh_user"; then
        worker_status="ROLLED_BACK"
    else
        echo "CRITICAL: Remote Worker host rollback failed; manual inspection required." >&2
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

    if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$JOURNAL_FILE" "$worker_status" "$api_status" <<'PY'
from modules.recovery import record_rollback_sides
import sys

journal_path, worker_status, api_status = sys.argv[1:]
record_rollback_sides(journal_path, worker_status, api_status)
PY
    then
        echo "CRITICAL: the rollback outcome for Worker '$name' could not be recorded; the recovery journal was not rewritten." >&2
        return 1
    fi

    if [[ "$worker_status" != "ROLLED_BACK" || "$api_status" != "ROLLED_BACK" ]]; then
        echo "CRITICAL: Node add '$name' is INCOMPLETE: Worker $worker_status, Panel API $api_status; both sides recorded in $JOURNAL_FILE." >&2
        echo "CRITICAL: Rollback failed for Worker '$name'; recovery journal retained." >&2
        return 1
    fi
    echo "Node add '$name' rolled back: Worker and Panel API both verified." >&2
    return 0
}

# Resolves `node add` inputs: each field starts from its GOWAVE_* variable, a
# non-empty positional overwrites it, and the result is validated by the same
# contract the positional path uses. An empty variable is the same as unset.
# The Worker secret is not an input of this command — it is read from the
# Panel's .env and handed to the remote side over stdin — so this contract
# cannot introduce it into argv or the environment.
resolve_node_inputs() {
    NODE_INPUT_NAME="${GOWAVE_NODE_NAME:-}"
    NODE_INPUT_ADDRESS="${GOWAVE_NODE_IP:-}"
    NODE_INPUT_WORKER_DOMAIN="${GOWAVE_WORKER_DOMAIN:-}"
    NODE_INPUT_REALITY_DOMAIN="${GOWAVE_REALITY_DOMAIN:-}"
    NODE_INPUT_SSH_USER="${GOWAVE_SSH_USER:-root}"
    NODE_INPUT_SSH_PORT="${GOWAVE_SSH_PORT:-22}"
    NODE_INPUT_VISION_DOMAIN="${GOWAVE_VISION_DOMAIN:-${VISION_DOMAIN:-}}"

    if [[ -n "${1:-}" ]]; then NODE_INPUT_NAME="$1"; fi
    if [[ -n "${2:-}" ]]; then NODE_INPUT_ADDRESS="$2"; fi
    if [[ -n "${3:-}" ]]; then NODE_INPUT_WORKER_DOMAIN="$3"; fi
    if [[ -n "${4:-}" ]]; then NODE_INPUT_REALITY_DOMAIN="$4"; fi
    if [[ -n "${5:-}" ]]; then NODE_INPUT_SSH_USER="$5"; fi
    if [[ -n "${6:-}" ]]; then NODE_INPUT_SSH_PORT="$6"; fi
    if [[ -n "${7:-}" ]]; then NODE_INPUT_VISION_DOMAIN="$7"; fi

    # The wizard already treats `  NL 2  ` and `NL 2` as one name; the CLI path
    # applies the same normalization so a name that works in the wizard is not
    # refused by its own registration command.
    NODE_INPUT_NAME=$(preflight_normalize_node_name "$NODE_INPUT_NAME")

    preflight_require_inputs node \
        "$NODE_INPUT_NAME" "$NODE_INPUT_ADDRESS" "$NODE_INPUT_WORKER_DOMAIN" \
        "$NODE_INPUT_REALITY_DOMAIN" "$NODE_INPUT_SSH_USER" "$NODE_INPUT_SSH_PORT" \
        "$NODE_INPUT_VISION_DOMAIN"
}

cmd_node() {
    local subcmd="${1:-}"
    shift || true

    case "$subcmd" in
        add)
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

            # The pair-wide lock is the entry contract of a mutating command: it
            # is taken before this branch answers anything, so a call made while
            # another mutation owns the pair is refused by the lock and never
            # reaches the usage hint or a registration. The privilege refusal
            # stays ahead of it: a caller who cannot mutate takes no lock.
            require_root "gowave-auto.sh node add" || return 1
            acquire_lock
            # A zero-argument invocation keeps its usage hint; when inputs were
            # supplied, the contract below is what names a missing field.
            if (( ${#positional_args[@]} == 0 )) && [[ -z "${GOWAVE_NODE_NAME:-}${GOWAVE_NODE_IP:-}${GOWAVE_WORKER_DOMAIN:-}${GOWAVE_REALITY_DOMAIN:-}" ]]; then
                echo "Usage: gowave-auto.sh node add [--vision-domain <domain>] <worker-name> <worker-ip> <worker-domain> <reality-domain> [ssh-user] [ssh-port]" >&2
                echo "Every input may also come from GOWAVE_NODE_NAME, GOWAVE_NODE_IP, GOWAVE_WORKER_DOMAIN, GOWAVE_REALITY_DOMAIN, GOWAVE_SSH_USER, GOWAVE_SSH_PORT and GOWAVE_VISION_DOMAIN." >&2
                return 1
            fi
            resolve_node_inputs \
                "${positional_args[0]:-}" "${positional_args[1]:-}" "${positional_args[2]:-}" \
                "${positional_args[3]:-}" "${positional_args[4]:-}" "${positional_args[5]:-}" \
                "$vision_domain" || return $?
            local name="$NODE_INPUT_NAME"
            local ip="$NODE_INPUT_ADDRESS"
            local worker_domain="$NODE_INPUT_WORKER_DOMAIN"
            local reality_domain="$NODE_INPUT_REALITY_DOMAIN"
            local ssh_user="$NODE_INPUT_SSH_USER"
            local ssh_port="$NODE_INPUT_SSH_PORT"
            vision_domain="$NODE_INPUT_VISION_DOMAIN"

            validate_acme_server "${GOWAVE_ACME_SERVER:-}" || return 1

            local panel_ip panel_ipv6
            panel_ip=$(resolve_panel_ipv4) || return 1
            panel_ipv6=$(resolve_panel_ipv6) || return 1
            if [[ -z "$panel_ip" && -z "$panel_ipv6" ]]; then
                echo "Error: unable to determine a public Panel IP address; refusing an untrusted firewall fallback." >&2
                return 1
            fi
            local node_port=3002
            local acme_tx_id="worker_install_$(date +%s)_${BASHPID}"

            if [[ "$ip" == "$panel_ip" || "$ip" == "127.0.0.1" ]]; then
                log_warn "Worker IP matches PANEL_IP or 127.0.0.1; enforcing NODE_PORT=3002 to avoid collision with Panel on 3000."
                node_port=3002
            fi

            echo "Provisioning Distributed Worker '$name' ($ip)..."

            # 1. Read admin credentials
            local admin_user="admin" admin_pass=""
            if [[ -f "$CREDENTIALS_FILE" ]]; then
                admin_pass=$(grep '^ADMIN_PASSWORD=' "$CREDENTIALS_FILE" | cut -d= -f2- || true)
            fi

            # 2. Authenticate and register node via API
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
    raise SystemExit(f"Invalid Worker IP address: {exc}")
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

            # Resolve the local Worker secret before creating any API-side effects.
            # A local config/read failure must not strand a partially registered node.
            local secret_key
            if ! secret_key=$(extract_secret_key "$GOWAVE_DIR"); then
                echo "Error: unable to extract the Worker secret; no API changes were made." >&2
                return 1
            fi

            # Resolve the Worker's actual primary certificate lineage before
            # creating the Panel profile so adopted suffixed lineages are
            # referenced directly without any Vision lookup.
            local worker_primary_cert_dir="${GOWAVE_WORKER_PRIMARY_CERT_DIR:-}"
            if [[ -z "$worker_primary_cert_dir" ]]; then
                local probe_out="" probe_rc=0
                probe_out=$(
                    GOWAVE_ACME_SERVER="${GOWAVE_ACME_SERVER:-}" \
                    GOWAVE_ACME_TEST_MODE="${GOWAVE_ACME_TEST_MODE:-0}" \
                    GOWAVE_ACME_TEST_CA_FILE="${GOWAVE_ACME_TEST_CA_FILE:-}" \
                    GOWAVE_ACME_TEST_CA_SHA256="${GOWAVE_ACME_TEST_CA_SHA256:-}" \
                    SSH_KNOWN_HOSTS="$known_hosts" \
                    "$SCRIPT_DIR/gowave-node-auto.sh" probe_primary_lineage "$ip" "$ssh_port" "$worker_domain" "$ssh_user" 2>/dev/null
                ) || probe_rc=$?
                if (( probe_rc == 2 )); then
                    echo "Error: Worker primary certificate lineage validation failed before Panel association." >&2
                    return 1
                fi
                if (( probe_rc == 0 )) && [[ "$probe_out" == /etc/letsencrypt/live/* ]]; then
                    worker_primary_cert_dir="$probe_out"
                else
                    worker_primary_cert_dir="/etc/letsencrypt/live/$worker_domain"
                fi
            fi

            # 2. Register the node using argv for data and FD 3 for the password.
            # User-controlled values are never interpolated into Python source.
            local register_rc=0
            if [[ -n "${worker_progress_host:-}" ]]; then
                ssh_bootstrap_phase_notice registration "$worker_progress_host"
            fi
            PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" \
                XRAY_SERVER_VERSION="${XRAY_SERVER_VERSION:-}" \
                GOWAVE_MIHOMO_X25519="${GOWAVE_MIHOMO_X25519:-}" \
                GOWAVE_REALITY_FINGERPRINT="${GOWAVE_REALITY_FINGERPRINT:-}" \
                GOWAVE_WORKER_PRIMARY_CERT_DIR="$worker_primary_cert_dir" \
                python3 - \
                "$SCRIPT_DIR" "$name" "$ip" "$worker_domain" "$reality_domain" \
                "$node_port" "$admin_user" "$JOURNAL_FILE" "$STATE_FILE" "$vision_domain" 3<<< "$admin_pass" <<'PY' || register_rc=$?
import ipaddress
import json
import os
import re
import sys
import time

(script_dir, name, address, worker_domain, reality_domain, port, admin_user,
 journal_path, state_path, vision_domain) = sys.argv[1:]
admin_password = os.fdopen(3, "r", encoding="utf-8").read().rstrip("\n")

if not name.strip() or len(name) > 64 or any(not character.isprintable() for character in name):
    raise SystemExit("Invalid node name; use a non-blank name of up to 64 characters without control characters.")
try:
    ipaddress.ip_address(address)
except ValueError as exc:
    raise SystemExit(f"Invalid worker IP address: {exc}") from exc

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

validate_domain(worker_domain)
validate_domain(reality_domain)
if worker_domain.lower().rstrip(".") == reality_domain.lower().rstrip("."):
    raise SystemExit("Worker and REALITY domains must be different.")
if vision_domain:
    validate_domain(vision_domain)
    if vision_domain.lower().rstrip(".") in (worker_domain.lower().rstrip("."), reality_domain.lower().rstrip(".")):
        raise SystemExit("XTLS domain must be distinct from Worker and REALITY domains.")
if not port.isdigit() or not 1 <= int(port) <= 65535:
    raise SystemExit("Invalid Node API port.")
if not admin_password:
    raise SystemExit("Panel admin password is missing; refusing node registration.")

sys.path.insert(0, script_dir)
from modules.api_client import (GoWaveClient, GoWaveNodeNameTaken, atomic_write_state,
                                confirmed_country, record_node_in_state)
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

client = GoWaveClient("http://127.0.0.1:3000")
client.login(admin_user, admin_password)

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
worker_primary_cert_dir = os.environ.get("GOWAVE_WORKER_PRIMARY_CERT_DIR") or f"/etc/letsencrypt/live/{worker_domain}"
x25519 = client.generate_x25519()
raw_config = client.compile_config_profile(
    f"GoWave Worker {name} Profile",
    reality_domain,
    x25519["privateKey"],
    public_key=x25519.get("publicKey"),
    vision_domain=vision_domain or None,
    panel_domain=worker_domain,
    primary_cert_dir=worker_primary_cert_dir,
    include_hysteria2=True,
)
profile = client.provision_config_profile(f"GoWave Worker {name} Profile", raw_config)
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
client.attach_squad_to_user("default-user", squad_uuid)
journal["entities"] = client.transaction_entities
write_journal_atomically(journal_path, journal)
host_uuids = client.provision_hosts(
    profile_uuid, inbounds, node_uuid, squad_uuid,
    worker_domain, reality_domain, name,
    vision_domain=vision_domain or None,
    known_host_uuids=previous_hosts,
    country=node_country,
)
journal["entities"] = client.transaction_entities
write_journal_atomically(journal_path, journal)

node_entry = {
    "name": name,
    "address": address,
    "port": int(port),
    "workerDomain": worker_domain,
    "realityDomain": reality_domain,
    "uuid": node_uuid,
    "profileUuid": profile_uuid,
    "hysteria2": {
        "enabled": True,
        "primaryDomain": worker_domain,
        "primaryCertDir": worker_primary_cert_dir,
        "port": int(os.environ.get("GOWAVE_HYSTERIA2_PORT") or 8443),
    },
}
if vision_domain:
    node_entry["visionDomain"] = vision_domain
if node_country:
    node_entry["country"] = node_country
if host_uuids:
    node_entry["hostUuids"] = list(host_uuids)
record_node_in_state(state_data, node_entry, existing_index)
atomic_write_state(state_data, state_path)

# Record that the local state and API entities are committed before remote dispatch.
journal["state"] = "NODE_ADD_VERIFYING"
journal["timestamp"] = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
write_journal_atomically(journal_path, journal)
PY
            if (( register_rc == 3 )); then
                # Nothing was written, so there is nothing to roll back.
                echo "Worker name refused; the Panel and this host were not changed." >&2
                return 1
            fi
            if (( register_rc != 0 )); then
                echo "Worker API registration failed; attempting action-aware API rollback." >&2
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
            if [[ -n "${worker_progress_host:-}" ]]; then
                ssh_bootstrap_phase_notice deployment "$worker_progress_host"
            fi
            local acme_test_ca_b64=""
            if [[ "${GOWAVE_ACME_TEST_MODE:-0}" == "1" && "${GOWAVE_ACME_SERVER:-}" == "$GOWAVE_ACME_TEST_ENDPOINT" ]]; then
                validate_acme_test_ca || return 1
                acme_test_ca_b64=$(base64 -w 0 "$GOWAVE_ACME_TEST_CA_FILE")
            fi
            local remote_rc=0 interactive_deployment=0
            if [[ -n "${worker_progress_host:-}" ]]; then
                interactive_deployment=1
            fi
            GOWAVE_WORKER_INTERACTIVE_DEPLOYMENT="$interactive_deployment" \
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
                GOWAVE_WORKER_LEASE_TOKEN="${GOWAVE_WORKER_LEASE_TOKEN:-}" \
                SSH_KNOWN_HOSTS="$known_hosts" "$SCRIPT_DIR/gowave-node-auto.sh" remote_payload "$ip" "$ssh_port" "$worker_domain" "$reality_domain" "$ssh_user" \
                | ssh_bootstrap_worker_progress "${worker_progress_host:-}" || remote_rc=$?
            if (( remote_rc != 0 )); then
                if (( interactive_deployment )) && (( remote_rc == 124 || remote_rc == 137 )); then
                    printf 'Worker %s: SSH deployment exceeded the 60-minute budget; remote completion is unconfirmed.\n' "$name" >&2
                fi
                echo "Remote Worker deployment failed; rolling back Worker host configuration and Panel API entities." >&2
                finalize_failed_node_add "$name" "$ip" "$ssh_port" \
                    "$worker_domain" "$reality_domain" "$ssh_user" "$acme_tx_id" || true
                return 1
            fi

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
                echo "CRITICAL: Worker deployment succeeded but the commit journal could not be persisted; compensating both sides." >&2
                finalize_failed_node_add "$name" "$ip" "$ssh_port" \
                    "$worker_domain" "$reality_domain" "$ssh_user" "$acme_tx_id" || true
                return 1
            fi
            if ! ACME_TX_ID="$acme_tx_id" SSH_KNOWN_HOSTS="$known_hosts" \
                GOWAVE_WORKER_LEASE_TOKEN="${GOWAVE_WORKER_LEASE_TOKEN:-}" \
                "$SCRIPT_DIR/gowave-node-auto.sh" remote_finalize "$ip" "$ssh_port" "$ssh_user"; then
                echo "WARNING: Worker '$name' is committed and deployed, but its ACME recovery snapshot could not be finalized; snapshot retained for manual cleanup." >&2
            fi
            echo "Worker '$name' successfully added and deployed."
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
            local worker_domain="${positional_args[1]:-}"
            local reality_domain="${positional_args[2]:-}"
            local ssh_user="${positional_args[3]:-root}"
            local ssh_port="${positional_args[4]:-22}"

            # The lock comes before the zero-argument answer, as it does for
            # `node add`: a command run while another mutation owns the pair is
            # refused by the lock, never by a usage hint. The argument and
            # privilege checks follow, so a non-root caller still learns what is
            # wrong with a value that would otherwise reach `ssh`.
            acquire_lock
            if [[ -z "$ip" || -z "$worker_domain" || -z "$reality_domain" ]]; then
                echo "Usage: gowave-auto.sh node rollback [--vision-domain <domain>] <worker-ip> <worker-domain> <reality-domain> [ssh-user] [ssh-port]" >&2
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
                echo "Error: invalid worker IP address." >&2
                return 2
            fi
            require_root "gowave-auto.sh node $subcmd" || return 1
            local known_hosts="${SSH_KNOWN_HOSTS:-/root/.ssh/known_hosts}"
            local panel_ip panel_ipv6
            panel_ip=$(resolve_panel_ipv4) || return 1
            panel_ipv6=$(resolve_panel_ipv6) || return 1
            local node_port=3002
            PANEL_IP="$panel_ip" PANEL_IPV6="$panel_ipv6" NODE_PORT="$node_port" SSH_KNOWN_HOSTS="$known_hosts" \
                VISION_DOMAIN="$vision_domain" \
                GOWAVE_WORKER_LEASE_TOKEN="${GOWAVE_WORKER_LEASE_TOKEN:-}" \
                "$SCRIPT_DIR/gowave-node-auto.sh" remote_rollback "$ip" "$ssh_port" "$worker_domain" "$reality_domain" "$ssh_user"
            ;;
        reapply)
            local name="${1:-}"
            local ssh_user="${2:-root}"
            local ssh_port="${3:-22}"

            require_root "gowave-auto.sh node reapply" || return 1
            acquire_lock
            if [[ -z "$name" ]]; then
                echo "Usage: gowave-auto.sh node reapply <worker-name> [ssh-user] [ssh-port]" >&2
                return 1
            fi
            if [[ ! -f "$STATE_FILE" ]]; then
                echo "Error: no state.json found; no Worker is registered to re-apply." >&2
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
nodes = json.load(open(state_path, encoding="utf-8")).get("nodes", [])
matches = [item for item in nodes if isinstance(item, dict) and item.get("name") == name]
if not matches:
    raise SystemExit(f"Worker name is not registered in state.json: {name}")
node = matches[0]
for field in ("address", "port", "workerDomain", "realityDomain"):
    if not node.get(field):
        raise SystemExit(f"state.json node '{name}' is missing {field}.")
print(f"address={node['address']}")
print(f"port={node['port']}")
print(f"worker_domain={node['workerDomain']}")
print(f"reality_domain={node['realityDomain']}")
print(f"vision_domain={node.get('visionDomain') or ''}")
PY
            ); then
                echo "Error: cannot re-apply Worker '$name': $identity_text" >&2
                return 1
            fi
            # Read by label: a name may legitimately be empty (a Worker without
            # Vision), and command substitution drops trailing empty lines.
            local ip="" node_port="" worker_domain="" reality_domain="" vision_domain=""
            while IFS='=' read -r key value; do
                case "$key" in
                    address) ip="$value" ;;
                    port) node_port="$value" ;;
                    worker_domain) worker_domain="$value" ;;
                    reality_domain) reality_domain="$value" ;;
                    vision_domain) vision_domain="$value" ;;
                esac
            done <<< "$identity_text"
            if [[ -z "$ip" || -z "$node_port" || -z "$worker_domain" || -z "$reality_domain" ]]; then
                echo "Error: state.json node '$name' did not yield its identity." >&2
                return 1
            fi
            if [[ ! "$node_port" =~ ^[0-9]+$ ]] || (( node_port < 1 || node_port > 65535 )); then
                echo "Error: state.json node '$name' carries an invalid port: $node_port" >&2
                return 1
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
                echo "Error: unable to extract the Worker secret; the host was not touched." >&2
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
            node_confirm_edge_migration "$name" "$worker_domain" "$reality_domain" \
                "$vision_domain" "$node_port" || migrate_rc=$?
            if (( migrate_rc == 3 )); then
                return 0
            elif (( migrate_rc != 0 )); then
                return "$migrate_rc"
            fi

            # The payload is streamed again instead of rebuilt: the Worker keeps
            # no copy of it, so this is the only path that reconverges a host
            # that is already installed.
            local acme_tx_id="worker_install_reapply_$(date +%s)_${BASHPID}"
            echo "Re-applying the Worker payload to '$name' ($ip:$ssh_port)..."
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
                GOWAVE_MIGRATE_EXISTING=yes \
                GOWAVE_WORKER_LEASE_TOKEN="${GOWAVE_WORKER_LEASE_TOKEN:-}" \
                SSH_KNOWN_HOSTS="$known_hosts" "$SCRIPT_DIR/gowave-node-auto.sh" remote_payload "$ip" "$ssh_port" "$worker_domain" "$reality_domain" "$ssh_user"; then
                echo "Error: re-applying Worker '$name' failed; its Panel registration is unchanged." >&2
                return 1
            fi
            if ! ACME_TX_ID="$acme_tx_id" SSH_KNOWN_HOSTS="$known_hosts" \
                GOWAVE_WORKER_LEASE_TOKEN="${GOWAVE_WORKER_LEASE_TOKEN:-}" \
                "$SCRIPT_DIR/gowave-node-auto.sh" remote_finalize "$ip" "$ssh_port" "$ssh_user"; then
                echo "WARNING: Worker '$name' was re-applied, but its ACME recovery snapshot could not be finalized." >&2
            fi
            echo "Worker '$name' re-applied."
            ;;
        *)
            echo "Usage: gowave-auto.sh node {add|list|reapply|rollback}"
            ;;
    esac
}

cmd_domain_change() {
    require_root "gowave-auto.sh domain-change" || return 1
    acquire_lock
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

    # A domain change repoints the Panel and REALITY names. The cover apex is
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
                "$snap_dir/panel-records.json" "$CREDENTIALS_FILE" <<'PY'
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
    read_admin_credentials,
)

state_path, credentials_path, snapshot_path = sys.argv[1:4]
with open(state_path, encoding="utf-8") as handle:
    state = json.load(handle)
if not isinstance(state, dict):
    raise SystemExit("state.json is not an object; refusing a rename it cannot record.")
identity = domain_change_identity(state)
credentials = read_admin_credentials(credentials_path)
if not credentials["username"] or not credentials["password"]:
    raise SystemExit(
        "the credentials file holds no administrative login; refusing a rename whose "
        "Host records cannot be captured."
    )
try:
    client = GoWaveClient("http://127.0.0.1:3000")
    client.login(credentials["username"], credentials["password"])
    captured = capture_domain_change_records(client, identity, snapshot_path)
except GoWaveAPIError as error:
    raise SystemExit(f"Error: {error}")
print(
    f"Captured {captured['hosts']} Host record(s) and {captured['profiles']} "
    f"compiled profile(s) this rename may rewrite."
)
PY
    then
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
    generate_stream_config "$new_panel_domain" "$new_reality_domain" "/etc/nginx/stream-enabled/gowave-stream.conf" "/proc/net/if_inet6" "" "$cover_domain" "$install_mode"
    generate_production_http_vhost "$new_panel_domain" "$new_reality_domain" "/etc/nginx/conf.d/gowave-http.conf" "/proc/net/if_inet6" "" "$cover_domain"
    generate_panel_https_vhost "$new_panel_domain"
    generate_decoy_vhost "$new_reality_domain" "/etc/nginx/conf.d/gowave-decoy.conf" nginx "$COVER_REALITY_ROOT" "$cover_domain"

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
    GoWaveAPIError, GoWaveClient, read_admin_credentials, rename_host_domains,
    rename_profile_domains,
)

state_path, credentials_path, identity_path, new_panel, new_reality, new_panel_live = sys.argv[1:7]
with open(identity_path, encoding="utf-8") as handle:
    identity = json.load(handle)
previous = identity["previous"]
credentials = read_admin_credentials(credentials_path)
if not credentials["username"] or not credentials["password"]:
    raise SystemExit(
        "the credentials file holds no administrative login; refusing a rename whose "
        "Panel records cannot be rewritten."
    )
try:
    client = GoWaveClient("http://127.0.0.1:3000")
    client.login(credentials["username"], credentials["password"])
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
    # The ownership record follows the rename: the same cover apex, the new
    # Panel and REALITY names. Vision is not part of this path and is not
    # claimed here either.
    record_domain_ownership "$STATE_FILE" master "$new_panel_domain" "$new_reality_domain" \
        "" "$cover_domain" "${GOWAVE_COVER_WWW:-no}" \
        || { rollback_domain_change "recording domain ownership failed"; return 1; }
    sed -i "s/^PANEL_DOMAIN=.*/PANEL_DOMAIN=$new_panel_domain/" "$GOWAVE_DIR/.env"
    sed -i "s|^SUB_PUBLIC_DOMAIN=.*|SUB_PUBLIC_DOMAIN=$new_panel_domain/api/sub|" "$GOWAVE_DIR/.env"
    # The saved login URL follows the rename and keeps the stored prefix; the
    # snapshot taken above carries the old file, so a failed change restores it.
    if [[ -r "$CREDENTIALS_FILE" ]] && grep -qs '^PANEL_LOGIN_URL=' "$CREDENTIALS_FILE"; then
        sed -i "s|^PANEL_LOGIN_URL=.*|PANEL_LOGIN_URL=$(panel_login_url "$new_panel_domain" "$(panel_env_base_path "$GOWAVE_DIR")")|" "$CREDENTIALS_FILE"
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
    GoWaveAPIError, GoWaveClient, read_admin_credentials, verify_domain_change,
)

state_path, credentials_path, identity_path, new_panel, new_reality = sys.argv[1:6]
with open(state_path, encoding="utf-8") as handle:
    state = json.load(handle)
with open(identity_path, encoding="utf-8") as handle:
    identity = json.load(handle)
credentials = read_admin_credentials(credentials_path)
if not credentials["username"] or not credentials["password"]:
    raise SystemExit(
        "the credentials file holds no administrative login; the persisted identity "
        "cannot be read back."
    )
try:
    client = GoWaveClient("http://127.0.0.1:3000")
    client.login(credentials["username"], credentials["password"])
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
    # Check if Panel service is active
    if ! systemctl is-active --quiet gowave.service 2>/dev/null; then
        return 2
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

    # This flow has an operator in front of it, so the Worker is asked where it
    # exits: the request leaves through the Worker's own outbound route, which is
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
    # or mutating the Worker.
    if ! wizard_verify_panel_api "$panel_domain"; then
        return 1
    fi

    # The same remote-node card the deployment asks, in the same order: primary
    # domain, REALITY camouflage, the XTLS toggle and its conditional domain, and
    # the SSH address last. The address is resolved and probed inside onboarding,
    # before any key is authorised.
    read -r -p "$(t menu.prompt.worker_domain)" wdom
    read -r -p "$(t menu.prompt.camouflage_domain)" rdom
    local node_vision=""
    if wizard_read_yes_no "$(tf wizard.vision.prompt "$wdom")" no; then
        node_vision=$(wizard_read_plan_hostname "$(t wizard.name.vision)" yes "$wdom $rdom") || return 1
    fi
    read -r -p "$(t menu.prompt.worker_ip)" wip

    # The same temporary-access onboarding the install runs: the operator types
    # the Worker's host-key fingerprint, the key is authorised with the password
    # and revoked when the registration ends. `node add` on its own cannot do
    # that — it requires the host key already pinned and key-only authentication.
    #
    # The outcome is this node's, not the Panel's: the Panel was installed
    # before this action and its state is untouched here. A registration the
    # Panel will not confirm is reported as what it is, never as a success.
    local record="" state="" first="" second="" add_rc=0 node_name=""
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
menu_action() {
    local -
    local code=0 err_trap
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
    fi
    menu_pause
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
            read -r -p "$(t menu.prompt.new_camouflage_domain)" nr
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
            printf 'Usage: gowave-auto.sh {status|health|install|node|channel|domain-change|backup|restore|uninstall|user links <id>|recover}\n' >&2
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
                    echo "Usage: gowave-auto.sh recover {--boot-files|--boot-provision}" >&2
                    exit 1
                    ;;
            esac
            ;;
        *)
            echo "Usage: gowave-auto.sh {status|health|install|node|channel|domain-change|backup|restore|uninstall|user links <id>|recover}"
            exit 1
            ;;
    esac
fi
