#!/usr/bin/env bash
# modules/node.sh - GoWave Node installation, configuration, and mTLS verification
set -Eeuo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# Sourced here as well as by the entrypoint so this module can be exercised on
# its own; every module tolerates a second sourcing.
source "$SCRIPT_DIR/modules/tempdir.sh"
source "$SCRIPT_DIR/modules/artifact.sh"
source "$SCRIPT_DIR/modules/xray_core.sh"
# The installer pin is read from its one table, and is never restated here.
source "$SCRIPT_DIR/modules/node_installer_pin.sh"
GOWAVE_NODE_INSTALL_DIR="/opt/gowave-node"
DEFAULT_NODE_PORT=3002
# The Node release this tree is written against, pinned for the same reason the
# Panel is: a deployment that follows `latest` changes under the operator between
# two runs, and on 2026-12-03 that happened — 1.1.6 became 1.1.7 overnight and the
# node stopped leaving the config the Panel sent at <runtime>/xray.json, handing it
# to Xray over its runtime socket instead. The acceptance cases read that config
# through the node's own /internal/get-config route for this release.
# `GOWAVE_NODE_VERSION=latest` stays the explicit opt-out, and a release moves the
# pin together with the matrix and the cases that depend on it.
GOWAVE_NODE_DEFAULT_VERSION="1.1.7"

extract_secret_key() {
    local gowave_dir="${1:-/opt/gowave}"
    local gowave_bin="$gowave_dir/gowave-server"

    if [[ ! -x "$gowave_bin" ]]; then
        echo "Error: GoWave binary $gowave_bin not found or not executable" >&2
        return 1
    fi

    local secret
    secret=$(cd "$gowave_dir" && GOWAVE_KEEP_ROOT_DB=1 "$gowave_bin" rescue --print-secret-key-raw </dev/null 2>/dev/null || true)
    secret="${secret//[[:space:]]/}"

    if [[ "$(id -u)" -eq 0 ]] && id -u gowave >/dev/null 2>&1; then
        local db_file
        for db_file in "$gowave_dir/gowave.db" "$gowave_dir/gowave.db-wal" "$gowave_dir/gowave.db-shm"; do
            [[ -f "$db_file" && ! -L "$db_file" ]] || continue
            chmod 0600 "$db_file" || true
            chown gowave:gowave "$db_file" || true
        done
    fi

    if [[ -z "$secret" ]]; then
        echo "Error: Failed to extract SECRET_KEY via rescue --print-secret-key-raw" >&2
        return 1
    fi

    # Print strictly the secret key to stdout
    printf '%s' "$secret"
}

ensure_pinned_xray_core() {
    local node_bin="${1:-$GOWAVE_NODE_INSTALL_DIR/gowave-node}"
    local core_bin="${2:-$GOWAVE_NODE_INSTALL_DIR/rw-core}"

    # "latest" is the shipped default: it means the core the node installation
    # already brought is the one to keep, not a version to reinstall.
    local requested="${XRAY_SERVER_VERSION:-}"
    if [[ -z "$requested" || "${requested,,}" == "latest" || "${requested,,}" == "vlatest" || ! -x "$node_bin" ]]; then
        return 0
    fi

    local expected_core cur_core
    expected_core="${requested#v}"
    cur_core=$("$core_bin" version 2>/dev/null || true)
    if core_version_matches "$cur_core" "$expected_core"; then
        return 0
    fi

    echo "Installing explicit Xray server version $XRAY_SERVER_VERSION..."
    if ! "$node_bin" core install --version "v$expected_core" -y 2>/dev/null && \
       ! "$node_bin" core install --version "$expected_core" -y 2>/dev/null; then
        echo "Error: Failed to install requested Xray server version $XRAY_SERVER_VERSION." >&2
        return 1
    fi
    cur_core=$("$core_bin" version 2>/dev/null || true)
    if core_version_matches "$cur_core" "$expected_core"; then
        return 0
    fi
    echo "Error: Xray server version mismatch after installation: expected $expected_core, got ${cur_core:-unknown}." >&2
    return 1
}

configure_node_env() {
    local target_dir="${1:-$GOWAVE_NODE_INSTALL_DIR}"
    local secret_key="$2"
    local node_port="${3:-$DEFAULT_NODE_PORT}"
    local env_file="$target_dir/.env"

    mkdir -p "$target_dir"
    (
        umask 077
        cat > "$env_file" <<EOF
# Managed by GoWave Auto NGINX
SECRET_KEY=$secret_key
NODE_PORT=$node_port
SNI_VERIFICATION=true
EOF
    )
    chmod 0600 "$env_file"
    echo "Configured $env_file with mode 0600."
}

deploy_node_systemd_dropins() {
    local node_port="${1:-$DEFAULT_NODE_PORT}"
    local dropin_dir="${2:-/etc/systemd/system/gowave-node.service.d}"

    mkdir -p "$dropin_dir"
    cat > "$dropin_dir/10-port.conf" <<EOF
[Service]
Environment="NODE_PORT=$node_port"
ExecStartPost=/usr/bin/env bash -c 'for i in {1..30}; do if ss -Hltn "sport = :$node_port" 2>/dev/null | grep -q "$node_port" || (: < /dev/tcp/127.0.0.1/$node_port) 2>/dev/null; then exit 0; fi; sleep 0.5; done; exit 1'
EOF

    if [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload --no-ask-password
    fi
    echo "Deployed $dropin_dir/10-port.conf."
}

node_binary_version() {
    local node_bin="${1:-$GOWAVE_NODE_INSTALL_DIR/gowave-node}"
    "$node_bin" version 2>/dev/null | awk 'NR == 1 {print $2}'
}

local_node_is_serving() {
    local node_port="${1:-$DEFAULT_NODE_PORT}"
    local expected="${2:-latest}"
    local node_bin="$GOWAVE_NODE_INSTALL_DIR/gowave-node"

    [[ "$(id -u)" -eq 0 ]] || return 1
    command -v systemctl >/dev/null 2>&1 || return 1
    command -v timeout >/dev/null 2>&1 || return 1
    [[ -x "$node_bin" ]] || return 1
    systemctl is-active --quiet gowave-node.service || return 1
    # A different port means the running service is not the one this install
    # would configure, so it has to go through the installer.
    grep -qx "NODE_PORT=$node_port" "$GOWAVE_NODE_INSTALL_DIR/.env" 2>/dev/null || return 1
    if [[ "$expected" != "latest" ]]; then
        local installed
        installed=$(node_binary_version "$node_bin")
        [[ "v${installed#v}" == "v${expected#v}" ]] || return 1
    fi
    # Only a node whose Xray core is serving counts as already installed: a
    # restarted node has to wait for the Panel to push a configuration again.
    timeout 20 "$node_bin" status --wait-ready >/dev/null 2>&1
}

# The installer this project installs is a named commit whose bytes are checked
# against a digest. The default path fetches that pin; the mutable branch below
# is reachable only through the operator's explicit opt-out. The defaults use
# `-` rather than `:-` so a caller that sets an empty pin asks for no pin and is
# refused, instead of silently inheriting the table it did not name.
GOWAVE_NODE_INSTALLER_COMMIT="${GOWAVE_NODE_INSTALLER_COMMIT-$GOWAVE_NODE_INSTALLER_PIN_COMMIT}"
GOWAVE_NODE_INSTALLER_SHA256="${GOWAVE_NODE_INSTALLER_SHA256-$GOWAVE_NODE_INSTALLER_PIN_SHA256}"
# The floating source is named once, so the warning and the fetch cannot point at
# two different branches.
GOWAVE_NODE_FLOATING_INSTALLER_BRANCH="main"
GOWAVE_NODE_FLOATING_INSTALLER_URL="https://raw.githubusercontent.com/aaaSaZaN/gowave-node/${GOWAVE_NODE_FLOATING_INSTALLER_BRANCH}/install.sh"

pinned_node_installer_url() {
    printf '%s\n' "https://raw.githubusercontent.com/aaaSaZaN/gowave-node/${GOWAVE_NODE_INSTALLER_COMMIT}/install.sh"
}

# The same file through a mirror that names the commit: jsDelivr serves a
# ``gh/<owner>/<repo>@<commit>`` path only from that commit's tree.
pinned_node_installer_urls() {
    pinned_node_installer_url
    printf '%s\n' "https://cdn.jsdelivr.net/gh/aaaSaZaN/gowave-node@${GOWAVE_NODE_INSTALLER_COMMIT}/install.sh"
}

# fetch_verified_artifact lives in modules/artifact.sh: the Panel release assets
# are delivered from the same mirrors and must be verified by the same rules.

validate_node_installer_pin() {
    if [[ ! "${GOWAVE_NODE_INSTALLER_COMMIT:-}" =~ ^[0-9a-fA-F]{40}$ ]]; then
        echo "Error: GOWAVE_NODE_INSTALLER_COMMIT must be a 40-character hex commit SHA." >&2
        return 1
    fi
    if [[ ! "${GOWAVE_NODE_INSTALLER_SHA256:-}" =~ ^[0-9a-fA-F]{64}$ ]]; then
        echo "Error: GOWAVE_NODE_INSTALLER_SHA256 must be a 64-character hex SHA-256 digest." >&2
        return 1
    fi
}

verify_node_installer_digest() {
    local installer="$1"
    if [[ -z "${GOWAVE_NODE_INSTALLER_SHA256:-}" ]]; then
        echo "Error: no pinned SHA-256 digest is available to verify $installer against." >&2
        return 1
    fi
    local actual_sha256
    actual_sha256=$(sha256sum "$installer" | awk '{print $1}')
    if [[ "$actual_sha256" != "$GOWAVE_NODE_INSTALLER_SHA256" ]]; then
        echo "Error: Node installer SHA256 mismatch: expected $GOWAVE_NODE_INSTALLER_SHA256, got $actual_sha256." >&2
        return 1
    fi
}

# The repository no longer vendors upstream install.sh: the pinned commit is the
# authority, and the fetched bytes must match its digest before any execution.
fetch_pinned_node_installer() {
    local dest="$1"
    validate_node_installer_pin || return 1
    local -a urls=()
    mapfile -t urls < <(pinned_node_installer_urls)
    fetch_verified_artifact "$dest" "Node installer" "${urls[@]}" "$GOWAVE_NODE_INSTALLER_SHA256" || return 1
    chmod 0700 -- "$dest"
}

# gowave-node resolves the Xray core through one HTTPS GET to api.github.com with
# a 10-second deadline and no retry of its own, so a single slow answer aborts the
# whole install after the Panel already serves. A repeat is the only repair such a
# hiccup has, while a configuration error would only print itself twice: the
# retry is therefore limited to failures whose own stderr names a network fault.
NODE_INSTALLER_ATTEMPTS=3
NODE_INSTALLER_RETRY_DELAYS=(10 30)
NODE_INSTALLER_NETWORK_FAULTS='context deadline exceeded|i/o timeout|TLS handshake timeout|Client\.Timeout|Temporary failure in name resolution|Could not resolve host|Connection reset by peer|Connection refused|network is unreachable|No route to host|502 Bad Gateway|503 Service Unavailable|504 Gateway Timeout'

node_installer_stderr_names_network_fault() {
    grep -Eqi "$NODE_INSTALLER_NETWORK_FAULTS" "$1"
}

# run_node_installer_with_retry INSTALLER SECRET_KEY NODE_PORT VERSION
#
# The installer's stderr is captured so the finished attempt can be classified;
# it is replayed to stderr at once, so both streams still reach the caller — and
# the caller's own evidence files — under the same names as before.
run_node_installer_with_retry() {
    local installer="$1"
    local secret_key="$2"
    local node_port="$3"
    local version="$4"
    local attempt=1 rc=0 workdir stdout_log stderr_log delay

    workdir=$(mktemp -d "/tmp/gowave-node-installer-XXXXXX")
    track_temp_dir "$workdir"
    while : ; do
        stdout_log="$workdir/attempt-$attempt.stdout.log"
        stderr_log="$workdir/attempt-$attempt.stderr.log"
        rc=0
        if ! (
            export SECRET_KEY="$secret_key"
            export NODE_PORT="$node_port"
            export GOWAVE_NODE_VERSION="$version"
            bash "$installer" </dev/null
        ) 2>"$stderr_log" | tee "$stdout_log"; then
            rc=${PIPESTATUS[0]}
        fi
        cat "$stderr_log" >&2 || true
        if (( rc == 0 )); then
            break
        fi
        if (( attempt >= NODE_INSTALLER_ATTEMPTS )) ||
            ! node_installer_stderr_names_network_fault "$stderr_log"; then
            break
        fi
        delay=${NODE_INSTALLER_RETRY_DELAYS[$(( attempt - 1 ))]}
        echo "GoWave Node installer failed on a network fault (exit $rc); retrying in ${delay}s (attempt $(( attempt + 1 )) of $NODE_INSTALLER_ATTEMPTS)..."
        sleep "$delay"
        attempt=$(( attempt + 1 ))
    done
    release_temp_dir "$workdir"
    return "$rc"
}

# The Node API port must be denied by the running policy before anything starts
# the Node. `ufw deny` written while UFW is inactive reports success and protects
# nothing, so this asserts the host's own ruleset instead of writing a rule that
# cannot act — the install applies the whole role policy before the certificate
# step and this is the read-back that the Node step can rely on.
assert_node_port_denied() {
    local node_port="${1:-3002}"

    if ! command -v ufw >/dev/null 2>&1; then
        echo "Error: ufw is not installed, so the Node API port $node_port/tcp cannot be isolated." >&2
        return 1
    fi
    local status
    status=$(ufw status 2>/dev/null) || status=""
    if [[ "$(head -n 1 <<< "$status")" != *active* ]]; then
        echo "Error: UFW is not active, so a deny on $node_port/tcp would protect nothing; the role policy must be in force before the Node starts." >&2
        return 1
    fi
    if ! grep -qE "^${node_port}/tcp[[:space:]]+DENY" <<< "$status"; then
        echo "Error: the running policy carries no deny for $node_port/tcp." >&2
        return 1
    fi
    return 0
}


install_local_node() {
    local secret_key="$1"
    local node_port="${2:-$DEFAULT_NODE_PORT}"
    local upstream_installer="${3:-}"
    local bundled_installer="$SCRIPT_DIR/sources/gowave-node/install.sh"
    local fetched_installer=""
    # The digest-verified pin is the install path, not an option: a floating
    # fetch of the mutable branch executes an unverified root script, so it is
    # reachable only through the operator's explicit opt-out. The manager never
    # sets that switch; GOWAVE_NODE_REQUIRE_PINNED_INSTALLER and its legacy name
    # stay accepted because a caller that pinned the installer still gets one.
    local allow_floating_installer="${GOWAVE_NODE_ALLOW_FLOATING_INSTALLER:-0}"
    case "$allow_floating_installer" in
        0|1) ;;
        *)
            echo "Error: GOWAVE_NODE_ALLOW_FLOATING_INSTALLER must be 0 or 1, got '$allow_floating_installer'." >&2
            return 1
            ;;
    esac
    local require_pinned_installer=1
    if [[ "$allow_floating_installer" == "1" ]]; then
        require_pinned_installer=0
        echo "Warning: GOWAVE_NODE_ALLOW_FLOATING_INSTALLER=1 — the GoWave Node installer is taken from the mutable '$GOWAVE_NODE_FLOATING_INSTALLER_BRANCH' branch ($GOWAVE_NODE_FLOATING_INSTALLER_URL) and is not digest-verified." >&2
        echo "Recorded: GOWAVE_NODE_INSTALLER_OVERRIDE=floating branch=$GOWAVE_NODE_FLOATING_INSTALLER_BRANCH url=$GOWAVE_NODE_FLOATING_INSTALLER_URL" >&2
    fi

    echo "Orchestrating local GoWave Node installation (port $node_port)..."

    # Fail closed before the installer runs: the port has to be denied by the
    # running policy, not by a rule this step writes after the fact.
    assert_node_port_denied "$node_port" || return 1

    if [[ -n "$upstream_installer" && ! -f "$upstream_installer" ]]; then
        echo "Error: GoWave Node installer not found: $upstream_installer" >&2
        return 1
    fi

    # A developer checkout may still carry the pinned installer as a local bundle.
    if [[ -z "$upstream_installer" && -f "$bundled_installer" ]]; then
        upstream_installer="$bundled_installer"
    fi

    if [[ -n "$upstream_installer" ]]; then
        verify_node_installer_digest "$upstream_installer" || return 1
    elif [[ "$require_pinned_installer" == "1" ]]; then
        validate_node_installer_pin || return 1
    fi

    local normalized_node_ver="${GOWAVE_NODE_VERSION:-${GOWAVE_NODE_DEFAULT_VERSION:-latest}}"
    if [[ "$normalized_node_ver" != "latest" && "$normalized_node_ver" != v* ]]; then
        normalized_node_ver="v$normalized_node_ver"
    fi

    # A repeated install finds the node its predecessor left running. Running the
    # upstream installer again restarts that node, which drops the Xray
    # configuration the Panel pushed, and the Panel only pushes it again when the
    # node answers as offline. Keeping a serving node untouched is what makes a
    # repeated install a no-op for the traffic plane.
    local node_restart_required=1
    if local_node_is_serving "$node_port" "$normalized_node_ver"; then
        node_restart_required=0
        echo "Local GoWave Node already serves $normalized_node_ver on port $node_port; keeping the running service."
    fi

    if (( node_restart_required == 1 )); then
        # Place the pinned core before the installer runs: an executable rw-core
        # is what makes install.sh skip its own api.github.com core purchase.
        install_pinned_xray_core "$GOWAVE_NODE_INSTALL_DIR" || return 1

        # Resolve the pinned installer only when the node actually has to restart,
        # so a serving node never triggers a pointless download.
        if [[ -z "$upstream_installer" && "$require_pinned_installer" == "1" ]]; then
            if ! fetched_installer=$(mktemp "/tmp/gowave-node-install-XXXXXX.sh"); then
                echo "Error: cannot create a temporary file for the pinned installer." >&2
                return 1
            fi
            if ! fetch_pinned_node_installer "$fetched_installer"; then
                rm -f "$fetched_installer"
                return 1
            fi
            upstream_installer="$fetched_installer"
        fi

        if [[ -n "$upstream_installer" ]]; then
            # SECRET_KEY and NODE_PORT reach the installer strictly by environment.
            local installer_rc=0
            run_node_installer_with_retry "$upstream_installer" "$secret_key" "$node_port" "$normalized_node_ver" || installer_rc=$?
            if [[ -n "$fetched_installer" ]]; then
                rm -f "$fetched_installer"
            fi
            (( installer_rc == 0 )) || return "$installer_rc"
        else
            echo "Fetching upstream gowave-node installer..."
            (
                export SECRET_KEY="$secret_key"
                export NODE_PORT="$node_port"
                export GOWAVE_NODE_VERSION="$normalized_node_ver"
                local tmp_inst installer_rc=0
                if ! tmp_inst=$(mktemp "/tmp/gowave-node-install-XXXXXX.sh"); then
                    echo "Fatal: could not create a temporary file for the installer." >&2
                    exit 1
                fi
                # The removal is on every path: a failing installer is exactly
                # the run whose exec is not the end of this subshell, and the
                # `|| rc` keeps errexit from leaving before the file is gone.
                if curl -fsSL "$GOWAVE_NODE_FLOATING_INSTALLER_URL" -o "$tmp_inst" \
                    && chmod 0700 "$tmp_inst" \
                    && bash "$tmp_inst" </dev/null; then
                    installer_rc=0
                else
                    installer_rc=$?
                fi
                rm -f "$tmp_inst"
                exit "$installer_rc"
            )
        fi
        ensure_pinned_geodata "$GOWAVE_NODE_INSTALL_DIR" || return 1
    fi

    # Ensure hardening and port configuration in .env and drop-in
    configure_node_env "$GOWAVE_NODE_INSTALL_DIR" "$secret_key" "$node_port"
    deploy_node_systemd_dropins "$node_port"

    # Install pinned Xray core version if explicitly configured and mismatched
    ensure_pinned_xray_core "$GOWAVE_NODE_INSTALL_DIR/gowave-node" "$GOWAVE_NODE_INSTALL_DIR/rw-core" || return 1

    if (( node_restart_required == 1 )) && [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
        systemctl restart --no-ask-password gowave-node.service || true
    fi
    echo "Local GoWave Node installed and hardened on port $node_port."
}

verify_node_mtls_health() {
    local secret_b64="$1"
    local node_port="${2:-$DEFAULT_NODE_PORT}"
    local host="${3:-127.0.0.1}"
    local mode="${4:-full}"

    echo "Verifying mTLS 1.3 handshake with HKDF-derived SNI on $host:$node_port..."
    local verifier_py="$SCRIPT_DIR/modules/verify_node_mtls.py"
    if [[ ! -f "$verifier_py" ]]; then
        verifier_py="$(dirname "${BASH_SOURCE[0]}")/verify_node_mtls.py"
    fi

    # Pass secret key strictly over standard input (zero-leak argv compliance)
    printf '%s' "$secret_b64" | python3 "$verifier_py" \
        --host "$host" \
        --port "$node_port" \
        --mode "$mode"
}

resolve_node_assets_dir() {
    local node_dir="${1:-$GOWAVE_NODE_INSTALL_DIR}"
    local systemd_dir="${2:-${GOWAVE_SYSTEMD_DIR:-/etc/systemd/system}}"

    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$node_dir" "$systemd_dir" <<'PY'
from pathlib import Path
import re
import sys

node_dir = Path(sys.argv[1])
systemd_dir = Path(sys.argv[2])
resolved = ""

def parse_asset_from_env_line(line: str) -> str:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return ""
    if stripped.startswith("Environment="):
        stripped = stripped[len("Environment="):].strip().strip('"').strip("'")
    match = re.search(r'(?:^|\s)XRAY_LOCATION_ASSET=(?:"([^"]*)"|\x27([^\x27]*)\x27|([^\s"]+))', stripped)
    if not match:
        return ""
    for grp in match.groups():
        if grp:
            return grp.strip()
    return ""

env_file = node_dir / ".env"
if env_file.is_file() and not env_file.is_symlink():
    for raw in env_file.read_text(encoding="utf-8", errors="replace").splitlines():
        val = parse_asset_from_env_line(raw)
        if val:
            resolved = val

unit_files = [systemd_dir / "gowave-node.service"]
dropin_dir = systemd_dir / "gowave-node.service.d"
if dropin_dir.is_dir():
    unit_files.extend(sorted(dropin_dir.glob("*.conf")))
for uf in unit_files:
    if uf.is_file() and not uf.is_symlink():
        for raw in uf.read_text(encoding="utf-8", errors="replace").splitlines():
            val = parse_asset_from_env_line(raw)
            if val:
                resolved = val

print(resolved or str(node_dir))
PY
}

node_env_has_external_geodata_urls() {
    local env_file="${1:-$GOWAVE_NODE_INSTALL_DIR/.env}"
    [[ -e "$env_file" ]] || return 0
    if [[ -L "$env_file" || ! -f "$env_file" ]]; then
        echo "Error: Node env file is unsafe: $env_file" >&2
        return 1
    fi
    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$env_file" <<'PY'
from pathlib import Path
import sys

env_path = Path(sys.argv[1])
for raw in env_path.read_text(encoding="utf-8", errors="replace").splitlines():
    line = raw.strip()
    if not line or line.startswith("#") or "=" not in line:
        continue
    k, v = line.split("=", 1)
    k = k.strip()
    v = v.strip().strip('"').strip("'")
    if k in ("GEOIP_URL", "GEOSITE_URL") and v:
        print(f"Error: external {k} is configured in {env_path}; refusing managed geodata operation.", file=sys.stderr)
        sys.exit(1)
PY
}

_with_node_geodata_lock() {
    local lock_file="${GOWAVE_NODE_GEODATA_LOCK_FILE:-/var/lib/gowave-node/geodata-refresh/geodata.lock}"
    local lock_dir
    lock_dir="$(dirname "$lock_file")"
    if [[ -L "$lock_dir" ]]; then
        echo "Error: Geodata lock directory $lock_dir is a symlink." >&2
        return 1
    fi
    mkdir -p "$lock_dir"
    if [[ -L "$lock_file" ]] || [[ -e "$lock_file" && ! -f "$lock_file" ]]; then
        echo "Error: Geodata lock path $lock_file is unsafe." >&2
        return 1
    fi
    ( umask 0177; : >> "$lock_file" )
    chmod 0600 "$lock_file" 2>/dev/null || true
    exec 8>>"$lock_file"
    if ! flock -n 8; then
        echo "Error: Another geodata refresh, backup, or profile operation holds $lock_file." >&2
        return 1
    fi
    "$@"
}

_verify_local_node_candidate_locked() {
    local candidate_json="$1"
    local preset="${2:-off}"
    local node_dir="${3:-$GOWAVE_NODE_INSTALL_DIR}"
    local repair_geodata="${4:-0}"
    local core_bin="$node_dir/rw-core"

    if [[ -z "$candidate_json" || -L "$candidate_json" || ! -f "$candidate_json" ]]; then
        echo "Error: Candidate config file is missing or unsafe: $candidate_json" >&2
        return 1
    fi
    if [[ ! -x "$core_bin" ]]; then
        echo "Error: GoWave Node core binary $core_bin is missing or not executable." >&2
        return 1
    fi

    node_env_has_external_geodata_urls "$node_dir/.env" || return 1

    local core_ver
    core_ver=$("$core_bin" version </dev/null 2>/dev/null || true)
    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.server_routing_runtime check-core \
        --preset "$preset" --core-version-output "$core_ver" >/dev/null || return 1

    local assets_dir
    assets_dir=$(resolve_node_assets_dir "$node_dir") || return 1
    if [[ ! -d "$assets_dir" || -L "$assets_dir" ]]; then
        if [[ "$repair_geodata" == "1" && ! -L "$assets_dir" ]]; then
            mkdir -p "$assets_dir"
        else
            echo "Error: Geodata assets directory is missing or unsafe: $assets_dir" >&2
            return 1
        fi
    fi

    if [[ "$repair_geodata" == "1" ]]; then
        ensure_pinned_geodata "$assets_dir" || return 1
    fi

    local fname
    for fname in geosite.dat geoip.dat; do
        local fpath="$assets_dir/$fname"
        if [[ -L "$fpath" || ! -f "$fpath" || ! -r "$fpath" ]]; then
            echo "Error: Required geodata file missing or unsafe: $fpath" >&2
            return 1
        fi
    done

    verify_geodata_categories "$core_bin" "$assets_dir" || return 1

    local test_err=""
    if ! test_err=$(XRAY_LOCATION_ASSET="$assets_dir" "$core_bin" run -test -config "$candidate_json" </dev/null 2>&1); then
        echo "Error: rw-core run -test failed for candidate profile:" >&2
        printf '%s\n' "$test_err" >&2
        return 1
    fi
    return 0
}

verify_local_node_candidate_config() {
    local candidate_json="$1"
    local preset="${2:-off}"
    local node_dir="${3:-$GOWAVE_NODE_INSTALL_DIR}"
    local repair_geodata="${4:-0}"
    (
        _with_node_geodata_lock _verify_local_node_candidate_locked "$candidate_json" "$preset" "$node_dir" "$repair_geodata"
    )
}

verify_local_node_runtime_readback() {
    local expected_json="$1"
    local timeout_s="${2:-60}"
    local runtime_dir="${3:-${GOWAVE_NODE_RUNTIME_DIR:-/run/gowave-node}}"

    if [[ -z "$expected_json" || -L "$expected_json" || ! -f "$expected_json" ]]; then
        echo "Error: Expected runtime config file is missing or unsafe: $expected_json" >&2
        return 1
    fi
    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -m modules.server_routing_runtime readback \
        --runtime-dir "$runtime_dir" --timeout "$timeout_s" < "$expected_json"
}

_install_local_geodata_timer_locked() {
    local node_dir="${1:-$GOWAVE_NODE_INSTALL_DIR}"
    local systemd_dir="${2:-${GOWAVE_SYSTEMD_DIR:-/etc/systemd/system}}"
    local lib_dir="${3:-${GOWAVE_GEODATA_LIB_DIR:-/usr/local/lib/gowave-node}}"
    local state_dir="${4:-${GOWAVE_NODE_GEODATA_STATE_DIR:-/var/lib/gowave-node/geodata-refresh}}"
    local runtime_dir="${5:-${GOWAVE_NODE_RUNTIME_DIR:-/run/gowave-node}}"
    local executor_src="$SCRIPT_DIR/modules/geodata_refresh.py"
    local executor_dst="$lib_dir/geodata_refresh.py"

    if [[ ! -f "$executor_src" ]]; then
        echo "Error: Geodata refresh executor not found: $executor_src" >&2
        return 1
    fi

    local assets_dir
    assets_dir=$(resolve_node_assets_dir "$node_dir" "$systemd_dir") || return 1

    if [[ "${GOWAVE_GEODATA_TIMER_SKIP_READY_CHECK:-0}" != "1" ]]; then
        if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$assets_dir" "$runtime_dir" <<'PY'
import os
from pathlib import Path
import sys
import time

from modules.geodata_refresh import GeodataRefreshError, check_hot_reload_ready, read_node_internal_config

assets_dir, runtime_dir = Path(sys.argv[1]), Path(sys.argv[2])
timeout_sec = max(0.0, float(os.environ.get("GOWAVE_GEODATA_TIMER_READY_TIMEOUT_SEC", "15")))
interval_sec = max(0.05, float(os.environ.get("GOWAVE_GEODATA_TIMER_READY_INTERVAL_SEC", "1.0")))
deadline = time.monotonic() + timeout_sec
while True:
    try:
        live_cfg = read_node_internal_config(runtime_dir)
        check_hot_reload_ready(assets_dir, live_cfg)
        break
    except GeodataRefreshError as exc:
        if time.monotonic() >= deadline:
            print(f"Error: {exc}", file=sys.stderr)
            sys.exit(1)
        time.sleep(min(interval_sec, max(0.01, deadline - time.monotonic())))
PY
        then
            return 1
        fi
    fi

    mkdir -p "$lib_dir" "$systemd_dir" "$state_dir"
    local tmp_exec tmp_svc tmp_tmr
    tmp_exec=$(mktemp "$lib_dir/.geodata_refresh.py.XXXXXX") || return 1
    cp "$executor_src" "$tmp_exec"
    chmod 0755 "$tmp_exec"
    sync "$tmp_exec" 2>/dev/null || true
    mv -f "$tmp_exec" "$executor_dst"

    tmp_svc=$(mktemp "$systemd_dir/.gowave-geodata-refresh.service.XXXXXX") || return 1
    tmp_tmr=$(mktemp "$systemd_dir/.gowave-geodata-refresh.timer.XXXXXX") || return 1
    PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$executor_dst" "$tmp_svc" "$tmp_tmr" <<'PY'
from pathlib import Path
import sys
from modules.geodata_refresh import render_systemd_service, render_systemd_timer

exec_dst, svc_out, tmr_out = sys.argv[1:4]
Path(svc_out).write_text(render_systemd_service(exec_dst), encoding="utf-8")
Path(tmr_out).write_text(render_systemd_timer(), encoding="utf-8")
PY
    chmod 0644 "$tmp_svc" "$tmp_tmr"
    mv -f "$tmp_svc" "$systemd_dir/gowave-geodata-refresh.service"
    mv -f "$tmp_tmr" "$systemd_dir/gowave-geodata-refresh.timer"

    local sentinel="$state_dir/timer-initialized"
    local sys_cmd="${GOWAVE_SYSTEMCTL_BIN:-}"
    if [[ -z "$sys_cmd" ]] && [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
        sys_cmd="systemctl"
    fi
    if [[ -n "$sys_cmd" ]]; then
        "$sys_cmd" daemon-reload --no-ask-password 2>/dev/null || "$sys_cmd" daemon-reload 2>/dev/null || true
        if [[ -f "$sentinel" ]]; then
            local enabled_state=""
            enabled_state=$("$sys_cmd" is-enabled gowave-geodata-refresh.timer 2>/dev/null || true)
            case "$enabled_state" in
                disabled|masked)
                    echo "Preserving manual disable/mask state of gowave-geodata-refresh.timer."
                    return 0
                    ;;
            esac
        fi
        "$sys_cmd" enable --now --no-ask-password gowave-geodata-refresh.timer 2>/dev/null || \
            "$sys_cmd" enable --now gowave-geodata-refresh.timer || return 1
    fi

    if [[ ! -f "$sentinel" ]]; then
        date -u +%Y-%m-%dT%H:%M:%SZ > "$sentinel"
        chmod 0644 "$sentinel"
    fi
}

install_local_geodata_refresh_timer() {
    local node_dir="${1:-$GOWAVE_NODE_INSTALL_DIR}"
    local systemd_dir="${2:-${GOWAVE_SYSTEMD_DIR:-/etc/systemd/system}}"
    local lib_dir="${3:-${GOWAVE_GEODATA_LIB_DIR:-/usr/local/lib/gowave-node}}"
    local state_dir="${4:-${GOWAVE_NODE_GEODATA_STATE_DIR:-/var/lib/gowave-node/geodata-refresh}}"
    local runtime_dir="${5:-${GOWAVE_NODE_RUNTIME_DIR:-/run/gowave-node}}"
    (
        _with_node_geodata_lock _install_local_geodata_timer_locked \
            "$node_dir" "$systemd_dir" "$lib_dir" "$state_dir" "$runtime_dir"
    )
}

remove_local_geodata_refresh_timer() {
    local systemd_dir="${1:-${GOWAVE_SYSTEMD_DIR:-/etc/systemd/system}}"
    local lib_dir="${2:-${GOWAVE_GEODATA_LIB_DIR:-/usr/local/lib/gowave-node}}"
    local state_dir="${3:-${GOWAVE_NODE_GEODATA_STATE_DIR:-/var/lib/gowave-node/geodata-refresh}}"
    local sys_cmd="${GOWAVE_SYSTEMCTL_BIN:-}"
    if [[ -z "$sys_cmd" ]] && [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
        sys_cmd="systemctl"
    fi
    if [[ -n "$sys_cmd" ]]; then
        "$sys_cmd" stop --no-ask-password gowave-geodata-refresh.timer gowave-geodata-refresh.service 2>/dev/null || \
            "$sys_cmd" stop gowave-geodata-refresh.timer gowave-geodata-refresh.service 2>/dev/null || true
        "$sys_cmd" disable --no-ask-password gowave-geodata-refresh.timer 2>/dev/null || \
            "$sys_cmd" disable gowave-geodata-refresh.timer 2>/dev/null || true
    fi
    rm -f -- \
        "$systemd_dir/gowave-geodata-refresh.timer" \
        "$systemd_dir/gowave-geodata-refresh.service" \
        "$lib_dir/geodata_refresh.py" \
        "$state_dir/timer-initialized"
    if [[ -n "$sys_cmd" ]]; then
        "$sys_cmd" daemon-reload --no-ask-password 2>/dev/null || "$sys_cmd" daemon-reload 2>/dev/null || true
    fi
}
