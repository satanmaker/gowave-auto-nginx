#!/usr/bin/env bash
set -Eeuo pipefail

GOWAVE_PINNED_NGINX_VERSION="1.30.9"

install_pinned_nginx() (
    # The Node payload runs with umask 077; APT verifies Signed-By as _apt, so
    # the public key, the source list and the index must be world-readable.
    umask 022
    local distro="$1" codename="$2"
    local fingerprint=8540A6F18833A80E9C1653A42FD21310B49F6B46
    local arch version installed scratch apt_uri config available
    local nginx_bin="${NGINX_BINARY:-/usr/sbin/nginx}"
    local apt_options=()
    case "$distro:$codename" in
        debian:bookworm|debian:trixie|ubuntu:noble|ubuntu:resolute) ;;
        *) echo "Error: No approved NGINX repository for $distro/$codename." >&2; return 1 ;;
    esac
    arch=$(dpkg --print-architecture) || return 1
    case "$arch" in
        amd64|arm64) ;;
        *) echo "Error: No approved NGINX package for $codename/$arch." >&2; return 1 ;;
    esac
    version="${GOWAVE_PINNED_NGINX_VERSION}-1~${codename}"
    installed=$(dpkg-query -W -f='${Version}' nginx 2>/dev/null) || installed=""
    if [[ -n "$installed" ]] && dpkg --compare-versions "$installed" gt "$version"; then
        echo "Error: Refusing to downgrade installed NGINX $installed to $version." >&2
        return 1
    fi

    scratch=$(mktemp -d) || return 1
    # The body is one subshell, so this EXIT trap fires on every return path and
    # keeps the module usable in the Node payload, which ships without
    # modules/tempdir.sh.
    trap 'rm -rf -- "$scratch"' EXIT
    # APT's sandbox must be able to traverse the workspace to read Signed-By.
    chmod 0755 "$scratch" || return 1
    mkdir -m 0700 "$scratch/gnupg" || return 1
    mkdir -m 0755 "$scratch/lists" || return 1
    curl --proto '=https' --fail --silent --show-error --location --max-time 60 \
        --retry 3 --retry-delay 2 --retry-all-errors --retry-max-time 90 --connect-timeout 15 \
        https://nginx.org/keys/nginx_signing.key -o "$scratch/vendor.asc" || return 1
    gpg --batch --homedir "$scratch/gnupg" --import "$scratch/vendor.asc" || return 1
    gpg --batch --homedir "$scratch/gnupg" --export "$fingerprint" > "$scratch/vendor.gpg" || return 1
    [[ -s "$scratch/vendor.gpg" ]] || { echo 'Error: Approved NGINX signing key not found.' >&2; return 1; }
    chmod 0644 "$scratch/vendor.gpg" || return 1

    apt_uri="https://nginx.org/packages/${distro}/"
    printf 'deb [arch=%s signed-by=%s] %s %s nginx\n' \
        "$arch" "$scratch/vendor.gpg" "$apt_uri" "$codename" > "$scratch/vendor.list" || return 1
    # A re-apply over a serving Node must not fail on one dropped connection to
    # the vendor: the refresh, the download and the install are the same
    # authenticated fetch, so the retry budget belongs to all of them. Exhausting
    # it is still a refusal, and still no distribution fallback.
    apt_options=(-o "Dir::Etc::sourcelist=$scratch/vendor.list" -o Dir::Etc::sourceparts=-
                 -o "Dir::State::lists=$scratch/lists" -o Dir::Cache::pkgcache= -o Dir::Cache::srcpkgcache=
                 -o Acquire::AllowInsecureRepositories=false -o Acquire::AllowDowngradeToInsecureRepositories=false
                 -o Acquire::Retries=5 -o Acquire::http::Timeout=30 -o Acquire::https::Timeout=30)
    apt-get "${apt_options[@]}" -o APT::Update::Error-Mode=any update -qq </dev/null || {
        echo "Error: Could not authenticate or refresh the official NGINX repository for $codename." >&2
        return 1
    }
    available=$(apt-cache "${apt_options[@]}" madison nginx) || {
        echo "Error: Could not read the authenticated NGINX package index for $codename." >&2
        return 1
    }
    if ! awk -F'|' -v version="$version" -v uri="${apt_uri%/}" '
        { gsub(/^[[:space:]]+|[[:space:]]+$/, "", $2); if ($2 == version && index($3, uri)) found=1 }
        END { exit !found }
    ' <<< "$available"; then
        # The currently tracked distro revisions do not have a confirmed fix for CVE-2026-132779.
        echo "Error: Official NGINX $version is unavailable and no distribution fallback is approved." >&2
        return 1
    fi
    (
        cd "$scratch" && apt-get "${apt_options[@]}" download "nginx:${arch}=${version}" </dev/null
    ) || return 1
    local packages=("$scratch"/nginx_*.deb)
    [[ "${#packages[@]}" -eq 1 && -f "${packages[0]}" ]] || return 1
    if [[ "$(dpkg-deb -f "${packages[0]}" Package)" != nginx ||
          "$(dpkg-deb -f "${packages[0]}" Version)" != "$version" ||
          "$(dpkg-deb -f "${packages[0]}" Architecture)" != "$arch" ]]; then
        echo "Error: Downloaded NGINX package does not match the approved identity: $version/$arch." >&2
        return 1
    fi

    if [[ "$installed" != "$version" ]] ||
        ! (dpkg-deb --fsys-tarfile "${packages[0]}" | tar -xOf - ./usr/sbin/nginx | cmp -s - "$nginx_bin"); then
        if [[ -f /etc/nginx/nginx.conf && -x "$nginx_bin" ]]; then
            "$nginx_bin" -t -c /etc/nginx/nginx.conf </dev/null >/dev/null || {
                echo "Error: Current NGINX configuration failed 'nginx -t' with the running binary; refusing package change." >&2
                return 1
            }
            dpkg-deb --fsys-tarfile "${packages[0]}" | tar -xOf - ./usr/sbin/nginx > "$scratch/candidate-nginx" || return 1
            chmod 0755 "$scratch/candidate-nginx" || return 1
            "$scratch/candidate-nginx" -t -c /etc/nginx/nginx.conf </dev/null >/dev/null || {
                echo "Error: Current NGINX configuration failed 'nginx -t' with candidate NGINX $version; refusing package change." >&2
                return 1
            }
        fi
        # `--no-remove` cannot be used here: the official `nginx` Conflicts with
        # and Replaces `nginx-common`/`nginx-core`, so removing the distribution
        # packages is the install, not an unwanted side effect.
        DEBIAN_FRONTEND=noninteractive apt-get -y --no-install-recommends \
            -o Dpkg::Options::=--force-confold install --reinstall "${packages[0]}" </dev/null || return 1
    fi
    if [[ "$(dpkg-query -W -f='${Status} ${Version}' nginx 2>/dev/null)" != "install ok installed $version" ]] ||
        ! dpkg-deb --fsys-tarfile "${packages[0]}" | tar -xOf - ./usr/sbin/nginx | cmp -s - "$nginx_bin"; then
        echo "Error: Installed NGINX does not match the authenticated package $version." >&2
        return 1
    fi
    config="$("$nginx_bin" -V 2>&1)" || return 1
    if [[ " $config " != *' --with-stream '* || " $config " != *' --with-stream_ssl_preread_module '* ]]; then
        echo "Error: NGINX $version lacks the required static Stream SNI support." >&2
        return 1
    fi
    printf 'Verified official NGINX %s (%s, Stream SNI).\n' "$version" "$arch"
)

verify_nginx_running_binary() {
    local expected_bin="${1:-${NGINX_BINARY:-/usr/sbin/nginx}}"
    local timeout_s="${2:-30}"
    python3 - "$expected_bin" "$timeout_s" <<'PY'
import http.client
import os
from pathlib import Path
import re
import socket
import ssl
import sys
import time


def verify_https():
    root = Path('/etc/nginx/conf.d')
    config = root / 'gowave-panel.conf'
    if not config.is_file():
        config = root / 'gowave-node-https.conf'
    text = config.read_text(encoding='utf-8')
    name = re.search(r'^\s*server_name\s+([^;\s]+);', text, re.M)
    cert = re.search(r'^\s*ssl_certificate\s+([^;\s]+);', text, re.M)
    if not name or not cert:
        raise ValueError(f'No managed TLS virtual host in {config}')
    domain = name.group(1)
    path = '/api/system/health' if config.name == 'gowave-panel.conf' else '/'
    context = ssl.create_default_context(cafile=cert.group(1))
    context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
    with socket.create_connection(('127.0.0.1', 443), timeout=3) as raw:
        with context.wrap_socket(raw, server_hostname=domain) as tls:
            tls.sendall(f'GET {path} HTTP/1.1\r\nHost: {domain}\r\nConnection: close\r\n\r\n'.encode('ascii'))
            with http.client.HTTPResponse(tls) as response:
                response.begin()
                if response.status != 200:
                    raise ValueError(f'{domain}{path} returned HTTP {response.status}')
                if path == '/api/system/health' and response.headers.get_content_type() != 'application/json':
                    raise ValueError('Panel health endpoint did not return JSON')


expected = os.path.realpath(sys.argv[1])
timeout_s = max(1, int(sys.argv[2]))
deadline = time.monotonic() + timeout_s


def scan_nginx_pids():
    found = []
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        pid = int(name)
        try:
            with open(f"/proc/{pid}/comm", "r", encoding="utf-8", errors="ignore") as handle:
                comm = handle.read().strip()
            if comm != "nginx":
                continue
            exe = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            continue
        found.append((pid, exe))
    return found


while True:
    rows = scan_nginx_pids()
    mismatched = [(pid, exe) for pid, exe in rows if exe != expected]
    detail = ", ".join(f"pid={pid} exe={exe}" for pid, exe in mismatched) or "no running nginx process"
    if rows and not mismatched:
        try:
            verify_https()
        except (OSError, ValueError, http.client.HTTPException) as exc:
            detail = f"HTTPS/SNI: {exc}"
        else:
            print(f"Verified {len(rows)} running nginx process(es) executing {expected} and HTTPS/SNI.")
            sys.exit(0)
    if time.monotonic() >= deadline:
        print(
            f"Error: NGINX binary switch incomplete after {timeout_s}s; remaining mismatched process(es): {detail}",
            file=sys.stderr,
        )
        sys.exit(1)
    time.sleep(1.0)
PY
}

graceful_upgrade_nginx_process() {
    local expected_bin="${1:-${NGINX_BINARY:-/usr/sbin/nginx}}"
    local wait_s="${2:-15}"
    local pid_file="${NGINX_PID_FILE:-/run/nginx.pid}"
    local oldbin_pid_file="${pid_file}.oldbin"
    local old_pid="" new_pid="" expected_real="" new_exe="" deadline=0

    if [[ -f "$pid_file" ]]; then
        old_pid=$(cat "$pid_file" 2>/dev/null || true)
    fi
    if [[ -z "$old_pid" || ! "$old_pid" =~ ^[0-9]+$ ]] && command -v systemctl >/dev/null 2>&1; then
        old_pid=$(systemctl show -p MainPID --value nginx 2>/dev/null || true)
    fi
    if [[ -z "$old_pid" || ! "$old_pid" =~ ^[0-9]+$ ]] || (( old_pid <= 0 )); then
        echo "Error: Could not determine running NGINX main PID for graceful binary upgrade." >&2
        return 1
    fi
    if ! kill -0 "$old_pid" 2>/dev/null; then
        echo "Error: NGINX main PID $old_pid is not running." >&2
        return 1
    fi

    if ! kill -USR2 "$old_pid"; then
        echo "Error: Failed to send USR2 to NGINX main PID $old_pid; keeping live process." >&2
        return 1
    fi

    expected_real=$(realpath -m "$expected_bin" 2>/dev/null || printf '%s' "$expected_bin")
    deadline=$((SECONDS + wait_s))
    while (( SECONDS < deadline )); do
        if [[ -s "$oldbin_pid_file" && -s "$pid_file" ]]; then
            new_pid=$(cat "$pid_file" 2>/dev/null || true)
            if [[ "$new_pid" =~ ^[0-9]+$ ]] && (( new_pid > 0 && new_pid != old_pid )) && kill -0 "$new_pid" 2>/dev/null; then
                new_exe=$(readlink -f "/proc/${new_pid}/exe" 2>/dev/null || true)
                if [[ "$new_exe" == "$expected_real" ]]; then
                    if ! kill -QUIT "$old_pid"; then
                        echo "Error: Failed to send QUIT to old NGINX main PID $old_pid after new main process $new_pid started." >&2
                        return 1
                    fi
                    return 0
                fi
            fi
        fi
        sleep 0.5
    done

    echo "Error: New NGINX main process running $expected_real did not start within ${wait_s}s; keeping old PID $old_pid alive." >&2
    return 1
}
