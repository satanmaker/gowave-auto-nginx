#!/usr/bin/env bash
# modules/xray_core.sh - The pinned Xray core a node installation places before
# the upstream installer runs.
#
# Upstream install.sh spends an api.github.com request buying a core whenever it
# finds no executable rw-core. Placing a digest-verified release there first is
# what removes that request, so the pin is a table of published bytes rather than
# a version string: each row names the archive and the SHA-256 the download is
# checked against.
set -Eeuo pipefail

_GOWAVE_XRAY_CORE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# Sourced so this module can be exercised on its own; every module tolerates a
# second sourcing.
source "$_GOWAVE_XRAY_CORE_DIR/os.sh"
source "$_GOWAVE_XRAY_CORE_DIR/tempdir.sh"
source "$_GOWAVE_XRAY_CORE_DIR/artifact.sh"

GOWAVE_PINNED_XRAY_VERSION="26.11.9"
GOWAVE_PINNED_XRAY_AMD64_URL="https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip"
GOWAVE_PINNED_XRAY_AMD64_SHA256="b651f7e1d9966ee2c1b1ee1bf8b52c72771824d3065dce96bbc8bcc19ed95f82"
GOWAVE_PINNED_XRAY_ARM64_URL="https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-arm64-v8a.zip"
GOWAVE_PINNED_XRAY_ARM64_SHA256="64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be"

GOWAVE_PINNED_GEODATA_SOURCE="Loyalsoldier/v2ray-rules-dat"
GOWAVE_PINNED_GEODATA_RELEASE="202612142204"
GOWAVE_PINNED_GEOSITE_URL="https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/202612142204/geosite.dat"
GOWAVE_PINNED_GEOSITE_SHA256="338ee3a952623c7e8d62e59ee1076bb43f645a124fac749a8e0e66d8687ba196"
GOWAVE_PINNED_GEOIP_URL="https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/202612142204/geoip.dat"
GOWAVE_PINNED_GEOIP_SHA256="51f2d65dc6427334235b09e1477963c087241d25f0c16bbf9da744d1f4b51013"

# pinned_xray_artifact VERSION ARCH - print "<url> <sha256>" for a row of the
# table. The rows are plain variables read here rather than from the
# environment, so a unit test can point one at an archive it built itself.
pinned_xray_artifact() {
    local version="${1#v}"
    local arch="$2"

    [[ "$version" == "$GOWAVE_PINNED_XRAY_VERSION" ]] || return 1
    case "$arch" in
        amd64) printf '%s %s\n' "$GOWAVE_PINNED_XRAY_AMD64_URL" "$GOWAVE_PINNED_XRAY_AMD64_SHA256" ;;
        arm64) printf '%s %s\n' "$GOWAVE_PINNED_XRAY_ARM64_URL" "$GOWAVE_PINNED_XRAY_ARM64_SHA256" ;;
        *) return 1 ;;
    esac
}

# pinned_xray_arch - the lookup key for the table. The mapping itself lives in
# os.sh, so the architecture is not decided a second time here.
pinned_xray_arch() {
    detect_arch
}

core_version_matches() {
    local reported="${1:-}"
    local expected="${2:-}"
    [[ -n "$expected" ]] || return 1
    local token
    for token in $reported; do
        if [[ "$token" == "$expected" ]]; then
            return 0
        fi
    done
    return 1
}

# pinned_xray_fail REASON [ARTIFACT] - the one place a failure on this path is
# reported, so each condition prints one located message. The opt-out is named
# in words an operator can copy. A condition without an artifact (an
# unsupported architecture) names no URL, because the table has none for it.
pinned_xray_fail() {
    local reason="$1"
    local artifact="${2:-}"
    local subject="pinned Xray core $GOWAVE_PINNED_XRAY_VERSION"
    local opt_out="Set XRAY_SERVER_VERSION=latest to let the upstream installer fetch a core instead."

    if [[ -n "$artifact" ]]; then
        printf 'Error: %s could not be installed from %s: %s. %s\n' \
            "$subject" "$artifact" "$reason" "$opt_out" >&2
    else
        printf 'Error: %s could not be installed: %s. %s\n' \
            "$subject" "$reason" "$opt_out" >&2
    fi
    return 1
}

# pinned_xray_deliver SCRATCH INSTALL_DIR URL DIGEST - fetch, verify, unpack and
# install one archive. Returns non-zero after reporting the condition that
# stopped it; the caller owns SCRATCH.
pinned_xray_deliver() {
    local scratch="$1"
    local install_dir="$2"
    local url="$3"
    local digest="$4"
    local zip="$scratch/Xray.zip"
    local member="$scratch/xray"
    local reported=""
    local fetch_rc=0

    fetch_verified_artifact "$zip" "Xray core $GOWAVE_PINNED_XRAY_VERSION" "$url" "$digest" || fetch_rc=$?
    if (( fetch_rc == 2 )); then
        pinned_xray_fail "the archive did not match the pinned SHA-256" "$url"
        return 1
    elif (( fetch_rc != 0 )); then
        pinned_xray_fail "no artifact host delivered the archive" "$url"
        return 1
    fi

    if ! python3 - "$zip" "$member" <<'PY'
import sys
import zipfile

archive, dest = sys.argv[1], sys.argv[2]
with zipfile.ZipFile(archive) as bundle, bundle.open("xray") as src, open(dest, "wb") as out:
    out.write(src.read())
PY
    then
        pinned_xray_fail "the archive carries no readable xray member" "$url"
        return 1
    fi

    chmod 0755 "$member"
    reported=$("$member" version 2>/dev/null || true)
    if ! core_version_matches "$reported" "$GOWAVE_PINNED_XRAY_VERSION"; then
        pinned_xray_fail "the extracted core reports ${reported:-nothing}, not $GOWAVE_PINNED_XRAY_VERSION" "$url"
        return 1
    fi

    mkdir -p "$install_dir"
    local staged="$install_dir/.rw-core.pinned.$$"
    rm -f -- "$staged"
    if ! install -m 0755 -- "$member" "$staged"; then
        pinned_xray_fail "the verified core could not be staged in $install_dir" "$url"
        return 1
    fi
    sync "$staged" 2>/dev/null || true
    if ! mv -f -- "$staged" "$install_dir/rw-core"; then
        rm -f -- "$staged" || true
        pinned_xray_fail "the verified core could not be installed at $install_dir/rw-core" "$url"
        return 1
    fi
    sync "$install_dir" 2>/dev/null || true

    printf 'Installed pinned Xray core %s from %s (SHA-256 %s).\n' \
        "$GOWAVE_PINNED_XRAY_VERSION" "$url" "$digest"
}

# install_pinned_xray_core INSTALL_DIR - place the pinned core and verified
# Loyalsoldier geodata pair so the upstream installer finds an executable
# rw-core and provisions none of its own.
#
# XRAY_SERVER_VERSION has exactly one meaning per value: unset, or naming the
# pin itself, installs the pin; "latest" is the explicit opt-out; any other
# version belongs to upstream and the explicit-version path.
pinned_geodata_fail() {
    local reason="$1"
    local artifact="${2:-}"
    local subject="pinned Loyalsoldier geodata $GOWAVE_PINNED_GEODATA_RELEASE"

    if [[ -n "$artifact" ]]; then
        printf 'Error: %s could not be installed from %s: %s.\n' \
            "$subject" "$artifact" "$reason" >&2
    else
        printf 'Error: %s could not be installed: %s.\n' \
            "$subject" "$reason" >&2
    fi
    return 1
}

geodata_file_sha256() {
    local file="$1"
    [[ -f "$file" && ! -L "$file" ]] || return 1
    sha256sum "$file" | awk '{print tolower($1)}'
}

geodata_manifest_matches() {
    local install_dir="$1"
    local manifest="$install_dir/geodata-manifest.json"
    [[ -f "$manifest" && ! -L "$manifest" ]] || return 1
    [[ -f "$install_dir/geosite.dat" && ! -L "$install_dir/geosite.dat" ]] || return 1
    [[ -f "$install_dir/geoip.dat" && ! -L "$install_dir/geoip.dat" ]] || return 1

    if ! python3 - "$install_dir" "$GOWAVE_PINNED_GEODATA_SOURCE" <<'PY'
import hashlib
import json
import os
import re
import stat
import sys

install_dir, expected_source = sys.argv[1:3]
manifest_path = os.path.join(install_dir, "geodata-manifest.json")
try:
    fd = os.open(manifest_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
except OSError:
    sys.exit(1)
with os.fdopen(fd, "r", encoding="utf-8") as handle:
    if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
        sys.exit(1)
    data = json.load(handle)

if not isinstance(data, dict) or data.get("version") != 1:
    sys.exit(1)
if data.get("source") != expected_source:
    sys.exit(1)
release = data.get("release")
if not isinstance(release, str) or not release.strip():
    sys.exit(1)

for fname, field in (("geosite.dat", "geositeSha256"), ("geoip.dat", "geoipSha256")):
    expected = data.get(field)
    if not isinstance(expected, str) or not re.fullmatch(r"[0-9a-f]{64}", expected):
        sys.exit(1)
    fpath = os.path.join(install_dir, fname)
    try:
        dfd = os.open(fpath, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        sys.exit(1)
    with os.fdopen(dfd, "rb") as df:
        if not stat.S_ISREG(os.fstat(df.fileno()).st_mode):
            sys.exit(1)
        h = hashlib.sha256()
        for chunk in iter(lambda: df.read(65536), b""):
            h.update(chunk)
    if h.hexdigest() != expected:
        sys.exit(1)
PY
    then
        return 1
    fi

    chmod 0644 "$install_dir/geosite.dat" "$install_dir/geoip.dat" "$manifest" 2>/dev/null || true
    return 0
}

write_geodata_manifest() {
    local install_dir="$1"
    local release="$2"
    local geosite_sha="$3"
    local geoip_sha="$4"
    local published_at="${5:-}"

    mkdir -p "$install_dir"
    python3 - "$install_dir" "$GOWAVE_PINNED_GEODATA_SOURCE" "$release" "$geosite_sha" "$geoip_sha" "$published_at" <<'PY'
import json
import os
import sys

install_dir, source, release, geosite_sha, geoip_sha, published_at = sys.argv[1:7]
manifest_path = os.path.join(install_dir, "geodata-manifest.json")
tmp_path = os.path.join(install_dir, f".geodata-manifest.json.tmp.{os.getpid()}")
doc = {
    "version": 1,
    "source": source,
    "release": release,
    "publishedAt": published_at,
    "geositeSha256": geosite_sha,
    "geoipSha256": geoip_sha,
}
fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW, 0o644)
with os.fdopen(fd, "w", encoding="utf-8") as handle:
    os.fchmod(handle.fileno(), 0o644)
    json.dump(doc, handle, indent=2)
    handle.write("\n")
    handle.flush()
    os.fsync(handle.fileno())
os.replace(tmp_path, manifest_path)
dir_fd = os.open(install_dir, os.O_DIRECTORY)
try:
    os.fsync(dir_fd)
finally:
    os.close(dir_fd)
PY
}

pinned_geodata_deliver_file() {
    local scratch="$1"
    local install_dir="$2"
    local filename="$3"
    local url="$4"
    local digest="$5"
    local tmp="$scratch/$filename"
    local fetch_rc=0

    fetch_verified_artifact "$tmp" "Loyalsoldier $filename ($GOWAVE_PINNED_GEODATA_RELEASE)" "$url" "$digest" || fetch_rc=$?
    if (( fetch_rc == 2 )); then
        pinned_geodata_fail "$filename did not match the pinned SHA-256" "$url"
        return 1
    elif (( fetch_rc != 0 )); then
        pinned_geodata_fail "no artifact host delivered $filename" "$url"
        return 1
    fi

    mkdir -p "$install_dir"
    local staged="$install_dir/.${filename}.pinned.$$"
    rm -f -- "$staged"
    if ! install -m 0644 -- "$tmp" "$staged"; then
        pinned_geodata_fail "$filename could not be staged in $install_dir" "$url"
        return 1
    fi
    sync "$staged" 2>/dev/null || true
    if ! mv -f -- "$staged" "$install_dir/$filename"; then
        rm -f -- "$staged" || true
        pinned_geodata_fail "$filename could not be installed at $install_dir/$filename" "$url"
        return 1
    fi
    sync "$install_dir" 2>/dev/null || true
    printf 'Installed pinned %s (%s, SHA-256 %s).\n' "$filename" "$GOWAVE_PINNED_GEODATA_RELEASE" "$digest"
}

ensure_pinned_geodata() {
    local install_dir="${1:?an install directory is required}"

    if geodata_manifest_matches "$install_dir"; then
        return 0
    fi

    local cur_geosite="" cur_geoip=""
    cur_geosite=$(geodata_file_sha256 "$install_dir/geosite.dat" || true)
    cur_geoip=$(geodata_file_sha256 "$install_dir/geoip.dat" || true)

    local need_geosite=1 need_geoip=1
    [[ "$cur_geosite" == "$GOWAVE_PINNED_GEOSITE_SHA256" ]] && need_geosite=0
    [[ "$cur_geoip" == "$GOWAVE_PINNED_GEOIP_SHA256" ]] && need_geoip=0

    if (( need_geosite == 0 && need_geoip == 0 )); then
        chmod 0644 "$install_dir/geosite.dat" "$install_dir/geoip.dat"
        write_geodata_manifest "$install_dir" "$GOWAVE_PINNED_GEODATA_RELEASE" \
            "$GOWAVE_PINNED_GEOSITE_SHA256" "$GOWAVE_PINNED_GEOIP_SHA256"
        return 0
    fi

    local scratch rc=0
    scratch=$(mktemp -d "${TMPDIR:-/tmp}/gowave-geodata-XXXXXX")
    track_temp_dir "$scratch"
    if (( need_geosite == 1 )); then
        pinned_geodata_deliver_file "$scratch" "$install_dir" "geosite.dat" \
            "$GOWAVE_PINNED_GEOSITE_URL" "$GOWAVE_PINNED_GEOSITE_SHA256" || rc=$?
    fi
    if (( rc == 0 && need_geoip == 1 )); then
        pinned_geodata_deliver_file "$scratch" "$install_dir" "geoip.dat" \
            "$GOWAVE_PINNED_GEOIP_URL" "$GOWAVE_PINNED_GEOIP_SHA256" || rc=$?
    fi
    if (( rc == 0 )); then
        write_geodata_manifest "$install_dir" "$GOWAVE_PINNED_GEODATA_RELEASE" \
            "$GOWAVE_PINNED_GEOSITE_SHA256" "$GOWAVE_PINNED_GEOIP_SHA256" || rc=$?
    fi
    release_temp_dir "$scratch"
    return "$rc"
}

verify_geodata_categories() {
    local core_bin="${1:?core binary path is required}"
    local assets_dir="${2:?assets directory is required}"
    local geosite_csv="${3:-category-ads-all,category-ru,cn,category-ir}"
    local geoip_csv="${4:-ru,cn,ir}"

    if [[ ! -x "$core_bin" ]]; then
        echo "Error: Xray core binary not executable at $core_bin" >&2
        return 1
    fi
    if [[ ! -f "$assets_dir/geosite.dat" || ! -f "$assets_dir/geoip.dat" ]]; then
        echo "Error: missing geosite.dat or geoip.dat in $assets_dir" >&2
        return 1
    fi

    local scratch rc=0
    scratch=$(mktemp -d "${TMPDIR:-/tmp}/gowave-geocats-XXXXXX")
    track_temp_dir "$scratch"
    local cfg="$scratch/verify.json"
    python3 - "$cfg" "$geosite_csv" "$geoip_csv" <<'PY'
import json
import sys

cfg_path, geosite_csv, geoip_csv = sys.argv[1:4]
domains = [f"geosite:{item.strip()}" for item in geosite_csv.split(",") if item.strip()]
ips = [f"geoip:{item.strip()}" for item in geoip_csv.split(",") if item.strip()]
rules = []
if domains:
    rules.append({"type": "field", "inboundTag": ["verify-in"], "domain": domains, "outboundTag": "DIRECT"})
if ips:
    rules.append({"type": "field", "inboundTag": ["verify-in"], "ip": ips, "outboundTag": "DIRECT"})
doc = {
    "inbounds": [{"tag": "verify-in", "port": 19999, "listen": "127.0.0.1", "protocol": "vless", "settings": {"clients": [], "decryption": "none"}}],
    "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}, {"tag": "BLOCK", "protocol": "blackhole"}],
    "routing": {"domainStrategy": "AsIs", "rules": rules},
}
with open(cfg_path, "w", encoding="utf-8") as handle:
    json.dump(doc, handle)
PY
    local output=""
    if ! output=$(XRAY_LOCATION_ASSET="$assets_dir" "$core_bin" run -test -config "$cfg" </dev/null 2>&1); then
        echo "Error: geodata category check failed in $assets_dir: $output" >&2
        rc=1
    fi
    release_temp_dir "$scratch"
    return "$rc"
}

install_pinned_xray_core() {
    local install_dir="${1:?an install directory is required}"
    local requested="${XRAY_SERVER_VERSION:-}"
    local version="${requested,,}"

    if [[ -n "$version" ]]; then
        version="${version#v}"
        [[ "$version" == "$GOWAVE_PINNED_XRAY_VERSION" ]] || return 0
    fi

    local arch="" artifact=""
    if ! arch=$(pinned_xray_arch 2>&1); then
        pinned_xray_fail "$arch"
        return 1
    fi
    if ! artifact=$(pinned_xray_artifact "$GOWAVE_PINNED_XRAY_VERSION" "$arch"); then
        pinned_xray_fail "no artifact is pinned for architecture $arch"
        return 1
    fi

    local url="${artifact% *}"
    local digest="${artifact##* }"
    local dest="$install_dir/rw-core"
    local core_ready=0

    if [[ -x "$dest" ]]; then
        local reported
        reported=$("$dest" version 2>/dev/null || true)
        if core_version_matches "$reported" "$GOWAVE_PINNED_XRAY_VERSION"; then
            core_ready=1
        fi
    fi

    if (( core_ready == 0 )); then
        local scratch rc=0
        scratch=$(mktemp -d "${TMPDIR:-/tmp}/gowave-xray-core-XXXXXX")
        track_temp_dir "$scratch"
        pinned_xray_deliver "$scratch" "$install_dir" "$url" "$digest" || rc=$?
        release_temp_dir "$scratch"
        (( rc == 0 )) || return "$rc"
    fi

    ensure_pinned_geodata "$install_dir" || return 1
}
