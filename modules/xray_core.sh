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

if [[ -n "${BASH_SOURCE[0]:-}" && -f "${BASH_SOURCE[0]}" ]]; then
    _GOWAVE_XRAY_CORE_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    # Sourced so this module can be exercised on its own; every module tolerates a
    # second sourcing.
    source "$_GOWAVE_XRAY_CORE_DIR/os.sh"
    source "$_GOWAVE_XRAY_CORE_DIR/tempdir.sh"
    source "$_GOWAVE_XRAY_CORE_DIR/artifact.sh"
fi

GOWAVE_PINNED_XRAY_VERSION="26.12.22"
GOWAVE_PINNED_XRAY_AMD64_URL="https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-64.zip"
GOWAVE_PINNED_XRAY_AMD64_SHA256="70d9c5eaee8950b117c1a00ee118ae1e65d3bfd4217c7447a4b37b0cb9d7d34e"
GOWAVE_PINNED_XRAY_ARM64_URL="https://github.com/XTLS/Xray-core/releases/download/v26.12.22/Xray-linux-arm64-v8a.zip"
GOWAVE_PINNED_XRAY_ARM64_SHA256="8285bb6947cd549abdee391ec022860bdf1230a410b4fc57bd2ecbedbe9c4bd6"

GOWAVE_PINNED_GEOIP_SOURCE="XTLS/Xray-rules-dat"
GOWAVE_PINNED_GEOIP_RELEASE="20261227220010"
GOWAVE_PINNED_GEOIP_URL="https://github.com/XTLS/Xray-rules-dat/releases/download/20261227220010/geoip-lite.dat.gz"
GOWAVE_PINNED_GEOIP_ARCHIVE_SHA256="4e6688f260ff41606b85921c243ed579d0e5cc9c6194b0ff876fc0c9e2ae80ec"
GOWAVE_PINNED_GEOIP_SHA256="1020cc2400c0091965a77df19440779a5a24210177addab8018ff9d2138529e7"
GOWAVE_PINNED_GEOSITE_SOURCE="Loyalsoldier/v2ray-rules-dat"
GOWAVE_PINNED_GEOSITE_RELEASE="202612290344"
GOWAVE_PINNED_GEOSITE_URL="https://github.com/Loyalsoldier/v2ray-rules-dat/releases/download/202612290344/geosite.dat"
GOWAVE_PINNED_GEOSITE_SHA256="ec84273c9e8512618f0d0afd3b582034b35748b64d903990ba48eb7e9af694dd"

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
    local subject="pinned Xray geodata (XTLS GeoIP Lite $GOWAVE_PINNED_GEOIP_RELEASE, Loyalsoldier GeoSite $GOWAVE_PINNED_GEOSITE_RELEASE)"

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

geodata_file_is_xray_updated() {
    local file="$1"
    [[ -f "$file" && ! -L "$file" ]] || return 1
    local size prefix
    size=$(wc -c < "$file") || return 1
    (( size > 3 )) || return 1
    prefix=$(head -c 3 -- "$file" | od -An -tx1 | tr -d ' \n')
    [[ "$prefix" == "120100" ]]
}

geodata_manifest_matches() {
    local install_dir="$1"
    local manifest="$install_dir/geodata-manifest.json"
    [[ -f "$manifest" && ! -L "$manifest" ]] || return 1
    [[ -f "$install_dir/geosite.dat" && ! -L "$install_dir/geosite.dat" ]] || return 1
    [[ -f "$install_dir/geoip.dat" && ! -L "$install_dir/geoip.dat" ]] || return 1

    if ! python3 - "$install_dir" \
        "$GOWAVE_PINNED_GEOIP_SOURCE" "$GOWAVE_PINNED_GEOIP_RELEASE" "$GOWAVE_PINNED_GEOIP_SHA256" \
        "$GOWAVE_PINNED_GEOSITE_SOURCE" "$GOWAVE_PINNED_GEOSITE_RELEASE" "$GOWAVE_PINNED_GEOSITE_SHA256" <<'PY'
import hashlib
import json
import os
import re
import stat
import sys

(install_dir, geoip_source, geoip_release, geoip_pin,
 geosite_source, geosite_release, geosite_pin) = sys.argv[1:8]
XRAY_PREFIX = b"\x12\x01\x00"


def read_regular(path, binary):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except OSError:
        sys.exit(1)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            sys.exit(1)
        data = handle.read()
    return data if binary else data.decode("utf-8")


try:
    data = json.loads(read_regular(os.path.join(install_dir, "geodata-manifest.json"), False))
except (ValueError, UnicodeDecodeError):
    sys.exit(1)
if not isinstance(data, dict) or data.get("schemaVersion") != 2:
    sys.exit(1)
providers = (
    ("geoip", "geoip.dat", geoip_source, geoip_release, geoip_pin),
    ("geosite", "geosite.dat", geosite_source, geosite_release, geosite_pin),
)
for key, fname, source, release, pinned in providers:
    entry = data.get(key)
    if not isinstance(entry, dict) or entry.get("source") != source:
        sys.exit(1)
    entry_release = entry.get("release")
    if entry_release is not None and (
        not isinstance(entry_release, str) or not entry_release.strip()
    ):
        sys.exit(1)
    sha = entry.get("sha256")
    if not isinstance(sha, str) or not re.fullmatch(r"[0-9a-f]{64}", sha):
        sys.exit(1)
    content = read_regular(os.path.join(install_dir, fname), True)
    if not content:
        sys.exit(1)
    actual = hashlib.sha256(content).hexdigest()
    if actual != sha:
        sys.exit(1)
    if sha == pinned and entry_release == release:
        continue
    if entry_release is None and content.startswith(XRAY_PREFIX):
        continue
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

    mkdir -p "$install_dir"
    python3 - "$install_dir" \
        "$GOWAVE_PINNED_GEOIP_SOURCE" "$GOWAVE_PINNED_GEOIP_RELEASE" "$GOWAVE_PINNED_GEOIP_SHA256" \
        "$GOWAVE_PINNED_GEOSITE_SOURCE" "$GOWAVE_PINNED_GEOSITE_RELEASE" "$GOWAVE_PINNED_GEOSITE_SHA256" <<'PY'
import hashlib
import json
import os
import stat
import sys

(install_dir, geoip_source, geoip_release, geoip_pin,
 geosite_source, geosite_release, geosite_pin) = sys.argv[1:8]


def actual_sha(fname):
    fpath = os.path.join(install_dir, fname)
    fd = os.open(fpath, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            raise SystemExit(1)
        digest = hashlib.sha256()
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


geoip_sha = actual_sha("geoip.dat")
geosite_sha = actual_sha("geosite.dat")
doc = {
    "schemaVersion": 2,
    "geoip": {
        "source": geoip_source,
        "release": geoip_release if geoip_sha == geoip_pin else None,
        "sha256": geoip_sha,
    },
    "geosite": {
        "source": geosite_source,
        "release": geosite_release if geosite_sha == geosite_pin else None,
        "sha256": geosite_sha,
    },
}
manifest_path = os.path.join(install_dir, "geodata-manifest.json")
tmp_path = os.path.join(install_dir, f".geodata-manifest.json.tmp.{os.getpid()}")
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

geodata_install_verified_file() {
    local source_file="$1"
    local install_dir="$2"
    local filename="$3"
    local origin="$4"
    local digest="$5"
    local staged="$install_dir/.${filename}.pinned.$$"

    mkdir -p "$install_dir"
    rm -f -- "$staged"
    if ! install -m 0644 -- "$source_file" "$staged"; then
        pinned_geodata_fail "$filename could not be staged in $install_dir" "$origin"
        return 1
    fi
    sync "$staged" 2>/dev/null || true
    if ! mv -f -- "$staged" "$install_dir/$filename"; then
        rm -f -- "$staged" || true
        pinned_geodata_fail "$filename could not be installed at $install_dir/$filename" "$origin"
        return 1
    fi
    sync "$install_dir" 2>/dev/null || true
    printf 'Installed pinned %s (SHA-256 %s).\n' "$filename" "$digest"
}

pinned_geosite_deliver_file() {
    local scratch="$1"
    local install_dir="$2"
    local tmp="$scratch/geosite.dat"
    local fetch_rc=0

    fetch_verified_artifact "$tmp" "Loyalsoldier geosite.dat ($GOWAVE_PINNED_GEOSITE_RELEASE)" \
        "$GOWAVE_PINNED_GEOSITE_URL" "$GOWAVE_PINNED_GEOSITE_SHA256" || fetch_rc=$?
    if (( fetch_rc == 2 )); then
        pinned_geodata_fail "geosite.dat did not match the pinned SHA-256" "$GOWAVE_PINNED_GEOSITE_URL"
        return 1
    elif (( fetch_rc != 0 )); then
        pinned_geodata_fail "no artifact host delivered geosite.dat" "$GOWAVE_PINNED_GEOSITE_URL"
        return 1
    fi
    return 0
}

pinned_geoip_deliver_file() {
    local scratch="$1"
    local install_dir="$2"
    local archive="$scratch/geoip-lite.dat.gz"
    local unpacked="$scratch/geoip.dat"
    local fetch_rc=0

    fetch_verified_artifact "$archive" "XTLS geoip-lite.dat.gz ($GOWAVE_PINNED_GEOIP_RELEASE)" \
        "$GOWAVE_PINNED_GEOIP_URL" "$GOWAVE_PINNED_GEOIP_ARCHIVE_SHA256" || fetch_rc=$?
    if (( fetch_rc == 2 )); then
        pinned_geodata_fail "geoip-lite.dat.gz did not match the pinned SHA-256" "$GOWAVE_PINNED_GEOIP_URL"
        return 1
    elif (( fetch_rc != 0 )); then
        pinned_geodata_fail "no artifact host delivered geoip-lite.dat.gz" "$GOWAVE_PINNED_GEOIP_URL"
        return 1
    fi
    if ! gzip -dc -- "$archive" > "$unpacked"; then
        pinned_geodata_fail "geoip-lite.dat.gz could not be unpacked" "$GOWAVE_PINNED_GEOIP_URL"
        return 1
    fi
    local unpacked_sha=""
    unpacked_sha=$(geodata_file_sha256 "$unpacked" || true)
    if [[ "$unpacked_sha" != "$GOWAVE_PINNED_GEOIP_SHA256" ]]; then
        pinned_geodata_fail "unpacked geoip.dat SHA-256 mismatch: expected $GOWAVE_PINNED_GEOIP_SHA256, got ${unpacked_sha:-nothing}" "$GOWAVE_PINNED_GEOIP_URL"
        return 1
    fi
    return 0
}

ensure_pinned_geodata() {
    local install_dir="${1:?an install directory is required}"

    if geodata_manifest_matches "$install_dir"; then
        return 0
    fi

    local cur_geosite="" cur_geoip=""
    cur_geosite=$(geodata_file_sha256 "$install_dir/geosite.dat" || true)
    cur_geoip=$(geodata_file_sha256 "$install_dir/geoip.dat" || true)

    local keep_geosite=0 keep_geoip=0
    if [[ "$cur_geosite" == "$GOWAVE_PINNED_GEOSITE_SHA256" ]] || geodata_file_is_xray_updated "$install_dir/geosite.dat"; then
        keep_geosite=1
    fi
    if [[ "$cur_geoip" == "$GOWAVE_PINNED_GEOIP_SHA256" ]] || geodata_file_is_xray_updated "$install_dir/geoip.dat"; then
        keep_geoip=1
    fi

    if (( keep_geosite == 1 && keep_geoip == 1 )); then
        chmod 0644 "$install_dir/geosite.dat" "$install_dir/geoip.dat"
        write_geodata_manifest "$install_dir"
        return $?
    fi

    local scratch rc=0
    scratch=$(mktemp -d "${TMPDIR:-/tmp}/gowave-geodata-XXXXXX")
    track_temp_dir "$scratch"
    if (( keep_geosite == 0 )); then
        pinned_geosite_deliver_file "$scratch" "$install_dir" || rc=$?
    fi
    if (( rc == 0 && keep_geoip == 0 )); then
        pinned_geoip_deliver_file "$scratch" "$install_dir" || rc=$?
    fi
    if (( rc == 0 )); then
        if (( keep_geosite == 0 )); then
            geodata_install_verified_file "$scratch/geosite.dat" "$install_dir" "geosite.dat" \
                "$GOWAVE_PINNED_GEOSITE_URL" "$GOWAVE_PINNED_GEOSITE_SHA256" || rc=$?
        fi
    fi
    if (( rc == 0 )); then
        if (( keep_geoip == 0 )); then
            geodata_install_verified_file "$scratch/geoip.dat" "$install_dir" "geoip.dat" \
                "$GOWAVE_PINNED_GEOIP_URL" "$GOWAVE_PINNED_GEOIP_SHA256" || rc=$?
        fi
    fi
    if (( rc == 0 )); then
        write_geodata_manifest "$install_dir" || rc=$?
    fi
    release_temp_dir "$scratch"
    return "$rc"
}

verify_geodata_categories() {
    local core_bin="${1:?core binary path is required}"
    local assets_dir="${2:?assets directory is required}"
    local geosite_csv="${3:-category-ads-all,category-ru,cn,category-ir}"
    local geoip_csv="${4:-private,ru,cn,ir}"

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
