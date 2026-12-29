#!/usr/bin/env bash
# assets/backup/gowave-backup.sh - Hardened Backup & Restore Format v1
# Usage: gowave-backup.sh {backup [--type panel|node] [output]|restore <archive>|inspect <archive>|verify <archive>}
set -Eeuo pipefail
umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
[[ -f "$SCRIPT_DIR/modules/lock.sh" ]] && source "$SCRIPT_DIR/modules/lock.sh"
[[ -f "$SCRIPT_DIR/modules/tempdir.sh" ]] && source "$SCRIPT_DIR/modules/tempdir.sh"
BACKUP_STORE="${BACKUP_STORE:-/var/backups/gowave}"
RECOVERY_STORE="${RECOVERY_STORE:-/var/lib/gowave-auto-nginx/recovery}"
JOURNAL_FILE="${JOURNAL_FILE:-${RECOVERY_STORE}/journal.json}"
DEFAULT_GOWAVE_DIR="${GOWAVE_DIR:-/opt/gowave}"
DEFAULT_NODE_DIR="${NODE_DIR:-/opt/gowave-node}"
STATE_FILE="${STATE_FILE:-/var/lib/gowave-auto-nginx/state.json}"
NODE_GEODATA_STATE_DIR="${GOWAVE_NODE_GEODATA_STATE_DIR:-/var/lib/gowave-node/geodata-refresh}"
if [[ -n "${GOWAVE_NODE_GEODATA_LOCK_FILE:-}" ]]; then
    NODE_GEODATA_LOCK_FILE="$GOWAVE_NODE_GEODATA_LOCK_FILE"
elif [[ "$(id -u)" -ne 0 ]]; then
    NODE_GEODATA_LOCK_FILE="/tmp/gowave-node-geodata-$(id -u).lock"
else
    NODE_GEODATA_LOCK_FILE="${NODE_GEODATA_STATE_DIR}/geodata.lock"
fi

acquire_node_geodata_lock() {
    if [[ "${_NODE_GEODATA_LOCK_HELD:-0}" -eq 1 ]]; then
        return 0
    fi
    local lock_file="${1:-$NODE_GEODATA_LOCK_FILE}"
    local lock_dir
    lock_dir="$(dirname "$lock_file")"
    if [[ -L "$lock_dir" ]]; then
        die "Geodata lock directory $lock_dir is a symlink"
    fi
    mkdir -p "$lock_dir"
    if [[ -L "$lock_file" ]] || [[ -e "$lock_file" && ! -f "$lock_file" ]]; then
        die "Geodata lock path $lock_file is unsafe"
    fi
    ( umask 0177; : >> "$lock_file" )
    chmod 0600 "$lock_file" 2>/dev/null || true
    exec 7>>"$lock_file"
    if ! flock -n 7; then
        die "Another geodata refresh, backup, or profile operation holds $lock_file"
    fi
    _NODE_GEODATA_LOCK_HELD=1
}

assert_no_pending_geodata_refresh() {
    local state_dir="${1:-$NODE_GEODATA_STATE_DIR}"
    local journal="$state_dir/journal.json"
    if [[ -L "$state_dir" || -L "$journal" ]]; then
        die "Refusing operation on symlinked geodata refresh journal: $journal"
    fi
    [[ -e "$journal" ]] || return 0
    [[ -f "$journal" ]] || die "Geodata refresh journal is not a regular file: $journal"
    if ! python3 - "$journal" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as handle:
    data = json.load(handle)
if isinstance(data, dict) and data.get("state") in ("PUBLISHED", "ROLLBACK_PENDING"):
    print(f"Geodata refresh transaction in state {data['state']} requires recovery first", file=sys.stderr)
    sys.exit(1)
PY
    then
        die "Pending geodata refresh/rollback requires recovery before backup or restore."
    fi
}

log_info() { printf '[INFO] %s\n' "$*"; }
log_warn() { printf '[WARN] %s\n' "$*" >&2; }
log_err()  { printf '[ERROR] %s\n' "$*" >&2; }
die()      { printf '[FAIL] %s\n' "$*" >&2; exit 1; }

# Python 15-point archive validator
validate_archive_py() {
    local archive="$1"
    local expected_type="${2:-panel}"
    local staging_target="${3:-}"

    python3 - "$archive" "$expected_type" "$staging_target" <<'PY'
import fnmatch
import hashlib
import json
import os
import posixpath
import sys
import tarfile

archive_path, expected_type, staging_target = sys.argv[1:4]

def fail(msg):
    print(f"Validation Error: {msg}", file=sys.stderr)
    sys.exit(1)

# Check archive exists and readable
if not os.path.isfile(archive_path):
    fail(f"Archive {archive_path} does not exist or is not a file")

# Allowlist definition
PANEL_ALLOWLIST_PATTERNS = [
    "opt/gowave/gowave.db",
    "opt/gowave/.env",
    "etc/nginx/conf.d/gowave-*.conf",
    "etc/nginx/stream-enabled/gowave-*.conf",
    "etc/letsencrypt/archive/**",
    "etc/letsencrypt/live/**",
    "etc/letsencrypt/renewal/**",
    "var/lib/gowave-auto-nginx/state.json",
]

NODE_ALLOWLIST_PATTERNS = [
    "opt/gowave-node/.env",
    "opt/gowave-node/geosite.dat",
    "opt/gowave-node/geoip.dat",
    "opt/gowave-node/geodata-manifest.json",
]

# A restore applies what the archive carries, so an archive without its
# mandatory member would apply less than the contract promises and still
# report success. Both are checked by name, not by what meta.json claims.
PANEL_REQUIRED_MEMBERS = ["opt/gowave/gowave.db"]
NODE_REQUIRED_MEMBERS = ["opt/gowave-node/.env"]

FORBIDDEN_SUBSTRINGS = [
    "renewal-hooks",
    "modules-enabled",
    ".service.d",
    ".service",
]

FORBIDDEN_EXTENSIONS = [
    ".sh", ".so", ".bin", ".exe", ".py"
]

total_size = 0
member_count = 0
meta_data = None
meta_bytes = b""

try:
    tar = tarfile.open(archive_path, "r:gz")
except (tarfile.TarError, OSError, EOFError) as exc:
    fail(f"Archive is not a readable Format v1 tar.gz: {exc}")

with tar:
    try:
        members = tar.getmembers()
    except (tarfile.TarError, OSError, EOFError) as exc:
        fail(f"Archive is not a readable Format v1 tar.gz: {exc}")
    member_count = len(members)

    # Check member count limit (5,000)
    if member_count > 5000:
        fail(f"Member count exceeds 5,000 files ({member_count})")

    meta_member = None
    for m in members:
        # Check decompression bomb limit (1 GB)
        total_size += m.size
        if total_size > 1024 * 1024 * 1024:
            fail(f"Unpacked size exceeds 1 GB decompression bomb limit ({total_size} bytes)")

        # 1. Path traversal check
        name = m.name
        if ".." in name.split("/"):
            fail(f"Path traversal detected in member name: {name}")

        # 2. Leading slash / absolute path check
        if name.startswith("/") or name.startswith("\\"):
            fail(f"Absolute path member rejected: {name}")

        # 7. Device nodes / special files rejection
        if m.isdev() or m.ischr() or m.isblk() or m.isfifo():
            fail(f"Device node or special file rejected: {name}")

        # 6. Hard links
        if m.islnk():
            fail(f"Hard link member rejected: {name}")

        if name == "meta.json" or name == "./meta.json":
            meta_member = m
            # 10. Metadata size limit (16 KB)
            if m.size > 16384:
                fail(f"meta.json exceeds 16 KB size limit ({m.size} bytes)")

    if not meta_member:
        fail("Missing meta.json in archive root")

    meta_f = tar.extractfile(meta_member)
    meta_bytes = meta_f.read()
    try:
        meta_data = json.loads(meta_bytes.decode("utf-8"))
    except Exception as e:
        fail(f"Malformed meta.json: {e}")

    # Check format version
    if meta_data.get("format_version") != 1:
        fail(f"Unsupported backup format version: {meta_data.get('format_version')}")

    backup_type = meta_data.get("backup_type")
    if expected_type and backup_type != expected_type:
        fail(f"Backup type mismatch: expected {expected_type}, got {backup_type}")

    allowlist = PANEL_ALLOWLIST_PATTERNS if backup_type == "panel" else NODE_ALLOWLIST_PATTERNS

    # 3. Inspect members against allowlist and forbidden patterns
    files_meta = meta_data.get("files")
    if not isinstance(files_meta, list):
        fail("meta.json files must be a list")
    file_checksums = {}
    for entry in files_meta:
        if not isinstance(entry, dict):
            fail("Invalid file metadata entry")
        rel = entry.get("path")
        digest = entry.get("sha256")
        if not isinstance(rel, str) or not rel or rel in file_checksums:
            fail(f"Missing or duplicate checksum path in meta.json: {rel}")
        if not isinstance(digest, str) or len(digest) != 64 or any(ch not in "0123456789abcdefABCDEF" for ch in digest):
            fail(f"Invalid SHA-256 digest in meta.json for {rel}")
        file_checksums[rel] = digest.lower()

    seen_members = set()
    regular_files = set()
    for m in members:
        clean_name = m.name
        if clean_name.startswith("./"):
            clean_name = clean_name[2:]
        if clean_name in seen_members:
            fail(f"Duplicate archive member path rejected: {clean_name}")
        seen_members.add(clean_name)

        if clean_name == "meta.json" or clean_name == "files" or clean_name == "files/":
            continue

        if not clean_name.startswith("files/"):
            fail(f"Member outside files/ hierarchy: {clean_name}")

        rel_path = clean_name[6:] # strip 'files/'

        # Skip directory members
        if m.isdir():
            continue

        # Forbidden substrings check
        for sub in FORBIDDEN_SUBSTRINGS:
            if sub in rel_path:
                fail(f"Forbidden path component '{sub}' in member: {rel_path}")

        # Forbidden extensions check
        for ext in FORBIDDEN_EXTENSIONS:
            if rel_path.endswith(ext):
                fail(f"Forbidden executable or script extension '{ext}' in member: {rel_path}")

        # Executable binary check
        if rel_path in ("opt/gowave/gowave-server", "opt/gowave-node/gowave-node"):
            fail(f"Binary executable rejected from archive: {rel_path}")

        # Allowlist match check
        matched = False
        for pattern in allowlist:
            if fnmatch.fnmatch(rel_path, pattern):
                matched = True
                break

        if not matched:
            fail(f"Member path '{rel_path}' is outside strict allowlist for type '{backup_type}'")

        # 5. Symbolic links check
        if m.issym():
            link_target = m.linkname
            if link_target.startswith("/") or link_target.startswith("\\"):
                fail(f"Absolute symbolic link rejected in member {clean_name} -> {link_target}")
            link_dir = posixpath.dirname(clean_name)
            resolved_target = posixpath.normpath(posixpath.join(link_dir, link_target))
            if resolved_target.startswith("../") or resolved_target == ".." or not resolved_target.startswith("files/"):
                fail(f"Symbolic link escape detected in member {clean_name} -> {link_target}")
            rel_resolved = resolved_target[6:]
            matched_target = False
            for pattern in allowlist:
                if fnmatch.fnmatch(rel_resolved, pattern):
                    matched_target = True
                    break
            if not matched_target:
                fail(f"Symbolic link target '{rel_resolved}' is outside allowlist for member {clean_name}")

        # 11. Checksum validation against meta.json
        if m.isreg():
            regular_files.add(rel_path)
            expected_sha = file_checksums.get(rel_path)
            if not expected_sha:
                fail(f"Missing SHA-256 metadata for regular file: {rel_path}")
            try:
                content = tar.extractfile(m).read()
            except (tarfile.TarError, OSError, EOFError) as exc:
                fail(f"Archive member {rel_path} could not be read back: {exc}")
            actual_sha = hashlib.sha256(content).hexdigest()
            if actual_sha != expected_sha:
                fail(f"Checksum mismatch for member {rel_path}: expected {expected_sha}, got {actual_sha}")

        # 4. Clear SUID / SGID bits
        m.mode &= ~(0o4000 | 0o2000 | 0o1000)

    # 16. Completeness: everything the manifest declares is in the archive, and
    # the type's mandatory member is present under that name. meta.json alone is
    # not evidence: an archive can be rewritten with a shorter manifest, and a
    # restore of it would apply a partial state and still report success.
    absent = [rel for rel in file_checksums if rel not in regular_files]
    if absent:
        fail(f"Missing archive member declared in meta.json: {absent[0]}")
    required_members = PANEL_REQUIRED_MEMBERS if backup_type == "panel" else NODE_REQUIRED_MEMBERS
    for rel in required_members:
        if rel not in regular_files:
            fail(f"Archive of type '{backup_type}' is missing its required member: {rel}")

    # Extract if staging_target is requested
    if staging_target:
        os.makedirs(staging_target, mode=0o700, exist_ok=True)
        for m in members:
            # Force secure extraction
            try:
                tar.extract(m, path=staging_target)
            except (tarfile.TarError, OSError, EOFError) as exc:
                fail(f"Archive member {m.name} could not be extracted: {exc}")

print("15-point preflight archive validation PASSED.")
PY
}

publish_archive() {
    # The archive name is what an operator or a restore trusts, so it appears
    # only once the bytes behind it are complete: tar writes a `.partial`
    # sibling, that sibling is synced, and the rename publishes it. A store
    # that fills up halfway through therefore fails loudly and leaves no file
    # a later restore could pick up as a backup.
    local output_file="$1" staging_dir="$2" partial="$1.partial"

    rm -f -- "$partial"
    if ! tar -czf "$partial" -C "$staging_dir" meta.json files; then
        rm -f -- "$partial"
        die "The archive could not be written to $output_file; nothing was published."
    fi
    chmod 0600 "$partial"
    sync -- "$partial" 2>/dev/null || sync
    mv -f -- "$partial" "$output_file"
    sync -- "$(dirname "$output_file")" 2>/dev/null || true
}

create_panel_backup() {
    local output_file="$1"
    local gowave_dir="${2:-$DEFAULT_GOWAVE_DIR}"
    local state_file="${STATE_FILE:-/var/lib/gowave-auto-nginx/state.json}"

    # The archive is refused at creation, not at restore: PANEL_REQUIRED_MEMBERS
    # names the database, and a backup without it is one the preflight rejects
    # only when an operator tries to use it.
    if [[ ! -f "$gowave_dir/gowave.db" ]]; then
        echo "Error: $gowave_dir/gowave.db is missing, so a Panel backup would not restore. Nothing was published." >&2
        return 1
    fi

    echo "==> Creating GoWave Central Panel Backup (Format v1)..."
    echo "SECURITY WARNING: Archive is UNENCRYPTED and contains Panel credentials, database, and TLS certificates." >&2
    echo "Files will be protected with POSIX permissions 0600 (root-only access)."

    local tmp_staging
    tmp_staging=$(mktemp -d "/tmp/gowave-backup-XXXXXX")
    track_temp_dir "$tmp_staging"

    mkdir -p "$tmp_staging/files/opt/gowave" \
             "$tmp_staging/files/etc/nginx/conf.d" \
             "$tmp_staging/files/etc/nginx/stream-enabled" \
             "$tmp_staging/files/var/lib/gowave-auto-nginx"

    local files_meta=()

    # 1. Database backup via SQLite Online Backup
    if [[ -f "$gowave_dir/gowave.db" ]]; then
        echo "Staging SQLite Online Backup for $gowave_dir/gowave.db..."
        # The database path is an operator override (the CLI's third positional,
        # or GOWAVE_DIR). Passed as argv it can hold a quote or a newline without
        # closing a Python literal and running the rest as code.
        python3 - "$SCRIPT_DIR" "$gowave_dir/gowave.db" \
            "$tmp_staging/files/opt/gowave/gowave.db" <<'PY'
import sys

script_dir, source, target = sys.argv[1:4]
for candidate in (script_dir, '/opt/gowave-auto-nginx'):
    if candidate not in sys.path:
        sys.path.insert(0, candidate)
from modules.recovery import sqlite_online_backup
sqlite_online_backup(source, target)
PY
        local db_metadata
        db_metadata=$(python3 - "$tmp_staging/files/opt/gowave/gowave.db" <<'PY'
import grp
import hashlib
import json
from pathlib import Path
import pwd
import stat
import sys

path = Path(sys.argv[1])
metadata = path.stat()
digest = hashlib.sha256()
with path.open('rb') as database:
    for chunk in iter(lambda: database.read(65536), b''):
        digest.update(chunk)
print(json.dumps({
    'path': 'opt/gowave/gowave.db',
    'sha256': digest.hexdigest(),
    'mode': f'{stat.S_IMODE(metadata.st_mode):04o}',
    'owner': pwd.getpwuid(metadata.st_uid).pw_name,
    'group': grp.getgrgid(metadata.st_gid).gr_name,
}))
PY
        ) || return 1
        files_meta+=("$db_metadata")
    fi

    # 2. .env file
    if [[ -f "$gowave_dir/.env" ]]; then
        cp "$gowave_dir/.env" "$tmp_staging/files/opt/gowave/.env"
        local env_sha
        env_sha=$(sha256sum "$tmp_staging/files/opt/gowave/.env" | awk '{print $1}')
        files_meta+=("{\"path\": \"opt/gowave/.env\", \"sha256\": \"$env_sha\", \"mode\": \"0640\", \"owner\": \"root\", \"group\": \"gowave\"}")
    fi

    # 3. State JSON
    if [[ -f "$state_file" ]]; then
        cp "$state_file" "$tmp_staging/files/var/lib/gowave-auto-nginx/state.json"
        local state_sha
        state_sha=$(sha256sum "$tmp_staging/files/var/lib/gowave-auto-nginx/state.json" | awk '{print $1}')
        files_meta+=("{\"path\": \"var/lib/gowave-auto-nginx/state.json\", \"sha256\": \"$state_sha\", \"mode\": \"0600\", \"owner\": \"root\", \"group\": \"root\"}")
    fi

    # 4. NGINX project configurations
    for f in /etc/nginx/conf.d/gowave-*.conf /etc/nginx/stream-enabled/gowave-*.conf; do
        if [[ -f "$f" ]]; then
            local rel="${f#/}"
            local dest="$tmp_staging/files/$rel"
            mkdir -p "$(dirname "$dest")"
            cp "$f" "$dest"
            local f_sha
            f_sha=$(sha256sum "$dest" | awk '{print $1}')
            files_meta+=("{\"path\": \"$rel\", \"sha256\": \"$f_sha\", \"mode\": \"0644\", \"owner\": \"root\", \"group\": \"root\"}")
        fi
    done

    # 5. Let's Encrypt certificates
    if [[ -d /etc/letsencrypt ]]; then
        mkdir -p "$tmp_staging/files/etc/letsencrypt"
        for dir in archive live renewal; do
            if [[ -d "/etc/letsencrypt/$dir" ]]; then
                cp -a "/etc/letsencrypt/$dir" "$tmp_staging/files/etc/letsencrypt/"
            fi
        done
        # Record certificate files
        while IFS= read -r cfile; do
            if [[ -f "$cfile" ]]; then
                local rel="${cfile#$tmp_staging/files/}"
                local c_sha
                c_sha=$(sha256sum "$cfile" | awk '{print $1}')
                files_meta+=("{\"path\": \"$rel\", \"sha256\": \"$c_sha\", \"mode\": \"0600\", \"owner\": \"root\", \"group\": \"root\"}")
            fi
        done < <(find "$tmp_staging/files/etc/letsencrypt" -type f)
    fi

    # 6. Generate meta.json
    local files_json
    files_json=$(printf ',%s' "${files_meta[@]}")
    files_json="[${files_json:1}]"

    cat > "$tmp_staging/meta.json" <<EOF
{
  "format_version": 1,
  "created_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "backup_type": "panel",
  "source_os": {
    "arch": "$(uname -m)"
  },
  "files": $files_json
}
EOF

    mkdir -p "$(dirname "$output_file")"
    publish_archive "$output_file" "$tmp_staging"
    echo "Panel backup created successfully: $output_file (mode 0600)."
}

create_node_backup() {
    local output_file="$1"
    local node_dir="${2:-$DEFAULT_NODE_DIR}"

    # NODE_REQUIRED_MEMBERS: the Node's environment carries its keys, and a
    # backup without it is refused here rather than at restore time.
    if [[ ! -f "$node_dir/.env" || -L "$node_dir/.env" ]] || \
       ! grep -Eq '^SECRET_KEY=[^[:space:]]' "$node_dir/.env"; then
        echo "Error: $node_dir/.env is missing or has no SECRET_KEY, so a Node backup would not restore. Nothing was published." >&2
        return 1
    fi
    acquire_node_geodata_lock
    assert_no_pending_geodata_refresh

    echo "==> Creating GoWave Node Backup (Format v1)..."
    echo "SECURITY WARNING: Archive is UNENCRYPTED and contains Node credentials." >&2

    local tmp_staging
    tmp_staging=$(mktemp -d "/tmp/gowave-node-backup-XXXXXX")
    track_temp_dir "$tmp_staging"

    mkdir -p "$tmp_staging/files/opt/gowave-node"
    local files_meta=()

    if [[ -f "$node_dir/.env" ]]; then
        cp "$node_dir/.env" "$tmp_staging/files/opt/gowave-node/.env"
        local env_sha
        env_sha=$(sha256sum "$tmp_staging/files/opt/gowave-node/.env" | awk '{print $1}')
        files_meta+=("{\"path\": \"opt/gowave-node/.env\", \"sha256\": \"$env_sha\", \"mode\": \"0600\", \"owner\": \"root\", \"group\": \"root\"}")
    fi

    local geodata_meta
    if ! geodata_meta=$(python3 - "$node_dir" "$tmp_staging" <<'PY'
import hashlib
import json
import os
import re
import stat
import sys
import time
from pathlib import Path

node_dir = Path(sys.argv[1])
staging = Path(sys.argv[2])
XRAY_PREFIX = b"\x12\x01\x00"
SHA_RE = re.compile(r"[0-9a-f]{64}")
SOURCES = {
    "geoip": ("geoip.dat", "XTLS/Xray-rules-dat"),
    "geosite": ("geosite.dat", "Loyalsoldier/v2ray-rules-dat"),
}


def fail(message):
    print(message, file=sys.stderr)
    raise SystemExit(1)


def read_regular(path, label):
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    except FileNotFoundError:
        return None
    except OSError as exc:
        fail(f"Refusing Node backup: cannot read regular {label}: {exc.strerror}")
    with os.fdopen(fd, "rb") as handle:
        if not stat.S_ISREG(os.fstat(handle.fileno()).st_mode):
            fail(f"Refusing Node backup: {label} is not a regular file")
        return handle.read()


def valid_v2(doc, hashes, raw):
    if any(key in doc for key in ("version", "source", "geositeSha256", "geoipSha256")):
        fail("Refusing Node backup: geodata-manifest.json mixes schema v2 and legacy fields")
    if doc.get("schemaVersion") != 2:
        fail("Refusing Node backup: geodata-manifest.json has an unsupported schemaVersion")
    for key, (_, source) in SOURCES.items():
        entry = doc.get(key)
        if not isinstance(entry, dict) or entry.get("source") != source:
            fail(f"Refusing Node backup: geodata-manifest.json is missing the {key} provider {source}")
        release = entry.get("release")
        if release is not None and (not isinstance(release, str) or not release.strip()):
            fail(f"Refusing Node backup: geodata-manifest.json has an invalid {key}.release")
        digest = entry.get("sha256")
        if digest == hashes[key] and (
            release is not None or raw[key].startswith(XRAY_PREFIX)
        ):
            continue
        if digest != hashes[key]:
            return False
        fail(f"Refusing Node backup: geodata-manifest.json has unknown {key}.release for an unmarked file")
    return True


def valid_v1(doc, hashes):
    if any(key in doc for key in ("geoip", "geosite", "schemaVersion")):
        fail("Refusing Node backup: geodata-manifest.json mixes legacy and schema v2 fields")
    if doc.get("version") != 1:
        fail("Refusing Node backup: geodata-manifest.json has an unknown manifest version")
    if doc.get("source") != SOURCES["geosite"][1] or not isinstance(doc.get("release"), str) or not doc["release"].strip():
        fail("Refusing Node backup: geodata-manifest.json has unsupported source or missing release")
    for field, key in (("geositeSha256", "geosite"), ("geoipSha256", "geoip")):
        digest = doc.get(field)
        if not isinstance(digest, str) or not SHA_RE.fullmatch(digest):
            fail(f"Refusing Node backup: geodata-manifest.json has invalid {field}")
        if digest != hashes[key]:
            return False
    return True


last_error = "geodata files changed during snapshot"
for attempt in range(3):
    first = {
        "geosite": read_regular(node_dir / "geosite.dat", "geosite.dat"),
        "geoip": read_regular(node_dir / "geoip.dat", "geoip.dat"),
        "manifest": read_regular(node_dir / "geodata-manifest.json", "geodata-manifest.json"),
    }
    second = {
        "geosite": read_regular(node_dir / "geosite.dat", "geosite.dat"),
        "geoip": read_regular(node_dir / "geoip.dat", "geoip.dat"),
        "manifest": read_regular(node_dir / "geodata-manifest.json", "geodata-manifest.json"),
    }
    if first != second:
        last_error = "geodata files changed between reads"
        time.sleep(0.2)
        continue
    raw = {"geosite": first["geosite"], "geoip": first["geoip"]}
    manifest_raw = first["manifest"]
    if (raw["geosite"] is None) != (raw["geoip"] is None):
        last_error = "only one geodata database is present"
        time.sleep(0.2)
        continue
    if raw["geosite"] is None:
        if manifest_raw is not None:
            fail("Refusing Node backup: geodata-manifest.json is present without both geodata files")
        sys.exit(0)
    if not raw["geosite"] or not raw["geoip"]:
        fail("Refusing Node backup: staged geosite.dat or geoip.dat is empty")
    hashes = {key: hashlib.sha256(value).hexdigest() for key, value in raw.items()}
    manifest_out = None
    if manifest_raw is not None:
        try:
            doc = json.loads(manifest_raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            fail(f"Refusing Node backup: malformed geodata-manifest.json: {exc}")
        if not isinstance(doc, dict):
            fail("Refusing Node backup: geodata-manifest.json is not a JSON object")
        if "schemaVersion" in doc:
            matched = valid_v2(doc, hashes, raw)
        elif "version" in doc or "source" in doc:
            matched = valid_v1(doc, hashes)
        else:
            fail("Refusing Node backup: geodata-manifest.json has an unknown or mixed schema")
        if matched:
            manifest_out = manifest_raw
        else:
            last_error = "geodata-manifest.json does not match the saved database bytes"
            time.sleep(0.2)
            continue
    elif (raw["geosite"].startswith(XRAY_PREFIX)) != (raw["geoip"].startswith(XRAY_PREFIX)):
        last_error = "only one geodata database carries the Xray update prefix"
        time.sleep(0.2)
        continue
    staged_node = staging / "files" / "opt" / "gowave-node"
    staged_node.mkdir(parents=True, exist_ok=True)
    entries = []
    for key, fname in (("geosite", "geosite.dat"), ("geoip", "geoip.dat")):
        target = staged_node / fname
        target.write_bytes(raw[key])
        os.chmod(target, 0o644)
        entries.append((f"opt/gowave-node/{fname}", hashlib.sha256(raw[key]).hexdigest()))
    if manifest_out is not None:
        target = staged_node / "geodata-manifest.json"
        target.write_bytes(manifest_out)
        os.chmod(target, 0o644)
        entries.append(("opt/gowave-node/geodata-manifest.json", hashlib.sha256(manifest_out).hexdigest()))
    for rel, digest in entries:
        print(f"{rel}\t{digest}")
    break
else:
    fail(f"Refusing Node backup: inconsistent geodata snapshot ({last_error})")
PY
    ); then
        echo "Error: Node geodata snapshot is not consistent. Nothing was published." >&2
        return 1
    fi
    if [[ -n "$geodata_meta" ]]; then
        local geo_rel geo_sha
        while IFS=$'\t' read -r geo_rel geo_sha; do
            [[ -n "$geo_rel" ]] || continue
            files_meta+=("{\"path\": \"$geo_rel\", \"sha256\": \"$geo_sha\", \"mode\": \"0644\", \"owner\": \"root\", \"group\": \"root\"}")
        done <<< "$geodata_meta"
    fi

    local files_json
    files_json=$(printf ',%s' "${files_meta[@]}")
    files_json="[${files_json:1}]"

    cat > "$tmp_staging/meta.json" <<EOF
{
  "format_version": 1,
  "created_at": "$(date -u +%Y-%m-%dT%H:%M:%SZ)",
  "backup_type": "node",
  "source_os": {
    "arch": "$(uname -m)"
  },
  "files": $files_json
}
EOF

    mkdir -p "$(dirname "$output_file")"
    publish_archive "$output_file" "$tmp_staging"
    echo "Node backup created successfully: $output_file (mode 0600)."
}

# This is a read-only report, not another restore transaction. Neither the
# login note nor the service credentials belong to the v1 archive.
report_panel_access() {
    local snapshot="$1" healthy="$2" path
    for path in /var/lib/gowave-auto-nginx/credentials.env /root/gowave-credentials.txt; do
        if [[ -L "$path" ]]; then
            log_warn "$path: symlink left untouched"
        elif [[ -e "$path" ]]; then
            log_info "$path: preserved"
        else
            log_info "$path: absent, not created"
        fi
    done

    if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - \
        "$snapshot/state.json" "$STATE_FILE" "$DEFAULT_GOWAVE_DIR" "$healthy" 2>/dev/null <<'PY'
import json
from pathlib import Path
import sqlite3
import sys

from modules.panel_access import LOCAL, probe
from modules.panel_credentials import local_origin, read_document, read_service, require

before, current, directory, healthy = sys.argv[1:]
# Restoring an older database can undo later revocations. Compare both
# histories before the snapshot is discarded; never delete records here.
retired = set()
incomplete = False
for path in (before, current):
    try:
        progress = json.loads(read_document(Path(path))[0]).get('panelAccess', {})
        ids = progress.get('retired', [])
        require(isinstance(ids, list) and all(isinstance(item, str) for item in ids))
        retired.update(ids)
    except FileNotFoundError:
        continue
    except Exception:
        incomplete = True
if incomplete:
    print('[WARN] Revocation history incomplete.')
try:
    if retired:
        uri = (Path(directory) / 'gowave.db').absolute().as_uri() + '?mode=ro'
        with sqlite3.connect(uri, uri=True) as db:
            returned = sum(row[0] in retired for row in db.execute('SELECT uuid FROM api_tokens'))
        print(f'[INFO] Previously revoked records: checked {len(retired)}, restored {returned}.')
        if returned:
            print('[WARN] Previously revoked tokens may be active again. Review them in the Panel now.')
    elif not incomplete:
        print('[INFO] No recorded revocations to compare.')
except Exception:
    print('[WARN] Could not verify previous revocations.')

# Only probe the local Panel started and verified by this restore. Do not
# authenticate with the login note or request an administrator session.
ready = True
for prefix, label in (('MANAGEMENT', 'management'), ('SCOPED', 'subscriptions')):
    try:
        require(healthy == 'true' and directory == '/opt/gowave')
        origin = local_origin(current, LOCAL)
        values, _ = read_service(origin, management_only=prefix == 'MANAGEMENT')
        status = probe(values, prefix)
    except Exception:
        status = 'not verified'
    if status:
        print(f'[WARN] Panel {label} access: not ready ({status}).')
    else:
        print(f'[INFO] Panel {label} access: ready.')
    ready = ready and not status
sys.exit(0 if ready else 1)
PY
    then
        log_warn 'Panel service access incomplete. Check the local Panel and run gowave-auto.sh recover --panel-access explicitly with administrator access.'
    fi
    log_warn 'A database restore can undo revocations. Review previous revocations in the Panel, including those not recorded locally.'
}

cmd_restore() {
    local archive="$1"
    local expected_type="${2:-panel}"

    [[ -f "$archive" ]] || die "Archive $archive not found"
    if command -v acquire_mutation_lock >/dev/null 2>&1; then
        acquire_mutation_lock || die "Could not acquire host mutation lock"
    fi
    if [[ "$expected_type" == "node" || -f "$NODE_GEODATA_STATE_DIR/journal.json" ]]; then
        acquire_node_geodata_lock
        assert_no_pending_geodata_refresh
    fi

    echo "==> Initiating Restore from $archive (type: $expected_type)..."

    local staging_dir
    staging_dir=$(mktemp -d "/tmp/gowave-restore-staging-XXXXXX")
    track_temp_dir "$staging_dir"

    echo "Running 15-point preflight archive security validation..."
    validate_archive_py "$archive" "$expected_type" "$staging_dir"

    # Pre-check: verify SQLite integrity, schema compatibility, state consistency,
    # and scope-local geodata readiness BEFORE stopping services or modifying live files.
    if [[ "$expected_type" == "panel" ]]; then
        [[ -s "$staging_dir/files/opt/gowave/gowave.db" ]] || die "Panel archive does not contain a non-empty gowave.db"
        echo "Verifying staged SQLite database integrity..."
        local integrity_ok
        integrity_ok=$(python3 - "$staging_dir/files/opt/gowave/gowave.db" <<'PY'
import sqlite3, sys
try:
    conn = sqlite3.connect(sys.argv[1])
    res = conn.execute('PRAGMA integrity_check;').fetchall()
    conn.close()
    if res and res[0][0] == 'ok':
        print('ok')
    else:
        print(f'corrupt: {res}')
        sys.exit(1)
except Exception as e:
    print(f'error: {e}')
    sys.exit(1)
PY
) || integrity_ok="failed"
        if [[ "$integrity_ok" != "ok" ]]; then
            die "Pre-restore check failed: staged database integrity check returned: $integrity_ok"
        fi
        echo "Staged database integrity check PASSED."

        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - \
            "$staging_dir" "$STATE_FILE" "$DEFAULT_NODE_DIR" "${XRAY_CORE_BIN:-$DEFAULT_NODE_DIR/rw-core}" <<'PY' || die "Pre-restore Panel schema/policy/geodata preflight failed"
import json
import os
from pathlib import Path
import sqlite3
import subprocess
import sys

staging_dir_s, live_state_s, node_dir_s, core_bin_s = sys.argv[1:5]
staging_dir = Path(staging_dir_s)
db_path = staging_dir / "files" / "opt" / "gowave" / "gowave.db"
archived_state_path = staging_dir / "files" / "var" / "lib" / "gowave-auto-nginx" / "state.json"
live_state_path = Path(live_state_s)
node_dir = Path(node_dir_s)

from modules.api_client import GoWaveAPIError, atomic_write_state, get_server_routing_map
from modules.cascade_backup import CascadeBackupPreflightError, preflight_panel_cascade_restore
from modules.server_dns import ServerDnsStateError, extract_dns_geosite_refs, get_server_dns_map


def fail(msg):
    print(f"Pre-restore check failed: {msg}", file=sys.stderr)
    sys.exit(1)


def _extract_geodata_refs(raw_cfg_text):
    try:
        cfg = json.loads(raw_cfg_text) if isinstance(raw_cfg_text, str) else raw_cfg_text
    except (ValueError, TypeError):
        return [], []
    if not isinstance(cfg, dict):
        return [], []
    geosites, geoips = [], []
    for rule in ((cfg.get("routing") or {}).get("rules") or []):
        if not isinstance(rule, dict):
            continue
        for d in (rule.get("domain") or []):
            if isinstance(d, str) and d.startswith("geosite:") and d not in geosites:
                geosites.append(d)
        for ip_item in (rule.get("ip") or []):
            if isinstance(ip_item, str) and ip_item.startswith("geoip:") and ip_item not in geoips:
                geoips.append(ip_item)
    for d in extract_dns_geosite_refs(cfg):
        if d not in geosites:
            geosites.append(d)
    return geosites, geoips


conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
try:
    cp_cols = {row[1] for row in conn.execute("PRAGMA table_info(config_profiles);").fetchall()}
    node_cols = {row[1] for row in conn.execute("PRAGMA table_info(nodes);").fetchall()}
    if not {"uuid", "name", "config"} <= cp_cols:
        fail(f"SQLite table 'config_profiles' lacks required columns (uuid, name, config); found {sorted(cp_cols)}")
    if not {"uuid", "name", "active_config_profile_uuid"} <= node_cols:
        fail(f"SQLite table 'nodes' lacks required columns (uuid, name, active_config_profile_uuid); found {sorted(node_cols)}")

    db_profiles = {}
    for p_uuid, p_name, p_cfg in conn.execute("SELECT uuid, name, config FROM config_profiles;").fetchall():
        db_profiles[str(p_uuid)] = {"name": str(p_name or ""), "config": p_cfg}

    has_addr = "address" in node_cols
    query = "SELECT uuid, name, active_config_profile_uuid" + (", address" if has_addr else "") + " FROM nodes;"
    db_nodes = {}
    for row in conn.execute(query).fetchall():
        n_uuid = str(row[0])
        db_nodes[n_uuid] = {
            "name": str(row[1] or ""),
            "active_profile_uuid": str(row[2] or ""),
            "address": str(row[3] or "") if has_addr else "",
        }
finally:
    conn.close()

state_source = "none"
effective_state = None
archived_state_obj = None
live_state_obj = None
if archived_state_path.is_file() and not archived_state_path.is_symlink():
    try:
        archived_state_obj = json.loads(archived_state_path.read_text(encoding="utf-8"))
        effective_state = archived_state_obj
        state_source = "archived"
    except (OSError, ValueError) as exc:
        fail(f"archived state.json is unreadable: {exc}")
if os.path.lexists(live_state_path):
    if live_state_path.is_symlink():
        fail(f"preserved state.json path is a symlink: {live_state_path}")
    try:
        live_state_obj = json.loads(live_state_path.read_text(encoding="utf-8"))
        if effective_state is None:
            effective_state = live_state_obj
            state_source = "preserved"
    except (OSError, ValueError) as exc:
        fail(f"preserved state.json is unreadable: {exc}")

if effective_state is not None:
    if not isinstance(effective_state, dict):
        fail(f"{state_source} state.json root must be a JSON object")
    if "serverRouting" in effective_state:
        try:
            sr_map = get_server_routing_map(effective_state)
        except GoWaveAPIError as exc:
            fail(f"{state_source} state.json has invalid serverRouting: {exc}")
    else:
        sr_map = {}

    for uid, entry in sr_map.items():
        if uid not in db_nodes:
            fail(f"{state_source} state.json serverRouting references missing node UUID '{uid}' in archived database")
        p_ref = str(entry.get("profileUuid") or "")
        if p_ref:
            if p_ref not in db_profiles:
                fail(f"{state_source} state.json serverRouting references missing profile UUID '{p_ref}' in archived database")
            active_p = db_nodes[uid]["active_profile_uuid"]
            if active_p and active_p != p_ref:
                fail(f"{state_source} state.json profileUuid '{p_ref}' mismatches archived node '{uid}' active_config_profile_uuid '{active_p}'")

    if "serverDns" in effective_state:
        try:
            sdns_map = get_server_dns_map(effective_state)
        except ServerDnsStateError as exc:
            fail(f"{state_source} state.json has invalid serverDns: {exc}")
    else:
        sdns_map = {}

    for uid, entry in sdns_map.items():
        if uid not in db_nodes:
            fail(f"{state_source} state.json serverDns references missing node UUID '{uid}' in archived database")
        p_ref = str(entry.get("profileUuid") or "")
        if p_ref:
            if p_ref not in db_profiles:
                fail(f"{state_source} state.json serverDns references missing profile UUID '{p_ref}' in archived database")
            active_p = db_nodes[uid]["active_profile_uuid"]
            if active_p and active_p != p_ref:
                fail(f"{state_source} state.json serverDns profileUuid '{p_ref}' mismatches archived node '{uid}' active_config_profile_uuid '{active_p}'")

    if state_source == "preserved":
        local_uid = str(effective_state.get("localNodeUuid") or "")
        local_puid = str(effective_state.get("profileUuid") or "")
        if local_uid and local_uid not in db_nodes:
            fail(f"preserved state.json localNodeUuid '{local_uid}' does not exist in archived database")
        if local_puid and local_puid not in db_profiles:
            fail(f"preserved state.json profileUuid '{local_puid}' does not exist in archived database")
        for n_item in (effective_state.get("nodes") or []):
            if not isinstance(n_item, dict):
                continue
            n_uid = str(n_item.get("uuid") or "")
            n_puid = str(n_item.get("profileUuid") or "")
            if n_uid and n_uid not in db_nodes:
                fail(f"preserved state.json node UUID '{n_uid}' does not exist in archived database")
            if n_puid and n_puid not in db_profiles:
                fail(f"preserved state.json node profileUuid '{n_puid}' does not exist in archived database")
else:
    unmanaged_geoprofiles = []
    for p_uid, p_meta in db_profiles.items():
        gs, gi = _extract_geodata_refs(p_meta["config"])
        if gs or gi:
            unmanaged_geoprofiles.append(f"{p_meta['name']} ({p_uid})")
    if unmanaged_geoprofiles:
        print(
            "WARNING: Neither archived nor live state.json exists; geodata-dependent profiles marked unmanaged without inventing policy: "
            + ", ".join(unmanaged_geoprofiles),
            file=sys.stderr,
        )

try:
    cascade_res = preflight_panel_cascade_restore(db_path, archived_state_obj, live_state_obj)
except CascadeBackupPreflightError as exc:
    fail(str(exc))
if cascade_res.get("checked"):
    tags_map = cascade_res.get("cascade_tags_by_profile") or {}
    if tags_map:
        (staging_dir / "cascade-tags-by-profile.json").write_text(
            json.dumps(tags_map), encoding="utf-8"
        )
    if cascade_res.get("state_modified") and state_source == "archived":
        effective_state = cascade_res["merged_state"]
        atomic_write_state(effective_state, archived_state_path)

# Scope boundary: validate local .dat only for local AIO node with geodata dependencies.
local_aio_profile_uuid = ""
has_remote_nodes = False
if effective_state is not None:
    local_uid = str(effective_state.get("localNodeUuid") or "")
    mode = str(effective_state.get("installationMode") or "")
    for uid, n_meta in db_nodes.items():
        if uid == local_uid or n_meta["address"] == "127.0.0.1":
            local_aio_profile_uuid = n_meta["active_profile_uuid"] or str(effective_state.get("profileUuid") or "")
        elif n_meta["address"] and n_meta["address"] != "127.0.0.1":
            has_remote_nodes = True
    for s_node in (effective_state.get("nodes") or []):
        if isinstance(s_node, dict):
            s_addr = str(s_node.get("address") or "")
            if s_addr and s_addr != "127.0.0.1":
                has_remote_nodes = True
    if mode == "panel-only" and db_nodes:
        has_remote_nodes = True
    if not local_aio_profile_uuid and mode == "all-in-one":
        local_aio_profile_uuid = str(effective_state.get("profileUuid") or "")
else:
    for uid, n_meta in db_nodes.items():
        if n_meta["address"] == "127.0.0.1":
            local_aio_profile_uuid = n_meta["active_profile_uuid"]
        elif n_meta["address"] and n_meta["address"] != "127.0.0.1":
            has_remote_nodes = True

if local_aio_profile_uuid and local_aio_profile_uuid in db_profiles:
    gs_cats, gi_cats = _extract_geodata_refs(db_profiles[local_aio_profile_uuid]["config"])
    if gs_cats or gi_cats:
        gs_file = node_dir / "geosite.dat"
        gi_file = node_dir / "geoip.dat"
        if not (gs_file.is_file() and not gs_file.is_symlink() and gs_file.stat().st_size > 0
                and gi_file.is_file() and not gi_file.is_symlink() and gi_file.stat().st_size > 0):
            fail(
                f"AIO local node profile uses geodata dependencies ({', '.join(gs_cats + gi_cats)}) "
                f"but geosite.dat/geoip.dat are missing in {node_dir}. "
                "Restore node scope or deliver geodata assets before restoring the Panel."
            )
        core_bin = Path(core_bin_s)
        if core_bin.is_file() and os.access(core_bin, os.X_OK):
            test_cfg = staging_dir / "aio-geodata-preflight.json"
            rules = []
            if gs_cats:
                rules.append({"type": "field", "domain": gs_cats, "outboundTag": "DIRECT"})
            if gi_cats:
                rules.append({"type": "field", "ip": gi_cats, "outboundTag": "DIRECT"})
            test_cfg.write_text(
                json.dumps({
                    "log": {"loglevel": "error"},
                    "inbounds": [{"tag": "dummy", "listen": "127.0.0.1", "port": 19991, "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}}],
                    "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}],
                    "routing": {"rules": rules},
                }),
                encoding="utf-8",
            )
            env = dict(os.environ, XRAY_LOCATION_ASSET=str(node_dir))
            proc = subprocess.run([str(core_bin), "run", "-test", "-c", str(test_cfg)], env=env, capture_output=True, text=True, check=False)
            test_cfg.unlink(missing_ok=True)
            if proc.returncode != 0:
                fail(f"local AIO geodata category check failed in {core_bin}: {(proc.stderr or proc.stdout).strip()}")

if has_remote_nodes:
    print(
        "WARNING: Remote node geodata readiness was not verified locally (Panel restore performs no hidden SSH to nodes).",
        file=sys.stderr,
    )
PY
    else
        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - \
            "$staging_dir" "$DEFAULT_NODE_DIR" "${XRAY_CORE_BIN:-$DEFAULT_NODE_DIR/rw-core}" <<'PY' || die "Pre-restore Node geodata preflight failed"
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys

staging_dir = Path(sys.argv[1])
node_dir = Path(sys.argv[2])
core_bin = Path(sys.argv[3])
staged_node = staging_dir / "files" / "opt" / "gowave-node"
gs = staged_node / "geosite.dat"
gi = staged_node / "geoip.dat"
mf = staged_node / "geodata-manifest.json"


def fail(msg):
    print(f"Pre-restore check failed: {msg}", file=sys.stderr)
    sys.exit(1)


def sha256_file(path):
    h = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


env_file = staged_node / ".env"
if not env_file.is_file() or env_file.is_symlink():
    fail("Node archive is missing its regular .env file")
try:
    env_bytes = env_file.read_bytes()
except OSError as exc:
    fail(f"Node archive .env cannot be read: {exc}")
if not any(
    line.startswith(b"SECRET_KEY=") and line.split(b"=", 1)[1].strip()
    for line in env_bytes.splitlines()
):
    fail("Node archive .env has no non-empty SECRET_KEY")


has_gs = gs.is_file()
has_gi = gi.is_file()
has_mf = mf.is_file()
if has_gs != has_gi:
    fail("Node archive must include both geosite.dat and geoip.dat together or neither")
if has_mf and not (has_gs and has_gi):
    fail("Node archive carries geodata-manifest.json without both geosite.dat and geoip.dat")
if not has_gs and not has_gi:
    print("Legacy node archive contains no geodata files; existing local geodata will be preserved.")
    sys.exit(0)

if gs.stat().st_size == 0 or gi.stat().st_size == 0:
    fail("Staged geosite.dat or geoip.dat is empty")

if has_mf:
    try:
        m = json.loads(mf.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        fail(f"Malformed geodata-manifest.json in Node archive: {exc}")
    if not isinstance(m, dict):
        fail("Malformed geodata-manifest.json in Node archive: expected an object")
    if "schemaVersion" in m:
        if any(key in m for key in ("version", "source", "geositeSha256", "geoipSha256")):
            fail("geodata-manifest.json in Node archive mixes schema v2 and legacy fields")
        if m.get("schemaVersion") != 2:
            fail("geodata-manifest.json in Node archive has an unsupported schemaVersion")
        for key, fname, source, fpath in (
            ("geoip", "geoip.dat", "XTLS/Xray-rules-dat", gi),
            ("geosite", "geosite.dat", "Loyalsoldier/v2ray-rules-dat", gs),
        ):
            entry = m.get(key)
            if not isinstance(entry, dict) or entry.get("source") != source:
                fail(f"geodata-manifest.json in Node archive is missing the {key} provider {source}")
            rel = entry.get("release")
            if rel is not None and (not isinstance(rel, str) or not rel.strip()):
                fail(f"geodata-manifest.json in Node archive has an invalid {key}.release")
            actual_sha = sha256_file(fpath)
            if entry.get("sha256") != actual_sha:
                fail(f"{fname} SHA-256 mismatch against geodata-manifest.json in Node archive")
            if rel is None and not fpath.read_bytes().startswith(b"\x12\x01\x00"):
                fail(f"geodata-manifest.json in Node archive has unknown {key}.release for an unmarked file")
    elif "version" in m or "source" in m:
        if any(key in m for key in ("geoip", "geosite", "schemaVersion")):
            fail("geodata-manifest.json in Node archive mixes legacy and schema v2 fields")
        if m.get("version") != 1:
            fail("geodata-manifest.json in Node archive has an unknown manifest version")
        if m.get("source") != "Loyalsoldier/v2ray-rules-dat" or not m.get("release"):
            fail("geodata-manifest.json in Node archive has unsupported source or missing release")
        if sha256_file(gs) != m.get("geositeSha256"):
            fail("geosite.dat SHA-256 mismatch against geodata-manifest.json in Node archive")
        if sha256_file(gi) != m.get("geoipSha256"):
            fail("geoip.dat SHA-256 mismatch against geodata-manifest.json in Node archive")
    else:
        fail("geodata-manifest.json in Node archive has an unknown or mixed schema")
else:
    print(
        "WARNING: Node archive includes geodata without geodata-manifest.json; assets are unconfirmed and the schedule stays disabled.",
        file=sys.stderr,
    )

if core_bin.is_file() and os.access(core_bin, os.X_OK):
    test_cfg = staging_dir / "node-geodata-preflight.json"
    test_cfg.write_text(
        json.dumps({
            "log": {"loglevel": "error"},
            "inbounds": [{"tag": "dummy", "listen": "127.0.0.1", "port": 19992, "protocol": "dokodemo-door", "settings": {"address": "127.0.0.1"}}],
            "outbounds": [{"tag": "DIRECT", "protocol": "freedom"}],
            "routing": {
                "rules": [
                    {
                        "type": "field",
                        "domain": ["geosite:category-ads-all", "geosite:category-ru", "geosite:cn", "geosite:category-ir"],
                        "outboundTag": "DIRECT",
                    },
                    {
                        "type": "field",
                        "ip": ["geoip:private", "geoip:ru", "geoip:cn", "geoip:ir"],
                        "outboundTag": "DIRECT",
                    },
                ]
            },
        }),
        encoding="utf-8",
    )
    env = dict(os.environ, XRAY_LOCATION_ASSET=str(staged_node))
    proc = subprocess.run([str(core_bin), "run", "-test", "-c", str(test_cfg)], env=env, capture_output=True, text=True, check=False)
    test_cfg.unlink(missing_ok=True)
    if proc.returncode != 0:
        fail(f"Node archive geodata categories failed rw-core verification: {(proc.stderr or proc.stdout).strip()}")
PY
    fi

    local ts
    ts=$(date +%s)
    local restore_snap="${RECOVERY_STORE}/restore-${ts}"
    mkdir -p "$restore_snap"
    chmod 0700 "$restore_snap" 2>/dev/null || true

    # Helper function to write journal atomically. Do not hide journal failures:
    # the journal is the recovery contract, not best-effort telemetry.
    update_restore_journal() {
        local j_state="$1"
        local j_snap="${2:-$restore_snap}"
        local j_err="${3:-}"

        PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$JOURNAL_FILE" "$j_state" "$j_snap" "$j_err" "$ts" <<'PY'
import sys, time
from modules.recovery import write_journal_atomically
jdata = {
    "transaction_id": "restore-" + sys.argv[5],
    "op": "restore",
    "state": sys.argv[2],
    "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    "snapshot_dir": sys.argv[3],
}
if sys.argv[4]:
    jdata["error"] = sys.argv[4]
write_journal_atomically(sys.argv[1], jdata)
PY
    }

    fail_snapshot_preflight() {
        local reason="$1"
        log_err "$reason; live data was not modified."
        if [[ "$gowave_was_active" == "true" ]] && [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
            systemctl start gowave.service
            systemctl is-active --quiet gowave.service
        fi
        if [[ "$gowave_node_was_active" == "true" ]] && [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
            systemctl start gowave-node.service
            systemctl is-active --quiet gowave-node.service
        fi
        update_restore_journal "ROLLED_BACK" "$restore_snap" "$reason"
        die "$reason"
    }

    # Refuse to overwrite an incomplete journal owned by another operation.
    if [[ -e "$JOURNAL_FILE" || -L "$JOURNAL_FILE" ]]; then
        if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$JOURNAL_FILE" <<'PY'
import sys
from modules.recovery import is_journal_incomplete

incomplete, _data, reason = is_journal_incomplete(sys.argv[1])
if incomplete:
    print(f"Refusing restore: {reason}", file=sys.stderr)
    sys.exit(1)
PY
        then
            die "Existing recovery journal at $JOURNAL_FILE is incomplete; reconcile it before running restore."
        fi
    fi

    # Step 1: Initialize PREPARED journal state.
    update_restore_journal "PREPARED"

    # Stop the target service before taking its rollback snapshot.
    local gowave_was_active=false
    local gowave_node_was_active=false
    if [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
        if [[ "$expected_type" == "panel" ]]; then
            if systemctl is-active --quiet gowave.service 2>/dev/null; then
                gowave_was_active=true
                echo "Stopping gowave.service before snapshot and database restoration..."
                systemctl stop gowave.service
            fi
        else
            if systemctl is-active --quiet gowave-node.service 2>/dev/null; then
                gowave_node_was_active=true
                echo "Stopping gowave-node.service before restoration..."
                systemctl stop gowave-node.service
            fi
        fi
    fi

    # Step 2: Capture a consistent and complete rollback snapshot before APPLYING.
    echo "Capturing pre-restore snapshot in $restore_snap..."
    if [[ "$expected_type" == "panel" ]]; then
        [[ -s "$DEFAULT_GOWAVE_DIR/gowave.db" ]] || fail_snapshot_preflight "Live GoWave database is missing or empty"
        echo "Taking consistent SQLite Online Backup of current gowave.db..."
        if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$DEFAULT_GOWAVE_DIR/gowave.db" "$restore_snap/gowave.db" <<'PY'
import sys
from modules.recovery import sqlite_online_backup
sqlite_online_backup(sys.argv[1], sys.argv[2])
PY
        then
            fail_snapshot_preflight "Could not capture a consistent pre-restore SQLite snapshot"
        fi
        local had_env=0 had_state=0
        if [[ -f "$DEFAULT_GOWAVE_DIR/.env" ]]; then
            had_env=1
            cp -p "$DEFAULT_GOWAVE_DIR/.env" "$restore_snap/.env" || fail_snapshot_preflight "Could not snapshot the Panel environment"
        fi
        if [[ -f "$STATE_FILE" ]]; then
            had_state=1
            cp -p "$STATE_FILE" "$restore_snap/state.json" || fail_snapshot_preflight "Could not snapshot installation state"
        fi
        printf 'HAD_ENV=%s\nHAD_STATE=%s\n' "$had_env" "$had_state" > "$restore_snap/presence.env"
        if [[ -d /etc/nginx ]]; then
            mkdir -p "$restore_snap/etc"
            cp -a /etc/nginx "$restore_snap/etc/nginx" || fail_snapshot_preflight "Could not snapshot NGINX configuration"
        fi
        if [[ -d /etc/letsencrypt ]]; then
            mkdir -p "$restore_snap/etc"
            cp -a /etc/letsencrypt "$restore_snap/etc/letsencrypt" || fail_snapshot_preflight "Could not snapshot ACME certificates"
        fi
    else
        local had_env=0
        if [[ -f "$DEFAULT_NODE_DIR/.env" ]]; then
            had_env=1
            cp -p "$DEFAULT_NODE_DIR/.env" "$restore_snap/.env" || fail_snapshot_preflight "Could not snapshot the Node environment"
        fi
        local had_gs=0 had_gi=0 had_mf=0
        if [[ -f "$DEFAULT_NODE_DIR/geosite.dat" ]]; then
            had_gs=1
            cp -p "$DEFAULT_NODE_DIR/geosite.dat" "$restore_snap/geosite.dat" || fail_snapshot_preflight "Could not snapshot geosite.dat"
        fi
        if [[ -f "$DEFAULT_NODE_DIR/geoip.dat" ]]; then
            had_gi=1
            cp -p "$DEFAULT_NODE_DIR/geoip.dat" "$restore_snap/geoip.dat" || fail_snapshot_preflight "Could not snapshot geoip.dat"
        fi
        if [[ -f "$DEFAULT_NODE_DIR/geodata-manifest.json" ]]; then
            had_mf=1
            cp -p "$DEFAULT_NODE_DIR/geodata-manifest.json" "$restore_snap/geodata-manifest.json" || fail_snapshot_preflight "Could not snapshot geodata-manifest.json"
        fi
        printf 'HAD_ENV=%s\nHAD_GEOSITE=%s\nHAD_GEOIP=%s\nHAD_MANIFEST=%s\n' \
            "$had_env" "$had_gs" "$had_gi" "$had_mf" > "$restore_snap/presence.env"
    fi

    # Prune recovery snapshots
    python3 - "$SCRIPT_DIR" "$RECOVERY_STORE" <<'PY' 2>/dev/null || true
import sys

script_dir, store = sys.argv[1:3]
for candidate in (script_dir, '/opt/gowave-auto-nginx'):
    if candidate not in sys.path:
        sys.path.insert(0, candidate)
from modules.recovery import prune_snapshots
prune_snapshots(store)
PY

    # Rollback function on failure
    rollback_restore() {
        local reason="${1:-Unknown error}"
        log_err "Restore failed: $reason. Triggering automatic rollback to pre-restore snapshot..."
        update_restore_journal "ROLLBACK_REQUIRED" "$restore_snap" "$reason"

        if [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
            systemctl stop gowave.service 2>/dev/null || true
            systemctl stop gowave-node.service 2>/dev/null || true
        fi

        if [[ "$expected_type" == "panel" ]]; then
            if [[ -n "${restoring_db:-}" ]]; then
                rm -f "$restoring_db"
            fi
            rm -f "$DEFAULT_GOWAVE_DIR/.env.restoring" \
                  "$DEFAULT_GOWAVE_DIR/state.json.restoring" \
                  "$STATE_FILE.restoring"
            if [[ -f "$restore_snap/gowave.db" ]]; then
                cp "$restore_snap/gowave.db" "$DEFAULT_GOWAVE_DIR/gowave.db.rollback"
                chmod 0640 "$DEFAULT_GOWAVE_DIR/gowave.db.rollback"
                if [[ "$(id -u)" -eq 0 ]] && id -u gowave >/dev/null 2>&1; then
                    chown gowave:gowave "$DEFAULT_GOWAVE_DIR/gowave.db.rollback"
                fi
                rm -f "$DEFAULT_GOWAVE_DIR/gowave.db-wal" "$DEFAULT_GOWAVE_DIR/gowave.db-shm"
                mv -f "$DEFAULT_GOWAVE_DIR/gowave.db.rollback" "$DEFAULT_GOWAVE_DIR/gowave.db"
            fi
            local HAD_ENV=0 HAD_STATE=0
            if [[ -f "$restore_snap/presence.env" ]]; then
                local pk pv
                while IFS='=' read -r pk pv; do
                    case "$pk" in
                        HAD_ENV) HAD_ENV="$pv" ;;
                        HAD_STATE) HAD_STATE="$pv" ;;
                    esac
                done < "$restore_snap/presence.env"
            else
                [[ -f "$restore_snap/.env" ]] && HAD_ENV=1
                [[ -f "$restore_snap/state.json" ]] && HAD_STATE=1
            fi
            if (( HAD_ENV == 1 )) && [[ -f "$restore_snap/.env" ]]; then
                cp -p "$restore_snap/.env" "$DEFAULT_GOWAVE_DIR/.env"
                chmod 0640 "$DEFAULT_GOWAVE_DIR/.env" 2>/dev/null || true
                if [[ "$(id -u)" -eq 0 ]] && id -u gowave >/dev/null 2>&1; then
                    chown root:gowave "$DEFAULT_GOWAVE_DIR/.env" 2>/dev/null || true
                fi
            elif (( HAD_ENV == 0 )); then
                rm -f "$DEFAULT_GOWAVE_DIR/.env"
            fi
            if (( HAD_STATE == 1 )) && [[ -f "$restore_snap/state.json" ]]; then
                mkdir -p "$(dirname "$STATE_FILE")"
                install -m 0600 "$restore_snap/state.json" "$STATE_FILE"
            elif (( HAD_STATE == 0 )); then
                rm -f "$STATE_FILE"
            fi
            if [[ -d "$restore_snap/etc/letsencrypt" ]]; then
                mkdir -p /etc/letsencrypt
                cp -a "$restore_snap/etc/letsencrypt/." /etc/letsencrypt/
            fi
            if [[ -d "$restore_snap/etc/nginx" ]]; then
                mkdir -p /etc/nginx/conf.d /etc/nginx/stream-enabled
                rm -f /etc/nginx/conf.d/gowave-*.conf
                rm -f /etc/nginx/stream-enabled/gowave-*.conf
                cp -a "$restore_snap/etc/nginx/." /etc/nginx/
                # The bootstrap vhost is outside the Format v1 allowlist, so the
                # archive can neither carry nor restore it; deleting it here
                # would silently stop HTTP-01 for the next certificate.
                if [[ -f /etc/nginx/conf.d/00-bootstrap-acme.conf ]]; then
                    echo "Preserved /etc/nginx/conf.d/00-bootstrap-acme.conf: it serves HTTP-01 and Format v1 does not carry it."
                fi
                nginx -t
            fi
            if [[ "$gowave_was_active" == "true" ]] && [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
                systemctl start gowave.service
                systemctl is-active --quiet gowave.service
                if command -v nginx >/dev/null 2>&1; then
                    nginx -t
                    systemctl reload nginx
                    systemctl is-active --quiet nginx
                fi
            fi
        else
            rm -f "$DEFAULT_NODE_DIR/.env.restoring" \
                  "$DEFAULT_NODE_DIR/geosite.dat.restoring" \
                  "$DEFAULT_NODE_DIR/geoip.dat.restoring" \
                  "$DEFAULT_NODE_DIR/geodata-manifest.json.restoring"
            local HAD_ENV=0 HAD_GEOSITE=0 HAD_GEOIP=0 HAD_MANIFEST=0
            if [[ -f "$restore_snap/presence.env" ]]; then
                local pk pv
                while IFS='=' read -r pk pv; do
                    case "$pk" in
                        HAD_ENV) HAD_ENV="$pv" ;;
                        HAD_GEOSITE) HAD_GEOSITE="$pv" ;;
                        HAD_GEOIP) HAD_GEOIP="$pv" ;;
                        HAD_MANIFEST) HAD_MANIFEST="$pv" ;;
                    esac
                done < "$restore_snap/presence.env"
            else
                [[ -f "$restore_snap/.env" ]] && HAD_ENV=1
                [[ -f "$restore_snap/geosite.dat" ]] && HAD_GEOSITE=1
                [[ -f "$restore_snap/geoip.dat" ]] && HAD_GEOIP=1
                [[ -f "$restore_snap/geodata-manifest.json" ]] && HAD_MANIFEST=1
            fi
            if (( HAD_ENV == 1 )) && [[ -f "$restore_snap/.env" ]]; then
                cp -p "$restore_snap/.env" "$DEFAULT_NODE_DIR/.env"
                chmod 0600 "$DEFAULT_NODE_DIR/.env" 2>/dev/null || true
            elif (( HAD_ENV == 0 )); then
                rm -f "$DEFAULT_NODE_DIR/.env"
            fi
            if (( HAD_GEOSITE == 1 )) && [[ -f "$restore_snap/geosite.dat" ]]; then
                cp -p "$restore_snap/geosite.dat" "$DEFAULT_NODE_DIR/geosite.dat"
                chmod 0644 "$DEFAULT_NODE_DIR/geosite.dat" 2>/dev/null || true
            elif (( HAD_GEOSITE == 0 )); then
                rm -f "$DEFAULT_NODE_DIR/geosite.dat"
            fi
            if (( HAD_GEOIP == 1 )) && [[ -f "$restore_snap/geoip.dat" ]]; then
                cp -p "$restore_snap/geoip.dat" "$DEFAULT_NODE_DIR/geoip.dat"
                chmod 0644 "$DEFAULT_NODE_DIR/geoip.dat" 2>/dev/null || true
            elif (( HAD_GEOIP == 0 )); then
                rm -f "$DEFAULT_NODE_DIR/geoip.dat"
            fi
            if (( HAD_MANIFEST == 1 )) && [[ -f "$restore_snap/geodata-manifest.json" ]]; then
                cp -p "$restore_snap/geodata-manifest.json" "$DEFAULT_NODE_DIR/geodata-manifest.json"
                chmod 0644 "$DEFAULT_NODE_DIR/geodata-manifest.json" 2>/dev/null || true
            elif (( HAD_MANIFEST == 0 )); then
                rm -f "$DEFAULT_NODE_DIR/geodata-manifest.json"
            fi
            sync "$DEFAULT_NODE_DIR" 2>/dev/null || true
            if [[ "$gowave_node_was_active" == "true" ]] && [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
                systemctl start gowave-node.service 2>/dev/null || true
            fi
        fi

        update_restore_journal "ROLLED_BACK" "$restore_snap" "$reason"
        die "Restore failed: $reason. Previous state restored."
    }

    _restore_in_rollback=0
    _restore_signal_seen=0
    restore_signal_handler() {
        if [[ "${_restore_signal_seen:-0}" -eq 1 || "${_restore_in_rollback:-0}" -eq 1 ]]; then
            return 0
        fi
        _restore_signal_seen=1
        trap - INT TERM HUP ERR
        _restore_in_rollback=1
        rollback_restore "Interrupted by signal before restore completed"
    }
    restore_err_handler() {
        local failed_rc=$?
        if [[ "${_restore_in_rollback:-0}" -eq 1 ]]; then
            return 0
        fi
        _restore_in_rollback=1
        trap - INT TERM HUP ERR
        rollback_restore "Restore command failed (exit $failed_rc)"
    }
    trap 'restore_signal_handler' INT TERM HUP
    trap 'restore_err_handler' ERR

    # Step 3: Transition to APPLYING
    update_restore_journal "APPLYING"
    echo "Applying restored files atomically..."

    if [[ "$expected_type" == "panel" ]]; then
        # Restore gowave.db
        if [[ -f "$staging_dir/files/opt/gowave/gowave.db" ]]; then
            mkdir -p "$DEFAULT_GOWAVE_DIR"
            local restoring_db
            restoring_db=$(mktemp "$DEFAULT_GOWAVE_DIR/gowave.db.restoring.XXXXXX") || rollback_restore "Could not stage restored database"
            if ! cp -- "$staging_dir/files/opt/gowave/gowave.db" "$restoring_db"; then
                rm -f -- "$restoring_db" || true
                rollback_restore "Could not stage restored database"
            fi
            if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 - "$restoring_db" "$staging_dir/cascade-tags-by-profile.json" <<'PY'
import json
from pathlib import Path
import sys
from modules.cascade_backup import migrate_restored_cascade_profiles

db_path = Path(sys.argv[1])
tags_path = Path(sys.argv[2])
tags_by_profile = None
if tags_path.is_file():
    raw = json.loads(tags_path.read_text(encoding="utf-8"))
    if isinstance(raw, dict):
        tags_by_profile = {str(k): {str(t) for t in (v or [])} for k, v in raw.items()}
migrate_restored_cascade_profiles(db_path, cascade_tags_by_profile=tags_by_profile)
PY
            then
                rm -f -- "$restoring_db" || true
                rollback_restore "Could not migrate restored Cascade outbounds to flat VLESS"
            fi
            if ! chmod 0640 "$restoring_db" ||
               { [[ "$(id -u)" -eq 0 ]] && id -u gowave >/dev/null 2>&1 && ! chown gowave:gowave "$restoring_db"; } ||
               ! sync "$restoring_db" ||
               ! rm -f -- "$DEFAULT_GOWAVE_DIR/gowave.db-wal" "$DEFAULT_GOWAVE_DIR/gowave.db-shm" ||
               ! mv -fT -- "$restoring_db" "$DEFAULT_GOWAVE_DIR/gowave.db"; then
                rm -f -- "$restoring_db" || true
                rollback_restore "Could not publish restored database"
            fi
            sync "$DEFAULT_GOWAVE_DIR" || rollback_restore "Could not sync restored database directory"
        fi

        # Restore .env
        if [[ -f "$staging_dir/files/opt/gowave/.env" ]]; then
            mkdir -p "$DEFAULT_GOWAVE_DIR" || rollback_restore "Could not prepare Panel directory for .env"
            cp "$staging_dir/files/opt/gowave/.env" "$DEFAULT_GOWAVE_DIR/.env.restoring" || rollback_restore "Could not stage restored Panel .env"
            sync -d "$DEFAULT_GOWAVE_DIR/.env.restoring" 2>/dev/null || sync "$DEFAULT_GOWAVE_DIR/.env.restoring" 2>/dev/null || true
            mv -f "$DEFAULT_GOWAVE_DIR/.env.restoring" "$DEFAULT_GOWAVE_DIR/.env" || rollback_restore "Could not publish restored Panel .env"
            chmod 0640 "$DEFAULT_GOWAVE_DIR/.env" || rollback_restore "Could not set permissions on restored Panel .env"
            if [[ "$(id -u)" -eq 0 ]] && id -u gowave >/dev/null 2>&1; then
                chown root:gowave "$DEFAULT_GOWAVE_DIR/.env" || rollback_restore "Could not set ownership on restored Panel .env"
            fi
            sync "$DEFAULT_GOWAVE_DIR" 2>/dev/null || true
        fi

        # Restore state.json
        if [[ -f "$staging_dir/files/var/lib/gowave-auto-nginx/state.json" ]]; then
            mkdir -p "$(dirname "$STATE_FILE")" || rollback_restore "Could not prepare state.json directory"
            cp "$staging_dir/files/var/lib/gowave-auto-nginx/state.json" "$STATE_FILE.restoring" || rollback_restore "Could not stage restored state.json"
            mv -f "$STATE_FILE.restoring" "$STATE_FILE" || rollback_restore "Could not publish restored state.json"
            chmod 0600 "$STATE_FILE" || rollback_restore "Could not set permissions on restored state.json"
        fi

        # Restore Let's Encrypt certificates if present
        if [[ -d "$staging_dir/files/etc/letsencrypt" ]] && [[ "$(id -u)" -eq 0 ]]; then
            echo "Restoring Let's Encrypt certificates..."
            mkdir -p /etc/letsencrypt || rollback_restore "Could not prepare /etc/letsencrypt"
            cp -a "$staging_dir"/files/etc/letsencrypt/. /etc/letsencrypt/ || rollback_restore "Could not restore Let's Encrypt certificates"
        fi

        # Restore NGINX configurations if present
        if [[ -d "$staging_dir/files/etc/nginx" ]] && { [[ "$(id -u)" -eq 0 ]] || [[ -w /etc/nginx ]]; }; then
            echo "Restoring NGINX configurations..."
            if [[ -d "$staging_dir/files/etc/nginx/conf.d" ]]; then
                mkdir -p /etc/nginx/conf.d
                rm -f /etc/nginx/conf.d/gowave-*.conf
                cp -a "$staging_dir"/files/etc/nginx/conf.d/. /etc/nginx/conf.d/
            fi
            if [[ -d "$staging_dir/files/etc/nginx/stream-enabled" ]]; then
                mkdir -p /etc/nginx/stream-enabled
                rm -f /etc/nginx/stream-enabled/gowave-*.conf
                cp -a "$staging_dir"/files/etc/nginx/stream-enabled/. /etc/nginx/stream-enabled/
            fi
            if command -v nginx >/dev/null 2>&1; then
                nginx -t || rollback_restore "Restored NGINX configuration test failed"
                if [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet nginx; then
                    systemctl reload nginx || rollback_restore "Restored NGINX reload failed"
                fi
            fi
        fi

    else
        # Node restore (never enables geodata refresh timer)
        if [[ -f "$staging_dir/files/opt/gowave-node/.env" ]]; then
            mkdir -p "$DEFAULT_NODE_DIR"
            cp "$staging_dir/files/opt/gowave-node/.env" "$DEFAULT_NODE_DIR/.env.restoring" || rollback_restore "Could not stage Node .env"
            sync "$DEFAULT_NODE_DIR/.env.restoring" 2>/dev/null || true
            mv -f "$DEFAULT_NODE_DIR/.env.restoring" "$DEFAULT_NODE_DIR/.env" || rollback_restore "Could not publish Node .env"
            chmod 0600 "$DEFAULT_NODE_DIR/.env" || rollback_restore "Could not set permissions on Node .env"
        fi
        if [[ -f "$staging_dir/files/opt/gowave-node/geosite.dat" && -f "$staging_dir/files/opt/gowave-node/geoip.dat" ]]; then
            mkdir -p "$DEFAULT_NODE_DIR"
            cp "$staging_dir/files/opt/gowave-node/geosite.dat" "$DEFAULT_NODE_DIR/geosite.dat.restoring" || rollback_restore "Could not stage geosite.dat"
            chmod 0644 "$DEFAULT_NODE_DIR/geosite.dat.restoring" || rollback_restore "Could not set permissions on geosite.dat"
            sync "$DEFAULT_NODE_DIR/geosite.dat.restoring" 2>/dev/null || true
            mv -f "$DEFAULT_NODE_DIR/geosite.dat.restoring" "$DEFAULT_NODE_DIR/geosite.dat" || rollback_restore "Could not publish geosite.dat"

            cp "$staging_dir/files/opt/gowave-node/geoip.dat" "$DEFAULT_NODE_DIR/geoip.dat.restoring" || rollback_restore "Could not stage geoip.dat"
            chmod 0644 "$DEFAULT_NODE_DIR/geoip.dat.restoring" || rollback_restore "Could not set permissions on geoip.dat"
            sync "$DEFAULT_NODE_DIR/geoip.dat.restoring" 2>/dev/null || true
            mv -f "$DEFAULT_NODE_DIR/geoip.dat.restoring" "$DEFAULT_NODE_DIR/geoip.dat" || rollback_restore "Could not publish geoip.dat"

            if [[ -f "$staging_dir/files/opt/gowave-node/geodata-manifest.json" ]]; then
                cp "$staging_dir/files/opt/gowave-node/geodata-manifest.json" "$DEFAULT_NODE_DIR/geodata-manifest.json.restoring" || rollback_restore "Could not stage geodata-manifest.json"
                chmod 0644 "$DEFAULT_NODE_DIR/geodata-manifest.json.restoring" || rollback_restore "Could not set permissions on geodata-manifest.json"
                sync "$DEFAULT_NODE_DIR/geodata-manifest.json.restoring" 2>/dev/null || true
                mv -f "$DEFAULT_NODE_DIR/geodata-manifest.json.restoring" "$DEFAULT_NODE_DIR/geodata-manifest.json" || rollback_restore "Could not publish geodata-manifest.json"
            else
                rm -f "$DEFAULT_NODE_DIR/geodata-manifest.json"
            fi
        fi
        sync "$DEFAULT_NODE_DIR" 2>/dev/null || true
    fi

    # Step 4: Transition to VERIFYING & Health check
    update_restore_journal "VERIFYING"
    echo "Verifying service health after restoration..."

    if [[ "$(id -u)" -eq 0 ]] && command -v systemctl >/dev/null 2>&1; then
        if [[ "$expected_type" == "panel" ]]; then
            systemctl start --no-ask-password gowave.service || rollback_restore "gowave.service failed to start"

            local healthy=false
            for _ in {1..15}; do
                if curl -fsSL -o /dev/null http://127.0.0.1:3000/api/system/health 2>/dev/null || \
                   curl -fsSL -o /dev/null http://127.0.0.1:3000/ 2>/dev/null; then
                    healthy=true
                    break
                fi
                sleep 1
            done

            if [[ "$healthy" != "true" ]]; then
                rollback_restore "Panel health check failed on http://127.0.0.1:3000 after restore"
            fi
            echo "GoWave Panel health check PASSED."
            # On an All-in-One host, restart the local GoWave Node so rw-core reloads
            # the restored profile with an empty in-memory Xray DNS cache before TTL expiry.
            if systemctl is-active --quiet gowave-node.service 2>/dev/null; then
                systemctl restart --no-ask-password gowave-node.service || rollback_restore "gowave-node.service failed to restart after Panel restore"
                if [[ -f "$SCRIPT_DIR/modules/server_routing_runtime.py" ]] && command -v python3 >/dev/null 2>&1; then
                    if ! PYTHONPATH="$SCRIPT_DIR${PYTHONPATH:+:$PYTHONPATH}" python3 -B -m modules.server_routing_runtime wait-ready \
                        --timeout 120 >/dev/null; then
                        rollback_restore "Local GoWave Node did not become traffic-ready after Panel restore"
                    fi
                fi
            fi
        else
            systemctl start --no-ask-password gowave-node.service || rollback_restore "gowave-node.service failed to start"
            if ! systemctl is-active --quiet gowave-node.service; then
                rollback_restore "gowave-node.service is not active after restore"
            fi
            echo "GoWave Node service active PASSED."
        fi
    fi

    # Step 5: Transition to COMMITTED
    trap - INT TERM HUP ERR
    update_restore_journal "COMMITTED"
    echo "Restore completed and verified successfully."
    if [[ "$expected_type" == "panel" ]]; then
        report_panel_access "$restore_snap" "${healthy:-false}"
    fi
}

# CLI routing
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    case "${1:-}" in
        backup)
            btype="panel"
            if [[ "${2:-}" == "--type" ]]; then
                btype="${3:-panel}"
                out="${4:-$BACKUP_STORE/gowave-backup-$btype-$(date +%s).tar.gz}"
                dir="${5:-}"
            else
                out="${2:-$BACKUP_STORE/gowave-backup-panel-$(date +%s).tar.gz}"
                dir="${3:-}"
            fi
            if [[ "$btype" == "panel" ]]; then
                create_panel_backup "$out" "${dir:-$DEFAULT_GOWAVE_DIR}"
            else
                create_node_backup "$out" "${dir:-$DEFAULT_NODE_DIR}"
            fi
            ;;
        restore)
            archive="${2:-}"
            btype="panel"
            if [[ "${3:-}" == "--type" ]]; then
                btype="${4:-panel}"
            fi
            cmd_restore "$archive" "$btype"
            ;;
        verify|inspect)
            archive="${2:-}"
            btype="${3:-panel}"
            validate_archive_py "$archive" "$btype"
            ;;
        *)
            echo "Usage: gowave-backup.sh {backup [--type panel|node] [out]|restore <archive> [--type panel|node]|verify <archive> [panel|node]}"
            exit 1
            ;;
    esac
fi
