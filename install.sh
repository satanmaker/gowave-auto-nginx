#!/usr/bin/env bash
set -Eeuo pipefail

if ! command -v python3 >/dev/null 2>&1; then
    printf '%s\n' 'Missing prerequisite: python3. Install: apt-get update && apt-get install -y python3 curl ca-certificates util-linux' >&2
    exit 1
fi

exec 3<&0
exec python3 - "$@" <<'PY'
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import signal
import stat
import subprocess
import sys
import tarfile
import tempfile
import time

ROOT = Path('/opt/gowave-auto-nginx-dist')
REPOSITORY = 'satanmaker/gowave-auto-nginx'
HEX40 = r'[0-9a-f]{40}'
HEX64 = r'[0-9a-f]{64}'
VERSION = r'v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)'
ROOT_FILES = {'LICENSE', 'THIRD_PARTY_NOTICES.md', 'README.md', 'README.ru.md',
              'gowave-auto.sh', 'gowave-node-auto.sh', 'gowave-cleanup.sh', 'install.sh'}
FORBIDDEN = {'.git', '.github', '.agents', '.qwen', '.idea', 'tests', 'tools',
             'openspec', 'skills', 'artifacts', '.venv', '__pycache__', '.env',
             'AGENTS.md', 'QWEN.md', 'id_rsa', 'id_ed25519'}


def refuse(message):
    raise ValueError(message)


def path_ok(name):
    parts = name.split('/')
    if (not name or any(part in ('', '.', '..') for part in parts) or '\\' in name
            or any(ord(char) < 32 or ord(char) == 127 for char in name)
            or any(char in name for char in '*?[]')
            or any(part in FORBIDDEN or part.endswith(('.pyc', '.key', '.pem'))
                   or part.startswith('.env.') for part in parts)
            or (name not in ROOT_FILES and parts[0] not in {'modules', 'assets'})):
        refuse('forbidden runtime path: ' + repr(name))


def object_pairs(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            refuse('duplicate JSON key: ' + key)
        value[key] = item
    return value


def read_json(data):
    return json.loads(data, object_pairs_hook=object_pairs)


def fetch(url, destination, maximum):
    for attempt in range(3):
        command = ['curl', '--disable', '--fail', '--show-error', '--location', '--proto', '=https',
                   '--proto-redir', '=https', '--max-redirs', '5', '--connect-timeout', '15',
                   '--max-time', '300', '--max-filesize', str(maximum), '--write-out', '%{http_code}',
                   '--output', str(destination), url]
        completed = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True, timeout=315)
        status = completed.stdout.decode('ascii', errors='replace').strip()
        if completed.returncode == 0:
            if destination.stat().st_size > maximum:
                refuse('download exceeds size limit')
            return destination.read_bytes()
        temporary_http = completed.returncode == 22 and (status == '429' or status.startswith('5'))
        temporary_transport = completed.returncode in {5, 6, 7, 18, 28, 52, 55, 56}
        if attempt == 2 or not (temporary_http or temporary_transport):
            refuse('download failed: ' + url + ' (curl exit ' + str(completed.returncode)
                   + ', HTTP ' + status + ')')
        time.sleep(attempt + 1)


def secure_directory(path, create=False):
    if create:
        path.mkdir(mode=0o755, exist_ok=True)
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o022:
        refuse('unsafe managed directory: ' + str(path))


def sync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def write_file(path, payload, mode):
    with path.open('xb') as stream:
        stream.write(payload)
        stream.flush()
        os.fchmod(stream.fileno(), mode)
        os.fsync(stream.fileno())


def verify_archive(archive, digest, commit, tree, release, target):
    if archive.stat().st_size > 64 * 1024 * 1024:
        refuse('compressed archive exceeds limit')
    if hashlib.sha256(archive.read_bytes()).hexdigest() != digest:
        refuse('archive SHA-256 mismatch')
    with tarfile.open(archive, mode='r:gz') as bundle:
        members = {}
        total = 0
        for member in bundle:
            if len(members) >= 4096:
                refuse('too many archive members')
            name = member.name
            if name != 'distribution.json':
                path_ok(name)
            if name in members or member.pax_headers or member.issparse():
                refuse('duplicate or extended archive entry: ' + name)
            if not (member.isfile() or member.isdir()):
                refuse('archive links and special files are forbidden')
            if member.mode not in ({0o755} if member.isdir() else {0o644, 0o755}):
                refuse('unexpected archive mode')
            if member.size < 0 or member.size > 32 * 1024 * 1024:
                refuse('archive member exceeds limit')
            total += member.size
            if total > 128 * 1024 * 1024:
                refuse('uncompressed archive exceeds limit')
            members[name] = member
        manifest_member = members.get('distribution.json')
        if manifest_member is None or not manifest_member.isfile() or manifest_member.size > 2 * 1024 * 1024:
            refuse('invalid distribution.json')
        manifest_bytes = bundle.extractfile(manifest_member).read()
        manifest = read_json(manifest_bytes)
        if (not isinstance(manifest, dict) or set(manifest) != {
                'format_version', 'kind', 'release_id', 'commit', 'tree', 'selection_sha256', 'files'}
                or type(manifest['format_version']) is not int or manifest['format_version'] != 1
                or manifest['kind'] != 'runtime' or manifest['release_id'] != release
                or manifest['commit'] != commit or manifest['tree'] != tree
                or not re.fullmatch(HEX64, str(manifest['selection_sha256']))
                or not isinstance(manifest['files'], list)):
            refuse('runtime manifest schema or provenance mismatch')
        rows = {}
        parents = set()
        for row in manifest['files']:
            if not isinstance(row, dict) or set(row) != {'path', 'size', 'mode', 'sha256'}:
                refuse('invalid inventory row')
            name = row['path']
            if not isinstance(name, str):
                refuse('invalid inventory path')
            path_ok(name)
            if (name in rows or row['mode'] not in {'0644', '0755'}
                    or type(row['size']) is not int or row['size'] < 0
                    or not re.fullmatch(HEX64, str(row['sha256']))):
                refuse('invalid inventory metadata')
            rows[name] = row
            parents.update(str(parent) for parent in Path(name).parents if str(parent) != '.')
        if list(rows) != sorted(rows) or not ROOT_FILES.issubset(rows):
            refuse('inventory is unsorted or missing required entrypoints')
        expected = set(rows) | parents | {'distribution.json'}
        if expected != set(members) or any(name in rows for name in parents):
            refuse('archive inventory or file/directory mismatch')
        for name in parents:
            if not members[name].isdir():
                refuse('expected directory: ' + name)
        for name, row in rows.items():
            member = members[name]
            if not member.isfile() or member.size != row['size'] or member.mode != int(row['mode'], 8):
                refuse('inventory size or mode mismatch: ' + name)
            payload = bundle.extractfile(member).read()
            if hashlib.sha256(payload).hexdigest() != row['sha256']:
                refuse('inventory digest mismatch: ' + name)
        target.mkdir(mode=0o700)
        for name in sorted(parents, key=lambda item: (item.count('/'), item)):
            (target / name).mkdir(mode=0o755)
        for name, row in rows.items():
            write_file(target / name, bundle.extractfile(members[name]).read(), int(row['mode'], 8))
        write_file(target / 'distribution.json', manifest_bytes, 0o644)
        for name in sorted(parents, key=lambda item: item.count('/'), reverse=True):
            sync_directory(target / name)
        target.chmod(0o755)
        sync_directory(target)


def main(args):
    help_text = '''GoWave installer delivery
Usage: install.sh [--installer-version stable|vX.Y.Z] [--installer-dev-commit SHA40] [--] [installer args...]
Default: latest published stable. Dev requires an already published exact commit.
Product arguments, including channel stable|dev, must follow --.
Requires root, Python 3, curl, trusted CA certificates, flock and Bash.
Install prerequisites: apt-get update && apt-get install -y python3 curl ca-certificates util-linux
Versions: /opt/gowave-auto-nginx-dist/releases/<commit>-<archive-sha256>/
Delivery verifies SHA-256 and inventory before execution; it does not update Panel or Node itself.
HTTPS and a checksum from GitHub are not an independent publisher signature.
Existing checkouts and older versions are not removed. Busy delivery exits 75.
No network is needed to run --help or reenter an already delivered exact version.
Reentry: use the printed full version path with PYTHONDONTWRITEBYTECODE=1, never current/.'''
    if args == ['--help']:
        print(help_text)
        return 0
    release = 'stable'
    dev = None
    explicit = False
    product_args = []
    index = 0
    while index < len(args):
        flag = args[index]
        if flag == '--':
            product_args = args[index + 1:]
            break
        if flag not in {'--installer-version', '--installer-dev-commit'} or index + 1 >= len(args):
            refuse('unknown or incomplete argument; use --help')
        value = args[index + 1]
        if flag == '--installer-version':
            if explicit or (value != 'stable' and not re.fullmatch(VERSION, value)):
                refuse('invalid or duplicate installer version')
            release, explicit = value, True
        else:
            if dev is not None or not re.fullmatch(HEX40, value):
                refuse('dev selection requires one full lowercase SHA')
            dev = value
        index += 2
    if dev is not None:
        if explicit:
            refuse('installer version and dev commit are mutually exclusive')
        release = 'installer-dev-' + dev
    if os.geteuid() != 0:
        refuse('delivery requires root; use --help for prerequisites')
    for executable in ('curl', 'flock', 'bash'):
        if shutil.which(executable) is None:
            refuse('missing prerequisite: ' + executable + '; see --help')
    secure_directory(Path('/'))
    secure_directory(Path('/opt'))
    secure_directory(ROOT, create=True)
    marker = ROOT / '.distribution-root'
    marker_bytes = b'gowave-auto-nginx-distribution-v1\n'
    if not marker.exists():
        if any(ROOT.iterdir()):
            refuse('nonempty destination is not managed by this installer')
        write_file(marker, marker_bytes, 0o644)
        sync_directory(ROOT)
    marker_info = marker.lstat()
    if (not stat.S_ISREG(marker_info.st_mode) or marker_info.st_uid != 0
            or marker_info.st_mode & 0o022 or marker.read_bytes() != marker_bytes):
        refuse('invalid distribution root marker')
    lock_fd = os.open(ROOT / '.delivery.lock', os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW, 0o600)
    try:
        info = os.fstat(lock_fd)
        if not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_mode & 0o077:
            refuse('unsafe delivery lock')
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            print('delivery busy', file=sys.stderr)
            return 75
        secure_directory(ROOT / 'releases', create=True)
        current = ROOT / 'current'
        if current.exists() or current.is_symlink():
            if not current.is_symlink() or current.resolve().parent != ROOT / 'releases':
                refuse('unexpected current destination')
        with tempfile.TemporaryDirectory(prefix='.delivery-', dir=ROOT) as temporary:
            scratch = Path(temporary)
            endpoint = 'latest' if release == 'stable' else 'tags/' + release
            metadata = read_json(fetch('https://api.github.com/repos/' + REPOSITORY + '/releases/' + endpoint,
                                       scratch / 'release.json', 2 * 1024 * 1024))
            if not isinstance(metadata, dict):
                refuse('release metadata must be a JSON object')
            tag = metadata.get('tag_name', '')
            if not isinstance(tag, str):
                refuse('release tag must be a string')
            if (metadata.get('draft') is not False or metadata.get('prerelease') is not bool(dev)
                    or (release != 'stable' and tag != release)
                    or (not dev and not re.fullmatch(VERSION, tag))):
                refuse('release selection mismatch for ' + release)
            pattern = r'gowave-auto-nginx-runtime-' + re.escape(tag) + r'-([0-9a-f]{12})\.tar\.gz'
            assets = metadata.get('assets', [])
            if not isinstance(assets, list) or not all(
                    isinstance(item, dict) and isinstance(item.get('name'), str) for item in assets):
                refuse('release assets must be named JSON objects')
            archives = [asset for asset in assets if re.fullmatch(pattern, asset['name'])]
            if len(archives) != 1:
                refuse('release must contain exactly one runtime archive')
            asset = archives[0]
            name = asset['name']
            checksums = [item for item in assets if item.get('name') == name + '.sha256']
            if len(checksums) != 1:
                refuse('runtime checksum is missing or ambiguous')
            prefix = 'https://github.com/' + REPOSITORY + '/releases/download/' + tag + '/'
            for item in (asset, checksums[0]):
                if item.get('browser_download_url') != prefix + item['name']:
                    refuse('unexpected runtime asset URL')
            checksum = fetch(checksums[0]['browser_download_url'], scratch / 'checksum', 16384).decode('utf-8')
            lines = checksum.splitlines()
            if len(lines) != 5:
                refuse('invalid checksum sidecar')
            match = re.fullmatch('(' + HEX64 + ')  ' + re.escape(name), lines[0])
            if (not match or not re.fullmatch('# commit ' + HEX40, lines[1])
                    or not re.fullmatch('# tree ' + HEX40, lines[2])
                    or lines[3] != '# kind runtime' or lines[4] != '# release ' + tag):
                refuse('invalid checksum provenance')
            digest, commit, tree = match[1], lines[1][9:], lines[2][7:]
            if not name.endswith('-' + commit[:12] + '.tar.gz') or (dev and dev != commit):
                refuse('runtime commit mismatch')
            archive = scratch / name
            fetch(asset['browser_download_url'], archive, 64 * 1024 * 1024)
            verified = scratch / 'verified'
            verify_archive(archive, digest, commit, tree, tag, verified)
            destination = ROOT / 'releases' / (commit + '-' + digest)
            if destination.exists() or destination.is_symlink():
                secure_directory(destination)
                expected = {path.relative_to(verified) for path in verified.rglob('*')}
                actual = {path.relative_to(destination) for path in destination.rglob('*')}
                if expected != actual:
                    refuse('existing version inventory mismatch')
                for relative in expected:
                    source, existing = verified / relative, destination / relative
                    info = existing.lstat()
                    if (existing.is_symlink() or info.st_uid != 0
                            or stat.S_IMODE(info.st_mode) != stat.S_IMODE(source.stat().st_mode)
                            or (source.is_file() and (not existing.is_file() or source.read_bytes() != existing.read_bytes()))):
                        refuse('existing version content mismatch')
            else:
                os.rename(verified, destination)
                sync_directory(ROOT / 'releases')
            pointer = scratch / 'current'
            pointer.symlink_to('releases/' + destination.name)
            os.replace(pointer, current)
            sync_directory(ROOT)
    finally:
        os.close(lock_fd)
    print('Reentry: sudo env PYTHONDONTWRITEBYTECODE=1 ' + str(destination / 'gowave-auto.sh'), flush=True)
    os.environ['PYTHONDONTWRITEBYTECODE'] = '1'
    os.dup2(3, 0)
    os.close(3)
    os.execv('/bin/bash', ['bash', str(destination / 'gowave-auto.sh'), *product_args])


def interrupted(signum, frame):
    raise SystemExit(128 + signum)


for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
    signal.signal(signum, interrupted)
try:
    sys.exit(main(sys.argv[1:]))
except (ValueError, OSError, tarfile.TarError, subprocess.SubprocessError) as error:
    print('Installer delivery error: ' + str(error), file=sys.stderr)
    sys.exit(1)
PY
