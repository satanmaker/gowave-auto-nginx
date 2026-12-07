"""Exercise the standalone entrypoint without touching host installation state."""
from pathlib import Path
import hashlib
import io
import json
import shutil
import subprocess
import tarfile
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent.parent
COMMIT = 'a' * 40
TREE = 'b' * 40
TAG = 'v1.2.3'
PAYLOAD = {name: b'fixture\n' for name in (
    'LICENSE', 'THIRD_PARTY_NOTICES.md', 'README.md', 'README.ru.md',
    'gowave-node-auto.sh', 'gowave-cleanup.sh', 'install.sh')}
PAYLOAD['gowave-auto.sh'] = (
    b'#!/bin/bash\nread -r answer\nprintf "input=%s arg=%s cache=%s\\n" "$answer" "$1" '
    b'"$PYTHONDONTWRITEBYTECODE"\nexit 23\n')


def archive_name(release=TAG, commit=COMMIT):
    return f'gowave-auto-nginx-runtime-{release}-{commit[:12]}.tar.gz'


def build_release(root, release=TAG, commit=COMMIT, tree=TREE, prerelease=False,
                  payload=None, manifest_override=None):
    """Write an archive, sidecar and release.json below ``root``; return their names."""
    payload = dict(payload or PAYLOAD)
    manifest = {'format_version': 1, 'kind': 'runtime', 'release_id': release,
                'commit': commit, 'tree': tree, 'selection_sha256': 'c' * 64,
                'files': [{'path': name, 'size': len(data), 'mode': '0644',
                           'sha256': hashlib.sha256(data).hexdigest()}
                          for name, data in sorted(payload.items())]}
    manifest.update(manifest_override or {})
    payload['distribution.json'] = (json.dumps(manifest, sort_keys=True, indent=2) + '\n').encode()
    name = archive_name(release, commit)
    archive = root / name
    with tarfile.open(archive, 'w:gz') as bundle:
        for path, data in payload.items():
            info = tarfile.TarInfo(path)
            info.mode, info.size = 0o644, len(data)
            bundle.addfile(info, io.BytesIO(data))
    digest = hashlib.sha256(archive.read_bytes()).hexdigest()
    (root / (name + '.sha256')).write_text(
        f'{digest}  {name}\n# commit {commit}\n# tree {tree}\n# kind runtime\n# release {release}\n')
    prefix = f'https://github.com/satanmaker/gowave-auto-nginx/releases/download/{release}/'
    (root / 'release.json').write_text(json.dumps({
        'tag_name': release, 'draft': False, 'prerelease': prerelease,
        'assets': [{'name': item, 'browser_download_url': prefix + item}
                   for item in (name, name + '.sha256')]}))
    return name, digest


def fake_curl(root, calls_log='/out/calls'):
    curl = root / 'bin/curl'
    curl.write_text(f'''#!/usr/bin/python3
import pathlib, sys
args = sys.argv[1:]
url = args[-1]
with open({calls_log!r}, 'a') as log:
    log.write(url + "\\n")
name = 'release.json' if '/api.github.com/' in url else url.rsplit('/', 1)[-1]
source = pathlib.Path('/fixture') / name
if not source.exists():
    sys.exit(22)
pathlib.Path(args[args.index('--output') + 1]).write_bytes(source.read_bytes())
''')
    curl.chmod(0o755)


def isolated_command(root, *arguments):
    return ['bwrap', '--unshare-user', '--uid', '0', '--gid', '0',
            '--ro-bind', '/usr', '/usr', '--symlink', 'usr/bin', '/bin',
            '--symlink', 'usr/lib', '/lib', '--symlink', 'usr/lib', '/lib64',
            '--proc', '/proc', '--dev', '/dev', '--tmpfs', '/tmp', '--dir', '/opt',
            '--ro-bind', str(root), '/fixture',
            '--bind', str(root / 'out'), '/out',
            '--ro-bind', str(ROOT / 'install.sh'), '/bootstrap.sh',
            '--setenv', 'PATH', '/fixture/bin:/usr/bin',
            '/bin/bash', '/bootstrap.sh', *arguments]


class TestDistributionBootstrap(unittest.TestCase):
    def run_bootstrap(self, *args, data=""):
        return subprocess.run(['bash', str(ROOT / 'install.sh'), *args], input=data,
                              text=True, capture_output=True, timeout=10)

    def test_help_is_available_without_delivery(self):
        result = self.run_bootstrap('--help')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('--installer-dev-commit', result.stdout)
        self.assertIn('PYTHONDONTWRITEBYTECODE=1', result.stdout)
        self.assertIn('not an independent publisher signature', result.stdout)

    def test_invalid_selection_fails_before_privileged_actions(self):
        for args in (('--unknown',), ('--installer-version',),
                     ('--installer-version', '../tag'), ('--installer-dev-commit', 'abc'),
                     ('--installer-version', 'stable', '--installer-dev-commit', 'a' * 40)):
            with self.subTest(args=args):
                result = self.run_bootstrap(*args)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('Installer delivery error:', result.stderr)

    def test_nonroot_cannot_deliver(self):
        import os
        if os.geteuid() == 0:
            self.skipTest('nonroot contract')
        result = self.run_bootstrap()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('requires root', result.stderr)


class TestIsolatedDelivery(unittest.TestCase):
    def setUp(self):
        if shutil.which('bwrap') is None:
            self.skipTest('bubblewrap is required for isolated delivery')
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        (self.root / 'bin').mkdir()
        (self.root / 'out').mkdir()
        fake_curl(self.root)

    def deliver(self, *arguments, data='terminal input\n'):
        return subprocess.run(isolated_command(self.root, *arguments), input=data,
                              text=True, capture_output=True, timeout=30)

    def test_stable_delivery_preserves_stdin_arguments_and_exit_code(self):
        _name, digest = build_release(self.root)
        result = self.deliver('--', 'space ; literal')
        self.assertEqual(result.returncode, 23, result.stderr)
        self.assertIn('input=terminal input arg=space ; literal cache=1', result.stdout)
        self.assertIn('/releases/' + COMMIT + '-' + digest, result.stdout)
        self.assertNotIn('/current/gowave-auto.sh', result.stdout)

    def test_explicit_release_tag_and_dev_prerelease(self):
        build_release(self.root)
        self.assertEqual(self.deliver('--installer-version', TAG).returncode, 23)
        dev = 'installer-dev-' + COMMIT
        build_release(self.root, release=dev, prerelease=True)
        self.assertEqual(self.deliver('--installer-dev-commit', COMMIT).returncode, 23)
        missing = 'installer-dev-' + 'd' * 40
        result = self.deliver('--installer-dev-commit', 'd' * 40)
        self.assertEqual(result.returncode, 1)
        self.assertIn(missing, result.stderr)

    def test_resolver_refusals(self):
        build_release(self.root, prerelease=True)
        self.assertEqual(self.deliver().returncode, 1, 'stable must not accept a prerelease')
        build_release(self.root)
        release = json.loads((self.root / 'release.json').read_text())
        release['draft'] = True
        (self.root / 'release.json').write_text(json.dumps(release))
        self.assertEqual(self.deliver().returncode, 1, 'a draft is not published')
        build_release(self.root)
        release = json.loads((self.root / 'release.json').read_text())
        release['assets'].append(dict(release['assets'][0], name=archive_name(TAG, 'f' * 40)))
        (self.root / 'release.json').write_text(json.dumps(release))
        result = self.deliver()
        self.assertEqual(result.returncode, 1)
        self.assertIn('exactly one runtime archive', result.stderr)

    def test_missing_asset_and_limited_retries(self):
        build_release(self.root)
        (self.root / archive_name()).unlink()
        result = self.deliver()
        self.assertEqual(result.returncode, 1)
        calls = (self.root / 'out/calls').read_text().splitlines()
        self.assertLessEqual(len(calls), 6)

    def test_malicious_archives_never_execute_product_code(self):
        build_release(self.root)
        archive = self.root / archive_name()
        payload = dict(PAYLOAD)
        valid = archive.read_bytes()
        cases = {'../escape', '/escape', 'duplicate', 'symlink', 'hardlink', 'fifo', 'device'}
        for attack in cases:
            with self.subTest(attack=attack):
                with tarfile.open(archive, 'w:gz') as bundle:
                    for path, data in payload.items():
                        info = tarfile.TarInfo(path)
                        info.mode, info.size = 0o644, len(data)
                        bundle.addfile(info, io.BytesIO(data))
                    info = tarfile.TarInfo('LICENSE' if attack == 'duplicate' else
                                           attack if attack.startswith(('.', '/')) else 'modules/attack')
                    info.mode = 0o644
                    kinds = {'symlink': tarfile.SYMTYPE, 'hardlink': tarfile.LNKTYPE,
                             'fifo': tarfile.FIFOTYPE, 'device': tarfile.CHRTYPE}
                    if attack in kinds:
                        info.type, info.linkname = kinds[attack], '/escape'
                    bundle.addfile(info)
                digest = hashlib.sha256(archive.read_bytes()).hexdigest()
                name = archive_name()
                (self.root / (name + '.sha256')).write_text(
                    f'{digest}  {name}\n# commit {COMMIT}\n# tree {TREE}\n# kind runtime\n# release {TAG}\n')
                result = self.deliver()
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertNotIn('input=terminal input', result.stdout)
                self.assertIn('Installer delivery error:', result.stderr)
        archive.write_bytes(valid)

    def test_manifest_tampering_is_refused(self):
        payload = dict(PAYLOAD)
        manifest = {'files': [{'path': name, 'size': len(data), 'mode': '0644',
                               'sha256': hashlib.sha256(data).hexdigest()}
                              for name, data in sorted(payload.items())]}
        for change in ('digest', 'size', 'mode', 'extra', 'schema', 'commit'):
            with self.subTest(change=change):
                rows = [dict(row) for row in manifest['files']]
                override = {}
                if change == 'digest':
                    rows[0]['sha256'] = 'f' * 64
                elif change == 'size':
                    rows[0]['size'] += 1
                elif change == 'mode':
                    rows[0]['mode'] = '0600'
                elif change == 'extra':
                    rows.append({'path': 'modules/extra.py', 'size': 1, 'mode': '0644', 'sha256': 'e' * 64})
                elif change == 'schema':
                    override['format_version'] = 99
                elif change == 'commit':
                    override['commit'] = 'f' * 40
                build_release(self.root, payload=payload,
                              manifest_override={**override, 'files': rows})
                result = self.deliver()
                self.assertEqual(result.returncode, 1, (change, result.stderr))
                self.assertIn('Installer delivery error:', result.stderr)
