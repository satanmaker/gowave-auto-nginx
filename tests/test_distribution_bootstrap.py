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
        directories = {str(parent) for path in payload for parent in Path(path).parents
                       if str(parent) != '.'}
        for directory in sorted(directories):
            info = tarfile.TarInfo(directory)
            info.type, info.mode = tarfile.DIRTYPE, 0o755
            bundle.addfile(info)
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

    def run_state_script(self, script):
        command = isolated_command(self.root)
        command[-2:] = ['/bin/bash', '-c', script]
        return subprocess.run(command, input='terminal input\n', text=True,
                              capture_output=True, timeout=30)

    def test_reuse_and_offline_reentry_keep_exact_version(self):
        _, digest = build_release(self.root)
        version = '/opt/gowave-auto-nginx-dist/releases/' + COMMIT + '-' + digest
        script = '''
set -eu
printf 'first\\n' | bash /bootstrap.sh -- literal > /out/first || test "$?" -eq 23
printf 'second\\n' | bash /bootstrap.sh -- literal > /out/second || test "$?" -eq 23
test "$(find /opt/gowave-auto-nginx-dist/releases -mindepth 1 -maxdepth 1 -type d | wc -l)" -eq 1
ln -s releases/not-the-selected-version /opt/gowave-auto-nginx-dist/replacement
mv -Tf /opt/gowave-auto-nginx-dist/replacement /opt/gowave-auto-nginx-dist/current
printf 'offline\\n' | PYTHONDONTWRITEBYTECODE=1 bash VERSION/gowave-auto.sh literal > /out/offline || test "$?" -eq 23
test -z "$(find /opt/gowave-auto-nginx-dist -name __pycache__)"
'''.replace('VERSION', version)
        result = self.run_state_script(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('input=second', (self.root / 'out/second').read_text())
        self.assertIn('input=offline arg=literal cache=1', (self.root / 'out/offline').read_text())

    def test_conflicting_managed_paths_are_refused_without_network(self):
        build_release(self.root)
        setups = (
            'mkdir -p "$root"; printf foreign > "$root/foreign"',
            'ln -s /out "$root"',
            'mkdir -p "$root"; chmod 777 "$root"',
            'mkdir -p "$root"; printf "gowave-auto-nginx-distribution-v1\\n" > "$root/.distribution-root"; ln -s /out "$root/releases"',
            'mkdir -p "$root/releases"; printf "gowave-auto-nginx-distribution-v1\\n" > "$root/.distribution-root"; ln -s /out "$root/current"',
        )
        for setup in setups:
            with self.subTest(setup=setup):
                calls = self.root / 'out/calls'
                if calls.exists():
                    calls.unlink()
                script = '''
set -eu
root=/opt/gowave-auto-nginx-dist
SETUP
set +e
bash /bootstrap.sh > /out/output 2>/out/error
code=$?
set -e
test "$code" -eq 1
test ! -e /out/calls
'''.replace('SETUP', setup)
                result = self.run_state_script(script)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('Installer delivery error:', (self.root / 'out/error').read_text())

    def test_busy_lock_is_refused_and_corrupt_version_is_not_repaired(self):
        _, digest = build_release(self.root)
        version = '/opt/gowave-auto-nginx-dist/releases/' + COMMIT + '-' + digest
        script = '''
set -eu
root=/opt/gowave-auto-nginx-dist
printf 'initial\\n' | bash /bootstrap.sh -- literal >/out/initial || test "$?" -eq 23
before=$(readlink "$root/current")
exec 9<> "$root/.delivery.lock"
flock -n 9
set +e
bash /bootstrap.sh > /out/busy 2>&1
code=$?
set -e
test "$code" -eq 75
flock -u 9
exec 9>&-
printf corrupt > VERSION/LICENSE
set +e
bash /bootstrap.sh > /out/corrupt 2>&1
code=$?
set -e
test "$code" -eq 1
test "$(cat VERSION/LICENSE)" = corrupt
test "$(readlink "$root/current")" = "$before"
test -z "$(find "$root" -maxdepth 1 -name '.delivery-*')"
'''.replace('VERSION', version)
        result = self.run_state_script(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('delivery busy', (self.root / 'out/busy').read_text())
        self.assertIn('existing version content mismatch', (self.root / 'out/corrupt').read_text())

    def test_signal_during_download_cleans_scratch_and_preserves_current(self):
        _, digest = build_release(self.root)
        curl = self.root / 'bin/curl'
        source = curl.read_text()
        curl.write_text(source.replace("args = sys.argv[1:]", """import os, signal
if pathlib.Path('/out/interrupt').exists():
    os.kill(os.getppid(), signal.SIGTERM)
    sys.exit(1)
args = sys.argv[1:]"""))
        version = COMMIT + '-' + digest
        script = '''
set -eu
root=/opt/gowave-auto-nginx-dist
printf 'initial\\n' | bash /bootstrap.sh -- literal >/out/initial || test "$?" -eq 23
printf interrupt > /out/interrupt
set +e
bash /bootstrap.sh > /out/interrupted 2>&1
code=$?
set -e
test "$code" -eq 143
test "$(readlink "$root/current")" = releases/VERSION
test -z "$(find "$root" -maxdepth 1 -name '.delivery-*')"
'''.replace('VERSION', version)
        result = self.run_state_script(script)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_running_product_keeps_its_modules_after_current_switch(self):
        payload = dict(PAYLOAD)
        payload['gowave-auto.sh'] = b'''#!/bin/bash
set -eu
root=$(dirname "$0")
python3 - "$root" <<'WAIT'
import pathlib, sys, time
root = pathlib.Path(sys.argv[1])
pathlib.Path('/out/product-ready').write_text('ready')
deadline = time.monotonic() + 10
while not pathlib.Path('/out/pointer-switched').exists():
    if time.monotonic() >= deadline:
        raise SystemExit('pointer was not switched')
    time.sleep(0.02)
assert (root / 'modules/identity.txt').read_text() == 'version A'
print('modules from version A')
WAIT
'''
        payload['modules/identity.txt'] = b'version A'
        build_release(self.root, payload=payload)
        script = '''
set -eu
bash /bootstrap.sh >/out/product-output 2>/out/product-error &
product=$!
python3 - <<'WAIT'
import pathlib, time
ready = pathlib.Path('/out/product-ready')
deadline = time.monotonic() + 10
while not ready.exists():
    if time.monotonic() >= deadline:
        raise SystemExit('product was not started')
    time.sleep(0.02)
WAIT
root=/opt/gowave-auto-nginx-dist
mkdir -p "$root/releases/other/modules"
printf 'version B' > "$root/releases/other/modules/identity.txt"
ln -s releases/other "$root/replacement"
mv -Tf "$root/replacement" "$root/current"
printf switched > /out/pointer-switched
wait "$product"
'''
        result = self.run_state_script(script)
        self.assertEqual(result.returncode, 0, result.stderr + (self.root / 'out/product-error').read_text())
        self.assertIn('modules from version A', (self.root / 'out/product-output').read_text())

    def test_delivery_preserves_existing_checkout_and_deployment_files(self):
        build_release(self.root)
        script = '''
set -eu
mkdir -p /opt/gowave-auto-nginx /opt/gowave /var/lib/gowave-auto-nginx/deployment
printf checkout > /opt/gowave-auto-nginx/owned.txt
printf panel-env > /opt/gowave/.env
printf saved-plan > /var/lib/gowave-auto-nginx/deployment/active.json
printf 'initial\\n' | bash /bootstrap.sh -- literal >/out/initial || test "$?" -eq 23
test "$(cat /opt/gowave-auto-nginx/owned.txt)" = checkout
test "$(cat /opt/gowave/.env)" = panel-env
test "$(cat /var/lib/gowave-auto-nginx/deployment/active.json)" = saved-plan
'''
        result = self.run_state_script(script)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertNotIn('GOWAVE_INSTALLER_REVISION=', (ROOT / 'install.sh').read_text())

    def test_documentation_separates_installer_version_and_panel_channel(self):
        documentation = (ROOT / 'docs/DISTRIBUTION.md').read_text()
        for required in ('--installer-version', '--installer-dev-commit', '-- channel dev',
                         'PYTHONDONTWRITEBYTECODE=1', 'releases/<full-commit>-<archive-sha256>',
                         '75', 'apt-get install', 'не являются независимой подписью'):
            with self.subTest(required=required):
                self.assertIn(required, documentation)
        self.assertNotIn('/current/gowave-auto.sh', documentation)

    def test_real_curl_uses_trusted_https_fixture_and_refuses_corrupt_archive(self):
        command = isolated_command(self.root)
        command[-2:] = [
            '--ro-bind', str(ROOT), '/repo',
            '--ro-bind', '/etc/ssl', '/etc/ssl',
            '--dir', '/root',
            '--setenv', 'PATH', '/usr/bin',
            '/usr/bin/python3', '/repo/tools/podman_e2e/distribution_bootstrap_probe.py',
        ]
        result = subprocess.run(command, capture_output=True, text=True, timeout=60)
        self.assertEqual(result.returncode, 0, result.stderr)
        facts = json.loads(result.stdout)
        self.assertEqual(facts['delivery_codes'], [23, 23])
        self.assertEqual(facts['damaged_archive_code'], 1)
        self.assertEqual(facts['offline_code'], 23)
        self.assertEqual(facts['https_requests'], 9)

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

    def test_malformed_release_metadata_is_refused_without_traceback(self):
        for metadata in ([], {'tag_name': 12}, {'tag_name': TAG, 'draft': False,
                         'prerelease': False, 'assets': [None]}):
            with self.subTest(metadata=metadata):
                (self.root / 'release.json').write_text(json.dumps(metadata))
                result = self.deliver()
                self.assertEqual(result.returncode, 1)
                self.assertIn('Installer delivery error:', result.stderr)
                self.assertNotIn('Traceback', result.stderr)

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
        with tarfile.open(archive, 'r:gz') as bundle:
            payload = {member.name: bundle.extractfile(member).read() for member in bundle if member.isfile()}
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

    def test_archive_limits_and_special_headers_are_refused_before_extraction(self):
        build_release(self.root)
        archive = self.root / archive_name()
        for attack in ('oversized', 'too-many', 'pax', 'sparse', 'collision'):
            with self.subTest(attack=attack):
                with tarfile.open(archive, 'w:gz', format=tarfile.PAX_FORMAT) as bundle:
                    if attack == 'too-many':
                        for index in range(4097):
                            info = tarfile.TarInfo('assets/item-' + str(index))
                            info.mode = 0o644
                            bundle.addfile(info)
                    else:
                        info = tarfile.TarInfo('assets/item')
                        info.mode = 0o644
                        if attack == 'oversized':
                            info.size = 32 * 1024 * 1024 + 1
                            bundle.addfile(info, io.BytesIO(b'\0' * info.size))
                        elif attack == 'pax':
                            info.pax_headers = {'comment': 'unsupported extended metadata'}
                            bundle.addfile(info)
                        elif attack == 'sparse':
                            info.type = tarfile.GNUTYPE_SPARSE
                            bundle.addfile(info)
                        else:
                            bundle.addfile(info)
                            child = tarfile.TarInfo('assets/item/child')
                            child.mode = 0o644
                            bundle.addfile(child)
                name = archive_name()
                digest = hashlib.sha256(archive.read_bytes()).hexdigest()
                (self.root / (name + '.sha256')).write_text(
                    f'{digest}  {name}\n# commit {COMMIT}\n# tree {TREE}\n# kind runtime\n# release {TAG}\n')
                result = self.deliver()
                self.assertEqual(result.returncode, 1, (attack, result.stderr))
                self.assertNotIn('input=terminal input', result.stdout)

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
