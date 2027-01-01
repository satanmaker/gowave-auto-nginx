"""Prepare verified product bytes separately from host-side test tooling."""
from contextlib import contextmanager, redirect_stdout
import io
import json
import os
import tempfile
from pathlib import Path
import tarfile

from tools.verify_distribution import archive_identity

SUPPORT_FILES = (
    'tools/podman_e2e/http_probe.py', 'tools/podman_e2e/subscription_probe.py',
    'tools/podman_e2e/traffic_probe.py', 'tools/podman_e2e/dns_probe.py',
    'tools/podman_e2e/panel_surface.py', 'tools/podman_e2e/http_log_probe.py',
    'tools/podman_e2e/ingress_probe.py', 'tools/podman_e2e/template_compat.py',
    'tools/podman_e2e/client_trust.py', 'tools/podman_e2e/distribution_bootstrap_probe.py',
    'tools/podman_e2e/server_routing.py', 'tools/podman_e2e/cascade_probe.py',
    'tools/podman_e2e/terminal_driver.py', 'tools/podman_e2e/protocol_client.py',
    'tools/podman_e2e/protocol_udp.py', 'tools/podman_e2e/protocol_mihomo.py',
    'tests/fixtures/dns_server.py', 'tests/fixtures/doh_server.py',
    'tests/fixtures/echo_server.py',
    'tests/fixtures/panel-note-en.txt', 'tests/fixtures/panel-note-ru.txt',
    # The surface probe imports the controller's own Panel client, so the
    # support tree carries that client and the redaction helper it imports.
    'tools/live_vps/__init__.py', 'tools/live_vps/panel_api.py',
    'tools/live_vps/redaction.py', 'tools/live_vps/config.py',
)


def prepare_support(source_root: Path, destination: Path):
    import shutil
    destination.mkdir(mode=0o755)
    for name in SUPPORT_FILES:
        source = source_root / name
        if source.is_symlink() or not source.is_file():
            raise ValueError('missing or unsafe harness support file: ' + name)
        target = destination / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        target.chmod(0o644)


@contextmanager
def verified_delivery(archive: Path | None):
    from tools.prepare_release import git, prepare_runtime_release, ReleaseRefused

    with tempfile.TemporaryDirectory(prefix='acceptance-runtime-') as scratch:
        root = Path(scratch)
        commit = git('rev-parse', 'HEAD')
        if archive is None:
            release = 'installer-dev-' + commit
            archive = root / f'gowave-auto-nginx-runtime-{release}-{commit[:12]}.tar.gz'
        else:
            candidate = archive_identity(archive)
            commit = candidate['product_commit']
            release = archive.name.removeprefix('gowave-auto-nginx-runtime-').removesuffix(f'-{commit[:12]}.tar.gz')
        try:
            with redirect_stdout(io.StringIO()):
                digest = prepare_runtime_release(release, commit, root)
        except ReleaseRefused as exc:
            raise ValueError('Не удалось воспроизвести поставку из чистого дерева Git') from exc
        identity = prepare_product(archive, root / 'product', delivery=root / 'delivery')
        if identity['runtime_archive_sha256'] != digest:
            raise ValueError('Архив не совпадает с воспроизводимой сборкой указанной ревизии')
        manifest = json.loads((root / 'product/distribution.json').read_bytes())
        identity['release_id'] = manifest['release_id']
        yield identity, root / 'delivery' / archive.name


def prepare_product(archive: Path, destination: Path, *, delivery: Path | None = None):
    import shutil
    with tempfile.TemporaryDirectory(prefix='runtime-input-') as scratch:
        snapshot = Path(scratch) / archive.name
        if archive.stat().st_size > 64 * 1024 * 1024:
            raise ValueError('compressed runtime exceeds limit')
        with archive.open('rb') as source, snapshot.open('xb') as target:
            remaining = 64 * 1024 * 1024
            while remaining >= 0:
                chunk = source.read(min(1024 * 1024, remaining + 1))
                if not chunk:
                    break
                remaining -= len(chunk)
                if remaining < 0:
                    raise ValueError('compressed runtime exceeds limit')
                target.write(chunk)
        shutil.copyfile(archive.with_name(archive.name + '.sha256'),
                        snapshot.with_name(snapshot.name + '.sha256'))
        identity = archive_identity(snapshot)
        _extract(snapshot, destination)
        if delivery is not None:
            delivery.mkdir(mode=0o700)
            for path in snapshot.parent.iterdir():
                shutil.copyfile(path, delivery / path.name)
    return identity


def _extract(archive, destination):
    destination.mkdir(mode=0o755)
    with tarfile.open(archive, 'r:gz') as bundle:
        members = bundle.getmembers()
        for member in sorted(members, key=lambda item: (item.name.count('/'), item.name)):
            path = destination / member.name
            if member.isdir():
                path.mkdir(mode=0o755)
            else:
                with path.open('xb') as stream:
                    stream.write(bundle.extractfile(member).read())
                path.chmod(member.mode)
    for path in destination.rglob('*'):
        if path.is_file():
            with path.open('rb') as stream:
                os.fsync(stream.fileno())
