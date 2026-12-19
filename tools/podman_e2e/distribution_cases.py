"""Read runtime provenance and inventory from the installed side of the mount."""
import json

from tools.podman_e2e.runner import CaseNotApplicable, require

CASE_ID = 'DIST-RUNTIME'
REFUSED_CASE_ID = 'DIST-RUNTIME-REFUSED'
BOOTSTRAP_CASE_ID = 'DIST-BOOTSTRAP'
TIMEOUT_SECONDS = 60
PROBE = r'''
import hashlib, json, pathlib
root = pathlib.Path('/repo')
raw = (root / 'distribution.json').read_bytes()
manifest = json.loads(raw)
expected = {entry['path']: entry for entry in manifest['files']}
actual = {str(path.relative_to(root)) for path in root.rglob('*') if path.is_file()}
errors = []
if actual != set(expected) | {'distribution.json'}:
    errors.append('inventory differs')
for name, entry in expected.items():
    path = root / name
    if not path.is_file() or path.is_symlink():
        errors.append('missing or linked: ' + name)
    elif hashlib.sha256(path.read_bytes()).hexdigest() != entry['sha256']:
        errors.append('digest mismatch: ' + name)
for name in ('tests', 'tools', 'openspec', '.git'):
    if (root / name).exists():
        errors.append('development path: ' + name)
support = pathlib.Path('/harness')
for name in ('modules', 'assets', 'gowave-auto.sh'):
    if (support / name).exists():
        errors.append('product fallback in harness: ' + name)
print(json.dumps({'commit': manifest['commit'], 'manifest_sha256': hashlib.sha256(raw).hexdigest(),
                  'file_count': len(expected), 'errors': errors}))
'''


def case_runtime(product):
    identity = product.context.environment.get('product')
    if identity is None:
        raise CaseNotApplicable('source-tree run has no runtime archive to measure')
    host = product.require_installed()
    result = product.podman.exec(host.target_name, ['python3', '-c', PROBE], check=False,
                                 timeout=TIMEOUT_SECONDS)
    require(CASE_ID, result.returncode == 0, 'container inventory probe failed: ' + (result.stderr or '')[-1000:])
    facts = json.loads(result.stdout)
    require(CASE_ID, not facts['errors'], 'runtime inventory is invalid: ' + repr(facts['errors']))
    require(CASE_ID, facts['commit'] == identity['product_commit'], 'mounted product commit differs')
    require(CASE_ID, facts['manifest_sha256'] == identity['runtime_manifest_sha256'], 'mounted manifest differs')
    mutated = product.podman.exec(host.target_name, ['python3', '-c', PROBE.replace(
        "raw = (root / 'distribution.json').read_bytes()",
        "raw = (root / 'missing-distribution.json').read_bytes()")], check=False, timeout=TIMEOUT_SECONDS)
    require(CASE_ID, mutated.returncode != 0, 'missing-manifest mutation was not refused')
    evidence = {}
    evidence['product_commit'] = facts['commit']
    evidence['manifest_sha256'] = facts['manifest_sha256']
    evidence['payload_files'] = facts['file_count']
    evidence['inventory_errors'] = facts['errors']
    evidence['mutation_probe'] = 'missing manifest path'
    evidence['mutation_returncode'] = mutated.returncode
    return evidence


def case_runtime_refused(product):
    if product.context.environment.get('product') is None:
        raise CaseNotApplicable('source-tree run has no runtime archive to measure')
    host = product.require_installed()
    mutated = product.podman.exec(host.target_name, ['python3', '-c', PROBE.replace(
        "raw = (root / 'distribution.json').read_bytes()",
        "raw = (root / 'missing-distribution.json').read_bytes()")], check=False, timeout=TIMEOUT_SECONDS)
    require(REFUSED_CASE_ID, mutated.returncode != 0, 'missing-manifest mutation was accepted')
    require(REFUSED_CASE_ID, 'missing-distribution.json' in (mutated.stderr or ''),
            'probe failed for a reason other than the missing manifest')
    restored = product.podman.exec(host.target_name, ['python3', '-c', PROBE], check=False,
                                  timeout=TIMEOUT_SECONDS)
    require(REFUSED_CASE_ID, restored.returncode == 0, 'unmodified inventory cannot be read')
    facts = json.loads(restored.stdout)
    require(REFUSED_CASE_ID, not facts['errors'], 'unmodified inventory differs')
    evidence = {}
    evidence['mutation_probe'] = 'missing manifest path, no filesystem mutation'
    evidence['mutation_returncode'] = mutated.returncode
    evidence['restored_returncode'] = restored.returncode
    return evidence


def deliver_candidate(host):
    context = host.context
    source = context.product_root.parent / 'runtime-delivery'
    archives = list(source.glob('*.tar.gz'))
    require(BOOTSTRAP_CASE_ID, len(archives) == 1, 'expected exactly one verified delivery archive')
    archive = archives[0]
    podman, target = host.podman, host.target_name
    podman.exec(target, ['apt-get', 'update', '-qq'], timeout=180)
    podman.exec(target, ['apt-get', 'install', '-y', '-qq', 'python3', 'curl',
                         'ca-certificates', 'openssl', 'util-linux'], timeout=300)
    podman.copy(str(archive), f'{target}:/run/{archive.name}', timeout=30)
    checksum = archive.with_name(archive.name + '.sha256')
    podman.copy(str(checksum), f'{target}:/run/{checksum.name}', timeout=30)
    result = podman.exec(
        target, ['python3', '/harness/tools/podman_e2e/distribution_bootstrap_probe.py',
                 '--candidate', f'/run/{archive.name}'], check=False, timeout=130,
    )
    require(BOOTSTRAP_CASE_ID, result.returncode == 0, 'bootstrap did not deliver the runtime candidate')
    facts = json.loads(result.stdout)
    manifest = json.loads((context.product_root / 'distribution.json').read_text(encoding='utf-8'))
    identity = context.environment['product']
    digest = identity['runtime_archive_sha256']
    expected = f"/opt/gowave-auto-nginx-dist/releases/{manifest['commit']}-{digest}/gowave-auto.sh"
    require(BOOTSTRAP_CASE_ID, facts['archive_sha256'] == digest and facts['entrypoint'] == expected,
            'delivered runtime differs from the verified candidate')
    return facts


def case_bootstrap(product):
    if product.context.environment.get('product') is None:
        raise CaseNotApplicable('source-tree run has no runtime bootstrap to measure')
    host = product.require_installed()
    name = product.context.resource_name('distribution-bootstrap')
    podman = product.podman
    try:
        from tools.podman_e2e import target_image
        podman.run(name, target_image.tag(host.distribution), host.network,
                   command=['bash', '-c', 'sleep infinity'])
        podman.exec(name, ['bash', '-c',
                          'apt-get update -qq && apt-get install -y -qq python3 curl ca-certificates openssl util-linux'],
                    timeout=300)
        result = podman.exec(name, ['python3', '/harness/tools/podman_e2e/distribution_bootstrap_probe.py'],
                             check=False, timeout=180)
        require(BOOTSTRAP_CASE_ID, result.returncode == 0,
                'HTTPS bootstrap fixture failed: ' + (result.stderr or '')[-2000:])
        facts = json.loads(result.stdout)
        require(BOOTSTRAP_CASE_ID, facts['delivery_codes'] == [23, 23], 'repeat delivery changed product exit')
        require(BOOTSTRAP_CASE_ID, facts['damaged_archive_code'] == 1, 'damaged fixture archive was accepted')
        require(BOOTSTRAP_CASE_ID, facts['offline_code'] == 23, 'offline reentry failed')
        evidence = {}
        evidence['delivery_codes'] = facts['delivery_codes']
        evidence['https_requests'] = facts['https_requests']
        evidence['offline_code'] = facts['offline_code']
        evidence['mutation_probe'] = 'corrupt downloaded archive bytes'
        evidence['mutation_returncode'] = facts['damaged_archive_code']
        return evidence
    finally:
        podman.remove(name)
