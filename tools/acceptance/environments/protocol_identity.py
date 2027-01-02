"""Сверка исполняемых файлов, геоданных и выбранных сторон Vision."""
from hashlib import sha256
import json
import re
import subprocess
import sys
from tempfile import TemporaryDirectory
import zipfile
import gzip

from tools.podman_e2e import aio, client_image, matrix, multi_node, preparation, topology
from tools.live_vps.versions import output_matches_expected_version, version_token


def prepare_controller():
    environment = {'HOME': '', 'PATH': '/usr/local/bin:/usr/bin:/bin'}
    with TemporaryDirectory() as home:
        environment['HOME'] = home
        result = subprocess.run(
            [sys.executable, '-s', '-m', 'tools.podman_e2e.preparation', '--cache', str(preparation.default_cache_dir())],
            env=environment, cwd=client_image.MATRIX_PATH.parents[2],
            capture_output=True, check=True, timeout=300)
        dependency = subprocess.run(
            [sys.executable, '-s', '-c',
             'import importlib.metadata as m, json, yaml; '
             'print(json.dumps({"PyYAML": m.version("PyYAML"), "import": yaml.__version__}))'],
            env=environment, cwd=client_image.MATRIX_PATH.parents[2],
            capture_output=True, check=True, timeout=60)
    versions = json.loads(dependency.stdout)
    requirements = client_image.MATRIX_PATH.parents[2] / 'tools' / 'requirements-live-vps.txt'
    pinned = ''
    for line in requirements.read_text().splitlines():
        if line.strip().startswith('PyYAML=='):
            pinned = line.split('==', 1)[1].strip()
    if not pinned or versions.get('PyYAML') != pinned or versions.get('import') != pinned:
        raise AssertionError('Зависимость контроллера PyYAML не подтверждена в чистом окружении')
    report = json.loads(result.stdout)
    return {**{entry['id']: entry['sha256'] for entry in [*report['facts'], report['compatibility']]},
            '_dependencies': {'PyYAML': versions['PyYAML']}}


def verify(product, facts, expected_matrix, controller):
    host = product.require_installed()
    data = matrix.load()
    facts['matrix_sha256'] = sha256(client_image.MATRIX_PATH.read_bytes()).hexdigest()
    if facts['matrix_sha256'] != expected_matrix:
        raise ValueError('Матрица изменилась после фиксации плана')
    archives = preparation.prepare_clients()['artifacts']
    clients = facts['clients'] = {}
    for engine in client_image.engine_list(data):
        name = engine['id']
        if name == 'singbox':
            continue
        archive = archives[name]
        if sha256(archive.read_bytes()).hexdigest() != controller[name]:
            raise AssertionError('Архив не совпадает с проверенным на контроллере')
        if name == 'mihomo':
            with gzip.open(archive) as source:
                digest = sha256(source.read()).hexdigest()
        else:
            with zipfile.ZipFile(archive) as package:
                digest = sha256(package.read('xray')).hexdigest()
        binary = '/usr/local/bin/' + engine['binary']
        actual = host.podman.exec(host.engine_client_name, ['sha256sum', binary]).stdout.split()[0]
        version = host.podman.exec(host.engine_client_name, [binary, engine['argument']]).stdout
        if digest != actual or engine['contains'] not in version:
            raise AssertionError('Клиент не соответствует проверенному архиву')
        clients[name] = {'sha256': digest, 'version': engine['contains'], 'archive': sha256(archive.read_bytes()).hexdigest()}
    targets = [(host.operator, host.protocol_pack, topology.VISION_DOMAIN)]
    if getattr(host, 'remote', None):
        targets.append((host.remote, host.node_protocol_pack, topology.NODE_VISION_DOMAIN))
    panel_probe = host.operator.run(aio.INSTALLED_VERSION_SCRIPT, timeout=180)
    panel_probe.check_returncode()
    panel_report = json.loads(panel_probe.stdout.decode() or '{}').get('panel') or {}
    panel_output = f"{panel_report.get('stdout') or ''}\n{panel_report.get('stderr') or ''}"
    panel_proc = host.operator.run(
        'set -Eeuo pipefail; pid=$(systemctl show gowave -p MainPID --value); '
        '[[ "$pid" =~ ^[0-9]+$ ]] || exit 41; test /proc/"$pid"/exe -ef /opt/gowave/gowave-server || exit 42; '
        'sha256sum /opt/gowave/gowave-server')
    if panel_proc.returncode or panel_report.get('returncode') != 0 or not output_matches_expected_version(
            panel_output, data['product']['panel_version']):
        raise AssertionError('Версия или файл Панели не подтверждены')
    facts['panel_service'] = {'sha256': panel_proc.stdout.decode().split()[0],
                              'version': version_token(panel_output)}
    for operator, pack, domain in targets:
        sample = facts[operator.role] = {'pack': pack, 'vision': matrix.pack_includes_vision(pack)}
        node = operator.run('set -Eeuo pipefail; pid=$(systemctl show gowave-node -p MainPID --value); '
                            'exe=/proc/"$pid"/exe; test "$exe" -ef /opt/gowave-node/gowave-node || '
                            'test "$exe" -ef /usr/local/bin/gowave-node; sha256sum "$exe"; "$exe" version')
        node.check_returncode()
        digest, version = node.stdout.decode().split('\n', 1)
        sample['node_sha256'] = digest.split()[0]
        sample['node_version'] = multi_node.parse_node_version(version).removeprefix('v')
        if sample['node_version'] != data['product']['node_version']:
            raise AssertionError('Запущена другая версия GoWave Node')
        result = operator.run('set -Eeuo pipefail; cd /opt/gowave-node || exit 41; pid=$(pgrep -x rw-core) || exit 42; '
                              '[[ "$pid" =~ ^[0-9]+$ ]] || exit 43; test /proc/"$pid"/exe -ef rw-core || exit 44; '
                              'sha256sum /proc/"$pid"/exe geoip.dat geosite.dat || exit 45; nginx -T 2>&1 || exit 46')
        if result.returncode:
            sample['probe_exit'] = result.returncode
            sample['probe_failure'] = {41: 'directory', 42: 'pgrep', 43: 'multiple', 44: 'executable',
                                       45: 'sha256sum', 46: 'nginx'}.get(result.returncode, 'session')
        result.check_returncode()
        core, geoip, geosite, config = result.stdout.decode().split('\n', 3)
        sample.update(core=core.split()[0], geoip=geoip.split()[0], geosite=geosite.split()[0])
        if sample['core'] != clients['xray']['sha256'] or any(
                sample[key] != data['geodata'][key]['sha256'] for key in ('geoip', 'geosite')):
            raise AssertionError('Запущенное ядро или геоданные не совпадают с закреплёнными')
        blocks = re.findall(r'(?ms)^\s*location\s+/trojan-grpc\s*\{([^{}]*)\}', config)
        sample['unlimited_body'] = len(blocks) == 1 and bool(
            re.search(r'(?m)^\s*client_max_body_size\s+0;', blocks[0]) and
            re.search(r'(?m)^\s*grpc_pass\s+grpc://127\.0\.0\.1:10003;', blocks[0]))
        if matrix.pack_includes_compat(pack) and not sample['unlimited_body']:
            raise AssertionError('Нет подтверждения размера тела gRPC')
        enabled = sample['vision']
        def execute(script):
            reply = operator.run(script, timeout=180)
            return subprocess.CompletedProcess([], reply.returncode, reply.stdout.decode(), reply.stderr.decode())
        aio.vision_route_contract('NGX-04', operator.role, domain, enabled, execute, host.client_http)
        sample['route_verified'] = True
    if len(targets) == 2:
        if facts[targets[0][0].role]['node_sha256'] != facts[targets[1][0].role]['node_sha256']:
            raise AssertionError('Бинарники GoWave Node на сторонах различаются')
        multi_node.case_vision_independence(host.management)
    else:
        aio.case_vision_route(product)
    return clients
