"""Сверка исполняемых файлов, геоданных и выбранных сторон Vision."""
from hashlib import sha256
from pathlib import Path
import subprocess
import zipfile
import gzip

from tools.podman_e2e import aio, client_image, matrix, multi_node, preparation, topology


def verify(product, facts):
    host = product.require_installed()
    data = matrix.load()
    facts['matrix_sha256'] = sha256(client_image.MATRIX_PATH.read_bytes()).hexdigest()
    archives = preparation.prepare_clients()['artifacts']
    clients = facts['clients'] = {}
    for engine in client_image.engine_list(data):
        name = engine['id']
        if name == 'singbox':
            continue
        archive = archives[name]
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
    for operator, pack, domain in targets:
        sample = facts[operator.role] = {'pack': pack, 'vision': matrix.pack_includes_vision(pack)}
        result = operator.run('set -Eeuo pipefail; cd /opt/gowave-node; pid=$(pgrep -x rw-core); '
                              'test /proc/"$pid"/exe -ef rw-core; sha256sum /proc/"$pid"/exe geoip.dat geosite.dat; '
                              'nginx -T 2>&1')
        result.check_returncode()
        core, geoip, geosite, config = result.stdout.decode().split('\n', 3)
        sample.update(core=core.split()[0], geoip=geoip.split()[0], geosite=geosite.split()[0])
        if sample['core'] != clients['xray']['sha256'] or any(
                sample[key] != data['geodata'][key]['sha256'] for key in ('geoip', 'geosite')):
            raise AssertionError('Запущенное ядро или геоданные не совпадают с закреплёнными')
        sample['unlimited_body'] = 'client_max_body_size 0;' in config
        if matrix.pack_includes_compat(pack) and not sample['unlimited_body']:
            raise AssertionError('Нет подтверждения размера тела gRPC')
        enabled = sample['vision']
        def execute(script):
            reply = operator.run(script, timeout=180)
            return subprocess.CompletedProcess([], reply.returncode, reply.stdout.decode(), reply.stderr.decode())
        aio.vision_route_contract('NGX-04', operator.role, domain, enabled, execute, host.client_http)
        sample['route_verified'] = True
    if len(targets) == 2:
        multi_node.case_vision_independence(host.management)
    else:
        aio.case_vision_route(product)
    return clients
